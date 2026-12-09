# From naive Groth16 to production: Nova (trusted-setup) and zkVM E2E

This note complements [`optimization.md`](./optimization.md) (the deep dive into Impl 1–7 and the ceremony math). Here we run the stack end-to-end and compare the approaches on the same class of statements.

## 1) Naive Groth16 → production-ready Groth16

`optimization.md` walks the sprint rung by rung. The practical takeaway:

| Rung | Bottleneck removed | What changes |
|---|---|---|
| Impl 1 (dense/monomial) | baseline | O(n²) interpolation/mul/div; capped at 14 constraints |
| Impl 2 (FFT) | polynomial algebra | O(n log n) QAP/quotient over roots-of-unity domain |
| Impl 3 (Pippenger) | proof assembly | batched MSM instead of per-wire scalar mul loop |
| Impl 4 (Circom adapter) | toy inputs | real `.r1cs` + `.wtns` |
| Impl 5 (on-the-fly QAP) | per-proof QAP cost | full proving key; QAP evaluated on the fly |
| Impl 6 (sparse matrices) | memory | O(#non-zero) instead of dense n² matrices |
| Impl 7 (h-query compression) | key size / h MSM | stores `δ⁻¹·T(τ)·h(τ)` scalar; parallel assembly |

Production shape = FFT + sparse + on-the-fly QAP + Pippenger + h-scalar compressed key (Impl 7). Same Groth16 proof, same 192-byte proof shape, same pairing check.

### E2E (Groth16, production-shaped path)

Uses the existing `SumOfProducts` circuit (`circom/SumOfProducts/`). Artifacts are built in-repo (`clis/trusted-setup`, `clis/groth16`).

```bash
TS=clis/trusted-setup/target/release/trusted-setup
G=clis/groth16/target/release/groth16
CIR=circom/SumOfProducts/sum_of_products.r1cs
WIT=circom/SumOfProducts/witness.wtns

# 1. One-time dev ceremony (produces proving/verifying keys; no scalars stored)
$TS ceremony-dev --circuit $CIR --proving-key /tmp/sop.pk --verifying-key /tmp/sop.vk

# 2. Prove (on-the-fly QAP + Pippenger by default)
$G prove --circuit $CIR --witness $WIT --proving-key /tmp/sop.pk --out /tmp/sop.proof

# 3. Verify (one pairing check)
$G verify --proof /tmp/sop.proof --public /tmp/sop.pub --verifying-key /tmp/sop.vk
# -> Verification result: VALID
```

Observed (this machine, release binaries):

```text
circuit: 14 wires, 5 constraints
proving key:  9.8K  (uncompressed)
verifying key: 2.0K
proof:        192 B
public input:  48 B
verify:       VALID
```

Notes: `ceremony-dev` is **insecure** (deterministic/local randomness for dev). Production requires a real MPC ceremony (see below and `optimization.md` §"The trusted-setup ceremony").

## 2) Trusted setup: what "serious" means

Groth16 security hinges on toxic-waste scalars `τ, α, β, γ, δ` being destroyed. If `τ` leaks, anyone can forge proofs for false statements (see `optimization.md` for the forgery construction).

| Property | Dev (`ceremony-dev`) | Production (MPC `phase2`) |
|---|---|---|
| Scalars | fixed/local, reproducible | random per participant, never combined |
| Trust model | none (forgeable) | 1-of-N honest participants is enough |
| Artifacts | `.pk`/`.vk` for local testing | transcript/accumulator + verifiable contributions |
| Reuse | per circuit/shape | Phase 1 (Powers of Tau) reusable; Phase 2 circuit-specific |
| Commands | `trusted-setup ceremony-dev ...` | `trusted-setup phase2 new/contribute/verify/finalize-beacon` |

Production checklist (minimum): independent participants; verifiable transcript (`phase2 verify`); final beacon/randomness source; published hashes of contributions; circuit-specific Phase 2 bound to audited `.r1cs`; proving key contains group elements only (no scalars). The `groth16-prover`/`trusted-setup` code enforces the "no scalars in PK" invariant.

## 3) Nova in this repo (not nova-slim): last impl that still uses trusted setup

The in-tree Nova lives in `nova-prover/` + `clis/nova/` (snapshot; cutting edge is `paweljakubas/nova-slim`). Implementations (from `nova-prover/README.md`):

- **Impl 8**: per-step Groth16 proofs (legacy, N proofs / N pairings).
- **Impl 9 (default, paper-faithful Nova)**: NIFS folding + **Groth16 compression**. *Last impl that still uses a trusted setup* (one-time, for the compression circuit only). On-chain: **1 pairing**. No ZK.
- **Impl 10**: transparent sumcheck compression, no ceremony, ZK.
- **Impl 11**: slim transparent sumcheck (~1.5 KiB), no ceremony, ZK, pairing-free.

Impl 9 is the requested review point: it keeps Groth16's trusted setup but moves it from "per step / per whole computation" to "one small compression circuit" (size ~2·step constraints), after transparent NIFS folding.

### E2E (Nova Impl 9 — Groth16 compression, uses trusted setup)

Tiny `SumOfProducts` step circuit (`state_out = state_in + a*b`, 3 steps). This shows the real flow; real circuits (e.g. `cardano_ed25519_ownership_nova`, 7724 constraints/step) follow the same commands.

```bash
NOVA=clis/nova/target/release/nova
TS=clis/trusted-setup/target/release/trusted-setup

# compile step circuit (once)
circom --prime bls12381 circom/SumOfProducts/sum_of_products_nova.circom \
  --r1cs --wasm --sym -o /tmp/nova-demo

# prepare witnesses step_0000.. (state 0->6->42->90)
# (generate_witness.js per step input: {state_in,a,b})

# 1. Fold (transparent NIFS, no proving key) + emit compression circuit
$NOVA fold --nifs \
  --circuit /tmp/nova-demo/sum_of_products_nova.r1cs \
  --steps /tmp/steps --out /tmp/bundle.ivc.json \
  --compression-r1cs /tmp/compression.r1cs

# 2. ONE-TIME trusted setup for the compression circuit (this is the Impl 9 trust point)
$TS ceremony-dev --sparse --circuit /tmp/compression.r1cs \
  --proving-key /tmp/compression.pk --verifying-key /tmp/compression.vk

# 3. Compress to one Groth16 proof
$NOVA compress \
  --circuit /tmp/nova-demo/sum_of_products_nova.r1cs \
  --steps /tmp/steps --proving-key /tmp/compression.pk \
  --out /tmp/compression.proof.json

# 4. Verify (one pairing + commitment/state checks)
$NOVA verify --ivc /tmp/bundle.ivc.json \
  --compression-proof /tmp/compression.proof.json \
  --compression-vk /tmp/compression.vk
# -> Verified 3 steps: compression proof OK, commitments OK, state chain OK
```

Observed (tiny demo):

```text
step circuit: 5 wires, 1 constraint (n_pub_in == n_pub_out == 1)
compression circuit: 9 wires, 2 constraints, 8 public
compression pk/vk: 7.0K / 1.6K   (dev ceremony, sparse)
compression proof (json): 1.8K
NIFS bundle (json): 875 B
verify: compression proof OK, commitments OK, state chain OK
```

For reference, the transparent no-setup alternative on the same 3 steps (`compress --slim` / `verify --slim-proof`) produced a ~1.1K slim proof and verified with `slim sumcheck proof OK` (no pairing, no ceremony).

## 4) zkVMs (both): OpenVM and Jolt

Both run the same statement as native Rust guests (no hand-written R1CS): prove knowledge of a 96-byte Cardano master `XPrv` that derives the payment public key at `m/1852H/1815H/0H/0/0` (BIP32-Ed25519 / CIP-1852). Same public output as the Circom reference: `63658c2ec89f2fc978bd99c4ee00c6057d6a5b0baa29dc9d62beb4c5e511862c`.

### OpenVM (RV32IM, STARK+Halo2/BN254 app proof)

Project: `zkVM/openvm/cardano-key-ownership-strong/`.

```bash
cd zkVM/openvm/cardano-key-ownership-strong
# E2E (host execution, checks fixture)
cargo run

# Full proving flow
cargo openvm build
cargo openvm keygen
echo '"000102...5f"' > /tmp/strong_master.json   # 96-byte master hex
cargo openvm prove app --input /tmp/strong_master.json
cargo openvm verify app
```

Measured (README, host `nebula` Ryzen 9 9950X3D): build ~26s, prove **~20.8 min**, app proof **702 KiB**, 3,255,938 instructions, verify OK, output matches fixture.

### Jolt (RV64IMAC, Dory/BN254)

Project: `zkVM/jolt/cardano-key-ownership-strong/`.

```bash
cd zkVM/jolt/cardano-key-ownership-strong
# E2E (build + preprocess + prove + verify + fixture check)
cargo run --release
```

Measured (README, same host): preprocessing **~80s**, prove **~267s**, verify **~1.05s**, proof **~88.9 KiB**, total **~4.5 min**, output matches fixture.

### Aiken/UPLC-in-zkVM E2E (both VMs)

`zkVM/` also runs real Aiken-compiled `.flat` UPLC programs inside the guest (no_std evaluator). Example (hello_hash):

```bash
# OpenVM
cd zkVM/openvm/hello-aiken
cargo openvm build --bin uplc
cargo run --bin uplc -- ../../hello-world/hello_hash.flat --data-bytes 48656c6c6f2c20776f726c6421
cargo openvm prove app --bin uplc --exe openvm/release/uplc.vmexe --input /tmp/uplc.json
cargo openvm verify app --bin uplc

# Jolt
cd zkVM/jolt/hello-aiken
cargo run --release --bin uplc -- ../../hello-world/hello_hash.flat --data-bytes 48656c6c6f2c20776f726c6421
```

More: `zkVM/e2e-examples/README.md`, `zkVM/E2E_DEMO.md`, `zkVM/comparison.md`.

## 5) Comparison (all approaches)

Numbers below are repo-measured / README-documented for the stated statements; "Cardano on-chain" reflects native Plutus target (BLS12-381 / no pairing op for transparent paths). zkVM figures are for the CardanoKeyOwnershipStrong workload on the reference host.

| Approach | Trusted setup | Proof artifact (size) | Verify cost / shape | Prover cost (reported) | ZK | Cardano on-chain path |
|---|---|---:|---|---:|---|---|
| **Groth16 (Impl 7, monolith)** | **Per-circuit MPC** (toxic waste τ,α,β,γ,δ) | 192 B (`A,B,C`) + public inputs | **1 pairing check** (constant) | ~1.7 min for 1.97M-constraint Ed25519 ownership (README); tiny circuits ms | No (public inputs visible) | Native (Aiken Groth16 verifier) |
| **Nova Impl 9 (NIFS + Groth16 compression)** — *last impl with trusted setup* | **One-time for compression circuit only** (reusable per step shape) | Groth16 compression proof + NIFS bundle (O(step)); ~312 KiB bundle for 255×7724 steps (README) | **1 pairing** + commitment/state checks | fold ~185 ms/step (7.7K) + one Groth16 compression | No | Native pairing path; simpler than N proofs |
| **Nova Impl 10/11 (transparent sumcheck / slim)** | **None** | ~317 KiB (sumcheck) / **~1.5 KiB** (slim, constant) | pairing-free sumcheck (field ops) | ~8 s compress (7.7K×255, slim) | Yes | Pairing-free; fits Plutus budget model (Aiken verifier for slim path) |
| **OpenVM zkVM (RV32IM)** | None (transparent) | **702 KiB** app proof (strong) | zkVM/STARK verify off-chain; no native Aiken verifier | **~20.8 min** prove (3.26M instr) | program-dependent | Needs BN254→BLS12-381 / proof wrapping for Cardano |
| **Jolt zkVM (RV64IMAC, Dory/BN254)** | None (reusable VM setup) | **~89 KiB** proof (strong) | ~1.05 s off-chain verify; no native Aiken verifier | **~4.5 min** total (80s preprocess + 267s prove) | program-dependent | Needs BN254→BLS12-381 wrapping for Cardano |

### How to choose

- **Smallest proof / cheapest on-chain verify, statement fixed:** Groth16 Impl 7 (pay ceremony cost).
- **Many identical steps, want Nova but keep pairing verifier:** Nova Impl 9 (one small ceremony, 1 pairing) — trust reduced vs per-step/per-circuit monolith.
- **No ceremony, on-chain-friendly, ZK:** Nova slim (Impl 11) / `nova-slim` upstream.
- **Fastest developer path / arbitrary Rust logic, off-chain or wrapped:** zkVMs (Jolt faster/smaller here; OpenVM mature STARK/aggregation story). Neither is native Cardano-verifiable today without a wrap.

## Reproduce / sources

- Groth16 sprint + ceremony: `tutorials/optimization.md`, `groth16-prover/README.md`, `clis/groth16/`, `clis/trusted-setup/`.
- Nova: `nova-prover/README.md`, `clis/nova/README.md`, `aiken/nova/README.md`.
- zkVMs: `zkVM/README.md`, `zkVM/comparison.md`, `zkVM/E2E_DEMO.md`, `zkVM/openvm/cardano-key-ownership-strong/`, `zkVM/jolt/cardano-key-ownership-strong/`.
