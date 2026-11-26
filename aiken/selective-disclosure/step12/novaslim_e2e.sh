#!/usr/bin/env bash
#
# Step 12 — Admin-Mandated Dynamic-Auditor Privacy Pool with Full Reveal (NovaSlim)
#
# NovaSlim path for the Step 12 circuit.  Each folded step proves:
#   1. multi-message ElGamal encryption to pk_audit,
#   2. pk_audit is in active-set Merkle root auditor_root,
#   3. pk_audit == mandated_pk_audit (admin-mandated disclosure key).
#
set -euo pipefail

SDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SDIR/../../.." && pwd)"
PP="$ROOT/circom/PrivacyPool"
NOVA_DIR="$ROOT/../nova-slim"
NOVA="$NOVA_DIR/cli/target/release/nova-slim"
OUT="${OUT:-/tmp/sd_step12_novaslim}"
USERS="${USERS:-4}"
SPENDS="${SPENDS:-$USERS}"
AUDITORS="${AUDITORS:-4}"
AUDITOR_DEPTH="${AUDITOR_DEPTH:-4}"
SEED="${SEED:-42}"

if [ ! -x "$NOVA" ]; then
  echo "nova-slim CLI not found at $NOVA — build it first (see nova-slim README)."
  exit 1
fi

mkdir -p "$OUT"
echo "== Step 12 | NovaSlim e2e (admin-mandated auditor, $USERS users, $AUDITORS auditors, seed $SEED) =="

echo "[1/5] compiling elgamal_viewkey_addr_mandated_nova.circom (BLS12-381)..."
cd "$PP"
circom elgamal_viewkey_addr_mandated_nova.circom --r1cs --wasm --sym --prime bls12381 \
  -o "$OUT" \
  -l ../RangeProof/node_modules/circomlib/circuits \
  -l ./node_modules/circomlib/circuits
cd "$ROOT"

echo "[2/5] generating multi-user scenario with admin-mandated auditors..."
python3 "$PP/gen_mandated_auditor_input.py" \
  --depth 4 --auditor-depth "$AUDITOR_DEPTH" \
  --users "$USERS" --spends "$SPENDS" --auditors "$AUDITORS" --seed "$SEED" --out "$OUT"

echo "[3/5] building per-user Nova step witnesses..."
python3 "$PP/gen_mandated_auditor_nova_steps.py" "$OUT/scenario.json" "$OUT/steps"

echo "[4/5] folding + compressing per user..."
: > "$OUT/timings.tsv"
for i in $(seq 0 $((SPENDS - 1))); do
  u="user_$(printf "%03d" $i)"
  usteps="$OUT/steps/$u"

  snarkjs wtns calculate \
    "$OUT/elgamal_viewkey_addr_mandated_nova_js/elgamal_viewkey_addr_mandated_nova.wasm" \
    "$usteps/input_0000.json" "$usteps/step_0000.wtns"

  expected="$(python3 - "$OUT/steps/expected_state_out.json" "$u" <<'PY'
import json, sys
print(json.load(open(sys.argv[1]))[sys.argv[2]])
PY
  )"
  snarkjs wtns export json "$usteps/step_0000.wtns" "$usteps/witness.json" >/dev/null
  actual="$(python3 - "$usteps/witness.json" <<'PY'
import json, sys
w = json.load(open(sys.argv[1]))
# snarkjs witness: [1, public outputs..., public inputs..., private...]
# main {public [state_in]} -> [1, state_out, state_in, ...]
print(w[1])
PY
  )"
  if [ "$expected" != "$actual" ]; then
    echo "error: $u state_out mismatch (expected $expected, actual $actual)"
    exit 2
  fi
  rm -f "$usteps/witness.json"

  t0=$(date +%s.%N)
  "$NOVA" fold --curve bls12-381 \
    --circuit "$OUT/elgamal_viewkey_addr_mandated_nova.r1cs" \
    --steps "$usteps" --out "$OUT/${u}.ivc.cbor" 2>/dev/null
  t1=$(date +%s.%N)
  t2=$(date +%s.%N)
  "$NOVA" compress --slim --curve bls12-381 \
    --circuit "$OUT/elgamal_viewkey_addr_mandated_nova.r1cs" \
    --steps "$usteps" --out "$OUT/${u}_slim.proof.cbor" 2>/dev/null
  t3=$(date +%s.%N)
  fold_t=$(awk -v a="$t0" -v b="$t1" 'BEGIN {printf "%.3f", b-a}')
  comp_t=$(awk -v a="$t2" -v b="$t3" 'BEGIN {printf "%.3f", b-a}')
  echo "$u fold $fold_t 0" >> "$OUT/timings.tsv"
  echo "$u compress $comp_t 0" >> "$OUT/timings.tsv"
done

echo "[5/5] verifying per user..."
for i in $(seq 0 $((SPENDS - 1))); do
  u="user_$(printf "%03d" $i)"
  t0=$(date +%s.%N)
  "$NOVA" verify --curve bls12-381 \
    --ivc "$OUT/${u}.ivc.cbor" --slim-proof "$OUT/${u}_slim.proof.cbor"
  t1=$(date +%s.%N)
  verify_t=$(awk -v a="$t0" -v b="$t1" 'BEGIN {printf "%.3f", b-a}')
  echo "$u verify $verify_t 0" >> "$OUT/timings.tsv"
done

echo
echo "mandated-auditor reveal checks..."
python3 - "$OUT/auditor_meta.json" <<'PY'
import json, sys
meta = json.load(open(sys.argv[1]))
print(f"auditor_root = {meta['auditor_root']}")
print(f"active auditors = {len(meta['auditor_set'])}")
print(f"admin policy = {meta['admin_policy']}")
print("")
for s in meta["spends"]:
    print(f"  {s['user']}: mandated_auditor_idx={s['auditor_index']} amount={s['amount']} addr=0x{int(s['recipient_addr']):x}")
PY

echo
echo "== result: ALL $SPENDS USERS VERIFIED =="
echo "  Admin mandated the disclosure auditor; NovaSlim proof binds mandated_pk_audit in state_out."
echo "  Per-user slim proof size: $(stat -c%s "$OUT/user_000_slim.proof.cbor") bytes"
awk '{printf "  %-12s %-8s %9.3f\n", $1, $2, $3}' "$OUT/timings.tsv"
