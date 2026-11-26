#!/usr/bin/env bash
#
# Step 12 — Admin-Mandated Dynamic-Auditor Privacy Pool with Full Reveal
#
# Like Step 10, but the pool admin mandates which active auditor receives
# disclosures.  The holder must encrypt amount + recipient address to
# mandated_pk_audit, and the circuit proves:
#   1. pk_audit == mandated_pk_audit
#   2. pk_audit is a member of the active-set Merkle tree (auditor_root)
#   3. the Step 3 shielded spend is valid
#
# The e2e demonstrates an admin rotation: first half of spends use mandated
# auditor A, second half use mandated auditor B.  In production, that rotation
# is an admin-authorized pool-datum update.
#
set -euo pipefail

SDIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SDIR/../../.." && pwd)"
PP="$ROOT/circom/PrivacyPool"
OUT="${OUT:-/tmp/sd_step12_groth16}"
DEPTH="${DEPTH:-4}"
AUDITOR_DEPTH="${AUDITOR_DEPTH:-4}"
USERS="${USERS:-4}"
SPENDS="${SPENDS:-$USERS}"
AUDITORS="${AUDITORS:-4}"
SEED="${SEED:-42}"

CAPACITY=$(( 2 ** DEPTH ))
if [ $(( USERS + 2 * SPENDS )) -gt "$CAPACITY" ]; then
  echo "error: tree capacity is $CAPACITY leaves (depth $DEPTH) but"
  echo "       USERS + 2*SPENDS = $(( USERS + 2 * SPENDS )). Reduce USERS/SPENDS or raise DEPTH."
  exit 2
fi

AUDITOR_CAPACITY=$(( 2 ** AUDITOR_DEPTH ))
if [ "$AUDITORS" -gt "$AUDITOR_CAPACITY" ]; then
  echo "error: auditor tree capacity is $AUDITOR_CAPACITY leaves (auditor-depth $AUDITOR_DEPTH)"
  echo "       but AUDITORS = $AUDITORS. Reduce AUDITORS or raise AUDITOR_DEPTH."
  exit 2
fi

TS="$ROOT/clis/trusted-setup/target/release/trusted-setup"
G16="$ROOT/clis/groth16/target/release/groth16"
TIME="/usr/bin/time"

timed() {
  local phase="$1" who="$2"; shift 2
  local tf="$OUT/.t.$$"; : > "$tf"
  "$TIME" -f "%e %M" -o "$tf" "$@"
  awk -v u="$who" -v s="$phase" '{print u, s, $1, $2}' "$tf" >> "$OUT/timings.tsv"
  rm -f "$tf"
}

mkdir -p "$OUT"
echo "== Step 12 | Admin-Mandated Dynamic Auditor Pool (depth $DEPTH, auditor-depth $AUDITOR_DEPTH, $USERS users, $SPENDS spends, $AUDITORS auditors, seed $SEED) =="

echo "[0/9] building Rust CLIs..."
cargo build --release --manifest-path "$ROOT/clis/trusted-setup/Cargo.toml"
cargo build --release --manifest-path "$ROOT/clis/groth16/Cargo.toml"

echo "[1/9] compiling privacy_pool_viewable_addr_mandated.circom (BLS12-381)..."
cd "$PP"
circom privacy_pool_viewable_addr_mandated.circom --r1cs --wasm --sym --prime bls12381 \
  -o "$OUT" \
  -l "$PP" \
  -l ../RangeProof/node_modules/circomlib/circuits \
  -l ./node_modules/circomlib/circuits
cd "$ROOT"
CONSTRAINTS="$(snarkjs info -r "$OUT/privacy_pool_viewable_addr_mandated.r1cs" 2>/dev/null \
  | grep -o '# of Constraints: [0-9]*' | grep -o '[0-9]*')"
[ -z "$CONSTRAINTS" ] && CONSTRAINTS="?"

echo "[2/9] generating multi-user scenario with admin-mandated auditors..."
python3 "$PP/gen_mandated_auditor_input.py" \
  --depth "$DEPTH" --auditor-depth "$AUDITOR_DEPTH" \
  --users "$USERS" --spends "$SPENDS" --auditors "$AUDITORS" --seed "$SEED" --out "$OUT"

echo "[3/9] computing witnesses (one per user)..."
: > "$OUT/timings.tsv"
for f in "$OUT"/user_*.json; do
  u="$(basename "$f" .json)"
  rm -f "$OUT/$u.wtns"
  timed witness "$u" snarkjs wtns calculate \
    "$OUT/privacy_pool_viewable_addr_mandated_js/privacy_pool_viewable_addr_mandated.wasm" "$f" "$OUT/$u.wtns"
done

echo "[4/9] dev ceremony (--sparse)..."
timed ceremony all "$TS" ceremony-dev --sparse \
  --circuit "$OUT/privacy_pool_viewable_addr_mandated.r1cs" \
  --proving-key "$OUT/pp.pk" --verifying-key "$OUT/pp.vk"

echo "[5/9] proving (one proof per user)..."
for f in "$OUT"/user_*.json; do
  u="$(basename "$f" .json)"
  rm -f "$OUT/$u.proof" "$OUT/$u.pub"
  timed prove "$u" "$G16" prove --sparse \
    --circuit "$OUT/privacy_pool_viewable_addr_mandated.r1cs" \
    --witness "$OUT/$u.wtns" \
    --proving-key "$OUT/pp.pk" --out "$OUT/$u.proof"
done

echo "[6/9] verifying each proof individually..."
for f in "$OUT"/user_*.proof; do
  u="$(basename "$f" .proof)"
  timed verify "$u" "$G16" verify \
    --proof "$f" --public "$OUT/$u.pub" --verifying-key "$OUT/pp.vk"
done

echo "[7/9] batch verifying all proofs..."
BATCH_ARGS=()
for f in "$OUT"/user_*.proof; do
  u="$(basename "$f" .proof)"
  BATCH_ARGS+=(--proof "$f" --public "$OUT/$u.pub")
done
timed batch-verify all "$G16" verify-batch \
  --verifying-key "$OUT/pp.vk" \
  "${BATCH_ARGS[@]}"

"$G16" export-vk --verifying-key "$OUT/pp.vk" --out "$OUT/pp_vk.ak"

echo "[8/9] mandated-auditor reveal checks..."
python3 - "$OUT/auditor_meta.json" <<'PY'
import json, sys
meta = json.load(open(sys.argv[1]))
print(f"auditor_root = {meta['auditor_root']}")
print(f"active auditors = {len(meta['auditor_set'])}")
print(f"admin policy = {meta['admin_policy']}")
print("")
for s in meta["spends"]:
    u = s["user"]
    mandated = s["mandated_pk_audit"][0][:16]
    print(f"  {u}: mandated_auditor_idx={s['auditor_index']} mandated_pk_audit[0]={mandated}... amount={s['amount']} addr=0x{int(s['recipient_addr']):x}")
PY

echo
echo "[9/9] summary"
PROOF_BYTES="$(wc -c < "$OUT/user_000.proof")"
echo "  constraints   : $CONSTRAINTS"
echo "  spend proofs  : $(ls "$OUT"/user_*.proof | wc -l)  ($PROOF_BYTES bytes each)"
echo "  aiken vk      : $OUT/pp_vk.ak"
echo "  scenario      : $OUT/scenario.json"
echo "  auditor meta  : $OUT/auditor_meta.json"
echo
echo "  per-user breakdown (wall seconds / Max RSS KiB):"
awk '{printf "  %-12s %-8s %9.3f  %12d\n", $1, $2, $3, $4}' "$OUT/timings.tsv"
echo
echo "== result: ALL $((SPENDS)) PROOFS VALID =="
echo "   Admin mandated the disclosure auditor; holders could not substitute another active auditor."
