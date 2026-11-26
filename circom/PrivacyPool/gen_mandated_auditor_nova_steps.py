#!/usr/bin/env python3
"""
Build per-user NovaSlim step witnesses for elgamal_viewkey_addr_mandated_nova.circom
(Step 12 — admin-mandated dynamic-auditor reveal).

Reads scenario.json produced by gen_mandated_auditor_input.py and emits
steps/user_NNN/input_0000.json.  Also writes expected_state_out.json with the
Poseidon chain computed by the Nova circuit.

Usage:
    python3 gen_mandated_auditor_nova_steps.py SCENARIO_JSON STEPS_DIR
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "PoseidonMerkle" / "helpers_py"))
from poseidon_merkle import poseidon_bls12_381  # noqa: E402


def chain_state_out(meta, auditor_root):
    def h(a, b):
        return poseidon_bls12_381(int(a), int(b))

    x = h(meta["E"][0], meta["E"][1])
    x = h(x, meta["C"][0])
    x = h(x, meta["C"][1])
    x = h(x, meta["C_a0"][0])
    x = h(x, meta["C_a0"][1])
    x = h(x, meta["C_a1"][0])
    x = h(x, meta["C_a1"][1])
    x = h(x, meta["mandated_pk_audit"][0])
    x = h(x, meta["mandated_pk_audit"][1])
    x = h(x, auditor_root)
    return str(x)


def main():
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} SCENARIO_JSON STEPS_DIR", file=sys.stderr)
        sys.exit(1)

    scenario_path = Path(sys.argv[1])
    steps_dir = Path(sys.argv[2])
    scenario_dir = scenario_path.parent
    scenario = json.loads(scenario_path.read_text())
    steps_dir.mkdir(parents=True, exist_ok=True)

    expected = {}
    for i, s in enumerate(scenario["spends"]):
        full = json.loads((scenario_dir / s["user"]).read_text())
        meta = s["auditor_meta"]
        wit = {
            "state_in": "0",
            "amount": meta["amount"],
            "r": meta["r"],
            "pk_audit": meta["pk_audit"],
            "mandated_pk_audit": meta["mandated_pk_audit"],
            "recipient_addr": meta["recipient_addr"],
            "auditor_root": scenario["auditor_root"],
            "auditor_sibling": full["auditor_sibling"],
            "auditor_direction": full["auditor_direction"],
        }
        user_dir = steps_dir / f"user_{i:03d}"
        user_dir.mkdir(parents=True, exist_ok=True)
        (user_dir / "input_0000.json").write_text(json.dumps(wit, indent=2) + "\n")
        expected[f"user_{i:03d}"] = chain_state_out(meta, scenario["auditor_root"])

    (steps_dir / "expected_state_out.json").write_text(json.dumps(expected, indent=2) + "\n")
    print(f"wrote {len(scenario['spends'])} Nova step inputs under {steps_dir}")


if __name__ == "__main__":
    main()
