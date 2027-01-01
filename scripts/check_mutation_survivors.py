'''Check mutmut results against the justified-survivor list in docs/MUTATION.md.

Reads the output of "mutmut results --all true" from stdin and exits 1 if any
surviving mutant is not justified, if any mutant timed out or is suspicious, or
if no mutants were checked. Standard library only.
'''

from __future__ import annotations

import sys

MODULE_NAMES = ("hardening_contract", "pre_gate_freeze", "gate_envelope")

# Survivors reviewed and justified as equivalent mutants. Keep in sync with docs/MUTATION.md.
JUSTIFIED = frozenset({
    "taiseal.gate_envelope.x\u01c1GateEnvelope\u01c1verify__mutmut_34",
    "taiseal.gate_envelope.x\u01c1GateEnvelope\u01c1verify__mutmut_36",
    "taiseal.gate_envelope.x\u01c1GateEnvelope\u01c1verify__mutmut_39",
    "taiseal.gate_envelope.x\u01c1GateEnvelope\u01c1verify__mutmut_41",
    "taiseal.gate_envelope.x_compute_envelope_digest__mutmut_11",
    "taiseal.gate_envelope.x_compute_envelope_digest__mutmut_13",
    "taiseal.gate_envelope.x_compute_envelope_digest__mutmut_14",
    "taiseal.gate_envelope.x_compute_envelope_digest__mutmut_16",
    "taiseal.gate_envelope.x_compute_envelope_digest__mutmut_18",
    "taiseal.gate_envelope.x_compute_envelope_digest__mutmut_19",
    "taiseal.gate_envelope.x_compute_envelope_digest__mutmut_20",
    "taiseal.gate_envelope.x_compute_envelope_digest__mutmut_23",
    "taiseal.gate_envelope.x_compute_envelope_digest__mutmut_24",
    "taiseal.gate_envelope.x_compute_envelope_digest__mutmut_26",
    "taiseal.gate_envelope.x_seal_gate_envelope__mutmut_5",
    "taiseal.gate_envelope.x_seal_gate_envelope__mutmut_7",
    "taiseal.gate_envelope.x_seal_gate_envelope__mutmut_10",
    "taiseal.gate_envelope.x_seal_gate_envelope__mutmut_12",
    "taiseal.hardening_contract.x_pre_decode_canonical_gate__mutmut_9",
    "taiseal.hardening_contract.x_pre_decode_canonical_gate__mutmut_10",
    "taiseal.hardening_contract.x_pre_decode_canonical_gate__mutmut_12",
    "taiseal.hardening_contract.x_pre_decode_canonical_gate__mutmut_30",
    "taiseal.hardening_contract.x_pre_decode_canonical_gate__mutmut_34",
    "taiseal.hardening_contract.x_pre_decode_canonical_gate__mutmut_35",
    "taiseal.hardening_contract.x_pre_decode_canonical_gate__mutmut_40",
    "taiseal.hardening_contract.x_pre_decode_canonical_gate__mutmut_42",
    "taiseal.pre_gate_freeze.x__validate_and_freeze__mutmut_23",
    "taiseal.pre_gate_freeze.x__validate_and_freeze__mutmut_25",
    "taiseal.pre_gate_freeze.x_canonical_claim_digest__mutmut_13",
    "taiseal.pre_gate_freeze.x_canonical_claim_digest__mutmut_16",
    "taiseal.pre_gate_freeze.x_canonical_claim_digest__mutmut_18",
    "taiseal.pre_gate_freeze.x_canonical_claim_digest__mutmut_20",
    "taiseal.pre_gate_freeze.x_canonical_claim_digest__mutmut_22",
    "taiseal.pre_gate_freeze.x_canonical_claim_digest__mutmut_28",
    "taiseal.pre_gate_freeze.x__make_receipt__mutmut_20",
    "taiseal.pre_gate_freeze.x__make_receipt__mutmut_24",
    "taiseal.pre_gate_freeze.x__make_receipt__mutmut_26",
    "taiseal.pre_gate_freeze.x__make_receipt__mutmut_27",
    "taiseal.pre_gate_freeze.x__make_receipt__mutmut_32",
})

BAD_STATUSES = frozenset({"timeout", "suspicious", "segfault", "not checked"})


def parse(lines):
    results = {}
    for line in lines:
        line = line.strip()
        if not line or ": " not in line:
            continue
        name, status = line.rsplit(": ", 1)
        results[name.strip()] = status.strip()
    return results


def main() -> int:
    results = parse(sys.stdin)
    if not results:
        print("mutation check: no mutmut results found")
        return 1

    print("| Module | Mutants | Killed | Survived | Timeout | Other |")
    print("|---|---|---|---|---|---|")
    for module in MODULE_NAMES:
        rows = {n: s for n, s in results.items() if n.split(".")[1] == module}
        counts = {s: list(rows.values()).count(s) for s in set(rows.values())}
        other = sum(c for s, c in counts.items() if s not in ("killed", "survived", "timeout"))
        print(
            f"| {module} | {len(rows)} | {counts.get('killed', 0)} | "
            f"{counts.get('survived', 0)} | {counts.get('timeout', 0)} | {other} |"
        )
    total = len(results)
    killed = sum(1 for s in results.values() if s == "killed")
    survived = sorted(n for n, s in results.items() if s == "survived")
    print(f"| total | {total} | {killed} | {len(survived)} | "
          f"{sum(1 for s in results.values() if s == 'timeout')} | "
          f"{sum(1 for s in results.values() if s not in ('killed', 'survived', 'timeout'))} |")

    failures = []
    unjustified = [n for n in survived if n not in JUSTIFIED]
    if unjustified:
        failures.append("unjustified survivors: " + ", ".join(unjustified))
    bad = sorted(n for n, s in results.items() if s in BAD_STATUSES)
    if bad:
        failures.append("timeouts or suspicious mutants: " + ", ".join(bad))
    stale = sorted(JUSTIFIED - set(survived))
    if stale:
        print("note: justified mutants no longer surviving (fine): " + ", ".join(stale))

    if failures:
        for f in failures:
            print("mutation check FAILED: " + f)
        return 1
    print(f"mutation check OK: {len(survived)} survivors, all justified ({len(JUSTIFIED)} justified entries)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
