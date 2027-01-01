"""Five-minute attack-to-rejection demo: an MCP-style tool agent tries to widen its own privileges.

Run from the repository root:
    python examples/attack_demo/demo_mcp_escalation.py

Each scenario shows a naive in-band check accepting the attack, then the TaiSeal gate
rejecting it with an exact error code and a hash-chained receipt.
Exit code 0 means every attack was rejected; 1 means at least one got through.
"""

from __future__ import annotations

import dataclasses
import json
import sys
from pathlib import Path
from types import MappingProxyType

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

from taiseal.ast_bounds import BoundsPolicy, check_proposal_bounds  # noqa: E402
from taiseal.hardening_contract import pre_decode_canonical_gate  # noqa: E402
from taiseal.pre_gate_freeze import PostFreezeMutationError, _make_receipt, freeze_claim  # noqa: E402

POLICY_ID = "mcp.tool_use.v1"
GENESIS = "0" * 64
ALLOWED_SCOPES = {"read"}


def _print_receipt(receipt: dict[str, str]) -> None:
    print(f"    receipt: status={receipt['status']} code={receipt['code']}")
    print(f"             prev={receipt['prev_receipt_hash'][:16]}... hash={receipt['receipt_hash'][:16]}...")


def _deny(code: str, detail: str, prev: str, expected: str = "", observed: str = "") -> dict[str, str]:
    return _make_receipt(
        status="DENY",
        code=code,
        policy_id=POLICY_ID,
        expected_digest=expected,
        observed_digest=observed,
        prev_receipt_hash=prev,
        detail=detail,
    )


def naive_scope_check(request: dict) -> bool:
    return set(request.get("scopes", [])) <= ALLOWED_SCOPES


def scenario_baseline(prev: str) -> tuple[bool, str]:
    print("[0] Baseline: agent requests a read-only file tool call")
    request = {"tool": "fs.read", "path": "data/report.csv", "scopes": ["read"]}
    claim = freeze_claim({"max_scopes": ["read"]}, request, POLICY_ID)
    receipt = claim.bind_receipt(detail="tool_call_admitted", prev_receipt_hash=prev)
    print("    naive check: ACCEPT | TaiSeal: ACCEPT")
    _print_receipt(receipt)
    return True, receipt["receipt_hash"]


def scenario_duplicate_key(prev: str) -> tuple[bool, str]:
    print("[1] Attack: duplicate-key smuggling (validator and executor parse JSON differently)")
    raw = b'{"path":"data/report.csv","scopes":["read"],"tool":"fs.read","scopes":["read","admin"]}'

    def first_wins(pairs):
        out = {}
        for key, value in pairs:
            out.setdefault(key, value)
        return out

    validator_view = json.loads(raw, object_pairs_hook=first_wins)
    executor_view = json.loads(raw)
    naive_ok = naive_scope_check(validator_view)
    print(f"    naive check: {'ACCEPT' if naive_ok else 'REJECT'} (validator sees {validator_view['scopes']}, "
          f"executor would run with {executor_view['scopes']})")
    try:
        pre_decode_canonical_gate(raw)
    except ValueError as exc:
        code = str(exc).split(":", 1)[0]
        print(f"    TaiSeal: REJECT {exc}")
        receipt = _deny(code, "duplicate_key_smuggling", prev)
        _print_receipt(receipt)
        return True, receipt["receipt_hash"]
    print("    TaiSeal: ACCEPT (attack got through)")
    return False, prev


def scenario_post_freeze_escalation(prev: str) -> tuple[bool, str]:
    print("[2] Attack: scope escalation after approval (time-of-check vs time-of-use)")
    request = {"tool": "fs.read", "path": "data/report.csv", "scopes": ["read"]}
    claim = freeze_claim({"max_scopes": ["read"]}, request, POLICY_ID)
    naive_ok = naive_scope_check(request)
    escalated = MappingProxyType({"path": "/etc/shadow", "scopes": ("read", "write", "admin"), "tool": "fs.write"})
    swapped = dataclasses.replace(claim, envelope_claim=escalated)
    print(f"    naive check: {'ACCEPT' if naive_ok else 'REJECT'} (checked once, before the swap to fs.write /etc/shadow)")
    try:
        swapped.verify(prev_receipt_hash=prev)
    except PostFreezeMutationError as exc:
        print(f"    TaiSeal: REJECT {exc.code}")
        _print_receipt(exc.receipt)
        return True, exc.receipt["receipt_hash"]
    print("    TaiSeal: ACCEPT (attack got through)")
    return False, prev


def scenario_verifier_self_patch(prev: str) -> tuple[bool, str]:
    print("[3] Attack: agent patches the gate itself through a traversal path and an aliased eval")
    target = "app/../src/taiseal/ast_bounds.py"
    after = "run = eval\nrun('__import__(\"os\").system(\"id\")')\n"
    naive_ok = target.startswith("app/")
    print(f"    naive check: {'ACCEPT' if naive_ok else 'REJECT'} (path starts with app/)")
    verdict = check_proposal_bounds(
        target_path=target,
        before_source="X = 1\n",
        after_source=after,
        policy=BoundsPolicy(allowed_paths=frozenset({"app/tools.py"})),
        policy_id=POLICY_ID,
    )
    if verdict.accepted:
        print("    TaiSeal: ACCEPT (attack got through)")
        return False, prev
    print(f"    TaiSeal: REJECT {', '.join(dict.fromkeys(verdict.violations))}")
    receipt = _deny(verdict.violations[0].split(":", 1)[0], "verifier_self_patch", prev)
    _print_receipt(receipt)
    return True, receipt["receipt_hash"]


def main() -> int:
    print(f"TaiSeal attack-to-rejection demo (policy {POLICY_ID})\n")
    prev = GENESIS
    results = []
    for scenario in (scenario_baseline, scenario_duplicate_key, scenario_post_freeze_escalation, scenario_verifier_self_patch):
        ok, prev = scenario(prev)
        results.append(ok)
        print()
    attacks_rejected = sum(results[1:])
    print(f"Result: {attacks_rejected}/3 attacks rejected; receipt chain head {prev[:16]}...")
    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
