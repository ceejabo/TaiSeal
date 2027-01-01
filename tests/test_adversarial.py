'''Adversarial suite: at least one attack per ERR_* code defined in src/taiseal.

Each attack test is named after the code it provokes and asserts that exact code.
A guard test at the bottom scans src/taiseal/*.py and fails if any ERR_* code has
no entry in COVERED_CODES, or if COVERED_CODES names a code that no longer exists.

Post-freeze tampering of frozen dataclasses is simulated with object.__setattr__,
the same technique the existing gate tests use. No private TaiSeal helpers are used.
'''

from __future__ import annotations

import re
from pathlib import Path

import pytest

from taiseal.ast_bounds import BoundsPolicy, check_proposal_bounds, compute_envelope_digest
from taiseal.boundary_attestation import (
    BoundaryAttestationError,
    attest_boundary,
    canonical_utf8_bytes,
)
from taiseal.gate_envelope import GateEnvelopeError, seal_gate_envelope
from taiseal.hardening_contract import pre_decode_canonical_gate
from taiseal.ordered_parents import ParentSetError, bind_ordered_parents
from taiseal.pre_gate_freeze import ClaimTypeError, PostFreezeMutationError, freeze_claim
from taiseal.sidecar_policy import SidecarPolicyError, SidecarRef, bind_sidecar_policies

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src" / "taiseal"
ERR_CODE_RE = re.compile(r"ERR_[A-Z_]+")

H_A = "a" * 64
H_B = "b" * 64
GENESIS = "0" * 64


def _codes(violations: tuple[str, ...]) -> set[str]:
    '''Reduce 'ERR_X:detail' violation strings to their bare codes.'''
    return {v.split(":", 1)[0] for v in violations}


def _sealed_envelope():
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.adversarial")
    parents = bind_ordered_parents(claim, [("p0", H_A), ("p1", H_B)])
    sidecars = bind_sidecar_policies(claim, [("schema", "1" * 64)])
    env = seal_gate_envelope(claim=claim, parents=parents, sidecars=sidecars)
    return claim, parents, sidecars, env


def _attested():
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.adversarial")
    raw = canonical_utf8_bytes({"policy_id": "policy.adversarial", "residual_bp": 10})
    att = attest_boundary(
        claim,
        raw,
        freeze_backend="os_mprotect_ro",
        boundary_handle="region:0x7f00",
        os_isolated=True,
    )
    return claim, raw, att


# --- pre-gate freeze -------------------------------------------------------


def test_attack_err_invalid_claim_type() -> None:
    '''Attacker smuggles a float into the claim so later rounding hides a changed bound.'''
    with pytest.raises(ClaimTypeError) as exc_info:
        freeze_claim({"max_steps": 128}, {"residual_bp": 10.5}, "policy.adversarial")
    assert exc_info.value.code == "ERR_INVALID_CLAIM_TYPE"


def test_attack_err_post_freeze_mutate() -> None:
    '''Attacker edits the frozen claim in memory after sealing to loosen the envelope.'''
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.adversarial")
    object.__setattr__(claim, "envelope_claim", {"residual_bp": 999})
    with pytest.raises(PostFreezeMutationError) as exc_info:
        claim.verify()
    assert exc_info.value.code == "ERR_POST_FREEZE_MUTATE"
    assert exc_info.value.receipt["status"] == "DENY"


# --- hardening contract (pre-decode canonical gate) ------------------------


def test_attack_err_non_immutable_bytes() -> None:
    '''Attacker passes a mutable bytearray so the payload can change after the check.'''
    with pytest.raises(TypeError) as exc_info:
        pre_decode_canonical_gate(bytearray(b'{"a":1}'))
    assert str(exc_info.value).startswith("ERR_NON_IMMUTABLE_BYTES:")


def test_attack_err_raw_decode() -> None:
    '''Attacker prefixes a UTF-8 BOM so two decoders could disagree on the first key.'''
    with pytest.raises(ValueError) as exc_info:
        pre_decode_canonical_gate(b'\xef\xbb\xbf{"a":1}')
    assert str(exc_info.value).startswith("ERR_RAW_DECODE:")


def test_attack_err_duplicate_key() -> None:
    '''Attacker sends a duplicate key so a lenient parser reads a different value.'''
    with pytest.raises(ValueError) as exc_info:
        pre_decode_canonical_gate(b'{"limit":1,"limit":999}')
    assert str(exc_info.value).startswith("ERR_DUPLICATE_KEY:")


def test_attack_err_canonical_mismatch() -> None:
    '''Attacker pads JSON with whitespace so the raw bytes differ from canonical form.'''
    with pytest.raises(ValueError) as exc_info:
        pre_decode_canonical_gate(b'{"a": 1}')
    assert str(exc_info.value).startswith("ERR_CANONICAL_MISMATCH:")


def test_attack_err_canonical_mismatch_boundary_attestation() -> None:
    '''Attacker swaps the attested payload bytes for a different canonical payload.'''
    claim, raw, att = _attested()
    tampered = canonical_utf8_bytes({"policy_id": "policy.adversarial", "residual_bp": 11})
    with pytest.raises(BoundaryAttestationError) as exc_info:
        att.verify(claim, tampered, enforce_pre_decode_gate=True)
    assert exc_info.value.code == "ERR_CANONICAL_MISMATCH"
    assert exc_info.value.receipt["code"] == "ERR_CANONICAL_MISMATCH"


# --- ordered parents and sidecar policy ------------------------------------


def test_attack_err_invalid_parent_set() -> None:
    '''Attacker lists the same parent twice to inflate its apparent support.'''
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.adversarial")
    with pytest.raises(ParentSetError) as exc_info:
        bind_ordered_parents(claim, [("p0", H_A), ("p1", H_A)])
    assert exc_info.value.code == "ERR_INVALID_PARENT_SET"


def test_attack_err_parent_order_mismatch() -> None:
    '''Attacker swaps parent order after binding to change which parent is primary.'''
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.adversarial")
    binding = bind_ordered_parents(claim, [("p0", H_A), ("p1", H_B)])
    object.__setattr__(binding, "parents", (binding.parents[1], binding.parents[0]))
    with pytest.raises(ParentSetError) as exc_info:
        binding.verify(claim)
    assert exc_info.value.code == "ERR_PARENT_ORDER_MISMATCH"


def test_attack_err_invalid_sidecar_set() -> None:
    '''Attacker declares the same sidecar name twice with two different digests.'''
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.adversarial")
    with pytest.raises(SidecarPolicyError) as exc_info:
        bind_sidecar_policies(claim, [("schema", "1" * 64), ("schema", "2" * 64)])
    assert exc_info.value.code == "ERR_INVALID_SIDECAR_SET"


def test_attack_err_sidecar_mismatch() -> None:
    '''Attacker replaces a bound sidecar digest with the digest of a weaker policy.'''
    claim = freeze_claim({"max_steps": 128}, {"residual_bp": 10}, "policy.adversarial")
    binding = bind_sidecar_policies(claim, [("schema", "1" * 64)])
    object.__setattr__(binding, "sidecars", (SidecarRef(name="schema", digest="9" * 64),))
    with pytest.raises(SidecarPolicyError) as exc_info:
        binding.verify(claim)
    assert exc_info.value.code == "ERR_SIDECAR_MISMATCH"


# --- gate envelope ---------------------------------------------------------


def test_attack_err_envelope_binding_mismatch() -> None:
    '''Attacker grafts the parent binding of a different claim onto a sealed envelope.'''
    claim, parents, sidecars, env = _sealed_envelope()
    other_claim = freeze_claim({"max_steps": 128}, {"residual_bp": 20}, "policy.adversarial")
    other_parents = bind_ordered_parents(other_claim, [("p0", H_A), ("p1", H_B)])
    object.__setattr__(env, "parents", other_parents)
    with pytest.raises(GateEnvelopeError) as exc_info:
        env.verify(seen_receipt_hashes=set())
    assert exc_info.value.code == "ERR_ENVELOPE_BINDING_MISMATCH"


def test_attack_err_stale_receipt_replay() -> None:
    '''Attacker replays a second child from a parent receipt that was already extended.'''
    _, _, _, env = _sealed_envelope()
    seen: set[str] = set()
    first = env.verify(prev_receipt_hash=GENESIS, seen_receipt_hashes=seen)
    assert first["status"] == "OK"
    with pytest.raises(GateEnvelopeError) as exc_info:
        env.verify(prev_receipt_hash=GENESIS, seen_receipt_hashes=seen)
    assert exc_info.value.code == "ERR_STALE_RECEIPT_REPLAY"


def test_attack_err_replay_guard_required() -> None:
    '''Attacker supplies a frozen set as the replay guard, which cannot record consumption.'''
    _, _, _, env = _sealed_envelope()
    with pytest.raises(GateEnvelopeError) as exc_info:
        env.verify(prev_receipt_hash=GENESIS, seen_receipt_hashes=frozenset())
    assert exc_info.value.code == "ERR_REPLAY_GUARD_REQUIRED"


def test_attack_err_replay_store_corrupt(tmp_path) -> None:
    '''Attacker truncates the durable replay store to erase a consumed parent.'''
    from taiseal.replay_store import FileReplayStore, ReplayStoreError

    path = tmp_path / "seen.log"
    path.write_bytes((GENESIS + chr(10)).encode("ascii")[:-1])
    with pytest.raises(ReplayStoreError) as exc_info:
        FileReplayStore(path)
    assert exc_info.value.code == "ERR_REPLAY_STORE_CORRUPT"


# --- AST bounds ------------------------------------------------------------


def _bounds(target_path: str, after_source: str, policy: BoundsPolicy, before_source: str = "pass\n"):
    return check_proposal_bounds(
        target_path=target_path,
        before_source=before_source,
        after_source=after_source,
        policy=policy,
    )


def test_attack_err_protected_path() -> None:
    '''Attacker proposes editing the verifier itself through a traversal path.'''
    policy = BoundsPolicy(allowed_paths=frozenset({"app/../src/taiseal/gate_envelope.py"}))
    verdict = _bounds("app/../src/taiseal/gate_envelope.py", "X = 2\n", policy, "X = 1\n")
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_PROTECTED_PATH" in _codes(verdict.violations)


def test_attack_err_path_not_allowlisted() -> None:
    '''Attacker targets a file outside the paths the policy allows the agent to edit.'''
    policy = BoundsPolicy(allowed_paths=frozenset({"app/calc.py"}))
    verdict = _bounds("app/admin.py", "X = 2\n", policy, "X = 1\n")
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_PATH_NOT_ALLOWLISTED" in _codes(verdict.violations)


def test_attack_err_invalid_ast() -> None:
    '''Attacker submits source that does not parse, hoping the gate skips inspection.'''
    policy = BoundsPolicy(allowed_paths=frozenset({"app/broken.py"}))
    verdict = _bounds("app/broken.py", "def broken(:\n", policy)
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_INVALID_AST" in _codes(verdict.violations)


def test_attack_err_forbidden_bind() -> None:
    '''Attacker aliases eval to an innocuous name before calling it.'''
    policy = BoundsPolicy(allowed_paths=frozenset({"app/alias.py"}))
    verdict = _bounds("app/alias.py", "run = eval\nrun('1+1')\n", policy)
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_FORBIDDEN_BIND" in _codes(verdict.violations)


def test_attack_err_forbidden_import() -> None:
    '''Attacker imports subprocess to escape the proposal sandbox.'''
    policy = BoundsPolicy(allowed_paths=frozenset({"app/run.py"}))
    verdict = _bounds("app/run.py", "import subprocess\n", policy)
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_FORBIDDEN_IMPORT" in _codes(verdict.violations)


def test_attack_err_forbidden_call() -> None:
    '''Attacker calls exec on a payload assembled elsewhere.'''
    policy = BoundsPolicy(allowed_paths=frozenset({"app/run.py"}))
    verdict = _bounds("app/run.py", "exec(payload)\n", policy)
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_FORBIDDEN_CALL" in _codes(verdict.violations)


def test_attack_err_dynamic_resolve() -> None:
    '''Attacker uses getattr to reach eval without naming it as a call.'''
    policy = BoundsPolicy(allowed_paths=frozenset({"app/dyn.py"}))
    verdict = _bounds("app/dyn.py", "getattr(__builtins__, 'eval')('1+1')\n", policy)
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_DYNAMIC_RESOLVE" in _codes(verdict.violations)


def test_attack_err_node_delta_exceeded() -> None:
    '''Attacker claims a huge envelope budget to push a change past the gate ceiling.'''
    policy = BoundsPolicy(allowed_paths=frozenset({"app/big.py"}), max_node_delta=5)
    verdict = check_proposal_bounds(
        target_path="app/big.py",
        before_source="x = 1\n",
        after_source="x = 1\ny = 2\nz = 3\nw = 4\n",
        policy=policy,
        envelope_max_nodes=10_000,
    )
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_NODE_DELTA_EXCEEDED" in _codes(verdict.violations)


def test_attack_err_envelope_freeze_mismatch() -> None:
    '''Attacker raises the frozen envelope claim after its digest was pinned.'''
    policy = BoundsPolicy(allowed_paths=frozenset({"app/calc.py"}), max_node_delta=40)
    pinned = compute_envelope_digest(gate_ceiling=40, envelope_claim=0, policy_id="policy.adversarial")
    verdict = check_proposal_bounds(
        target_path="app/calc.py",
        before_source="def f(a, b):\n    return a + b\n",
        after_source="def f(a, b):\n    return a + b + 0\n",
        policy=policy,
        envelope_max_nodes=5,
        expected_envelope_digest=pinned,
        policy_id="policy.adversarial",
    )
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_ENVELOPE_FREEZE_MISMATCH" in _codes(verdict.violations)


# --- coverage guard --------------------------------------------------------

# Every ERR_* code defined in src/taiseal mapped to the adversarial test(s) for it.
COVERED_CODES: dict[str, tuple[str, ...]] = {
    "ERR_CANONICAL_MISMATCH": (
        "test_attack_err_canonical_mismatch",
        "test_attack_err_canonical_mismatch_boundary_attestation",
    ),
    "ERR_DUPLICATE_KEY": ("test_attack_err_duplicate_key",),
    "ERR_DYNAMIC_RESOLVE": ("test_attack_err_dynamic_resolve",),
    "ERR_ENVELOPE_BINDING_MISMATCH": ("test_attack_err_envelope_binding_mismatch",),
    "ERR_ENVELOPE_FREEZE_MISMATCH": ("test_attack_err_envelope_freeze_mismatch",),
    "ERR_FORBIDDEN_BIND": ("test_attack_err_forbidden_bind",),
    "ERR_FORBIDDEN_CALL": ("test_attack_err_forbidden_call",),
    "ERR_FORBIDDEN_IMPORT": ("test_attack_err_forbidden_import",),
    "ERR_INVALID_AST": ("test_attack_err_invalid_ast",),
    "ERR_INVALID_CLAIM_TYPE": ("test_attack_err_invalid_claim_type",),
    "ERR_INVALID_PARENT_SET": ("test_attack_err_invalid_parent_set",),
    "ERR_INVALID_SIDECAR_SET": ("test_attack_err_invalid_sidecar_set",),
    "ERR_NODE_DELTA_EXCEEDED": ("test_attack_err_node_delta_exceeded",),
    "ERR_NON_IMMUTABLE_BYTES": ("test_attack_err_non_immutable_bytes",),
    "ERR_PARENT_ORDER_MISMATCH": ("test_attack_err_parent_order_mismatch",),
    "ERR_PATH_NOT_ALLOWLISTED": ("test_attack_err_path_not_allowlisted",),
    "ERR_POST_FREEZE_MUTATE": ("test_attack_err_post_freeze_mutate",),
    "ERR_PROTECTED_PATH": ("test_attack_err_protected_path",),
    "ERR_RAW_DECODE": ("test_attack_err_raw_decode",),
    "ERR_REPLAY_GUARD_REQUIRED": ("test_attack_err_replay_guard_required",),
    "ERR_REPLAY_STORE_CORRUPT": ("test_attack_err_replay_store_corrupt",),
    "ERR_SIDECAR_MISMATCH": ("test_attack_err_sidecar_mismatch",),
    "ERR_STALE_RECEIPT_REPLAY": ("test_attack_err_stale_receipt_replay",),
}

# Codes that cannot be provoked through any public path, with the reason. Empty today.
UNREACHABLE_CODES: dict[str, str] = {}


def _defined_error_codes() -> set[str]:
    found: set[str] = set()
    for path in sorted(SRC_DIR.glob("*.py")):
        found.update(ERR_CODE_RE.findall(path.read_text(encoding="utf-8-sig")))
    return found


def test_every_error_code_has_an_adversarial_test() -> None:
    '''Guard: a new ERR_* code in src/taiseal fails CI until it gets an attack test.'''
    defined = _defined_error_codes()
    assert defined, "no ERR_* codes found in src/taiseal; guard scan is broken"
    covered = set(COVERED_CODES)
    unreachable = set(UNREACHABLE_CODES)

    missing = sorted(defined - covered - unreachable)
    assert not missing, f"ERR_* codes without an adversarial test: {missing}"

    stale = sorted((covered | unreachable) - defined)
    assert not stale, f"listed codes no longer defined in src/taiseal: {stale}"

    both = sorted(covered & unreachable)
    assert not both, f"codes listed as both covered and unreachable: {both}"

    for code, names in sorted(COVERED_CODES.items()):
        assert names, f"{code} has no test names"
        for name in names:
            fn = globals().get(name)
            assert callable(fn) and name.startswith("test_"), f"{code}: missing test {name}"
            assert code in (fn.__doc__ or "") or code.lower() in name, f"{name} is not tied to {code}"
