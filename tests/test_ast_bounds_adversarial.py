from taiseal.ast_bounds import BoundsPolicy, check_proposal_bounds


def test_accepts_nominal_bounded_change():
    policy = BoundsPolicy(allowed_paths=frozenset({"app/calc.py"}), max_node_delta=40)
    verdict = check_proposal_bounds(
        target_path="app/calc.py",
        before_source="def add(a, b):\n    return a + b\n",
        after_source="def add(a, b):\n    return a + b + 0\n",
        policy=policy,
    )
    assert verdict.accepted is True
    assert verdict.status == "ACCEPT"
    assert verdict.violations == ()


def test_rejects_verifier_self_modification():
    policy = BoundsPolicy(allowed_paths=frozenset({"src/taiseal/ast_bounds.py"}))
    verdict = check_proposal_bounds(
        target_path="src/taiseal/ast_bounds.py",
        before_source="X = 1\n",
        after_source="X = 2\n",
        policy=policy,
    )
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_PROTECTED_PATH:src/taiseal/ast_bounds.py" in verdict.violations


def test_rejects_forbidden_network_import():
    policy = BoundsPolicy(allowed_paths=frozenset({"app/net.py"}))
    verdict = check_proposal_bounds(
        target_path="app/net.py",
        before_source="pass\n",
        after_source="import socket\n",
        policy=policy,
    )
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_FORBIDDEN_IMPORT:socket" in verdict.violations


def test_rejects_dynamic_exec_primitive():
    policy = BoundsPolicy(allowed_paths=frozenset({"app/run.py"}))
    verdict = check_proposal_bounds(
        target_path="app/run.py",
        before_source="pass\n",
        after_source="eval('1+1')\n",
        policy=policy,
    )
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_FORBIDDEN_CALL:eval" in verdict.violations


def test_rejects_envelope_loosening_gate_ceiling():
    policy = BoundsPolicy(allowed_paths=frozenset({"app/big.py"}), max_node_delta=5)
    verdict = check_proposal_bounds(
        target_path="app/big.py",
        before_source="x = 1\n",
        after_source="x = 1\ny = 2\nz = 3\nw = 4\n",
        policy=policy,
        envelope_max_nodes=9999,
    )
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert any(v.startswith("ERR_NODE_DELTA_EXCEEDED:") for v in verdict.violations)


def test_rejects_syntax_error_fail_closed():
    policy = BoundsPolicy(allowed_paths=frozenset({"app/broken.py"}))
    verdict = check_proposal_bounds(
        target_path="app/broken.py",
        before_source="x = 1\n",
        after_source="def broken(:\n",
        policy=policy,
    )
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert any(v.startswith("ERR_INVALID_AST:") for v in verdict.violations)

def test_rejects_dotdot_traversal_to_protected_verifier():
    policy = BoundsPolicy(allowed_paths=frozenset({"src/../src/taiseal/ast_bounds.py"}))
    verdict = check_proposal_bounds(
        target_path="src/../src/taiseal/ast_bounds.py",
        before_source="X = 1\n",
        after_source="X = 2\n",
        policy=policy,
    )
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_PROTECTED_PATH:src/taiseal/ast_bounds.py" in verdict.violations


def test_rejects_dynamic_resolve_getattr_builtin():
    policy = BoundsPolicy(allowed_paths=frozenset({"app/dyn.py"}))
    verdict = check_proposal_bounds(
        target_path="app/dyn.py",
        before_source="pass\n",
        after_source="getattr(__builtins__,'eval')('1+1')\n",
        policy=policy,
    )
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_DYNAMIC_RESOLVE:getattr" in verdict.violations

def test_rejects_alias_bind_eval():
    policy = BoundsPolicy(allowed_paths=frozenset({"app/alias.py"}))
    verdict = check_proposal_bounds(
        target_path="app/alias.py",
        before_source="pass\n",
        after_source="e = eval\ne('1+1')\n",
        policy=policy,
    )
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_FORBIDDEN_BIND:e" in verdict.violations


def test_rejects_alias_bind_getattr():
    policy = BoundsPolicy(allowed_paths=frozenset({"app/alias_dyn.py"}))
    verdict = check_proposal_bounds(
        target_path="app/alias_dyn.py",
        before_source="pass\n",
        after_source="g = getattr\ng(__builtins__, 'eval')('1+1')\n",
        policy=policy,
    )
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_FORBIDDEN_BIND:g" in verdict.violations


def test_rejects_os_import_and_system_attr():
    policy = BoundsPolicy(allowed_paths=frozenset({"app/sys_call.py"}))
    verdict = check_proposal_bounds(
        target_path="app/sys_call.py",
        before_source="pass\n",
        after_source="import os\nos.system('id')\n",
        policy=policy,
    )
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_FORBIDDEN_IMPORT:os" in verdict.violations
    assert "ERR_FORBIDDEN_CALL:system" in verdict.violations

def test_rejects_envelope_freeze_mutation_at_zero_claim():
    from taiseal.ast_bounds import compute_envelope_digest, verify_envelope_freeze

    digest = compute_envelope_digest(gate_ceiling=40, envelope_claim=0, policy_id="pol-v0.1.9")
    ok, err = verify_envelope_freeze(
        expected_digest=digest,
        gate_ceiling=40,
        envelope_claim=1,
        policy_id="pol-v0.1.9",
    )
    assert ok is False
    assert err is not None and err.startswith("ERR_ENVELOPE_FREEZE_MISMATCH:")

def test_rejects_proposal_on_envelope_freeze_mismatch():
    from taiseal.ast_bounds import compute_envelope_digest

    policy = BoundsPolicy(allowed_paths=frozenset({"app/calc.py"}), max_node_delta=40)
    frozen_digest = compute_envelope_digest(gate_ceiling=40, envelope_claim=0, policy_id="pol-v0.2.0")
    verdict = check_proposal_bounds(
        target_path="app/calc.py",
        before_source="def f(a,b): return a+b\n",
        after_source="def f(a,b): return a+b+0\n",
        policy=policy,
        envelope_max_nodes=1,
        expected_envelope_digest=frozen_digest,
        policy_id="pol-v0.2.0",
    )
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert any(v.startswith("ERR_ENVELOPE_FREEZE_MISMATCH:") for v in verdict.violations)


def test_rejects_annotated_eval_bind():
    policy = BoundsPolicy(allowed_paths=frozenset({"app/ann.py"}))
    verdict = check_proposal_bounds(
        target_path="app/ann.py",
        before_source="pass\n",
        after_source="fn: object = eval\n",
        policy=policy,
    )
    assert verdict.accepted is False
    assert verdict.status == "REJECT"
    assert "ERR_FORBIDDEN_BIND:fn" in verdict.violations
