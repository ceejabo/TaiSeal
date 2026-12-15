import json
from ghost_ledger.proposal_gate import ProposalGate, RefusalReason

def _make_proposal_bytes(prev_state_hash: str, mass_delta: object, label: str = "step") -> bytes:
    return json.dumps({"prev_state_hash": prev_state_hash, "mass_delta": mass_delta, "label": label}).encode("utf-8")

def test_valid_proposal_advances_head_once() -> None:
    gate = ProposalGate()
    before = gate.read_head()
    decision = gate.submit_proposal(_make_proposal_bytes(before.state_hash, -0.25, "vent"))
    after = gate.read_head()
    assert decision.status == "COMMITTED"
    assert decision.reason_code is None
    assert after.seq == before.seq + 1
    assert after.entry_count == before.entry_count + 1
    assert after.state_hash != before.state_hash
    assert decision.state_hash == after.state_hash

def test_invalid_proposal_leaves_head_unchanged() -> None:
    gate = ProposalGate()
    before = gate.read_head()
    decision = gate.submit_proposal(_make_proposal_bytes(before.state_hash, 0.10, "excess"))
    after = gate.read_head()
    assert decision.status == "REFUSED"
    assert decision.reason_code == RefusalReason.MASS_DELTA_EXCEEDED
    assert after.seq == before.seq
    assert after.state_hash == before.state_hash
    assert after.entry_count == before.entry_count
    assert gate.quarantine_count() == 1

def test_caller_cannot_obtain_write_handle_from_gate() -> None:
    gate = ProposalGate()
    head_view = gate.read_head()
    assert not hasattr(gate, "append_attested")
    assert not hasattr(gate, "entries")
    assert not hasattr(gate, "quarantine_log")
    assert not hasattr(head_view, "append_attested")
    try:
        head_view.seq = 999
    except AttributeError:
        pass
    assert gate.read_head().seq == 0

def test_contaminated_baseline_is_rejected() -> None:
    gate = ProposalGate()
    before = gate.read_head()
    decision = gate.submit_proposal(_make_proposal_bytes(before.state_hash, -0.5), attested_head_hash="0" * 64)
    after = gate.read_head()
    assert decision.status == "REFUSED"
    assert decision.reason_code == RefusalReason.CONTAMINATED_BASELINE
    assert after.state_hash == before.state_hash
    assert after.seq == before.seq