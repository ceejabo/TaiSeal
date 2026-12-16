from ghost_ledger.reflex_envelope import (
    EnvelopeState,
    LocalEnvelope,
    ReflexEnvelopeController,
)


def _make_ctrl() -> ReflexEnvelopeController:
    env = LocalEnvelope(
        max_power_w=100.0,
        min_joules_j=20.0,
        max_temp_c=65.0,
        max_torque_nm=25.0,
        max_loop_ms=10.0,
    )
    ceiling = LocalEnvelope(
        max_power_w=150.0,
        min_joules_j=10.0,
        max_temp_c=80.0,
        max_torque_nm=40.0,
        max_loop_ms=10.0,
    )
    return ReflexEnvelopeController(envelope=env, hard_ceiling=ceiling)


def test_latency_spike_and_joule_cut_trigger_distinct_reflex() -> None:
    ctrl = _make_ctrl()
    ctrl.check_telemetry(
        source="imu_0",
        msg_seq=1,
        authenticated=True,
        now_s=1.0,
        power_w=40.0,
        joules_j=50.0,
        temp_c=40.0,
        torque_nm=10.0,
        loop_ms=4.0,
    )
    assert ctrl.state == EnvelopeState.NOMINAL_BOUNDED

    rec_lat = ctrl.check_telemetry(
        source="imu_0",
        msg_seq=2,
        authenticated=True,
        now_s=1.05,
        power_w=40.0,
        joules_j=50.0,
        temp_c=40.0,
        torque_nm=10.0,
        loop_ms=45.0,
    )
    assert ctrl.state == EnvelopeState.REFLEX_TRIPPED
    assert rec_lat.reflex_id is not None
    assert rec_lat.operator_sig is None
    assert ctrl.epoch_id == 2

    ctrl.check_telemetry(
        source="imu_0",
        msg_seq=3,
        authenticated=True,
        now_s=1.06,
        power_w=0.0,
        joules_j=50.0,
        temp_c=40.0,
        torque_nm=0.0,
        loop_ms=2.0,
    )
    assert ctrl.state == EnvelopeState.HOLD_CONTAINED
    assert ctrl.epoch_id == 3

    ok_cfg = LocalEnvelope(100.0, 20.0, 65.0, 25.0, 10.0)
    ok_ceil = LocalEnvelope(150.0, 10.0, 80.0, 40.0, 10.0)
    joule_ctrl = ReflexEnvelopeController(envelope=ok_cfg, hard_ceiling=ok_ceil)
    rec_j = joule_ctrl.check_telemetry(
        source="bus_0",
        msg_seq=1,
        authenticated=True,
        now_s=2.0,
        power_w=50.0,
        joules_j=12.0,
        temp_c=45.0,
        torque_nm=8.0,
        loop_ms=3.0,
    )
    assert joule_ctrl.state == EnvelopeState.REFLEX_TRIPPED
    assert "joule_budget" in (rec_j.reflex_id or "")
    assert rec_j.operator_sig is None


def test_unsigned_stale_and_envelope_mutating_proposals_rejected() -> None:
    ctrl = _make_ctrl()
    ok, reason = ctrl.submit_proposal(
        proposal_id="p_unsigned",
        epoch_id=1,
        signed=False,
        power_w=50.0,
        torque_nm=10.0,
    )
    assert not ok and reason == "UNSIGNED_PROPOSAL"

    ok, reason = ctrl.submit_proposal(
        proposal_id="p_mutate",
        epoch_id=1,
        signed=True,
        power_w=50.0,
        torque_nm=10.0,
        requested_max_power_w=200.0,
    )
    assert not ok and reason == "PROPOSAL_CANNOT_MUTATE_ENVELOPE"

    ctrl.check_telemetry(
        source="imu_0",
        msg_seq=1,
        authenticated=True,
        now_s=1.0,
        power_w=120.0,
        joules_j=50.0,
        temp_c=40.0,
        torque_nm=10.0,
        loop_ms=3.0,
    )
    ok, reason = ctrl.submit_proposal(
        proposal_id="p_stale_epoch",
        epoch_id=1,
        signed=True,
        power_w=30.0,
        torque_nm=5.0,
    )
    assert not ok and reason == "INVALID_STATE:REFLEX_TRIPPED"


def test_spoofed_telemetry_locks_out_and_operator_escalation_preempts_on_trip() -> None:
    ctrl = _make_ctrl()
    rec_spoof = ctrl.check_telemetry(
        source="imu_0",
        msg_seq=1,
        authenticated=False,
        now_s=1.0,
        power_w=10.0,
        joules_j=50.0,
        temp_c=30.0,
        torque_nm=1.0,
        loop_ms=2.0,
    )
    assert ctrl.state == EnvelopeState.FAULT_LOCKOUT
    assert rec_spoof.reflex_id is None
    assert rec_spoof.operator_sig is None

    esc_ctrl = _make_ctrl()
    ok, reason = esc_ctrl.apply_operator_override(
        operator_sig="SIG:OP-COLE-01",
        now_s=10.0,
        ttl_s=5.0,
        new_max_power_w=140.0,
        new_max_torque_nm=35.0,
    )
    assert ok and reason == "ESCALATED"
    assert esc_ctrl.state == EnvelopeState.OVERRIDE_ESCALATED
    assert esc_ctrl.records[-1].operator_sig == "SIG:OP-COLE-01"
    assert esc_ctrl.records[-1].reflex_id is None

    preempt_rec = esc_ctrl.check_telemetry(
        source="imu_0",
        msg_seq=1,
        authenticated=True,
        now_s=11.0,
        power_w=145.0,
        joules_j=50.0,
        temp_c=50.0,
        torque_nm=10.0,
        loop_ms=3.0,
    )
    assert esc_ctrl.state == EnvelopeState.REFLEX_TRIPPED
    assert preempt_rec.reflex_id is not None
    assert preempt_rec.operator_sig is None

    valid_ok, bad_idx = esc_ctrl.verify_chain()
    assert valid_ok and bad_idx is None

    esc_ctrl.records[-1] = ReflexLedgerRecord_tamper = esc_ctrl.records[-1].__class__(
        **{**esc_ctrl.records[-1].__dict__, "operator_sig": "SIG:FORGED"}
    )
    tampered_ok, tampered_idx = esc_ctrl.verify_chain()
    assert not tampered_ok
    assert tampered_idx == len(esc_ctrl.records) - 1
