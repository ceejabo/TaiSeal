from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib
import json
from typing import Any


class EnvelopeState(str, Enum):
    NOMINAL_BOUNDED = "NOMINAL_BOUNDED"
    REFLEX_TRIPPED = "REFLEX_TRIPPED"
    HOLD_CONTAINED = "HOLD_CONTAINED"
    OVERRIDE_ESCALATED = "OVERRIDE_ESCALATED"
    FAULT_LOCKOUT = "FAULT_LOCKOUT"


@dataclass(frozen=True)
class LocalEnvelope:
    max_power_w: float
    min_joules_j: float
    max_temp_c: float
    max_torque_nm: float
    max_loop_ms: float

    def __post_init__(self) -> None:
        for field_name, val in (
            ("max_power_w", self.max_power_w),
            ("min_joules_j", self.min_joules_j),
            ("max_temp_c", self.max_temp_c),
            ("max_torque_nm", self.max_torque_nm),
            ("max_loop_ms", self.max_loop_ms),
        ):
            if isinstance(val, bool) or not isinstance(val, (int, float)) or val < 0:
                raise ValueError(f"Invalid envelope bound {field_name}={val!r}")


@dataclass(frozen=True)
class ReflexLedgerRecord:
    seq: int
    epoch_id: int
    state: EnvelopeState
    event: str
    reflex_id: str | None
    operator_sig: str | None
    proposal_ref: dict[str, Any] | None
    telemetry: dict[str, Any]
    prev_hash: str
    entry_hash: str


def _canonical_hash(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class ReflexEnvelopeController:
    def __init__(self, envelope: LocalEnvelope, hard_ceiling: LocalEnvelope) -> None:
        self.envelope = envelope
        self.hard_ceiling = hard_ceiling
        self.state = EnvelopeState.NOMINAL_BOUNDED
        self.epoch_id = 1
        self.lease_expires_at: float | None = None
        self._last_seq_by_source: dict[str, int] = {}
        self.records: list[ReflexLedgerRecord] = []

    def _append(
        self,
        *,
        event: str,
        reflex_id: str | None = None,
        operator_sig: str | None = None,
        proposal_ref: dict[str, Any] | None = None,
        telemetry: dict[str, Any] | None = None,
    ) -> ReflexLedgerRecord:
        if reflex_id is not None and operator_sig is not None:
            raise ValueError("Cannot populate reflex_id and operator_sig on the same record")
        seq = len(self.records) + 1
        prev_hash = self.records[-1].entry_hash if self.records else "0" * 64
        body = {
            "seq": seq,
            "epoch_id": self.epoch_id,
            "state": self.state.value,
            "event": event,
            "reflex_id": reflex_id,
            "operator_sig": operator_sig,
            "proposal_ref": proposal_ref,
            "telemetry": telemetry or {},
            "prev_hash": prev_hash,
        }
        entry_hash = _canonical_hash(body)
        rec = ReflexLedgerRecord(
            seq=seq,
            epoch_id=self.epoch_id,
            state=self.state,
            event=event,
            reflex_id=reflex_id,
            operator_sig=operator_sig,
            proposal_ref=proposal_ref,
            telemetry=telemetry or {},
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        self.records.append(rec)
        return rec

    def check_telemetry(
        self,
        *,
        source: str,
        msg_seq: int,
        authenticated: bool,
        now_s: float,
        power_w: float,
        joules_j: float,
        temp_c: float,
        torque_nm: float,
        loop_ms: float,
    ) -> ReflexLedgerRecord:
        prev_msg = self._last_seq_by_source.get(source)
        if not authenticated or (prev_msg is not None and msg_seq <= prev_msg):
            self.state = EnvelopeState.FAULT_LOCKOUT
            self.epoch_id += 1
            self.lease_expires_at = None
            return self._append(
                event="integrity_fault",
                reflex_id=None,
                operator_sig=None,
                telemetry={
                    "source": source,
                    "msg_seq": msg_seq,
                    "authenticated": authenticated,
                    "prev_msg_seq": prev_msg,
                },
            )
        self._last_seq_by_source[source] = msg_seq

        if (
            self.state == EnvelopeState.OVERRIDE_ESCALATED
            and self.lease_expires_at is not None
            and now_s >= self.lease_expires_at
        ):
            self.state = EnvelopeState.HOLD_CONTAINED
            self.epoch_id += 1
            self.lease_expires_at = None
            self._append(
                event="lease_expired",
                reflex_id=None,
                operator_sig=None,
                telemetry={"now_s": now_s},
            )

        breaches: list[str] = []
        if loop_ms > self.envelope.max_loop_ms:
            breaches.append("loop_deadline")
        if power_w > self.envelope.max_power_w:
            breaches.append("power_draw")
        if joules_j < self.envelope.min_joules_j:
            breaches.append("joule_budget")
        if temp_c > self.envelope.max_temp_c:
            breaches.append("thermal_limit")
        if abs(torque_nm) > self.envelope.max_torque_nm:
            breaches.append("torque_limit")

        if breaches and self.state != EnvelopeState.FAULT_LOCKOUT:
            self.state = EnvelopeState.REFLEX_TRIPPED
            self.epoch_id += 1
            self.lease_expires_at = None
            rid = f"REFLEX-{len(self.records) + 1:04d}-{'+'.join(breaches)}"
            return self._append(
                event="reflex_trip",
                reflex_id=rid,
                operator_sig=None,
                telemetry={
                    "breaches": breaches,
                    "power_w": power_w,
                    "joules_j": joules_j,
                    "temp_c": temp_c,
                    "torque_nm": torque_nm,
                    "loop_ms": loop_ms,
                },
            )

        if (
            self.state == EnvelopeState.REFLEX_TRIPPED
            and power_w == 0.0
            and abs(torque_nm) == 0.0
            and joules_j >= self.envelope.min_joules_j
            and temp_c <= self.envelope.max_temp_c
        ):
            self.state = EnvelopeState.HOLD_CONTAINED
            self.epoch_id += 1
            return self._append(
                event="hold_contained",
                telemetry={
                    "joules_j": joules_j,
                    "temp_c": temp_c,
                },
            )

        return self._append(
            event="telemetry_ok",
            telemetry={
                "power_w": power_w,
                "joules_j": joules_j,
                "temp_c": temp_c,
                "torque_nm": torque_nm,
                "loop_ms": loop_ms,
            },
        )

    def submit_proposal(
        self,
        *,
        proposal_id: str,
        epoch_id: int,
        signed: bool,
        power_w: float,
        torque_nm: float,
        requested_max_power_w: float | None = None,
    ) -> tuple[bool, str]:
        proposal_ref = {
            "proposal_id": proposal_id,
            "proposal_epoch_id": epoch_id,
            "active_epoch_id": self.epoch_id,
        }
        if not signed:
            self._append(
                event="proposal_rejected_unsigned",
                proposal_ref=proposal_ref,
                telemetry={"power_w": power_w, "torque_nm": torque_nm},
            )
            return False, "UNSIGNED_PROPOSAL"
        if self.state not in (EnvelopeState.NOMINAL_BOUNDED, EnvelopeState.OVERRIDE_ESCALATED):
            self._append(
                event="proposal_rejected_state",
                proposal_ref=proposal_ref,
                telemetry={"state": self.state.value},
            )
            return False, f"INVALID_STATE:{self.state.value}"
        if epoch_id != self.epoch_id:
            self._append(
                event="proposal_rejected_stale_epoch",
                proposal_ref=proposal_ref,
                telemetry={"proposal_epoch_id": epoch_id, "active_epoch_id": self.epoch_id},
            )
            return False, "STALE_EPOCH"
        if requested_max_power_w is not None:
            self._append(
                event="proposal_rejected_envelope_mutation",
                proposal_ref=proposal_ref,
                telemetry={"requested_max_power_w": requested_max_power_w},
            )
            return False, "PROPOSAL_CANNOT_MUTATE_ENVELOPE"
        if power_w > self.envelope.max_power_w or abs(torque_nm) > self.envelope.max_torque_nm:
            self._append(
                event="proposal_rejected_outside_envelope",
                proposal_ref=proposal_ref,
                telemetry={"power_w": power_w, "torque_nm": torque_nm},
            )
            return False, "OUTSIDE_ENVELOPE"

        self._append(
            event="proposal_accepted_advisory",
            proposal_ref=proposal_ref,
            telemetry={"power_w": power_w, "torque_nm": torque_nm},
        )
        return True, "ACCEPTED"

    def apply_operator_override(
        self,
        *,
        operator_sig: str,
        now_s: float,
        ttl_s: float,
        new_max_power_w: float,
        new_max_torque_nm: float,
    ) -> tuple[bool, str]:
        if not operator_sig or not operator_sig.startswith("SIG:"):
            self.state = EnvelopeState.FAULT_LOCKOUT
            self.epoch_id += 1
            self._append(
                event="invalid_operator_sig",
                operator_sig=None,
                telemetry={"provided_sig": operator_sig},
            )
            return False, "INVALID_SIG"
        if self.state in (EnvelopeState.FAULT_LOCKOUT, EnvelopeState.REFLEX_TRIPPED):
            return False, f"BLOCKED_IN_STATE:{self.state.value}"
        if new_max_power_w > self.hard_ceiling.max_power_w or new_max_torque_nm > self.hard_ceiling.max_torque_nm:
            return False, "EXCEEDS_HARD_CEILING"

        self.envelope = LocalEnvelope(
            max_power_w=new_max_power_w,
            min_joules_j=self.envelope.min_joules_j,
            max_temp_c=self.envelope.max_temp_c,
            max_torque_nm=new_max_torque_nm,
            max_loop_ms=self.envelope.max_loop_ms,
        )
        self.state = EnvelopeState.OVERRIDE_ESCALATED
        self.lease_expires_at = now_s + ttl_s
        self._append(
            event="operator_escalation",
            reflex_id=None,
            operator_sig=operator_sig,
            telemetry={
                "max_power_w": new_max_power_w,
                "max_torque_nm": new_max_torque_nm,
                "lease_expires_at": self.lease_expires_at,
            },
        )
        return True, "ESCALATED"

    def verify_chain(self) -> tuple[bool, int | None]:
        prev_hash = "0" * 64
        for idx, rec in enumerate(self.records):
            if rec.prev_hash != prev_hash:
                return False, idx
            if rec.reflex_id is not None and rec.operator_sig is not None:
                return False, idx
            body = {
                "seq": rec.seq,
                "epoch_id": rec.epoch_id,
                "state": rec.state.value,
                "event": rec.event,
                "reflex_id": rec.reflex_id,
                "operator_sig": rec.operator_sig,
                "proposal_ref": rec.proposal_ref,
                "telemetry": rec.telemetry,
                "prev_hash": rec.prev_hash,
            }
            if _canonical_hash(body) != rec.entry_hash:
                return False, idx
            prev_hash = rec.entry_hash
        return True, None
