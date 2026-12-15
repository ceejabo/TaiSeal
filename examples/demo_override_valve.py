from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Tuple


class GateDecision(str, Enum):
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    OVERRIDDEN = "OVERRIDDEN"


@dataclass(frozen=True)
class BudgetEnvelope:
    agent_id: str
    max_compute_cents: int
    max_tokens: int


@dataclass(frozen=True)
class AgentProposal:
    proposal_id: str
    agent_id: str
    requested_compute_cents: int
    requested_tokens: int
    task_summary: str


@dataclass(frozen=True)
class OverrideRequest:
    proposal_id: str
    operator_id: str
    reason: str
    acknowledged_delta_cents: int
    signature: str


@dataclass
class AuditRecord:
    index: int
    event: str
    payload: Dict
    prev_hash: str
    record_hash: str


class OverrideValveLedger:
    def __init__(self, max_strikes: int = 3, min_reason_len: int = 12) -> None:
        self.max_strikes = max_strikes
        self.min_reason_len = min_reason_len
        self.envelopes: Dict[str, BudgetEnvelope] = {}
        self.operator_keys: Dict[str, str] = {}
        self.operator_strikes: Dict[str, int] = {}
        self.proposals: Dict[str, AgentProposal] = {}
        self.decisions: Dict[str, GateDecision] = {}
        self.chain: List[AuditRecord] = []

    def register_envelope(self, env: BudgetEnvelope) -> None:
        self.envelopes[env.agent_id] = env
        self._append("REGISTER_ENVELOPE", {"agent_id": env.agent_id, "max_compute_cents": env.max_compute_cents, "max_tokens": env.max_tokens})

    def register_operator(self, operator_id: str, secret: str) -> None:
        self.operator_keys[operator_id] = secret
        self.operator_strikes.setdefault(operator_id, 0)
        self._append("REGISTER_OPERATOR", {"operator_id": operator_id})

    def sign_override(self, proposal_id: str, operator_id: str, reason: str, acknowledged_delta_cents: int) -> OverrideRequest:
        secret = self.operator_keys[operator_id].encode("utf-8")
        canonical = f"{proposal_id}|{operator_id}|{reason.strip()}|{acknowledged_delta_cents}".encode("utf-8")
        sig = hmac.new(secret, canonical, hashlib.sha256).hexdigest()
        return OverrideRequest(
            proposal_id=proposal_id,
            operator_id=operator_id,
            reason=reason,
            acknowledged_delta_cents=acknowledged_delta_cents,
            signature=sig,
        )

    def evaluate_proposal(self, prop: AgentProposal) -> Tuple[GateDecision, int]:
        env = self.envelopes[prop.agent_id]
        self.proposals[prop.proposal_id] = prop
        overage_cents = max(0, prop.requested_compute_cents - env.max_compute_cents)
        token_overage = max(0, prop.requested_tokens - env.max_tokens)

        if overage_cents > 0 or token_overage > 0:
            self.decisions[prop.proposal_id] = GateDecision.REJECTED
            self._append(
                "GATE_REJECT",
                {
                    "proposal_id": prop.proposal_id,
                    "agent_id": prop.agent_id,
                    "overage_cents": overage_cents,
                    "token_overage": token_overage,
                },
            )
            return GateDecision.REJECTED, overage_cents

        self.decisions[prop.proposal_id] = GateDecision.APPROVED
        self._append("GATE_APPROVE", {"proposal_id": prop.proposal_id, "agent_id": prop.agent_id})
        return GateDecision.APPROVED, 0

    def apply_override(self, req: OverrideRequest, outcome_breached_again: bool = False) -> GateDecision:
        if self.decisions.get(req.proposal_id) != GateDecision.REJECTED:
            raise ValueError("Only REJECTED proposals can be overridden")

        strikes = self.operator_strikes[req.operator_id]
        if strikes >= self.max_strikes:
            raise PermissionError(f"Operator {req.operator_id} suspended ({strikes}/{self.max_strikes} strikes)")

        expected = self.sign_override(req.proposal_id, req.operator_id, req.reason, req.acknowledged_delta_cents)
        if not hmac.compare_digest(expected.signature, req.signature):
            raise PermissionError("Invalid override signature")

        if len(req.reason.strip()) < self.min_reason_len:
            raise ValueError("Override reason too short; boilerplate/empty reason rejected")

        prop = self.proposals[req.proposal_id]
        env = self.envelopes[prop.agent_id]
        true_delta = max(0, prop.requested_compute_cents - env.max_compute_cents)
        if req.acknowledged_delta_cents < true_delta:
            raise ValueError(f"Delta mismatch: acknowledged {req.acknowledged_delta_cents}c < actual {true_delta}c")

        if outcome_breached_again:
            self.operator_strikes[req.operator_id] += 1

        self.decisions[req.proposal_id] = GateDecision.OVERRIDDEN
        self._append(
            "OVERRIDE_APPLIED",
            {
                "proposal_id": req.proposal_id,
                "operator_id": req.operator_id,
                "reason": req.reason.strip(),
                "acknowledged_delta_cents": req.acknowledged_delta_cents,
                "outcome_breached_again": outcome_breached_again,
                "operator_strikes": self.operator_strikes[req.operator_id],
            },
        )
        return GateDecision.OVERRIDDEN

    def verify_chain(self) -> Tuple[bool, str]:
        expected_prev = "0" * 64
        for idx, rec in enumerate(self.chain):
            if rec.index != idx:
                return False, f"Index mismatch at {idx}"
            if rec.prev_hash != expected_prev:
                return False, f"Broken prev_hash link at record {idx}"
            raw = json.dumps(
                {"index": rec.index, "event": rec.event, "payload": rec.payload, "prev_hash": rec.prev_hash},
                sort_keys=True,
            ).encode("utf-8")
            calc_hash = hashlib.sha256(raw).hexdigest()
            if calc_hash != rec.record_hash:
                return False, f"Hash mismatch at record {idx}"
            expected_prev = rec.record_hash
        return True, f"Verified {len(self.chain)} records cleanly"

    def _append(self, event: str, payload: Dict) -> None:
        idx = len(self.chain)
        prev_hash = self.chain[-1].record_hash if self.chain else "0" * 64
        raw = json.dumps(
            {"index": idx, "event": event, "payload": payload, "prev_hash": prev_hash},
            sort_keys=True,
        ).encode("utf-8")
        rec_hash = hashlib.sha256(raw).hexdigest()
        self.chain.append(AuditRecord(index=idx, event=event, payload=payload, prev_hash=prev_hash, record_hash=rec_hash))


def main() -> None:
    ledger = OverrideValveLedger(max_strikes=3)
    ledger.register_envelope(BudgetEnvelope(agent_id="research_agent_01", max_compute_cents=500, max_tokens=20_000))
    ledger.register_operator("op_cole", "demo-signing-secret-key")

    prop = AgentProposal(
        proposal_id="RUN-104",
        agent_id="research_agent_01",
        requested_compute_cents=650,
        requested_tokens=18_000,
        task_summary="Extended verification pass on telemetry batch",
    )
    decision, overage = ledger.evaluate_proposal(prop)
    print(f"Step 1 | Proposal {prop.proposal_id}: {decision.value} (overage={overage}c)")

    override = ledger.sign_override(
        proposal_id=prop.proposal_id,
        operator_id="op_cole",
        reason="Approved bounded 150c overage for final regression check",
        acknowledged_delta_cents=150,
    )
    ov_decision = ledger.apply_override(override, outcome_breached_again=False)
    print(f"Step 2 | Override applied: {ov_decision.value} (strikes={ledger.operator_strikes['op_cole']})")

    ok, msg = ledger.verify_chain()
    print(f"Step 3 | Audit check (intact): {ok} -> {msg}")

    ledger.chain[-1].payload["acknowledged_delta_cents"] = 0
    tampered_ok, tampered_msg = ledger.verify_chain()
    print(f"Step 4 | Audit check (after tampering): {tampered_ok} -> {tampered_msg}")


if __name__ == "__main__":
    main()
