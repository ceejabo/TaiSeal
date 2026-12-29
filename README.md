# TaiSeal

Deterministic verification, out-of-band oversight receipts, and fail-closed cyber-physical systems.

OVERVIEW
Independent systems research focused on decoupling proposal from authority in autonomous software and physical control architectures. Untrusted models, agents, and high-level software propose state transitions; minimal, deterministic boundaries commit, hold, or reject them based on explicit invariants and tamper-evident receipts.

CORE REPOSITORY
TaiSeal (github.com/ceejabo/TaiSeal)
Zero-dependency Python 3.14 verification harness implementing out-of-band execution gating and offline receipt auditing.
- Non-compensatory 3-state write gating: NOMINAL_BOUNDED, HOLD_CONTAINED, and REJECT. No aggregate confidence score or model self-report can override a single violated invariant.
- Tamper-evident receipt chain: SHA-256 hash-chained JSONL execution logs verified offline with explicit fork detection (ERR_FORKED_HISTORY) and sequence-break checks.
- Physics-grounded residual envelope (PhysicsEnvelope): Rejects non-finite and malformed inputs (NaN, +-inf, booleans) and bounds operation against physical invariants (R_eff, tau_rad, tau_lock, I_deadband, E_burst_max) so software cannot rewrite hardware safety limits.
- Performance & verification: Benchmarked at 1.4 us p50 (4.3-4.6 us p99; 128-entry queue cliff). Backed by 27 passing pytest tests and GitHub Actions CI covering tamper, fork, residual-violation, and post-abort continuation faults.
- Quickstart: PYTHONPATH=src pytest

ARCHITECTURAL PRINCIPLES
1. Proposal != Authority
   The model or agent proposes; a deterministic, out-of-band boundary decides.
2. Fail-Closed by Default
   Missing provenance, non-finite sensor values, broken hash chains, or forked history resolve to containment or rejection, never silent pass-through.
3. Independent Reproducibility
   External teams should be able to attack, audit, reimplement (e.g., Rust/C++), or instrument the harness on MCU/FPGA hardware-in-the-loop without trusting the author's runtime.
4. Explicit Provenance
   Claims are partitioned strictly across specification, derivation, assumption, and verified fixture results.

SELECTED RESEARCH & APPLIED WORK
- Multi-Agent Epistemic Verification Pipeline: Local-first verification architecture enforcing v1.2-strict schema rules, rulebook-v1.0.2 gate checks, HMAC-SHA256 HUMAN_OVERRIDE attestation, hash-chained override_nonces.log, and 53 passing verification fixtures.
- FG-PGES (NASA Lunar Grounding Challenge, Phase 1): Field-Graded Controlled-Discharge System (95.0 cm 12-rib alumina standoff wand, PTFE/Kapton dust-exclusion bellows, thermally stabilized 12.0-15.0 GOhm resistive core at 293 K, 5-gate airlock ingress ConOps, 6.80 kg / 15.0 W peak envelope).
- MARROW-DT v2 (NASA BPS Digital AVATAR Challenge, Phase 1): Hierarchical mechanistic-Bayesian bone-marrow organ-on-a-chip digital twin incorporating small-cohort (N=4) identifiability guardrails and Ensemble Kalman Filter updating.

TECHNICAL STACK
Languages & Runtime: Python 3.14 (stdlib-only verification kernels), PowerShell, Git, GitHub Actions CI, pytest
Focus Areas: Deterministic verification, cryptographic audit ledgers, cyber-physical safety envelopes, HIL/MCU/FPGA testbench design, aerospace & orbital compute invariants

LINKS
GitHub:   https://github.com/ceejabo
X:        https://x.com/ceejabo
