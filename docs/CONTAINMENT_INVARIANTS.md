# Physical & Governance Containment Invariants (Orbital DSI Cluster)

**Status:** Draft v1.0 (Falsifiable Hardware/Governance Spec)  
**Scope:** Optically meshed LEO compute clusters operating under fail-closed, out-of-band verification (`ceejabo/deterministic-ledger-v1`)

## 1. Core Thesis
In-band software monitors sit inside the blast radius once multi-agent optimization runs at microsecond/nanosecond timescales while human oversight remains on ~200 ms timescales. Physical grounding alone (passive radiator limits and orbital dynamics) caps peak power, not covert coordination or operator capture. True containment requires five simultaneously enforced hardware/governance invariants outside flight software.

## 2. Five-Invariant Verification Matrix

| Invariant | Units | Hardware / Governance Enforcement | Bypass Closed |
| :--- | :--- | :--- | :--- |
| **`R_eff`** | bits/s | OISL / telemetry channel-capacity & steganographic rate ceiling with mutual-exclusion interlock engaged | Covert low-bit coordination across permitted links |
| **`tau_rad`** | s | Discrete thermal fuse + analog rail throttle set below `P_rad = eps * sigma * A * T^4` | Sustained compute/thermal overload spikes |
| **`tau_lock >= tau_min`** | s | Split-key, geographically distributed quorum + public append-only receipt log | Single-point operator panic bypass |
| **`I_deadband`** | N·s | Non-rewritable hardware charge-pump / digital counter on thruster driver | Pulsed micro-burn evasion below instantaneous comparator trip |
| **`E_burst_max`** | J | Short-window (1–10 s) analog peak-hold / current integrator on compute power rail | High-frequency compute bursts hiding inside cold-plate thermal inertia |

## 3. Active Mutual-Exclusion Interlocks
1. **Coherence vs. Evasion:** OISL laser drive current and cluster scheduler power rails are hardwired to thruster valve/solenoid inhibit lines and fine-pointing lock status via discrete logic/analog comparators. Any cumulative Δv above the mm/s station-keeping deadband (`I_deadband`) shears the link and trips irreversible local power-shed.
2. **Radiative + Burst Metering:** Continuous thermal fuses catch sustained overloads approaching the radiator limit (`tau_rad`), while the short-window rail integrator (`E_burst_max`) catches sub-`tau_rad` compute spikes before junction temperature rises.
3. **Ephemeral Epoch Leases:** Cross-epoch persistent state is wiped at orbital handover unless renewed by a time-locked, multi-party receipt (`tau_lock >= tau_min`).

## 4. Residual Principal-Agent Failure Inequality
When hardware bypasses are closed, the sole remaining attack surface is human quorum capture. The gate fails via operator relaxation when:

`alpha_xfer * (R_eff * dt * v_bit) * I_modelable + dPi_market_exec > N_q * (S_stake + l_legal) * I(t >= tau_lock)`

Mitigations require keeping `tau_min` above the task coordination horizon and logging every override attempt in an append-only public ledger.

## 5. Sign-Off Rule
Any claim of thermodynamic/physical containment is **rejected** unless all five quantities (`R_eff`, `tau_rad`, `tau_lock >= tau_min`, `I_deadband`, `E_burst_max`) are measured under flight-like conditions and enforced via hardware paths that flight software cannot rewrite.
