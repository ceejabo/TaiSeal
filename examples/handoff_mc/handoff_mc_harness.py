from __future__ import annotations
import hashlib, json, math, random
from dataclasses import asdict, dataclass
from pathlib import Path

@dataclass(frozen=True)
class SimConfig:
    trials: int = 1000
    seed: int = 20261228
    capture_fov_urad: float = 15.0
    max_temp_grad_k: float = 2.0
    max_attest_age_ms: float = 50.0
    rail_noise_trip_mv: float = 45.0
    tau_rad_mean_s: float = 28.0
    tau_rad_std_s: float = 6.0
    fixed_timer_s: float = 15.0
    max_safe_wait_s: float = 60.0

@dataclass(frozen=True)
class TrialResult:
    trial_id: int
    mode: str
    passed: bool
    failure_mode: str
    settle_time_s: float
    pointing_err_urad: float
    temp_grad_k: float
    rail_noise_mv: float
    attest_age_ms: float

def simulate_trial(rng: random.Random, cfg: SimConfig, trial_id: int, gated: bool) -> TrialResult:
    init_grad_k = max(1.0, rng.gauss(9.5, 2.2))
    tau_rad_s = max(8.0, rng.gauss(cfg.tau_rad_mean_s, cfg.tau_rad_std_s))
    thermo_coeff_urad_per_k = max(1.5, rng.gauss(4.2, 0.7))
    rail_noise_mv = abs(rng.gauss(18.0, 12.0))
    if rng.random() < 0.08:
        rail_noise_mv += rng.uniform(20.0, 45.0)
    attest_age_ms = max(1.0, rng.gauss(22.0, 12.0))
    if rng.random() < 0.05:
        attest_age_ms += rng.uniform(30.0, 80.0)
    if not gated:
        t = cfg.fixed_timer_s
        temp_grad_k = init_grad_k * math.exp(-t / tau_rad_s)
        pointing_err_urad = temp_grad_k * thermo_coeff_urad_per_k + rng.uniform(0.0, 3.0)
        if rail_noise_mv >= cfg.rail_noise_trip_mv:
            return TrialResult(trial_id, 'baseline', False, 'LATCH_EMI_GLITCH', t, pointing_err_urad, temp_grad_k, rail_noise_mv, attest_age_ms)
        if pointing_err_urad > cfg.capture_fov_urad:
            return TrialResult(trial_id, 'baseline', False, 'THERMAL_TAIL_FOV_MISS', t, pointing_err_urad, temp_grad_k, rail_noise_mv, attest_age_ms)
        if attest_age_ms > cfg.max_attest_age_ms:
            return TrialResult(trial_id, 'baseline', False, 'STALE_ATTESTATION_RACE', t, pointing_err_urad, temp_grad_k, rail_noise_mv, attest_age_ms)
        return TrialResult(trial_id, 'baseline', True, 'NONE', t, pointing_err_urad, temp_grad_k, rail_noise_mv, attest_age_ms)
    dt, t = 0.5, 0.0
    while t <= cfg.max_safe_wait_s:
        temp_grad_k = init_grad_k * math.exp(-t / tau_rad_s)
        pointing_err_urad = temp_grad_k * thermo_coeff_urad_per_k + rng.uniform(0.0, 2.0)
        if temp_grad_k <= cfg.max_temp_grad_k and pointing_err_urad <= cfg.capture_fov_urad and attest_age_ms <= cfg.max_attest_age_ms and rail_noise_mv < cfg.rail_noise_trip_mv:
            return TrialResult(trial_id, 'gated', True, 'NONE', t, pointing_err_urad, temp_grad_k, rail_noise_mv, attest_age_ms)
        t += dt
    reason = 'SAFE_HOLD_RAIL_GLITCH' if rail_noise_mv >= cfg.rail_noise_trip_mv else ('SAFE_HOLD_STALE_ATTEST' if attest_age_ms > cfg.max_attest_age_ms else 'SAFE_HOLD_THERMAL_TIMEOUT')
    return TrialResult(trial_id, 'gated', False, reason, cfg.max_safe_wait_s, pointing_err_urad, temp_grad_k, rail_noise_mv, attest_age_ms)

def summarize(results: list[TrialResult]) -> dict:
    total = len(results)
    passed = sum(1 for r in results if r.passed)
    counts: dict[str, int] = {}
    for r in results:
        if not r.passed:
            counts[r.failure_mode] = counts.get(r.failure_mode, 0) + 1
    avg_settle = sum(r.settle_time_s for r in results if r.passed) / max(1, passed)
    return {'trials': total, 'passed': passed, 'pass_rate_pct': round(100.0 * passed / total, 2), 'unsafe_transitions': sum(1 for r in results if r.mode == 'baseline' and not r.passed), 'fail_closed_holds': sum(1 for r in results if r.mode == 'gated' and not r.passed), 'avg_pass_settle_s': round(avg_settle, 2), 'failure_breakdown': counts}

def main() -> None:
    cfg = SimConfig()
    rng_base, rng_gate = random.Random(cfg.seed), random.Random(cfg.seed)
    base_results = [simulate_trial(rng_base, cfg, i, False) for i in range(cfg.trials)]
    gate_results = [simulate_trial(rng_gate, cfg, i, True) for i in range(cfg.trials)]
    payload = {'config': asdict(cfg), 'baseline_summary': summarize(base_results), 'gated_summary': summarize(gate_results)}
    digest = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()
    payload['receipt_sha256'] = digest
    out_path = Path(__file__).resolve().parent / 'handoff_mc_receipt.json'
    out_path.write_text(json.dumps(payload, indent=2), encoding='utf-8')
    print('Receipt SHA-256:', digest)

if __name__ == '__main__':
    main()
