import pytest
from taiseal.hardening_contract import evaluate_obs_ttl, QUARANTINE

def test_stale_observation_quarantines():
    verdict = evaluate_obs_ttl(
        freeze_ts_ms=1_000_000,
        obs_ts_ms=1_000_000 - 60_000,  # 60 s old
        ttl_ms=30_000,                 # 30 s TTL
        max_skew_ms=0,
    )
    assert verdict["status"] == QUARANTINE
    assert verdict["reason"] == "stale_observation"

def test_missing_obs_ts_quarantines():
    verdict = evaluate_obs_ttl(
        freeze_ts_ms=1_000_000,
        obs_ts_ms=None,
        ttl_ms=30_000,
    )
    assert verdict["status"] == QUARANTINE
