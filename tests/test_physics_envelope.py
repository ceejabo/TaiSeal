from __future__ import annotations

import math

from ghost_ledger.physics_envelope import PhysicsEnvelope


def _env(provenance: str = "VERIFIED", tolerance: float = 0.5) -> PhysicsEnvelope:
    return PhysicsEnvelope(
        quantity="specific_energy",
        unit="J/kg",
        frame="ECI",
        epoch="J2000",
        provenance=provenance,  # type: ignore[arg-type]
        status="simulated",
        sensor_sigma=0.1,
        model_sigma=0.2,
        tolerance=tolerance,
    )


def test_verified_within_tolerance_passes() -> None:
    ok, res = _env("VERIFIED", 0.5).check_residual(100.3, 100.0)
    assert ok is True
    assert math.isclose(res, 0.3, rel_tol=1e-9)


def test_assumed_provenance_fails_closed() -> None:
    ok, res = _env("ASSUMED", 10.0).check_residual(100.0, 100.0)
    assert ok is False
    assert res == 0.0


def test_non_finite_and_negative_sigma_rejected() -> None:
    ok, res = _env("VERIFIED", 1.0).check_residual(math.nan, 100.0)
    assert ok is False
    assert math.isinf(res)

    bad_sigma = PhysicsEnvelope(
        quantity="charge",
        unit="C",
        frame="body",
        epoch="UTC",
        provenance="VERIFIED",
        status="implemented",
        sensor_sigma=-0.01,
        model_sigma=0.0,
        tolerance=1.0,
    )
    ok2, res2 = bad_sigma.check_residual(1.0, 1.0)
    assert ok2 is False
    assert math.isinf(res2)