from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Literal

Provenance = Literal["VERIFIED", "ASSUMED"]
StatusTag = Literal["implemented", "simulated", "draft_invariant"]


@dataclass(frozen=True)
class PhysicsEnvelope:
    quantity: str
    unit: str
    frame: str
    epoch: str
    provenance: Provenance
    status: StatusTag
    sensor_sigma: float
    model_sigma: float
    tolerance: float

    def check_residual(self, actual: float, expected: float) -> tuple[bool, float]:
        if any(
            isinstance(x, bool) or not isinstance(x, (int, float)) or not math.isfinite(x)
            for x in (actual, expected, self.tolerance, self.sensor_sigma, self.model_sigma)
        ):
            return False, math.inf
        if self.tolerance < 0.0 or self.sensor_sigma < 0.0 or self.model_sigma < 0.0:
            return False, math.inf
        residual = abs(actual - expected)
        if self.provenance != "VERIFIED":
            return False, residual
        return residual <= self.tolerance, residual