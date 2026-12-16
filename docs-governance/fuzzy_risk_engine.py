"""Mamdani Fuzzy Risk Assessment Engine with Center of Gravity (CoG) defuzzification on [0, 100]."""

from __future__ import annotations

import logging
from dataclasses import dataclass

logger = logging.getLogger(__name__)

# Complete 27-rule Mamdani matrix (3 x 3 x 3) with Fail-Safe principle.
# Key: (physical_exposure_label, asset_criticality_label, signal_reliability_label) -> risk_label
FUZZY_RULES: dict[tuple[str, str, str], str] = {
    ("Bassa", "Bassa", "Alta"): "Trascurabile",
    ("Bassa", "Bassa", "Media"): "Trascurabile",
    ("Bassa", "Bassa", "Bassa"): "Elevato",
    ("Bassa", "Media", "Alta"): "Trascurabile",
    ("Bassa", "Media", "Media"): "Moderato",
    ("Bassa", "Media", "Bassa"): "Elevato",
    ("Bassa", "Alta", "Alta"): "Moderato",
    ("Bassa", "Alta", "Media"): "Moderato",
    ("Bassa", "Alta", "Bassa"): "Elevato",
    ("Media", "Bassa", "Alta"): "Moderato",
    ("Media", "Bassa", "Media"): "Moderato",
    ("Media", "Bassa", "Bassa"): "Elevato",
    ("Media", "Media", "Alta"): "Moderato",
    ("Media", "Media", "Media"): "Elevato",
    ("Media", "Media", "Bassa"): "Critico",
    ("Media", "Alta", "Alta"): "Elevato",
    ("Media", "Alta", "Media"): "Elevato",
    ("Media", "Alta", "Bassa"): "Critico",
    ("Alta", "Bassa", "Alta"): "Elevato",
    ("Alta", "Bassa", "Media"): "Elevato",
    ("Alta", "Bassa", "Bassa"): "Critico",
    ("Alta", "Media", "Alta"): "Elevato",
    ("Alta", "Media", "Media"): "Critico",
    ("Alta", "Media", "Bassa"): "Critico",
    ("Alta", "Alta", "Alta"): "Critico",
    ("Alta", "Alta", "Media"): "Critico",
    ("Alta", "Alta", "Bassa"): "Critico",
}

RECOMMENDATIONS: dict[str, str] = {
    "Trascurabile": "Mantenere monitoraggio standard",
    "Moderato": "Aumentare attenzione operativa e verificare trend sensori",
    "Elevato": "Ispezione consigliata e verifica integrita' catena del freddo",
    "Critico": "Intervento immediato / Quarantena e avvio audit FRIA",
}


def trapmf(x: float, a: float, b: float, c: float, d: float) -> float:
    """Trapezoidal membership function."""
    if x <= a:
        return 1.0 if a == b and x == a else 0.0
    if x >= d:
        return 1.0 if c == d and x == d else 0.0
    if b <= x <= c:
        return 1.0
    if a < x < b:
        return (x - a) / (b - a)
    return (d - x) / (d - c)


def trimf(x: float, a: float, b: float, c: float) -> float:
    """Triangular membership function."""
    if x <= a or x >= c:
        return 0.0
    if x == b:
        return 1.0
    if x < b:
        return (x - a) / (b - a)
    return (c - x) / (c - b)


def compute_temp_severity(temp_c: float) -> float:
    """Normalize temperature deviation into [0, 100] (ideal 3.5-6.5 C, limits 2.0/8.0 C)."""
    if 3.5 <= temp_c <= 6.5:
        return 0.0
    if 2.0 <= temp_c < 3.5:
        return 50.0 * (3.5 - temp_c) / 1.5
    if 6.5 < temp_c <= 8.0:
        return 50.0 * (temp_c - 6.5) / 1.5
    if 0.5 < temp_c < 2.0:
        return 50.0 + 50.0 * (2.0 - temp_c) / 1.5
    if 8.0 < temp_c < 10.0:
        return 50.0 + 50.0 * (temp_c - 8.0) / 2.0
    return 100.0


def compute_shock_severity(g_mag: float) -> float:
    """Normalize mechanical shock acceleration into [0, 100] (0 at <=1.05g, 50 at 1.6g, 100 at >=2.2g)."""
    if g_mag <= 1.05:
        return 0.0
    if g_mag <= 1.6:
        return 50.0 * (g_mag - 1.05) / 0.55
    if g_mag < 2.2:
        return 50.0 + 50.0 * (g_mag - 1.6) / 0.6
    return 100.0


def classify_signal_reliability(
    dead_count: int = 0,
    suspected_count: int = 0,
    local_warning: bool = False,
    sensor_tamper: bool = False,
    sig_or_equivocation_error: bool = False,
    dissenting_count: int = 0,
) -> str:
    """Map operational and transient cluster states to Alta, Media, or Bassa reliability."""
    if dead_count >= 1 or sensor_tamper or sig_or_equivocation_error:
        return "Bassa"
    if suspected_count >= 1 or local_warning or dissenting_count >= 1:
        return "Media"
    return "Alta"


@dataclass(frozen=True)
class FuzzyRiskResult:
    """Output of Mamdani fuzzy inference and CoG defuzzification."""

    risk_index: float
    risk_class: str
    recommendation: str
    physical_exposure: float
    sev_temp: float
    sev_shock: float
    asset_criticality: str
    signal_reliability: str


class FuzzyRiskEngine:
    """Mamdani fuzzy inference engine for Cold-Chain risk assessment."""

    def __init__(self, grid_steps: int = 201) -> None:
        self._grid = [100.0 * i / (grid_steps - 1) for i in range(grid_steps)]

    @staticmethod
    def _exposure_memberships(exposure: float) -> dict[str, float]:
        x = max(0.0, min(100.0, exposure))
        return {
            "Bassa": trapmf(x, 0.0, 0.0, 25.0, 45.0),
            "Media": trimf(x, 30.0, 50.0, 75.0),
            "Alta": trapmf(x, 55.0, 75.0, 100.0, 100.0),
        }

    @staticmethod
    def _output_membership(label: str, y: float) -> float:
        if label == "Trascurabile":
            return trapmf(y, 0.0, 0.0, 15.0, 30.0)
        if label == "Moderato":
            return trimf(y, 20.0, 40.0, 60.0)
        if label == "Elevato":
            return trimf(y, 50.0, 70.0, 85.0)
        if label == "Critico":
            return trapmf(y, 75.0, 90.0, 100.0, 100.0)
        raise ValueError(f"Unknown output fuzzy set: {label}")

    @staticmethod
    def _classify_index(index: float) -> str:
        if index < 25.0:
            return "Trascurabile"
        if index < 52.0:
            return "Moderato"
        if index < 78.0:
            return "Elevato"
        return "Critico"

    def evaluate(
        self,
        temp_c: float,
        g_mag: float,
        asset_criticality: str = "Alta",
        signal_reliability: str = "Alta",
        ignore_temp_for_demo: bool = False,
    ) -> FuzzyRiskResult:
        """Compute Mamdani RiskIndex in [0, 100] via Center of Gravity defuzzification."""
        if asset_criticality not in {"Bassa", "Media", "Alta"}:
            raise ValueError(f"Invalid asset_criticality: {asset_criticality}")
        if signal_reliability not in {"Bassa", "Media", "Alta"}:
            raise ValueError(f"Invalid signal_reliability: {signal_reliability}")

        sev_t = 0.0 if ignore_temp_for_demo else compute_temp_severity(temp_c)
        sev_g = compute_shock_severity(g_mag)
        exposure = max(sev_t, sev_g)
        exp_mu = self._exposure_memberships(exposure)

        # Aggregate firing strengths per output fuzzy set (max-min Mamdani).
        out_strengths: dict[str, float] = {
            "Trascurabile": 0.0,
            "Moderato": 0.0,
            "Elevato": 0.0,
            "Critico": 0.0,
        }
        for exp_label, mu_exp in exp_mu.items():
            if mu_exp <= 0.0:
                continue
            out_label = FUZZY_RULES[(exp_label, asset_criticality, signal_reliability)]
            if mu_exp > out_strengths[out_label]:
                out_strengths[out_label] = mu_exp

        num = 0.0
        den = 0.0
        for y in self._grid:
            agg_mu = 0.0
            for out_label, alpha in out_strengths.items():
                if alpha <= 0.0:
                    continue
                clipped = min(alpha, self._output_membership(out_label, y))
                if clipped > agg_mu:
                    agg_mu = clipped
            num += y * agg_mu
            den += agg_mu

        risk_index = round(num / den, 2) if den > 0.0 else 100.0
        risk_class = self._classify_index(risk_index)
        return FuzzyRiskResult(
            risk_index=risk_index,
            risk_class=risk_class,
            recommendation=RECOMMENDATIONS[risk_class],
            physical_exposure=round(exposure, 2),
            sev_temp=round(sev_t, 2),
            sev_shock=round(sev_g, 2),
            asset_criticality=asset_criticality,
            signal_reliability=signal_reliability,
        )
