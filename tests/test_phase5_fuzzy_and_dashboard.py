"""Unit tests for Fase 5: Fuzzy Risk Engine (27 rules, CoG, LOCAL_WARNING/SUSPECTED) and dashboard."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
GOV_DIR = REPO_ROOT / "docs-governance"
if str(GOV_DIR) not in sys.path:
    sys.path.insert(0, str(GOV_DIR))

from fuzzy_risk_engine import (
    FUZZY_RULES,
    FuzzyRiskEngine,
    classify_signal_reliability,
    compute_shock_severity,
    compute_temp_severity,
)


class TestPhase5FuzzyRisk(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = FuzzyRiskEngine()

    def test_all_27_rules_present(self) -> None:
        self.assertEqual(len(FUZZY_RULES), 27)
        for exp in ("Bassa", "Media", "Alta"):
            for crit in ("Bassa", "Media", "Alta"):
                for rel in ("Alta", "Media", "Bassa"):
                    self.assertIn((exp, crit, rel), FUZZY_RULES)

    def test_reliability_mapping_local_warning_and_suspected(self) -> None:
        self.assertEqual(classify_signal_reliability(), "Alta")
        self.assertEqual(classify_signal_reliability(local_warning=True), "Media")
        self.assertEqual(classify_signal_reliability(suspected_count=1), "Media")
        self.assertEqual(classify_signal_reliability(dissenting_count=1), "Media")
        self.assertEqual(classify_signal_reliability(dead_count=1), "Bassa")
        self.assertEqual(classify_signal_reliability(sensor_tamper=True), "Bassa")
        self.assertEqual(classify_signal_reliability(sig_or_equivocation_error=True), "Bassa")

    def test_severity_and_mamdani_cog_bounds(self) -> None:
        self.assertEqual(compute_temp_severity(4.2), 0.0)
        self.assertAlmostEqual(compute_temp_severity(8.0), 50.0, places=2)
        self.assertEqual(compute_temp_severity(11.5), 100.0)
        self.assertEqual(compute_shock_severity(1.0), 0.0)
        self.assertEqual(compute_shock_severity(2.3), 100.0)

        low = self.engine.evaluate(4.2, 1.0, asset_criticality="Bassa", signal_reliability="Alta")
        self.assertEqual(low.risk_class, "Trascurabile")
        self.assertLess(low.risk_index, 25.0)

        crit = self.engine.evaluate(11.5, 2.5, asset_criticality="Alta", signal_reliability="Bassa")
        self.assertEqual(crit.risk_class, "Critico")
        self.assertGreater(crit.risk_index, 78.0)

        # Demo mode: ignore ambient temp 21 C, nominal shock 1.0 g.
        demo_ok = self.engine.evaluate(
            21.0, 1.0, asset_criticality="Bassa", signal_reliability="Alta", ignore_temp_for_demo=True
        )
        self.assertEqual(demo_ok.sev_temp, 0.0)
        self.assertEqual(demo_ok.risk_class, "Trascurabile")


if __name__ == "__main__":
    unittest.main()
