import importlib.util
from pathlib import Path
import unittest


_SPEC = importlib.util.spec_from_file_location(
    "guarded_pilot", Path(__file__).resolve().parents[1] / "tools/run_guarded_proof_experiment.py")
pilot = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(pilot)


class GuardedPilotTests(unittest.TestCase):
    def test_infrastructure_failure_stops_pilot(self):
        for status in ("invalid", "checker_failed", "output_limit"):
            with self.subTest(status=status):
                self.assertEqual(pilot.stop_reason({"status": status}), status)

    def test_unproved_and_budget_expiry_do_not_stop_pilot(self):
        for producer_status in ("completed", "timeout"):
            self.assertIsNone(pilot.stop_reason({"status": "completed", "proved_count": 0,
                "producer": {"status": producer_status, "elapsed_ms": 1000}}))

    def test_early_launch_failure_is_not_repeated_across_matrix(self):
        result = {"status": "completed", "proved_count": 0,
                  "producer": {"status": "failed", "elapsed_ms": 1000}}
        self.assertEqual(pilot.stop_reason(result), "early_producer_failure")
        result["proved_count"] = 1
        self.assertIsNone(pilot.stop_reason(result))
        result["proved_count"] = 0
        result["producer"]["elapsed_ms"] = 120_000
        self.assertIsNone(pilot.stop_reason(result))


if __name__ == "__main__":
    unittest.main()
