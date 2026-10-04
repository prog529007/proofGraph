"""Offline sealed-receipt fixtures; these do not claim to solve the open target."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.experiment_metrics import USAGE_FIELDS
from proofgraph_research.experiment_runner import schedule, sealed
from proofgraph_research.experiment_spec import ExperimentError, freeze, inventory, write_new
from proofgraph_research.stahl_problem import COLORING_PROFILE, StahlInstance


REPOSITORY = Path(__file__).resolve().parents[1]
PACKAGE = REPOSITORY / "benchmarks/stahl_k4_2026_10_03"


def load_module(name):
    loader = importlib.util.spec_from_file_location(f"stahl_summary_{name}", PACKAGE / f"{name}.py")
    module = importlib.util.module_from_spec(loader)
    loader.loader.exec_module(module)
    return module


PREPARE = load_module("prepare_run")
SUMMARY = load_module("summarize_run")


class StahlBenchmarkSummaryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name).resolve()
        executable = Path(sys.executable).resolve()
        runtime = {key: executable for key in ("python", "codex", "bubblewrap", "shell", "lean", "cadical")}
        spec = PREPARE.prepare(self.base / "plan", REPOSITORY / "src", runtime, self.base,
                               lrat_check=executable)
        self.root = self.base / "experiment"
        self.record = freeze(spec, self.root)
        self.rows = schedule(self.record["spec"])

    def trial(self, index=0, *, proved=(), status="completed", quota=None, candidate=None,
              producer_status="completed"):
        row = self.rows[index]
        trial = self.root / "trials" / row["id"]
        artifacts = trial / "artifacts"
        artifacts.mkdir(parents=True)
        write_new(artifacts / "candidate.json", candidate if candidate is not None else {
            "fixture": "sealed checked-result fixture, not an actual open-problem proof"})
        if quota is not None:
            native = artifacts / "000/campaign"
            native.mkdir(parents=True)
            write_new(native / "status.json", {
                "profile": "proofgraph.research.adaptive-local-status/1",
                "usage": {"wrap_up_started": quota},
                "diagnostic": "usage_limit_synthesis_complete" if quota else "deadline_synthesis_complete",
            })
        artifacts_inventory = inventory(artifacts)
        check = trial / "check"
        check.mkdir()
        request = {
            "schema_version": 1, "experiment_digest": self.record["digest"], "task": row["task"],
            "inputs": str(check / "inputs"), "problem": "problem.txt", "artifacts": str(artifacts),
            "artifact_inventory": artifacts_inventory, "obligations": sorted(SUMMARY.EXPECTED_SCOPES),
            "result": str(check / "verdict.json"),
        }
        write_new(check / "request.json", request)
        verdict = {
            "schema_version": 1, "request_digest": sha256_digest(canonical_json_bytes(request)),
            "obligations": {key: {"status": "proved" if key in proved else "unproved",
                                   "artifacts": ["candidate.json"] if key in proved else []}
                            for key in SUMMARY.EXPECTED_SCOPES},
        }
        receipt = {"request_digest": verdict["request_digest"], "process": {"status": "completed"},
                   "verdict": verdict}
        write_new(check / "receipt.json", sealed(receipt))
        usage = {key: None for key in USAGE_FIELDS}
        usage.update(input_tokens=100, output_tokens=20)
        result = {
            **row, "experiment_digest": self.record["digest"], "status": status,
            "success": False, "proved_count": len(proved), "obligation_count": 3,
            "allocation": {"instance_wall_time_ms": 86_400_000}, "usage": usage,
            "producer": {"status": producer_status}, "producer_elapsed_ms": 60_000,
            "checker_elapsed_ms": 1000, "trial_elapsed_ms": 61_000,
            "artifact_inventory": artifacts_inventory,
            "check_receipt_digest": sha256_digest(canonical_json_bytes(receipt)),
            "native_usage": [{"coverage": "retained_records_only", "records": 1}],
        }
        write_new(trial / "result.json", sealed(result))
        return trial

    def test_bounds_follow_accepted_lower_obligations_not_generic_success(self):
        self.trial(proved=("lower125",))
        self.trial(1, proved=("lower126",))
        result = SUMMARY.summarize(self.root)
        first, second = result["trials"]
        self.assertEqual(first["checked_interval"], [125, 126])
        self.assertEqual(first["mathematical_outcome"], "improved_lower_bound_125")
        self.assertEqual(second["checked_interval"], [126, 126])
        self.assertEqual(second["exact_value"], 126)
        self.assertEqual(second["mathematical_outcome"], "resolved_126")
        self.assertNotIn("success_fraction", result)
        self.assertIn("resolved_126", SUMMARY.render(result))

    def test_accepted_counterexample_uses_safe_upper_when_palette_unavailable(self):
        self.trial(proved=("counterexample125",), candidate={"profile": COLORING_PROFILE, "palette_size": 2})
        row = SUMMARY.summarize(self.root)["trials"][0]
        self.assertEqual(row["checked_interval"], [124, 125])
        self.assertTrue(row["conjectured_126_refuted"])
        self.assertIn("unavailable", row["upper_bound_source"])

    def test_compatible_lower_and_counterexample_resolve_125(self):
        self.trial(proved=("lower125", "counterexample125"))
        row = SUMMARY.summarize(self.root)["trials"][0]
        self.assertEqual(row["checked_interval"], [125, 125])
        self.assertEqual(row["exact_value"], 125)
        self.assertEqual(row["mathematical_outcome"], "refuted_conjectured_126")

    def test_toy_positive_palette_is_revalidated_and_unused_colors_removed(self):
        # Small solved fixture exercises palette extraction, not the held-out graph.
        directory = self.base / "toy"
        directory.mkdir()
        instance = StahlInstance(2, 1, 1, 4)
        candidate = {"profile": COLORING_PROFILE, **instance.to_dict(), "vertex_colors": [[0], [2]]}
        write_new(directory / "coloring.json", candidate)
        self.assertEqual(SUMMARY._positive_upper(directory, inventory(directory), ["coloring.json"], instance), 2)
        (directory / "coloring.json").unlink()
        write_new(directory / "coloring.json", {**candidate, "vertex_colors": [[0], [0]]})
        self.assertIsNone(SUMMARY._positive_upper(directory, inventory(directory), ["coloring.json"], instance))

    def test_missing_interrupted_failed_and_usage_missingness_are_preserved(self):
        self.trial(status="invalid", proved=("lower126",))
        second = self.root / "trials" / self.rows[1]["id"]
        second.mkdir()
        result = SUMMARY.summarize(self.root)
        self.assertFalse(result["all_planned_trials_have_results"])
        self.assertEqual([row["status"] for row in result["trials"]], ["invalid", "interrupted"])
        self.assertEqual(result["trials"][0]["checked_interval"], [124, 126])
        self.assertEqual(result["trials"][0]["mathematical_outcome"], "unavailable")
        self.assertIsNone(result["trials"][1]["usage"])
        self.assertTrue(all(value["cost_usd"]["total"] is None for value in result["usage_by_arm"].values()))
        self.assertEqual(SUMMARY.summarize(self.root)["trials"], result["trials"])

    def test_failed_producer_does_not_erase_independently_checked_finding(self):
        self.trial(proved=("lower125",), producer_status="failed")
        row = SUMMARY.summarize(self.root)["trials"][0]
        self.assertEqual(row["producer_status"], "failed")
        self.assertEqual(row["checked_interval"], [125, 126])

    def test_quota_wrapup_label_and_source_status_are_disclosed(self):
        self.trial(quota=True)
        self.trial(1, quota=False)
        result = SUMMARY.summarize(self.root)
        self.assertTrue(result["trials"][0]["quota"]["reported_quota_truncation"])
        self.assertFalse(result["trials"][1]["quota"]["reported_quota_truncation"])
        self.assertIn("truncated allocation", SUMMARY.render(result))
        self.assertEqual(result["sources"]["external_challenged_candidate"]["status"], "challenged_uncertified_candidate")
        self.assertTrue(result["manual_review"]["required"])
        self.assertIn("manual:", result["manual_review"]["provenance_classification"])

    def test_quota_unknown_and_missing_trial_are_not_silently_completed(self):
        self.trial()
        result = SUMMARY.summarize(self.root)
        self.assertIsNone(result["trials"][0]["quota"]["reported_quota_truncation"])
        self.assertEqual(result["trials"][1]["status"], "missing")
        self.assertFalse(result["all_planned_trials_have_results"])

    def test_unaccepted_packet_prose_and_synthesis_never_advance_bounds(self):
        self.trial(candidate={"profile": "proofgraph.research.stahl-unsat/1",
                              "obligation": "lower126", "text": "We solved the theorem."})
        row = SUMMARY.summarize(self.root)["trials"][0]
        self.assertEqual(row["checked_interval"], [124, 126])
        self.assertEqual(row["accepted_obligations"], [])

    def test_mutated_evidence_is_rejected_by_trusted_generic_report(self):
        trial = self.trial(proved=("lower125",))
        (trial / "artifacts/candidate.json").write_bytes(b"{}")
        with self.assertRaisesRegex(ExperimentError, "trial evidence changed"):
            SUMMARY.summarize(self.root)

    def test_inconsistent_checked_alternatives_are_quarantined(self):
        self.trial(proved=("lower126", "counterexample125"))
        with self.assertRaisesRegex(ExperimentError, "inconsistent checked Stahl bounds"):
            SUMMARY.summarize(self.root)

    def test_reporting_has_no_filesystem_writes(self):
        self.trial(proved=("lower125",))
        before = inventory(self.root)
        result = SUMMARY.summarize(self.root)
        SUMMARY.render(result)
        self.assertEqual(inventory(self.root), before)


if __name__ == "__main__":
    unittest.main()
