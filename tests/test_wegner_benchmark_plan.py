"""Offline preparation/freeze checks; no models, cloud calls or discoveries."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.adaptive_codex import ADAPTIVE_MODEL_PROFILES
from proofgraph_research.experiment_adapters import allocation, producer_argv
from proofgraph_research.experiment_metrics import USAGE_FIELDS
from proofgraph_research.experiment_runner import schedule, sealed
from proofgraph_research.experiment_spec import ExperimentError, freeze, identity, inventory, read_json, validate, write_new


REPOSITORY = Path(__file__).resolve().parents[1]
PACKAGE = REPOSITORY / "benchmarks/wegner_delta4_2026_10_04"


def load_module(name):
    loader = importlib.util.spec_from_file_location(f"wegner_benchmark_{name}", PACKAGE / f"{name}.py")
    module = importlib.util.module_from_spec(loader)
    loader.loader.exec_module(module)
    return module


BUILD = load_module("build")
PREPARE = load_module("prepare_run")
SUMMARY = load_module("summarize_run")


class WegnerBenchmarkPlanTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        executable = Path(sys.executable).resolve()
        self.runtime = {name: executable for name in PREPARE.RUNTIME_NAMES}
        self.control, self.adaptive = self.root / "control-pool", self.root / "adaptive-pool"
        self.control.mkdir()
        self.adaptive.mkdir()

    def prepare(self, name="plan", **options):
        options.setdefault("baseline_auth_pool", self.control)
        options.setdefault("adaptive_auth_pool", self.adaptive)
        return PREPARE.prepare(self.root / name, REPOSITORY / "src", self.runtime, self.root, **options)

    def test_public_packet_is_identical_deterministic_and_honest_about_infinite_scope(self):
        first = BUILD.public_files()
        self.assertEqual(first, BUILD.public_files())
        self.assertEqual(BUILD.obligations(), {
            "universal11": {"kind": "manual-universal-theorem", "palette_size": 11},
            "new_reduction": {"kind": "manual-research-lemma"},
        })
        provenance = json.loads(first["provenance.json"])
        self.assertEqual(provenance["reported_starting_upper_bound"], 12)
        self.assertEqual(provenance["target_upper_bound"], 11)
        self.assertEqual(provenance["conjectured_upper_bound"], 9)
        self.assertFalse(provenance["finite_certificate_checks_establish_universal_planar_theorem"])
        self.assertFalse(provenance["upstream_software_is_vendored"])
        self.assertFalse(provenance["previous_run_findings_supplied"])
        self.assertNotIn(b"{{CAMPAIGN_HOURS}}", first["problem.txt"])
        self.assertEqual(first["wegner_certificate_tools.py"],
                         (REPOSITORY / "src/proofgraph_research/wegner_problem.py").read_bytes())
        self.assertEqual(first["source-lock.json"], (PACKAGE / "source-lock.json").read_bytes())

    def test_known_positive_and_negative_calibration_checks_have_no_novelty_authority(self):
        from proofgraph_research.wegner_problem import check_certificate, parse_certificate
        for name, payload in BUILD.calibration_files().items():
            candidate = parse_certificate(payload)
            if "rejected" in name:
                with self.subTest(name=name), self.assertRaises(ValueError):
                    check_certificate(candidate)
            else:
                receipt = check_certificate(candidate)
                self.assertEqual(receipt["status"], "checked")
                self.assertFalse(receipt["universal_11_proved"])
                self.assertFalse(receipt["novelty_assessed"])
                self.assertFalse(receipt["planarity_checked"])

    def test_full_day_same_capacity_up_to_four_parallel_researchers_and_hour_synthesis(self):
        spec = self.prepare()
        validate(spec)
        self.assertEqual(spec["knowledge"]["network"], "open")
        self.assertIsNone(spec["controls"]["admission_budget"])
        self.assertEqual(spec["budget"]["wall_time_ms"], 86_400_000)
        self.assertEqual(spec["budget"]["checker_time_ms"], 900_000)
        self.assertEqual([arm["workers"] for arm in spec["arms"]], [1, 4])
        self.assertEqual([arm["adapter"] for arm in spec["arms"]], ["adaptive-stream", "adaptive"])
        for arm in spec["arms"]:
            self.assertEqual(allocation(arm, spec["budget"])["instance_wall_time_ms"], 86_400_000)
            self.assertIsNone(arm["node_limit"])
            options = dict(zip(arm["options"][::2], arm["options"][1::2]))
            self.assertEqual(int(options["--node-memory-bytes"]) * arm["workers"], 48 * 1024**3)
            self.assertEqual(options["--node-swap-bytes"], "0")
            self.assertEqual(options["--model-profile"], "gpt-6.1-sol-xhigh")
            self.assertEqual(arm["model"], ADAPTIVE_MODEL_PROFILES["gpt-6.1-sol-xhigh"][1])
            request = {"inputs": str(self.root / "plan/inputs"), "artifacts": str(self.root / "artifacts"),
                       "network": "open", "output_bytes": 64 * 1024**2,
                       "allocation": allocation(arm, spec["budget"])}
            argv = producer_argv(arm, spec["tasks"][0], self.root / "request.json", request)
            self.assertEqual(argv[argv.index("--node-wall-time-ms") + 1], "5400000")
            self.assertEqual(argv[argv.index("--max-nodes") + 1], "unlimited")
            self.assertEqual(argv[argv.index("--max-depth") + 1], "unlimited")
        protocol = read_json(self.root / "plan/protocol.json")
        self.assertEqual(protocol["deadline_synthesis_reserve_ms"], 3_600_000)
        self.assertTrue(protocol["deadline_synthesis_inside_allocation"])
        self.assertFalse(protocol["raw_codex_control"])
        self.assertFalse(protocol["same_inference_budget"])
        self.assertFalse(protocol["all_obligations_success_is_meaningful"])
        self.assertFalse(protocol["finite_checked_evidence_is_novelty_score"])
        self.assertFalse(protocol["automatic_universal_theorem_scoring"])
        self.assertEqual(protocol["resources"]["single_stream"]["cpus"], "0-6,16-22")
        self.assertEqual(protocol["resources"]["adaptive4"]["cpus"], "7-13,23-29")

    def test_six_hour_calibration_variant_does_not_silently_promise_full_hour_reserve(self):
        self.prepare(hours=6)
        protocol = read_json(self.root / "plan/protocol.json")
        self.assertEqual(protocol["per_method_allocation_ms"], 21_600_000)
        self.assertEqual(protocol["deadline_synthesis_reserve_ms"], 2_160_000)

    def test_freeze_binds_exact_public_inputs_runtime_source_and_public_host_receipt(self):
        manifest = self.root / "public-host.json"
        write_new(manifest, {"profile": "offline-qualified-host-fixture", "contains_credentials": False})
        spec = self.prepare(host_manifest=manifest)
        record = freeze(spec, self.root / "frozen")
        task = record["spec"]["tasks"][0]
        self.assertEqual(set(task["inputs"]), set(BUILD.public_files()) | {
            "proofgraph-experiment-task.md", "host-manifest.json"})
        self.assertEqual(task["checker"]["argv"][-2:], ["proofgraph_research.wegner_experiment_checker", "{request}"])
        self.assertEqual(task["checker"]["bindings"][str((REPOSITORY / "src").resolve())], identity(REPOSITORY / "src"))
        self.assertEqual(task["checker"]["bindings"][str(manifest)], identity(manifest))
        protocol = read_json(self.root / "plan/protocol.json")
        for name, expected in protocol["input_digests"].items():
            self.assertEqual(sha256_digest((self.root / "plan/inputs" / name).read_bytes()), expected)
            self.assertEqual(task["inputs"][name]["digest"], expected)
        self.assertFalse(any("auth" in name for name in task["inputs"]))
        with self.assertRaises(FileExistsError):
            self.prepare()

    def test_authentication_contents_are_not_read_or_bound_and_pools_stay_separate(self):
        # These files are deliberately invalid auth: preparation must not inspect them.
        for pool in (self.control, self.adaptive):
            (pool / "auth.json").write_bytes(b"DO NOT READ OR FREEZE THIS PRIVATE FIXTURE")
        spec = self.prepare()
        for arm, pool in zip(spec["arms"], (self.control, self.adaptive)):
            self.assertEqual(arm["options"][arm["options"].index("--codex-auth-pool") + 1], str(pool))
            self.assertNotIn(str(pool), arm["command"]["bindings"])
        inputs = self.root / "plan/inputs"
        self.assertFalse(any(b"DO NOT READ" in file.read_bytes() for file in inputs.iterdir()))

    def test_invalid_resource_and_auth_declarations_fail_before_creating_destination(self):
        invalid = (
            {"hours": True}, {"adaptive_workers": 0}, {"research_memory_gib": 47},
            {"model_profile": "gpt-5.6-sol-max"}, {"adaptive_cpus": "6-12,22-28"},
            {"adaptive_cpus": "7-12,23-29"}, {"baseline_cpus": "00-6,16-22"},
            {"baseline_cpus": "0-0,16-22"}, {"baseline_cpus": "0-9000"},
            {"baseline_systemd_slice": "wrong.service"},
            {"adaptive_systemd_slice": "proofgraph-wegner-control.slice"},
            {"baseline_auth_pool": None}, {"adaptive_auth_pool": self.control},
            {"adaptive_auth_pool": self.root}, {"runtime_roots": [Path("/")]},
        )
        for index, options in enumerate(invalid):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.prepare(f"bad-{index}", **options)
            self.assertFalse((self.root / f"bad-{index}").exists())

    def test_resource_policy_changes_experiment_identity_without_changing_mathematics(self):
        first = freeze(self.prepare("first"), self.root / "first-frozen")
        second = freeze(self.prepare("second", baseline_cpus="0-13", adaptive_cpus="14-27"),
                        self.root / "second-frozen")
        self.assertNotEqual(first["digest"], second["digest"])
        self.assertEqual(first["spec"]["tasks"][0]["inputs"], second["spec"]["tasks"][0]["inputs"])

    def test_explicit_sequential_variant_preserves_same_math_and_memory_not_arm_overlap_rule(self):
        self.prepare(execution_mode="sequential", baseline_cpus="0-13", adaptive_cpus="0-13")
        self.assertEqual(read_json(self.root / "plan/protocol.json")["execution_mode"], "sequential")
        self.assertEqual(BUILD.public_files(), {
            file.name: file.read_bytes() for file in (self.root / "plan/inputs").iterdir()})


class WegnerBenchmarkSummaryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.base = Path(self.temporary.name).resolve()
        executable = Path(sys.executable).resolve()
        runtime = {key: executable for key in PREPARE.RUNTIME_NAMES}
        pools = [self.base / "control", self.base / "adaptive"]
        for pool in pools:
            pool.mkdir()
        spec = PREPARE.prepare(self.base / "plan", REPOSITORY / "src", runtime, self.base,
                               baseline_auth_pool=pools[0], adaptive_auth_pool=pools[1])
        self.root = self.base / "experiment"
        self.record = freeze(spec, self.root)
        self.rows = schedule(self.record["spec"])

    def trial(self, index=0, *, status="completed", proved=(), quota=None, candidates=None,
              producer_status="completed"):
        row = self.rows[index]
        trial = self.root / "trials" / row["id"]
        artifacts = trial / "artifacts"
        artifacts.mkdir(parents=True)
        candidates = candidates or {"candidate.json": {"text": "unreviewed proof prose"}}
        for name, candidate in candidates.items():
            write_new(artifacts / name, candidate)
        if quota is not None:
            native = artifacts / "000/campaign"
            native.mkdir(parents=True)
            write_new(native / "status.json", {
                "profile": "proofgraph.research.adaptive-local-status/1",
                "usage": {"wrap_up_started": quota},
                "diagnostic": "usage_limit_synthesis_complete" if quota else "deadline_synthesis_complete",
            })
        artifact_inventory = inventory(artifacts)
        check = trial / "check"
        check.mkdir()
        request = {
            "schema_version": 1, "experiment_digest": self.record["digest"], "task": row["task"],
            "inputs": str(check / "inputs"), "problem": "problem.txt", "artifacts": str(artifacts),
            "artifact_inventory": artifact_inventory, "obligations": sorted(SUMMARY.EXPECTED_SCOPES),
            "result": str(check / "verdict.json"),
        }
        write_new(check / "request.json", request)
        verdict = {
            "schema_version": 1, "request_digest": sha256_digest(canonical_json_bytes(request)),
            "obligations": {key: {"status": "proved" if key in proved else "unproved",
                                   "artifacts": [next(iter(candidates))] if key in proved else []}
                            for key in SUMMARY.EXPECTED_SCOPES},
        }
        receipt = {"request_digest": verdict["request_digest"], "process": {"status": "completed"},
                   "verdict": verdict}
        write_new(check / "receipt.json", sealed(receipt))
        usage = {key: None for key in USAGE_FIELDS}
        usage.update(input_tokens=100, output_tokens=20)
        result = {
            **row, "experiment_digest": self.record["digest"], "status": status,
            "success": False, "proved_count": len(proved), "obligation_count": 2,
            "allocation": {"instance_wall_time_ms": 86_400_000}, "usage": usage,
            "producer": {"status": producer_status}, "producer_elapsed_ms": 60_000,
            "checker_elapsed_ms": 1000, "trial_elapsed_ms": 61_000,
            "artifact_inventory": artifact_inventory,
            "check_receipt_digest": sha256_digest(canonical_json_bytes(receipt)),
            "native_usage": [{"coverage": "retained_records_only", "records": 1}],
        }
        write_new(trial / "result.json", sealed(result))
        return trial

    def test_prose_does_not_establish_general_bound_or_win(self):
        self.trial(candidates={"proof.json": {"theorem": "All graphs have an eleven-coloring", "qed": True}})
        summary = SUMMARY.summarize(self.root)
        row = summary["trials"][0]
        self.assertEqual(row["published_starting_upper_bound"], 12)
        self.assertFalse(row["universal_bound_automatically_improved"])
        self.assertTrue(summary["manual_review"]["required"])
        self.assertEqual(row["finite_evidence"]["coverage"]["unique_checked_certificates"], 0)
        self.assertNotIn("success_fraction", summary)
        self.assertIn("No automatic", SUMMARY.render(summary))

    def test_checked_certificate_scopes_and_aliases_are_reported_not_scored_as_theorems(self):
        candidate = json.loads(BUILD.calibration_files()["calibration-greedy.json"])
        self.trial(candidates={"known.json": candidate, "alias.json": candidate})
        row = SUMMARY.summarize(self.root)["trials"][0]
        evidence = row["finite_evidence"]
        self.assertEqual(evidence["coverage"]["unique_checked_certificates"], 1)
        self.assertEqual(evidence["coverage"]["recognised_certificate_artifact_aliases"], 2)
        self.assertEqual(evidence["evidence"][0]["artifacts"], ["alias.json", "known.json"])
        self.assertFalse(evidence["universal_11_proved"])
        self.assertFalse(evidence["novelty_assessed"])
        self.assertFalse(row["universal_bound_automatically_improved"])

    def test_failed_producer_retains_bounded_verified_partial_evidence(self):
        candidate = json.loads(BUILD.calibration_files()["calibration-rational.json"])
        self.trial(status="invalid", producer_status="failed", candidates={"partial.json": candidate})
        row = SUMMARY.summarize(self.root)["trials"][0]
        self.assertEqual(row["status"], "invalid")
        self.assertEqual(row["producer_status"], "failed")
        self.assertEqual(row["finite_evidence"]["coverage"]["unique_checked_certificates"], 1)

    def test_rejected_finite_candidate_retained_separately(self):
        candidate = json.loads(BUILD.calibration_files()["calibration-rejected-greedy.json"])
        self.trial(candidates={"bad-greedy.json": candidate})
        evidence = SUMMARY.summarize(self.root)["trials"][0]["finite_evidence"]
        self.assertEqual(evidence["coverage"]["unique_checked_certificates"], 0)
        self.assertEqual(evidence["coverage"]["unique_rejected_candidates"], 1)

    def test_quota_and_missingness_are_explicit_without_imputing_full_run(self):
        self.trial(quota=True)
        summary = SUMMARY.summarize(self.root)
        self.assertFalse(summary["all_planned_trials_have_results"])
        self.assertTrue(summary["trials"][0]["quota"]["reported_quota_truncation"])
        self.assertEqual(summary["trials"][1]["status"], "missing")
        self.assertIsNone(summary["trials"][1]["usage"])
        self.assertIn("truncated allocation", SUMMARY.render(summary))
        self.assertTrue(all(value["cost_usd"]["total"] is None for value in summary["usage_by_arm"].values()))

    def test_automatic_manual_theorem_promotion_is_quarantined(self):
        self.trial(proved=("universal11",))
        with self.assertRaisesRegex(ExperimentError, "automatically promoted"):
            SUMMARY.summarize(self.root)

    def test_tampered_artifacts_are_rejected_before_replay(self):
        trial = self.trial()
        (trial / "artifacts/candidate.json").write_bytes(b"{}")
        with self.assertRaisesRegex(ExperimentError, "trial evidence changed"):
            SUMMARY.summarize(self.root)

    def test_summary_is_read_only_and_ignores_unsealed_checker_claims(self):
        trial = self.trial()
        output = trial / "check/output"
        output.mkdir()
        write_new(output / "wegner-evidence.json", {"universal_11_proved": True, "evidence": []})
        before = inventory(self.root)
        summary = SUMMARY.summarize(self.root)
        SUMMARY.render(summary)
        self.assertEqual(inventory(self.root), before)
        self.assertFalse(summary["trials"][0]["universal_bound_automatically_improved"])


if __name__ == "__main__":
    unittest.main()
