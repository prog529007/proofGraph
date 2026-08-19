from __future__ import annotations

import ast
from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.canonical import (
    canonical_json_bytes,
    record_digest,
    sha256_digest,
)
import proofgraph_spider_research.blind35 as blind35
from proofgraph_spider_research.blind35 import (
    BLIND35_CLASSIFICATION,
    BLIND35_EXPERIMENT_ID,
    BLIND35_NODE_LIMIT,
    BLIND35_REPORT_TYPE,
    Blind35ExperimentError,
    PREREGISTRATION_COMMIT,
    PREREGISTRATION_DIGEST,
    PREREGISTRATION_PATH,
    PREREGISTRATION_PAYLOAD_DIGEST,
    TARGET_INSTANCE_PAYLOAD_DIGEST,
    build_blind35_report,
    load_blind35_preregistration,
    render_blind35_report,
    run_blind35,
)
from proofgraph_spider_research.single_experiment import (
    INDEPENDENT_CHECKER_SOURCE_DIGEST,
    PRIMARY_CHECKER_SOURCE_DIGEST,
    SEARCH_SOURCE_DIGEST,
    SINGLE_EXPERIMENT_REPORT_TYPE,
    SingleSpiderExperimentRun,
)


ROOT = Path(__file__).resolve().parents[1]
_DIGEST = sha256_digest(b"blind-35-mocked-report-record")


def _stub_run(worker_call_count: int = 1) -> SingleSpiderExperimentRun:
    """Make an exact run-typed sentinel without constructing campaign state."""

    run = object.__new__(SingleSpiderExperimentRun)
    object.__setattr__(run, "config", None)
    object.__setattr__(run, "plan_payload_digest", PREREGISTRATION_PAYLOAD_DIGEST)
    object.__setattr__(run, "campaign", None)
    object.__setattr__(run, "worker_call_count", worker_call_count)
    return run


def _generic_report(outcome: str) -> dict[str, object]:
    preregistration = load_blind35_preregistration()
    config = preregistration.config
    report: dict[str, object] = {
        "ambient_runtime_content_frozen": False,
        "authority_effect": "none",
        "authoritative_status_created": False,
        "campaign_digest": _DIGEST,
        "checker_identity_digest": config.checker_identity_digest(
            PREREGISTRATION_PAYLOAD_DIGEST
        ),
        "classification": BLIND35_CLASSIFICATION,
        "closure_created": False,
        "completed_steps": 1,
        "configured_certificate_verification_paths": ["independent", "primary"],
        "config_payload_digest": config.payload_digest,
        "evidence": None,
        "execution_boundary": "in_process_poc",
        "experiment_id": BLIND35_EXPERIMENT_ID,
        "failed_steps": 1,
        "independent_checker_source_digest": INDEPENDENT_CHECKER_SOURCE_DIGEST,
        "instance_payload_digest": TARGET_INSTANCE_PAYLOAD_DIGEST,
        "mathematical_novelty_claimed": False,
        "negative_evidence_created": False,
        "node_limit": BLIND35_NODE_LIMIT,
        "nodes_visited": None,
        "observation_payload_digest": None,
        "originality_claimed": False,
        "outcome": outcome,
        "plan_payload_digest": PREREGISTRATION_PAYLOAD_DIGEST,
        "primary_checker_source_digest": PRIMARY_CHECKER_SOURCE_DIGEST,
        "protocol_completed": False,
        "python_executable_digest": _DIGEST,
        "python_implementation": "cpython",
        "python_version": "3.test",
        "repository_contents_withheld": False,
        "root_claim_digest": _DIGEST,
        "schema_version": 1,
        "search_source_digest": SEARCH_SOURCE_DIGEST,
        "statement_artifact_digest": _DIGEST,
        "statement_payload_digest": _DIGEST,
        "stop_reason": "no_actions",
        "type": SINGLE_EXPERIMENT_REPORT_TYPE,
        "universal_claim_created": False,
        "verification_paths": [],
        "worker_identity_digest": config.worker_identity_digest(
            PREREGISTRATION_PAYLOAD_DIGEST
        ),
    }
    if outcome == "found":
        report.update(
            {
                "evidence": {
                    "certificate_artifact_digest": _DIGEST,
                    "certificate_payload_digest": _DIGEST,
                    "edge_digest": _DIGEST,
                },
                "failed_steps": 0,
                "nodes_visited": 73,
                "observation_payload_digest": _DIGEST,
                "protocol_completed": True,
                "verification_paths": ["independent", "primary"],
            }
        )
    elif outcome == "node_limit":
        report.update(
            {
                "nodes_visited": BLIND35_NODE_LIMIT,
                "observation_payload_digest": _DIGEST,
                "protocol_completed": True,
            }
        )
    elif outcome == "exhausted":
        report.update(
            {
                "nodes_visited": 913,
                "observation_payload_digest": _DIGEST,
                "protocol_completed": True,
            }
        )
    elif outcome != "failed_without_checked_observation":
        raise AssertionError(f"unsupported mocked outcome: {outcome}")
    return report


class Blind35RunnerTests(unittest.TestCase):
    def test_loader_binds_exact_committed_plan_without_search(self) -> None:
        with patch(
            "proofgraph_spider_research.single_experiment.search_graceful_spider",
            side_effect=AssertionError("loader must not execute the blind target"),
        ) as search:
            preregistration = load_blind35_preregistration()

        self.assertEqual(preregistration.payload, PREREGISTRATION_PATH.read_bytes())
        self.assertEqual(
            sha256_digest(preregistration.payload),
            PREREGISTRATION_PAYLOAD_DIGEST,
        )
        self.assertEqual(preregistration.payload_digest, PREREGISTRATION_PAYLOAD_DIGEST)
        self.assertEqual(preregistration.preregistration_digest, PREREGISTRATION_DIGEST)
        self.assertEqual(preregistration.commit, PREREGISTRATION_COMMIT)
        self.assertEqual(preregistration.payload[-1:], b"\n")
        self.assertNotEqual(preregistration.payload[-2:], b"\n\n")
        self.assertEqual(
            preregistration.config.instance.arm_lengths,
            (2, 2, 5, 8, 9, 9),
        )
        self.assertEqual(
            preregistration.config.instance.payload_digest,
            TARGET_INSTANCE_PAYLOAD_DIGEST,
        )
        self.assertEqual(preregistration.config.node_limit, BLIND35_NODE_LIMIT)
        self.assertEqual(
            preregistration.config.classification,
            BLIND35_CLASSIFICATION,
        )
        search.assert_not_called()

    def test_loader_rejects_byte_semantic_and_campaign_mutations(self) -> None:
        original = PREREGISTRATION_PATH.read_bytes()
        value = json.loads(original)
        self.assertEqual(
            record_digest(value, "preregistration_digest"),
            PREREGISTRATION_DIGEST,
        )
        with tempfile.TemporaryDirectory(prefix="proofgraph-blind35-plan-test-") as td:
            path = Path(td) / "preregistration.json"

            extra_lf = original + b"\n"
            path.write_bytes(extra_lf)
            with patch.object(
                blind35,
                "PREREGISTRATION_PAYLOAD_DIGEST",
                sha256_digest(extra_lf),
            ):
                with self.assertRaises(Blind35ExperimentError):
                    load_blind35_preregistration(path)

            wrong_semantic = deepcopy(value)
            wrong_semantic["preregistration_digest"] = _DIGEST
            payload = canonical_json_bytes(wrong_semantic) + b"\n"
            path.write_bytes(payload)
            with patch.object(
                blind35,
                "PREREGISTRATION_PAYLOAD_DIGEST",
                sha256_digest(payload),
            ):
                with self.assertRaisesRegex(
                    Blind35ExperimentError,
                    "semantic digest",
                ):
                    load_blind35_preregistration(path)

            changed_campaign = deepcopy(value)
            changed_campaign["campaign"]["retry_count"] = 1
            changed_digest = record_digest(
                changed_campaign,
                "preregistration_digest",
            )
            changed_campaign["preregistration_digest"] = changed_digest
            payload = canonical_json_bytes(changed_campaign) + b"\n"
            path.write_bytes(payload)
            with (
                patch.object(
                    blind35,
                    "PREREGISTRATION_PAYLOAD_DIGEST",
                    sha256_digest(payload),
                ),
                patch.object(
                    blind35,
                    "PREREGISTRATION_DIGEST",
                    changed_digest,
                ),
            ):
                with self.assertRaisesRegex(
                    Blind35ExperimentError,
                    "campaign",
                ):
                    load_blind35_preregistration(path)

    def test_fresh_run_delegates_exact_config_and_full_lf_plan_once(self) -> None:
        returned = _stub_run()
        with tempfile.TemporaryDirectory(prefix="proofgraph-blind35-parent-") as td:
            runtime = Path(td) / "fresh-runtime"
            with (
                patch.object(
                    blind35,
                    "run_single_spider_experiment",
                    return_value=returned,
                ) as generic_runner,
                patch(
                    "proofgraph_spider_research.single_experiment."
                    "search_graceful_spider",
                    side_effect=AssertionError("mocked blind run must not search"),
                ) as search,
            ):
                actual = run_blind35(runtime)

            self.assertIs(actual, returned)
            self.assertTrue(runtime.is_dir())
            generic_runner.assert_called_once()
            args, kwargs = generic_runner.call_args
            self.assertEqual(args[0], runtime)
            self.assertEqual(args[1], load_blind35_preregistration().config)
            self.assertEqual(
                kwargs,
                {"plan_payload": PREREGISTRATION_PATH.read_bytes()},
            )
            self.assertEqual(
                sha256_digest(kwargs["plan_payload"]),
                PREREGISTRATION_PAYLOAD_DIGEST,
            )
            self.assertTrue(kwargs["plan_payload"].endswith(b"\n"))
            search.assert_not_called()

    def test_run_refuses_existing_or_repository_related_runtime(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-blind35-parent-") as td:
            existing = Path(td) / "existing"
            existing.mkdir()
            with patch.object(blind35, "run_single_spider_experiment") as runner:
                with self.assertRaisesRegex(Blind35ExperimentError, "fresh"):
                    run_blind35(existing)
                runner.assert_not_called()

        repository_descendant = ROOT / ".blind35-runtime-must-not-exist"
        self.assertFalse(repository_descendant.exists())
        with patch.object(blind35, "run_single_spider_experiment") as runner:
            for unsafe in (ROOT, repository_descendant, ROOT.parent):
                with self.subTest(path=unsafe):
                    with self.assertRaisesRegex(
                        Blind35ExperimentError,
                        "separate from the repository",
                    ):
                        run_blind35(unsafe)
            runner.assert_not_called()
        self.assertFalse(repository_descendant.exists())

    def test_run_rejects_zero_or_multiple_worker_calls(self) -> None:
        for count in (0, 2):
            with self.subTest(worker_call_count=count):
                with tempfile.TemporaryDirectory(
                    prefix="proofgraph-blind35-parent-"
                ) as td:
                    runtime = Path(td) / "fresh-runtime"
                    with patch.object(
                        blind35,
                        "run_single_spider_experiment",
                        return_value=_stub_run(count),
                    ):
                        with self.assertRaisesRegex(
                            Blind35ExperimentError,
                            "exactly one",
                        ):
                            run_blind35(runtime)

    def test_execution_error_is_inconclusive_and_runtime_cannot_be_reused(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-blind35-parent-") as td:
            runtime = Path(td) / "fresh-runtime"
            with patch.object(
                blind35,
                "run_single_spider_experiment",
                side_effect=RuntimeError("mocked execution failure"),
            ) as generic_runner:
                with self.assertRaisesRegex(
                    Blind35ExperimentError,
                    "must not be reused",
                ):
                    run_blind35(runtime)
            generic_runner.assert_called_once()
            self.assertTrue(runtime.is_dir())

            with patch.object(blind35, "run_single_spider_experiment") as retry:
                with self.assertRaisesRegex(Blind35ExperimentError, "fresh"):
                    run_blind35(runtime)
                retry.assert_not_called()

    def test_report_routes_only_the_four_preregistered_shapes(self) -> None:
        expected = {
            "found": "dual_checked_singleton_research_evidence",
            "node_limit": "unresolved_non_authorizing",
            "exhausted": "unresolved_non_authorizing",
            "failed_without_checked_observation": (
                "failed_inconclusive_non_authorizing"
            ),
        }
        run = SimpleNamespace(worker_call_count=1)
        for outcome, interpretation in expected.items():
            with self.subTest(outcome=outcome):
                generic = _generic_report(outcome)
                with patch.object(
                    blind35,
                    "build_single_spider_experiment_report",
                    return_value=generic,
                ):
                    report = build_blind35_report(run, Path("unused-mocked-runtime"))
                self.assertEqual(report["type"], BLIND35_REPORT_TYPE)
                self.assertEqual(
                    report["generic_report_type"],
                    SINGLE_EXPERIMENT_REPORT_TYPE,
                )
                self.assertEqual(report["preregistered_acceptance"], interpretation)
                self.assertEqual(
                    report["preregistration_commit"],
                    PREREGISTRATION_COMMIT,
                )
                self.assertEqual(
                    report["preregistration_digest"],
                    PREREGISTRATION_DIGEST,
                )
                self.assertEqual(
                    report["preregistration_payload_digest"],
                    PREREGISTRATION_PAYLOAD_DIGEST,
                )
                self.assertTrue(report["registered_before_target_execution"])
                self.assertTrue(report["larger_budget_requires_new_preregistration"])
                self.assertEqual(report["worker_call_count"], 1)
                self.assertEqual(report["authority_effect"], "none")
                self.assertTrue(
                    all(item is False for item in report["nonclaims"].values())
                )
                self.assertFalse(report["negative_evidence_created"])
                self.assertFalse(report["universal_claim_created"])

    def test_report_rejects_spliced_or_authorizing_shapes(self) -> None:
        run = SimpleNamespace(worker_call_count=1)
        mutations: list[dict[str, object]] = []

        report = _generic_report("node_limit")
        report["evidence"] = {
            "certificate_artifact_digest": _DIGEST,
            "certificate_payload_digest": _DIGEST,
            "edge_digest": _DIGEST,
        }
        mutations.append(report)

        report = _generic_report("found")
        report["negative_evidence_created"] = True
        mutations.append(report)

        report = _generic_report("failed_without_checked_observation")
        report["completed_steps"] = 0
        mutations.append(report)

        report = _generic_report("exhausted")
        report["unexpected"] = False
        mutations.append(report)

        for index, mutation in enumerate(mutations):
            with self.subTest(index=index):
                with patch.object(
                    blind35,
                    "build_single_spider_experiment_report",
                    return_value=mutation,
                ):
                    with self.assertRaises(Blind35ExperimentError):
                        build_blind35_report(run, Path("unused-mocked-runtime"))

        with patch.object(
            blind35,
            "build_single_spider_experiment_report",
        ) as generic_builder:
            with self.assertRaisesRegex(Blind35ExperimentError, "one fresh"):
                build_blind35_report(
                    SimpleNamespace(worker_call_count=0),
                    Path("unused-mocked-runtime"),
                )
            generic_builder.assert_not_called()

    def test_inconclusive_node_counts_follow_the_preregistered_semantics(self) -> None:
        run = SimpleNamespace(worker_call_count=1)

        for nodes_visited in (1, 913, BLIND35_NODE_LIMIT):
            with self.subTest(outcome="exhausted", nodes_visited=nodes_visited):
                generic = _generic_report("exhausted")
                generic["nodes_visited"] = nodes_visited
                with patch.object(
                    blind35,
                    "build_single_spider_experiment_report",
                    return_value=generic,
                ):
                    report = build_blind35_report(
                        run,
                        Path("unused-mocked-runtime"),
                    )
                self.assertEqual(report["outcome"], "exhausted")

        invalid_cases = (
            ("exhausted", 0),
            ("exhausted", BLIND35_NODE_LIMIT + 1),
            ("exhausted", True),
            ("node_limit", BLIND35_NODE_LIMIT - 1),
        )
        for outcome, nodes_visited in invalid_cases:
            with self.subTest(outcome=outcome, nodes_visited=nodes_visited):
                generic = _generic_report(outcome)
                generic["nodes_visited"] = nodes_visited
                with patch.object(
                    blind35,
                    "build_single_spider_experiment_report",
                    return_value=generic,
                ):
                    with self.assertRaises(Blind35ExperimentError):
                        build_blind35_report(
                            run,
                            Path("unused-mocked-runtime"),
                        )

    def test_render_is_canonical_lf_and_tests_never_call_target_search(self) -> None:
        generic = _generic_report("exhausted")
        run = SimpleNamespace(worker_call_count=1)
        with (
            patch.object(
                blind35,
                "build_single_spider_experiment_report",
                return_value=generic,
            ),
            patch(
                "proofgraph_spider_research.single_experiment.search_graceful_spider",
                side_effect=AssertionError("report tests must not search"),
            ) as search,
        ):
            payload = render_blind35_report(run, Path("unused-mocked-runtime"))
        self.assertEqual(payload, canonical_json_bytes(json.loads(payload)) + b"\n")
        search.assert_not_called()

        for relative_path in (
            "src/proofgraph_spider_research/blind35.py",
            "tests/test_spider_blind35_runner.py",
        ):
            source = ROOT / relative_path
            tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
            self.assertFalse(
                any(
                    isinstance(node, ast.ImportFrom)
                    and node.module == "proofgraph_spiders.search"
                    for node in ast.walk(tree)
                )
            )
            self.assertFalse(
                any(
                    isinstance(node, ast.Call)
                    and (
                        (
                            isinstance(node.func, ast.Name)
                            and node.func.id == "search_graceful_spider"
                        )
                        or (
                            isinstance(node.func, ast.Attribute)
                            and node.func.attr == "search_graceful_spider"
                        )
                    )
                    for node in ast.walk(tree)
                )
            )


if __name__ == "__main__":
    unittest.main()
