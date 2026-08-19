from __future__ import annotations

import ast
import base64
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_spider_research.frontier_workbench import SpiderFrontierPlan
from proofgraph_spiders.graceful import verify_graceful_labeling
from proofgraph_spiders.independent import verify_graceful_labeling_independent
from proofgraph_spiders.models import GracefulLabelingCertificate


ROOT = Path(__file__).resolve().parents[1]
RESULT_ROOT = ROOT / "benchmarks" / "poc" / "spider_frontier_exact18"
EXACT_PROFILES = (
    (2, 2, 2, 2, 2, 8),
    (2, 2, 2, 2, 3, 7),
    (2, 2, 2, 2, 4, 6),
    (2, 2, 2, 2, 5, 5),
    (2, 2, 2, 3, 3, 6),
    (2, 2, 2, 3, 4, 5),
    (2, 2, 2, 4, 4, 4),
    (2, 2, 3, 3, 3, 5),
    (2, 2, 3, 3, 4, 4),
    (2, 3, 3, 3, 3, 4),
    (3, 3, 3, 3, 3, 3),
)


def _canonical_lf_object(path: Path) -> dict[str, object]:
    payload = path.read_bytes()
    if not payload.endswith(b"\n") or payload.endswith(b"\n\n"):
        raise AssertionError(f"{path} must have exactly one final LF")
    decoded = json.loads(payload)
    if payload != canonical_json_bytes(decoded) + b"\n":
        raise AssertionError(f"{path} is not canonical JSON plus one LF")
    return decoded


class SpiderFrontierExact18ResultTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.plan_object = _canonical_lf_object(RESULT_ROOT / "plan.json")
        cls.plan = SpiderFrontierPlan.from_bytes(
            canonical_json_bytes(cls.plan_object)
        )
        cls.report = _canonical_lf_object(RESULT_ROOT / "result.json")
        cls.bundle = _canonical_lf_object(RESULT_ROOT / "certificates.json")

    def test_plan_and_report_are_exact_nonclaiming_frontier_records(self) -> None:
        self.assertEqual(
            self.plan.experiment_id,
            "proofgraph.spiders.research.frontier-exact18/1",
        )
        self.assertEqual(
            self.plan.classification,
            "known-non-blind-local-checked-frontier-extension",
        )
        self.assertEqual(len(self.plan.targets), 11)
        self.assertEqual(
            tuple(target.arm_lengths for target in self.plan.targets),
            EXACT_PROFILES,
        )
        self.assertTrue(all(target.edge_count == 18 for target in self.plan.targets))
        self.assertEqual(self.plan.node_limit, 2_000)
        self.assertEqual(
            self.report["plan_payload_digest"],
            sha256_digest(self.plan.to_bytes()),
        )
        self.assertEqual(self.report["target_count"], 11)
        self.assertEqual(len(self.report["profiles"]), 11)
        self.assertEqual(self.report["experiment_id"], self.plan.experiment_id)
        self.assertEqual(self.report["classification"], self.plan.classification)
        self.assertEqual(
            self.report["selection_profile"],
            self.plan.to_dict()["selection_profile"],
        )
        self.assertEqual(
            self.report["single_experiment_helper_profile"],
            self.plan.to_dict()["single_experiment_helper_profile"],
        )
        self.assertEqual(
            self.report["single_experiment_source_digest"],
            self.plan.to_dict()["single_experiment_source_digest"],
        )
        self.assertEqual(self.report["completed_steps"], 11)
        self.assertEqual(self.report["checked_instance_count"], 11)
        self.assertEqual(self.report["failed_steps"], 0)
        self.assertEqual(self.report["inconclusive_count"], 0)
        self.assertEqual(self.report["stop_reason"], "no_actions")
        self.assertTrue(self.report["protocol_completed"])
        self.assertFalse(self.report["measured_solver_hardness_used"])
        self.assertEqual(
            self.report["selection_role"],
            "deterministic-structural-proxy-not-measured-hardness",
        )
        self.assertEqual(
            tuple(item["selection_ordinal"] for item in self.report["profiles"]),
            tuple(range(11)),
        )
        self.assertEqual(
            tuple(
                item["instance_payload_digest"]
                for item in self.report["profiles"]
            ),
            tuple(target.payload_digest for target in self.plan.ordered_targets),
        )
        for key in (
            "authoritative_status_created",
            "closure_created",
            "mathematical_novelty_claimed",
            "negative_evidence_created",
            "originality_claimed",
            "repository_contents_withheld",
            "universal_claim_created",
        ):
            self.assertIs(self.report[key], False, key)

    def test_all_retained_certificates_replay_through_both_checkers(self) -> None:
        self.assertEqual(
            set(self.bundle),
            {
                "authority_effect",
                "certificates",
                "closure_created",
                "experiment_id",
                "plan_payload_digest",
                "schema_version",
                "type",
                "universal_claim_created",
            },
        )
        self.assertEqual(self.bundle["authority_effect"], "none")
        self.assertIs(self.bundle["closure_created"], False)
        self.assertIs(self.bundle["universal_claim_created"], False)
        self.assertIs(type(self.bundle["schema_version"]), int)
        self.assertEqual(self.bundle["schema_version"], 1)
        self.assertEqual(self.bundle["experiment_id"], self.plan.experiment_id)
        self.assertEqual(
            self.bundle["plan_payload_digest"], self.report["plan_payload_digest"]
        )
        self.assertEqual(
            self.bundle["type"],
            "proofgraph.spider-research.frontier-certificate-bundle/1",
        )
        profiles = {
            item["instance_payload_digest"]: item
            for item in self.report["profiles"]
        }
        instances = {target.payload_digest: target for target in self.plan.targets}
        rows = self.bundle["certificates"]
        self.assertEqual(len(rows), 11)
        self.assertEqual(set(profiles), set(instances))
        self.assertEqual(
            {row["instance_payload_digest"] for row in rows},
            set(instances),
        )
        with patch(
            "proofgraph_spider_research.single_experiment.search_graceful_spider",
            side_effect=AssertionError("offline replay must not execute search"),
        ) as search:
            for row in rows:
                self.assertEqual(
                    set(row),
                    {
                        "artifact_digest",
                        "certificate_payload_base64",
                        "certificate_payload_digest",
                        "instance_payload_digest",
                    },
                )
                payload = base64.b64decode(
                    row["certificate_payload_base64"], validate=True
                )
                self.assertEqual(
                    sha256_digest(payload), row["certificate_payload_digest"]
                )
                certificate = GracefulLabelingCertificate.from_bytes(payload)
                instance = instances[row["instance_payload_digest"]]
                profile = profiles[instance.payload_digest]
                self.assertEqual(
                    certificate.instance_payload_digest, instance.payload_digest
                )
                self.assertEqual(profile["outcome"], "found")
                self.assertLessEqual(profile["nodes_visited"], self.plan.node_limit)
                self.assertEqual(
                    profile["evidence"]["artifact_digest"], row["artifact_digest"]
                )
                self.assertEqual(
                    profile["evidence"]["certificate_payload_digest"],
                    row["certificate_payload_digest"],
                )
                self.assertTrue(verify_graceful_labeling(instance, certificate))
                self.assertTrue(
                    verify_graceful_labeling_independent(instance, certificate)
                )
            search.assert_not_called()

    def test_retained_result_test_cannot_execute_search_or_campaign(self) -> None:
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        imported_names = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
        }
        self.assertNotIn("search_graceful_spider", imported_names)
        self.assertNotIn("run_spider_frontier_workbench", imported_names)


if __name__ == "__main__":
    unittest.main()
