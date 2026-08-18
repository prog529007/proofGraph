from __future__ import annotations

import ast
import base64
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, record_digest, sha256_digest
from proofgraph.models import EvidenceEdge
from proofgraph_spider_research.single_wire import InProcessSpiderSearchObservation
from proofgraph_spiders.graceful import verify_graceful_labeling
from proofgraph_spiders.independent import verify_graceful_labeling_independent
from proofgraph_spiders.models import (
    GracefulLabelingCertificate,
    SixArmSpiderInstance,
)


ROOT = Path(__file__).resolve().parents[1]
DIRECTORY = ROOT / "benchmarks" / "prospective" / "spider_blind_35"
PREREGISTRATION_PATH = DIRECTORY / "preregistration.json"
RESULT_PATH = DIRECTORY / "result.json"
CERTIFICATE_PATH = DIRECTORY / "certificate.json"

PREREGISTRATION_COMMIT = "47153ea7a64102057698fdd150f97be6c5f6916f"
RUNNER_COMMIT = "10cfa1013a320c11a52476e09f1231dba13ba8b2"
PREREGISTRATION_DIGEST = (
    "sha256:5c0e177561474ce12a4b535452c52a2aca2e7525863ee42265027f0e37899122"
)
PREREGISTRATION_PAYLOAD_DIGEST = (
    "sha256:bc7592144d69ec1528f714ba20be76ddd006c22324867884398ab0b1763f00bc"
)
REPORT_PAYLOAD_DIGEST = (
    "sha256:7680f6e4580465f69ea8457e227af11709ac471e02114b4b4f06e2dc36e36672"
)
TARGET_INSTANCE_PAYLOAD_DIGEST = (
    "sha256:f39741f8c8b0c644c8628ba50a142b29d3c0915ef0c9904b09e8fd2340e74fd9"
)
OBSERVATION_PAYLOAD_DIGEST = (
    "sha256:69b3d3780db0aebde65bfd8e6ac5f5b727bac6c3b897e368a62c9cf397c33d80"
)
CERTIFICATE_PAYLOAD_DIGEST = (
    "sha256:6f6b77de8a8c1df2098668ce6b5fe31fcd28164b27343f408f3716d613c333a1"
)
CERTIFICATE_ARTIFACT_DIGEST = (
    "sha256:595f9d371b42dc0004781c76977e86b6600bd20bc8b8600938b2aa3113a066ae"
)
EVIDENCE_EDGE_DIGEST = (
    "sha256:c4e7160b475fa1603ace7d684f213a34d1bfffe682537c249e4059fa9144a916"
)

_RESULT_FIELDS = frozenset(
    {
        "report",
        "report_stdout_payload_digest",
        "runner_commit",
        "schema_version",
        "target",
        "type",
    }
)
_CERTIFICATE_WRAPPER_FIELDS = frozenset(
    {"media_type", "payload_base64", "payload_digest", "schema_version", "type"}
)
_REPORT_FIELDS = frozenset(
    {
        "ambient_runtime_content_frozen",
        "authoritative_status_created",
        "authority_effect",
        "campaign_digest",
        "checker_identity_digest",
        "classification",
        "closure_created",
        "completed_steps",
        "config_payload_digest",
        "configured_certificate_verification_paths",
        "evidence",
        "execution_boundary",
        "experiment_id",
        "failed_steps",
        "generic_report_type",
        "independent_checker_source_digest",
        "instance_payload_digest",
        "larger_budget_requires_new_preregistration",
        "mathematical_novelty_claimed",
        "negative_evidence_created",
        "node_limit",
        "nodes_visited",
        "nonclaims",
        "observation_payload_digest",
        "originality_claimed",
        "outcome",
        "plan_payload_digest",
        "preregistered_acceptance",
        "preregistration_commit",
        "preregistration_digest",
        "preregistration_payload_digest",
        "primary_checker_source_digest",
        "protocol_completed",
        "python_executable_digest",
        "python_implementation",
        "python_version",
        "registered_before_target_execution",
        "repository_contents_withheld",
        "root_claim_digest",
        "schema_version",
        "search_source_digest",
        "statement_artifact_digest",
        "statement_payload_digest",
        "stop_reason",
        "type",
        "universal_claim_created",
        "verification_paths",
        "worker_call_count",
        "worker_identity_digest",
    }
)
_EVIDENCE_FIELDS = frozenset(
    {"certificate_artifact_digest", "certificate_payload_digest", "edge_digest"}
)
_TARGET_FIELDS = frozenset(
    {"arm_lengths", "edge_count", "instance_payload_digest", "vertex_count"}
)
_NONCLAIM_FIELDS = frozenset(
    {
        "adaptive_result_claimed",
        "authoritative_status_created",
        "closure_created",
        "family_coverage_claimed",
        "formalization_claimed",
        "literature_status_refreshed",
        "literature_through_34_locally_replayed",
        "mathematical_novelty_claimed",
        "negative_result_created",
        "originality_claimed",
        "repository_withholding_claimed",
        "sandbox_isolation_claimed",
        "universal_claim_created",
    }
)


def _load_canonical_lf(path: Path) -> dict[str, object]:
    payload = path.read_bytes()
    if not payload.endswith(b"\n") or payload.endswith(b"\n\n"):
        raise AssertionError(f"{path.name} must end in exactly one LF")
    value = json.loads(payload)
    if type(value) is not dict:
        raise AssertionError(f"{path.name} must contain exactly one object")
    if payload != canonical_json_bytes(value) + b"\n":
        raise AssertionError(f"{path.name} is not canonical JSON plus one LF")
    return value


def _retained_values() -> tuple[
    dict[str, object],
    dict[str, object],
    SixArmSpiderInstance,
    GracefulLabelingCertificate,
    bytes,
]:
    result = _load_canonical_lf(RESULT_PATH)
    wrapper = _load_canonical_lf(CERTIFICATE_PATH)
    if set(result) != _RESULT_FIELDS or set(wrapper) != _CERTIFICATE_WRAPPER_FIELDS:
        raise AssertionError("retained blind-35 wrapper fields changed")
    try:
        certificate_payload = base64.b64decode(
            wrapper["payload_base64"],
            validate=True,
        )
    except (TypeError, ValueError) as exc:
        raise AssertionError("retained certificate is not exact base64") from exc
    certificate = GracefulLabelingCertificate.from_bytes(certificate_payload)
    target = result["target"]
    if type(target) is not dict or set(target) != _TARGET_FIELDS:
        raise AssertionError("retained target binding changed")
    instance = SixArmSpiderInstance(tuple(target["arm_lengths"]))
    report = result["report"]
    if type(report) is not dict or set(report) != _REPORT_FIELDS:
        raise AssertionError("retained report fields changed")
    return result, wrapper, instance, certificate, certificate_payload


class SpiderBlind35RetainedResultTests(unittest.TestCase):
    def test_result_binds_preregistration_runner_and_exact_target(self) -> None:
        result, _, instance, certificate, _ = _retained_values()
        report = result["report"]
        target = result["target"]

        preregistration_payload = PREREGISTRATION_PATH.read_bytes()
        preregistration = json.loads(preregistration_payload)
        self.assertEqual(
            preregistration_payload,
            canonical_json_bytes(preregistration) + b"\n",
        )
        self.assertEqual(
            sha256_digest(preregistration_payload),
            PREREGISTRATION_PAYLOAD_DIGEST,
        )
        self.assertEqual(
            record_digest(preregistration, "preregistration_digest"),
            PREREGISTRATION_DIGEST,
        )
        self.assertEqual(
            preregistration["preregistration_digest"],
            PREREGISTRATION_DIGEST,
        )

        self.assertEqual(result["schema_version"], 1)
        self.assertEqual(
            result["type"],
            "proofgraph.spider-research.retained-blind-result/1",
        )
        self.assertEqual(result["runner_commit"], RUNNER_COMMIT)
        self.assertEqual(report["preregistration_commit"], PREREGISTRATION_COMMIT)
        self.assertEqual(report["preregistration_digest"], PREREGISTRATION_DIGEST)
        self.assertEqual(
            report["preregistration_payload_digest"],
            PREREGISTRATION_PAYLOAD_DIGEST,
        )
        self.assertEqual(report["plan_payload_digest"], PREREGISTRATION_PAYLOAD_DIGEST)
        self.assertTrue(report["registered_before_target_execution"])

        self.assertEqual(instance.arm_lengths, (2, 2, 5, 8, 9, 9))
        self.assertEqual(instance.edge_count, target["edge_count"])
        self.assertEqual(instance.edge_count, 35)
        self.assertEqual(instance.vertex_count, target["vertex_count"])
        self.assertEqual(instance.vertex_count, 36)
        self.assertEqual(instance.payload_digest, TARGET_INSTANCE_PAYLOAD_DIGEST)
        self.assertEqual(target["instance_payload_digest"], instance.payload_digest)
        self.assertEqual(report["instance_payload_digest"], instance.payload_digest)
        self.assertEqual(certificate.instance_payload_digest, instance.payload_digest)
        self.assertEqual(
            preregistration["target"]["arm_lengths"],
            list(instance.arm_lengths),
        )
        self.assertEqual(
            preregistration["target"]["instance_payload_digest"],
            instance.payload_digest,
        )

    def test_exact_report_and_certificate_payload_identities_are_retained(self) -> None:
        result, wrapper, _, certificate, certificate_payload = _retained_values()
        report = result["report"]
        report_payload = canonical_json_bytes(report) + b"\n"

        self.assertEqual(
            result["report_stdout_payload_digest"],
            REPORT_PAYLOAD_DIGEST,
        )
        self.assertEqual(sha256_digest(report_payload), REPORT_PAYLOAD_DIGEST)
        self.assertEqual(
            wrapper["type"],
            "proofgraph.spider-research.retained-certificate-payload/1",
        )
        self.assertEqual(
            wrapper["media_type"],
            "application/vnd.proofgraph.graceful-labeling+json",
        )
        self.assertEqual(wrapper["schema_version"], 1)
        self.assertEqual(wrapper["payload_digest"], CERTIFICATE_PAYLOAD_DIGEST)
        self.assertEqual(sha256_digest(certificate_payload), CERTIFICATE_PAYLOAD_DIGEST)
        self.assertEqual(
            base64.b64encode(certificate_payload).decode("ascii"),
            wrapper["payload_base64"],
        )
        self.assertEqual(certificate.to_bytes(), certificate_payload)
        self.assertEqual(certificate.payload_digest, CERTIFICATE_PAYLOAD_DIGEST)
        self.assertEqual(
            report["evidence"]["certificate_payload_digest"],
            CERTIFICATE_PAYLOAD_DIGEST,
        )
        self.assertEqual(
            report["observation_payload_digest"],
            OBSERVATION_PAYLOAD_DIGEST,
        )
        observation = InProcessSpiderSearchObservation(
            instance_payload_digest=report["instance_payload_digest"],
            node_limit=report["node_limit"],
            nodes_visited=report["nodes_visited"],
            status=report["outcome"],
            certificate_payload_digest=report["evidence"][
                "certificate_payload_digest"
            ],
        )
        self.assertEqual(observation.payload_digest, OBSERVATION_PAYLOAD_DIGEST)

    def test_certificate_replays_through_both_retained_verifiers_offline(self) -> None:
        _, _, instance, certificate, _ = _retained_values()
        with patch(
            "proofgraph_spider_research.single_experiment.search_graceful_spider",
            side_effect=AssertionError("offline result replay must never search"),
        ) as search:
            self.assertTrue(verify_graceful_labeling(instance, certificate))
            self.assertTrue(
                verify_graceful_labeling_independent(instance, certificate)
            )
        search.assert_not_called()

    def test_report_is_one_checked_singleton_edge_and_makes_no_broader_claim(self) -> None:
        result, _, _, _, _ = _retained_values()
        report = result["report"]
        evidence = report["evidence"]
        nonclaims = report["nonclaims"]

        self.assertTrue(report["protocol_completed"])
        self.assertEqual(
            report["type"],
            "proofgraph.spider-research.blind35-report/1",
        )
        self.assertEqual(
            report["generic_report_type"],
            "proofgraph.spider-research.single-experiment-report/1",
        )
        self.assertEqual(report["outcome"], "found")
        self.assertEqual(report["nodes_visited"], 86)
        self.assertEqual(report["node_limit"], 100_000)
        self.assertEqual(report["completed_steps"], 1)
        self.assertEqual(report["failed_steps"], 0)
        self.assertEqual(report["worker_call_count"], 1)
        self.assertEqual(report["stop_reason"], "no_actions")
        self.assertEqual(
            report["preregistered_acceptance"],
            "dual_checked_singleton_research_evidence",
        )
        self.assertEqual(report["verification_paths"], ["independent", "primary"])
        self.assertEqual(
            report["configured_certificate_verification_paths"],
            ["independent", "primary"],
        )

        self.assertIs(type(evidence), dict)
        self.assertEqual(set(evidence), _EVIDENCE_FIELDS)
        self.assertEqual(
            evidence,
            {
                "certificate_artifact_digest": CERTIFICATE_ARTIFACT_DIGEST,
                "certificate_payload_digest": CERTIFICATE_PAYLOAD_DIGEST,
                "edge_digest": EVIDENCE_EDGE_DIGEST,
            },
        )
        edge = EvidenceEdge(
            kind="tests",
            parent_claim_digest=report["root_claim_digest"],
            child_claim_digests=(),
            evidence_artifact_digests=(CERTIFICATE_ARTIFACT_DIGEST,),
        ).with_digest()
        self.assertEqual(edge.edge_digest, EVIDENCE_EDGE_DIGEST)
        self.assertEqual(edge.kind, "tests")
        self.assertEqual(edge.child_claim_digests, ())
        self.assertEqual(len(edge.evidence_artifact_digests), 1)

        self.assertIs(type(nonclaims), dict)
        self.assertEqual(set(nonclaims), _NONCLAIM_FIELDS)
        self.assertTrue(all(value is False for value in nonclaims.values()))
        self.assertEqual(report["authority_effect"], "none")
        for field in (
            "authoritative_status_created",
            "closure_created",
            "mathematical_novelty_claimed",
            "negative_evidence_created",
            "originality_claimed",
            "repository_contents_withheld",
            "universal_claim_created",
        ):
            with self.subTest(field=field):
                self.assertIs(report[field], False)

    def test_offline_result_test_contains_no_search_or_campaign_invocation(self) -> None:
        source = Path(__file__)
        tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
        self.assertFalse(
            any(
                isinstance(node, ast.ImportFrom)
                and node.module == "proofgraph_spiders.search"
                for node in ast.walk(tree)
            )
        )
        forbidden_calls = {
            "run_blind35",
            "run_single_spider_experiment",
            "search_graceful_spider",
        }
        calls = {
            node.func.id
            if isinstance(node.func, ast.Name)
            else node.func.attr
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, (ast.Name, ast.Attribute))
        }
        self.assertTrue(forbidden_calls.isdisjoint(calls))


if __name__ == "__main__":
    unittest.main()
