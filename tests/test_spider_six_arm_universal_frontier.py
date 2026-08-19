from __future__ import annotations

from dataclasses import fields, is_dataclass, replace
import json
from pathlib import Path
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.graph import ClaimGraph, EvidenceEdgeKind
from proofgraph.models import (
    Claim,
    ClaimStatus,
    ClosureRecord,
    EvidenceEdge,
    ScopeRef,
)
from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_spiders.models import SixArmSpiderInstance
from proofgraph_spiders.universal_frontier import (
    ACTION_KINDS,
    ExactCounterexampleScope,
    FRONTIER_PROFILE,
    NO_AUTHORITY_EFFECT,
    PlanningDependency,
    UNTRUSTED_LLM_PRODUCER,
    UniversalCampaignSeed,
    default_universal_campaign_seed,
)


ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "problems" / "spider_six_arm_universal"


def _digest(label: str) -> str:
    return sha256_digest(label.encode("ascii"))


def _walk(value: object):
    yield value
    if is_dataclass(value) and not isinstance(value, type):
        for item in fields(value):
            yield from _walk(getattr(value, item.name))
    elif isinstance(value, (tuple, list)):
        for item in value:
            yield from _walk(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _walk(item)


class UniversalSpiderSourceTests(unittest.TestCase):
    def test_package_is_canonical_source_only_and_deliberately_not_loadable(self) -> None:
        required = {
            "README.md",
            "exact_negation.md",
            "frontier.seed.json",
            "literature.md",
            "problem.source.json",
            "statement.md",
        }
        self.assertEqual({path.name for path in PACKAGE.iterdir()}, required)
        for forbidden in (
            "problem.yaml",
            "acceptance_policy.yaml",
            "validator_registry.yaml",
            "validator_implementation.lock.json",
            "semantic_approval.json",
            "campaign_activation.json",
            "closure.json",
        ):
            self.assertFalse((PACKAGE / forbidden).exists(), forbidden)

        payload = (PACKAGE / "problem.source.json").read_bytes()
        source = json.loads(payload)
        self.assertEqual(payload, canonical_json_bytes(source))
        self.assertEqual(source["status"], "source-only-preapproval-unresolved")
        self.assertFalse(source["authority"])
        self.assertFalse(source["loadable_as_frozen_problem"])
        self.assertEqual(source["frontier_profile"], FRONTIER_PROFILE)
        self.assertEqual(source["parameters"]["minimum_arm_length"], 2)

        readme = (PACKAGE / "README.md").read_text(encoding="utf-8")
        self.assertIn("SOURCE-ONLY PREAPPROVAL; UNRESOLVED; INELIGIBLE", readme)
        self.assertIn("LLMs and search", readme)

    def test_checked_in_frontier_is_the_exact_canonical_default(self) -> None:
        payload = (PACKAGE / "frontier.seed.json").read_bytes()
        seed = default_universal_campaign_seed()
        self.assertEqual(payload, seed.to_bytes())
        self.assertEqual(UniversalCampaignSeed.from_bytes(payload), seed)
        self.assertEqual(seed.payload_digest, sha256_digest(payload))


class UniversalSpiderFrontierTests(unittest.TestCase):
    def setUp(self) -> None:
        self.seed = default_universal_campaign_seed()

    def test_root_freezes_exactly_six_sorted_arms_each_at_least_two(self) -> None:
        root = self.seed.root_scope
        self.assertEqual(root.quantifier, "forall")
        self.assertEqual(root.arm_count, 6)
        self.assertEqual(root.minimum_arm_length, 2)
        self.assertEqual(root.arm_order, "nondecreasing")
        self.assertEqual(
            ExactCounterexampleScope.for_instance(
                SixArmSpiderInstance(arm_lengths=(2, 2, 2, 2, 2, 3))
            ).arm_lengths,
            (2, 2, 2, 2, 2, 3),
        )
        for malformed in (
            (1, 2, 2, 2, 2, 2),
            (2, 2, 2, 2, 3, 2),
            (2, 2, 2, 2, 2),
        ):
            with self.subTest(malformed=malformed):
                with self.assertRaises(GraphSchemaError):
                    ExactCounterexampleScope(
                        arm_lengths=malformed,
                        instance_payload_digest=_digest("not-a-matching-instance"),
                    )

    def test_regions_dependencies_and_observations_stay_non_authoritative(self) -> None:
        self.assertEqual(len(self.seed.literature_subregions), 1)
        self.assertEqual(
            self.seed.literature_subregions[0].selector_profile,
            "all-six-arm-lengths-equal-v1",
        )
        self.assertEqual(self.seed.literature_subregions[0].review_state, "planning-unreviewed")
        reduction = self.seed.reduction_subregions[0]
        self.assertIn("five-arm", reduction.auxiliary_statement_profile)
        self.assertIn("hub-label-zero", reduction.auxiliary_statement_profile)
        self.assertTrue(reduction.formal_assembly_required)

        observations = {item.observation_id: item for item in self.seed.observations}
        local = observations["local-dfs-through-15-edges"]
        reported = observations["literature-report-through-34-edges"]
        self.assertEqual((local.maximum_total_edge_count, local.observed_profile_count), (15, 7))
        self.assertEqual(local.per_instance_node_limit, 2_000)
        self.assertEqual(
            (reported.maximum_total_edge_count, reported.observed_profile_count),
            (34, 2_235),
        )
        self.assertIsNone(reported.per_instance_node_limit)
        for observation in self.seed.observations:
            self.assertFalse(observation.authority)
            self.assertFalse(observation.confers_claim_status)
        with self.assertRaises(GraphSchemaError):
            replace(local, authority=True)
        with self.assertRaises(GraphSchemaError):
            replace(local, confers_claim_status=True)

    def test_planning_dependency_does_not_retain_a_mutable_work_list(self) -> None:
        original = self.seed.planning_dependencies[0]
        mutable_work = list(original.required_future_work)
        with self.assertRaises(GraphSchemaError):
            PlanningDependency(
                dependency_id=original.dependency_id,
                source_ref=original.source_ref,
                relation_profile=original.relation_profile,
                required_future_work=mutable_work,  # type: ignore[arg-type]
            )

        wire = original.to_dict()
        wire["required_future_work"] = tuple(original.required_future_work)
        with self.assertRaises(GraphSchemaError):
            PlanningDependency.from_dict(wire)

    def test_negative_shape_is_future_exact_compound_not_a_candidate(self) -> None:
        plan = self.seed.negative_compound_plan
        self.assertEqual(self.seed.exact_counterexample_scopes, ())
        self.assertIsNone(plan.candidate_scope)
        self.assertFalse(plan.candidate_present)
        self.assertFalse(plan.authority)
        self.assertFalse(plan.root_claim_established)
        self.assertEqual(
            plan.required_component_roles,
            ("instance", "graph", "encoding_manifest", "formula", "normalized_lrat"),
        )
        self.assertIn("strict-lrat-replay-independent-v1", plan.required_validation_routes)
        self.assertIn("lean-kernel", " ".join(plan.required_validation_routes))
        for field_name in ("required_component_roles", "required_validation_routes"):
            with self.subTest(field_name=field_name):
                wire = plan.to_dict()
                wire[field_name] = tuple(wire[field_name])
                with self.assertRaises(GraphSchemaError):
                    type(plan).from_dict(wire)

    def test_all_five_llm_actions_have_scopes_shapes_budgets_and_no_authority(self) -> None:
        self.assertEqual({item.action_kind for item in self.seed.strategy_actions}, ACTION_KINDS)
        for action in self.seed.strategy_actions:
            self.assertTrue(action.target_scope_ref)
            self.assertTrue(action.expected_evidence_profile)
            self.assertTrue(action.budget_ceilings)
            self.assertTrue(all(ceiling.maximum > 0 for ceiling in action.budget_ceilings))
            self.assertEqual(action.producer_trust, UNTRUSTED_LLM_PRODUCER)
            self.assertEqual(action.authority_effect, NO_AUTHORITY_EFFECT)
        with self.assertRaises(GraphSchemaError):
            replace(self.seed.strategy_actions[0], producer_trust="validator")
        with self.assertRaises(GraphSchemaError):
            replace(self.seed.strategy_actions[0], authority_effect="proved")

    def test_seed_creates_no_core_record_or_claim_status(self) -> None:
        self.assertFalse(self.seed.authority)
        self.assertFalse(self.seed.core_records_created)
        self.assertEqual(self.seed.proofgraph_records(), ())
        forbidden = (Claim, EvidenceEdge, ClosureRecord, ClaimStatus)
        self.assertFalse(any(isinstance(item, forbidden) for item in _walk(self.seed)))
        for dependency in self.seed.planning_dependencies:
            self.assertIsNone(dependency.core_edge_kind)
            self.assertIsNone(dependency.claim_status)
            self.assertFalse(dependency.authority)

        value = self.seed.planning_dependencies[0].to_dict()
        value["claim_status"] = "proved"
        with self.assertRaises(GraphSchemaError):
            PlanningDependency.from_dict(value)
        value["claim_status"] = None
        value["core_edge_kind"] = "formalizes"
        with self.assertRaises(GraphSchemaError):
            PlanningDependency.from_dict(value)

    def test_core_v1_tests_and_depends_on_edges_cannot_close_claims(self) -> None:
        scope = ScopeRef(
            domain_pack_and_version="proofgraph.spiders.universal.planning@1",
            normalized_scope_digest=_digest("root-scope"),
            scope_payload=self.seed.root_scope.to_dict(),
        )
        root = Claim(
            problem_version="six-arm-universal-preapproval-v1",
            kind="universal-gracefulness",
            statement_artifact_digest=_digest("root-statement"),
            logical_scope=scope,
        ).with_digest()
        child = Claim(
            problem_version=root.problem_version,
            kind="planning-auxiliary",
            statement_artifact_digest=_digest("planning-statement"),
            logical_scope=scope,
        ).with_digest()
        tests_edge = EvidenceEdge(
            kind=EvidenceEdgeKind.TESTS.value,
            parent_claim_digest=root.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(),
        ).with_digest()
        depends_edge = EvidenceEdge(
            kind=EvidenceEdgeKind.DEPENDS_ON.value,
            parent_claim_digest=root.claim_digest,
            child_claim_digests=(child.claim_digest,),
            evidence_artifact_digests=(),
        ).with_digest()
        graph = ClaimGraph((root, child), (tests_edge, depends_edge))
        for edge in (tests_edge, depends_edge):
            with self.subTest(kind=edge.kind):
                result = graph.structural_closure(
                    claim_digest=root.claim_digest,
                    supporting_edge_digest=edge.edge_digest,
                    requested_status=ClaimStatus.PROVED,
                    child_statuses={child.claim_digest: ClaimStatus.PROVED},
                    evidence_valid=True,
                    assembly_valid=True,
                    coverage_valid=True,
                )
                self.assertFalse(result.eligible)
                self.assertIsNone(result.status)
                self.assertIn("cannot close a claim", " ".join(result.reasons))


if __name__ == "__main__":
    unittest.main()
