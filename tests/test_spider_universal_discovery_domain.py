from __future__ import annotations

from dataclasses import fields, is_dataclass, replace
import json
import os
from pathlib import Path
import subprocess
import sys
from types import MappingProxyType
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.domain_registry import DomainPackRegistry, DomainRegistryError
from proofgraph.models import Claim, ClaimStatus, ClosureRecord, EvidenceEdge
from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_spider_universal.artifacts import (
    CONSTRUCTION_VALIDATION_ROUTES,
    COUNTEREXAMPLE_VALIDATION_ROUTES,
    FORMAL_LEMMA_VALIDATION_ROUTES,
    DiscoverySubmission,
    NegativeCompoundComponents,
    ResearchStatement,
    ValidatedConstructionCandidate,
    ValidatedCounterexampleCompoundCandidate,
    ValidatedFormalLemmaCandidate,
    ValidationBinding,
    constructive_family_statement,
    exact_singleton_statement,
    hub_zero_conditional_reduction_statement,
    hub_zero_five_arm_statement,
    safe_zone_assembly_statement,
    universal_root_statement,
)
from proofgraph_spider_universal.blueprint import (
    CAMPAIGN_NONAUTHORITATIVE_AUXILIARY_DIRECTORIES,
    CAMPAIGN_SOURCE_INVENTORY,
    UniversalDiscoveryBlueprint,
    default_universal_discovery_blueprint,
)
from proofgraph_spider_universal.domain import (
    ARTIFACT_KINDS,
    DISCOVERY_SUBMISSION_ARTIFACT_KIND,
    DOMAIN_PACK_AND_VERSION,
    RESEARCH_STATEMENT_ARTIFACT_KIND,
    VALIDATED_CONSTRUCTION_ARTIFACT_KIND,
    VALIDATED_COUNTEREXAMPLE_ARTIFACT_KIND,
    VALIDATED_FORMAL_LEMMA_ARTIFACT_KIND,
    universal_spider_domain_registration,
)
from proofgraph_spider_universal.scopes import (
    LITERATURE_REGION_SPECS,
    ConstructiveFamilyScope,
    ExactSingletonScope,
    HubZeroFiveArmScope,
    LiteratureSubregionScope,
    UniversalRootScope,
    discovery_scope_from_bytes,
)
from proofgraph_spiders.models import SixArmSpiderInstance
from proofgraph_spiders.universal_frontier import default_universal_campaign_seed


ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "problems" / "spider_six_arm_universal_campaign"


def _digest(label: str) -> str:
    return sha256_digest(label.encode("ascii"))


def _bindings(routes: tuple[str, ...], prefix: str) -> tuple[ValidationBinding, ...]:
    return tuple(
        ValidationBinding(
            route_profile=route,
            result_digest=_digest(f"{prefix}-result-{index}"),
            validator_implementation_digest=_digest(f"{prefix}-validator-{index}"),
        )
        for index, route in enumerate(routes)
    )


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


class UniversalDiscoverySourcePackageTests(unittest.TestCase):
    def test_exact_source_inventory_is_canonical_and_gate_free(self) -> None:
        self.assertEqual(
            tuple(sorted(path.name for path in PACKAGE.iterdir())),
            tuple(
                sorted(
                    (
                        *CAMPAIGN_SOURCE_INVENTORY,
                        *CAMPAIGN_NONAUTHORITATIVE_AUXILIARY_DIRECTORIES,
                    )
                )
            ),
        )
        inventory = json.loads((PACKAGE / "source.inventory.json").read_bytes())
        self.assertEqual(tuple(inventory["files"]), CAMPAIGN_SOURCE_INVENTORY)
        self.assertEqual(
            inventory["non_authoritative_auxiliary_directories"], ["fixtures/v1"]
        )
        for name in CAMPAIGN_SOURCE_INVENTORY:
            if name.endswith(".json"):
                payload = (PACKAGE / name).read_bytes()
                self.assertEqual(payload, canonical_json_bytes(json.loads(payload)), name)
        for forbidden in (
            "problem.yaml",
            "acceptance_policy.yaml",
            "validator_registry.yaml",
            "semantic_approval.json",
            "campaign_preflight.json",
            "campaign_activation.json",
            "closure.json",
        ):
            self.assertFalse((PACKAGE / forbidden).exists(), forbidden)

        source = json.loads((PACKAGE / "campaign.source.json").read_bytes())
        self.assertEqual(source["status"], "source-only-preapproval-unresolved-ineligible")
        self.assertFalse(source["authority"])
        self.assertFalse(source["loadable_as_frozen_problem"])
        contract = json.loads((PACKAGE / "proposal.contract.json").read_bytes())
        self.assertNotIn("generation_boundary", contract)
        self.assertEqual(
            contract["retention_adapter_boundary"]["worker_output_contract"],
            "arbitrary-bounded-blobs-and-files",
        )

    def test_checked_in_blueprint_is_exact_default_and_ineligible(self) -> None:
        payload = (PACKAGE / "campaign.blueprint.json").read_bytes()
        blueprint = default_universal_discovery_blueprint()
        self.assertEqual(payload, blueprint.to_bytes())
        self.assertEqual(UniversalDiscoveryBlueprint.from_bytes(payload), blueprint)
        self.assertEqual(blueprint.frontier_seed_digest, default_universal_campaign_seed().payload_digest)
        self.assertFalse(blueprint.eligible_for_execution)
        self.assertFalse(blueprint.core_records_created)
        self.assertFalse(blueprint.authority)
        self.assertEqual(blueprint.proofgraph_records(), ())
        self.assertEqual(
            {node.output_artifact_kind for node in blueprint.node_blueprints},
            {DISCOVERY_SUBMISSION_ARTIFACT_KIND},
        )


class UniversalDiscoveryScopeTests(unittest.TestCase):
    def test_all_closed_scope_forms_round_trip_with_stable_digests(self) -> None:
        instance = SixArmSpiderInstance((2, 2, 2, 2, 2, 3))
        scopes = (
            UniversalRootScope(),
            LiteratureSubregionScope.for_region("equal-arm-six-leg-family"),
            LiteratureSubregionScope.for_region("reported-positive-through-34-edges"),
            HubZeroFiveArmScope(),
            ConstructiveFamilyScope((0, 0, 1, 1, 2, 3)),
            ExactSingletonScope.for_instance(instance),
        )
        self.assertEqual(len({scope.payload_digest for scope in scopes}), len(scopes))
        for scope in scopes:
            with self.subTest(kind=scope.scope_kind):
                self.assertEqual(discovery_scope_from_bytes(scope.to_bytes()), scope)
                self.assertEqual(scope.payload_digest, sha256_digest(scope.to_bytes()))

        hub = HubZeroFiveArmScope()
        self.assertEqual(hub.scope_profile, "all-sorted-five-nontrivial-arm-spiders-v1")
        self.assertIn("hub-zero", hub.auxiliary_statement_profile)
        self.assertEqual((hub.arm_count, hub.minimum_arm_length, hub.hub_label), (5, 2, 0))

        catalog = json.loads((PACKAGE / "scope.catalog.json").read_bytes())
        catalog_scopes = tuple(
            discovery_scope_from_bytes(canonical_json_bytes(item["scope"]))
            for item in catalog["scopes"]
        )
        expected_catalog = (
            UniversalRootScope(),
            LiteratureSubregionScope.for_region("equal-arm-six-leg-family"),
            LiteratureSubregionScope.for_region("reported-positive-through-34-edges"),
            HubZeroFiveArmScope(),
            ConstructiveFamilyScope((0, 0, 0, 0, 0, 0)),
            ExactSingletonScope.for_instance(
                SixArmSpiderInstance((2, 2, 2, 2, 2, 2))
            ),
        )
        self.assertEqual(catalog_scopes, expected_catalog)
        self.assertEqual(
            tuple(item["payload_digest"] for item in catalog["scopes"]),
            tuple(scope.payload_digest for scope in expected_catalog),
        )

    def test_scope_vocabularies_are_immutable_and_mutations_fail_closed(self) -> None:
        self.assertIsInstance(LITERATURE_REGION_SPECS, MappingProxyType)
        with self.assertRaises(TypeError):
            LITERATURE_REGION_SPECS["attacker-region"] = ("anything", "none", None)  # type: ignore[index]
        with self.assertRaises(GraphSchemaError):
            replace(UniversalRootScope(), minimum_arm_length=1)
        with self.assertRaises(GraphSchemaError):
            replace(HubZeroFiveArmScope(), authority=True)
        with self.assertRaises(GraphSchemaError):
            ConstructiveFamilyScope((1, 1, 2, 2, 3, 3))
        with self.assertRaises(GraphSchemaError):
            ConstructiveFamilyScope([0, 0, 0, 0, 0, 0])  # type: ignore[arg-type]
        with self.assertRaises(GraphSchemaError):
            ExactSingletonScope(
                arm_lengths=(2, 2, 2, 2, 2, 2),
                instance_payload_digest=_digest("wrong-instance"),
            )

        wire = UniversalRootScope().to_dict()
        wire["unexpected"] = False
        with self.assertRaises(GraphSchemaError):
            discovery_scope_from_bytes(canonical_json_bytes(wire))
        with self.assertRaises(GraphSchemaError):
            discovery_scope_from_bytes(UniversalRootScope().to_bytes() + b"\n")


class UniversalDiscoveryArtifactTests(unittest.TestCase):
    def setUp(self) -> None:
        self.blueprint = default_universal_discovery_blueprint()
        self.submission = DiscoverySubmission(
            campaign_seed_digest=self.blueprint.frontier_seed_digest,
            frontier_snapshot_digest=self.blueprint.payload_digest,
            submission_body=(
                "A proof sketch, a failed parity branch, an unclassified family idea, "
                "and a possible counterexample all coexist here."
            ),
            attachment_payload_digests=tuple(sorted((_digest("notebook"), _digest("notes")))),
            target_scope_hint=None,
        )
        self.family = ConstructiveFamilyScope((0, 0, 0, 1, 1, 2))
        self.instance = SixArmSpiderInstance((2, 2, 2, 2, 2, 3))
        self.singleton = ExactSingletonScope.for_instance(self.instance)

    def test_retention_adapter_is_free_form_unclassified_and_authority_false(self) -> None:
        submission = DiscoverySubmission.from_bytes(self.submission.to_bytes())
        self.assertEqual(submission, self.submission)
        self.assertEqual(submission.classification, "unclassified-free-form-submission")
        self.assertFalse(submission.authority)
        self.assertFalse(submission.confers_claim_status)
        self.assertIsNone(submission.target_scope_hint)

        wire = submission.to_dict()
        wire["authority"] = True
        with self.assertRaises(GraphSchemaError):
            DiscoverySubmission.from_bytes(canonical_json_bytes(wire))
        wire["authority"] = False
        wire["classification"] = "formal-lemma"
        with self.assertRaises(GraphSchemaError):
            DiscoverySubmission.from_bytes(canonical_json_bytes(wire))

    def test_exact_research_statement_helpers_and_catalog_are_stable(self) -> None:
        statements = (
            universal_root_statement(),
            hub_zero_five_arm_statement(),
            safe_zone_assembly_statement(),
            hub_zero_conditional_reduction_statement(),
        )
        expected = {
            "universal-root-graceful": "sha256:635ed3e5fc052f8b518e068c5adba9c68931dc21cecc30abfeeb207811fcebab",
            "hub-zero-five-arm-auxiliary": "sha256:72d02020baf413cae3859695e8f6c47b4c2499471eee33518dbaf233daaaf0d2",
            "safe-zone-assembly-obligation": "sha256:984f8b7a8dbab39eda942d5db872a99cb7a5a8cd9062c91842f4980f9a5fca3c",
            "hub-zero-conditional-reduction": "sha256:33c8842921a0ab27437ab00d9e541dd65f370a4927eaad59dc0a7739bdffe423",
        }
        self.assertEqual({item.statement_kind: item.payload_digest for item in statements}, expected)
        for statement in statements:
            self.assertEqual(ResearchStatement.from_bytes(statement.to_bytes()), statement)
            self.assertFalse(statement.authority)
            self.assertFalse(statement.confers_claim_status)

        catalog = json.loads((PACKAGE / "statements.catalog.json").read_bytes())
        self.assertEqual(
            catalog["statements"],
            [
                {"payload_digest": item.payload_digest, "statement": item.to_dict()}
                for item in statements
            ],
        )
        corrupted = universal_root_statement().to_dict()
        corrupted["proposition"] += " Therefore proved."
        with self.assertRaises(GraphSchemaError):
            ResearchStatement.from_bytes(canonical_json_bytes(corrupted))

    def test_typed_candidates_bind_required_results_but_never_self_validate(self) -> None:
        formal = ValidatedFormalLemmaCandidate(
            source_submission_digest=self.submission.payload_digest,
            statement=hub_zero_conditional_reduction_statement(),
            formal_proof_payload_digest=_digest("formal-proof"),
            validation_bindings=_bindings(FORMAL_LEMMA_VALIDATION_ROUTES, "formal"),
        )
        construction = ValidatedConstructionCandidate(
            source_submission_digest=self.submission.payload_digest,
            family_scope=self.family,
            statement=constructive_family_statement(self.family),
            construction_payload_digest=_digest("construction"),
            validation_bindings=_bindings(CONSTRUCTION_VALIDATION_ROUTES, "construction"),
        )
        components = NegativeCompoundComponents(
            instance=self.instance.payload_digest,
            graph=_digest("graph"),
            encoding_manifest=_digest("manifest"),
            formula=_digest("formula"),
            normalized_lrat=_digest("lrat"),
        )
        negative = ValidatedCounterexampleCompoundCandidate(
            source_submission_digest=self.submission.payload_digest,
            singleton_scope=self.singleton,
            statement=exact_singleton_statement(self.singleton, graceful=False),
            components=components,
            validation_bindings=_bindings(COUNTEREXAMPLE_VALIDATION_ROUTES, "negative"),
        )
        for candidate in (formal, construction, negative):
            with self.subTest(type=type(candidate).__name__):
                decoded = type(candidate).from_bytes(candidate.to_bytes())
                self.assertEqual(decoded, candidate)
                self.assertTrue(candidate.schema_shape_is_not_validation)
                self.assertFalse(candidate.authority)
                self.assertFalse(candidate.confers_claim_status)
                self.assertEqual(candidate.claim_status, "none")

                wire = candidate.to_dict()
                wire["schema_shape_is_not_validation"] = False
                with self.assertRaises(GraphSchemaError):
                    type(candidate).from_bytes(canonical_json_bytes(wire))

        broken = formal.to_dict()
        broken["validation_bindings"] = broken["validation_bindings"][:-1]
        with self.assertRaises(GraphSchemaError):
            ValidatedFormalLemmaCandidate.from_bytes(canonical_json_bytes(broken))
        broken = negative.to_dict()
        broken["components"]["instance"] = _digest("different-instance")
        with self.assertRaises(GraphSchemaError):
            ValidatedCounterexampleCompoundCandidate.from_bytes(canonical_json_bytes(broken))

    def test_explicit_registration_is_codec_only_and_requires_review_digest(self) -> None:
        with self.assertRaises(DomainRegistryError):
            universal_spider_domain_registration(reviewed_implementation_digest="not-a-digest")
        registration = universal_spider_domain_registration(
            reviewed_implementation_digest=_digest("separately-reviewed-closure")
        )
        self.assertEqual(tuple(item.kind for item in registration.artifact_kinds), ARTIFACT_KINDS)
        metadata = registration.pack.conformance_metadata()
        self.assertFalse(metadata["artifact_authority"])
        self.assertEqual(metadata["registration_effect"], "codec-availability-only-not-acceptance-policy")

        registry = DomainPackRegistry((registration,))
        self.assertEqual(
            registry.decode_artifact(
                DOMAIN_PACK_AND_VERSION,
                DISCOVERY_SUBMISSION_ARTIFACT_KIND,
                self.submission.to_bytes(),
            ),
            self.submission,
        )
        self.assertEqual(
            registry.decode_artifact(
                DOMAIN_PACK_AND_VERSION,
                RESEARCH_STATEMENT_ARTIFACT_KIND,
                universal_root_statement().to_bytes(),
            ),
            universal_root_statement(),
        )
        with self.assertRaises(DomainRegistryError):
            registry.decode_artifact(
                DOMAIN_PACK_AND_VERSION,
                DISCOVERY_SUBMISSION_ARTIFACT_KIND,
                self.submission.to_bytes() + b"\n",
            )

    def test_blueprint_and_artifacts_contain_no_core_authority_record(self) -> None:
        values = (self.blueprint, self.submission, universal_root_statement())
        forbidden = (Claim, EvidenceEdge, ClosureRecord, ClaimStatus)
        self.assertFalse(any(isinstance(item, forbidden) for value in values for item in _walk(value)))


class UniversalDiscoveryImportIsolationTests(unittest.TestCase):
    def test_import_does_not_load_campaign_policy_or_core_record_modules(self) -> None:
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(ROOT / "src")
        completed = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys; import proofgraph_spider_universal; "
                    "blocked=('proofgraph.campaign','proofgraph.onboarding','proofgraph.models',"
                    "'proofgraph.graph','proofgraph.closure','proofgraph.policy'); "
                    "print(','.join(name for name in blocked if name in sys.modules))"
                ),
            ],
            cwd=ROOT,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, "\n")


if __name__ == "__main__":
    unittest.main()
