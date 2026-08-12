from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from proofgraph.bundle import (
    BundleCommand,
    BundleFile,
    ReproductionBundleManifest,
    current_platform_constraints,
)
from proofgraph.canonical import (
    DigestValidationError,
    canonical_json_bytes,
    sha256_digest,
)
from proofgraph.graph import DependencyClosure
from proofgraph.manifest import (
    SEMANTIC_APPROVAL_DECISION,
    SEMANTIC_APPROVAL_TYPE,
    SemanticLockApproval,
)
from proofgraph.ledger import RecordConflictError
from proofgraph.models import (
    AcceptancePolicy,
    Artifact,
    AttemptRecord,
    AuditRecord,
    AuditStatus,
    CampaignActivationRecord,
    CampaignSpec,
    CampaignTraceBlobRef,
    CampaignTraceIndex,
    CampaignTraceRecordRef,
    Claim,
    ClaimStatus,
    ClosureRecord,
    EvidenceEdge,
    HumanDecision,
    NativeDecidePolicy,
    NodeSpec,
    PolicyComparison,
    PolicyComparisonRecord,
    PolicyVersionRecord,
    ProblemManifest,
    ReproductionLevel,
    ReproductionRecord,
    ScopeRef,
    StalenessRecord,
    StrictModel,
    TrustClassification,
    ValidationRecord,
    ValidatorRegistry,
)
from proofgraph.runtime import (
    RuntimeReferenceError,
    RuntimeWorkspace,
    TYPED_RECORD_KINDS,
    typed_record_kind,
)
from proofgraph.policy import compare_acceptance_policies


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class DurableRecordFixture:
    timestamp = "2026-08-11T00:00:00Z"
    artifact_payload = b"theorem root : True := True.intro\n"

    def __init__(self) -> None:
        self.registry = ValidatorRegistry(
            validator_entries=(), reproducer_entries=()
        ).with_digest()
        self.policy = AcceptancePolicy(
            version="test-policy-v1",
            validator_registry_digest=self.registry.digest,
            required_validation_capabilities=(),
            artifact_validation_requirements=(),
            minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
            allowed_axioms=(),
            native_decide=NativeDecidePolicy.FORBIDDEN,
            lean_version="4.19.0",
            mathlib_revision="test-revision",
            result_verification_required=True,
            build_reproduction_required=False,
            independent_second_check_required=False,
        ).with_digest()
        self.approval = SemanticLockApproval(
            type=SEMANTIC_APPROVAL_TYPE,
            decision=SEMANTIC_APPROVAL_DECISION,
            problem_id="test.problem",
            problem_version="1.0.0",
            semantic_fingerprint=digest("semantic-fingerprint"),
            acceptance_policy_digest=self.policy.digest,
            validator_registry_digest=self.registry.digest,
            approved_by="unit-test-fixture",
            approved_at=self.timestamp,
        ).with_digest()
        self.problem_manifest = ProblemManifest(
            id="test.problem",
            version="1.0.0",
            source={"citation": "unit-test"},
            parameters={"n": 4},
            formal_target={
                "theorem": "root",
                "specification_hash": self.approval.semantic_fingerprint,
            },
            acceptance_policy_digest=self.policy.digest,
            models={"lean": "Spec.lean"},
            symmetries=(),
        )
        self.scope = ScopeRef(
            domain_pack_and_version="tests@1",
            normalized_scope_digest=digest("scope"),
            scope_payload={"n": 4},
        )
        self.artifact = Artifact(
            payload_digest=sha256_digest(self.artifact_payload),
            kind="core/FormalStatement@1",
            problem_version="1.0.0",
            domain_pack_and_version="tests@1",
            logical_scope=self.scope,
            producer_attempt="semantic-lock",
            parent_artifact_digests=(),
            declared_trust_requirements={"policy_digest": self.policy.digest},
            provenance={"approval_digest": self.approval.digest},
            media_type="text/x-lean",
        ).with_digest()
        self.claim = Claim(
            problem_version="1.0.0",
            kind="RootConjecture",
            statement_artifact_digest=self.artifact.artifact_digest,
            logical_scope=self.scope,
        ).with_digest()
        self.campaign = CampaignSpec(
            campaign_id="campaign:test.problem",
            version="phase1-test-v1",
            problem_version="1.0.0",
            root_claim={"claim_digest": self.claim.claim_digest},
            knowledge_snapshot={
                "semantic_fingerprint": self.approval.semantic_fingerprint
            },
            budget={"attempts": 1},
            stop_policy={"on_root_closure": True},
            acceptance_policy_digest=self.policy.digest,
            tool_and_model_policy={"models": []},
            network_policy={"mode": "forbidden"},
            human_approval_policy={"approval_digest": self.approval.digest},
            publication_policy={"release": False},
        ).with_digest()
        self.edge = EvidenceEdge(
            kind="formalizes",
            parent_claim_digest=self.claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(self.artifact.artifact_digest,),
        ).with_digest()
        self.dependency = DependencyClosure(
            root_claim_digest=self.claim.claim_digest,
            claim_digests=(self.claim.claim_digest,),
            edge_digests=(self.edge.edge_digest,),
            artifact_digests=(self.artifact.artifact_digest,),
            child_closure_digests=(),
        ).with_digest()
        self.validation = ValidationRecord(
            artifact_digest=self.artifact.artifact_digest,
            validator_digest=digest("validator"),
            logical_scope=self.scope,
            result=True,
            supported_trust_classification=TrustClassification.EXTERNAL_CHECKED,
            toolchain_digest=digest("toolchain"),
            acceptance_policy_digest=self.policy.digest,
            timestamp=self.timestamp,
        ).with_digest()
        self.audit = AuditRecord(
            subject_digest=self.dependency.digest,
            acceptance_policy_digest=self.policy.digest,
            check_results=({"name": "dependency", "passed": True},),
            findings=(),
            result=AuditStatus.AUDITED,
            auditor_digest=digest("auditor"),
            toolchain_digest=digest("toolchain"),
            environment_digest=digest("environment"),
            timestamp=self.timestamp,
        ).with_digest()
        self.bundle_manifest = ReproductionBundleManifest(
            subject_digest=self.claim.claim_digest,
            problem_id="test.problem",
            problem_version="1.0.0",
            problem_manifest_digest=sha256_digest(
                canonical_json_bytes(self.problem_manifest.to_dict())
            ),
            problem_specification_hash=digest("problem-specification"),
            acceptance_policy_digest=self.policy.digest,
            toolchain_digest=digest("toolchain"),
            required_platform=dict(current_platform_constraints()),
            files=(
                BundleFile.from_bytes(
                    path="Verification.lean",
                    payload=self.artifact_payload,
                    media_type="text/x-lean",
                ),
            ),
            commands=(
                BundleCommand.create(
                    level=ReproductionLevel.RESULT_VERIFICATION,
                    argv=("lean", "Verification.lean"),
                    executable_digest=digest("lean-executable"),
                ),
            ),
            provenance={"created_by": "unit-test"},
            citation={"title": "Unit test"},
            license={"spdx": "MIT"},
        ).with_digest()
        self.reproduction = ReproductionRecord(
            subject_digest=self.claim.claim_digest,
            acceptance_policy_digest=self.policy.digest,
            level=ReproductionLevel.RESULT_VERIFICATION,
            result=True,
            bundle_digest=digest("bundle-archive"),
            runner_digest=digest("runner"),
            command_digest=self.bundle_manifest.commands[0].command_digest,
            log_digest=digest("log"),
            exit_code=0,
            environment_digest=digest("environment"),
            toolchain_digest=digest("toolchain"),
            timestamp=self.timestamp,
        ).with_digest()
        self.closure = ClosureRecord(
            claim_digest=self.claim.claim_digest,
            logical_scope=self.scope,
            acceptance_policy_digest=self.policy.digest,
            derived_status=ClaimStatus.PROVED,
            supporting_edge_digest=self.edge.edge_digest,
            dependency_closure_digest=self.dependency.digest,
            closure_validator_digest=digest("closure-validator"),
            validation_record_digests=(self.validation.digest,),
            coverage_validation_record_digests=(),
            audit_record_digests=(self.audit.digest,),
            reproduction_record_digests=(self.reproduction.digest,),
            timestamp=self.timestamp,
        ).with_digest()
        self.policy_comparison = compare_acceptance_policies(
            self.policy, self.policy
        )
        self.problem_manifest_digest = sha256_digest(
            canonical_json_bytes(self.problem_manifest.to_dict())
        )
        self.activation = CampaignActivationRecord(
            campaign_spec_digest=self.campaign.digest,
            problem_manifest_digest=self.problem_manifest_digest,
            semantic_approval_digest=self.approval.digest,
            acceptance_policy_digest=self.policy.digest,
            validator_registry_digest=self.registry.digest,
            policy_comparison_digest=self.policy_comparison.digest,
            activated_at=self.timestamp,
        ).with_digest()
        self.human_decision = HumanDecision(
            subject_digest=self.claim.claim_digest,
            action="review",
            reason="unit-test lifecycle fixture",
            bindings={"campaign": self.campaign.digest},
            decided_by="unit-test-fixture",
            timestamp=self.timestamp,
        ).with_digest()
        self.policy_version = PolicyVersionRecord(
            policy_digest=self.policy.digest,
            version="test-policy-v1",
            action="activate",
            reason="unit-test lifecycle fixture",
            bindings={"registry": self.registry.digest},
            timestamp=self.timestamp,
        ).with_digest()
        self.staleness = StalenessRecord(
            subject_digest=self.claim.claim_digest,
            cause_digest=self.policy.digest,
            action="mark_stale",
            reason="unit-test lifecycle fixture",
            bindings={"campaign": self.campaign.digest},
            timestamp=self.timestamp,
        ).with_digest()

    @property
    def records(self) -> tuple[StrictModel, ...]:
        return (
            self.approval,
            self.problem_manifest,
            self.registry,
            self.policy,
            self.policy_comparison,
            self.campaign,
            self.activation,
            self.artifact,
            self.claim,
            self.edge,
            self.dependency,
            self.validation,
            self.audit,
            self.bundle_manifest,
            self.reproduction,
            self.closure,
            self.human_decision,
            self.policy_version,
            self.staleness,
        )


class RuntimeTypedRecordTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name) / "workspace"
        self.fixture = DurableRecordFixture()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _persist_fixture(
        self, workspace: RuntimeWorkspace
    ) -> tuple[dict[str, StrictModel], CampaignTraceIndex]:
        workspace.storage.put_bytes(self.fixture.artifact_payload)
        persisted: dict[str, StrictModel] = {}
        for model in self.fixture.records:
            record_id = workspace.persist_typed_record(model)
            self.assertEqual(workspace.persist_typed_record(model), record_id)
            persisted[record_id] = model

        refs = tuple(
            CampaignTraceRecordRef(
                label=f"record/{index:02d}-{type(model).__name__}",
                kind=typed_record_kind(model),
                record_id=record_id,
                envelope_digest=workspace.ledger.get_record(
                    record_id
                ).envelope_digest,
            )
            for index, (record_id, model) in enumerate(persisted.items())
        )
        trace = CampaignTraceIndex(
            campaign_spec_digest=self.fixture.campaign.digest,
            semantic_approval_digest=self.fixture.approval.digest,
            record_refs=refs,
            blob_refs=(
                CampaignTraceBlobRef(
                    label="blob/statement",
                    digest=self.fixture.artifact.payload_digest,
                ),
            ),
            created_at=self.fixture.timestamp,
        ).with_digest()
        workspace.persist_typed_record(trace)
        persisted[trace.digest] = trace
        return persisted, trace

    def test_all_registered_records_round_trip_across_reopen(self) -> None:
        with RuntimeWorkspace(self.root) as workspace:
            expected, trace = self._persist_fixture(workspace)
            workspace.validate_integrity()
            self.assertEqual(
                len(workspace.ledger.records(kind="Claim")),
                1,
                "an exact duplicate must be idempotent",
            )

        with RuntimeWorkspace(self.root) as reopened:
            reopened.validate_integrity()
            for record_id, model in expected.items():
                parsed = reopened.load_typed_record(
                    record_id, expected_type=type(model)
                )
                self.assertEqual(parsed, model)
                self.assertIs(type(parsed), type(model))
                self.assertEqual(reopened.typed_records(type(model)), (model,))
            self.assertEqual(
                reopened.load_typed_record(trace.digest),
                trace,
            )
            problem_id = sha256_digest(
                canonical_json_bytes(self.fixture.problem_manifest.to_dict())
            )
            self.assertEqual(
                reopened.load_typed_record(
                    problem_id, expected_type=ProblemManifest
                ),
                self.fixture.problem_manifest,
            )

    def test_registry_is_closed_one_to_one_and_immutable(self) -> None:
        self.assertEqual(len(TYPED_RECORD_KINDS), len(set(TYPED_RECORD_KINDS.values())))
        for record_type, kind in TYPED_RECORD_KINDS.items():
            self.assertEqual(typed_record_kind(record_type), kind)
        with self.assertRaises(TypeError):
            TYPED_RECORD_KINDS[Claim] = "OtherClaim"  # type: ignore[index]
        with RuntimeWorkspace(self.root) as workspace:
            with self.assertRaises(TypeError):
                workspace.persist_typed_record(
                    NodeSpec(
                        id="unsupported",
                        version="1",
                        implementation_digest=digest("implementation"),
                        domain_pack_and_version="tests@1",
                        input_types=(),
                        output_types=(),
                        deterministic=True,
                        resource_limits={},
                        network_policy={"mode": "forbidden"},
                        required_validation_capabilities=(),
                        retry_policy={},
                        toolchain_digest=digest("toolchain"),
                    )
                )

    def test_campaign_activation_rejects_every_dangling_or_wrong_typed_link(
        self,
    ) -> None:
        with RuntimeWorkspace(self.root) as workspace:
            self._persist_fixture(workspace)
            wrong_links = {
                "campaign_spec_digest": self.fixture.policy.digest,
                "problem_manifest_digest": self.fixture.policy.digest,
                "semantic_approval_digest": self.fixture.policy.digest,
                "acceptance_policy_digest": self.fixture.registry.digest,
                "validator_registry_digest": self.fixture.policy.digest,
                "policy_comparison_digest": self.fixture.policy.digest,
            }
            for field_name, wrong_digest in wrong_links.items():
                with self.subTest(field=field_name):
                    invalid = replace(
                        self.fixture.activation,
                        digest="",
                        **{field_name: wrong_digest},
                    ).with_digest()
                    with self.assertRaises(RuntimeReferenceError):
                        workspace.persist_typed_record(invalid)
                    with self.assertRaises(KeyError):
                        workspace.ledger.get_record(invalid.digest)

            predating = replace(
                self.fixture.activation,
                digest="",
                activated_at="2026-08-10T23:59:59Z",
            ).with_digest()
            with self.assertRaisesRegex(RuntimeReferenceError, "predates"):
                workspace.persist_typed_record(predating)

    def test_campaign_activation_recomputes_policy_comparison_exactly(self) -> None:
        with RuntimeWorkspace(self.root) as workspace:
            self._persist_fixture(workspace)
            incomplete = PolicyComparisonRecord(
                baseline_policy_digest=self.fixture.policy.digest,
                candidate_policy_digest=self.fixture.policy.digest,
                comparison=PolicyComparison.EQUAL,
                field_comparisons={"schema_version": PolicyComparison.EQUAL},
            ).with_digest()
            workspace.persist_typed_record(incomplete)
            stale_activation = replace(
                self.fixture.activation,
                digest="",
                policy_comparison_digest=incomplete.digest,
            ).with_digest()
            with self.assertRaisesRegex(RuntimeReferenceError, "exactly recomputed"):
                workspace.persist_typed_record(stale_activation)

    def test_campaign_activation_rejects_semantic_and_approval_drift(self) -> None:
        with RuntimeWorkspace(self.root) as workspace:
            self._persist_fixture(workspace)
            drifted_manifest = replace(
                self.fixture.problem_manifest,
                formal_target={
                    **dict(self.fixture.problem_manifest.formal_target),
                    "specification_hash": digest("drifted-semantics"),
                },
            )
            drifted_manifest_digest = workspace.persist_typed_record(
                drifted_manifest
            )
            manifest_activation = replace(
                self.fixture.activation,
                digest="",
                problem_manifest_digest=drifted_manifest_digest,
            ).with_digest()
            with self.assertRaisesRegex(
                RuntimeReferenceError, "semantic fingerprint chain differs"
            ):
                workspace.persist_typed_record(manifest_activation)

            drifted_campaign = replace(
                self.fixture.campaign,
                digest="",
                human_approval_policy={"approval_digest": digest("other-approval")},
            ).with_digest()
            workspace.persist_typed_record(drifted_campaign)
            campaign_activation = replace(
                self.fixture.activation,
                digest="",
                campaign_spec_digest=drifted_campaign.digest,
            ).with_digest()
            with self.assertRaisesRegex(
                RuntimeReferenceError, "approval reference differs"
            ):
                workspace.persist_typed_record(campaign_activation)

    def test_integrity_revalidates_orphan_campaign_activation(self) -> None:
        with RuntimeWorkspace(self.root) as workspace:
            self._persist_fixture(workspace)
            invalid = replace(
                self.fixture.activation,
                digest="",
                problem_manifest_digest=self.fixture.policy.digest,
            ).with_digest()
            payload = canonical_json_bytes(invalid.to_dict())
            workspace._persist_schema_record(
                "CampaignActivationRecord",
                payload,
                identity_field="digest",
                expected_id=invalid.digest,
            )
            with self.assertRaises(RuntimeReferenceError):
                workspace.validate_integrity()

    def test_campaign_activation_allows_stronger_but_rejects_weaker_policy(
        self,
    ) -> None:
        for stronger in (True, False):
            with self.subTest(stronger=stronger), RuntimeWorkspace(
                self.root / ("stronger" if stronger else "weaker")
            ) as workspace:
                candidate = replace(
                    self.fixture.policy,
                    digest="",
                    version=(
                        "test-policy-stronger"
                        if stronger
                        else "test-policy-weaker"
                    ),
                    build_reproduction_required=stronger,
                    result_verification_required=stronger,
                ).with_digest()
                campaign = replace(
                    self.fixture.campaign,
                    digest="",
                    acceptance_policy_digest=candidate.digest,
                ).with_digest()
                comparison = compare_acceptance_policies(
                    self.fixture.policy, candidate
                )
                workspace.persist_typed_record(self.fixture.registry)
                workspace.persist_typed_record(self.fixture.policy)
                workspace.persist_typed_record(candidate)
                manifest_digest = workspace.persist_typed_record(
                    self.fixture.problem_manifest
                )
                workspace.persist_typed_record(self.fixture.approval)
                workspace.persist_typed_record(campaign)
                workspace.persist_typed_record(comparison)
                if stronger:
                    self.assertEqual(
                        comparison.comparison, PolicyComparison.STRONGER
                    )
                    activation = workspace.activate_campaign(
                        campaign_spec_digest=campaign.digest,
                        problem_manifest_digest=manifest_digest,
                        semantic_approval_digest=self.fixture.approval.digest,
                        policy_comparison_digest=comparison.digest,
                        activated_at="2026-08-11T00:00:01Z",
                    )
                    self.assertEqual(
                        activation.acceptance_policy_digest, candidate.digest
                    )
                    workspace.validate_integrity()
                else:
                    self.assertEqual(
                        comparison.comparison, PolicyComparison.WEAKER
                    )
                    with self.assertRaisesRegex(
                        RuntimeReferenceError, "weaker or incompatible"
                    ):
                        workspace.activate_campaign(
                            campaign_spec_digest=campaign.digest,
                            problem_manifest_digest=manifest_digest,
                            semantic_approval_digest=self.fixture.approval.digest,
                            policy_comparison_digest=comparison.digest,
                            activated_at="2026-08-11T00:00:01Z",
                        )

    def test_draft_wrong_expected_type_and_missing_artifact_payload_fail_closed(self) -> None:
        draft = replace(self.fixture.claim, claim_digest="")
        missing_payload = replace(
            self.fixture.artifact,
            artifact_digest="",
            payload_digest=digest("missing-payload"),
        ).with_digest()
        with RuntimeWorkspace(self.root) as workspace:
            with self.assertRaises(DigestValidationError):
                workspace.persist_typed_record(draft)
            with self.assertRaises(RuntimeReferenceError):
                workspace.persist_typed_record(missing_payload)
            workspace.storage.put_bytes(self.fixture.artifact_payload)
            workspace.persist_typed_record(self.fixture.artifact)
            workspace.persist_typed_record(self.fixture.claim)
            with self.assertRaises(RuntimeReferenceError):
                workspace.load_typed_record(
                    self.fixture.claim.claim_digest,
                    expected_type=ValidationRecord,
                )

    def test_known_kind_with_another_valid_schema_is_rejected_on_audit(self) -> None:
        payload = canonical_json_bytes(self.fixture.audit.to_dict())
        with RuntimeWorkspace(self.root) as workspace:
            workspace.storage.put_bytes(payload)
            workspace.ledger.append_record(
                "Claim",
                payload,
                identity_field="digest",
                expected_id=self.fixture.audit.digest,
            )
            with self.assertRaises(RuntimeReferenceError):
                workspace.validate_integrity()

    def test_same_identity_under_another_kind_is_not_an_idempotent_duplicate(self) -> None:
        payload = canonical_json_bytes(self.fixture.claim.to_dict())
        with RuntimeWorkspace(self.root) as workspace:
            workspace.storage.put_bytes(payload)
            workspace.ledger.append_record(
                "EvidenceEdge",
                payload,
                identity_field="claim_digest",
                expected_id=self.fixture.claim.claim_digest,
            )
            with self.assertRaises(RecordConflictError):
                workspace.persist_typed_record(self.fixture.claim)

    def test_integrity_re_resolves_every_attempt_campaign(self) -> None:
        for mutation in ("missing", "wrong-campaign-id"):
            with self.subTest(mutation=mutation), RuntimeWorkspace(
                self.root / mutation
            ) as workspace:
                campaign_digest = digest("missing-campaign")
                if mutation == "wrong-campaign-id":
                    workspace.persist_typed_record(self.fixture.campaign)
                    campaign_digest = self.fixture.campaign.digest
                attempt = AttemptRecord(
                    attempt_id=f"attempt-{mutation}",
                    campaign_id="different-campaign",
                    campaign_spec_digest=campaign_digest,
                    campaign_activation_digest=digest("missing-activation"),
                    parent_attempt_ids=(),
                    node_spec_digest=digest("node"),
                    configuration_digest=digest("configuration"),
                    input_artifact_digests=(),
                    environment_digest=digest("environment"),
                    scheduled_at=self.fixture.timestamp,
                )
                payload = canonical_json_bytes(attempt.to_dict())
                envelope_digest = workspace.storage.put_bytes(payload)
                workspace.ledger.append_attempt(
                    attempt.attempt_id,
                    payload,
                    expected_id=envelope_digest,
                )
                with self.assertRaises(RuntimeReferenceError):
                    workspace.validate_integrity()

    def test_trace_rejects_stale_envelope_missing_blob_and_wrong_approval(self) -> None:
        with RuntimeWorkspace(self.root) as workspace:
            _, trace = self._persist_fixture(workspace)
            stale_ref = replace(
                trace.record_refs[0], envelope_digest=digest("stale-envelope")
            )
            stale_trace = replace(
                trace,
                digest="",
                record_refs=(stale_ref, *trace.record_refs[1:]),
            ).with_digest()
            with self.assertRaises(RuntimeReferenceError):
                workspace.persist_typed_record(stale_trace)

            missing_blob_trace = replace(
                trace,
                digest="",
                blob_refs=(
                    CampaignTraceBlobRef(
                        label="blob/missing", digest=digest("missing-blob")
                    ),
                ),
            ).with_digest()
            with self.assertRaises(RuntimeReferenceError):
                workspace.persist_typed_record(missing_blob_trace)

            missing_manifest_trace = replace(
                trace,
                digest="",
                record_refs=tuple(
                    ref
                    for ref in trace.record_refs
                    if ref.kind != "ProblemManifest"
                ),
            ).with_digest()
            with self.assertRaises(RuntimeReferenceError):
                workspace.persist_typed_record(missing_manifest_trace)

            missing_activation_trace = replace(
                trace,
                digest="",
                record_refs=tuple(
                    ref
                    for ref in trace.record_refs
                    if ref.kind != "CampaignActivationRecord"
                ),
            ).with_digest()
            with self.assertRaisesRegex(
                RuntimeReferenceError, "exactly one CampaignActivationRecord"
            ):
                workspace.persist_typed_record(missing_activation_trace)

            invalid_nested = replace(
                trace,
                digest="",
                blob_refs=(
                    CampaignTraceBlobRef(
                        label="blob/nested-missing",
                        digest=digest("nested-missing-blob"),
                    ),
                ),
            ).with_digest()
            nested_payload = canonical_json_bytes(invalid_nested.to_dict())
            nested_record = workspace._persist_schema_record(
                "CampaignTraceIndex",
                nested_payload,
                identity_field="digest",
                expected_id=invalid_nested.digest,
            )
            nested_ref = CampaignTraceRecordRef(
                label="record/nested-trace",
                kind="CampaignTraceIndex",
                record_id=invalid_nested.digest,
                envelope_digest=nested_record.envelope_digest,
            )
            outer_trace = replace(
                trace,
                digest="",
                record_refs=(*trace.record_refs, nested_ref),
            ).with_digest()
            with self.assertRaisesRegex(
                RuntimeReferenceError, "cannot contain another"
            ):
                workspace.persist_typed_record(outer_trace)
            outer_payload = canonical_json_bytes(outer_trace.to_dict())
            workspace._persist_schema_record(
                "CampaignTraceIndex",
                outer_payload,
                identity_field="digest",
                expected_id=outer_trace.digest,
            )
            with self.assertRaisesRegex(
                RuntimeReferenceError, "cannot contain another"
            ):
                workspace.load_typed_record(
                    outer_trace.digest,
                    expected_type=CampaignTraceIndex,
                )

            wrong_approval = replace(
                self.fixture.approval,
                digest="",
                problem_version="2.0.0",
            ).with_digest()
            workspace.persist_typed_record(wrong_approval)
            wrong_ref = CampaignTraceRecordRef(
                label="record/wrong-approval",
                kind="SemanticLockApproval",
                record_id=wrong_approval.digest,
                envelope_digest=workspace.ledger.get_record(
                    wrong_approval.digest
                ).envelope_digest,
            )
            wrong_trace = replace(
                trace,
                digest="",
                semantic_approval_digest=wrong_approval.digest,
                record_refs=tuple(
                    ref
                    for ref in trace.record_refs
                    if ref.record_id != self.fixture.approval.digest
                )
                + (wrong_ref,),
            ).with_digest()
            with self.assertRaises(RuntimeReferenceError):
                workspace.persist_typed_record(wrong_trace)

    def test_trace_rejects_attempt_using_another_campaign_activation(self) -> None:
        with RuntimeWorkspace(self.root) as workspace:
            _, trace = self._persist_fixture(workspace)
            alternate_activation = replace(
                self.fixture.activation,
                digest="",
                activated_at="2026-08-11T00:00:01Z",
            ).with_digest()
            workspace.persist_typed_record(alternate_activation)
            workspace.schedule_attempt(
                attempt_id="attempt-other-activation",
                campaign_id=self.fixture.campaign.campaign_id,
                campaign_activation_digest=alternate_activation.digest,
                node_spec=NodeSpec(
                    id="alternate-activation-test",
                    version="1",
                    implementation_digest=digest("implementation"),
                    domain_pack_and_version="tests@1",
                    input_types=(),
                    output_types=(),
                    deterministic=False,
                    resource_limits={
                        "wall_seconds": 1,
                        "memory_bytes": 128 * 1024 * 1024,
                        "process_limit": 1,
                    },
                    network_policy={"mode": "forbidden"},
                    required_validation_capabilities=(),
                    retry_policy={"max_attempts": 1},
                    toolchain_digest=digest("toolchain"),
                ),
                configuration={"command": ["python3", "-c", "pass"]},
                environment={},
                scheduled_at=alternate_activation.activated_at,
            )
            with self.assertRaisesRegex(
                RuntimeReferenceError, "do not share its exact activation"
            ):
                workspace.load_typed_record(
                    trace.digest,
                    expected_type=CampaignTraceIndex,
                )


if __name__ == "__main__":
    unittest.main()
