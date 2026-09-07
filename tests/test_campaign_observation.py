from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from proofgraph.campaign import (
    CampaignCandidateAction,
    DeclaredProblemInputSpec,
    NodeCommandSpec,
    NodeCommandSpecV2,
    NodeOutputSpec,
    persist_campaign_record,
)
from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.models import (
    AcceptancePolicy,
    Artifact,
    AttemptEvent,
    AttemptRecord,
    AuditStatus,
    CampaignOutcome,
    CampaignSpec,
    Claim,
    ClaimStatus,
    ClosureRecord,
    NativeDecidePolicy,
    NodeSpec,
    ScopeRef,
    TrustClassification,
    ValidatorRegistry,
)
from proofgraph.observation import (
    ATTEMPT_EVENT_APPENDED,
    ATTEMPT_SCHEDULED,
    OBSERVATION_AUTHORITY,
    CampaignObserver,
    ObservationIntegrityError,
    persist_campaign_dossier,
)
from proofgraph.report import CampaignDossier, ClaimAssessment
from proofgraph.runtime import RuntimeWorkspace
from proofgraph.sandbox import sandbox_capabilities


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class ObservationFixture:
    timestamp = "2026-08-13T00:00:00Z"

    def __init__(self, root: Path) -> None:
        self.workspace = RuntimeWorkspace(root)
        self.scope = ScopeRef(
            domain_pack_and_version="tests.observation@1",
            normalized_scope_digest=digest("scope"),
            scope_payload={"n": 6},
        )
        self.registry = ValidatorRegistry(
            validator_entries=(), reproducer_entries=()
        ).with_digest()
        self.policy = AcceptancePolicy(
            version="observation-policy-v1",
            validator_registry_digest=self.registry.digest,
            required_validation_capabilities=(),
            artifact_validation_requirements=(),
            minimum_trust_classification=TrustClassification.EXTERNAL_CHECKED,
            allowed_axioms=(),
            native_decide=NativeDecidePolicy.FORBIDDEN,
            lean_version="4.19.0",
            mathlib_revision="test",
            result_verification_required=False,
            build_reproduction_required=False,
            independent_second_check_required=False,
        ).with_digest()
        self.statement_bytes = b"An observed statement.\n"
        self.statement = Artifact(
            payload_digest=sha256_digest(self.statement_bytes),
            kind="core/FormalStatement@1",
            problem_version="1.0.0",
            domain_pack_and_version="tests.observation@1",
            logical_scope=self.scope,
            producer_attempt="semantic-lock",
            parent_artifact_digests=(),
            declared_trust_requirements={},
            provenance={},
            media_type="text/plain",
        ).with_digest()
        self.claim = Claim(
            problem_version="1.0.0",
            kind="RootConjecture",
            statement_artifact_digest=self.statement.artifact_digest,
            logical_scope=self.scope,
        ).with_digest()
        self.campaign = CampaignSpec(
            campaign_id="campaign:observation",
            version="observation-v1",
            problem_version="1.0.0",
            root_claim={"claim_digest": self.claim.claim_digest},
            knowledge_snapshot={},
            budget={"attempts": 3, "wall_time_seconds": 30},
            stop_policy={"on_root_closure": True},
            acceptance_policy_digest=self.policy.digest,
            tool_and_model_policy={},
            network_policy={"mode": "forbidden"},
            human_approval_policy={},
            publication_policy={},
        ).with_digest()
        self.workspace.persist_typed_record(self.registry)
        self.workspace.persist_typed_record(self.policy)
        self.workspace.storage.put_bytes(self.statement_bytes)
        self.workspace.persist_typed_record(self.statement)
        self.workspace.persist_typed_record(self.claim)
        self.workspace.persist_typed_record(self.campaign)

    def close(self) -> None:
        self.workspace.close()

    def append_attempt(self, attempt_id: str = "attempt-1") -> AttemptRecord:
        attempt = AttemptRecord(
            attempt_id=attempt_id,
            campaign_id=self.campaign.campaign_id,
            campaign_spec_digest=self.campaign.digest,
            campaign_activation_digest=digest("activation"),
            parent_attempt_ids=(),
            node_spec_digest=digest("node-spec"),
            configuration_digest=digest("configuration"),
            input_artifact_digests=(),
            environment_digest=digest("environment"),
            scheduled_at=self.timestamp,
        )
        self.workspace.ledger.append_attempt(
            attempt_id,
            canonical_json_bytes(attempt.to_dict()),
        )
        return attempt

    def append_event(
        self,
        attempt_id: str,
        sequence: int,
        event_type: str,
    ) -> AttemptEvent:
        event = AttemptEvent(
            attempt_id=attempt_id,
            sequence_number=sequence,
            event_type=event_type,
            timestamp=self.timestamp,
            exit_status="succeeded" if event_type == "succeeded" else None,
            resource_usage={"wall_time_seconds": 0.25}
            if event_type == "succeeded"
            else None,
        ).with_digest()
        self.workspace.ledger.append_event(
            attempt_id,
            sequence,
            event_type,
            canonical_json_bytes(event.to_dict()),
        )
        return event

    def append_dossier(self) -> CampaignDossier:
        assessment = ClaimAssessment(
            claim_digest=self.claim.claim_digest,
            logical_scope=self.scope,
            acceptance_policy_digest=self.policy.digest,
            status=ClaimStatus.UNRESOLVED,
            trust_classification=TrustClassification.UNVERIFIED,
            audit_status=AuditStatus.UNAUDITED,
            reproduction_levels=(),
        )
        dossier = CampaignDossier(
            campaign_spec_digest=self.campaign.digest,
            problem_version=self.campaign.problem_version,
            root=assessment,
            accepted_descendants=(),
            reportable_descendant_digests=(),
            outcome=CampaignOutcome.UNRESOLVED,
            remaining_frontier=(self.claim.claim_digest,),
            blockers=("observation only",),
            resource_usage={},
            generated_at=self.timestamp,
        ).with_digest()
        persist_campaign_dossier(
            self.workspace.ledger,
            self.workspace.storage,
            dossier,
        )
        return dossier

    def append_campaign_plan(self) -> str:
        payload = canonical_json_bytes(
            {
                "schema_version": 1,
                "fixture": "observation-campaign-plan",
            }
        )
        return self.workspace.ledger.append_record(
            "CampaignPlan",
            payload,
        ).content_id

    def command_records(
        self,
        *,
        version: int,
        command_strategy: str = "observe",
        action_strategy: str | None = None,
        action_command_digest: str | None = None,
        declared_artifact_digest: str | None = None,
        declared_artifact_kind: str | None = None,
    ) -> tuple[NodeSpec, NodeCommandSpec | NodeCommandSpecV2, CampaignCandidateAction]:
        if version not in {1, 2}:
            raise ValueError("version must be 1 or 2")
        output_kind = "tests.observation/Candidate@1"
        input_kind = declared_artifact_kind or self.statement.kind
        node = NodeSpec(
            id=f"observation-v{version}-node",
            version=str(version),
            implementation_digest=digest(f"observation-v{version}-implementation"),
            domain_pack_and_version=self.scope.domain_pack_and_version,
            input_types=() if version == 1 else (input_kind,),
            output_types=(output_kind,),
            deterministic=True,
            resource_limits={
                "wall_seconds": 2,
                "memory_bytes": 64 * 1024 * 1024,
                "process_limit": 1,
            },
            network_policy={"mode": "disabled"},
            required_validation_capabilities=(),
            retry_policy={"max_attempts": 1},
            toolchain_digest=digest(f"observation-v{version}-toolchain"),
        )
        output = NodeOutputSpec(
            role="candidate",
            artifact_kind=output_kind,
            relative_path="candidate.json",
            media_type="application/json",
        )
        if version == 1:
            command: NodeCommandSpec | NodeCommandSpecV2 = NodeCommandSpec(
                strategy_id=command_strategy,
                node_spec=node,
                executable_digest=digest("observation-v1-executable"),
                argv=("observation-v1-producer",),
                environment={},
                outputs=(output,),
            ).with_digest()
        else:
            artifact_digest = declared_artifact_digest or self.statement.artifact_digest
            payload_hex = self.statement.payload_digest.removeprefix("sha256:")
            command = NodeCommandSpecV2(
                strategy_id=command_strategy,
                node_spec=node,
                executable_alias="observation-v2-producer",
                executable_source="sealed_external",
                executable_digest=digest("observation-v2-executable"),
                argv_template=("observation-v2-producer", "{instance}"),
                environment={},
                declared_problem_inputs=(
                    DeclaredProblemInputSpec(
                        role="instance",
                        artifact_kind=input_kind,
                        artifact_digest=artifact_digest,
                        relative_path=f"../inputs/0000-{payload_hex}.bin",
                    ),
                ),
                outputs=(output,),
                expected_exit_code=0,
            ).with_digest()
        action = CampaignCandidateAction(
            campaign_plan_digest=self.append_campaign_plan(),
            campaign_spec_digest=self.campaign.digest,
            root_claim_digest=self.claim.claim_digest,
            command_spec_digest=action_command_digest or command.digest,
            node_spec_digest=command.node_spec_digest,
            strategy_id=action_strategy or command_strategy,
            expected_edge_kind="verified_by",
            root_leverage=1,
            probability_of_progress=1,
            checkability=1,
            information_gain=1,
            reuse_value=0,
            diversity_bonus=0,
            expected_cost=1,
            correlation_penalty=0,
        ).with_digest()
        return node, command, action

    def persist_command_records(
        self,
        node: NodeSpec,
        command: NodeCommandSpec | NodeCommandSpecV2,
        action: CampaignCandidateAction,
        *,
        persist_command: bool = True,
    ) -> None:
        node_bytes = canonical_json_bytes(node.to_dict())
        self.workspace.storage.put_bytes(node_bytes)
        self.workspace.ledger.append_record(
            "NodeSpec",
            node_bytes,
            expected_id=command.node_spec_digest,
        )
        if persist_command:
            persist_campaign_record(self.workspace, command)
        persist_campaign_record(self.workspace, action)


class CampaignObservationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "workspace"
        self.fixture = ObservationFixture(self.root)
        self.addCleanup(self.fixture.close)

    def test_snapshot_is_deterministic_after_reopen_and_has_no_dangling_links(self) -> None:
        observer = CampaignObserver(self.fixture.workspace.ledger)
        before = observer.snapshot()
        before_bytes = canonical_json_bytes(before.to_dict())

        self.assertEqual(before.authority, OBSERVATION_AUTHORITY)
        self.assertEqual(before.root_claim_digest, self.fixture.claim.claim_digest)
        self.assertEqual(before.frontier, (self.fixture.claim.claim_digest,))
        record_ids = {record.record_id for record in before.records}
        self.assertTrue(
            all(
                relationship.source_record_id in record_ids
                and relationship.target_record_id in record_ids
                for relationship in before.relationships
            )
        )
        self.assertEqual(before.blockers, ())

        self.fixture.workspace.close()
        with RuntimeWorkspace(self.root) as reopened:
            after = CampaignObserver(reopened.ledger).snapshot()
            self.assertEqual(canonical_json_bytes(after.to_dict()), before_bytes)

    def test_v2_command_action_relationships_survive_close_and_reopen(self) -> None:
        node, command, action = self.fixture.command_records(version=2)
        self.assertIs(type(command), NodeCommandSpecV2)
        self.fixture.persist_command_records(node, command, action)

        observer = CampaignObserver(self.fixture.workspace.ledger)
        before = observer.snapshot()
        before_bytes = canonical_json_bytes(before.to_dict())
        relationships = {
            (
                relationship.source_record_id,
                relationship.relation,
                relationship.role,
                relationship.target_record_id,
            )
            for relationship in before.relationships
        }
        self.assertEqual(before.blockers, ())
        self.assertNotIn("NodeCommandSpecV2", before.opaque_record_kinds)
        self.assertIn(
            (action.action_digest, "executes", "command_spec", command.digest),
            relationships,
        )
        self.assertIn(
            (command.digest, "executes", "node_spec", command.node_spec_digest),
            relationships,
        )
        self.assertIn(
            (
                command.digest,
                "consumes",
                "instance",
                self.fixture.statement.artifact_digest,
            ),
            relationships,
        )

        self.fixture.workspace.close()
        with RuntimeWorkspace(self.root) as reopened:
            after = CampaignObserver(reopened.ledger).snapshot()
            self.assertEqual(canonical_json_bytes(after.to_dict()), before_bytes)

    def test_v1_command_action_relationships_remain_exact(self) -> None:
        node, command, action = self.fixture.command_records(version=1)
        self.assertIs(type(command), NodeCommandSpec)
        self.fixture.persist_command_records(node, command, action)

        snapshot = CampaignObserver(self.fixture.workspace.ledger).snapshot()
        relationships = {
            (
                relationship.source_record_id,
                relationship.relation,
                relationship.role,
                relationship.ordinal,
                relationship.target_record_id,
            )
            for relationship in snapshot.relationships
        }
        self.assertEqual(snapshot.blockers, ())
        self.assertNotIn("NodeCommandSpec", snapshot.opaque_record_kinds)
        self.assertIn(
            (
                action.action_digest,
                "executes",
                "command_spec",
                0,
                command.digest,
            ),
            relationships,
        )
        self.assertIn(
            (
                command.digest,
                "executes",
                "node_spec",
                0,
                command.node_spec_digest,
            ),
            relationships,
        )

    def test_v2_action_missing_command_is_an_exact_v2_blocker(self) -> None:
        node, command, action = self.fixture.command_records(version=2)
        self.fixture.persist_command_records(
            node,
            command,
            action,
            persist_command=False,
        )

        snapshot = CampaignObserver(self.fixture.workspace.ledger).snapshot()
        blockers = tuple(
            blocker
            for blocker in snapshot.blockers
            if blocker.source_record_id == action.action_digest
            and blocker.relation == "executes"
            and blocker.target_id == command.digest
        )
        self.assertEqual(len(blockers), 1)
        self.assertEqual(blockers[0].code, "relationship.target_missing")
        self.assertEqual(blockers[0].target_kind, "NodeCommandSpecV2")

    def test_v2_action_rejects_substituted_command_binding(self) -> None:
        node, command, action = self.fixture.command_records(
            version=2,
            command_strategy="substituted",
            action_strategy="observe",
        )
        self.fixture.persist_command_records(node, command, action)

        snapshot = CampaignObserver(self.fixture.workspace.ledger).snapshot()
        blockers = tuple(
            blocker
            for blocker in snapshot.blockers
            if blocker.source_record_id == action.action_digest
            and blocker.target_id == command.digest
        )
        self.assertEqual(len(blockers), 1)
        self.assertEqual(
            blockers[0].code,
            "relationship.target_binding_mismatch",
        )
        self.assertEqual(blockers[0].target_kind, "NodeCommandSpecV2")
        self.assertFalse(
            any(
                relationship.source_record_id == action.action_digest
                and relationship.target_record_id == command.digest
                for relationship in snapshot.relationships
            )
        )

    def test_v2_action_rejects_wrong_record_kind_for_command(self) -> None:
        node, command, action = self.fixture.command_records(
            version=2,
            action_command_digest=self.fixture.statement.artifact_digest,
        )
        self.fixture.persist_command_records(
            node,
            command,
            action,
            persist_command=False,
        )

        snapshot = CampaignObserver(self.fixture.workspace.ledger).snapshot()
        blockers = tuple(
            blocker
            for blocker in snapshot.blockers
            if blocker.source_record_id == action.action_digest
            and blocker.target_id == self.fixture.statement.artifact_digest
        )
        self.assertEqual(len(blockers), 1)
        self.assertEqual(
            blockers[0].code,
            "relationship.target_kind_mismatch",
        )
        self.assertEqual(blockers[0].target_kind, "NodeCommandSpecV2")

    def test_v2_declared_input_links_fail_closed(self) -> None:
        missing_digest = digest("missing-v2-problem-input")
        missing_node, missing_command, missing_action = self.fixture.command_records(
            version=2,
            command_strategy="missing-input",
            declared_artifact_digest=missing_digest,
        )
        self.fixture.persist_command_records(
            missing_node,
            missing_command,
            missing_action,
        )
        wrong_node, wrong_command, wrong_action = self.fixture.command_records(
            version=2,
            command_strategy="wrong-kind-input",
            declared_artifact_digest=self.fixture.claim.claim_digest,
        )
        self.fixture.persist_command_records(
            wrong_node,
            wrong_command,
            wrong_action,
        )
        substituted_node, substituted_command, substituted_action = (
            self.fixture.command_records(
                version=2,
                command_strategy="substituted-input",
                declared_artifact_kind="tests.observation/SubstitutedInput@1",
            )
        )
        self.fixture.persist_command_records(
            substituted_node,
            substituted_command,
            substituted_action,
        )

        snapshot = CampaignObserver(self.fixture.workspace.ledger).snapshot()
        by_source = {
            blocker.source_record_id: blocker
            for blocker in snapshot.blockers
            if blocker.relation == "consumes"
        }
        self.assertEqual(
            by_source[missing_command.digest].code,
            "relationship.target_missing",
        )
        self.assertEqual(
            by_source[wrong_command.digest].code,
            "relationship.target_kind_mismatch",
        )
        self.assertEqual(
            by_source[substituted_command.digest].code,
            "relationship.target_binding_mismatch",
        )
        self.assertTrue(
            all(blocker.target_kind == "Artifact" for blocker in by_source.values())
        )

    def test_v1_payload_under_v2_record_kind_is_rejected(self) -> None:
        _, command, _ = self.fixture.command_records(version=1)
        self.assertIs(type(command), NodeCommandSpec)
        self.fixture.workspace.ledger.append_record(
            "NodeCommandSpecV2",
            canonical_json_bytes(command.to_dict()),
            identity_field="digest",
            expected_id=command.digest,
        )
        with self.assertRaisesRegex(
            ObservationIntegrityError,
            "invalid known NodeCommandSpecV2 record",
        ):
            CampaignObserver(self.fixture.workspace.ledger).snapshot()

    def test_cursor_feed_has_no_gaps_or_duplicates_and_sees_new_attempts(self) -> None:
        observer = CampaignObserver(self.fixture.workspace.ledger)
        initial = observer.changes()
        self.assertEqual(
            tuple(change.cursor for change in initial),
            tuple(range(1, len(initial) + 1)),
        )
        cursor = initial[-1].cursor

        self.fixture.append_attempt()
        attempt_cursor = observer.cursor_for(
            self.fixture.workspace.ledger.get_attempt("attempt-1").record.content_id
        )
        self.fixture.append_event("attempt-1", 0, "started")
        terminal = self.fixture.append_event("attempt-1", 1, "succeeded")
        new = observer.changes(after_cursor=cursor)
        self.assertEqual(
            tuple(change.cursor for change in new),
            tuple(range(cursor + 1, cursor + len(new) + 1)),
        )
        self.assertEqual(
            tuple(change.change_type for change in new),
            (ATTEMPT_SCHEDULED, ATTEMPT_EVENT_APPENDED, ATTEMPT_EVENT_APPENDED),
        )
        self.assertEqual(new[0].attempt_id, "attempt-1")
        self.assertEqual(new[-1].record.record_id, terminal.digest)

        # Idempotent retries retain their original cursor and do not create a
        # second notification.
        attempt = self.fixture.workspace.ledger.get_attempt("attempt-1")
        self.fixture.workspace.ledger.append_attempt(
            "attempt-1", attempt.record.canonical_bytes
        )
        self.assertEqual(
            observer.cursor_for(attempt.record.content_id),
            attempt_cursor,
        )
        self.assertEqual(observer.changes(after_cursor=new[-1].cursor), ())

    def test_snapshot_rejects_multiple_terminal_attempt_events(self) -> None:
        self.fixture.append_attempt()
        self.fixture.append_event("attempt-1", 0, "started")
        self.fixture.append_event("attempt-1", 1, "succeeded")
        self.fixture.append_event("attempt-1", 2, "failed")
        with self.assertRaisesRegex(
            ObservationIntegrityError,
            "more than one terminal event",
        ):
            CampaignObserver(self.fixture.workspace.ledger).snapshot()

    def test_snapshot_rejects_attempt_restart_after_terminal(self) -> None:
        self.fixture.append_attempt()
        self.fixture.append_event("attempt-1", 0, "succeeded")
        self.fixture.append_event("attempt-1", 1, "recovery_started")
        with self.assertRaisesRegex(
            ObservationIntegrityError,
            "starts after a terminal event",
        ):
            CampaignObserver(self.fixture.workspace.ledger).snapshot()

    def test_persisted_closure_and_dossier_do_not_confer_truth(self) -> None:
        fabricated = ClosureRecord(
            claim_digest=self.fixture.claim.claim_digest,
            logical_scope=self.fixture.scope,
            acceptance_policy_digest=self.fixture.policy.digest,
            derived_status=ClaimStatus.PROVED,
            supporting_edge_digest=digest("missing-edge"),
            dependency_closure_digest=digest("missing-dependency"),
            closure_validator_digest=digest("untrusted-validator"),
            validation_record_digests=(),
            coverage_validation_record_digests=(),
            audit_record_digests=(),
            reproduction_record_digests=(),
            timestamp=self.fixture.timestamp,
        ).with_digest()
        self.fixture.workspace.persist_typed_record(fabricated)
        false_assessment = ClaimAssessment(
            claim_digest=self.fixture.claim.claim_digest,
            logical_scope=self.fixture.scope,
            acceptance_policy_digest=self.fixture.policy.digest,
            status=ClaimStatus.PROVED,
            trust_classification=TrustClassification.LEAN_KERNEL_VERIFIED,
            audit_status=AuditStatus.AUDITED,
            reproduction_levels=(),
            eligible_closure_digest=fabricated.digest,
        )
        dossier = CampaignDossier(
            campaign_spec_digest=self.fixture.campaign.digest,
            problem_version=self.fixture.campaign.problem_version,
            root=false_assessment,
            accepted_descendants=(),
            reportable_descendant_digests=(),
            outcome=CampaignOutcome.PROVED,
            remaining_frontier=(),
            blockers=(),
            resource_usage={},
            generated_at=self.fixture.timestamp,
        ).with_digest()
        persist_campaign_dossier(
            self.fixture.workspace.ledger,
            self.fixture.workspace.storage,
            dossier,
        )

        observer = CampaignObserver(self.fixture.workspace.ledger)
        snapshot = observer.snapshot()
        status = snapshot.claims[0]
        self.assertEqual(status.truth_status, ClaimStatus.UNRESOLVED)
        self.assertEqual(
            status.truth_reason_codes,
            ("claim.eligibility_not_evaluated",),
        )
        self.assertEqual(status.closure_record_digests, (fabricated.digest,))
        self.assertEqual(observer.dossier(dossier.digest), dossier)

    def test_exact_closure_repository_can_derive_truth(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("real Linux V1 closure execution is required by check-historical-runtime-linux")
        # Reuse the core closure suite's factory because its resolver snapshots
        # can only be created by real validator/reproduction executions.
        from proofgraph.manifest import (
            SEMANTIC_APPROVAL_DECISION,
            SEMANTIC_APPROVAL_TYPE,
            SemanticLockApproval,
        )
        from proofgraph.policy import compare_acceptance_policies
        from tests.test_closure import make_leaf

        authoritative = make_leaf("observation-authoritative")
        self.addCleanup(authoritative.validation_runtime.workspace.close)
        repository = authoritative.repository()

        root = Path(self.temporary.name) / "authoritative-workspace"
        with RuntimeWorkspace(root) as workspace:
            workspace.persist_typed_record(authoritative.registry)
            workspace.persist_typed_record(authoritative.policy)
            manifest_digest = workspace.persist_typed_record(authoritative.manifest)
            approval = SemanticLockApproval(
                type=SEMANTIC_APPROVAL_TYPE,
                decision=SEMANTIC_APPROVAL_DECISION,
                problem_id=authoritative.manifest.id,
                problem_version=authoritative.manifest.version,
                semantic_fingerprint=str(
                    authoritative.manifest.formal_target["specification_hash"]
                ),
                acceptance_policy_digest=authoritative.policy.digest,
                validator_registry_digest=authoritative.registry.digest,
                approved_by="observation-test",
                approved_at="2026-08-13T00:00:00Z",
            ).with_digest()
            campaign = CampaignSpec(
                campaign_id="campaign:authoritative-observation",
                version="observation-v1",
                problem_version=authoritative.manifest.version,
                root_claim={"claim_digest": authoritative.claim.claim_digest},
                knowledge_snapshot={
                    "semantic_fingerprint": approval.semantic_fingerprint
                },
                budget={"attempts": 1},
                stop_policy={"on_root_closure": True},
                acceptance_policy_digest=authoritative.policy.digest,
                tool_and_model_policy={},
                network_policy={"mode": "forbidden"},
                human_approval_policy={"approval_digest": approval.digest},
                publication_policy={},
            ).with_digest()
            comparison = compare_acceptance_policies(
                authoritative.policy, authoritative.policy
            )
            workspace.persist_typed_record(approval)
            workspace.persist_typed_record(campaign)
            workspace.persist_typed_record(comparison)
            workspace.activate_campaign(
                campaign_spec_digest=campaign.digest,
                problem_manifest_digest=manifest_digest,
                semantic_approval_digest=approval.digest,
                policy_comparison_digest=comparison.digest,
                activated_at="2026-08-13T00:00:01Z",
            )
            for artifact in authoritative.artifacts:
                label = str(artifact.provenance["label"])
                workspace.storage.put_bytes(
                    f"payload:{label}".encode("utf-8")
                )
                workspace.persist_typed_record(artifact)
            for record in (
                authoritative.claim,
                authoritative.edge,
                authoritative.dependency,
                *authoritative.validations,
                authoritative.audit,
                authoritative.route,
                authoritative.reproduction,
                authoritative.closure,
            ):
                workspace.persist_typed_record(record)

            snapshot = CampaignObserver(
                workspace.ledger,
                closure_repository=repository,
            ).snapshot()
            self.assertEqual(snapshot.claims[0].truth_status, ClaimStatus.PROVED)
            self.assertEqual(
                snapshot.claims[0].truth_reason_codes,
                ("claim.eligible_closure_proved",),
            )

    def test_unknown_record_is_opaque_and_digest_fields_do_not_become_links(self) -> None:
        payload = canonical_json_bytes(
            {
                "schema_version": 1,
                "pretend_claim_digest": self.fixture.claim.claim_digest,
            }
        )
        opaque = self.fixture.workspace.ledger.append_record("DomainPrivate", payload)
        snapshot = CampaignObserver(self.fixture.workspace.ledger).snapshot()
        self.assertIn("DomainPrivate", snapshot.opaque_record_kinds)
        self.assertFalse(
            any(
                relationship.source_record_id == opaque.content_id
                for relationship in snapshot.relationships
            )
        )

    def test_observation_sidecar_backfills_and_preserves_cursors_after_reopen(self) -> None:
        observer = CampaignObserver(self.fixture.workspace.ledger)
        before = observer.changes()
        expected = tuple(
            (entry.cursor, entry.record.record_id, entry.change_type)
            for entry in before
        )
        sidecar_path = observer.observation_index_path
        self.assertTrue(sidecar_path.is_file())
        self.fixture.workspace.close()
        with RuntimeWorkspace(self.root) as reopened:
            reopened_observer = CampaignObserver(reopened.ledger)
            after = reopened_observer.changes()
            self.assertEqual(
                tuple(
                    (entry.cursor, entry.record.record_id, entry.change_type)
                    for entry in after
                ),
                expected,
            )
            self.assertEqual(reopened_observer.observation_index_path, sidecar_path)

    def test_observation_sidecar_is_safe_for_concurrent_observers(self) -> None:
        first = CampaignObserver(self.fixture.workspace.ledger)
        second = CampaignObserver(self.fixture.workspace.ledger)
        self.fixture.append_attempt("attempt-concurrent")
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = (
                executor.submit(first.changes),
                executor.submit(second.changes),
            )
            results = tuple(future.result() for future in futures)
        first_feed, second_feed = results
        self.assertEqual(first_feed, second_feed)
        self.assertEqual(
            tuple(change.cursor for change in first_feed),
            tuple(range(1, len(first_feed) + 1)),
        )

    def test_snapshot_cursor_covers_exactly_its_captured_record_prefix(self) -> None:
        observer = CampaignObserver(self.fixture.workspace.ledger)
        captured_tail = observer.latest_cursor
        original_entries = observer._index.entries
        appended = False

        def append_after_capture(*args: object, **kwargs: object) -> object:
            nonlocal appended
            entries = original_entries(*args, **kwargs)
            if not appended:
                self.fixture.append_attempt("attempt-after-snapshot-capture")
                appended = True
            return entries

        with patch.object(observer._index, "entries", side_effect=append_after_capture):
            snapshot = observer.snapshot()

        self.assertEqual(snapshot.cursor, captured_tail)
        self.assertNotIn(
            "attempt-after-snapshot-capture",
            tuple(attempt.attempt_id for attempt in snapshot.attempts),
        )
        resumed = observer.changes(after_cursor=snapshot.cursor)
        self.assertEqual(len(resumed), 1)
        self.assertEqual(resumed[0].change_type, ATTEMPT_SCHEDULED)
        self.assertEqual(resumed[0].attempt_id, "attempt-after-snapshot-capture")

    def test_change_page_tail_and_campaign_check_share_one_captured_prefix(self) -> None:
        observer = CampaignObserver(self.fixture.workspace.ledger)
        captured_tail = observer.latest_cursor
        original_entries = observer._index.entries
        appended = False

        def append_after_capture(*args: object, **kwargs: object) -> object:
            nonlocal appended
            entries = original_entries(*args, **kwargs)
            if not appended:
                self.fixture.append_attempt("attempt-after-feed-capture")
                appended = True
            return entries

        with patch.object(observer._index, "entries", side_effect=append_after_capture):
            page, tail = observer.change_page(after_cursor=captured_tail)

        self.assertEqual(page, ())
        self.assertEqual(tail, captured_tail)
        resumed, new_tail = observer.change_page(after_cursor=tail)
        self.assertEqual(new_tail, tail + 1)
        self.assertEqual(len(resumed), 1)
        self.assertEqual(resumed[0].attempt_id, "attempt-after-feed-capture")

    def test_sidecar_rejects_reuse_with_a_different_ledger_append_order(self) -> None:
        observer = CampaignObserver(self.fixture.workspace.ledger)
        original = observer.changes()
        records_by_id = {
            record.content_id: record
            for record in self.fixture.workspace.ledger.records()
        }
        alternate_path = Path(self.temporary.name) / "alternate.sqlite3"
        with SQLiteLedger(alternate_path) as alternate:
            for change in reversed(original):
                record = records_by_id[change.record.record_id]
                alternate.append_record(
                    record.kind,
                    record.canonical_bytes,
                    identity_field=record.identity_field,
                    expected_id=record.content_id,
                )
            wrong_ledger = CampaignObserver(
                alternate,
                observation_index_path=observer.observation_index_path,
            )
            with self.assertRaisesRegex(
                ObservationIntegrityError,
                "append-order prefix",
            ):
                wrong_ledger.changes()

    def test_observation_import_does_not_load_domain_packages(self) -> None:
        repository = Path(__file__).resolve().parents[1]
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(repository / "src")
        completed = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys; import proofgraph.observation; "
                    "print(','.join(sorted(name for name in sys.modules "
                    "if name.startswith(('proofgraph_graphs', 'proofgraph_ramsey', "
                    "'proofgraph_sat', 'proofgraph_spider')))))"
                ),
            ],
            cwd=repository,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, "\n")


if __name__ == "__main__":
    unittest.main()
