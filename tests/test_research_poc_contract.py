from __future__ import annotations

import ast
from dataclasses import replace
from pathlib import Path
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.models import Artifact, Claim, EvidenceEdge, ScopeRef
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchNodeTelemetry,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchToolPolicy,
    wrap_worker_outputs,
)
from proofgraph_research.models import (
    CheckedResearchAttempt,
    DerivedResearchDelta,
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchAssessment,
    ResearchAssessmentKind,
    ResearchCampaignLimits,
    ResearchCheckResult,
    ResearchCheckVerdict,
    ResearchGraphDelta,
    ResearchStateView,
    bind_check_outcome,
)
from proofgraph_research.protocols import ResearchChecker, ResearchDomainAdapter


ROOT = Path(__file__).resolve().parents[1]


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def envelope() -> ResearchNodeEnvelope:
    return ResearchNodeEnvelope(
        node_id="research-node-1",
        frontier_digest=digest("frontier"),
        target_digest=digest("target"),
        context_digests=(digest("context"),),
        instruction="Search this exact instance and return candidate bytes.",
        budget=ResearchResourceBudget(
            max_output_blobs=2,
            max_output_blob_bytes=1024,
            max_total_output_bytes=2048,
            max_wall_time_ms=10_000,
            max_peak_memory_bytes=64 * 1024 * 1024,
            max_tool_calls=0,
            max_network_requests=0,
        ),
        tool_policy=ResearchToolPolicy(
            sandbox_policy_digest=digest("sandbox"),
            allowed_tool_ids=(),
        ),
        network_policy=ResearchNetworkPolicy(),
    )


def action() -> ProposedResearchAction:
    node = envelope()
    binding = ResearchActionBinding(
        node_envelope_digest=node.payload_digest,
        adapter_id="spider",
        action_kind="bounded-search",
        strategy_id="dfs",
        worker_identity_digest=digest("worker"),
        checker_capability="graceful-labeling",
        checker_identity_digest=digest("checker"),
    ).with_digest()
    return ProposedResearchAction(binding, node)


def checked_attempt() -> CheckedResearchAttempt:
    proposed = action()
    submission = wrap_worker_outputs(
        proposed.envelope,
        proposed.binding.worker_identity_digest,
        (("application/x-proofgraph-candidate", b"candidate"),),
    )
    telemetry = ResearchNodeTelemetry(
        proposed.envelope.payload_digest,
        proposed.binding.worker_identity_digest,
        "submitted",
        submission.payload_digest,
        "",
        "measured",
        10,
        1024,
        0,
        0,
    )
    result = bind_check_outcome(
        proposed,
        submission,
        RawResearchCheckOutcome(
        verdict=ResearchCheckVerdict.VALID_CANDIDATE,
        checked_output_digests=(submission.outputs[0].payload_digest,),
        reason_codes=("exact-check-passed",),
        ),
    )
    return CheckedResearchAttempt(proposed, submission, telemetry, result)


def graph_records(
    candidate_payload_digest: str,
) -> tuple[Artifact, Artifact, Claim, EvidenceEdge]:
    scope = ScopeRef(
        domain_pack_and_version="proofgraph.test@1",
        normalized_scope_digest=digest("scope"),
        scope_payload={"instance": 1},
    )
    statement = Artifact(
        payload_digest=digest("statement-payload"),
        kind="proofgraph.test/Statement@1",
        problem_version="test@1",
        domain_pack_and_version="proofgraph.test@1",
        logical_scope=scope,
        producer_attempt="research-statement",
        parent_artifact_digests=(),
        declared_trust_requirements={},
        provenance={"source": "fixture"},
        media_type="application/json",
    ).with_digest()
    candidate = Artifact(
        payload_digest=candidate_payload_digest,
        kind="proofgraph.test/Candidate@1",
        problem_version="test@1",
        domain_pack_and_version="proofgraph.test@1",
        logical_scope=scope,
        producer_attempt="research-node-1",
        parent_artifact_digests=(statement.artifact_digest,),
        declared_trust_requirements={},
        provenance={"source": "research"},
        media_type="application/json",
    ).with_digest()
    claim = Claim(
        problem_version="test@1",
        kind="existence",
        statement_artifact_digest=statement.artifact_digest,
        logical_scope=scope,
    ).with_digest()
    edge = EvidenceEdge(
        kind="tests",
        parent_claim_digest=claim.claim_digest,
        child_claim_digests=(),
        evidence_artifact_digests=(candidate.artifact_digest,),
    ).with_digest()
    return statement, candidate, claim, edge


def state_with_statement(
    statement: Artifact,
    claim: Claim | None = None,
) -> ResearchStateView:
    return ResearchStateView(
        campaign_digest=digest("campaign"),
        root_question_digest=digest("target"),
        frontier_digest=digest("frontier"),
        completed_steps=0,
        failed_steps=0,
        completed_actions=(),
        artifacts=(statement,),
        claims=() if claim is None else (claim,),
        edges=(),
        assessments=(),
        opaque_observation_digests=(),
    )


class ResearchPocContractTests(unittest.TestCase):
    def test_limits_are_global_only_and_exactly_typed(self) -> None:
        limits = ResearchCampaignLimits(
            max_steps=20,
            max_failures=5,
            max_wall_time_ms=60_000,
            max_total_output_bytes=1024 * 1024,
        )
        self.assertEqual(ResearchCampaignLimits.from_dict(limits.to_dict()), limits)
        for changes in (
            {"max_steps": True},
            {"max_steps": 0},
            {"max_failures": 21},
            {"max_wall_time_ms": 0},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(limits, **changes)

    def test_action_reuses_exact_envelope_and_binds_worker_checker(self) -> None:
        proposed = action()
        statement, _candidate, _claim, _edge = graph_records(digest("candidate"))
        state = state_with_statement(statement)
        proposed.require_for_state(
            state,
            adapter_id="spider",
            resolved_inputs={
                digest("target"): b"target",
                digest("context"): b"context",
            },
        )
        self.assertEqual(
            ResearchActionBinding.from_dict(proposed.binding.to_dict()),
            proposed.binding,
        )
        with self.assertRaisesRegex(ValueError, "another node envelope"):
            ProposedResearchAction(
                proposed.binding,
                replace(proposed.envelope, node_id="research-node-2"),
            )
        with self.assertRaises(ValueError):
            replace(proposed.binding, authority_effect="closes-claim")
        with self.assertRaises(ValueError):
            replace(proposed.binding, authoritative_status_created=True)
        with self.assertRaisesRegex(ValueError, "another frontier"):
            proposed.require_for_state(
                replace(state, frontier_digest=digest("other-frontier")),
                adapter_id="spider",
                resolved_inputs={
                    digest("target"): b"target",
                    digest("context"): b"context",
                },
            )
        with self.assertRaisesRegex(ValueError, "another domain adapter"):
            proposed.require_for_state(
                state,
                adapter_id="other-adapter",
                resolved_inputs={
                    digest("target"): b"target",
                    digest("context"): b"context",
                },
            )

    def test_check_result_is_exactly_submission_and_output_bound(self) -> None:
        attempt = checked_attempt()
        assert attempt.check_result is not None
        parsed = ResearchCheckResult.from_dict(attempt.check_result.to_dict())
        self.assertEqual(parsed, attempt.check_result)
        parsed.require_for(attempt.action, attempt.submission)  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "absent"):
            replace(
                parsed,
                check_digest="",
                checked_output_digests=(digest("invented-output"),),
            ).with_digest().require_for(attempt.action, attempt.submission)  # type: ignore[arg-type]
        with self.assertRaisesRegex(ValueError, "must bind"):
            replace(
                parsed,
                check_digest="",
                checked_output_digests=(),
            ).with_digest().require_for(attempt.action, attempt.submission)  # type: ignore[arg-type]

    def test_worker_failure_cannot_carry_a_checker_result(self) -> None:
        proposed = action()
        telemetry = ResearchNodeTelemetry(
            proposed.envelope.payload_digest,
            proposed.binding.worker_identity_digest,
            "failed",
            None,
            "worker exception",
            "measured",
            1,
            0,
            0,
            0,
        )
        with self.assertRaisesRegex(ValueError, "without a submission"):
            CheckedResearchAttempt(
                proposed,
                None,
                telemetry,
                checked_attempt().check_result,
            )

    def test_attempt_rejects_worker_identity_substitution(self) -> None:
        attempt = checked_attempt()
        substituted_binding = replace(
            attempt.action.binding,
            action_digest="",
            worker_identity_digest=digest("substituted-worker"),
        ).with_digest()
        substituted_action = ProposedResearchAction(
            substituted_binding,
            attempt.action.envelope,
        )
        with self.assertRaisesRegex(ValueError, "selected action implementation"):
            CheckedResearchAttempt(
                substituted_action,
                attempt.submission,
                attempt.telemetry,
                attempt.check_result,
            )

    def test_nonclosing_graph_delta_roundtrips_and_binds_attempt(self) -> None:
        attempt = checked_attempt()
        assert attempt.check_result is not None
        assert attempt.submission is not None
        statement, artifact, claim, edge = graph_records(
            attempt.submission.outputs[0].payload_digest
        )
        state = state_with_statement(statement)
        observation_blob = ResearchOutputBlob.capture(
            "application/json", b"observation"
        )
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest,
            kind=ResearchAssessmentKind.CHECKED_INSTANCE,
            evidence_artifact_digests=(artifact.artifact_digest,),
            observation_payload_digests=(observation_blob.payload_digest,),
            diagnostic="Exact singleton witness accepted; no family claim inferred.",
        ).with_digest()
        delta = ResearchGraphDelta(
            action_digest=attempt.action.binding.action_digest,
            check_result_digest=attempt.check_result.check_digest,
            artifacts=(artifact,),
            claims=(claim,),
            edges=(edge,),
            assessments=(assessment,),
            opaque_observation_digests=(observation_blob.payload_digest,),
        ).with_digest()
        delta.require_for(state, attempt)
        DerivedResearchDelta(delta, (observation_blob,)).require_for(state, attempt)
        parsed = ResearchGraphDelta.from_dict(delta.to_dict())
        self.assertEqual(parsed, delta)
        parsed.require_for(state, attempt)

    def test_checked_assessment_cannot_cite_unchecked_artifact_bytes(self) -> None:
        attempt = checked_attempt()
        assert attempt.check_result is not None
        statement, artifact, claim, _edge = graph_records(digest("unchecked-bytes"))
        state = state_with_statement(statement)
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest,
            kind=ResearchAssessmentKind.READY_FOR_CERTIFICATION,
            evidence_artifact_digests=(artifact.artifact_digest,),
            observation_payload_digests=(),
            diagnostic="must fail",
        ).with_digest()
        delta = ResearchGraphDelta(
            action_digest=attempt.action.binding.action_digest,
            check_result_digest=attempt.check_result.check_digest,
            artifacts=(artifact,),
            claims=(claim,),
            edges=(),
            assessments=(assessment,),
            opaque_observation_digests=(),
        ).with_digest()
        with self.assertRaisesRegex(ValueError, "checked output bytes"):
            delta.require_for(state, attempt)

    def test_checked_assessment_evidence_must_match_subject_scope(self) -> None:
        attempt = checked_attempt()
        assert attempt.check_result is not None
        assert attempt.submission is not None
        statement, artifact, claim, _edge = graph_records(
            attempt.submission.outputs[0].payload_digest
        )
        other_scope = replace(
            claim.logical_scope,
            normalized_scope_digest=digest("other-scope"),
            scope_payload={"instance": 2},
        )
        wrong_scope_artifact = replace(
            artifact,
            artifact_digest="",
            logical_scope=other_scope,
        ).with_digest()
        assessment = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest,
            kind=ResearchAssessmentKind.READY_FOR_CERTIFICATION,
            evidence_artifact_digests=(wrong_scope_artifact.artifact_digest,),
            observation_payload_digests=(),
            diagnostic="must fail",
        ).with_digest()
        delta = ResearchGraphDelta(
            action_digest=attempt.action.binding.action_digest,
            check_result_digest=attempt.check_result.check_digest,
            artifacts=(wrong_scope_artifact,),
            claims=(claim,),
            edges=(),
            assessments=(assessment,),
            opaque_observation_digests=(),
        ).with_digest()
        with self.assertRaisesRegex(ValueError, "another logical scope"):
            delta.require_for(state_with_statement(statement), attempt)

    def test_delta_rechecks_frontier_and_completed_action_at_final_gate(self) -> None:
        attempt = checked_attempt()
        assert attempt.check_result is not None
        statement, _artifact, _claim, _edge = graph_records(digest("candidate"))
        state = state_with_statement(statement)
        delta = ResearchGraphDelta(
            action_digest=attempt.action.binding.action_digest,
            check_result_digest=attempt.check_result.check_digest,
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=(),
        ).with_digest()
        with self.assertRaisesRegex(ValueError, "another frontier"):
            delta.require_for(
                replace(state, frontier_digest=digest("other-frontier")), attempt
            )
        completed = replace(
            state,
            completed_steps=1,
            completed_actions=(attempt.action.binding,),
        )
        with self.assertRaisesRegex(ValueError, "already completed"):
            delta.require_for(completed, attempt)

    def test_graph_and_assessment_references_are_validated_against_state_union(self) -> None:
        attempt = checked_attempt()
        assert attempt.check_result is not None
        assert attempt.submission is not None
        statement, artifact, claim, edge = graph_records(
            attempt.submission.outputs[0].payload_digest
        )
        state = state_with_statement(statement)
        base = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest,
            kind=ResearchAssessmentKind.CHECKED_INSTANCE,
            evidence_artifact_digests=(artifact.artifact_digest,),
            observation_payload_digests=(),
            diagnostic="checked",
        ).with_digest()
        cases = (
            (
                "subject Claim",
                replace(
                    base,
                    assessment_digest="",
                    subject_claim_digest=digest("missing-claim"),
                ).with_digest(),
                (artifact,),
                (claim,),
                (),
            ),
            (
                "evidence Artifact",
                replace(
                    base,
                    assessment_digest="",
                    evidence_artifact_digests=(digest("missing-artifact"),),
                ).with_digest(),
                (artifact,),
                (claim,),
                (),
            ),
            (
                "observation payload",
                replace(
                    base,
                    assessment_digest="",
                    observation_payload_digests=(digest("missing-observation"),),
                ).with_digest(),
                (artifact,),
                (claim,),
                (),
            ),
            (
                "parent Claim",
                base,
                (artifact,),
                (claim,),
                (
                    replace(
                        edge,
                        edge_digest="",
                        parent_claim_digest=digest("missing-parent"),
                    ).with_digest(),
                ),
            ),
        )
        for message, assessment, artifacts, claims, edges in cases:
            with self.subTest(message=message), self.assertRaisesRegex(
                ValueError, message
            ):
                ResearchGraphDelta(
                    action_digest=attempt.action.binding.action_digest,
                    check_result_digest=attempt.check_result.check_digest,
                    artifacts=artifacts,
                    claims=claims,
                    edges=edges,
                    assessments=(assessment,),
                    opaque_observation_digests=(),
                ).with_digest().require_for(state, attempt)

    def test_unchecked_or_failed_attempt_cannot_add_graph_records(self) -> None:
        proposed = action()
        telemetry = ResearchNodeTelemetry(
            proposed.envelope.payload_digest,
            proposed.binding.worker_identity_digest,
            "failed",
            None,
            "worker failed",
            "measured",
            1,
            0,
            0,
            0,
        )
        failed = CheckedResearchAttempt(proposed, None, telemetry, None)
        statement, artifact, claim, _edge = graph_records(digest("candidate"))
        state = state_with_statement(statement, claim)
        with self.assertRaisesRegex(ValueError, "unchecked attempts"):
            ResearchGraphDelta(
                action_digest=proposed.binding.action_digest,
                artifacts=(artifact,),
                claims=(claim,),
                edges=(),
                assessments=(),
                opaque_observation_digests=(),
            ).with_digest().require_for(state, failed)
        rejected = ResearchAssessment(
            action_digest=proposed.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            kind=ResearchAssessmentKind.REJECTED,
            evidence_artifact_digests=(),
            observation_payload_digests=(),
            diagnostic="worker failed before checking",
        ).with_digest()
        with self.assertRaisesRegex(ValueError, "only be assessed as inconclusive"):
            ResearchGraphDelta(
                action_digest=proposed.binding.action_digest,
                artifacts=(),
                claims=(),
                edges=(),
                assessments=(rejected,),
                opaque_observation_digests=(),
            ).with_digest().require_for(state, failed)

        checked = checked_attempt()
        assert checked.check_result is not None
        inconclusive_check = replace(
            checked.check_result,
            check_digest="",
            verdict=ResearchCheckVerdict.INCONCLUSIVE,
        ).with_digest()
        inconclusive_attempt = CheckedResearchAttempt(
            checked.action,
            checked.submission,
            checked.telemetry,
            inconclusive_check,
        )
        inconclusive_rejected = replace(
            rejected,
            assessment_digest="",
            action_digest=checked.action.binding.action_digest,
            check_result_digest=inconclusive_check.check_digest,
        ).with_digest()
        with self.assertRaisesRegex(ValueError, "only be assessed as inconclusive"):
            ResearchGraphDelta(
                action_digest=checked.action.binding.action_digest,
                check_result_digest=inconclusive_check.check_digest,
                artifacts=(),
                claims=(),
                edges=(),
                assessments=(inconclusive_rejected,),
                opaque_observation_digests=(),
            ).with_digest().require_for(state, inconclusive_attempt)

    def test_claim_statement_and_artifact_parent_must_exist(self) -> None:
        attempt = checked_attempt()
        assert attempt.check_result is not None
        assert attempt.submission is not None
        statement, artifact, claim, _edge = graph_records(
            attempt.submission.outputs[0].payload_digest
        )
        empty = ResearchStateView(
            campaign_digest=digest("campaign"),
            root_question_digest=digest("target"),
            frontier_digest=digest("frontier"),
            completed_steps=0,
            failed_steps=0,
            completed_actions=(),
            artifacts=(),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=(),
        )
        with self.assertRaisesRegex(ValueError, "missing parent Artifact"):
            ResearchGraphDelta(
                action_digest=attempt.action.binding.action_digest,
                check_result_digest=attempt.check_result.check_digest,
                artifacts=(artifact,),
                claims=(),
                edges=(),
                assessments=(),
                opaque_observation_digests=(),
            ).with_digest().require_for(empty, attempt)
        with self.assertRaisesRegex(ValueError, "missing statement Artifact"):
            ResearchGraphDelta(
                action_digest=attempt.action.binding.action_digest,
                check_result_digest=attempt.check_result.check_digest,
                artifacts=(),
                claims=(claim,),
                edges=(),
                assessments=(),
                opaque_observation_digests=(),
            ).with_digest().require_for(empty, attempt)
        self.assertNotEqual(statement.artifact_digest, artifact.artifact_digest)

    def test_proposed_architecture_requires_its_coverage_artifact(self) -> None:
        attempt = checked_attempt()
        assert attempt.check_result is not None
        statement, _artifact, parent, _edge = graph_records(digest("candidate"))
        state = state_with_statement(statement, parent)
        scope = parent.logical_scope
        child_statement = Artifact(
            payload_digest=digest("child-statement-payload"),
            kind="proofgraph.test/Statement@1",
            problem_version=parent.problem_version,
            domain_pack_and_version=scope.domain_pack_and_version,
            logical_scope=scope,
            producer_attempt="research-child-statement",
            parent_artifact_digests=(statement.artifact_digest,),
            declared_trust_requirements={},
            provenance={"source": "research"},
            media_type="application/json",
        ).with_digest()
        child = Claim(
            problem_version=parent.problem_version,
            kind="lemma",
            statement_artifact_digest=child_statement.artifact_digest,
            logical_scope=scope,
        ).with_digest()
        assembly = Artifact(
            payload_digest=digest("assembly-payload"),
            kind="proofgraph.test/Assembly@1",
            problem_version=parent.problem_version,
            domain_pack_and_version=scope.domain_pack_and_version,
            logical_scope=scope,
            producer_attempt="research-architecture",
            parent_artifact_digests=(statement.artifact_digest,),
            declared_trust_requirements={},
            provenance={"source": "research"},
            media_type="application/json",
        ).with_digest()
        coverage = Artifact(
            payload_digest=digest("coverage-payload"),
            kind="proofgraph.test/CoverageObligation@1",
            problem_version=parent.problem_version,
            domain_pack_and_version=scope.domain_pack_and_version,
            logical_scope=scope,
            producer_attempt="research-architecture",
            parent_artifact_digests=(statement.artifact_digest,),
            declared_trust_requirements={},
            provenance={"source": "research"},
            media_type="application/json",
        ).with_digest()
        edge = EvidenceEdge(
            kind="decomposes_into",
            parent_claim_digest=parent.claim_digest,
            child_claim_digests=(child.claim_digest,),
            evidence_artifact_digests=(),
            assembly_artifact_digest=assembly.artifact_digest,
            coverage_obligation_digest=coverage.artifact_digest,
        ).with_digest()

        def delta(artifacts: tuple[Artifact, ...]) -> ResearchGraphDelta:
            return ResearchGraphDelta(
                action_digest=attempt.action.binding.action_digest,
                check_result_digest=attempt.check_result.check_digest,
                artifacts=tuple(
                    sorted(artifacts, key=lambda item: item.artifact_digest)
                ),
                claims=(child,),
                edges=(edge,),
                assessments=(),
                opaque_observation_digests=(),
            ).with_digest()

        with self.assertRaisesRegex(ValueError, "missing Artifact"):
            delta((child_statement, assembly)).require_for(state, attempt)
        delta((child_statement, assembly, coverage)).require_for(state, attempt)

    def test_every_direct_authority_edge_kind_is_rejected(self) -> None:
        attempt = checked_attempt()
        assert attempt.check_result is not None
        assert attempt.submission is not None
        _statement, artifact, claim, edge = graph_records(
            attempt.submission.outputs[0].payload_digest
        )
        for kind in (
            "verified_by",
            "refutes",
            "formalizes",
        ):
            with self.subTest(kind=kind), self.assertRaisesRegex(
                ValueError, "forbids authority-bearing edge"
            ):
                closing = replace(edge, edge_digest="", kind=kind).with_digest()
                ResearchGraphDelta(
                    action_digest=attempt.action.binding.action_digest,
                    check_result_digest=attempt.check_result.check_digest,
                    artifacts=(artifact,),
                    claims=(claim,),
                    edges=(closing,),
                    assessments=(),
                    opaque_observation_digests=(),
                )

    def test_invalid_or_inconclusive_checks_cannot_be_promoted(self) -> None:
        attempt = checked_attempt()
        assert attempt.check_result is not None
        assert attempt.submission is not None
        statement, artifact, claim, _edge = graph_records(
            attempt.submission.outputs[0].payload_digest
        )
        state = state_with_statement(statement)
        positive = ResearchAssessment(
            action_digest=attempt.action.binding.action_digest,
            subject_claim_digest=claim.claim_digest,
            check_result_digest=attempt.check_result.check_digest,
            kind=ResearchAssessmentKind.READY_FOR_CERTIFICATION,
            evidence_artifact_digests=(artifact.artifact_digest,),
            observation_payload_digests=(),
            diagnostic="candidate",
        ).with_digest()
        for verdict in (
            ResearchCheckVerdict.INVALID_CANDIDATE,
            ResearchCheckVerdict.INCONCLUSIVE,
        ):
            with self.subTest(verdict=verdict), self.assertRaises(ValueError):
                check = replace(
                    attempt.check_result,
                    check_digest="",
                    verdict=verdict,
                ).with_digest()
                changed_attempt = CheckedResearchAttempt(
                    attempt.action, attempt.submission, attempt.telemetry, check
                )
                changed_assessment = replace(
                    positive,
                    assessment_digest="",
                    check_result_digest=check.check_digest,
                ).with_digest()
                ResearchGraphDelta(
                    action_digest=attempt.action.binding.action_digest,
                    check_result_digest=check.check_digest,
                    artifacts=(artifact,),
                    claims=(claim,),
                    edges=(),
                    assessments=(changed_assessment,),
                    opaque_observation_digests=(),
                ).with_digest().require_for(state, changed_attempt)

    def test_state_view_is_sorted_digest_bound_and_authority_free(self) -> None:
        proposed = action()
        statement, artifact, claim, edge = graph_records(digest("candidate"))
        view = ResearchStateView(
            campaign_digest=digest("campaign"),
            root_question_digest=digest("target"),
            frontier_digest=digest("frontier"),
            completed_steps=1,
            failed_steps=0,
            completed_actions=(proposed.binding,),
            artifacts=tuple(sorted((statement, artifact), key=lambda item: item.artifact_digest)),
            claims=(claim,),
            edges=(edge,),
            assessments=(),
            opaque_observation_digests=(),
        )
        self.assertEqual(view.completed_actions[0], proposed.binding)
        self.assertEqual(ResearchStateView.from_dict(view.to_dict()), view)
        mutable_actions = [proposed.binding]
        copied = replace(view, completed_actions=mutable_actions)  # type: ignore[arg-type]
        mutable_actions.clear()
        self.assertEqual(copied.completed_actions, (proposed.binding,))
        with self.assertRaisesRegex(ValueError, "duplicate-free"):
            replace(
                view,
                completed_actions=(proposed.binding, proposed.binding),
            )

    def test_fake_adapter_checker_and_byte_channels_form_a_two_step_seam(self) -> None:
        statement, _candidate, _claim, _edge = graph_records(digest("candidate"))
        state = state_with_statement(statement)
        target_blob = ResearchOutputBlob.capture(
            "application/json", b'{"instance":1}'
        )
        node = replace(
            envelope(),
            node_id="fake-action-1",
            target_digest=target_blob.payload_digest,
        )
        binding = ResearchActionBinding(
            node_envelope_digest=node.payload_digest,
            adapter_id="fake",
            action_kind="search",
            strategy_id="fake-worker",
            worker_identity_digest=digest("fake-worker"),
            checker_capability="fake-check",
            checker_identity_digest=digest("fake-checker"),
        ).with_digest()
        proposal = ProposedResearchAction(binding, node, (target_blob,))

        answer = b"checked-answer"
        submission = wrap_worker_outputs(
            node,
            binding.worker_identity_digest,
            (("application/octet-stream", answer),),
        )

        class FakeChecker:
            interface_version = "research.checker/1"
            capability = "fake-check"

            def check(self, node, candidate, resolved_inputs):  # type: ignore[no-untyped-def]
                self.last_inputs = resolved_inputs
                return RawResearchCheckOutcome(
                    ResearchCheckVerdict.VALID_CANDIDATE,
                    (candidate.outputs[0].payload_digest,),
                    ("fake-check-passed",),
                )

        observation = ResearchOutputBlob.capture(
            "application/json", b'{"learned":"feature"}'
        )
        proposed_input_artifact = Artifact(
            payload_digest=target_blob.payload_digest,
            kind="proofgraph.test/ResearchInput@1",
            problem_version=statement.problem_version,
            domain_pack_and_version=statement.domain_pack_and_version,
            logical_scope=statement.logical_scope,
            producer_attempt=node.node_id,
            parent_artifact_digests=(statement.artifact_digest,),
            declared_trust_requirements={},
            provenance={"source": "proposed-input"},
            media_type=target_blob.media_type,
        ).with_digest()

        class FakeAdapter:
            interface_version = "research.domain-adapter/1"
            adapter_id = "fake"
            coordinator_derivation_identity_digest = digest(
                "fake-coordinator-derivation"
            )

            def propose_actions(self, current, resolved_observations):  # type: ignore[no-untyped-def]
                return () if resolved_observations else (proposal,)

            def derive_delta(self, current, checked, resolved_inputs):  # type: ignore[no-untyped-def]
                delta = ResearchGraphDelta(
                    action_digest=checked.action.binding.action_digest,
                    check_result_digest=checked.check_result.check_digest,
                    artifacts=(proposed_input_artifact,),
                    claims=(),
                    edges=(),
                    assessments=(),
                    opaque_observation_digests=(observation.payload_digest,),
                ).with_digest()
                return DerivedResearchDelta(delta, (observation,))

        checker = FakeChecker()
        adapter = FakeAdapter()
        self.assertIsInstance(checker, ResearchChecker)
        self.assertIsInstance(adapter, ResearchDomainAdapter)
        proposals = adapter.propose_actions(state, {})
        self.assertEqual(proposals, (proposal,))
        resolved_inputs = {
            target_blob.payload_digest: target_blob.payload,
            digest("context"): b"context",
        }
        proposal.require_for_state(
            state,
            adapter_id=adapter.adapter_id,
            resolved_inputs=resolved_inputs,
        )
        raw = checker.check(node, submission, resolved_inputs)
        check = bind_check_outcome(proposal, submission, raw)
        telemetry = ResearchNodeTelemetry(
            node.payload_digest,
            binding.worker_identity_digest,
            "submitted",
            submission.payload_digest,
            "",
            "measured",
            1,
            1,
            0,
            0,
        )
        attempt = CheckedResearchAttempt(proposal, submission, telemetry, check)
        derived = adapter.derive_delta(state, attempt, resolved_inputs)
        derived.require_for(state, attempt)
        next_state = ResearchStateView(
            campaign_digest=state.campaign_digest,
            root_question_digest=state.root_question_digest,
            frontier_digest=digest("next-frontier"),
            completed_steps=1,
            failed_steps=0,
            completed_actions=(binding,),
            artifacts=tuple(
                sorted(
                    (*state.artifacts, proposed_input_artifact),
                    key=lambda item: item.artifact_digest,
                )
            ),
            claims=state.claims,
            edges=state.edges,
            assessments=(),
            opaque_observation_digests=(observation.payload_digest,),
        )
        self.assertEqual(
            adapter.propose_actions(
                next_state,
                {observation.payload_digest: observation.payload},
            ),
            (),
        )

    def test_contract_uses_existing_primitives_and_has_no_authority_stack(self) -> None:
        paths = (
            ROOT / "src" / "proofgraph_research" / "models.py",
            ROOT / "src" / "proofgraph_research" / "protocols.py",
        )
        imported: set[str] = set()
        combined = ""
        for path in paths:
            source = path.read_text(encoding="utf-8")
            combined += source
            tree = ast.parse(source)
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module)
                elif isinstance(node, ast.Import):
                    imported.update(alias.name for alias in node.names)
        self.assertFalse(imported & {"json", "hashlib", "sqlite3", "subprocess"})
        self.assertFalse(
            imported
            & {
                "proofgraph.campaign",
                "proofgraph.closure",
                "proofgraph.onboarding",
                "proofgraph.runtime",
                "proofgraph.result_identity",
            }
        )
        for forbidden in (
            "ClosureRecord(",
            "CampaignActivationRecord(",
            "ClaimStatus.",
            "structural_closure(",
        ):
            self.assertNotIn(forbidden, combined)

    def test_wire_models_reject_unknown_noncanonical_and_stale_identity(self) -> None:
        binding = action().binding
        unknown = binding.to_dict()
        unknown["approval"] = True
        with self.assertRaises(ValueError):
            ResearchActionBinding.from_dict(unknown)
        stale = binding.to_dict()
        stale["strategy_id"] = "other"
        with self.assertRaises(ValueError):
            ResearchActionBinding.from_dict(stale)
        canonical = canonical_json_bytes(binding.to_dict())
        self.assertNotIn(b" ", canonical)
        with self.assertRaisesRegex(ValueError, "count cap"):
            RawResearchCheckOutcome(
                ResearchCheckVerdict.INCONCLUSIVE,
                (),
                tuple(f"reason-{index:03d}" for index in range(257)),
            )


if __name__ == "__main__":
    unittest.main()
