from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchResourceBudget,
    ResearchToolPolicy,
    wrap_worker_outputs,
)
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.models import ResearchCheckVerdict
from proofgraph_research.strategy import (
    CUBIC3DC_RECIPE_ROLLBACK_CONNECTIVITY_CSP,
    ResearchStrategyCapsule,
    ResearchStrategySelection,
)

from proofgraph_cubic3dc.instances import FROZEN_MANIFEST, graph_for_house_of_graphs_id
from proofgraph_cubic3dc.models import EXACT_HOG_IDS, ThreeDecompositionCertificate
import proofgraph_cubic3dc.search as search_module
from proofgraph_cubic3dc.search import find_three_decomposition
import proofgraph_cubic3dc_research.components as component_module
from proofgraph_cubic3dc_research.components import (
    ASSEMBLY_ACTION_KIND,
    EXPLORE_ACTION_KIND,
    FIND_FALLBACK_ACTION_KIND,
    FINAL_AUDIT_ACTION_KIND,
    PROMOTE_ACTION_KIND,
    SKEPTIC_REPORT_MEDIA_TYPE,
    SKEPTIC_ACTION_KIND,
    Cubic3DCCertificateFallbackChecker,
    Cubic3DCCertificateFallbackWorker,
    Cubic3DCCertificatePromotionChecker,
    Cubic3DCCertificatePromotionWorker,
    Cubic3DCFinalAuditChecker,
    Cubic3DCFinalAuditWorker,
    Cubic3DCSkepticFallbackChecker,
    Cubic3DCSkepticFallbackWorker,
    Cubic3DCStageChecker,
    Cubic3DCStageWorker,
    build_assembly_action,
    build_certificate_fallback_action,
    build_certificate_promotion_action,
    build_exploration_actions,
    build_final_audit_action,
    build_skeptic_action,
    validate_cubic3dc_stage_inputs,
)
from proofgraph_cubic3dc_research.wire import (
    CAMPAIGN_SCOPE,
    CUBIC3DC_RESEARCH_PROFILE,
    SKEPTIC_DISPOSITION_BLOCKED,
    SKEPTIC_DISPOSITION_CLEAR,
    STAGE_ASSEMBLY,
    STAGE_EXPLORATION,
    STAGE_LEAF_CHECK_PLACEHOLDER,
    STAGE_LEAF_FORMALIZATION,
    STAGE_SKEPTIC,
    Cubic3DCFinalAuditReport,
    Cubic3DCFinalAuditRequest,
    Cubic3DCResearchWireError,
    Cubic3DCSkepticReport,
    Cubic3DCStageMemo,
    Cubic3DCStageRequest,
    scope_for_hog_id,
)
from proofgraph_cubic3dc_research.lean import (
    CUBIC3DC_ALLOWED_AXIOMS,
    Cubic3DCLeanObservation,
    build_cubic3dc_lean_base_archive,
    checked_leaf_receipt,
    prepare_assembly_lean_goal,
    prepare_leaf_lean_goal,
)


ADAPTER_ID = "proofgraph.cubic3dc.research.test.v1"
FRONTIER = sha256_digest(b"cubic3dc-test-frontier")
MEMO_IMPLEMENTATION = sha256_digest(b"cubic3dc-test-memo-producer")
SEARCH_IMPLEMENTATION = sha256_digest(Path(search_module.__file__).read_bytes())
FIRST_HOG_ID = EXACT_HOG_IDS[0]


def _id(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def _put_action_request(action, store: FilesystemContentAddressedStore) -> None:
    for blob in action.new_input_blobs:
        store.put(blob.payload, expected_id=blob.payload_digest)


def _resolved(action, store: FilesystemContentAddressedStore) -> dict[str, bytes]:
    return {
        digest_value: store.get(digest_value)
        for digest_value in {
            action.envelope.target_digest,
            *action.envelope.context_digests,
        }
    }


def _put_frozen_inputs(store: FilesystemContentAddressedStore) -> None:
    store.put(
        FROZEN_MANIFEST.to_bytes(), expected_id=FROZEN_MANIFEST.payload_digest
    )
    for house_of_graphs_id in EXACT_HOG_IDS:
        graph = graph_for_house_of_graphs_id(house_of_graphs_id)
        store.put(graph.to_bytes(), expected_id=graph.payload_digest)


def _passing_lean_observation(
    goal, store: FilesystemContentAddressedStore
) -> Cubic3DCLeanObservation:
    empty_digest = store.put(b"")
    observation = Cubic3DCLeanObservation(
        goal_payload_digest=goal.payload_digest,
        theorem_name=goal.theorem_name,
        candidate_source_payload_digest=goal.candidate_source_payload_digest,
        source_archive_payload_digest=goal.source_archive_payload_digest,
        support_source_payload_digests=goal.support_source_payload_digests,
        support_observation_payload_digests=(
            goal.support_observation_payload_digests
        ),
        support_receipt_payload_digests=goal.support_receipt_payload_digests,
        result="pass",
        raw_exit_status="succeeded",
        raw_exit_code=0,
        wall_time_ms=1,
        stdout_payload_digest=empty_digest,
        stdout_size_bytes=0,
        stderr_payload_digest=empty_digest,
        stderr_size_bytes=0,
        reported_axiom_surface=CUBIC3DC_ALLOWED_AXIOMS,
        escape_hatch_tokens=(),
    )
    store.put(observation.to_bytes(), expected_id=observation.payload_digest)
    return observation


def _memo_from_action(
    action,
    store: FilesystemContentAddressedStore,
    *,
    body: str,
    candidate_certificate_payload_digest: str | None = None,
) -> Cubic3DCStageMemo:
    request = Cubic3DCStageRequest.from_bytes(
        action.new_input_blobs[0].payload
    )
    memo = Cubic3DCStageMemo.for_request(
        request,
        body=body,
        candidate_certificate_payload_digest=(
            candidate_certificate_payload_digest
        ),
    )
    store.put(memo.to_bytes(), expected_id=memo.payload_digest)
    return memo


class Cubic3DCResearchWireTests(unittest.TestCase):
    def test_stage_and_audit_records_round_trip_canonically(self) -> None:
        self.assertEqual(
            CUBIC3DC_RESEARCH_PROFILE,
            "proofgraph.cubic3dc.research/exact-hog-44-batch2-poc@2",
        )
        graph = graph_for_house_of_graphs_id(FIRST_HOG_ID)
        request = Cubic3DCStageRequest(
            stage=STAGE_EXPLORATION,
            scope=scope_for_hog_id(FIRST_HOG_ID),
            subject_claim_digest=_id(f"claim-{FIRST_HOG_ID}"),
            ordered_input_digests=(
                FROZEN_MANIFEST.payload_digest,
                graph.payload_digest,
            ),
        )
        candidate_digest = _id(f"candidate-{FIRST_HOG_ID}")
        memo = Cubic3DCStageMemo.for_request(
            request,
            body="Explore this graph.",
            candidate_certificate_payload_digest=candidate_digest,
        )
        self.assertEqual(Cubic3DCStageRequest.from_bytes(request.to_bytes()), request)
        self.assertEqual(Cubic3DCStageMemo.from_bytes(memo.to_bytes()), memo)
        memo.require_for(request)
        self.assertEqual(
            memo.candidate_certificate_payload_digest, candidate_digest
        )
        self.assertEqual(memo.to_dict()["schema_version"], 2)
        with self.assertRaisesRegex(
            Cubic3DCResearchWireError, "contradicts its request fields"
        ):
            replace(memo, request_payload_digest=_id("fabricated-request"))

        formalization_request = Cubic3DCStageRequest(
            stage=STAGE_LEAF_FORMALIZATION,
            scope=scope_for_hog_id(FIRST_HOG_ID),
            subject_claim_digest=_id(f"claim-{FIRST_HOG_ID}"),
            ordered_input_digests=(
                graph.payload_digest,
                candidate_digest,
                _id("exploration-memo"),
            ),
        )
        with self.assertRaises(Cubic3DCResearchWireError):
            Cubic3DCStageMemo.for_request(
                formalization_request,
                body="not exploration",
                candidate_certificate_payload_digest=candidate_digest,
            )

        skeptic_request = Cubic3DCStageRequest(
            stage=STAGE_SKEPTIC,
            scope=CAMPAIGN_SCOPE,
            subject_claim_digest=_id("root-claim"),
            ordered_input_digests=(
                FROZEN_MANIFEST.payload_digest,
                *tuple(_id(f"skeptic-input-{index}") for index in range(25)),
            ),
        )
        skeptic_report = Cubic3DCSkepticReport.for_request(
            skeptic_request,
            disposition=SKEPTIC_DISPOSITION_CLEAR,
            blocking_issues=(),
            body="No unresolved issue remained after exact input review.",
        )
        self.assertEqual(
            Cubic3DCSkepticReport.from_bytes(skeptic_report.to_bytes()),
            skeptic_report,
        )
        skeptic_report.require_for(skeptic_request)
        with self.assertRaisesRegex(
            Cubic3DCResearchWireError, "memo construction"
        ):
            Cubic3DCStageMemo.for_request(
                skeptic_request,
                body="legacy unstructured skeptic memo",
            )

        blocked_skeptic = Cubic3DCSkepticReport.for_request(
            skeptic_request,
            disposition=SKEPTIC_DISPOSITION_BLOCKED,
            blocking_issues=("leaf theorem does not match the finite claim",),
            body="The mismatch remains unresolved.",
        )
        with self.assertRaisesRegex(
            Cubic3DCResearchWireError, "contradicts its blocking issues"
        ):
            replace(
                skeptic_report,
                disposition=SKEPTIC_DISPOSITION_BLOCKED,
            )
        with self.assertRaisesRegex(
            Cubic3DCResearchWireError, "contradicts its blocking issues"
        ):
            replace(blocked_skeptic, blocking_issues=())
        with self.assertRaisesRegex(
            Cubic3DCResearchWireError, "contradicts its request fields"
        ):
            replace(
                skeptic_report,
                request_payload_digest=_id("fabricated-skeptic-request"),
            )

        digests = tuple(_id(f"audit-input-{index}") for index in range(17))
        audit_request = Cubic3DCFinalAuditRequest(
            subject_claim_digest=_id("root-claim"),
            manifest_payload_digest=FROZEN_MANIFEST.payload_digest,
            exploration_memo_digests=digests[:3],
            certificate_payload_digests=digests[3:6],
            leaf_goal_payload_digests=digests[6:9],
            leaf_observation_payload_digests=digests[9:12],
            leaf_receipt_payload_digests=digests[12:15],
            assembly_goal_payload_digest=digests[15],
            assembly_observation_payload_digest=digests[16],
            skeptic_report_payload_digest=skeptic_report.payload_digest,
        )
        report = Cubic3DCFinalAuditReport(
            request_payload_digest=audit_request.payload_digest,
            checked_input_digests=audit_request.ordered_input_digests,
            skeptic_disposition=SKEPTIC_DISPOSITION_CLEAR,
        )
        self.assertEqual(
            Cubic3DCFinalAuditRequest.from_bytes(audit_request.to_bytes()),
            audit_request,
        )
        self.assertEqual(
            Cubic3DCFinalAuditReport.from_bytes(report.to_bytes()), report
        )
        report.require_for(audit_request, skeptic_report)
        self.assertTrue(report.to_dict()["formal_proof_checked"])
        self.assertTrue(report.to_dict()["ready_for_certification"])

        blocked_audit_request = replace(
            audit_request,
            skeptic_report_payload_digest=blocked_skeptic.payload_digest,
        )
        blocked_report = Cubic3DCFinalAuditReport(
            request_payload_digest=blocked_audit_request.payload_digest,
            checked_input_digests=blocked_audit_request.ordered_input_digests,
            skeptic_disposition=SKEPTIC_DISPOSITION_BLOCKED,
        )
        blocked_report.require_for(blocked_audit_request, blocked_skeptic)
        self.assertTrue(blocked_report.to_dict()["formal_proof_checked"])
        self.assertFalse(
            blocked_report.to_dict()["ready_for_certification"]
        )
        contradictory_readiness = blocked_report.to_dict()
        contradictory_readiness["ready_for_certification"] = True
        with self.assertRaisesRegex(
            Cubic3DCResearchWireError, "contradicts skeptic disposition"
        ):
            Cubic3DCFinalAuditReport.from_bytes(
                canonical_json_bytes(contradictory_readiness)
            )

    def test_wire_rejects_noncanonical_constants_aliases_and_cross_scope(self) -> None:
        graph = graph_for_house_of_graphs_id(FIRST_HOG_ID)
        request = Cubic3DCStageRequest(
            stage=STAGE_EXPLORATION,
            scope=scope_for_hog_id(FIRST_HOG_ID),
            subject_claim_digest=_id(f"claim-{FIRST_HOG_ID}"),
            ordered_input_digests=(
                FROZEN_MANIFEST.payload_digest,
                graph.payload_digest,
            ),
        )
        with self.assertRaises(Cubic3DCResearchWireError):
            Cubic3DCStageRequest.from_bytes(
                json.dumps(request.to_dict(), indent=2, sort_keys=True).encode()
            )
        changed = request.to_dict()
        changed["authority_effect"] = "proof"
        with self.assertRaises(Cubic3DCResearchWireError):
            Cubic3DCStageRequest.from_bytes(canonical_json_bytes(changed))
        with self.assertRaises(Cubic3DCResearchWireError):
            Cubic3DCStageRequest(
                stage=STAGE_ASSEMBLY,
                scope=scope_for_hog_id(FIRST_HOG_ID),
                subject_claim_digest=_id("root"),
                ordered_input_digests=tuple(_id(f"leaf-{i}") for i in range(3)),
            )
        with self.assertRaises(Cubic3DCResearchWireError):
            replace(
                request,
                ordered_input_digests=(graph.payload_digest, graph.payload_digest),
            )


class Cubic3DCResearchComponentTests(unittest.TestCase):
    def test_exploration_consumes_only_closed_recipe_capsules(self) -> None:
        graph = graph_for_house_of_graphs_id(FIRST_HOG_ID)
        capsule_payload = ResearchStrategyCapsule.from_selection(
            ResearchStrategySelection(
                recipe_id=CUBIC3DC_RECIPE_ROLLBACK_CONNECTIVITY_CSP
            )
        ).to_bytes()
        capsule_digest = sha256_digest(capsule_payload)
        request = Cubic3DCStageRequest(
            stage=STAGE_EXPLORATION,
            scope=scope_for_hog_id(FIRST_HOG_ID),
            subject_claim_digest=_id(f"claim-{FIRST_HOG_ID}"),
            ordered_input_digests=(
                FROZEN_MANIFEST.payload_digest,
                graph.payload_digest,
                capsule_digest,
            ),
        )
        inputs = {
            FROZEN_MANIFEST.payload_digest: FROZEN_MANIFEST.to_bytes(),
            graph.payload_digest: graph.to_bytes(),
            capsule_digest: capsule_payload,
        }
        validate_cubic3dc_stage_inputs(request, inputs)

        attacked = json.loads(capsule_payload)
        attacked["edge_colors"] = ["G", "R", "B"]
        attacked_payload = canonical_json_bytes(attacked)
        attacked_digest = sha256_digest(attacked_payload)
        attacked_request = replace(
            request,
            ordered_input_digests=(
                FROZEN_MANIFEST.payload_digest,
                graph.payload_digest,
                attacked_digest,
            ),
        )
        with self.assertRaises(ValueError):
            validate_cubic3dc_stage_inputs(
                attacked_request,
                {
                    FROZEN_MANIFEST.payload_digest: FROZEN_MANIFEST.to_bytes(),
                    graph.payload_digest: graph.to_bytes(),
                    attacked_digest: attacked_payload,
                },
            )

    def test_three_exploration_actions_are_visible_distinct_and_network_configurable(self) -> None:
        subjects = {item: _id(f"claim-{item}") for item in EXACT_HOG_IDS}
        budget = ResearchResourceBudget(
            max_output_blobs=1,
            max_output_blob_bytes=512 * 1024,
            max_total_output_bytes=512 * 1024,
            max_wall_time_ms=60_000,
            max_peak_memory_bytes=1 << 30,
            max_tool_calls=1,
            max_network_requests=10,
        )
        actions = build_exploration_actions(
            adapter_id=ADAPTER_ID,
            frontier_digest=FRONTIER,
            subject_claim_digests=subjects,
            implementation_identity_digest=MEMO_IMPLEMENTATION,
            budget=budget,
            tool_policy=ResearchToolPolicy(_id("sandbox"), ("web",)),
            network_policy=ResearchNetworkPolicy(mode="unrestricted"),
        )
        self.assertEqual(len(actions), 3)
        self.assertEqual(
            tuple(
                Cubic3DCStageRequest.from_bytes(
                    action.new_input_blobs[0].payload
                ).scope
                for action in actions
            ),
            tuple(scope_for_hog_id(item) for item in EXACT_HOG_IDS),
        )
        self.assertEqual(len({item.binding.action_digest for item in actions}), 3)
        self.assertTrue(
            all(item.binding.action_kind == EXPLORE_ACTION_KIND for item in actions)
        )
        self.assertTrue(
            all(item.envelope.network_policy.mode == "unrestricted" for item in actions)
        )

    def test_exploration_worker_and_checker_bind_exact_request_and_memo(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "store")
            _put_frozen_inputs(store)
            action = build_exploration_actions(
                adapter_id=ADAPTER_ID,
                frontier_digest=FRONTIER,
                subject_claim_digests={
                    item: _id(f"claim-{item}") for item in EXACT_HOG_IDS
                },
                implementation_identity_digest=MEMO_IMPLEMENTATION,
            )[0]
            _put_action_request(action, store)
            worker = Cubic3DCStageWorker(
                EXPLORE_ACTION_KIND,
                store,
                lambda request, inputs: f"memo for {request.scope}",
                MEMO_IMPLEMENTATION,
            )
            outputs = worker(action.envelope)
            submission = wrap_worker_outputs(
                action.envelope, worker.worker_identity_digest, outputs
            )
            checker = Cubic3DCStageChecker(
                EXPLORE_ACTION_KIND, MEMO_IMPLEMENTATION
            )
            self.assertEqual(
                worker.worker_identity_digest,
                action.binding.worker_identity_digest,
            )
            self.assertEqual(
                checker.checker_identity_digest,
                action.binding.checker_identity_digest,
            )
            result = checker.check(
                action.envelope, submission, _resolved(action, store)
            )
            self.assertIs(result.verdict, ResearchCheckVerdict.VALID_CANDIDATE)
            memo = Cubic3DCStageMemo.from_bytes(outputs[0][1])
            self.assertEqual(memo.scope, scope_for_hog_id(FIRST_HOG_ID))
            self.assertEqual(
                memo.subject_claim_digest, _id(f"claim-{FIRST_HOG_ID}")
            )

            wrong_worker = wrap_worker_outputs(
                action.envelope, _id("wrong-worker"), outputs
            )
            invalid = Cubic3DCStageChecker(
                EXPLORE_ACTION_KIND, MEMO_IMPLEMENTATION
            ).check(action.envelope, wrong_worker, _resolved(action, store))
            self.assertIs(invalid.verdict, ResearchCheckVerdict.INVALID_CANDIDATE)

            smuggled_memo = Cubic3DCStageMemo.for_request(
                Cubic3DCStageRequest.from_bytes(
                    action.new_input_blobs[0].payload
                ),
                body="generic fallback must not claim live output",
                candidate_certificate_payload_digest=_id("smuggled-candidate"),
            )
            smuggled = wrap_worker_outputs(
                action.envelope,
                worker.worker_identity_digest,
                ((component_module.STAGE_MEMO_MEDIA_TYPE, smuggled_memo.to_bytes()),),
            )
            rejected = checker.check(
                action.envelope, smuggled, _resolved(action, store)
            )
            self.assertIs(
                rejected.verdict, ResearchCheckVerdict.INVALID_CANDIDATE
            )

    def test_promotion_is_byte_identical_dual_checked_and_memo_bound(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "store")
            _put_frozen_inputs(store)
            subjects = {item: _id(f"claim-{item}") for item in EXACT_HOG_IDS}
            graph = graph_for_house_of_graphs_id(FIRST_HOG_ID)
            certificate = find_three_decomposition(graph)
            self.assertIsNotNone(certificate)
            assert certificate is not None
            store.put(
                certificate.to_bytes(), expected_id=certificate.payload_digest
            )
            explore = build_exploration_actions(
                adapter_id=ADAPTER_ID,
                frontier_digest=FRONTIER,
                subject_claim_digests=subjects,
                implementation_identity_digest=MEMO_IMPLEMENTATION,
            )[0]
            _put_action_request(explore, store)
            exploration_memo = _memo_from_action(
                explore,
                store,
                body="Try spanning-tree complement patterns.",
                candidate_certificate_payload_digest=certificate.payload_digest,
            )
            action = build_certificate_promotion_action(
                adapter_id=ADAPTER_ID,
                frontier_digest=FRONTIER,
                house_of_graphs_id=FIRST_HOG_ID,
                subject_claim_digest=subjects[FIRST_HOG_ID],
                exploration_memo_digest=exploration_memo.payload_digest,
                candidate_certificate_payload_digest=certificate.payload_digest,
            )
            _put_action_request(action, store)
            self.assertEqual(action.binding.action_kind, PROMOTE_ACTION_KIND)
            worker = Cubic3DCCertificatePromotionWorker(store)
            outputs = worker(action.envelope)
            self.assertEqual(outputs[0][1], certificate.to_bytes())
            submission = wrap_worker_outputs(
                action.envelope, worker.worker_identity_digest, outputs
            )
            checker = Cubic3DCCertificatePromotionChecker()
            self.assertEqual(
                checker.checker_identity_digest,
                action.binding.checker_identity_digest,
            )
            with (
                mock.patch.object(
                    component_module,
                    "verify_three_decomposition",
                    wraps=component_module.verify_three_decomposition,
                ) as primary,
                mock.patch.object(
                    component_module,
                    "verify_three_decomposition_independent",
                    wraps=component_module.verify_three_decomposition_independent,
                ) as independent,
            ):
                checked = checker.check(
                    action.envelope, submission, _resolved(action, store)
                )
            self.assertIs(checked.verdict, ResearchCheckVerdict.VALID_CANDIDATE)
            primary.assert_called_once()
            independent.assert_called_once()

            invalid_certificate = ThreeDecompositionCertificate(
                graph_payload_digest=graph.payload_digest,
                edge_colors=("G",) * len(graph.edges),
            )
            invalid_submission = wrap_worker_outputs(
                action.envelope,
                worker.worker_identity_digest,
                (
                    (
                        component_module.CERTIFICATE_MEDIA_TYPE,
                        invalid_certificate.to_bytes(),
                    ),
                ),
            )
            with (
                mock.patch.object(
                    component_module,
                    "verify_three_decomposition",
                    return_value=True,
                ) as permissive_primary,
                mock.patch.object(
                    component_module,
                    "verify_three_decomposition_independent",
                    return_value=True,
                ) as permissive_independent,
            ):
                invalid = checker.check(
                    action.envelope, invalid_submission, _resolved(action, store)
                )
            self.assertIs(invalid.verdict, ResearchCheckVerdict.INVALID_CANDIDATE)
            permissive_primary.assert_not_called()
            permissive_independent.assert_not_called()

            mismatched_memo = Cubic3DCStageMemo.for_request(
                Cubic3DCStageRequest.from_bytes(explore.new_input_blobs[0].payload),
                body="claims another candidate",
                candidate_certificate_payload_digest=_id("another-candidate"),
            )
            store.put(mismatched_memo.to_bytes())
            mismatched_action = build_certificate_promotion_action(
                adapter_id=ADAPTER_ID,
                frontier_digest=FRONTIER,
                house_of_graphs_id=FIRST_HOG_ID,
                subject_claim_digest=subjects[FIRST_HOG_ID],
                exploration_memo_digest=mismatched_memo.payload_digest,
                candidate_certificate_payload_digest=certificate.payload_digest,
            )
            _put_action_request(mismatched_action, store)
            with self.assertRaisesRegex(ValueError, "differs from exploration memo"):
                worker(mismatched_action.envelope)

            other_subject_request = replace(
                Cubic3DCStageRequest.from_bytes(
                    explore.new_input_blobs[0].payload
                ),
                subject_claim_digest=_id("another-subject-claim"),
            )
            other_subject_memo = Cubic3DCStageMemo.for_request(
                other_subject_request,
                body="candidate for another claim",
                candidate_certificate_payload_digest=certificate.payload_digest,
            )
            store.put(other_subject_memo.to_bytes())
            subject_splice = build_certificate_promotion_action(
                adapter_id=ADAPTER_ID,
                frontier_digest=FRONTIER,
                house_of_graphs_id=FIRST_HOG_ID,
                subject_claim_digest=subjects[FIRST_HOG_ID],
                exploration_memo_digest=other_subject_memo.payload_digest,
                candidate_certificate_payload_digest=certificate.payload_digest,
            )
            _put_action_request(subject_splice, store)
            with self.assertRaisesRegex(ValueError, "subject claims"):
                worker(subject_splice.envelope)

    def test_explicit_fallback_runs_finder_under_distinct_identity(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "store")
            _put_frozen_inputs(store)
            subjects = {item: _id(f"claim-{item}") for item in EXACT_HOG_IDS}
            explore = build_exploration_actions(
                adapter_id=ADAPTER_ID,
                frontier_digest=FRONTIER,
                subject_claim_digests=subjects,
                implementation_identity_digest=MEMO_IMPLEMENTATION,
            )[0]
            _put_action_request(explore, store)
            exploration_memo = _memo_from_action(
                explore, store, body="no usable live candidate"
            )
            action = build_certificate_fallback_action(
                adapter_id=ADAPTER_ID,
                frontier_digest=FRONTIER,
                house_of_graphs_id=FIRST_HOG_ID,
                subject_claim_digest=subjects[FIRST_HOG_ID],
                exploration_memo_digest=exploration_memo.payload_digest,
                finder_identity_digest=SEARCH_IMPLEMENTATION,
            )
            _put_action_request(action, store)
            self.assertEqual(action.binding.action_kind, FIND_FALLBACK_ACTION_KIND)
            with mock.patch.object(
                search_module,
                "find_three_decomposition",
                wraps=search_module.find_three_decomposition,
            ) as finder:
                worker = Cubic3DCCertificateFallbackWorker(
                    store, finder, SEARCH_IMPLEMENTATION
                )
                outputs = worker(action.envelope)
            finder.assert_called_once()
            submission = wrap_worker_outputs(
                action.envelope, worker.worker_identity_digest, outputs
            )
            checker = Cubic3DCCertificateFallbackChecker(SEARCH_IMPLEMENTATION)
            result = checker.check(
                action.envelope, submission, _resolved(action, store)
            )
            self.assertIs(result.verdict, ResearchCheckVerdict.VALID_CANDIDATE)
            self.assertNotEqual(
                worker.worker_identity_digest,
                Cubic3DCCertificatePromotionWorker.worker_identity_digest,
            )

            live_memo = Cubic3DCStageMemo.for_request(
                Cubic3DCStageRequest.from_bytes(
                    explore.new_input_blobs[0].payload
                ),
                body="live memo must not enter the finder route",
                candidate_certificate_payload_digest=_id("live-candidate"),
            )
            store.put(live_memo.to_bytes())
            bypass = build_certificate_fallback_action(
                adapter_id=ADAPTER_ID,
                frontier_digest=FRONTIER,
                house_of_graphs_id=FIRST_HOG_ID,
                subject_claim_digest=subjects[FIRST_HOG_ID],
                exploration_memo_digest=live_memo.payload_digest,
                finder_identity_digest=SEARCH_IMPLEMENTATION,
            )
            _put_action_request(bypass, store)
            with self.assertRaisesRegex(ValueError, "null candidate binding"):
                worker(bypass.envelope)

    def test_ordered_real_lean_receipts_skeptic_and_formal_audit_are_bound(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "store")
            _put_frozen_inputs(store)
            base_digest = store.put(
                build_cubic3dc_lean_base_archive(Path("cubic3dc_lean_pack"))
            )
            subjects = {item: _id(f"claim-{item}") for item in EXACT_HOG_IDS}
            exploration_actions = build_exploration_actions(
                adapter_id=ADAPTER_ID,
                frontier_digest=FRONTIER,
                subject_claim_digests=subjects,
                implementation_identity_digest=MEMO_IMPLEMENTATION,
            )
            exploration_memos: list[Cubic3DCStageMemo] = []
            certificates: list[ThreeDecompositionCertificate] = []
            leaf_goals = []
            leaf_observations: list[Cubic3DCLeanObservation] = []
            leaf_receipts = []
            for house_of_graphs_id, action in zip(
                EXACT_HOG_IDS, exploration_actions, strict=True
            ):
                _put_action_request(action, store)
                graph = graph_for_house_of_graphs_id(house_of_graphs_id)
                certificate = find_three_decomposition(graph)
                self.assertIsNotNone(certificate)
                assert certificate is not None
                store.put(
                    certificate.to_bytes(), expected_id=certificate.payload_digest
                )
                certificates.append(certificate)
                exploration_memos.append(
                    _memo_from_action(
                        action,
                        store,
                        body=f"explore {house_of_graphs_id}",
                        candidate_certificate_payload_digest=(
                            certificate.payload_digest
                        ),
                    )
                )

                goal = prepare_leaf_lean_goal(
                    store,
                    base_project_payload_digest=base_digest,
                    task_claim_digest=subjects[house_of_graphs_id],
                    house_of_graphs_id=house_of_graphs_id,
                    certificate=certificate,
                )
                observation = _passing_lean_observation(goal, store)
                receipt = checked_leaf_receipt(store, goal, observation)
                leaf_goals.append(goal)
                leaf_observations.append(observation)
                leaf_receipts.append(receipt)

            receipt_digests = tuple(item.payload_digest for item in leaf_receipts)
            assembly_goal = prepare_assembly_lean_goal(
                store,
                task_claim_digest=_id("root-claim"),
                checked_leaf_receipt_payload_digests=receipt_digests,
            )
            assembly_observation = _passing_lean_observation(
                assembly_goal, store
            )

            skeptic_action = build_skeptic_action(
                adapter_id=ADAPTER_ID,
                frontier_digest=FRONTIER,
                subject_claim_digest=_id("root-claim"),
                manifest_payload_digest=FROZEN_MANIFEST.payload_digest,
                exploration_memo_digests=tuple(
                    item.payload_digest for item in exploration_memos
                ),
                graph_payload_digests=tuple(
                    graph_for_house_of_graphs_id(item).payload_digest
                    for item in EXACT_HOG_IDS
                ),
                certificate_payload_digests=tuple(
                    item.payload_digest for item in certificates
                ),
                base_project_payload_digest=base_digest,
                leaf_source_payload_digests=tuple(
                    item.candidate_source_payload_digest for item in leaf_goals
                ),
                leaf_goal_payload_digests=tuple(
                    item.payload_digest for item in leaf_goals
                ),
                leaf_observation_payload_digests=tuple(
                    item.payload_digest for item in leaf_observations
                ),
                leaf_receipt_payload_digests=receipt_digests,
                assembly_source_payload_digest=(
                    assembly_goal.candidate_source_payload_digest
                ),
                assembly_goal_payload_digest=assembly_goal.payload_digest,
                assembly_observation_payload_digest=(
                    assembly_observation.payload_digest
                ),
                implementation_identity_digest=MEMO_IMPLEMENTATION,
            )
            _put_action_request(skeptic_action, store)
            skeptic_request = Cubic3DCStageRequest.from_bytes(
                skeptic_action.new_input_blobs[0].payload
            )
            skeptic_report = Cubic3DCSkepticReport.for_request(
                skeptic_request,
                disposition=SKEPTIC_DISPOSITION_CLEAR,
                blocking_issues=(),
                body="Exact adversarial review found no unresolved blocker.",
            )
            store.put(
                skeptic_report.to_bytes(),
                expected_id=skeptic_report.payload_digest,
            )

            skeptic_worker = Cubic3DCSkepticFallbackWorker(
                store,
                lambda request, inputs: (
                    "Live skeptic transport failed; certification must remain "
                    "blocked."
                ),
                MEMO_IMPLEMENTATION,
            )
            fallback_outputs = skeptic_worker(skeptic_action.envelope)
            fallback_report = Cubic3DCSkepticReport.from_bytes(
                fallback_outputs[0][1]
            )
            self.assertEqual(
                fallback_report.disposition, SKEPTIC_DISPOSITION_BLOCKED
            )
            fallback_submission = wrap_worker_outputs(
                skeptic_action.envelope,
                skeptic_worker.worker_identity_digest,
                fallback_outputs,
            )
            skeptic_checker = Cubic3DCSkepticFallbackChecker(
                MEMO_IMPLEMENTATION
            )
            self.assertIs(
                skeptic_checker.check(
                    skeptic_action.envelope,
                    fallback_submission,
                    _resolved(skeptic_action, store),
                ).verdict,
                ResearchCheckVerdict.VALID_CANDIDATE,
            )
            forged_clear = wrap_worker_outputs(
                skeptic_action.envelope,
                skeptic_worker.worker_identity_digest,
                ((SKEPTIC_REPORT_MEDIA_TYPE, skeptic_report.to_bytes()),),
            )
            self.assertIs(
                skeptic_checker.check(
                    skeptic_action.envelope,
                    forged_clear,
                    _resolved(skeptic_action, store),
                ).verdict,
                ResearchCheckVerdict.INVALID_CANDIDATE,
            )
            store.put(
                fallback_report.to_bytes(),
                expected_id=fallback_report.payload_digest,
            )

            audit_request = Cubic3DCFinalAuditRequest(
                subject_claim_digest=_id("root-claim"),
                manifest_payload_digest=FROZEN_MANIFEST.payload_digest,
                exploration_memo_digests=tuple(
                    item.payload_digest for item in exploration_memos
                ),
                certificate_payload_digests=tuple(
                    item.payload_digest for item in certificates
                ),
                leaf_goal_payload_digests=tuple(
                    item.payload_digest for item in leaf_goals
                ),
                leaf_observation_payload_digests=tuple(
                    item.payload_digest for item in leaf_observations
                ),
                leaf_receipt_payload_digests=receipt_digests,
                assembly_goal_payload_digest=assembly_goal.payload_digest,
                assembly_observation_payload_digest=(
                    assembly_observation.payload_digest
                ),
                skeptic_report_payload_digest=skeptic_report.payload_digest,
            )
            audit_action = build_final_audit_action(
                adapter_id=ADAPTER_ID,
                frontier_digest=FRONTIER,
                request=audit_request,
            )
            _put_action_request(audit_action, store)
            with (
                mock.patch.object(
                    component_module,
                    "verify_three_decomposition",
                    return_value=True,
                ),
                mock.patch.object(
                    component_module,
                    "verify_three_decomposition_independent",
                    return_value=True,
                ),
            ):
                audit_worker = Cubic3DCFinalAuditWorker(store)
                audit_outputs = audit_worker(audit_action.envelope)
                audit_submission = wrap_worker_outputs(
                    audit_action.envelope,
                    audit_worker.worker_identity_digest,
                    audit_outputs,
                )
                audit_result = Cubic3DCFinalAuditChecker().check(
                    audit_action.envelope,
                    audit_submission,
                    _resolved(audit_action, store),
                )
            self.assertIs(
                audit_result.verdict, ResearchCheckVerdict.VALID_CANDIDATE
            )
            report = Cubic3DCFinalAuditReport.from_bytes(audit_outputs[0][1])
            report.require_for(audit_request, skeptic_report)
            self.assertTrue(report.to_dict()["ready_for_certification"])

            blocked_audit_request = replace(
                audit_request,
                skeptic_report_payload_digest=fallback_report.payload_digest,
            )
            blocked_audit_action = build_final_audit_action(
                adapter_id=ADAPTER_ID,
                frontier_digest=FRONTIER,
                request=blocked_audit_request,
            )
            _put_action_request(blocked_audit_action, store)
            with (
                mock.patch.object(
                    component_module,
                    "verify_three_decomposition",
                    return_value=True,
                ),
                mock.patch.object(
                    component_module,
                    "verify_three_decomposition_independent",
                    return_value=True,
                ),
            ):
                blocked_outputs = audit_worker(blocked_audit_action.envelope)
                blocked_submission = wrap_worker_outputs(
                    blocked_audit_action.envelope,
                    audit_worker.worker_identity_digest,
                    blocked_outputs,
                )
                blocked_result = Cubic3DCFinalAuditChecker().check(
                    blocked_audit_action.envelope,
                    blocked_submission,
                    _resolved(blocked_audit_action, store),
                )
            self.assertIs(
                blocked_result.verdict,
                ResearchCheckVerdict.VALID_CANDIDATE,
            )
            blocked_report = Cubic3DCFinalAuditReport.from_bytes(
                blocked_outputs[0][1]
            )
            blocked_report.require_for(
                blocked_audit_request, fallback_report
            )
            self.assertFalse(
                blocked_report.to_dict()["ready_for_certification"]
            )

            spliced_assembly_goal = replace(
                assembly_goal,
                task_claim_digest=_id("another-root-claim"),
            )
            store.put(
                spliced_assembly_goal.to_bytes(),
                expected_id=spliced_assembly_goal.payload_digest,
            )
            spliced_assembly_observation = _passing_lean_observation(
                spliced_assembly_goal, store
            )
            spliced_skeptic_request = replace(
                skeptic_request,
                ordered_input_digests=(
                    *skeptic_request.ordered_input_digests[:24],
                    spliced_assembly_goal.payload_digest,
                    spliced_assembly_observation.payload_digest,
                ),
            )
            spliced_skeptic = component_module.build_stage_action(
                adapter_id=ADAPTER_ID,
                frontier_digest=FRONTIER,
                request=spliced_skeptic_request,
                implementation_identity_digest=MEMO_IMPLEMENTATION,
                instruction="attempt aggregate claim splice at skeptic",
            )
            _put_action_request(spliced_skeptic, store)
            with self.assertRaisesRegex(ValueError, "assembly observation"):
                skeptic_worker(spliced_skeptic.envelope)

            spliced_audit_request = replace(
                audit_request,
                assembly_goal_payload_digest=(
                    spliced_assembly_goal.payload_digest
                ),
                assembly_observation_payload_digest=(
                    spliced_assembly_observation.payload_digest
                ),
            )
            spliced_audit = build_final_audit_action(
                adapter_id=ADAPTER_ID,
                frontier_digest=FRONTIER,
                request=spliced_audit_request,
            )
            _put_action_request(spliced_audit, store)
            with (
                mock.patch.object(
                    component_module,
                    "verify_three_decomposition",
                    return_value=True,
                ),
                mock.patch.object(
                    component_module,
                    "verify_three_decomposition_independent",
                    return_value=True,
                ),
                self.assertRaisesRegex(ValueError, "assembly chain"),
            ):
                audit_worker(spliced_audit.envelope)

            swapped = replace(
                Cubic3DCStageRequest.from_bytes(
                    skeptic_action.new_input_blobs[0].payload
                ),
                ordered_input_digests=(
                    *Cubic3DCStageRequest.from_bytes(
                        skeptic_action.new_input_blobs[0].payload
                    ).ordered_input_digests[:20],
                    receipt_digests[1],
                    receipt_digests[0],
                    receipt_digests[2],
                    *Cubic3DCStageRequest.from_bytes(
                        skeptic_action.new_input_blobs[0].payload
                    ).ordered_input_digests[23:],
                ),
            )
            swapped_action = component_module.build_stage_action(
                adapter_id=ADAPTER_ID,
                frontier_digest=FRONTIER,
                request=swapped,
                implementation_identity_digest=MEMO_IMPLEMENTATION,
                instruction="cross-spliced skeptic",
            )
            _put_action_request(swapped_action, store)
            with self.assertRaises(ValueError):
                skeptic_worker(swapped_action.envelope)

            first_exploration_request = Cubic3DCStageRequest.from_bytes(
                exploration_actions[0].new_input_blobs[0].payload
            )
            mismatched_memo = Cubic3DCStageMemo.for_request(
                first_exploration_request,
                body="attempted certificate substitution",
                candidate_certificate_payload_digest=_id("different-certificate"),
            )
            store.put(mismatched_memo.to_bytes())
            mismatched_skeptic_request = replace(
                skeptic_request,
                ordered_input_digests=(
                    skeptic_request.ordered_input_digests[0],
                    mismatched_memo.payload_digest,
                    *skeptic_request.ordered_input_digests[2:],
                ),
            )
            mismatched_skeptic = component_module.build_stage_action(
                adapter_id=ADAPTER_ID,
                frontier_digest=FRONTIER,
                request=mismatched_skeptic_request,
                implementation_identity_digest=MEMO_IMPLEMENTATION,
                instruction="attempt substitution at skeptic",
            )
            _put_action_request(mismatched_skeptic, store)
            with self.assertRaisesRegex(ValueError, "replaced downstream"):
                skeptic_worker(mismatched_skeptic.envelope)

            mismatched_audit_request = replace(
                audit_request,
                exploration_memo_digests=(
                    mismatched_memo.payload_digest,
                    *audit_request.exploration_memo_digests[1:],
                ),
            )
            mismatched_audit = build_final_audit_action(
                adapter_id=ADAPTER_ID,
                frontier_digest=FRONTIER,
                request=mismatched_audit_request,
            )
            _put_action_request(mismatched_audit, store)
            with self.assertRaisesRegex(ValueError, "replaced downstream"):
                audit_worker(mismatched_audit.envelope)


if __name__ == "__main__":
    unittest.main()
