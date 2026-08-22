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

from proofgraph_cubic3dc.instances import FROZEN_MANIFEST, graph_for_house_of_graphs_id
from proofgraph_cubic3dc.models import EXACT_HOG_IDS, ThreeDecompositionCertificate
import proofgraph_cubic3dc.search as search_module
from proofgraph_cubic3dc.search import find_three_decomposition
import proofgraph_cubic3dc_research.components as component_module
from proofgraph_cubic3dc_research.components import (
    ASSEMBLY_ACTION_KIND,
    DISCOVER_ACTION_KIND,
    EXPLORE_ACTION_KIND,
    FINAL_AUDIT_ACTION_KIND,
    SKEPTIC_ACTION_KIND,
    Cubic3DCCertificateDiscoveryChecker,
    Cubic3DCCertificateDiscoveryWorker,
    Cubic3DCFinalAuditChecker,
    Cubic3DCFinalAuditWorker,
    Cubic3DCStageChecker,
    Cubic3DCStageWorker,
    build_assembly_action,
    build_certificate_discovery_action,
    build_exploration_actions,
    build_final_audit_action,
    build_skeptic_action,
)
from proofgraph_cubic3dc_research.wire import (
    CAMPAIGN_SCOPE,
    STAGE_ASSEMBLY,
    STAGE_EXPLORATION,
    STAGE_LEAF_CHECK_PLACEHOLDER,
    STAGE_SKEPTIC,
    Cubic3DCFinalAuditReport,
    Cubic3DCFinalAuditRequest,
    Cubic3DCResearchWireError,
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
) -> Cubic3DCStageMemo:
    request = Cubic3DCStageRequest.from_bytes(
        action.new_input_blobs[0].payload
    )
    memo = Cubic3DCStageMemo.for_request(request, body=body)
    store.put(memo.to_bytes(), expected_id=memo.payload_digest)
    return memo


class Cubic3DCResearchWireTests(unittest.TestCase):
    def test_stage_and_audit_records_round_trip_canonically(self) -> None:
        graph = graph_for_house_of_graphs_id(30869)
        request = Cubic3DCStageRequest(
            stage=STAGE_EXPLORATION,
            scope=scope_for_hog_id(30869),
            subject_claim_digest=_id("claim-30869"),
            ordered_input_digests=(
                FROZEN_MANIFEST.payload_digest,
                graph.payload_digest,
            ),
        )
        memo = Cubic3DCStageMemo.for_request(request, body="Explore this graph.")
        self.assertEqual(Cubic3DCStageRequest.from_bytes(request.to_bytes()), request)
        self.assertEqual(Cubic3DCStageMemo.from_bytes(memo.to_bytes()), memo)
        memo.require_for(request)

        digests = tuple(_id(f"audit-input-{index}") for index in range(18))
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
            skeptic_memo_digest=digests[17],
        )
        report = Cubic3DCFinalAuditReport(
            request_payload_digest=audit_request.payload_digest,
            checked_input_digests=audit_request.ordered_input_digests,
        )
        self.assertEqual(
            Cubic3DCFinalAuditRequest.from_bytes(audit_request.to_bytes()),
            audit_request,
        )
        self.assertEqual(
            Cubic3DCFinalAuditReport.from_bytes(report.to_bytes()), report
        )
        report.require_for(audit_request)
        self.assertTrue(report.to_dict()["formal_proof_checked"])
        self.assertTrue(report.to_dict()["ready_for_certification"])

    def test_wire_rejects_noncanonical_constants_aliases_and_cross_scope(self) -> None:
        graph = graph_for_house_of_graphs_id(30869)
        request = Cubic3DCStageRequest(
            stage=STAGE_EXPLORATION,
            scope=scope_for_hog_id(30869),
            subject_claim_digest=_id("claim-30869"),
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
                scope=scope_for_hog_id(30869),
                subject_claim_digest=_id("root"),
                ordered_input_digests=tuple(_id(f"leaf-{i}") for i in range(3)),
            )
        with self.assertRaises(Cubic3DCResearchWireError):
            replace(
                request,
                ordered_input_digests=(graph.payload_digest, graph.payload_digest),
            )


class Cubic3DCResearchComponentTests(unittest.TestCase):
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
            self.assertEqual(memo.scope, scope_for_hog_id(30869))
            self.assertEqual(memo.subject_claim_digest, _id("claim-30869"))

            wrong_worker = wrap_worker_outputs(
                action.envelope, _id("wrong-worker"), outputs
            )
            invalid = Cubic3DCStageChecker(
                EXPLORE_ACTION_KIND, MEMO_IMPLEMENTATION
            ).check(action.envelope, wrong_worker, _resolved(action, store))
            self.assertIs(invalid.verdict, ResearchCheckVerdict.INVALID_CANDIDATE)

    def test_discovery_checker_calls_both_semantics_and_rejects_real_invalid(self) -> None:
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
                explore, store, body="Try spanning-tree complement patterns."
            )
            action = build_certificate_discovery_action(
                adapter_id=ADAPTER_ID,
                frontier_digest=FRONTIER,
                house_of_graphs_id=30869,
                subject_claim_digest=subjects[30869],
                exploration_memo_digest=exploration_memo.payload_digest,
                finder_identity_digest=SEARCH_IMPLEMENTATION,
            )
            _put_action_request(action, store)
            worker = Cubic3DCCertificateDiscoveryWorker(
                store, search_module.find_three_decomposition, SEARCH_IMPLEMENTATION
            )
            outputs = worker(action.envelope)
            submission = wrap_worker_outputs(
                action.envelope, worker.worker_identity_digest, outputs
            )
            checker = Cubic3DCCertificateDiscoveryChecker(SEARCH_IMPLEMENTATION)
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

            graph = graph_for_house_of_graphs_id(30869)
            invalid_certificate = ThreeDecompositionCertificate(
                graph_payload_digest=graph.payload_digest,
                edge_colors=("G",) * len(graph.edges),
            )
            invalid_submission = wrap_worker_outputs(
                action.envelope,
                worker.worker_identity_digest,
                ((component_module.CERTIFICATE_MEDIA_TYPE, invalid_certificate.to_bytes()),),
            )
            invalid = checker.check(
                action.envelope, invalid_submission, _resolved(action, store)
            )
            self.assertIs(invalid.verdict, ResearchCheckVerdict.INVALID_CANDIDATE)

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
                exploration_memos.append(
                    _memo_from_action(action, store, body=f"explore {house_of_graphs_id}")
                )
                graph = graph_for_house_of_graphs_id(house_of_graphs_id)
                certificate = find_three_decomposition(graph)
                self.assertIsNotNone(certificate)
                assert certificate is not None
                store.put(
                    certificate.to_bytes(), expected_id=certificate.payload_digest
                )
                certificates.append(certificate)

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
            skeptic_worker = Cubic3DCStageWorker(
                SKEPTIC_ACTION_KIND,
                store,
                lambda request, inputs: "skeptic memo; no proof authority",
                MEMO_IMPLEMENTATION,
            )
            skeptic_outputs = skeptic_worker(skeptic_action.envelope)
            skeptic_memo = Cubic3DCStageMemo.from_bytes(skeptic_outputs[0][1])
            store.put(skeptic_memo.to_bytes(), expected_id=skeptic_memo.payload_digest)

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
                skeptic_memo_digest=skeptic_memo.payload_digest,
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
            report.require_for(audit_request)
            self.assertTrue(report.to_dict()["ready_for_certification"])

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


if __name__ == "__main__":
    unittest.main()
