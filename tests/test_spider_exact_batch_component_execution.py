from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchSubmission,
    ResearchToolPolicy,
)
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.models import ResearchCheckVerdict
from proofgraph_research.models import RawResearchCheckOutcome
from proofgraph_spider_exact_batch.components import (
    ASSEMBLY_ACTION_KIND,
    BOUNDED_DFS_ACTION_KIND,
    CANDIDATE_CHECK_RECEIPT_MEDIA_TYPE,
    CANDIDATE_MEDIA_TYPE,
    CANDIDATE_ROUTE_MEDIA_TYPE,
    DFS_OBSERVATION_MEDIA_TYPE,
    FINAL_AUDIT_REPORT_MEDIA_TYPE,
    LEAN_PREPARATION_ACTION_KIND,
    PROMOTION_ACTION_KIND,
    SKEPTIC_DISPOSITION_BLOCKED,
    SKEPTIC_DISPOSITION_CLEAR,
    ExactSpiderBatchComponentError,
    ExactSpiderBoundedDFSChecker,
    ExactSpiderBoundedDFSWorker,
    ExactSpiderCandidateCheckReceipt,
    ExactSpiderCandidatePromotionChecker,
    ExactSpiderCandidatePromotionWorker,
    ExactSpiderCheckedLeanReceipt,
    ExactSpiderDFSObservation,
    ExactSpiderFinalAuditChecker,
    ExactSpiderFinalAuditReport,
    ExactSpiderFinalAuditWorker,
    ExactSpiderLeanPreparationChecker,
    ExactSpiderLeanPreparationWorker,
    ExactSpiderSkepticReport,
    ExactSpiderThreeLeafAssemblyChecker,
    ExactSpiderThreeLeafAssemblyWorker,
    exact_spider_component_worker_identity,
)
import proofgraph_spider_exact_batch.components as component_module
from proofgraph_spider_exact_batch.codex import ExactSpiderExplorationMemo
from proofgraph_spider_exact_batch.hints import ExactSpiderNearLabelingHint
from proofgraph_spider_exact_batch.lean import (
    prepare_exact_spider_assembly_lean_goal,
    prepare_exact_spider_leaf_lean_goal,
)
from proofgraph_spider_exact_batch.package import (
    ExactSpiderBatchManifest,
    ExactSpiderHashSelection,
    ExactSpiderSelectionPool,
)
from proofgraph_spider_exact_batch.wire import (
    LEAF_ROUTE_DFS_FALLBACK,
    LEAF_ROUTE_PROMOTION,
    LEAF_SCOPES,
    STAGE_BOUNDED_DFS_FALLBACK,
    STAGE_EXACT_CANDIDATE_PROMOTION,
    STAGE_LEAN_LEAF,
    STAGE_LIVE_EXPLORATION,
    STAGE_SKEPTIC,
    STAGE_THREE_LEAF_ASSEMBLY,
    ExactSpiderBatchStageRequest,
    ExactSpiderBatchWorkflow,
    ExactSpiderCandidateRoute,
    ExactSpiderFinalAuditRequest,
)
from proofgraph_spider_research.end_to_end_lean import (
    LEAN_SOURCE_ARCHIVE_MEDIA_TYPE,
    deterministic_lean_checker_identity,
)
from proofgraph_spider_research.end_to_end_wire import (
    LEAN_GOAL_MEDIA_TYPE,
    LeanCheckObservation,
    LeanGoal,
)
from proofgraph_spiders.graphs import spider_graph
from proofgraph_spiders.models import GracefulLabelingCertificate
from proofgraph_spiders.search import SpiderSearchResult, SpiderSearchStatus


_LABELS = (
    (0, 16, 6, 15, 7, 14, 8, 5, 13, 9, 4, 12, 10, 3, 11, 2, 1),
    (0, 16, 6, 15, 7, 14, 8, 13, 4, 12, 9, 2, 11, 10, 5, 1, 3),
    (0, 16, 6, 15, 7, 14, 5, 13, 9, 4, 12, 10, 3, 11, 8, 2, 1),
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("ascii"))


class ExactSpiderBatchComponentExecutionTests(unittest.TestCase):
    def setUp(self) -> None:
        # The complete exact-16 layer is a tiny target-independent fixture.
        # Its fixed labeling below was derived once and is replayed directly;
        # these tests never invoke a graceful-labeling finder or renderer.
        self.pool = ExactSpiderSelectionPool.from_edge_count(16)
        self.selection = ExactSpiderHashSelection.from_pool(
            self.pool,
            selection_domain="synthetic-components-exact16-v1",
            source_commit="2" * 40,
        )
        self.manifest = ExactSpiderBatchManifest.from_selection(
            problem_id="synthetic-components-exact16-v1",
            pool=self.pool,
            selection=self.selection,
        )
        self.workflow = ExactSpiderBatchWorkflow.from_manifest(
            self.manifest,
            dfs_node_limit=1_000,
            coordinator_derivation_identity_digest=_digest(
                "synthetic component coordinator"
            ),
        )
        self.instance = self.manifest.instances[0]
        self.certificates = tuple(
            GracefulLabelingCertificate(
                instance_payload_digest=instance.payload_digest,
                graph_payload_digest=spider_graph(instance).payload_digest,
                vertex_labels=labels,
            )
            for instance, labels in zip(
                self.manifest.instances, _LABELS, strict=True
            )
        )
        self.candidate = self.certificates[0]
        self.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-exact-spider-components-"
        )
        self.addCleanup(self.temporary.cleanup)
        self.store = FilesystemContentAddressedStore(
            Path(self.temporary.name) / "store"
        )
        for payload in (
            self.pool.to_bytes(),
            self.selection.to_bytes(),
            self.manifest.to_bytes(),
            self.workflow.to_bytes(),
            *(instance.to_bytes() for instance in self.manifest.instances),
        ):
            self.store.put(payload)
        self.base_payload = b"synthetic exact-spider Lean base archive identity"
        self.base_digest = self.store.put(self.base_payload)

    def _request(
        self, *, stage: str, trailing_payloads: tuple[bytes, ...]
    ) -> ExactSpiderBatchStageRequest:
        trailing = tuple(self.store.put(payload) for payload in trailing_payloads)
        request = ExactSpiderBatchStageRequest(
            stage=stage,
            scope=LEAF_SCOPES[0],
            subject_claim_digest=_digest("synthetic leaf zero claim"),
            subject_payload_digest=self.instance.payload_digest,
            manifest_payload_digest=self.manifest.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            ordered_input_digests=(
                self.manifest.payload_digest,
                self.workflow.payload_digest,
                self.instance.payload_digest,
                *trailing,
            ),
        )
        request.require_matches(self.workflow)
        self.store.put(request.to_bytes())
        return request

    def _envelope(
        self, request: ExactSpiderBatchStageRequest
    ) -> ResearchNodeEnvelope:
        return ResearchNodeEnvelope(
            node_id=f"exact-spider-{request.stage}-test",
            frontier_digest=_digest("synthetic frontier"),
            target_digest=request.payload_digest,
            context_digests=tuple(sorted(request.ordered_input_digests)),
            instruction="Execute the synthetic exact-spider component test.",
            budget=ResearchResourceBudget(
                max_output_blobs=4,
                max_output_blob_bytes=1024 * 1024,
                max_total_output_bytes=4 * 1024 * 1024,
                max_wall_time_ms=60_000,
                max_peak_memory_bytes=1 << 30,
                max_tool_calls=0,
                max_network_requests=0,
            ),
            tool_policy=ResearchToolPolicy(_digest("sandbox policy")),
            network_policy=ResearchNetworkPolicy(),
        )

    def _resolved(self, envelope: ResearchNodeEnvelope) -> dict[str, bytes]:
        return {
            digest: self.store.get(digest)
            for digest in {envelope.target_digest, *envelope.context_digests}
        }

    @staticmethod
    def _submission(
        envelope: ResearchNodeEnvelope,
        worker_identity_digest: str,
        outputs: tuple[tuple[str, bytes], ...],
    ) -> ResearchSubmission:
        return ResearchSubmission(
            node_envelope_digest=envelope.payload_digest,
            worker_identity_digest=worker_identity_digest,
            outputs=tuple(
                ResearchOutputBlob.capture(media_type, payload)
                for media_type, payload in outputs
            ),
        )

    @staticmethod
    def _passing_observation(goal) -> LeanCheckObservation:  # type: ignore[no-untyped-def]
        empty = sha256_digest(b"")
        return LeanCheckObservation(
            goal_payload_digest=goal.payload_digest,
            module_name=goal.module_name,
            theorem_name=goal.theorem_name,
            base_project_payload_digest=goal.base_project_payload_digest,
            source_payload_digest=goal.source_payload_digest,
            toolchain_digest=goal.toolchain_digest,
            command_digest=goal.command_digest,
            result="pass",
            raw_exit_status="succeeded",
            raw_exit_code=0,
            wall_time_ms=1,
            stdout_digest=empty,
            stdout_size_bytes=0,
            stderr_digest=empty,
            stderr_size_bytes=0,
            diagnostic_digest=empty,
            diagnostic_size_bytes=0,
            reported_theorem_types=(goal.expected_rendered_type,),
            reported_axiom_surfaces=((),),
            escape_hatches_absent=True,
            escape_hatch_tokens=(),
        )

    def _routes(self) -> tuple[ExactSpiderCandidateRoute, ...]:
        return tuple(
            ExactSpiderCandidateRoute(
                manifest_payload_digest=self.manifest.payload_digest,
                workflow_payload_digest=self.workflow.payload_digest,
                leaf_ordinal=ordinal,
                instance_payload_digest=instance.payload_digest,
                exploration_memo_payload_digest=_digest(f"memo {ordinal}"),
                candidate_payload_digest=certificate.payload_digest,
                route=LEAF_ROUTE_PROMOTION,
                route_receipt_payload_digest=_digest(
                    f"dual check receipt {ordinal}"
                ),
                configured_dfs_node_limit=self.workflow.dfs_node_limit,
                dfs_nodes_visited=0,
            )
            for ordinal, (instance, certificate) in enumerate(
                zip(
                    self.manifest.instances,
                    self.certificates,
                    strict=True,
                )
            )
        )

    def _checked_receipt(
        self,
        *,
        scope: str,
        routes: tuple[ExactSpiderCandidateRoute, ...],
        certificates: tuple[GracefulLabelingCertificate, ...],
        goal,
        supporting_leaf_receipt_payload_digests: tuple[str, ...] = (),
    ) -> ExactSpiderCheckedLeanReceipt:  # type: ignore[no-untyped-def]
        observation = self._passing_observation(goal)
        checked = tuple(
            sorted({observation.payload_digest, sha256_digest(b"")})
        )
        outcome = RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            checked,
            ("synthetic-lean-valid",),
        )
        return ExactSpiderCheckedLeanReceipt.from_valid_check(
            manifest=self.manifest,
            workflow=self.workflow,
            scope=scope,
            candidate_routes=routes,
            certificates=certificates,
            lean_goal=goal,
            lean_observation=observation,
            generic_checker_identity_digest=(
                deterministic_lean_checker_identity()
            ),
            generic_outcome=outcome,
            supporting_leaf_receipt_payload_digests=(
                supporting_leaf_receipt_payload_digests
            ),
        )

    def _leaf_receipts(
        self, routes: tuple[ExactSpiderCandidateRoute, ...]
    ) -> tuple[ExactSpiderCheckedLeanReceipt, ...]:
        goals = tuple(
            prepare_exact_spider_leaf_lean_goal(
                self.store,
                manifest=self.manifest,
                workflow=self.workflow,
                leaf_ordinal=ordinal,
                task_claim_digest=_digest(f"leaf claim {ordinal}"),
                certificate=certificate,
                candidate_route=route,
                base_project_payload_digest=self.base_digest,
            )
            for ordinal, (certificate, route) in enumerate(
                zip(self.certificates, routes, strict=True)
            )
        )
        return tuple(
            self._checked_receipt(
                scope=LEAF_SCOPES[ordinal],
                routes=(routes[ordinal],),
                certificates=(self.certificates[ordinal],),
                goal=goals[ordinal],
            )
            for ordinal in range(3)
        )

    def test_live_candidate_promotion_is_byte_identical_and_dual_checked(self) -> None:
        memo_payload = b"synthetic live exploration memo\n"
        request = self._request(
            stage=STAGE_EXACT_CANDIDATE_PROMOTION,
            trailing_payloads=(memo_payload, self.candidate.to_bytes()),
        )
        envelope = self._envelope(request)
        worker = ExactSpiderCandidatePromotionWorker(self.store, self.workflow)
        checker = ExactSpiderCandidatePromotionChecker(self.workflow)
        outputs = worker(envelope)
        self.assertEqual(
            tuple(media_type for media_type, _ in outputs),
            (
                CANDIDATE_MEDIA_TYPE,
                CANDIDATE_CHECK_RECEIPT_MEDIA_TYPE,
                CANDIDATE_ROUTE_MEDIA_TYPE,
            ),
        )
        self.assertEqual(outputs[0][1], self.candidate.to_bytes())
        receipt = ExactSpiderCandidateCheckReceipt.from_bytes(outputs[1][1])
        route = ExactSpiderCandidateRoute.from_bytes(outputs[2][1])
        self.assertTrue(receipt.primary_verified)
        self.assertTrue(receipt.independent_verified)
        self.assertEqual(receipt.dfs_nodes_visited, 0)
        self.assertEqual(route.route_receipt_payload_digest, receipt.payload_digest)
        route.require_matches(self.workflow)

        outcome = checker.check(
            envelope,
            self._submission(envelope, worker.worker_identity_digest, outputs),
            self._resolved(envelope),
        )
        self.assertIs(outcome.verdict, ResearchCheckVerdict.VALID_CANDIDATE)

    def test_current_promotion_memo_is_exactly_bound_to_source_and_candidate(
        self,
    ) -> None:
        live_request = self._request(
            stage=STAGE_LIVE_EXPLORATION,
            trailing_payloads=(),
        )
        memo = ExactSpiderExplorationMemo.for_request(
            live_request,
            self.workflow,
            body="A checked live candidate is ready for exact promotion.",
            candidate_certificate_payload_digest=self.candidate.payload_digest,
            near_labeling_hint_payload_digest=None,
        )
        request = self._request(
            stage=STAGE_EXACT_CANDIDATE_PROMOTION,
            trailing_payloads=(memo.to_bytes(), self.candidate.to_bytes()),
        )
        envelope = self._envelope(request)
        worker = ExactSpiderCandidatePromotionWorker(self.store, self.workflow)
        checker = ExactSpiderCandidatePromotionChecker(self.workflow)
        outputs = worker(envelope)
        self.assertIs(
            checker.check(
                envelope,
                self._submission(
                    envelope,
                    worker.worker_identity_digest,
                    outputs,
                ),
                self._resolved(envelope),
            ).verdict,
            ResearchCheckVerdict.VALID_CANDIDATE,
        )

        complement = replace(
            self.candidate,
            vertex_labels=tuple(
                self.instance.edge_count - label
                for label in self.candidate.vertex_labels
            ),
        )
        mismatched_request = self._request(
            stage=STAGE_EXACT_CANDIDATE_PROMOTION,
            trailing_payloads=(memo.to_bytes(), complement.to_bytes()),
        )
        with self.assertRaisesRegex(
            ExactSpiderBatchComponentError,
            "memo or candidate was cross-spliced",
        ):
            worker(self._envelope(mismatched_request))

        cross_bound_live_request = replace(
            live_request,
            subject_claim_digest=_digest("cross-bound promotion source claim"),
        )
        cross_bound_memo = ExactSpiderExplorationMemo.for_request(
            cross_bound_live_request,
            self.workflow,
            body="This live candidate memo belongs to another source request.",
            candidate_certificate_payload_digest=self.candidate.payload_digest,
            near_labeling_hint_payload_digest=None,
        )
        cross_bound_request = self._request(
            stage=STAGE_EXACT_CANDIDATE_PROMOTION,
            trailing_payloads=(
                cross_bound_memo.to_bytes(),
                self.candidate.to_bytes(),
            ),
        )
        cross_bound_envelope = self._envelope(cross_bound_request)
        with self.assertRaisesRegex(
            ExactSpiderBatchComponentError,
            "memo was cross-spliced",
        ):
            worker(cross_bound_envelope)
        cross_bound_outcome = checker.check(
            cross_bound_envelope,
            self._submission(
                cross_bound_envelope,
                worker.worker_identity_digest,
                outputs,
            ),
            self._resolved(cross_bound_envelope),
        )
        self.assertIs(
            cross_bound_outcome.verdict,
            ResearchCheckVerdict.INVALID_CANDIDATE,
        )

    def test_promotion_rejects_cross_instance_or_invalid_candidate(self) -> None:
        invalid_candidate = replace(
            self.candidate,
            instance_payload_digest=self.manifest.instances[1].payload_digest,
        )
        request = self._request(
            stage=STAGE_EXACT_CANDIDATE_PROMOTION,
            trailing_payloads=(b"memo", invalid_candidate.to_bytes()),
        )
        envelope = self._envelope(request)
        worker = ExactSpiderCandidatePromotionWorker(self.store, self.workflow)
        with self.assertRaisesRegex(
            ExactSpiderBatchComponentError,
            "another instance or graph",
        ):
            worker(envelope)

    def test_bounded_dfs_found_uses_exact_precommitted_limit(self) -> None:
        observed_limits: list[int] = []

        def finder(instance, *, node_limit):  # type: ignore[no-untyped-def]
            observed_limits.append(node_limit)
            return SpiderSearchResult(
                instance=instance,
                status=SpiderSearchStatus.FOUND,
                nodes_visited=116,
                node_limit=node_limit,
                certificate=self.candidate,
            )

        request = self._request(
            stage=STAGE_BOUNDED_DFS_FALLBACK,
            trailing_payloads=(b"null live candidate memo",),
        )
        envelope = self._envelope(request)
        finder_identity = _digest("synthetic deterministic finder")
        worker = ExactSpiderBoundedDFSWorker(
            self.store,
            self.workflow,
            finder,
            finder_identity,
        )
        checker = ExactSpiderBoundedDFSChecker(
            self.workflow,
            finder_identity,
        )
        outputs = worker(envelope)
        self.assertEqual(observed_limits, [self.workflow.dfs_node_limit])
        receipt = ExactSpiderCandidateCheckReceipt.from_bytes(outputs[1][1])
        route = ExactSpiderCandidateRoute.from_bytes(outputs[2][1])
        self.assertEqual(receipt.route, LEAF_ROUTE_DFS_FALLBACK)
        self.assertEqual(receipt.dfs_nodes_visited, 116)
        self.assertEqual(route.dfs_nodes_visited, 116)
        outcome = checker.check(
            envelope,
            self._submission(envelope, worker.worker_identity_digest, outputs),
            self._resolved(envelope),
        )
        self.assertIs(outcome.verdict, ResearchCheckVerdict.VALID_CANDIDATE)

    def test_node_limit_and_exhaustion_are_only_inconclusive(self) -> None:
        request = self._request(
            stage=STAGE_BOUNDED_DFS_FALLBACK,
            trailing_payloads=(b"null candidate memo",),
        )
        envelope = self._envelope(request)
        finder_identity = _digest("synthetic inconclusive finder")
        checker = ExactSpiderBoundedDFSChecker(self.workflow, finder_identity)

        for status, visited in (
            (SpiderSearchStatus.NODE_LIMIT, self.workflow.dfs_node_limit),
            (SpiderSearchStatus.EXHAUSTED, 73),
        ):
            with self.subTest(status=status.value):
                def finder(instance, *, node_limit, selected=status, nodes=visited):  # type: ignore[no-untyped-def]
                    return SpiderSearchResult(
                        instance=instance,
                        status=selected,
                        nodes_visited=nodes,
                        node_limit=node_limit,
                    )

                worker = ExactSpiderBoundedDFSWorker(
                    self.store,
                    self.workflow,
                    finder,
                    finder_identity,
                )
                outputs = worker(envelope)
                self.assertEqual(
                    tuple(media_type for media_type, _ in outputs),
                    (DFS_OBSERVATION_MEDIA_TYPE,),
                )
                observation = ExactSpiderDFSObservation.from_bytes(outputs[0][1])
                self.assertEqual(observation.status, status.value)
                self.assertEqual(
                    observation.type,
                    "proofgraph.spiders.exact-batch/DFSObservation@2",
                )
                self.assertEqual(observation.authority_effect, "none")
                self.assertFalse(observation.closure_created)
                outcome = checker.check(
                    envelope,
                    self._submission(
                        envelope,
                        worker.worker_identity_digest,
                        outputs,
                    ),
                    self._resolved(envelope),
                )
                self.assertIs(outcome.verdict, ResearchCheckVerdict.INCONCLUSIVE)
                self.assertEqual(
                    outcome.checked_output_digests,
                    (observation.payload_digest,),
                )

    def test_bounded_dfs_consumes_and_rechecks_memo_bound_structured_hint(
        self,
    ) -> None:
        live_request = self._request(
            stage=STAGE_LIVE_EXPLORATION,
            trailing_payloads=(),
        )
        hint = ExactSpiderNearLabelingHint.for_request(
            live_request,
            self.workflow,
            self.instance,
            vertex_labels=_LABELS[0],
        )
        memo = ExactSpiderExplorationMemo.for_request(
            live_request,
            self.workflow,
            body="A checked complete permutation is supplied as a search hint.",
            candidate_certificate_payload_digest=None,
            near_labeling_hint_payload_digest=hint.payload_digest,
        )
        request = self._request(
            stage=STAGE_BOUNDED_DFS_FALLBACK,
            trailing_payloads=(memo.to_bytes(), hint.to_bytes()),
        )
        envelope = self._envelope(request)
        observed_preferences: list[tuple[int, ...] | None] = []

        def finder(  # type: ignore[no-untyped-def]
            instance, *, node_limit, preferred_vertex_labels=None
        ):
            observed_preferences.append(preferred_vertex_labels)
            return SpiderSearchResult(
                instance=instance,
                status=SpiderSearchStatus.NODE_LIMIT,
                nodes_visited=node_limit,
                node_limit=node_limit,
            )

        finder_identity = _digest("synthetic guided deterministic finder")
        worker = ExactSpiderBoundedDFSWorker(
            self.store,
            self.workflow,
            finder,
            finder_identity,
        )
        checker = ExactSpiderBoundedDFSChecker(
            self.workflow,
            finder_identity,
        )
        outputs = worker(envelope)

        self.assertEqual(observed_preferences, [hint.vertex_labels])
        observation = ExactSpiderDFSObservation.from_bytes(outputs[0][1])
        self.assertEqual(
            observation.near_labeling_hint_payload_digest,
            hint.payload_digest,
        )
        outcome = checker.check(
            envelope,
            self._submission(envelope, worker.worker_identity_digest, outputs),
            self._resolved(envelope),
        )
        self.assertIs(outcome.verdict, ResearchCheckVerdict.INCONCLUSIVE)

        missing_hint_request = self._request(
            stage=STAGE_BOUNDED_DFS_FALLBACK,
            trailing_payloads=(memo.to_bytes(),),
        )
        with self.assertRaisesRegex(
            ExactSpiderBatchComponentError,
            "omitted its memo-bound near-labeling hint",
        ):
            worker(self._envelope(missing_hint_request))

        candidate_bound_memo = ExactSpiderExplorationMemo.for_request(
            live_request,
            self.workflow,
            body="A live candidate must take the promotion route.",
            candidate_certificate_payload_digest=self.candidate.payload_digest,
            near_labeling_hint_payload_digest=None,
        )
        candidate_bound_fallback = self._request(
            stage=STAGE_BOUNDED_DFS_FALLBACK,
            trailing_payloads=(candidate_bound_memo.to_bytes(),),
        )
        with self.assertRaisesRegex(
            ExactSpiderBatchComponentError,
            "live candidate for promotion",
        ):
            worker(self._envelope(candidate_bound_fallback))

        unhinted_memo = ExactSpiderExplorationMemo.for_request(
            live_request,
            self.workflow,
            body="No structured traversal guidance was discovered.",
            candidate_certificate_payload_digest=None,
            near_labeling_hint_payload_digest=None,
        )
        unhinted_request = self._request(
            stage=STAGE_BOUNDED_DFS_FALLBACK,
            trailing_payloads=(unhinted_memo.to_bytes(),),
        )
        unhinted_outputs = worker(self._envelope(unhinted_request))
        self.assertIsNone(
            ExactSpiderDFSObservation.from_bytes(
                unhinted_outputs[0][1]
            ).near_labeling_hint_payload_digest
        )
        self.assertIsNone(observed_preferences[-1])

        cross_bound_live_request = replace(
            live_request,
            subject_claim_digest=_digest("cross-bound live source claim"),
        )
        cross_bound_unhinted_memo = ExactSpiderExplorationMemo.for_request(
            cross_bound_live_request,
            self.workflow,
            body="This null-output memo belongs to another live request.",
            candidate_certificate_payload_digest=None,
            near_labeling_hint_payload_digest=None,
        )
        cross_bound_unhinted_request = self._request(
            stage=STAGE_BOUNDED_DFS_FALLBACK,
            trailing_payloads=(cross_bound_unhinted_memo.to_bytes(),),
        )
        with self.assertRaisesRegex(
            ExactSpiderBatchComponentError,
            "memo was cross-spliced",
        ):
            worker(self._envelope(cross_bound_unhinted_request))

        forged_observation = replace(
            observation,
            near_labeling_hint_payload_digest=_digest("another structured hint"),
        )
        forged = ((DFS_OBSERVATION_MEDIA_TYPE, forged_observation.to_bytes()),)
        forged_outcome = checker.check(
            envelope,
            self._submission(envelope, worker.worker_identity_digest, forged),
            self._resolved(envelope),
        )
        self.assertIs(
            forged_outcome.verdict,
            ResearchCheckVerdict.INVALID_CANDIDATE,
        )

        cross_bound_hint = replace(
            hint,
            request_payload_digest=_digest("another live exploration request"),
        )
        cross_bound_memo = ExactSpiderExplorationMemo.for_request(
            live_request,
            self.workflow,
            body="A deliberately cross-bound hint is supplied for rejection.",
            candidate_certificate_payload_digest=None,
            near_labeling_hint_payload_digest=cross_bound_hint.payload_digest,
        )
        cross_bound_request = self._request(
            stage=STAGE_BOUNDED_DFS_FALLBACK,
            trailing_payloads=(
                cross_bound_memo.to_bytes(),
                cross_bound_hint.to_bytes(),
            ),
        )
        with self.assertRaisesRegex(
            ExactSpiderBatchComponentError,
            "failed exact replay",
        ):
            worker(self._envelope(cross_bound_request))

    def test_lean_preparation_and_checked_receipt_bind_exact_source(self) -> None:
        route = self._routes()[0]
        request = self._request(
            stage=STAGE_LEAN_LEAF,
            trailing_payloads=(
                route.to_bytes(),
                self.candidate.to_bytes(),
                self.base_payload,
            ),
        )
        envelope = self._envelope(request)
        worker = ExactSpiderLeanPreparationWorker(self.store, self.workflow)
        checker = ExactSpiderLeanPreparationChecker(self.store, self.workflow)
        outputs = worker(envelope)
        self.assertEqual(
            tuple(media_type for media_type, _ in outputs),
            (LEAN_SOURCE_ARCHIVE_MEDIA_TYPE, LEAN_GOAL_MEDIA_TYPE),
        )
        goal = LeanGoal.from_bytes(outputs[1][1])
        self.assertEqual(
            sha256_digest(outputs[0][1]),
            goal.source_payload_digest,
        )
        outcome = checker.check(
            envelope,
            self._submission(envelope, worker.worker_identity_digest, outputs),
            self._resolved(envelope),
        )
        self.assertIs(outcome.verdict, ResearchCheckVerdict.VALID_CANDIDATE)

        receipt = self._checked_receipt(
            scope=LEAF_SCOPES[0],
            routes=(route,),
            certificates=(self.candidate,),
            goal=goal,
        )
        self.assertEqual(
            ExactSpiderCheckedLeanReceipt.from_bytes(receipt.to_bytes()),
            receipt,
        )
        receipt.require_matches(
            manifest=self.manifest,
            workflow=self.workflow,
        )

        forged_goal = replace(
            goal,
            source_payload_digest=_digest("forged source archive"),
        )
        forged_observation = replace(
            self._passing_observation(goal),
            goal_payload_digest=forged_goal.payload_digest,
            source_payload_digest=forged_goal.source_payload_digest,
        )
        forged_outcome = RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            (forged_observation.payload_digest,),
            ("synthetic-lean-valid",),
        )
        with self.assertRaisesRegex(
            ExactSpiderBatchComponentError,
            "source derivation",
        ):
            ExactSpiderCheckedLeanReceipt.from_valid_check(
                manifest=self.manifest,
                workflow=self.workflow,
                scope=LEAF_SCOPES[0],
                candidate_routes=(route,),
                certificates=(self.candidate,),
                lean_goal=forged_goal,
                lean_observation=forged_observation,
                generic_checker_identity_digest=(
                    deterministic_lean_checker_identity()
                ),
                generic_outcome=forged_outcome,
            )

    def test_lean_preparation_transports_source_between_distinct_stores(self) -> None:
        route = self._routes()[0]
        request = self._request(
            stage=STAGE_LEAN_LEAF,
            trailing_payloads=(
                route.to_bytes(),
                self.candidate.to_bytes(),
                self.base_payload,
            ),
        )
        envelope = self._envelope(request)
        resolved = self._resolved(envelope)
        worker_store = FilesystemContentAddressedStore(
            Path(self.temporary.name) / "remote-worker-store"
        )
        for digest_value, payload in resolved.items():
            worker_store.put(payload, expected_id=digest_value)

        worker = ExactSpiderLeanPreparationWorker(
            worker_store,
            self.workflow,
        )
        outputs = worker(envelope)
        goal = LeanGoal.from_bytes(outputs[1][1])
        self.assertFalse(self.store.contains(goal.source_payload_digest))

        # The returned source and goal are self-contained when the two worker
        # outputs are transported together. Coordinator completion acceptance
        # and its quarantine/materialization ordering are covered by the
        # adapter-level distinct-store regression.
        for _media_type, payload in outputs:
            self.store.put(payload)
        self.assertEqual(
            self.store.get(goal.source_payload_digest),
            outputs[0][1],
        )
        self.assertEqual(self.store.get(goal.payload_digest), outputs[1][1])

    def test_three_leaf_assembly_and_final_audit_replay_full_chain(self) -> None:
        routes = self._routes()
        leaf_receipts = self._leaf_receipts(routes)
        leaf_receipt_digests = tuple(
            self.store.put(receipt.to_bytes()) for receipt in leaf_receipts
        )
        for route in routes:
            self.store.put(route.to_bytes())
        for certificate in self.certificates:
            self.store.put(certificate.to_bytes())

        assembly_request = ExactSpiderBatchStageRequest(
            stage=STAGE_THREE_LEAF_ASSEMBLY,
            scope="batch",
            subject_claim_digest=_digest("synthetic exact batch claim"),
            subject_payload_digest=self.manifest.payload_digest,
            manifest_payload_digest=self.manifest.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            ordered_input_digests=(
                self.manifest.payload_digest,
                self.workflow.payload_digest,
                *leaf_receipt_digests,
            ),
        )
        self.store.put(assembly_request.to_bytes())
        assembly_envelope = self._envelope(assembly_request)
        assembly_worker = ExactSpiderThreeLeafAssemblyWorker(
            self.store, self.workflow
        )
        assembly_checker = ExactSpiderThreeLeafAssemblyChecker(
            self.store, self.workflow
        )
        assembly_outputs = assembly_worker(assembly_envelope)
        assembly_outcome = assembly_checker.check(
            assembly_envelope,
            self._submission(
                assembly_envelope,
                assembly_worker.worker_identity_digest,
                assembly_outputs,
            ),
            self._resolved(assembly_envelope),
        )
        self.assertIs(
            assembly_outcome.verdict,
            ResearchCheckVerdict.VALID_CANDIDATE,
        )
        self.assertEqual(
            tuple(media_type for media_type, _ in assembly_outputs),
            (LEAN_SOURCE_ARCHIVE_MEDIA_TYPE, LEAN_GOAL_MEDIA_TYPE),
        )
        assembly_goal = LeanGoal.from_bytes(assembly_outputs[1][1])
        self.assertEqual(
            sha256_digest(assembly_outputs[0][1]),
            assembly_goal.source_payload_digest,
        )
        assembly_receipt = self._checked_receipt(
            scope="batch",
            routes=routes,
            certificates=self.certificates,
            goal=assembly_goal,
            supporting_leaf_receipt_payload_digests=leaf_receipt_digests,
        )
        assembly_digest = self.store.put(assembly_receipt.to_bytes())

        skeptic_request = ExactSpiderBatchStageRequest(
            stage=STAGE_SKEPTIC,
            scope="batch",
            subject_claim_digest=assembly_request.subject_claim_digest,
            subject_payload_digest=self.manifest.payload_digest,
            manifest_payload_digest=self.manifest.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            ordered_input_digests=(
                self.manifest.payload_digest,
                self.workflow.payload_digest,
                *(route.payload_digest for route in routes),
                *(certificate.payload_digest for certificate in self.certificates),
                *leaf_receipt_digests,
                assembly_digest,
            ),
        )
        skeptic = ExactSpiderSkepticReport.for_request(
            skeptic_request,
            disposition=SKEPTIC_DISPOSITION_CLEAR,
            blocking_issues=(),
            body="Synthetic adversarial replay found no blocking issue.",
        )
        skeptic_digest = self.store.put(skeptic.to_bytes())

        audit_request = ExactSpiderFinalAuditRequest(
            manifest_payload_digest=self.manifest.payload_digest,
            selection_pool_payload_digest=self.pool.payload_digest,
            selection_payload_digest=self.selection.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            candidate_route_payload_digests=tuple(
                route.payload_digest for route in routes
            ),
            lean_leaf_receipt_payload_digests=leaf_receipt_digests,
            assembly_receipt_payload_digest=assembly_digest,
            skeptic_report_payload_digest=skeptic_digest,
        )
        self.store.put(audit_request.to_bytes())
        audit_contexts = tuple(
            sorted(
                {
                    self.pool.payload_digest,
                    self.selection.payload_digest,
                    self.manifest.payload_digest,
                    self.workflow.payload_digest,
                    *(route.payload_digest for route in routes),
                    *leaf_receipt_digests,
                    assembly_digest,
                    skeptic_digest,
                }
            )
        )
        audit_envelope = ResearchNodeEnvelope(
            node_id="exact-spider-final-audit-test",
            frontier_digest=_digest("synthetic audit frontier"),
            target_digest=audit_request.payload_digest,
            context_digests=audit_contexts,
            instruction="Replay the synthetic exact-spider final audit.",
            budget=ResearchResourceBudget(
                max_output_blobs=1,
                max_output_blob_bytes=1024 * 1024,
                max_total_output_bytes=1024 * 1024,
                max_wall_time_ms=60_000,
                max_peak_memory_bytes=1 << 30,
                max_tool_calls=0,
                max_network_requests=0,
            ),
            tool_policy=ResearchToolPolicy(_digest("sandbox policy")),
            network_policy=ResearchNetworkPolicy(),
        )
        audit_worker = ExactSpiderFinalAuditWorker(self.store, self.workflow)
        audit_checker = ExactSpiderFinalAuditChecker(self.workflow)
        audit_outputs = audit_worker(audit_envelope)
        report = ExactSpiderFinalAuditReport.from_bytes(audit_outputs[0][1])
        self.assertEqual(report.result, "pass")
        self.assertTrue(report.formal_chain_checked)
        self.assertFalse(report.closure_created)
        self.assertEqual(
            set(report.checked_input_digests), set(audit_contexts)
        )
        audit_outcome = audit_checker.check(
            audit_envelope,
            self._submission(
                audit_envelope,
                audit_worker.worker_identity_digest,
                audit_outputs,
            ),
            self._resolved(audit_envelope),
        )
        self.assertIs(
            audit_outcome.verdict,
            ResearchCheckVerdict.VALID_CANDIDATE,
        )

        blocked_skeptic = ExactSpiderSkepticReport.for_request(
            skeptic_request,
            disposition=SKEPTIC_DISPOSITION_BLOCKED,
            blocking_issues=("Synthetic unresolved ancestry challenge.",),
            body="The adversarial review remains blocked.",
        )
        blocked_skeptic_digest = self.store.put(blocked_skeptic.to_bytes())
        blocked_request = replace(
            audit_request,
            skeptic_report_payload_digest=blocked_skeptic_digest,
        )
        self.store.put(blocked_request.to_bytes())
        blocked_contexts = tuple(
            sorted(
                (set(audit_contexts) - {skeptic_digest})
                | {blocked_skeptic_digest}
            )
        )
        blocked_envelope = replace(
            audit_envelope,
            node_id="exact-spider-blocked-final-audit-test",
            target_digest=blocked_request.payload_digest,
            context_digests=blocked_contexts,
        )
        blocked_outputs = audit_worker(blocked_envelope)
        blocked_report = ExactSpiderFinalAuditReport.from_bytes(
            blocked_outputs[0][1]
        )
        self.assertEqual(blocked_report.result, "inconclusive")
        blocked_outcome = audit_checker.check(
            blocked_envelope,
            self._submission(
                blocked_envelope,
                audit_worker.worker_identity_digest,
                blocked_outputs,
            ),
            self._resolved(blocked_envelope),
        )
        self.assertIs(
            blocked_outcome.verdict,
            ResearchCheckVerdict.INCONCLUSIVE,
        )

    def test_skeptic_block_is_canonical_and_never_becomes_a_pass(self) -> None:
        inputs = tuple(_digest(f"skeptic input {ordinal}") for ordinal in range(8))
        request = ExactSpiderBatchStageRequest(
            stage=STAGE_SKEPTIC,
            scope="batch",
            subject_claim_digest=_digest("skeptic claim"),
            subject_payload_digest=self.manifest.payload_digest,
            manifest_payload_digest=self.manifest.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            ordered_input_digests=(
                self.manifest.payload_digest,
                self.workflow.payload_digest,
                *inputs[:6],
            ),
        )
        report = ExactSpiderSkepticReport.for_request(
            request,
            disposition=SKEPTIC_DISPOSITION_BLOCKED,
            blocking_issues=("The assembly ancestry is incomplete.",),
            body="Blocking evidence remains unresolved.",
        )
        self.assertEqual(
            ExactSpiderSkepticReport.from_bytes(report.to_bytes()), report
        )
        with self.assertRaisesRegex(
            ExactSpiderBatchComponentError,
            "contradicts",
        ):
            replace(report, disposition=SKEPTIC_DISPOSITION_CLEAR)

    def test_worker_identity_binds_workflow_and_finder_implementation(self) -> None:
        first = exact_spider_component_worker_identity(
            BOUNDED_DFS_ACTION_KIND,
            self.workflow,
            implementation_identity_digest=_digest("finder one"),
        )
        second = exact_spider_component_worker_identity(
            BOUNDED_DFS_ACTION_KIND,
            self.workflow,
            implementation_identity_digest=_digest("finder two"),
        )
        promoted = exact_spider_component_worker_identity(
            PROMOTION_ACTION_KIND,
            self.workflow,
        )
        self.assertNotEqual(first, second)
        self.assertNotEqual(first, promoted)

    def test_component_identity_covers_direct_semantic_source_closure(self) -> None:
        component_path = Path(component_module.__file__)

        def source_digest(path: str) -> str:
            return sha256_digest(Path(path).read_bytes())

        expected_inventory = {
            "component_source": source_digest(component_module.__file__),
            "graph_derivation_source": source_digest(
                component_module.graph_derivation_module.__file__
            ),
            "generic_lean_boundary_source": source_digest(
                component_module.generic_lean_module.__file__
            ),
            "generic_lean_sources_source": source_digest(
                component_module.generic_sources_module.__file__
            ),
            "generic_lean_wire_source": source_digest(
                component_module.generic_wire_module.__file__
            ),
            "independent_verifier_source": source_digest(
                component_module.independent_verifier_module.__file__
            ),
            "near_labeling_hint_source": source_digest(
                component_module.exact_batch_hints_module.__file__
            ),
            "lean_derivation_source": source_digest(
                component_module.exact_batch_lean_module.__file__
            ),
            "package_source": source_digest(
                str(component_path.with_name("package.py"))
            ),
            "primary_verifier_source": source_digest(
                component_module.primary_verifier_module.__file__
            ),
            "spider_models_source": source_digest(
                component_module.spider_models_module.__file__
            ),
            "spider_search_schema_source": source_digest(
                component_module.spider_search_module.__file__
            ),
            "wire_source": source_digest(str(component_path.with_name("wire.py"))),
        }
        expected_closure = sha256_digest(canonical_json_bytes(expected_inventory))
        self.assertEqual(
            component_module._COMPONENT_CLOSURE_DIGEST,
            expected_closure,
        )
        ordinary_identity = exact_spider_component_worker_identity(
            PROMOTION_ACTION_KIND,
            self.workflow,
        )
        with mock.patch.object(
            component_module,
            "_COMPONENT_CLOSURE_DIGEST",
            _digest("changed direct semantic source closure"),
        ):
            self.assertNotEqual(
                exact_spider_component_worker_identity(
                    PROMOTION_ACTION_KIND,
                    self.workflow,
                ),
                ordinary_identity,
            )


if __name__ == "__main__":
    unittest.main()
