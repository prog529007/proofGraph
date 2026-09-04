from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import ResearchOutputBlob, ResearchSubmission
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.models import (
    RawResearchCheckOutcome,
    ResearchAssessment,
    ResearchAssessmentKind,
    ResearchCheckVerdict,
)
from proofgraph_research.components import (
    InProcessResearchExecutor,
    ResearchComponentRegistry,
)
from proofgraph_spider_exact_batch.components import ExactSpiderCheckedLeanReceipt
import proofgraph_spider_exact_batch.inconclusive as inconclusive_module
from proofgraph_spider_exact_batch.inconclusive import (
    EXACT_SPIDER_INCONCLUSIVE_SUMMARY_ACTION_KIND,
    EXACT_SPIDER_INCONCLUSIVE_SUMMARY_REPORT_MEDIA_TYPE,
    EXACT_SPIDER_LEAF_TERMINAL_BLOCKED,
    EXACT_SPIDER_LEAF_TERMINAL_LEAN_CHECKED,
    ExactSpiderInconclusiveError,
    ExactSpiderInconclusiveSummaryChecker,
    ExactSpiderInconclusiveSummaryReport,
    ExactSpiderInconclusiveSummaryRequest,
    ExactSpiderInconclusiveSummaryWorker,
    ExactSpiderLeafTerminalBinding,
    build_exact_spider_inconclusive_action,
    exact_spider_inconclusive_checker_identity,
    exact_spider_inconclusive_worker_identity,
    replay_exact_spider_inconclusive_summary,
)
from proofgraph_spider_exact_batch.lean import prepare_exact_spider_leaf_lean_goal
from proofgraph_spider_exact_batch.package import (
    ExactSpiderBatchManifest,
    ExactSpiderHashSelection,
    ExactSpiderSelectionPool,
)
from proofgraph_spider_exact_batch.seed import (
    EXACT_SPIDER_BATCH_FUTURE_COORDINATOR_SOURCES,
    exact_spider_batch_coordinator_source_inventory,
)
from proofgraph_spider_exact_batch.wire import (
    LEAF_ROUTE_PROMOTION,
    LEAF_SCOPES,
    ExactSpiderBatchWorkflow,
    ExactSpiderCandidateRoute,
)
from proofgraph_spider_research.end_to_end_lean import (
    deterministic_lean_checker_identity,
)
from proofgraph_spider_research.end_to_end_wire import LeanCheckObservation
from proofgraph_spiders.graphs import spider_graph
from proofgraph_spiders.models import GracefulLabelingCertificate


_LEAF_ZERO_LABELS = (
    0,
    16,
    6,
    15,
    7,
    14,
    8,
    5,
    13,
    9,
    4,
    12,
    10,
    3,
    11,
    2,
    1,
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("ascii"))


class ExactSpiderInconclusiveSummaryTests(unittest.TestCase):
    def setUp(self) -> None:
        pool = ExactSpiderSelectionPool.from_edge_count(16)
        selection = ExactSpiderHashSelection.from_pool(
            pool,
            selection_domain="synthetic-components-exact16-v1",
            source_commit="2" * 40,
        )
        self.manifest = ExactSpiderBatchManifest.from_selection(
            problem_id="synthetic-inconclusive-exact16-v1",
            pool=pool,
            selection=selection,
        )
        self.workflow = ExactSpiderBatchWorkflow.from_manifest(
            self.manifest,
            dfs_node_limit=1_000,
            coordinator_derivation_identity_digest=_digest(
                "synthetic inconclusive coordinator"
            ),
        )
        self.root_claim_digest = _digest("synthetic root claim")
        self.frontier_digest = _digest("synthetic terminal frontier")
        self.leaf_claim_digests = tuple(
            _digest(f"synthetic leaf claim {ordinal}") for ordinal in range(3)
        )

        self.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-exact-spider-inconclusive-"
        )
        self.addCleanup(self.temporary.cleanup)
        self.store = FilesystemContentAddressedStore(
            Path(self.temporary.name) / "store"
        )
        for payload in (
            self.manifest.to_bytes(),
            self.workflow.to_bytes(),
            *(instance.to_bytes() for instance in self.manifest.instances),
        ):
            self.store.put(payload)

        self.leaf_receipt = self._leaf_zero_receipt()
        self.observation_payloads = (
            b"synthetic bounded DFS node-limit observation\n",
            b"synthetic rejected Lean execution observation\n",
        )
        self.observation_digests = tuple(
            self.store.put(payload) for payload in self.observation_payloads
        )
        self.blocked_assessments = (
            self._assessment(
                ordinal=1,
                kind=ResearchAssessmentKind.INCONCLUSIVE,
                observation_digest=self.observation_digests[0],
                diagnostic=(
                    "exact-spider-stage-failure:bounded-dfs-fallback:"
                    "leaf-1:bounded-dfs:honest-exhausted"
                ),
            ),
            self._assessment(
                ordinal=2,
                kind=ResearchAssessmentKind.REJECTED,
                observation_digest=self.observation_digests[1],
                diagnostic=(
                    "exact-spider-stage-failure:lean-execution:"
                    "leaf-2:generic-lean"
                ),
            ),
        )
        self.terminal_payloads = {
            self.leaf_receipt.payload_digest: self.leaf_receipt.to_bytes()
        }
        for assessment in self.blocked_assessments:
            payload = canonical_json_bytes(assessment.to_dict())
            self.terminal_payloads[sha256_digest(payload)] = payload
        self.request = self._request()

    def _leaf_zero_receipt(self) -> ExactSpiderCheckedLeanReceipt:
        instance = self.manifest.instances[0]
        certificate = GracefulLabelingCertificate(
            instance_payload_digest=instance.payload_digest,
            graph_payload_digest=spider_graph(instance).payload_digest,
            vertex_labels=_LEAF_ZERO_LABELS,
        )
        route = ExactSpiderCandidateRoute(
            manifest_payload_digest=self.manifest.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            leaf_ordinal=0,
            instance_payload_digest=instance.payload_digest,
            exploration_memo_payload_digest=_digest("synthetic leaf zero memo"),
            candidate_payload_digest=certificate.payload_digest,
            route=LEAF_ROUTE_PROMOTION,
            route_receipt_payload_digest=_digest(
                "synthetic leaf zero promotion receipt"
            ),
            configured_dfs_node_limit=self.workflow.dfs_node_limit,
            dfs_nodes_visited=0,
        )
        base_digest = self.store.put(b"synthetic Lean base archive identity")
        goal = prepare_exact_spider_leaf_lean_goal(
            self.store,
            manifest=self.manifest,
            workflow=self.workflow,
            leaf_ordinal=0,
            task_claim_digest=self.leaf_claim_digests[0],
            certificate=certificate,
            candidate_route=route,
            base_project_payload_digest=base_digest,
        )
        empty_digest = sha256_digest(b"")
        observation = LeanCheckObservation(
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
            stdout_digest=empty_digest,
            stdout_size_bytes=0,
            stderr_digest=empty_digest,
            stderr_size_bytes=0,
            diagnostic_digest=empty_digest,
            diagnostic_size_bytes=0,
            reported_theorem_types=(goal.expected_rendered_type,),
            reported_axiom_surfaces=((),),
            escape_hatches_absent=True,
            escape_hatch_tokens=(),
        )
        outcome = RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            tuple(sorted({empty_digest, observation.payload_digest})),
            ("synthetic-lean-valid",),
        )
        return ExactSpiderCheckedLeanReceipt.from_valid_check(
            manifest=self.manifest,
            workflow=self.workflow,
            scope=LEAF_SCOPES[0],
            candidate_routes=(route,),
            certificates=(certificate,),
            lean_goal=goal,
            lean_observation=observation,
            generic_checker_identity_digest=deterministic_lean_checker_identity(),
            generic_outcome=outcome,
        )

    def _assessment(
        self,
        *,
        ordinal: int,
        kind: ResearchAssessmentKind,
        observation_digest: str,
        diagnostic: str,
    ) -> ResearchAssessment:
        return ResearchAssessment(
            action_digest=_digest(f"synthetic failed action {ordinal}"),
            subject_claim_digest=self.leaf_claim_digests[ordinal],
            check_result_digest=(
                _digest(f"synthetic failed check {ordinal}")
                if kind is ResearchAssessmentKind.REJECTED
                else None
            ),
            kind=kind,
            evidence_artifact_digests=(),
            observation_payload_digests=(observation_digest,),
            diagnostic=diagnostic,
        ).with_digest()

    def _request(
        self,
        *,
        assessment_one: ResearchAssessment | None = None,
        assessment_two: ResearchAssessment | None = None,
    ) -> ExactSpiderInconclusiveSummaryRequest:
        selected = (
            self.blocked_assessments[0]
            if assessment_one is None
            else assessment_one,
            self.blocked_assessments[1]
            if assessment_two is None
            else assessment_two,
        )
        assessment_payloads = tuple(
            canonical_json_bytes(assessment.to_dict()) for assessment in selected
        )
        return ExactSpiderInconclusiveSummaryRequest(
            manifest_payload_digest=self.manifest.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            root_claim_digest=self.root_claim_digest,
            frontier_digest=self.frontier_digest,
            leaf_terminals=(
                ExactSpiderLeafTerminalBinding(
                    leaf_ordinal=0,
                    scope=LEAF_SCOPES[0],
                    instance_payload_digest=self.manifest.instances[0].payload_digest,
                    leaf_claim_digest=self.leaf_claim_digests[0],
                    disposition=EXACT_SPIDER_LEAF_TERMINAL_LEAN_CHECKED,
                    terminal_record_payload_digest=self.leaf_receipt.payload_digest,
                ),
                *(
                    ExactSpiderLeafTerminalBinding(
                        leaf_ordinal=ordinal,
                        scope=LEAF_SCOPES[ordinal],
                        instance_payload_digest=(
                            self.manifest.instances[ordinal].payload_digest
                        ),
                        leaf_claim_digest=self.leaf_claim_digests[ordinal],
                        disposition=EXACT_SPIDER_LEAF_TERMINAL_BLOCKED,
                        terminal_record_payload_digest=sha256_digest(payload),
                        observation_payload_digests=(
                            selected[ordinal - 1].observation_payload_digests
                        ),
                    )
                    for ordinal, payload in enumerate(
                        assessment_payloads,
                        start=1,
                    )
                ),
            ),
        )

    def _action(
        self,
        *,
        request: ExactSpiderInconclusiveSummaryRequest | None = None,
        terminal_payloads: dict[str, bytes] | None = None,
    ):
        selected_request = self.request if request is None else request
        selected_payloads = (
            self.terminal_payloads
            if terminal_payloads is None
            else terminal_payloads
        )
        action = build_exact_spider_inconclusive_action(
            adapter_id="proofgraph-spider-exact-batch",
            frontier_digest=self.frontier_digest,
            request=selected_request,
            workflow=self.workflow,
            terminal_record_payloads=selected_payloads,
        )
        for blob in action.new_input_blobs:
            self.store.put(blob.payload, expected_id=blob.payload_digest)
        return action

    def _resolved(self, action) -> dict[str, bytes]:  # type: ignore[no-untyped-def]
        return {
            digest: self.store.get(digest)
            for digest in {
                action.envelope.target_digest,
                *action.envelope.context_digests,
            }
        }

    @staticmethod
    def _submission(
        action,  # type: ignore[no-untyped-def]
        worker_identity_digest: str,
        outputs: tuple[tuple[str, bytes], ...],
    ) -> ResearchSubmission:
        return ResearchSubmission(
            node_envelope_digest=action.envelope.payload_digest,
            worker_identity_digest=worker_identity_digest,
            outputs=tuple(
                ResearchOutputBlob.capture(media_type, payload)
                for media_type, payload in outputs
            ),
        )

    def test_mixed_terminal_inventory_runs_as_zero_tool_inconclusive_action(
        self,
    ) -> None:
        self.assertEqual(
            ExactSpiderInconclusiveSummaryRequest.from_bytes(
                self.request.to_bytes()
            ),
            self.request,
        )
        action = self._action()
        self.assertEqual(
            action.binding.action_kind,
            EXACT_SPIDER_INCONCLUSIVE_SUMMARY_ACTION_KIND,
        )
        self.assertEqual(
            action.envelope.context_digests,
            self.request.context_digests,
        )
        self.assertEqual(action.envelope.budget.max_tool_calls, 0)
        self.assertEqual(action.envelope.budget.max_network_requests, 0)
        self.assertEqual(action.envelope.network_policy.mode, "disabled")
        self.assertEqual(len(action.new_input_blobs), 4)

        worker = ExactSpiderInconclusiveSummaryWorker(self.store, self.workflow)
        checker = ExactSpiderInconclusiveSummaryChecker(self.workflow)
        outputs = worker(action.envelope)
        self.assertEqual(
            tuple(media_type for media_type, _ in outputs),
            (EXACT_SPIDER_INCONCLUSIVE_SUMMARY_REPORT_MEDIA_TYPE,),
        )
        report = ExactSpiderInconclusiveSummaryReport.from_bytes(outputs[0][1])
        report.require_for(self.request)
        self.assertEqual(report.result, "inconclusive")
        self.assertTrue(report.terminal_inventory_complete)
        self.assertFalse(report.formal_chain_complete)
        self.assertEqual(
            tuple(item.disposition for item in report.leaf_terminals),
            ("lean-checked", "blocked", "blocked"),
        )
        self.assertEqual(report.authority_effect, "none")
        self.assertFalse(report.authoritative_status_created)
        self.assertFalse(report.closure_created)
        self.assertFalse(report.universal_claim_created)

        submission = self._submission(
            action,
            worker.worker_identity_digest,
            outputs,
        )
        outcome = checker.check(
            action.envelope,
            submission,
            self._resolved(action),
        )
        self.assertIs(outcome.verdict, ResearchCheckVerdict.INCONCLUSIVE)
        self.assertEqual(
            outcome.checked_output_digests,
            (report.payload_digest,),
        )

        registry = ResearchComponentRegistry(
            workers={worker.worker_identity_digest: worker},
            checkers={checker.checker_identity_digest: checker},
        )
        checked_attempt = InProcessResearchExecutor(registry).execute(
            action,
            self._resolved(action),
        )
        self.assertIsNotNone(checked_attempt.check_result)
        assert checked_attempt.check_result is not None
        self.assertIs(
            checked_attempt.check_result.verdict,
            ResearchCheckVerdict.INCONCLUSIVE,
        )

    def test_replay_rejects_cross_claim_assessment_and_nonterminal_live_failure(
        self,
    ) -> None:
        cross_claim = replace(
            self.blocked_assessments[0],
            subject_claim_digest=self.leaf_claim_digests[2],
        ).with_digest()
        cross_request = self._request(assessment_one=cross_claim)
        cross_payload = canonical_json_bytes(cross_claim.to_dict())
        cross_terminals = dict(self.terminal_payloads)
        del cross_terminals[
            self.request.leaf_terminals[1].terminal_record_payload_digest
        ]
        cross_terminals[sha256_digest(cross_payload)] = cross_payload
        cross_action = self._action(
            request=cross_request,
            terminal_payloads=cross_terminals,
        )
        with self.assertRaisesRegex(
            ExactSpiderInconclusiveError,
            "exact terminal binding",
        ):
            replay_exact_spider_inconclusive_summary(
                envelope=cross_action.envelope,
                resolved_inputs=self._resolved(cross_action),
                workflow=self.workflow,
            )

        live_failure = self._assessment(
            ordinal=1,
            kind=ResearchAssessmentKind.INCONCLUSIVE,
            observation_digest=self.observation_digests[0],
            diagnostic=(
                "exact-spider-stage-failure:live-exploration:leaf-1:live"
            ),
        )
        live_request = self._request(assessment_one=live_failure)
        live_payload = canonical_json_bytes(live_failure.to_dict())
        live_terminals = dict(self.terminal_payloads)
        del live_terminals[
            self.request.leaf_terminals[1].terminal_record_payload_digest
        ]
        live_terminals[sha256_digest(live_payload)] = live_payload
        live_action = self._action(
            request=live_request,
            terminal_payloads=live_terminals,
        )
        with self.assertRaisesRegex(
            ExactSpiderInconclusiveError,
            "recognized terminal diagnostic",
        ):
            replay_exact_spider_inconclusive_summary(
                envelope=live_action.envelope,
                resolved_inputs=self._resolved(live_action),
                workflow=self.workflow,
            )

        initial_node_limit = self._assessment(
            ordinal=1,
            kind=ResearchAssessmentKind.INCONCLUSIVE,
            observation_digest=self.observation_digests[0],
            diagnostic=(
                "exact-spider-stage-failure:bounded-dfs-fallback:"
                "leaf-1:bounded-dfs:honest-node_limit"
            ),
        )
        node_limit_request = self._request(assessment_one=initial_node_limit)
        node_limit_payload = canonical_json_bytes(initial_node_limit.to_dict())
        node_limit_terminals = dict(self.terminal_payloads)
        del node_limit_terminals[
            self.request.leaf_terminals[1].terminal_record_payload_digest
        ]
        node_limit_terminals[sha256_digest(node_limit_payload)] = node_limit_payload
        node_limit_action = self._action(
            request=node_limit_request,
            terminal_payloads=node_limit_terminals,
        )
        with self.assertRaisesRegex(
            ExactSpiderInconclusiveError,
            "unsupported suffix",
        ):
            replay_exact_spider_inconclusive_summary(
                envelope=node_limit_action.envelope,
                resolved_inputs=self._resolved(node_limit_action),
                workflow=self.workflow,
            )

    def test_checker_requires_exact_report_bytes_and_exact_context_hashes(
        self,
    ) -> None:
        action = self._action()
        worker = ExactSpiderInconclusiveSummaryWorker(self.store, self.workflow)
        checker = ExactSpiderInconclusiveSummaryChecker(self.workflow)
        outputs = worker(action.envelope)
        report = ExactSpiderInconclusiveSummaryReport.from_bytes(outputs[0][1])
        forged = replace(
            report,
            root_claim_digest=_digest("forged root claim"),
        )
        forged_submission = self._submission(
            action,
            worker.worker_identity_digest,
            ((EXACT_SPIDER_INCONCLUSIVE_SUMMARY_REPORT_MEDIA_TYPE, forged.to_bytes()),),
        )
        outcome = checker.check(
            action.envelope,
            forged_submission,
            self._resolved(action),
        )
        self.assertIs(outcome.verdict, ResearchCheckVerdict.INVALID_CANDIDATE)

        resolved = self._resolved(action)
        observation_digest = self.observation_digests[0]
        resolved[observation_digest] = b"same key, different bytes"
        honest_submission = self._submission(
            action,
            worker.worker_identity_digest,
            outputs,
        )
        hash_outcome = checker.check(
            action.envelope,
            honest_submission,
            resolved,
        )
        self.assertIs(
            hash_outcome.verdict,
            ResearchCheckVerdict.INVALID_CANDIDATE,
        )

    def test_request_requires_one_blocked_leaf_and_exact_terminal_payload_set(
        self,
    ) -> None:
        lean_bindings = tuple(
            ExactSpiderLeafTerminalBinding(
                leaf_ordinal=ordinal,
                scope=LEAF_SCOPES[ordinal],
                instance_payload_digest=self.manifest.instances[ordinal].payload_digest,
                leaf_claim_digest=self.leaf_claim_digests[ordinal],
                disposition=EXACT_SPIDER_LEAF_TERMINAL_LEAN_CHECKED,
                terminal_record_payload_digest=_digest(
                    f"synthetic checked receipt {ordinal}"
                ),
            )
            for ordinal in range(3)
        )
        with self.assertRaisesRegex(
            ExactSpiderInconclusiveError,
            "at least one blocked leaf",
        ):
            ExactSpiderInconclusiveSummaryRequest(
                manifest_payload_digest=self.manifest.payload_digest,
                workflow_payload_digest=self.workflow.payload_digest,
                root_claim_digest=self.root_claim_digest,
                frontier_digest=self.frontier_digest,
                leaf_terminals=lean_bindings,
            )

        missing = dict(self.terminal_payloads)
        missing.pop(next(iter(missing)))
        with self.assertRaisesRegex(
            ExactSpiderInconclusiveError,
            "exactly three terminal payloads",
        ):
            build_exact_spider_inconclusive_action(
                adapter_id="proofgraph-spider-exact-batch",
                frontier_digest=self.frontier_digest,
                request=self.request,
                workflow=self.workflow,
                terminal_record_payloads=missing,
            )

    def test_worker_and_checker_identities_are_stable_and_workflow_bound(
        self,
    ) -> None:
        worker_identity = exact_spider_inconclusive_worker_identity(self.workflow)
        self.assertEqual(
            worker_identity,
            exact_spider_inconclusive_worker_identity(self.workflow),
        )
        self.assertEqual(
            exact_spider_inconclusive_checker_identity(
                self.workflow,
                worker_identity,
            ),
            exact_spider_inconclusive_checker_identity(
                self.workflow,
                worker_identity,
            ),
        )
        changed_workflow = replace(self.workflow, dfs_node_limit=1_001)
        self.assertNotEqual(
            worker_identity,
            exact_spider_inconclusive_worker_identity(changed_workflow),
        )

    def test_identity_binds_the_full_terminal_replay_source_closure(self) -> None:
        def source_digest(path: str) -> str:
            return sha256_digest(Path(path).read_bytes())

        module_path = Path(inconclusive_module.__file__)
        component_module = inconclusive_module.component_module
        expected_inventory = {
            "component_source": source_digest(component_module.__file__),
            "component_source_closure": (
                component_module.EXACT_SPIDER_COMPONENT_SOURCE_CLOSURE_DIGEST
            ),
            "inconclusive_source": source_digest(inconclusive_module.__file__),
            "package_source": source_digest(
                str(module_path.with_name("package.py"))
            ),
            "research_models_source": source_digest(
                inconclusive_module.research_models_module.__file__
            ),
            "research_wire_source": source_digest(
                inconclusive_module.research_wire_module.__file__
            ),
            "spider_models_source": source_digest(
                inconclusive_module.spider_models_module.__file__
            ),
            "wire_source": source_digest(str(module_path.with_name("wire.py"))),
        }
        expected_closure = sha256_digest(canonical_json_bytes(expected_inventory))
        self.assertEqual(
            inconclusive_module._INCONCLUSIVE_SOURCE_CLOSURE_DIGEST,
            expected_closure,
        )
        ordinary_identity = exact_spider_inconclusive_worker_identity(
            self.workflow
        )
        with mock.patch.object(
            inconclusive_module,
            "_INCONCLUSIVE_SOURCE_CLOSURE_DIGEST",
            _digest("changed inconclusive replay source closure"),
        ):
            self.assertNotEqual(
                exact_spider_inconclusive_worker_identity(self.workflow),
                ordinary_identity,
            )

    def test_seed_source_inventory_binds_inconclusive_runtime_source(self) -> None:
        self.assertIn(
            "inconclusive.py",
            EXACT_SPIDER_BATCH_FUTURE_COORDINATOR_SOURCES,
        )
        inventory = dict(exact_spider_batch_coordinator_source_inventory())
        source = (
            Path(__file__).resolve().parents[1]
            / "src"
            / "proofgraph_spider_exact_batch"
            / "inconclusive.py"
        )
        self.assertEqual(
            inventory["inconclusive.py"],
            sha256_digest(source.read_bytes()),
        )


if __name__ == "__main__":
    unittest.main()
