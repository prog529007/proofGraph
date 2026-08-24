from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.research import ResearchNodeTelemetry, wrap_worker_outputs
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.codex_executor import CODEX_RUN_OBSERVATION_MEDIA_TYPE
from proofgraph_research.distributed_contract import (
    LocalResearchWorkExchange,
    work_order_for_open_decision,
)
from proofgraph_research.journal import ResearchJournal, ResearchStepDecision
from proofgraph_research.models import (
    CheckedResearchAttempt,
    RawResearchCheckOutcome,
    ResearchAssessmentKind,
    ResearchCheckVerdict,
    bind_check_outcome,
)
from proofgraph_spider_exact_batch.adapter import (
    EXPLORATION_FALLBACK_ACTION_KIND,
    SKEPTIC_FALLBACK_ACTION_KIND,
    ExactSpiderBatchCampaignAdapterError,
    ExactSpiderBatchFallbackChecker,
    ExactSpiderBatchFallbackWorker,
    ExactSpiderBatchResearchCampaignAdapter,
    build_exact_spider_component_action,
)
from proofgraph_spider_exact_batch.codex import (
    EXACT_SPIDER_CODEX_CANDIDATE_MEDIA_TYPE,
    EXACT_SPIDER_CODEX_EXPLORATION_ACTION_KIND,
    EXACT_SPIDER_CODEX_SKEPTIC_ACTION_KIND,
    EXACT_SPIDER_EXPLORATION_MEMO_MEDIA_TYPE,
    ExactSpiderExplorationMemo,
    exact_spider_codex_implementation_identity,
)
from proofgraph_spider_exact_batch.hints import (
    EXACT_SPIDER_NEAR_LABELING_HINT_MEDIA_TYPE,
    ExactSpiderNearLabelingHint,
)
from proofgraph_spider_exact_batch.inconclusive import (
    EXACT_SPIDER_INCONCLUSIVE_SUMMARY_ACTION_KIND,
    EXACT_SPIDER_ROOT_INCONCLUSIVE_REASON,
    ExactSpiderInconclusiveSummaryChecker,
    ExactSpiderInconclusiveSummaryWorker,
)
from proofgraph_spider_exact_batch.components import (
    ASSEMBLY_ACTION_KIND,
    BOUNDED_DFS_ACTION_KIND,
    CANDIDATE_MEDIA_TYPE,
    DFS_OBSERVATION_MEDIA_TYPE,
    FINAL_AUDIT_ACTION_KIND,
    FINAL_AUDIT_REPORT_MEDIA_TYPE,
    LEAN_PREPARATION_ACTION_KIND,
    PROMOTION_ACTION_KIND,
    SKEPTIC_DISPOSITION_CLEAR,
    SKEPTIC_REPORT_MEDIA_TYPE,
    ExactSpiderBoundedDFSChecker,
    ExactSpiderBoundedDFSWorker,
    ExactSpiderCandidatePromotionChecker,
    ExactSpiderCandidatePromotionWorker,
    ExactSpiderFinalAuditChecker,
    ExactSpiderFinalAuditWorker,
    ExactSpiderLeanPreparationChecker,
    ExactSpiderLeanPreparationWorker,
    ExactSpiderSkepticReport,
    ExactSpiderThreeLeafAssemblyChecker,
    ExactSpiderThreeLeafAssemblyWorker,
)
from proofgraph_spider_exact_batch.experiment import (
    ExactSpiderBatchCampaignPlan,
    prepare_exact_spider_batch_campaign_seed,
)
from proofgraph_spider_exact_batch.lean import (
    exact_spider_lean_implementation_identity,
)
from proofgraph_spider_exact_batch.package import (
    ExactSpiderBatchManifest,
    ExactSpiderFrozenPackage,
    ExactSpiderHashSelection,
    ExactSpiderSelectionPool,
)
from proofgraph_spider_exact_batch.seed import prepare_exact_spider_batch_seed
from proofgraph_spider_exact_batch.wire import (
    LEAF_SCOPES,
    STAGE_LIVE_EXPLORATION,
    STAGE_SKEPTIC,
    ExactSpiderBatchStageRequest,
)
from proofgraph_spider_research.end_to_end_lean import (
    LEAN_CHECK_ACTION_KIND,
    LEAN_STDERR_MEDIA_TYPE,
    LEAN_STDOUT_MEDIA_TYPE,
)
from proofgraph_spider_research.end_to_end_live import (
    SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE,
)
from proofgraph_spider_research.end_to_end_wire import (
    LEAN_CHECK_OBSERVATION_MEDIA_TYPE,
    LeanCheckObservation,
    LeanGoal,
)
from proofgraph_spiders.graphs import spider_graph
from proofgraph_spiders.models import GracefulLabelingCertificate
from proofgraph_spiders.search import SpiderSearchResult, SpiderSearchStatus


MODEL = "gpt-5.6-exact-spider-adapter-fixture"
BOUNDARY_DIGEST = sha256_digest(b"exact-spider-adapter-boundary")
BOUNDARY_PROFILE = (
    f"{SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE}@{BOUNDARY_DIGEST}"
)
TOOLCHAIN_DIGEST = sha256_digest(b"exact-spider-adapter-toolchain")
FINDER_DIGEST = sha256_digest(b"exact-spider-adapter-finder")

# Fixed witnesses for the complete exact-16 layer.  They are replayed directly;
# this adapter test never invokes a graceful-labeling search or certificate
# renderer for a selected open-problem target.
_LABELS = (
    (0, 16, 6, 15, 7, 14, 8, 5, 13, 9, 4, 12, 10, 3, 11, 2, 1),
    (0, 16, 6, 15, 7, 14, 8, 13, 4, 12, 9, 2, 11, 10, 5, 1, 3),
    (0, 16, 6, 15, 7, 14, 5, 13, 9, 4, 12, 10, 3, 11, 8, 2, 1),
)


class _SyntheticAttemptExecutor:
    def __init__(
        self,
        store,  # type: ignore[no-untyped-def]
        adapter: ExactSpiderBatchResearchCampaignAdapter,
        certificates: tuple[GracefulLabelingCertificate, ...],
        *,
        fail_first_live_exploration: bool = False,
        fail_live_skeptic: bool = False,
        node_limit_dfs_ordinals: frozenset[int] = frozenset(),
        node_limit_once_dfs_ordinals: frozenset[int] = frozenset(),
        promotion_ordinals: frozenset[int] = frozenset({0, 2}),
        initial_hint_ordinals: frozenset[int] = frozenset(),
        refinement_hint_ordinals: frozenset[int] = frozenset(),
        late_only_refinement_hint_ordinals: frozenset[int] = frozenset(),
        malformed_final_audit: bool = False,
    ) -> None:
        self.store = store
        self.adapter = adapter
        self.workflow = adapter.workflow
        self.certificates = certificates
        self.by_instance = {
            certificate.instance_payload_digest: certificate
            for certificate in certificates
        }
        self.fail_live_skeptic = fail_live_skeptic
        self.fail_first_live_exploration = fail_first_live_exploration
        self.failed_live_exploration = False
        self.node_limit_dfs_ordinals = node_limit_dfs_ordinals
        self.node_limit_once_dfs_ordinals = node_limit_once_dfs_ordinals
        self.dfs_calls: dict[int, int] = {}
        self.promotion_ordinals = promotion_ordinals
        self.initial_hint_ordinals = initial_hint_ordinals
        self.refinement_hint_ordinals = refinement_hint_ordinals
        self.late_only_refinement_hint_ordinals = (
            late_only_refinement_hint_ordinals
        )
        self.malformed_final_audit = malformed_final_audit
        self.failed_live_skeptic = False
        self.action_kinds: list[str] = []

    def _finder(
        self,
        instance,
        *,
        node_limit,
        preferred_vertex_labels=None,
    ):  # type: ignore[no-untyped-def]
        ordinal = self.workflow.ordered_instance_payload_digests.index(
            instance.payload_digest
        )
        calls = self.dfs_calls.get(ordinal, 0) + 1
        self.dfs_calls[ordinal] = calls
        if ordinal in self.node_limit_dfs_ordinals or (
            ordinal in self.node_limit_once_dfs_ordinals and calls == 1
        ):
            return SpiderSearchResult(
                instance=instance,
                status=SpiderSearchStatus.NODE_LIMIT,
                nodes_visited=node_limit,
                node_limit=node_limit,
            )
        return SpiderSearchResult(
            instance=instance,
            status=SpiderSearchStatus.FOUND,
            nodes_visited=11,
            node_limit=node_limit,
            certificate=self.by_instance[instance.payload_digest],
        )

    @staticmethod
    def _lean_observation(goal: LeanGoal) -> LeanCheckObservation:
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

    def _component(self, action, resolved):  # type: ignore[no-untyped-def]
        kind = action.binding.action_kind
        if kind == PROMOTION_ACTION_KIND:
            worker = ExactSpiderCandidatePromotionWorker(
                self.store, self.workflow
            )
            checker = ExactSpiderCandidatePromotionChecker(self.workflow)
        elif kind == BOUNDED_DFS_ACTION_KIND:
            worker = ExactSpiderBoundedDFSWorker(
                self.store, self.workflow, self._finder, FINDER_DIGEST
            )
            checker = ExactSpiderBoundedDFSChecker(
                self.workflow, FINDER_DIGEST
            )
        elif kind == LEAN_PREPARATION_ACTION_KIND:
            worker = ExactSpiderLeanPreparationWorker(self.store, self.workflow)
            checker = ExactSpiderLeanPreparationChecker(
                self.store, self.workflow
            )
        elif kind == ASSEMBLY_ACTION_KIND:
            worker = ExactSpiderThreeLeafAssemblyWorker(
                self.store, self.workflow
            )
            checker = ExactSpiderThreeLeafAssemblyChecker(
                self.store, self.workflow
            )
        elif kind == FINAL_AUDIT_ACTION_KIND:
            worker = ExactSpiderFinalAuditWorker(self.store, self.workflow)
            checker = ExactSpiderFinalAuditChecker(self.workflow)
        elif kind == EXACT_SPIDER_INCONCLUSIVE_SUMMARY_ACTION_KIND:
            worker = ExactSpiderInconclusiveSummaryWorker(
                self.store,
                self.workflow,
            )
            checker = ExactSpiderInconclusiveSummaryChecker(self.workflow)
        else:
            raise AssertionError(f"unexpected static action {kind}")
        outputs = (
            ((FINAL_AUDIT_REPORT_MEDIA_TYPE, b"not canonical json"),)
            if kind == FINAL_AUDIT_ACTION_KIND and self.malformed_final_audit
            else worker(action.envelope)
        )
        submission = wrap_worker_outputs(
            action.envelope, worker.worker_identity_digest, outputs
        )
        return submission, checker.check(action.envelope, submission, resolved)

    def _codex(self, action, resolved):  # type: ignore[no-untyped-def]
        request = ExactSpiderBatchStageRequest.from_bytes(
            resolved[action.envelope.target_digest]
        )
        if request.stage == STAGE_LIVE_EXPLORATION:
            ordinal = LEAF_SCOPES.index(request.scope)
            is_refinement = len(request.ordered_input_digests) > 3
            if (
                self.fail_first_live_exploration
                and not self.failed_live_exploration
            ):
                self.failed_live_exploration = True
                outputs = (
                    (CODEX_RUN_OBSERVATION_MEDIA_TYPE, b"synthetic-codex-failure"),
                )
                submission = wrap_worker_outputs(
                    action.envelope,
                    action.binding.worker_identity_digest,
                    outputs,
                )
                return submission, RawResearchCheckOutcome(
                    ResearchCheckVerdict.INCONCLUSIVE,
                    (submission.outputs[0].payload_digest,),
                    ("synthetic-codex-check",),
                )
            # Exercise both routes: leaves 0 and 2 promote byte-identically;
            # leaf 1 records a memo without a candidate and uses bounded DFS.
            candidate = (
                self.certificates[ordinal]
                if ordinal in self.promotion_ordinals and not is_refinement
                else None
            )
            hint = None
            if not is_refinement and ordinal in self.initial_hint_ordinals:
                hint = ExactSpiderNearLabelingHint.for_request(
                    request,
                    self.workflow,
                    self.adapter.frozen_package.manifest.instances[ordinal],
                    vertex_labels=self.certificates[ordinal].vertex_labels,
                )
            elif is_refinement and ordinal in self.refinement_hint_ordinals:
                labels = list(self.certificates[ordinal].vertex_labels)
                if ordinal in self.late_only_refinement_hint_ordinals:
                    labels[-1], labels[-2] = labels[-2], labels[-1]
                else:
                    labels[1], labels[-1] = labels[-1], labels[1]
                hint = ExactSpiderNearLabelingHint.for_request(
                    request,
                    self.workflow,
                    self.adapter.frozen_package.manifest.instances[ordinal],
                    vertex_labels=tuple(labels),
                )
            memo = ExactSpiderExplorationMemo.for_request(
                request,
                self.workflow,
                body=f"Synthetic exploration memo for exact leaf {ordinal}.",
                candidate_certificate_payload_digest=(
                    None if candidate is None else candidate.payload_digest
                ),
                near_labeling_hint_payload_digest=(
                    None if hint is None else hint.payload_digest
                ),
            )
            outputs: tuple[tuple[str, bytes], ...] = (
                (EXACT_SPIDER_EXPLORATION_MEMO_MEDIA_TYPE, memo.to_bytes()),
            )
            if candidate is not None:
                outputs += (
                    (EXACT_SPIDER_CODEX_CANDIDATE_MEDIA_TYPE, candidate.to_bytes()),
                )
            if hint is not None:
                outputs += (
                    (
                        EXACT_SPIDER_NEAR_LABELING_HINT_MEDIA_TYPE,
                        hint.to_bytes(),
                    ),
                )
            outputs += (
                (CODEX_RUN_OBSERVATION_MEDIA_TYPE, b"synthetic-codex-pass"),
            )
            verdict = ResearchCheckVerdict.VALID_CANDIDATE
        else:
            if self.fail_live_skeptic and not self.failed_live_skeptic:
                self.failed_live_skeptic = True
                outputs = (
                    (CODEX_RUN_OBSERVATION_MEDIA_TYPE, b"synthetic-codex-failure"),
                )
                verdict = ResearchCheckVerdict.INCONCLUSIVE
            else:
                report = ExactSpiderSkepticReport.for_request(
                    request,
                    disposition=SKEPTIC_DISPOSITION_CLEAR,
                    blocking_issues=(),
                    body="Synthetic structured skeptic found no blocking issue.",
                )
                outputs = (
                    (SKEPTIC_REPORT_MEDIA_TYPE, report.to_bytes()),
                    (CODEX_RUN_OBSERVATION_MEDIA_TYPE, b"synthetic-skeptic-pass"),
                )
                verdict = ResearchCheckVerdict.VALID_CANDIDATE
        submission = wrap_worker_outputs(
            action.envelope, action.binding.worker_identity_digest, outputs
        )
        return submission, RawResearchCheckOutcome(
            verdict,
            tuple(sorted(output.payload_digest for output in submission.outputs)),
            ("synthetic-codex-check",),
        )

    def _fallback(self, action, resolved):  # type: ignore[no-untyped-def]
        request = ExactSpiderBatchStageRequest.from_bytes(
            resolved[action.envelope.target_digest]
        )
        worker = ExactSpiderBatchFallbackWorker(
            self.store, self.workflow, stage=request.stage
        )
        checker = ExactSpiderBatchFallbackChecker(
            self.workflow, stage=request.stage
        )
        outputs = worker(action.envelope)
        submission = wrap_worker_outputs(
            action.envelope, worker.worker_identity_digest, outputs
        )
        return submission, checker.check(action.envelope, submission, resolved)

    def _lean(self, action):  # type: ignore[no-untyped-def]
        goal = LeanGoal.from_bytes(self.store.get(action.envelope.target_digest))
        observation = self._lean_observation(goal)
        outputs = (
            (LEAN_CHECK_OBSERVATION_MEDIA_TYPE, observation.to_bytes()),
            (LEAN_STDOUT_MEDIA_TYPE, b""),
            (LEAN_STDERR_MEDIA_TYPE, b""),
        )
        submission = wrap_worker_outputs(
            action.envelope, action.binding.worker_identity_digest, outputs
        )
        return submission, RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            tuple(
                sorted(
                    {output.payload_digest for output in submission.outputs}
                )
            ),
            ("synthetic-lean-check",),
        )

    def execute(self, action, resolved_inputs):  # type: ignore[no-untyped-def]
        kind = action.binding.action_kind
        self.action_kinds.append(kind)
        if kind in {
            EXACT_SPIDER_CODEX_EXPLORATION_ACTION_KIND,
            EXACT_SPIDER_CODEX_SKEPTIC_ACTION_KIND,
        }:
            submission, raw = self._codex(action, resolved_inputs)
        elif kind in {
            EXPLORATION_FALLBACK_ACTION_KIND,
            SKEPTIC_FALLBACK_ACTION_KIND,
        }:
            submission, raw = self._fallback(action, resolved_inputs)
        elif kind == LEAN_CHECK_ACTION_KIND:
            submission, raw = self._lean(action)
        else:
            submission, raw = self._component(action, resolved_inputs)

        for output in submission.outputs:
            self.store.put(output.payload, expected_id=output.payload_digest)
        check = bind_check_outcome(action, submission, raw)
        telemetry = ResearchNodeTelemetry(
            action.envelope.payload_digest,
            submission.worker_identity_digest,
            "submitted",
            submission.payload_digest,
            "",
            "measured",
            1,
            1024,
            0,
            0,
        )
        return CheckedResearchAttempt(action, submission, telemetry, check)


class ExactSpiderBatchAdapterTests(unittest.TestCase):
    @staticmethod
    def _invalid_attempt(
        action, outputs: tuple[tuple[str, bytes], ...]
    ) -> CheckedResearchAttempt:  # type: ignore[no-untyped-def]
        submission = wrap_worker_outputs(
            action.envelope,
            action.binding.worker_identity_digest,
            outputs,
        )
        check = bind_check_outcome(
            action,
            submission,
            RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("synthetic-invalid",),
            ),
        )
        telemetry = ResearchNodeTelemetry(
            action.envelope.payload_digest,
            submission.worker_identity_digest,
            "submitted",
            submission.payload_digest,
            "",
            "measured",
            1,
            1024,
            0,
            0,
        )
        return CheckedResearchAttempt(action, submission, telemetry, check)

    def _prepare(self, temporary: str):  # type: ignore[no-untyped-def]
        store = FilesystemContentAddressedStore(Path(temporary) / "cas")
        pool = ExactSpiderSelectionPool.from_edge_count(16)
        selection = ExactSpiderHashSelection.from_pool(
            pool,
            selection_domain="synthetic-components-exact16-v1",
            source_commit="2" * 40,
        )
        manifest = ExactSpiderBatchManifest.from_selection(
            problem_id="synthetic-components-exact16-v1",
            pool=pool,
            selection=selection,
        )
        package = ExactSpiderFrozenPackage(
            pool=pool,
            selection=selection,
            manifest=manifest,
        )
        domain_seed = prepare_exact_spider_batch_seed(
            pool=pool,
            selection=selection,
            manifest=manifest,
            dfs_node_limit=1_000,
            store=store,
            additional_coordinator_source_filenames=(
                "codex.py",
                "executor.py",
                "lean.py",
            ),
        )
        base_digest = store.put(b"synthetic sealed Lean base archive")
        exploration_identity = exact_spider_codex_implementation_identity(
            stage=STAGE_LIVE_EXPLORATION,
            model=MODEL,
            boundary_manifest_digest=BOUNDARY_DIGEST,
            boundary_profile=BOUNDARY_PROFILE,
            frozen_package=package,
            workflow=domain_seed.workflow,
        )
        skeptic_identity = exact_spider_codex_implementation_identity(
            stage=STAGE_SKEPTIC,
            model=MODEL,
            boundary_manifest_digest=BOUNDARY_DIGEST,
            boundary_profile=BOUNDARY_PROFILE,
            frozen_package=package,
            workflow=domain_seed.workflow,
        )
        plan = ExactSpiderBatchCampaignPlan(
            classification="synthetic-exact-spider-adapter",
            model=MODEL,
            frozen_package_directory="synthetic/exact16",
            selection_pool_payload_digest=pool.payload_digest,
            selection_payload_digest=selection.payload_digest,
            manifest_payload_digest=manifest.payload_digest,
            workflow_payload_digest=domain_seed.workflow.payload_digest,
            coordinator_derivation_identity_digest=(
                domain_seed.workflow.coordinator_derivation_identity_digest
            ),
            repository_snapshot_digest=sha256_digest(b"synthetic repository"),
            lean_base_project_payload_digest=base_digest,
            codex_boundary_manifest_digest=BOUNDARY_DIGEST,
            exploration_implementation_digest=exploration_identity,
            finder_implementation_digest=FINDER_DIGEST,
            lean_implementation_digest=exact_spider_lean_implementation_identity(
                manifest=manifest,
                workflow=domain_seed.workflow,
                base_project_payload_digest=base_digest,
            ),
            skeptic_implementation_digest=skeptic_identity,
            max_codex_wall_time_ms=60_000,
            max_codex_tool_calls=16,
            max_codex_network_requests=16,
        )
        campaign_seed = prepare_exact_spider_batch_campaign_seed(
            frozen_package=package,
            domain_seed=domain_seed,
            plan=plan,
            store=store,
            max_steps=32,
            max_failures=8,
        )
        adapter = ExactSpiderBatchResearchCampaignAdapter(
            campaign_seed, store, boundary_profile=BOUNDARY_PROFILE
        )
        certificates = tuple(
            GracefulLabelingCertificate(
                instance_payload_digest=instance.payload_digest,
                graph_payload_digest=spider_graph(instance).payload_digest,
                vertex_labels=labels,
            )
            for instance, labels in zip(manifest.instances, _LABELS, strict=True)
        )
        return store, campaign_seed, adapter, certificates

    def _run(
        self,
        temporary: str,
        *,
        fail_live_skeptic: bool = False,
        node_limit_dfs_ordinals: frozenset[int] = frozenset(),
        node_limit_once_dfs_ordinals: frozenset[int] = frozenset(),
        promotion_ordinals: frozenset[int] = frozenset({0, 2}),
        initial_hint_ordinals: frozenset[int] = frozenset(),
        refinement_hint_ordinals: frozenset[int] = frozenset(),
        late_only_refinement_hint_ordinals: frozenset[int] = frozenset(),
        malformed_final_audit: bool = False,
    ):  # type: ignore[no-untyped-def]
        store, seed, adapter, certificates = self._prepare(temporary)
        executor = _SyntheticAttemptExecutor(
            store,
            adapter,
            certificates,
            fail_live_skeptic=fail_live_skeptic,
            node_limit_dfs_ordinals=node_limit_dfs_ordinals,
            node_limit_once_dfs_ordinals=node_limit_once_dfs_ordinals,
            promotion_ordinals=promotion_ordinals,
            initial_hint_ordinals=initial_hint_ordinals,
            refinement_hint_ordinals=refinement_hint_ordinals,
            late_only_refinement_hint_ordinals=(
                late_only_refinement_hint_ordinals
            ),
            malformed_final_audit=malformed_final_audit,
        )
        with SQLiteLedger(Path(temporary) / "ledger.sqlite3") as ledger:
            journal = ResearchJournal(ledger, store)
            with mock.patch(
                "proofgraph_spider_research.end_to_end_lean."
                "resolved_lean_toolchain_digest",
                return_value=TOOLCHAIN_DIGEST,
            ):
                result = ResearchCampaignRunner(journal, executor).run(
                    seed.spec, seed.initial_graph, adapter
                )
        return result, tuple(executor.action_kinds), adapter

    @mock.patch(
        "proofgraph_spider_exact_batch.lean.resolved_lean_toolchain_digest",
        return_value=TOOLCHAIN_DIGEST,
    )
    def test_remote_preparation_completion_materializes_source_at_acceptance(
        self, _toolchain
    ) -> None:  # type: ignore[no-untyped-def]
        with tempfile.TemporaryDirectory(prefix="proofgraph-exact-adapter-") as tmp:
            store, seed, adapter, certificates = self._prepare(tmp)
            local_executor = _SyntheticAttemptExecutor(
                store,
                adapter,
                certificates,
            )
            with SQLiteLedger(Path(tmp) / "ledger.sqlite3") as ledger:
                journal = ResearchJournal(ledger, store)
                runner = ResearchCampaignRunner(journal, local_executor)

                for expected_kind in (
                    EXACT_SPIDER_CODEX_EXPLORATION_ACTION_KIND,
                    PROMOTION_ACTION_KIND,
                ):
                    opened = runner.advance_to_open_decision(
                        seed.spec,
                        seed.initial_graph,
                        adapter,
                    )
                    self.assertIs(type(opened), ResearchStepDecision)
                    assert type(opened) is ResearchStepDecision
                    action = journal.load_proposed_action(
                        opened.selected_action_digest
                    )
                    self.assertEqual(action.binding.action_kind, expected_kind)
                    resolved = {
                        digest_value: store.get(digest_value)
                        for digest_value in opened.input_blob_digests
                    }
                    attempt = local_executor.execute(action, resolved)
                    runner.accept_checked_attempt(
                        seed.spec.campaign_digest,
                        adapter,
                        attempt,
                    )

                opened = runner.advance_to_open_decision(
                    seed.spec,
                    seed.initial_graph,
                    adapter,
                )
                self.assertIs(type(opened), ResearchStepDecision)
                assert type(opened) is ResearchStepDecision
                work, action = work_order_for_open_decision(
                    journal,
                    seed.spec.campaign_digest,
                    adapter=adapter,
                )
                self.assertEqual(
                    action.binding.action_kind,
                    LEAN_PREPARATION_ACTION_KIND,
                )

                worker_store = FilesystemContentAddressedStore(
                    Path(tmp) / "remote-worker-cas"
                )
                for digest_value in work.input_blob_digests:
                    worker_store.put(
                        store.get(digest_value),
                        expected_id=digest_value,
                    )
                exchange = LocalResearchWorkExchange(worker_store)
                exchange.publish(work, action)
                claim = exchange.claim(
                    "remote-lean-preparation-worker",
                    work.worker_identity_digest,
                )
                self.assertIsNotNone(claim)
                assert claim is not None
                remote_executor = _SyntheticAttemptExecutor(
                    worker_store,
                    adapter,
                    certificates,
                )
                attempt = remote_executor.execute(
                    claim.action,
                    claim.resolved_inputs(),
                )
                self.assertIsNotNone(attempt.submission)
                assert attempt.submission is not None
                output_digests = tuple(
                    output.payload_digest for output in attempt.submission.outputs
                )
                self.assertTrue(output_digests)
                for digest_value in output_digests:
                    self.assertFalse(store.contains(digest_value))
                    self.assertFalse(store.contains_quarantined(digest_value))

                completion = exchange.complete(claim, attempt)
                terminal = runner.accept_work_completion(
                    seed.spec.campaign_digest,
                    adapter,
                    work,
                    completion,
                    attempt,
                )
                self.assertEqual(
                    terminal.promoted_blob_digests,
                    tuple(sorted(output_digests)),
                )
                self.assertEqual(
                    terminal.quarantined_blob_digests,
                    tuple(sorted(output_digests)),
                )
                self.assertTrue(
                    set(output_digests).issubset(
                        terminal.ordinary_blob_digests
                    )
                )
                for output in attempt.submission.outputs:
                    self.assertEqual(
                        store.get_quarantined(output.payload_digest),
                        output.payload,
                    )
                    self.assertEqual(
                        store.get(output.payload_digest),
                        output.payload,
                    )

                with mock.patch(
                    "proofgraph_spider_research.end_to_end_lean."
                    "resolved_lean_toolchain_digest",
                    return_value=TOOLCHAIN_DIGEST,
                ):
                    next_decision = runner.advance_to_open_decision(
                        seed.spec,
                        seed.initial_graph,
                        adapter,
                    )
                self.assertIs(type(next_decision), ResearchStepDecision)
                assert type(next_decision) is ResearchStepDecision
                next_action = journal.load_proposed_action(
                    next_decision.selected_action_digest
                )
                self.assertEqual(
                    next_action.binding.action_kind,
                    LEAN_CHECK_ACTION_KIND,
                )
                goal = LeanGoal.from_bytes(
                    store.get(next_action.envelope.target_digest)
                )
                self.assertIn(
                    goal.source_payload_digest,
                    next_action.envelope.context_digests,
                )
                self.assertEqual(
                    store.get(goal.source_payload_digest),
                    attempt.submission.outputs[0].payload,
                )

    @mock.patch(
        "proofgraph_spider_exact_batch.lean.resolved_lean_toolchain_digest",
        return_value=TOOLCHAIN_DIGEST,
    )
    def test_full_synthetic_chain_uses_promotion_dfs_lean_and_clear_audit(
        self, _toolchain
    ) -> None:  # type: ignore[no-untyped-def]
        with tempfile.TemporaryDirectory(prefix="proofgraph-exact-adapter-") as tmp:
            result, action_kinds, adapter = self._run(tmp)

        self.assertEqual(result.terminal.stop_reason.value, "no_actions")
        self.assertEqual(result.state.failed_steps, 0)
        self.assertEqual(action_kinds.count(PROMOTION_ACTION_KIND), 2)
        self.assertEqual(action_kinds.count(BOUNDED_DFS_ACTION_KIND), 1)
        self.assertEqual(action_kinds.count(LEAN_PREPARATION_ACTION_KIND), 3)
        self.assertEqual(action_kinds.count(LEAN_CHECK_ACTION_KIND), 4)
        self.assertEqual(action_kinds.count(ASSEMBLY_ACTION_KIND), 1)
        self.assertEqual(action_kinds.count(FINAL_AUDIT_ACTION_KIND), 1)
        self.assertEqual(
            adapter.coordinator_derivation_identity_digest,
            adapter.workflow.coordinator_derivation_identity_digest,
        )
        ready = tuple(
            assessment
            for assessment in result.state.assessments
            if assessment.kind is ResearchAssessmentKind.READY_FOR_CERTIFICATION
        )
        self.assertEqual(len(ready), 1)

    @mock.patch(
        "proofgraph_spider_exact_batch.lean.resolved_lean_toolchain_digest",
        return_value=TOOLCHAIN_DIGEST,
    )
    def test_live_skeptic_failure_has_blocked_fallback_and_one_inconclusive_audit(
        self, _toolchain
    ) -> None:  # type: ignore[no-untyped-def]
        with tempfile.TemporaryDirectory(prefix="proofgraph-exact-adapter-") as tmp:
            result, action_kinds, _adapter = self._run(
                tmp, fail_live_skeptic=True
            )

        self.assertEqual(result.terminal.stop_reason.value, "no_actions")
        self.assertEqual(action_kinds.count(SKEPTIC_FALLBACK_ACTION_KIND), 1)
        self.assertEqual(action_kinds.count(FINAL_AUDIT_ACTION_KIND), 1)
        self.assertFalse(
            any(
                assessment.kind
                is ResearchAssessmentKind.READY_FOR_CERTIFICATION
                for assessment in result.state.assessments
            )
        )

    @mock.patch(
        "proofgraph_spider_exact_batch.lean.resolved_lean_toolchain_digest",
        return_value=TOOLCHAIN_DIGEST,
    )
    def test_leaf_zero_node_limit_continues_later_leaves_without_partial_assembly(
        self, _toolchain
    ) -> None:  # type: ignore[no-untyped-def]
        with tempfile.TemporaryDirectory(prefix="proofgraph-exact-adapter-") as tmp:
            result, action_kinds, _adapter = self._run(
                tmp,
                node_limit_dfs_ordinals=frozenset({0}),
                promotion_ordinals=frozenset(),
            )

        self.assertEqual(result.terminal.stop_reason.value, "no_actions")
        self.assertEqual(result.state.failed_steps, 2)
        self.assertTrue(
            any(
                assessment.diagnostic
                == "exact-spider-stage-failure:bounded-dfs-fallback:"
                "leaf-0:bounded-dfs:honest-node_limit"
                for assessment in result.state.assessments
            )
        )
        self.assertEqual(
            action_kinds.count(EXACT_SPIDER_CODEX_EXPLORATION_ACTION_KIND), 4
        )
        self.assertEqual(action_kinds.count(BOUNDED_DFS_ACTION_KIND), 3)
        # Leaf 0 stays unresolved, while leaves 1 and 2 complete independently.
        self.assertEqual(action_kinds.count(LEAN_PREPARATION_ACTION_KIND), 2)
        self.assertEqual(action_kinds.count(LEAN_CHECK_ACTION_KIND), 2)
        self.assertNotIn(ASSEMBLY_ACTION_KIND, action_kinds)
        self.assertNotIn(EXACT_SPIDER_CODEX_SKEPTIC_ACTION_KIND, action_kinds)
        self.assertNotIn(FINAL_AUDIT_ACTION_KIND, action_kinds)
        self.assertEqual(
            action_kinds.count(EXACT_SPIDER_INCONCLUSIVE_SUMMARY_ACTION_KIND),
            1,
        )
        self.assertTrue(
            any(
                assessment.diagnostic == EXACT_SPIDER_ROOT_INCONCLUSIVE_REASON
                for assessment in result.state.assessments
            )
        )

    @mock.patch(
        "proofgraph_spider_exact_batch.lean.resolved_lean_toolchain_digest",
        return_value=TOOLCHAIN_DIGEST,
    )
    def test_all_node_limited_leaves_are_attempted_once_without_assembly(
        self, _toolchain
    ) -> None:  # type: ignore[no-untyped-def]
        with tempfile.TemporaryDirectory(prefix="proofgraph-exact-adapter-") as tmp:
            result, action_kinds, _adapter = self._run(
                tmp,
                node_limit_dfs_ordinals=frozenset({0, 1, 2}),
                promotion_ordinals=frozenset(),
            )

        self.assertEqual(result.terminal.stop_reason.value, "no_actions")
        self.assertEqual(result.state.failed_steps, 4)
        node_limit_diagnostics = tuple(
            assessment.diagnostic
            for assessment in result.state.assessments
            if assessment.diagnostic.endswith(":honest-node_limit")
        )
        self.assertEqual(len(node_limit_diagnostics), 3)
        self.assertEqual(
            set(node_limit_diagnostics),
            {
                "exact-spider-stage-failure:bounded-dfs-fallback:"
                f"leaf-{ordinal}:bounded-dfs:honest-node_limit"
                for ordinal in range(3)
            },
        )
        self.assertEqual(
            action_kinds.count(EXACT_SPIDER_CODEX_EXPLORATION_ACTION_KIND), 6
        )
        self.assertEqual(action_kinds.count(BOUNDED_DFS_ACTION_KIND), 3)
        self.assertNotIn(LEAN_PREPARATION_ACTION_KIND, action_kinds)
        self.assertNotIn(LEAN_CHECK_ACTION_KIND, action_kinds)
        self.assertNotIn(ASSEMBLY_ACTION_KIND, action_kinds)
        self.assertNotIn(EXACT_SPIDER_CODEX_SKEPTIC_ACTION_KIND, action_kinds)
        self.assertNotIn(FINAL_AUDIT_ACTION_KIND, action_kinds)
        self.assertEqual(
            action_kinds.count(EXACT_SPIDER_INCONCLUSIVE_SUMMARY_ACTION_KIND),
            1,
        )
        self.assertTrue(
            any(
                assessment.diagnostic == EXACT_SPIDER_ROOT_INCONCLUSIVE_REASON
                for assessment in result.state.assessments
            )
        )

    @mock.patch(
        "proofgraph_spider_exact_batch.lean.resolved_lean_toolchain_digest",
        return_value=TOOLCHAIN_DIGEST,
    )
    def test_new_refinement_hint_drives_one_route_distinct_second_dfs(
        self, _toolchain
    ) -> None:  # type: ignore[no-untyped-def]
        with tempfile.TemporaryDirectory(prefix="proofgraph-exact-adapter-") as tmp:
            result, action_kinds, _adapter = self._run(
                tmp,
                node_limit_once_dfs_ordinals=frozenset({0}),
                promotion_ordinals=frozenset(),
                refinement_hint_ordinals=frozenset({0}),
            )

        self.assertEqual(result.terminal.stop_reason.value, "no_actions")
        self.assertEqual(result.state.failed_steps, 1)
        self.assertEqual(
            action_kinds.count(EXACT_SPIDER_CODEX_EXPLORATION_ACTION_KIND), 4
        )
        self.assertEqual(action_kinds.count(BOUNDED_DFS_ACTION_KIND), 4)
        self.assertEqual(action_kinds.count(LEAN_PREPARATION_ACTION_KIND), 3)
        self.assertEqual(action_kinds.count(LEAN_CHECK_ACTION_KIND), 4)
        self.assertEqual(action_kinds.count(ASSEMBLY_ACTION_KIND), 1)
        self.assertEqual(action_kinds.count(FINAL_AUDIT_ACTION_KIND), 1)
        refinement_hints = tuple(
            artifact
            for artifact in result.state.artifacts
            if artifact.provenance.get("stage")
            == "live-exploration-refinement"
            and artifact.provenance.get("role") == "near-labeling-hint"
        )
        self.assertEqual(len(refinement_hints), 1)
        self.assertTrue(
            any(
                assessment.kind
                is ResearchAssessmentKind.READY_FOR_CERTIFICATION
                for assessment in result.state.assessments
            )
        )

    @mock.patch(
        "proofgraph_spider_exact_batch.lean.resolved_lean_toolchain_digest",
        return_value=TOOLCHAIN_DIGEST,
    )
    def test_normalized_distinct_late_only_hint_does_not_repeat_dfs_prefix(
        self, _toolchain
    ) -> None:  # type: ignore[no-untyped-def]
        with tempfile.TemporaryDirectory(prefix="proofgraph-exact-adapter-") as tmp:
            result, action_kinds, adapter = self._run(
                tmp,
                node_limit_once_dfs_ordinals=frozenset({0}),
                promotion_ordinals=frozenset(),
                initial_hint_ordinals=frozenset({0}),
                refinement_hint_ordinals=frozenset({0}),
                late_only_refinement_hint_ordinals=frozenset({0}),
            )
            retained_hints = tuple(
                ExactSpiderNearLabelingHint.from_bytes(
                    adapter.store.get(artifact.payload_digest)
                )
                for artifact in result.state.artifacts
                if artifact.provenance.get("leaf_ordinal") == 0
                and artifact.provenance.get("role") == "near-labeling-hint"
            )
        self.assertEqual(len(retained_hints), 2)
        self.assertNotEqual(
            retained_hints[0].vertex_labels,
            retained_hints[1].vertex_labels,
        )
        self.assertEqual(
            retained_hints[0].vertex_labels[:2],
            retained_hints[1].vertex_labels[:2],
        )
        self.assertEqual(action_kinds.count(BOUNDED_DFS_ACTION_KIND), 3)
        self.assertEqual(action_kinds.count(LEAN_PREPARATION_ACTION_KIND), 2)
        self.assertNotIn(ASSEMBLY_ACTION_KIND, action_kinds)
        self.assertEqual(
            action_kinds.count(EXACT_SPIDER_INCONCLUSIVE_SUMMARY_ACTION_KIND),
            1,
        )
        self.assertTrue(
            any(
                assessment.diagnostic
                == "exact-spider-stage-failure:live-exploration:"
                "leaf-0:refinement:no-new-route"
                for assessment in result.state.assessments
            )
        )

    @mock.patch(
        "proofgraph_spider_exact_batch.lean.resolved_lean_toolchain_digest",
        return_value=TOOLCHAIN_DIGEST,
    )
    def test_zero_node_limit_has_no_entered_state_route(
        self, _toolchain
    ) -> None:  # type: ignore[no-untyped-def]
        with tempfile.TemporaryDirectory(prefix="proofgraph-exact-adapter-") as tmp:
            _store, _seed, adapter, certificates = self._prepare(tmp)
            request = adapter._exploration_request(0)
            hint = ExactSpiderNearLabelingHint.for_request(
                request,
                adapter.workflow,
                adapter.frozen_package.manifest.instances[0],
                vertex_labels=certificates[0].vertex_labels,
            )
            configured_limit = adapter.workflow.dfs_node_limit
            try:
                object.__setattr__(adapter.workflow, "dfs_node_limit", 0)
                self.assertEqual(
                    adapter._dfs_entered_state_route_key(0, None), ()
                )
                self.assertEqual(
                    adapter._dfs_entered_state_route_key(0, hint), ()
                )
            finally:
                object.__setattr__(
                    adapter.workflow, "dfs_node_limit", configured_limit
                )

    @mock.patch(
        "proofgraph_spider_exact_batch.lean.resolved_lean_toolchain_digest",
        return_value=TOOLCHAIN_DIGEST,
    )
    def test_resume_reconstructs_causal_refinement_then_leaf_one_exploration(
        self, _toolchain
    ) -> None:  # type: ignore[no-untyped-def]
        with tempfile.TemporaryDirectory(prefix="proofgraph-exact-adapter-") as tmp:
            store, seed, adapter, certificates = self._prepare(tmp)
            executor = _SyntheticAttemptExecutor(
                store,
                adapter,
                certificates,
                node_limit_dfs_ordinals=frozenset({0}),
                promotion_ordinals=frozenset(),
            )
            with SQLiteLedger(Path(tmp) / "ledger.sqlite3") as ledger:
                journal = ResearchJournal(ledger, store)
                runner = ResearchCampaignRunner(journal, executor)
                observed_requests: list[ExactSpiderBatchStageRequest] = []
                for expected_kind in (
                    EXACT_SPIDER_CODEX_EXPLORATION_ACTION_KIND,
                    BOUNDED_DFS_ACTION_KIND,
                    EXACT_SPIDER_CODEX_EXPLORATION_ACTION_KIND,
                ):
                    decision = runner.advance_to_open_decision(
                        seed.spec, seed.initial_graph, adapter
                    )
                    self.assertFalse(hasattr(decision, "terminal"))
                    action = journal.load_proposed_action(
                        decision.selected_action_digest  # type: ignore[union-attr]
                    )
                    self.assertEqual(action.binding.action_kind, expected_kind)
                    observed_requests.append(
                        ExactSpiderBatchStageRequest.from_bytes(
                            store.get(action.envelope.target_digest)
                        )
                    )
                    runner.accept_checked_attempt(
                        seed.spec.campaign_digest,
                        adapter,
                        executor.execute(action, runner._resolved_inputs(action)),
                    )

                state = runner._replay_state(
                    journal.resume(seed.spec.campaign_digest)
                )
                observations = {
                    digest: store.get(digest)
                    for digest in state.opaque_observation_digests
                }
                proposal = adapter.propose_actions(state, observations)
                reopened = ExactSpiderBatchResearchCampaignAdapter(
                    seed, store, boundary_profile=BOUNDARY_PROFILE
                )

                self.assertEqual(
                    reopened.propose_actions(state, observations), proposal
                )
                self.assertEqual(len(proposal), 1)
                self.assertEqual(
                    proposal[0].binding.action_kind,
                    EXACT_SPIDER_CODEX_EXPLORATION_ACTION_KIND,
                )
                request = ExactSpiderBatchStageRequest.from_bytes(
                    next(
                        blob.payload
                        for blob in proposal[0].new_input_blobs
                        if blob.payload_digest
                        == proposal[0].envelope.target_digest
                    )
                )
                self.assertEqual(request.scope, LEAF_SCOPES[1])
                self.assertEqual(observed_requests[0].scope, LEAF_SCOPES[0])
                self.assertEqual(len(observed_requests[0].ordered_input_digests), 3)
                self.assertEqual(observed_requests[2].scope, LEAF_SCOPES[0])
                self.assertGreater(
                    len(observed_requests[2].ordered_input_digests), 3
                )
                initial_memo_digest = next(
                    artifact.payload_digest
                    for artifact in state.artifacts
                    if artifact.provenance.get("stage")
                    == STAGE_LIVE_EXPLORATION
                    and artifact.provenance.get("role") == "memo"
                    and artifact.provenance.get("leaf_ordinal") == 0
                )
                progress_digest = next(
                    assessment.observation_payload_digests[0]
                    for assessment in state.assessments
                    if assessment.diagnostic.endswith(
                        "leaf-0:bounded-dfs:honest-node_limit"
                    )
                )
                self.assertIn(
                    initial_memo_digest,
                    observed_requests[2].ordered_input_digests,
                )
                self.assertIn(
                    progress_digest,
                    observed_requests[2].ordered_input_digests,
                )

    @mock.patch(
        "proofgraph_spider_exact_batch.lean.resolved_lean_toolchain_digest",
        return_value=TOOLCHAIN_DIGEST,
    )
    def test_resume_reconstructs_proposal_and_cross_leaf_candidate_is_rejected(
        self, _toolchain
    ) -> None:  # type: ignore[no-untyped-def]
        with tempfile.TemporaryDirectory(prefix="proofgraph-exact-adapter-") as tmp:
            store, seed, adapter, certificates = self._prepare(tmp)
            executor = _SyntheticAttemptExecutor(store, adapter, certificates)
            with SQLiteLedger(Path(tmp) / "ledger.sqlite3") as ledger:
                journal = ResearchJournal(ledger, store)
                runner = ResearchCampaignRunner(journal, executor)
                decision = runner.advance_to_open_decision(
                    seed.spec, seed.initial_graph, adapter
                )
                self.assertFalse(hasattr(decision, "terminal"))
                action = journal.load_proposed_action(
                    decision.selected_action_digest  # type: ignore[union-attr]
                )
                attempt = executor.execute(
                    action, runner._resolved_inputs(action)
                )
                runner.accept_checked_attempt(
                    seed.spec.campaign_digest, adapter, attempt
                )
                journal_state = journal.resume(seed.spec.campaign_digest)
                state = runner._replay_state(journal_state)
                observations = {
                    digest: store.get(digest)
                    for digest in state.opaque_observation_digests
                }

                proposal = adapter.propose_actions(state, observations)
                reopened = ExactSpiderBatchResearchCampaignAdapter(
                    seed, store, boundary_profile=BOUNDARY_PROFILE
                )
                self.assertEqual(
                    reopened.propose_actions(state, observations), proposal
                )
                self.assertEqual(
                    proposal[0].binding.action_kind, PROMOTION_ACTION_KIND
                )

                canonical_request = ExactSpiderBatchStageRequest.from_bytes(
                    next(
                        blob.payload
                        for blob in proposal[0].new_input_blobs
                        if blob.payload_digest
                        == proposal[0].envelope.target_digest
                    )
                )
                store.put(certificates[1].to_bytes())
                forged_request = replace(
                    canonical_request,
                    ordered_input_digests=(
                        *canonical_request.ordered_input_digests[:-1],
                        certificates[1].payload_digest,
                    ),
                )
                forged = build_exact_spider_component_action(
                    adapter_id=adapter.adapter_id,
                    frontier_digest=state.frontier_digest,
                    request=forged_request,
                    action_kind=PROMOTION_ACTION_KIND,
                    store=store,
                    workflow=adapter.workflow,
                )
                for blob in forged.new_input_blobs:
                    store.put(blob.payload, expected_id=blob.payload_digest)
                resolved = {
                    digest: store.get(digest)
                    for digest in {
                        forged.envelope.target_digest,
                        *forged.envelope.context_digests,
                    }
                }
                forged_attempt = self._invalid_attempt(
                    forged, ((CANDIDATE_MEDIA_TYPE, b"forged"),)
                )
                with self.assertRaisesRegex(
                    ExactSpiderBatchCampaignAdapterError,
                    "request differs from campaign state",
                ):
                    adapter.derive_delta(state, forged_attempt, resolved)

    @mock.patch(
        "proofgraph_spider_exact_batch.lean.resolved_lean_toolchain_digest",
        return_value=TOOLCHAIN_DIGEST,
    )
    def test_live_exploration_failure_uses_one_bound_fallback_then_dfs(
        self, _toolchain
    ) -> None:  # type: ignore[no-untyped-def]
        with tempfile.TemporaryDirectory(prefix="proofgraph-exact-adapter-") as tmp:
            store, seed, adapter, certificates = self._prepare(tmp)
            executor = _SyntheticAttemptExecutor(
                store,
                adapter,
                certificates,
                fail_first_live_exploration=True,
            )
            with SQLiteLedger(Path(tmp) / "ledger.sqlite3") as ledger:
                journal = ResearchJournal(ledger, store)
                runner = ResearchCampaignRunner(journal, executor)
                observed: list[str] = []
                for _ in range(2):
                    decision = runner.advance_to_open_decision(
                        seed.spec, seed.initial_graph, adapter
                    )
                    action = journal.load_proposed_action(
                        decision.selected_action_digest  # type: ignore[union-attr]
                    )
                    observed.append(action.binding.action_kind)
                    runner.accept_checked_attempt(
                        seed.spec.campaign_digest,
                        adapter,
                        executor.execute(
                            action, runner._resolved_inputs(action)
                        ),
                    )
                state = runner._replay_state(
                    journal.resume(seed.spec.campaign_digest)
                )
                observations = {
                    digest: store.get(digest)
                    for digest in state.opaque_observation_digests
                }
                next_action = adapter.propose_actions(
                    state, observations
                )[0]

        self.assertEqual(
            observed,
            [
                EXACT_SPIDER_CODEX_EXPLORATION_ACTION_KIND,
                EXPLORATION_FALLBACK_ACTION_KIND,
            ],
        )
        self.assertEqual(
            next_action.binding.action_kind, BOUNDED_DFS_ACTION_KIND
        )

    @mock.patch(
        "proofgraph_spider_exact_batch.lean.resolved_lean_toolchain_digest",
        return_value=TOOLCHAIN_DIGEST,
    )
    def test_invalid_malformed_dfs_output_is_rejected_without_parsing(
        self, _toolchain
    ) -> None:  # type: ignore[no-untyped-def]
        with tempfile.TemporaryDirectory(prefix="proofgraph-exact-adapter-") as tmp:
            store, seed, adapter, certificates = self._prepare(tmp)
            executor = _SyntheticAttemptExecutor(
                store,
                adapter,
                certificates,
                promotion_ordinals=frozenset(),
            )
            with SQLiteLedger(Path(tmp) / "ledger.sqlite3") as ledger:
                journal = ResearchJournal(ledger, store)
                runner = ResearchCampaignRunner(journal, executor)
                decision = runner.advance_to_open_decision(
                    seed.spec, seed.initial_graph, adapter
                )
                action = journal.load_proposed_action(
                    decision.selected_action_digest  # type: ignore[union-attr]
                )
                runner.accept_checked_attempt(
                    seed.spec.campaign_digest,
                    adapter,
                    executor.execute(action, runner._resolved_inputs(action)),
                )
                state = runner._replay_state(
                    journal.resume(seed.spec.campaign_digest)
                )
                observations = {
                    digest: store.get(digest)
                    for digest in state.opaque_observation_digests
                }
                dfs_action = adapter.propose_actions(state, observations)[0]
                self.assertEqual(
                    dfs_action.binding.action_kind, BOUNDED_DFS_ACTION_KIND
                )
                for blob in dfs_action.new_input_blobs:
                    store.put(blob.payload, expected_id=blob.payload_digest)
                malformed = self._invalid_attempt(
                    dfs_action,
                    ((DFS_OBSERVATION_MEDIA_TYPE, b"not canonical json"),),
                )
                delta = adapter.derive_delta(
                    state,
                    malformed,
                    {
                        digest: store.get(digest)
                        for digest in {
                            dfs_action.envelope.target_digest,
                            *dfs_action.envelope.context_digests,
                        }
                    },
                )

        self.assertEqual(len(delta.delta.assessments), 1)
        self.assertIs(
            delta.delta.assessments[0].kind,
            ResearchAssessmentKind.REJECTED,
        )

    @mock.patch(
        "proofgraph_spider_exact_batch.lean.resolved_lean_toolchain_digest",
        return_value=TOOLCHAIN_DIGEST,
    )
    def test_invalid_malformed_final_audit_is_rejected_without_parsing(
        self, _toolchain
    ) -> None:  # type: ignore[no-untyped-def]
        with tempfile.TemporaryDirectory(prefix="proofgraph-exact-adapter-") as tmp:
            result, action_kinds, _adapter = self._run(
                tmp, malformed_final_audit=True
            )

        self.assertEqual(result.terminal.stop_reason.value, "no_actions")
        self.assertEqual(action_kinds.count(FINAL_AUDIT_ACTION_KIND), 1)
        self.assertTrue(
            any(
                assessment.kind is ResearchAssessmentKind.REJECTED
                and "final-audit" in assessment.diagnostic
                for assessment in result.state.assessments
            )
        )
        self.assertFalse(
            any(
                assessment.kind
                is ResearchAssessmentKind.READY_FOR_CERTIFICATION
                for assessment in result.state.assessments
            )
        )


if __name__ == "__main__":
    unittest.main()
