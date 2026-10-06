from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.codex_executor import CodexCliResearchExecutor
from proofgraph_research.codex_worker import (
    CODEX_COMMAND_TOOL,
    CODEX_FILE_CHANGE_TOOL,
    CODEX_WEB_SEARCH_TOOL,
    CodexRetainedArtifact,
    CodexWorkerResult,
    CodexWorkerTelemetry,
)
from proofgraph_research.models import ProposedResearchAction, ResearchCheckVerdict
from proofgraph_spider_exact_batch.codex import (
    EXACT_SPIDER_CODEX_CANDIDATE_MEDIA_TYPE,
    EXACT_SPIDER_CODEX_CANDIDATE_PATH,
    EXACT_SPIDER_CODEX_CANDIDATE_ROLE,
    EXACT_SPIDER_CODEX_EXPLORATION_ACTION_KIND,
    EXACT_SPIDER_CODEX_EXPLORATION_MEMO_PATH,
    EXACT_SPIDER_CODEX_EXPLORATION_MEMO_ROLE,
    EXACT_SPIDER_CODEX_NEAR_LABELING_HINT_PATH,
    EXACT_SPIDER_CODEX_NEAR_LABELING_HINT_ROLE,
    EXACT_SPIDER_CODEX_PROMPT_PROFILE,
    EXACT_SPIDER_CODEX_SKEPTIC_REPORT_MEDIA_TYPE,
    EXACT_SPIDER_CODEX_SKEPTIC_REPORT_PATH,
    EXACT_SPIDER_CODEX_SKEPTIC_REPORT_ROLE,
    EXACT_SPIDER_EXPLORATION_MEMO_MEDIA_TYPE,
    ExactSpiderCodexStageChecker,
    ExactSpiderExplorationMemo,
    ExactSpiderLiveCodexExecutorFactory,
    SpiderLiveCodexBoundaryConfig,
    build_exact_spider_codex_stage_action,
    exact_spider_codex_output_role_specs,
)
from proofgraph_spider_exact_batch.hints import (
    EXACT_SPIDER_NEAR_LABELING_HINT_MEDIA_TYPE,
    ExactSpiderNearLabelingHint,
)
from proofgraph_spider_exact_batch.components import (
    SKEPTIC_DISPOSITION_BLOCKED,
    SKEPTIC_DISPOSITION_CLEAR,
    ExactSpiderSkepticReport,
)
from proofgraph_spider_exact_batch.package import (
    ExactSpiderBatchManifest,
    ExactSpiderFrozenPackage,
    ExactSpiderHashSelection,
    ExactSpiderSelectionPool,
)
from proofgraph_spider_exact_batch.wire import (
    BATCH_SCOPE,
    LEAF_SCOPES,
    STAGE_LIVE_EXPLORATION,
    STAGE_SKEPTIC,
    ExactSpiderBatchStageRequest,
    ExactSpiderBatchWorkflow,
)
from proofgraph_spider_research.end_to_end_live import (
    SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE,
)
from proofgraph_spiders.graphs import spider_graph
from proofgraph_spiders.models import GracefulLabelingCertificate


MODEL = "gpt-5.6-exact-spider-test"
ADAPTER_ID = "proofgraph.spiders.exact-batch.codex-test.v1"
FRONTIER_DIGEST = sha256_digest(b"synthetic exact-spider Codex frontier")
BOUNDARY_DIGEST = sha256_digest(b"synthetic exact-spider live boundary")
BOUNDARY_PROFILE = (
    f"{SPIDER_LIVE_CODEX_BOUNDARY_MANIFEST_PROFILE}@{BOUNDARY_DIGEST}"
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class _FakeBoundary:
    def __init__(self, result: CodexWorkerResult) -> None:
        self.result = result

    def run(self, _envelope, _resolved_inputs):  # type: ignore[no-untyped-def]
        return self.result


class ExactSpiderCodexTests(unittest.TestCase):
    def setUp(self) -> None:
        # This synthetic exact-18 package predates and is disjoint from the
        # frozen exact-41 campaign.  No finder or model is called here.
        pool = ExactSpiderSelectionPool.from_edge_count(18)
        selection = ExactSpiderHashSelection.from_pool(
            pool,
            selection_domain="synthetic-exact18-codex-preflight-v1",
            source_commit="2" * 40,
        )
        manifest = ExactSpiderBatchManifest.from_selection(
            problem_id="synthetic-exact18-codex-batch-v1",
            pool=pool,
            selection=selection,
        )
        self.package = ExactSpiderFrozenPackage(
            pool=pool,
            selection=selection,
            manifest=manifest,
        )
        self.workflow = ExactSpiderBatchWorkflow.from_manifest(
            manifest,
            dfs_node_limit=10_000,
            coordinator_derivation_identity_digest=_digest(
                "synthetic exact-spider coordinator"
            ),
        )
        self.extra_payloads = tuple(
            f"synthetic skeptic input {ordinal}".encode("ascii")
            for ordinal in range(6)
        )
        self.exploration_request = ExactSpiderBatchStageRequest(
            stage=STAGE_LIVE_EXPLORATION,
            scope=LEAF_SCOPES[0],
            subject_claim_digest=_digest("synthetic leaf claim 0"),
            subject_payload_digest=manifest.instances[0].payload_digest,
            manifest_payload_digest=manifest.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            ordered_input_digests=(
                manifest.payload_digest,
                self.workflow.payload_digest,
                manifest.instances[0].payload_digest,
            ),
        )
        prior_memo = ExactSpiderExplorationMemo.for_request(
            self.exploration_request,
            self.workflow,
            body="Synthetic predecessor exploration memo.",
            candidate_certificate_payload_digest=None,
        ).to_bytes()
        dfs_progress = canonical_json_bytes(
            {
                "status": "node_limit",
                "type": "synthetic exact-spider typed DFS progress",
            }
        )
        self.refinement_payloads = (prior_memo, dfs_progress)
        self.refinement_request = replace(
            self.exploration_request,
            ordered_input_digests=(
                *self.exploration_request.ordered_input_digests,
                *sorted(sha256_digest(payload) for payload in self.refinement_payloads),
            ),
        )
        self.skeptic_request = ExactSpiderBatchStageRequest(
            stage=STAGE_SKEPTIC,
            scope=BATCH_SCOPE,
            subject_claim_digest=_digest("synthetic batch claim"),
            subject_payload_digest=manifest.payload_digest,
            manifest_payload_digest=manifest.payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            ordered_input_digests=(
                manifest.payload_digest,
                self.workflow.payload_digest,
                *(sha256_digest(payload) for payload in self.extra_payloads),
            ),
        )
        self.exploration_action = self._action(self.exploration_request)
        self.refinement_action = self._action(self.refinement_request)
        self.skeptic_action = self._action(self.skeptic_request)

    def _action(
        self,
        request: ExactSpiderBatchStageRequest,
        *,
        model: str = MODEL,
        boundary_digest: str = BOUNDARY_DIGEST,
        boundary_profile: str = BOUNDARY_PROFILE,
    ) -> ProposedResearchAction:
        return build_exact_spider_codex_stage_action(
            adapter_id=ADAPTER_ID,
            frontier_digest=FRONTIER_DIGEST,
            request=request,
            model=model,
            boundary_manifest_digest=boundary_digest,
            boundary_profile=boundary_profile,
            frozen_package=self.package,
            workflow=self.workflow,
            max_wall_time_ms=20_000,
            max_tool_calls=32,
            max_network_requests=16,
        )

    def _resolved(self, action: ProposedResearchAction) -> dict[str, bytes]:
        values = {
            self.package.pool.payload_digest: self.package.pool.to_bytes(),
            self.package.selection.payload_digest: self.package.selection.to_bytes(),
            self.package.manifest.payload_digest: self.package.manifest.to_bytes(),
            self.workflow.payload_digest: self.workflow.to_bytes(),
            **{
                instance.payload_digest: instance.to_bytes()
                for instance in self.package.manifest.instances
            },
            **{
                sha256_digest(payload): payload for payload in self.extra_payloads
            },
            **{
                sha256_digest(payload): payload for payload in self.refinement_payloads
            },
            **{
                blob.payload_digest: blob.payload for blob in action.new_input_blobs
            },
        }
        required = {
            action.envelope.target_digest,
            *action.envelope.context_digests,
        }
        return {digest: values[digest] for digest in required}

    def _valid_candidate(self) -> GracefulLabelingCertificate:
        instance = self.package.manifest.instances[0]
        self.assertEqual(instance.arm_lengths, (2, 2, 2, 3, 4, 5))
        return GracefulLabelingCertificate(
            instance_payload_digest=instance.payload_digest,
            graph_payload_digest=spider_graph(instance).payload_digest,
            # Fixed previously checked synthetic fixture; no finder runs here.
            vertex_labels=(
                0,
                18,
                6,
                17,
                7,
                16,
                5,
                15,
                8,
                4,
                14,
                9,
                3,
                1,
                13,
                10,
                2,
                11,
                12,
            ),
        )

    def _memo(
        self,
        candidate_payload: bytes | None,
        *,
        hint_payload: bytes | None = None,
        request: ExactSpiderBatchStageRequest | None = None,
    ) -> ExactSpiderExplorationMemo:
        return ExactSpiderExplorationMemo.for_request(
            self.exploration_request if request is None else request,
            self.workflow,
            body=(
                "Synthetic mathematical exploration memo. External research "
                "would be cited here; all remaining gaps stay explicit."
            ),
            candidate_certificate_payload_digest=(
                None
                if candidate_payload is None
                else sha256_digest(candidate_payload)
            ),
            near_labeling_hint_payload_digest=(
                None if hint_payload is None else sha256_digest(hint_payload)
            ),
        )

    def _near_labeling_hint(
        self,
        *,
        request: ExactSpiderBatchStageRequest | None = None,
    ) -> ExactSpiderNearLabelingHint:
        labels = list(self._valid_candidate().vertex_labels)
        labels[-1], labels[-2] = labels[-2], labels[-1]
        return ExactSpiderNearLabelingHint.for_request(
            self.exploration_request if request is None else request,
            self.workflow,
            self.package.manifest.instances[0],
            vertex_labels=tuple(labels),
        )

    @staticmethod
    def _telemetry(
        payloads: tuple[bytes, ...],
        *,
        status: str = "succeeded",
    ) -> CodexWorkerTelemetry:
        succeeded = status == "succeeded"
        return CodexWorkerTelemetry(
            status=status,
            diagnostic="" if succeeded else "synthetic model failure",
            exit_code=0 if succeeded else 7,
            wall_time_ms=11,
            timed_out=False,
            limit_exceeded=None,
            stdout_bytes=20,
            stderr_bytes=0,
            event_count=3,
            tool_calls=2,
            network_requests=1,
            output_files=len(payloads) if succeeded else 0,
            output_bytes=sum(len(payload) for payload in payloads) if succeeded else 0,
            input_tokens=10,
            cached_input_tokens=0,
            output_tokens=5,
            reasoning_output_tokens=1,
        )

    def _result(
        self,
        action: ProposedResearchAction,
        *,
        candidate_payload: bytes | None = None,
        hint_payload: bytes | None = None,
        memo_payload: bytes | None = None,
        report_payload: bytes | None = None,
        status: str = "succeeded",
        changed_role: str | None = None,
    ) -> CodexWorkerResult:
        if status != "succeeded":
            records: tuple[tuple[str, str, str, bytes], ...] = ()
        elif (
            action.binding.action_kind
            == EXACT_SPIDER_CODEX_EXPLORATION_ACTION_KIND
        ):
            request = ExactSpiderBatchStageRequest.from_bytes(
                next(
                    blob.payload
                    for blob in action.new_input_blobs
                    if blob.payload_digest == action.envelope.target_digest
                )
            )
            memo = (
                self._memo(
                    candidate_payload,
                    hint_payload=hint_payload,
                    request=request,
                ).to_bytes()
                if memo_payload is None
                else memo_payload
            )
            items = [
                (
                    f"outputs/{EXACT_SPIDER_CODEX_EXPLORATION_MEMO_PATH}",
                    EXACT_SPIDER_CODEX_EXPLORATION_MEMO_ROLE,
                    EXACT_SPIDER_EXPLORATION_MEMO_MEDIA_TYPE,
                    memo,
                )
            ]
            if candidate_payload is not None:
                items.append(
                    (
                        f"outputs/{EXACT_SPIDER_CODEX_CANDIDATE_PATH}",
                        EXACT_SPIDER_CODEX_CANDIDATE_ROLE,
                        EXACT_SPIDER_CODEX_CANDIDATE_MEDIA_TYPE,
                        candidate_payload,
                    )
                )
            if hint_payload is not None:
                items.append(
                    (
                        f"outputs/{EXACT_SPIDER_CODEX_NEAR_LABELING_HINT_PATH}",
                        EXACT_SPIDER_CODEX_NEAR_LABELING_HINT_ROLE,
                        EXACT_SPIDER_NEAR_LABELING_HINT_MEDIA_TYPE,
                        hint_payload,
                    )
                )
            records = tuple(sorted(items))
        else:
            assert report_payload is not None
            records = (
                (
                    f"outputs/{EXACT_SPIDER_CODEX_SKEPTIC_REPORT_PATH}",
                    EXACT_SPIDER_CODEX_SKEPTIC_REPORT_ROLE,
                    EXACT_SPIDER_CODEX_SKEPTIC_REPORT_MEDIA_TYPE,
                    report_payload,
                ),
            )
        retained = tuple(
            CodexRetainedArtifact.capture(
                path,
                changed_role if changed_role is not None else role,
                media_type,
                payload,
            )
            for path, role, media_type, payload in records
        )
        outputs = tuple((media_type, payload) for _, _, media_type, payload in records)
        payloads = tuple(payload for _, _, _, payload in records)
        return CodexWorkerResult(
            outputs=outputs,
            retained_artifacts=retained,
            telemetry=self._telemetry(payloads, status=status),
            invocation_argv=("codex", "exec", "--model", MODEL, "-"),
        )

    def _execute(
        self,
        action: ProposedResearchAction,
        result: CodexWorkerResult,
    ):
        checker = ExactSpiderCodexStageChecker(
            action,
            model=MODEL,
            boundary_manifest_digest=BOUNDARY_DIGEST,
            boundary_profile=BOUNDARY_PROFILE,
            frozen_package=self.package,
            workflow=self.workflow,
        )
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        executor = CodexCliResearchExecutor(
            _FakeBoundary(result),
            worker_identity_digest=action.binding.worker_identity_digest,
            store=FilesystemContentAddressedStore(Path(temporary.name) / "store"),
            checkers={action.binding.checker_identity_digest: checker},
        )
        return executor.execute(action, self._resolved(action))

    def test_actions_enable_live_research_and_bind_package_model_and_roles(self) -> None:
        expected_tools = tuple(
            sorted((CODEX_COMMAND_TOOL, CODEX_FILE_CHANGE_TOOL, CODEX_WEB_SEARCH_TOOL))
        )
        for action, stage in (
            (self.exploration_action, STAGE_LIVE_EXPLORATION),
            (self.skeptic_action, STAGE_SKEPTIC),
        ):
            with self.subTest(stage=stage):
                self.assertEqual(action.envelope.network_policy.mode, "unrestricted")
                self.assertEqual(
                    action.envelope.tool_policy.allowed_tool_ids,
                    expected_tools,
                )
                self.assertGreater(action.envelope.budget.max_network_requests, 0)
                self.assertIn(EXACT_SPIDER_CODEX_PROMPT_PROFILE, action.envelope.instruction)
                self.assertIn("Internet research is enabled", action.envelope.instruction)
                self.assertIn("hosted web search", action.envelope.instruction)
                self.assertIn("unrestricted networked commands", action.envelope.instruction)
                self.assertIn("Cite materially used URLs", action.envelope.instruction)
                self.assertIn(self.package.pool.payload_digest, action.envelope.instruction)
                self.assertIn(self.package.selection.payload_digest, action.envelope.instruction)
                self.assertIn(self.package.manifest.payload_digest, action.envelope.instruction)
                self.assertIn(self.workflow.payload_digest, action.envelope.instruction)
        specs = exact_spider_codex_output_role_specs(STAGE_LIVE_EXPLORATION)
        candidate = next(item for item in specs if item.role == EXACT_SPIDER_CODEX_CANDIDATE_ROLE)
        hint = next(
            item
            for item in specs
            if item.role == EXACT_SPIDER_CODEX_NEAR_LABELING_HINT_ROLE
        )
        self.assertEqual((candidate.min_count, candidate.max_count), (0, 1))
        self.assertEqual((hint.min_count, hint.max_count), (0, 1))
        self.assertEqual(self.exploration_action.envelope.budget.max_output_blobs, 4)
        self.assertIn(
            EXACT_SPIDER_CODEX_NEAR_LABELING_HINT_PATH,
            self.exploration_action.envelope.instruction,
        )
        self.assertIn(
            "A hint is search guidance only",
            self.exploration_action.envelope.instruction,
        )
        self.assertEqual(len(self.exploration_action.new_input_blobs), 2)
        self.assertEqual(len(self.skeptic_action.new_input_blobs), 1)

        changed_model = self._action(
            self.exploration_request,
            model="gpt-5.6-another-test",
        )
        self.assertNotEqual(
            changed_model.binding.worker_identity_digest,
            self.exploration_action.binding.worker_identity_digest,
        )

    def test_memo_roundtrip_is_exact_authority_inert_and_leaf_bound(self) -> None:
        memo = self._memo(None)
        self.assertEqual(ExactSpiderExplorationMemo.from_bytes(memo.to_bytes()), memo)
        memo.require_for(self.exploration_request, self.workflow)
        value = memo.to_dict()
        self.assertEqual(value["authority_effect"], "none")
        self.assertFalse(value["closure_created"])
        self.assertFalse(value["authoritative_status_created"])
        self.assertFalse(value["universal_claim_created"])
        self.assertIsNone(value["near_labeling_hint_payload_digest"])
        with self.assertRaises(ValueError):
            replace(memo, instance_payload_digest=_digest("cross-spliced instance")).require_for(
                self.exploration_request,
                self.workflow,
            )
        forged = memo.to_dict()
        forged["unknown"] = False
        with self.assertRaises(ValueError):
            ExactSpiderExplorationMemo.from_bytes(canonical_json_bytes(forged))

    def test_same_stage_refinement_prompt_binds_and_requires_causal_inputs(self) -> None:
        instruction = self.refinement_action.envelope.instruction
        self.assertIn("This is a causal refinement pass", instruction)
        self.assertIn("materially consume", instruction)
        self.assertIn("prior exploration memo", instruction)
        self.assertIn("typed bounded-DFS progress", instruction)
        self.assertIn("missing and repeated differences", instruction)
        self.assertIn("do not merely re-emit the prior hint", instruction)
        self.assertIn("does not contain a serialized visited prefix", instruction)
        self.assertIn("early route key differs from the prior key", instruction)
        self.assertIn(
            "(normalized hub label, normalized label on the first vertex of arm 0)",
            instruction,
        )
        self.assertIn(
            "legacy key is (0, "
            f"{self.package.manifest.instances[0].edge_count})",
            instruction,
        )
        self.assertIn("change only to later vertex labels", instruction)
        self.assertNotIn("exhausted search prefix", instruction)
        self.assertNotIn("recorded frontier", instruction)
        for payload in self.refinement_payloads:
            self.assertIn(sha256_digest(payload), instruction)

        accepted = self._execute(
            self.refinement_action,
            self._result(self.refinement_action),
        )
        assert accepted.check_result is not None
        self.assertEqual(
            accepted.check_result.verdict,
            ResearchCheckVerdict.VALID_CANDIDATE,
        )
        self.assertIn(
            "exact-spider-codex-exploration-memo-only",
            accepted.check_result.reason_codes,
        )

    def test_refinement_prompt_route_rule_matches_one_node_limit(self) -> None:
        manifest = self.package.manifest
        instance = manifest.instances[0]
        workflow = ExactSpiderBatchWorkflow.from_manifest(
            manifest,
            dfs_node_limit=1,
            coordinator_derivation_identity_digest=_digest(
                "synthetic exact-spider coordinator 1"
            ),
        )
        request = ExactSpiderBatchStageRequest(
            stage=STAGE_LIVE_EXPLORATION,
            scope=LEAF_SCOPES[0],
            subject_claim_digest=_digest("synthetic leaf claim 0"),
            subject_payload_digest=instance.payload_digest,
            manifest_payload_digest=manifest.payload_digest,
            workflow_payload_digest=workflow.payload_digest,
            ordered_input_digests=(
                manifest.payload_digest,
                workflow.payload_digest,
                instance.payload_digest,
                *sorted(
                    (
                        _digest("synthetic prior memo 1"),
                        _digest("synthetic DFS progress 1"),
                    )
                ),
            ),
        )
        action = build_exact_spider_codex_stage_action(
            adapter_id=ADAPTER_ID,
            frontier_digest=FRONTIER_DIGEST,
            request=request,
            model=MODEL,
            boundary_manifest_digest=BOUNDARY_DIGEST,
            boundary_profile=BOUNDARY_PROFILE,
            frozen_package=self.package,
            workflow=workflow,
            max_wall_time_ms=20_000,
            max_tool_calls=32,
            max_network_requests=16,
        )
        self.assertIn(
            "the key is then the normalized hub label",
            action.envelope.instruction,
        )

    def test_memo_only_and_dual_checked_candidate_are_valid(self) -> None:
        memo_only = self._execute(
            self.exploration_action,
            self._result(self.exploration_action),
        )
        self.assertIsNotNone(memo_only.check_result)
        assert memo_only.check_result is not None
        self.assertEqual(
            memo_only.check_result.verdict,
            ResearchCheckVerdict.VALID_CANDIDATE,
        )
        self.assertIn(
            "exact-spider-codex-exploration-memo-only",
            memo_only.check_result.reason_codes,
        )

        candidate_payload = self._valid_candidate().to_bytes()
        accepted = self._execute(
            self.exploration_action,
            self._result(
                self.exploration_action,
                candidate_payload=candidate_payload,
            ),
        )
        self.assertIsNotNone(accepted.check_result)
        assert accepted.check_result is not None
        self.assertEqual(
            accepted.check_result.verdict,
            ResearchCheckVerdict.VALID_CANDIDATE,
        )
        self.assertIn(
            "exact-spider-codex-candidate-dual-checked",
            accepted.check_result.reason_codes,
        )

    def test_checked_near_labeling_hint_is_bound_but_never_a_certificate(self) -> None:
        hint_payload = self._near_labeling_hint().to_bytes()
        accepted = self._execute(
            self.exploration_action,
            self._result(
                self.exploration_action,
                hint_payload=hint_payload,
            ),
        )
        assert accepted.check_result is not None
        self.assertEqual(
            accepted.check_result.verdict,
            ResearchCheckVerdict.VALID_CANDIDATE,
        )
        self.assertIn(
            "exact-spider-codex-exploration-memo-with-near-labeling-hint",
            accepted.check_result.reason_codes,
        )
        self.assertNotIn(
            "exact-spider-codex-candidate-dual-checked",
            accepted.check_result.reason_codes,
        )

        cross_bound = replace(
            self._near_labeling_hint(),
            request_payload_digest=_digest("another live exploration request"),
        ).to_bytes()
        rejected_softly = self._execute(
            self.exploration_action,
            self._result(
                self.exploration_action,
                hint_payload=cross_bound,
            ),
        )
        assert rejected_softly.check_result is not None
        self.assertEqual(
            rejected_softly.check_result.verdict,
            ResearchCheckVerdict.INCONCLUSIVE,
        )
        self.assertIn(
            "exact-spider-codex-near-labeling-hint-inconclusive",
            rejected_softly.check_result.reason_codes,
        )

    def test_hint_digest_mismatch_and_candidate_hint_combination_are_inconclusive(
        self,
    ) -> None:
        hint_payload = self._near_labeling_hint().to_bytes()
        unbound_memo = self._memo(None).to_bytes()
        mismatch = self._execute(
            self.exploration_action,
            self._result(
                self.exploration_action,
                hint_payload=hint_payload,
                memo_payload=unbound_memo,
            ),
        )
        assert mismatch.check_result is not None
        self.assertEqual(
            mismatch.check_result.verdict,
            ResearchCheckVerdict.INCONCLUSIVE,
        )

        candidate_payload = self._valid_candidate().to_bytes()
        both = self._execute(
            self.exploration_action,
            self._result(
                self.exploration_action,
                candidate_payload=candidate_payload,
                hint_payload=hint_payload,
            ),
        )
        assert both.check_result is not None
        self.assertEqual(
            both.check_result.verdict,
            ResearchCheckVerdict.INCONCLUSIVE,
        )
        self.assertIn(
            "exact-spider-codex-live-output-combination-inconclusive",
            both.check_result.reason_codes,
        )

    def test_malformed_or_false_candidate_and_model_failure_are_inconclusive(self) -> None:
        malformed = self._execute(
            self.exploration_action,
            self._result(
                self.exploration_action,
                candidate_payload=b"not canonical certificate JSON",
            ),
        )
        self.assertIsNotNone(malformed.check_result)
        assert malformed.check_result is not None
        self.assertEqual(
            malformed.check_result.verdict,
            ResearchCheckVerdict.INCONCLUSIVE,
        )
        self.assertIn(
            "exact-spider-codex-candidate-inconclusive",
            malformed.check_result.reason_codes,
        )

        valid = self._valid_candidate()
        false_candidate = replace(
            valid,
            vertex_labels=(0,) * len(valid.vertex_labels),
        ).to_bytes()
        rejected_softly = self._execute(
            self.exploration_action,
            self._result(
                self.exploration_action,
                candidate_payload=false_candidate,
            ),
        )
        assert rejected_softly.check_result is not None
        self.assertEqual(
            rejected_softly.check_result.verdict,
            ResearchCheckVerdict.INCONCLUSIVE,
        )

        failed = self._execute(
            self.exploration_action,
            self._result(self.exploration_action, status="process_failed"),
        )
        assert failed.check_result is not None
        self.assertEqual(
            failed.check_result.verdict,
            ResearchCheckVerdict.INCONCLUSIVE,
        )
        self.assertIn(
            "exact-spider-codex-run-failed-inconclusive",
            failed.check_result.reason_codes,
        )

    def test_provenance_contract_tamper_is_invalid_not_a_soft_model_failure(self) -> None:
        candidate_payload = self._valid_candidate().to_bytes()
        tampered = self._execute(
            self.exploration_action,
            self._result(
                self.exploration_action,
                candidate_payload=candidate_payload,
                changed_role="forged_role",
            ),
        )
        assert tampered.check_result is not None
        self.assertEqual(
            tampered.check_result.verdict,
            ResearchCheckVerdict.INVALID_CANDIDATE,
        )
        self.assertIn(
            "exact-spider-codex-stage-boundary-invalid",
            tampered.check_result.reason_codes,
        )

    def test_clear_and_blocked_skeptic_reports_are_bound_and_malformed_is_soft(self) -> None:
        for disposition, issues, reason in (
            (
                SKEPTIC_DISPOSITION_CLEAR,
                (),
                "exact-spider-codex-skeptic-clear",
            ),
            (
                SKEPTIC_DISPOSITION_BLOCKED,
                ("Synthetic unresolved cross-check.",),
                "exact-spider-codex-skeptic-blocked",
            ),
        ):
            with self.subTest(disposition=disposition):
                report = ExactSpiderSkepticReport.for_request(
                    self.skeptic_request,
                    disposition=disposition,
                    blocking_issues=issues,
                    body="Synthetic exact batch skeptical analysis.",
                )
                attempt = self._execute(
                    self.skeptic_action,
                    self._result(
                        self.skeptic_action,
                        report_payload=report.to_bytes(),
                    ),
                )
                assert attempt.check_result is not None
                self.assertEqual(
                    attempt.check_result.verdict,
                    ResearchCheckVerdict.VALID_CANDIDATE,
                )
                self.assertIn(reason, attempt.check_result.reason_codes)

        malformed = self._execute(
            self.skeptic_action,
            self._result(self.skeptic_action, report_payload=b"{}"),
        )
        assert malformed.check_result is not None
        self.assertEqual(
            malformed.check_result.verdict,
            ResearchCheckVerdict.INCONCLUSIVE,
        )

    def test_live_factory_reuses_inspected_internet_enabled_boundary_without_run(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(strict=True)
            bin_root = root / "bin"
            scratch = root / "scratch"
            codex_home = root / "codex-home"
            store = FilesystemContentAddressedStore(root / "store")
            bin_root.mkdir()
            scratch.mkdir()
            codex_home.mkdir(mode=0o700)
            codex_home.chmod(0o700)
            executables = []
            for name in ("codex", "bwrap", "rg"):
                path = bin_root / name
                path.write_bytes(b"#!/bin/sh\nexit 0\n")
                path.chmod(0o755)
                executables.append(path)
            auth = codex_home / "auth.json"
            auth.write_bytes(b'{"synthetic":"credential-not-retained"}\n')
            auth.chmod(0o600)
            config = SpiderLiveCodexBoundaryConfig(
                model=MODEL,
                codex_executable=executables[0],
                bubblewrap_executable=executables[1],
                ripgrep_executable=executables[2],
                read_only_runtime_roots=(bin_root,),
                codex_home=codex_home,
                scratch_root=scratch,
            )
            worker_config = config.worker_config_for_role("constructor")
            self.assertEqual(worker_config.native_tool_threads, 4)
            self.assertEqual(dict(worker_config.effective_config)[
                "shell_environment_policy.set.OMP_NUM_THREADS"], '"4"')
            manifest = config.manifest()
            action = self._action(
                self.exploration_request,
                boundary_digest=manifest.payload_digest,
                boundary_profile=manifest.boundary_profile,
            )
            for digest, payload in self._resolved(action).items():
                store.put(payload, expected_id=digest)
            factory = ExactSpiderLiveCodexExecutorFactory(
                config,
                expected_boundary_profile=manifest.boundary_profile,
                frozen_package=self.package,
                workflow=self.workflow,
            )
            executor = factory(action, store)
            self.assertIsInstance(executor, CodexCliResearchExecutor)
            self.assertTrue(store.contains(manifest.payload_digest))


if __name__ == "__main__":
    unittest.main()
