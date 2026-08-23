from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import sha256_digest
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.components import (
    InProcessResearchExecutor,
    ResearchComponentRegistry,
)
from proofgraph_research.models import (
    ProposedResearchAction,
    ResearchCheckVerdict,
)

from proofgraph_cubic3dc.instances import (
    FROZEN_MANIFEST,
    graph_for_house_of_graphs_id,
)
from proofgraph_cubic3dc.models import EXACT_HOG_IDS
from proofgraph_cubic3dc.search import find_three_decomposition
import proofgraph_cubic3dc_research.executor as cubic3dc_executor
import proofgraph_cubic3dc_research.lean as cubic3dc_lean
from proofgraph_cubic3dc_research.components import (
    FIND_FALLBACK_ACTION_KIND,
    PROMOTE_ACTION_KIND,
    Cubic3DCCertificateFallbackChecker,
    Cubic3DCCertificateFallbackWorker,
    Cubic3DCCertificatePromotionChecker,
    Cubic3DCCertificatePromotionWorker,
    build_certificate_fallback_action,
    build_certificate_promotion_action,
)
from proofgraph_cubic3dc_research.executor import (
    Cubic3DCExecutionError,
    Cubic3DCHeterogeneousAttemptExecutor,
)
from proofgraph_cubic3dc_research.experiment import CUBIC3DC_ADAPTER_ID
from proofgraph_cubic3dc_research.lean import (
    CUBIC3DC_LEAF_GOAL_KIND,
    CUBIC3DC_LEAN_COMMAND,
    Cubic3DCLeanGoal,
    leaf_module_name,
    leaf_source_path,
    leaf_theorem_name,
)
from proofgraph_cubic3dc_research.lean_components import (
    LEAN_LEAF_ACTION_KIND,
    build_cubic3dc_lean_action,
)
from proofgraph_cubic3dc_research.problem import (
    default_cubic3dc_problem_package,
    load_cubic3dc_problem_package,
)
from proofgraph_cubic3dc_research.wire import (
    STAGE_EXPLORATION,
    Cubic3DCStageMemo,
    Cubic3DCStageRequest,
    scope_for_hog_id,
)


class _UnexpectedCodexFactory:
    def __call__(self, action, store):
        raise AssertionError("static discovery must not enter Codex")


class Cubic3DCResearchExecutorTests(unittest.TestCase):
    def test_fresh_package_lean_route_reconstructs_only_with_its_package(self) -> None:
        package = load_cubic3dc_problem_package(
            Path(__file__).resolve().parents[1],
            "problems/hoffmann_ostenhof_3dc_exact44_batch3",
        )
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-cubic-fresh-lean-route-"
        ) as tmp:
            store = FilesystemContentAddressedStore(Path(tmp) / "cas")
            candidate_digest = store.put(b"fresh package candidate source")
            certificate_digest = store.put(b"fresh package certificate")
            archive_digest = store.put(b"fresh package source archive")
            base_digest = store.put(b"fresh package base project")
            house_of_graphs_id = package.house_of_graphs_ids[0]
            goal = Cubic3DCLeanGoal(
                goal_kind=CUBIC3DC_LEAF_GOAL_KIND,
                house_of_graphs_id=house_of_graphs_id,
                task_claim_digest=sha256_digest(b"fresh package task claim"),
                module_name=leaf_module_name(house_of_graphs_id, package),
                theorem_name=leaf_theorem_name(house_of_graphs_id, package),
                expected_rendered_type=cubic3dc_lean._leaf_expected_type(
                    house_of_graphs_id, package
                ),
                source_path=leaf_source_path(house_of_graphs_id, package),
                candidate_source_payload_digest=candidate_digest,
                certificate_payload_digest=certificate_digest,
                source_archive_payload_digest=archive_digest,
                base_project_payload_digest=base_digest,
                toolchain_digest=(
                    cubic3dc_lean._sealed.resolved_lean_toolchain_digest(
                        CUBIC3DC_LEAN_COMMAND
                    )
                ),
                problem_package_identity_digest=package.package_identity_digest,
            )
            action = build_cubic3dc_lean_action(
                adapter_id=CUBIC3DC_ADAPTER_ID,
                frontier_digest=sha256_digest(b"fresh package frontier"),
                goal=goal,
                problem_package=package,
            )
            for blob in action.new_input_blobs:
                store.put(blob.payload)
            resolved = {
                digest: store.get(digest)
                for digest in {
                    action.envelope.target_digest,
                    *action.envelope.context_digests,
                }
            }
            in_process = InProcessResearchExecutor(
                ResearchComponentRegistry(workers={}, checkers={})
            )
            static_routes = {
                sha256_digest(b"unused static worker"): sha256_digest(
                    b"unused static checker"
                )
            }
            configured = Cubic3DCHeterogeneousAttemptExecutor(
                store=store,
                in_process_executor=in_process,
                static_routes=static_routes,
                codex_executor_factory=_UnexpectedCodexFactory(),
                problem_package=package,
            )
            sentinel = object()
            with mock.patch.object(
                cubic3dc_executor, "_checked", return_value=sentinel
            ) as checked:
                self.assertIs(configured.execute(action, resolved), sentinel)
            checked.assert_called_once_with(action, in_process, resolved)

            batch2_executor = Cubic3DCHeterogeneousAttemptExecutor(
                store=store,
                in_process_executor=in_process,
                static_routes=static_routes,
                codex_executor_factory=_UnexpectedCodexFactory(),
                problem_package=default_cubic3dc_problem_package(),
            )
            with self.assertRaisesRegex(
                Cubic3DCExecutionError, "Lean action cannot be reconstructed"
            ):
                batch2_executor.execute(action, resolved)

    def test_static_promotion_uses_registered_byte_identical_route(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-cubic-executor-") as tmp:
            store = FilesystemContentAddressedStore(Path(tmp) / "cas")
            house_of_graphs_id = EXACT_HOG_IDS[0]
            graph = graph_for_house_of_graphs_id(house_of_graphs_id)
            store.put(FROZEN_MANIFEST.to_bytes())
            store.put(graph.to_bytes())
            claim_digest = sha256_digest(b"claim")
            exploration_request = Cubic3DCStageRequest(
                stage=STAGE_EXPLORATION,
                scope=scope_for_hog_id(house_of_graphs_id),
                subject_claim_digest=claim_digest,
                ordered_input_digests=(
                    FROZEN_MANIFEST.payload_digest,
                    graph.payload_digest,
                ),
            )
            candidate = find_three_decomposition(graph)
            if candidate is None:
                raise AssertionError("fixture finder returned no candidate")
            candidate_digest = store.put(candidate.to_bytes())
            memo_digest = store.put(
                Cubic3DCStageMemo.for_request(
                    exploration_request,
                    body="bound exploration memo",
                    candidate_certificate_payload_digest=candidate_digest,
                ).to_bytes()
            )
            action = build_certificate_promotion_action(
                adapter_id=CUBIC3DC_ADAPTER_ID,
                frontier_digest=sha256_digest(b"frontier"),
                house_of_graphs_id=house_of_graphs_id,
                subject_claim_digest=claim_digest,
                exploration_memo_digest=memo_digest,
                candidate_certificate_payload_digest=candidate_digest,
            )
            for blob in action.new_input_blobs:
                store.put(blob.payload)

            worker = Cubic3DCCertificatePromotionWorker(store)
            checker = Cubic3DCCertificatePromotionChecker()
            registry = ResearchComponentRegistry(
                workers={worker.worker_identity_digest: worker},
                checkers={checker.checker_identity_digest: checker},
            )
            executor = Cubic3DCHeterogeneousAttemptExecutor(
                store=store,
                in_process_executor=InProcessResearchExecutor(registry),
                static_routes={
                    worker.worker_identity_digest: checker.checker_identity_digest
                },
                codex_executor_factory=_UnexpectedCodexFactory(),
                problem_package=default_cubic3dc_problem_package(),
            )
            resolved = {
                digest: store.get(digest)
                for digest in {
                    action.envelope.target_digest,
                    *action.envelope.context_digests,
                }
            }
            attempt = executor.execute(action, resolved)
            self.assertIsNotNone(attempt.check_result)
            assert attempt.check_result is not None
            self.assertIs(
                attempt.check_result.verdict,
                ResearchCheckVerdict.VALID_CANDIDATE,
            )
            self.assertEqual(action.binding.action_kind, PROMOTE_ACTION_KIND)
            assert attempt.submission is not None
            self.assertEqual(
                attempt.submission.outputs[0].payload,
                candidate.to_bytes(),
            )

    def test_static_finder_runs_only_on_explicit_fallback_route(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-cubic-fallback-") as tmp:
            store = FilesystemContentAddressedStore(Path(tmp) / "cas")
            house_of_graphs_id = EXACT_HOG_IDS[0]
            graph = graph_for_house_of_graphs_id(house_of_graphs_id)
            store.put(FROZEN_MANIFEST.to_bytes())
            store.put(graph.to_bytes())
            claim_digest = sha256_digest(b"fallback claim")
            exploration_request = Cubic3DCStageRequest(
                stage=STAGE_EXPLORATION,
                scope=scope_for_hog_id(house_of_graphs_id),
                subject_claim_digest=claim_digest,
                ordered_input_digests=(
                    FROZEN_MANIFEST.payload_digest,
                    graph.payload_digest,
                ),
            )
            memo_digest = store.put(
                Cubic3DCStageMemo.for_request(
                    exploration_request,
                    body="explicit no-candidate exploration fallback",
                ).to_bytes()
            )
            finder_identity = sha256_digest(b"focused fallback finder")
            action = build_certificate_fallback_action(
                adapter_id=CUBIC3DC_ADAPTER_ID,
                frontier_digest=sha256_digest(b"fallback frontier"),
                house_of_graphs_id=house_of_graphs_id,
                subject_claim_digest=claim_digest,
                exploration_memo_digest=memo_digest,
                finder_identity_digest=finder_identity,
            )
            for blob in action.new_input_blobs:
                store.put(blob.payload)
            calls: list[int] = []

            def finder(selected):  # type: ignore[no-untyped-def]
                calls.append(house_of_graphs_id)
                return find_three_decomposition(selected)

            worker = Cubic3DCCertificateFallbackWorker(
                store, finder, finder_identity
            )
            checker = Cubic3DCCertificateFallbackChecker(finder_identity)
            registry = ResearchComponentRegistry(
                workers={worker.worker_identity_digest: worker},
                checkers={checker.checker_identity_digest: checker},
            )
            executor = Cubic3DCHeterogeneousAttemptExecutor(
                store=store,
                in_process_executor=InProcessResearchExecutor(registry),
                static_routes={
                    worker.worker_identity_digest: checker.checker_identity_digest
                },
                codex_executor_factory=_UnexpectedCodexFactory(),
                problem_package=default_cubic3dc_problem_package(),
            )
            resolved = {
                digest: store.get(digest)
                for digest in {
                    action.envelope.target_digest,
                    *action.envelope.context_digests,
                }
            }
            attempt = executor.execute(action, resolved)
            self.assertEqual(
                calls,
                [house_of_graphs_id],
                msg=repr(attempt.telemetry),
            )
            self.assertEqual(action.binding.action_kind, FIND_FALLBACK_ACTION_KIND)
            assert attempt.check_result is not None
            self.assertIs(
                attempt.check_result.verdict,
                ResearchCheckVerdict.VALID_CANDIDATE,
            )

    def test_fake_lean_label_cannot_bypass_exact_goal_reconstruction(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-cubic-route-") as tmp:
            store = FilesystemContentAddressedStore(Path(tmp) / "cas")
            house_of_graphs_id = EXACT_HOG_IDS[0]
            graph = graph_for_house_of_graphs_id(house_of_graphs_id)
            store.put(FROZEN_MANIFEST.to_bytes())
            store.put(graph.to_bytes())
            claim_digest = sha256_digest(b"claim")
            exploration_request = Cubic3DCStageRequest(
                stage=STAGE_EXPLORATION,
                scope=scope_for_hog_id(house_of_graphs_id),
                subject_claim_digest=claim_digest,
                ordered_input_digests=(
                    FROZEN_MANIFEST.payload_digest,
                    graph.payload_digest,
                ),
            )
            candidate = find_three_decomposition(graph)
            if candidate is None:
                raise AssertionError("fixture finder returned no candidate")
            candidate_digest = store.put(candidate.to_bytes())
            memo_digest = store.put(
                Cubic3DCStageMemo.for_request(
                    exploration_request,
                    body="bound exploration memo",
                    candidate_certificate_payload_digest=candidate_digest,
                ).to_bytes()
            )
            action = build_certificate_promotion_action(
                adapter_id=CUBIC3DC_ADAPTER_ID,
                frontier_digest=sha256_digest(b"frontier"),
                house_of_graphs_id=house_of_graphs_id,
                subject_claim_digest=claim_digest,
                exploration_memo_digest=memo_digest,
                candidate_certificate_payload_digest=candidate_digest,
            )
            for blob in action.new_input_blobs:
                store.put(blob.payload)
            worker = Cubic3DCCertificatePromotionWorker(store)
            checker = Cubic3DCCertificatePromotionChecker()
            in_process = InProcessResearchExecutor(
                ResearchComponentRegistry(
                    workers={worker.worker_identity_digest: worker},
                    checkers={checker.checker_identity_digest: checker},
                )
            )
            executor = Cubic3DCHeterogeneousAttemptExecutor(
                store=store,
                in_process_executor=in_process,
                static_routes={
                    sha256_digest(b"another static worker"): sha256_digest(
                        b"another static checker"
                    )
                },
                codex_executor_factory=_UnexpectedCodexFactory(),
                problem_package=default_cubic3dc_problem_package(),
            )
            changed_binding = replace(
                action.binding,
                action_digest="",
                action_kind=LEAN_LEAF_ACTION_KIND,
            ).with_digest()
            changed = ProposedResearchAction(
                changed_binding,
                action.envelope,
                action.new_input_blobs,
            )
            resolved = {
                digest: store.get(digest)
                for digest in {
                    changed.envelope.target_digest,
                    *changed.envelope.context_digests,
                }
            }
            with self.assertRaisesRegex(
                Cubic3DCExecutionError, "Lean action cannot be reconstructed"
            ):
                executor.execute(changed, resolved)


if __name__ == "__main__":
    unittest.main()
