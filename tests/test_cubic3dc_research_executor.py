from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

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
from proofgraph_cubic3dc_research.components import (
    DISCOVER_ACTION_KIND,
    Cubic3DCCertificateDiscoveryChecker,
    Cubic3DCCertificateDiscoveryWorker,
    build_certificate_discovery_action,
)
from proofgraph_cubic3dc_research.executor import (
    Cubic3DCExecutionError,
    Cubic3DCHeterogeneousAttemptExecutor,
)
from proofgraph_cubic3dc_research.lean_components import LEAN_LEAF_ACTION_KIND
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
    def test_static_discovery_uses_registered_dual_checked_route(self) -> None:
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
            memo_digest = store.put(
                Cubic3DCStageMemo.for_request(
                    exploration_request, body="bound exploration memo"
                ).to_bytes()
            )
            finder_identity = sha256_digest(b"focused finder implementation")
            action = build_certificate_discovery_action(
                adapter_id="proofgraph.cubic3dc.research.exact-hog-30.v1",
                frontier_digest=sha256_digest(b"frontier"),
                house_of_graphs_id=house_of_graphs_id,
                subject_claim_digest=claim_digest,
                exploration_memo_digest=memo_digest,
                finder_identity_digest=finder_identity,
            )
            for blob in action.new_input_blobs:
                store.put(blob.payload)

            worker = Cubic3DCCertificateDiscoveryWorker(
                store,
                find_three_decomposition,
                finder_identity,
            )
            checker = Cubic3DCCertificateDiscoveryChecker(finder_identity)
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
            self.assertEqual(action.binding.action_kind, DISCOVER_ACTION_KIND)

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
            memo_digest = store.put(
                Cubic3DCStageMemo.for_request(
                    exploration_request, body="bound exploration memo"
                ).to_bytes()
            )
            finder_identity = sha256_digest(b"focused finder implementation")
            action = build_certificate_discovery_action(
                adapter_id="proofgraph.cubic3dc.research.exact-hog-30.v1",
                frontier_digest=sha256_digest(b"frontier"),
                house_of_graphs_id=house_of_graphs_id,
                subject_claim_digest=claim_digest,
                exploration_memo_digest=memo_digest,
                finder_identity_digest=finder_identity,
            )
            for blob in action.new_input_blobs:
                store.put(blob.payload)
            worker = Cubic3DCCertificateDiscoveryWorker(
                store, find_three_decomposition, finder_identity
            )
            checker = Cubic3DCCertificateDiscoveryChecker(finder_identity)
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
