from __future__ import annotations

from dataclasses import replace
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph_research.adaptive import AdaptiveNodeKind
from proofgraph_research.adaptive_codex import (
    AdaptiveCheckpointFile,
    AdaptiveCheckpointLimits,
    AdaptiveWorkspaceCheckpointManifest,
)
from proofgraph_research.adaptive_local import (
    AdaptiveLocalLaunchError,
    _parser,
    open_adaptive_local_runtime,
)
from proofgraph_research.adaptive_packet import (
    ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
    ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE,
    ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE,
    AdaptiveBlocker,
    AdaptivePacketStatus,
    AdaptiveResearchPacket,
)
from tests import test_research_adaptive_local as local_tests


class SingleStreamTests(unittest.TestCase):
    def setUp(self):
        local_tests.AdaptiveLocalLauncherTests.setUp(self)

    def config(self, **changes):
        base = local_tests.AdaptiveLocalLauncherTests.config(self, resume=False)
        return replace(base, **{
            "research_mode": "single-stream", "worker_count": 1,
            "max_concurrent_nodes": 1, "max_nodes": None, "max_depth": None,
            **changes,
        })

    def test_single_stream_rejects_parallelism_and_node_caps(self):
        self.assertEqual(self.config().exploration_budget.max_children_per_node, 1)
        self.assertEqual(_parser().parse_args([
            "--run-root", str(self.run_root), "--research-mode", "single-stream",
        ]).research_mode, "single-stream")
        for change in ({"worker_count": 2}, {"max_concurrent_nodes": 2},
                       {"max_nodes": 1}, {"max_depth": 4}):
            with self.subTest(change=change), self.assertRaisesRegex(
                AdaptiveLocalLaunchError, "single-stream requires",
            ):
                self.config(**change)

    def test_fixed_serial_continuations_ignore_branches_and_restore_checkpoint(self):
        builder = local_tests._FakeComponentBuilder(self.toolchain)
        runtime = open_adaptive_local_runtime(self.config(), builder)
        boundary = builder.boundaries[-1]
        original = boundary.run
        previous_blob = None
        instructions = []
        seen = []

        def run(envelope, inputs):
            nonlocal previous_blob
            if previous_blob is not None:
                self.assertIn(previous_blob, inputs.values())
            instructions.append(envelope.instruction)
            raw = original(envelope, inputs)
            packet = AdaptiveResearchPacket.from_bytes(raw.outputs[0][1])
            previous_blob = f"Cumulative source and notes after {len(seen) + 1}".encode()
            checkpoint = AdaptiveWorkspaceCheckpointManifest(
                source_node_digest=packet.node_digest,
                files=(AdaptiveCheckpointFile(
                    path="progress.md", payload_digest=sha256_digest(previous_blob),
                    size_bytes=len(previous_blob), executable=False,
                ),),
                limits=AdaptiveCheckpointLimits(
                    max_files=4, max_directories=4, max_file_bytes=1024,
                    max_total_bytes=4096,
                ), directory_count=0, total_size_bytes=len(previous_blob),
            )
            packet = replace(
                packet,
                # Root proposes DEEPEN: it must be ignored. The next session
                # reports exhausted with no proposals: it must still continue.
                status=AdaptivePacketStatus.EXHAUSTED if seen else packet.status,
                blockers=(AdaptiveBlocker(
                    code="unfinished", description="The root proof remains unresolved.",
                    related_input_digests=(packet.target_input_digest,),
                ),) if seen else (),
                workspace_checkpoint_output_digest=sha256_digest(checkpoint.to_bytes()),
            )
            outputs = (
                (ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, packet.to_bytes()),
                (ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE, checkpoint.to_bytes()),
                (ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE, previous_blob),
            )
            seen.append(packet.node_digest)
            if len(seen) == 3:
                runtime.request_stop()
            return replace(raw, outputs=outputs, telemetry=replace(
                raw.telemetry, output_files=len(outputs),
                output_bytes=sum(len(payload) for _, payload in outputs),
            ))

        boundary.run = run
        result = runtime.run(install_signal_handlers=False)
        self.assertEqual(result.status, "interrupted")
        self.assertEqual(len(seen), 3)
        for instruction in instructions:
            self.assertIn("non-branching single-stream baseline", instruction)
            self.assertNotIn("no successor can execute", instruction)
            self.assertIn("live internet research", instruction)
        reopened = open_adaptive_local_runtime(self.config(resume=True), builder)
        try:
            state = reopened.adaptive_journal.resume(reopened.manifest.exploration_digest)
            nodes = state.materialized_nodes
            self.assertEqual([node.kind for node in nodes[:3]], [
                AdaptiveNodeKind.ROOT,
                AdaptiveNodeKind.CONTINUE_RESEARCH,
                AdaptiveNodeKind.CONTINUE_RESEARCH,
            ])
            for predecessor, node in zip(nodes, nodes[1:]):
                self.assertEqual(node.parent_node_digests, (predecessor.node_digest,))
                self.assertEqual(node.dependency_node_digests, ())
            self.assertEqual(state.node_terminals[1].disposition.value, "exhausted")
            self.assertEqual(reopened.manifest.deadline_unix_ms, runtime.manifest.deadline_unix_ms)
        finally:
            reopened.close()

    def test_mode_is_resume_bound_and_original_expired_deadline_is_not_extended(self):
        builder = local_tests._FakeComponentBuilder(self.toolchain)
        initial = open_adaptive_local_runtime(self.config(run_wall_time_ms=1), builder)
        first = initial.run(install_signal_handlers=False)
        self.assertEqual(first.status, "budget_exhausted")
        with self.assertRaisesRegex(AdaptiveLocalLaunchError, "resume configuration differs"):
            open_adaptive_local_runtime(self.config(resume=True, research_mode="adaptive"), builder)
        resumed = open_adaptive_local_runtime(self.config(
            resume=True, run_wall_time_ms=6 * 60 * 60 * 1000,
        ), builder)
        self.assertEqual(resumed.manifest.deadline_unix_ms, initial.manifest.deadline_unix_ms)
        result = resumed.run(install_signal_handlers=False)
        self.assertEqual(result.status, "budget_exhausted")
        self.assertFalse(any(boundary.executed for boundary in builder.boundaries))

    def test_broken_packet_is_not_laundered_into_continuation(self):
        builder = local_tests._FakeComponentBuilder(self.toolchain, worker_failure=True)
        result = open_adaptive_local_runtime(self.config(), builder).run(
            install_signal_handlers=False,
        )
        self.assertEqual(result.status, "failed")
        self.assertEqual(result.materialized_nodes, 1)

    def test_timeout_renews_once_without_laundering_failure(self):
        for mode in ("single-stream", "adaptive"):
            with self.subTest(mode=mode):
                builder = local_tests._FakeComponentBuilder(self.toolchain, worker_failure=True)
                runtime = open_adaptive_local_runtime(self.config(
                    run_root=self.root / ("timeout-" + mode), research_mode=mode), builder)
                boundary = builder.boundaries[-1]
                original = boundary.run

                def run(envelope, inputs):
                    raw = original(envelope, inputs)
                    return replace(raw, telemetry=replace(raw.telemetry,
                        status="timed_out", timed_out=True, diagnostic="hard-wall-timeout"))

                boundary.run = run
                result = runtime.run(install_signal_handlers=False)
                self.assertEqual(result.status, "failed")
                self.assertEqual(result.materialized_nodes, 2)
                self.assertEqual(result.terminal_nodes, 2)
                self.assertEqual(len(boundary.executed), 2)

    def test_renewal_restores_checked_predecessor_not_failed_scratch(self):
        builder = local_tests._FakeComponentBuilder(self.toolchain)
        runtime = open_adaptive_local_runtime(self.config(), builder)
        boundary = builder.boundaries[-1]
        original = boundary.run
        blob = b"Checked predecessor's cumulative research notes"
        calls = []

        def run(envelope, inputs):
            boundary.worker_failure = len(calls) == 1
            raw = original(envelope, inputs)
            calls.append(raw)
            if len(calls) == 2:
                return replace(raw, telemetry=replace(raw.telemetry,
                    status="timed_out", timed_out=True, diagnostic="hard-wall-timeout"))
            if len(calls) == 3:
                self.assertIn(blob, inputs.values())
                runtime.request_stop()
                return raw
            packet = AdaptiveResearchPacket.from_bytes(raw.outputs[0][1])
            checkpoint = AdaptiveWorkspaceCheckpointManifest(
                source_node_digest=packet.node_digest,
                files=(AdaptiveCheckpointFile(path="progress.md", payload_digest=sha256_digest(blob),
                    size_bytes=len(blob), executable=False),),
                limits=AdaptiveCheckpointLimits(max_files=4, max_directories=4,
                    max_file_bytes=1024, max_total_bytes=4096),
                directory_count=0, total_size_bytes=len(blob))
            packet = replace(packet, workspace_checkpoint_output_digest=sha256_digest(checkpoint.to_bytes()))
            outputs = ((ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, packet.to_bytes()),
                       (ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE, checkpoint.to_bytes()),
                       (ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE, blob))
            return replace(raw, outputs=outputs, telemetry=replace(raw.telemetry,
                output_files=len(outputs), output_bytes=sum(len(payload) for _, payload in outputs)))

        boundary.run = run
        result = runtime.run(install_signal_handlers=False)
        # The successful renewal does not erase the preceding operational
        # failure from the campaign's non-synthesis exit status.
        self.assertEqual(result.status, "failed")
        self.assertEqual(runtime._worker_errors, [])
        self.assertEqual(len(calls), 3)
        reopened = open_adaptive_local_runtime(self.config(resume=True), builder)
        try:
            state = reopened.adaptive_journal.resume(reopened.manifest.exploration_digest)
            self.assertEqual([t.disposition.value for t in state.node_terminals], ["progress", "failed", "progress"])
            self.assertIsNone(state.node_terminals[1].checked_packet_digest)
            self.assertEqual(reopened.manifest.deadline_unix_ms, runtime.manifest.deadline_unix_ms)
        finally:
            reopened.close()


if __name__ == "__main__":
    unittest.main()
