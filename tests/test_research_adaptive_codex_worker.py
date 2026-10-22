from __future__ import annotations

import json
from dataclasses import replace
import os
from pathlib import Path
import stat
import tempfile
import time
import unittest
from unittest.mock import patch
from collections.abc import Callable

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
from proofgraph_research.adaptive_codex import (
    AdaptiveCheckpointLimits,
    AdaptiveWorkspaceCheckpoint,
    AdaptiveWorkspaceCheckpointManifest,
)
from proofgraph_research.adaptive_codex_worker import (
    ADAPTIVE_ATTEMPT_WORKSPACE_BLOB_MEDIA_TYPE,
    ADAPTIVE_ATTEMPT_WORKSPACE_MANIFEST_MEDIA_TYPE,
    AdaptiveCodexWorkerBoundary,
)
from proofgraph_research.adaptive_packet import (
    ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
    ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE,
    ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE,
    AdaptiveExecutionBinding,
    AdaptivePacketStatus,
    AdaptiveProgressClaim,
    AdaptiveResearchPacket,
    AdaptiveResearchPacketChecker,
)
from proofgraph_research.codex_worker import (
    CODEX_COMMAND_TOOL,
    CODEX_MANIFEST_SCHEMA_VERSION,
    CODEX_MODEL_CAPACITY_ERROR_MESSAGE,
    CodexCliResearchWorker,
    CodexOutputRoleSpec,
    CodexWorkerConfig,
    _ProcessCapture,
)
from proofgraph_research.codex_executor import (
    CODEX_RUN_OBSERVATION_MEDIA_TYPE,
    CodexCliResearchExecutor,
)
from proofgraph_research.models import (
    ProposedResearchAction,
    ResearchActionBinding,
    ResearchCheckVerdict,
)
from proofgraph_research.worker_deadline import deadline_instruction, parse_deadline_instruction


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


WorkspaceWriter = Callable[[Path], None]


class _FakeAdaptiveCodexBoundary(AdaptiveCodexWorkerBoundary):
    """Exercise real materialization/capture with no Codex subprocess."""

    def __init__(
        self,
        worker: CodexCliResearchWorker,
        *,
        input_checkpoint: AdaptiveWorkspaceCheckpoint | None = None,
        checkpoint_limits: AdaptiveCheckpointLimits = AdaptiveCheckpointLimits(
            max_files=16,
            max_directories=32,
            max_file_bytes=1024 * 1024,
            max_total_bytes=2 * 1024 * 1024,
        ),
        workspace_writer: WorkspaceWriter | None = None,
        exit_code: int = 0,
    ) -> None:
        super().__init__(
            worker,
            input_checkpoint=input_checkpoint,
            checkpoint_limits=checkpoint_limits,
        )
        self.workspace_writer = workspace_writer
        self.exit_code = exit_code
        self.emitted_outputs: tuple[tuple[str, bytes], ...] = ()
        self.launch_count = 0
        self.observed_scratch: Path | None = None

    def _execute_process(
        self,
        argv: tuple[str, ...],
        *,
        scratch: Path,
        prompt: bytes,
        timeout_ms: int,
        progress: object,
    ) -> _ProcessCapture:
        del argv, prompt, timeout_ms, progress
        self.launch_count += 1
        self.observed_scratch = scratch
        if self.workspace_writer is not None:
            self.workspace_writer(scratch / "work")
        if self.exit_code:
            return _ProcessCapture(
                self.exit_code,
                b"",
                b"synthetic failure",
                7,
                False,
                (),
                "",
            )

        entries: list[dict[str, object]] = []
        for index, (media_type, payload) in enumerate(self.emitted_outputs):
            relative = f"result-{index:03d}.bin"
            (scratch / "outputs" / relative).write_bytes(payload)
            entries.append(
                {
                    "media_type": media_type,
                    "path": relative,
                    "role": "research_report",
                    "sha256": sha256_digest(payload),
                    "size_bytes": len(payload),
                }
            )
        request = json.loads(
            (scratch / "control" / "request.json").read_text(encoding="utf-8")
        )
        (scratch / "raw" / "last-message.json").write_bytes(
            canonical_json_bytes(
                {
                    "execution_metadata_digest": request[
                        "execution_metadata_digest"
                    ],
                    "outputs": entries,
                    "schema_version": CODEX_MANIFEST_SCHEMA_VERSION,
                    "status": "completed",
                    "summary": "synthetic adaptive result",
                }
            )
        )
        events = b"\n".join(
            (
                canonical_json_bytes(
                    {"thread_id": "synthetic-thread", "type": "thread.started"}
                ),
                canonical_json_bytes({"type": "turn.started"}),
                canonical_json_bytes(
                    {
                        "type": "turn.completed",
                        "usage": {
                            "cached_input_tokens": 2,
                            "input_tokens": 11,
                            "output_tokens": 7,
                            "reasoning_output_tokens": 3,
                        },
                    }
                ),
            )
        ) + b"\n"
        return _ProcessCapture(0, events, b"", 9, False, (), "")


class _RetryingAdaptiveCodexBoundary(AdaptiveCodexWorkerBoundary):
    """Exercise the production retry loop around deterministic attempts."""

    def __init__(
        self,
        worker: CodexCliResearchWorker,
        *,
        capacity_failures: int = 1,
        tamper_target: bool = False,
        failure_message: str = CODEX_MODEL_CAPACITY_ERROR_MESSAGE,
        retry_capacity_until_deadline: bool = False,
    ) -> None:
        super().__init__(worker, capacity_retry_delays_ms=(0, 0),
                         retry_capacity_until_deadline=retry_capacity_until_deadline)
        self.capacity_failures = capacity_failures
        self.tamper_target = tamper_target
        self.failure_message = failure_message
        self.emitted_outputs: tuple[tuple[str, bytes], ...] = ()
        self.launch_count = 0
        self.observed_scratch: list[Path] = []
        self.observed_prompts: list[bytes] = []
        self.observed_timeouts: list[int] = []

    def _execute_codex_attempt(
        self,
        argv: tuple[str, ...],
        *,
        scratch: Path,
        prompt: bytes,
        timeout_ms: int,
        progress: object,
    ) -> _ProcessCapture:
        del argv, progress
        self.launch_count += 1
        self.observed_scratch.append(scratch)
        self.observed_prompts.append(prompt)
        self.observed_timeouts.append(timeout_ms)
        if self.launch_count <= self.capacity_failures:
            (scratch / "work" / "partial.txt").write_bytes(
                f"progress from attempt {self.launch_count}".encode("ascii")
            )
            (scratch / "raw" / "last-message.json").write_bytes(
                b'{"stale":true}'
            )
            if self.tamper_target:
                target = scratch / "inputs" / "target.bin"
                target.chmod(0o600)
                target.write_bytes(b"tampered target")
            events = b"\n".join(
                (
                    canonical_json_bytes(
                        {
                            "thread_id": f"capacity-thread-{self.launch_count}",
                            "type": "thread.started",
                        }
                    ),
                    canonical_json_bytes({"type": "turn.started"}),
                    canonical_json_bytes(
                        {
                            "message": self.failure_message,
                            "type": "error",
                        }
                    ),
                    canonical_json_bytes(
                        {
                            "item": {
                                "id": "capacity-todo",
                                "type": "todo_list",
                            },
                            "type": "item.completed",
                        }
                    ),
                    canonical_json_bytes(
                        {
                            "error": {
                                "message": self.failure_message,
                            },
                            "type": "turn.failed",
                        }
                    ),
                )
            ) + b"\n"
            return _ProcessCapture(1, events, b"", 7, False, (), "")

        if not (scratch / "work" / "partial.txt").is_file():
            raise AssertionError("retry did not retain the node workspace")
        if (scratch / "raw" / "last-message.json").exists():
            raise AssertionError("retry retained a stale last message")
        entries: list[dict[str, object]] = []
        for index, (media_type, payload) in enumerate(self.emitted_outputs):
            relative = f"result-{index:03d}.bin"
            (scratch / "outputs" / relative).write_bytes(payload)
            entries.append(
                {
                    "media_type": media_type,
                    "path": relative,
                    "role": "research_report",
                    "sha256": sha256_digest(payload),
                    "size_bytes": len(payload),
                }
            )
        request = json.loads(
            (scratch / "control" / "request.json").read_text(encoding="utf-8")
        )
        (scratch / "raw" / "last-message.json").write_bytes(
            canonical_json_bytes(
                {
                    "execution_metadata_digest": request[
                        "execution_metadata_digest"
                    ],
                    "outputs": entries,
                    "schema_version": CODEX_MANIFEST_SCHEMA_VERSION,
                    "status": "completed",
                    "summary": "synthetic capacity retry result",
                }
            )
        )
        events = b"\n".join(
            (
                canonical_json_bytes(
                    {"thread_id": "retry-thread", "type": "thread.started"}
                ),
                canonical_json_bytes({"type": "turn.started"}),
                canonical_json_bytes(
                    {
                        "type": "turn.completed",
                        "usage": {
                            "cached_input_tokens": 2,
                            "input_tokens": 11,
                            "output_tokens": 7,
                            "reasoning_output_tokens": 3,
                        },
                    }
                ),
            )
        ) + b"\n"
        return _ProcessCapture(0, events, b"", 9, False, (), "")


class _FinalizingAdaptiveCodexBoundary(AdaptiveCodexWorkerBoundary):
    """Only replace subprocess execution; exercise the real finalization path."""

    def __init__(self, worker, *, output_provider=None, fail_finalizer=False,
                 tamper_input=False, first_limits=(), first_events=b'{"type":"turn.started"}\n',
                 complete_first=False):
        super().__init__(worker, capacity_retry_delays_ms=(0, 0))
        self.output_provider = output_provider
        self.fail_finalizer = fail_finalizer
        self.tamper_input = tamper_input
        self.first_limits = first_limits
        self.first_events = first_events
        self.complete_first = complete_first
        self.final_events = None
        self.first_peak_memory_bytes = None
        self.final_peak_memory_bytes = None
        self.emitted_outputs = ()
        self.observed_timeouts = []
        self.observed_prompts = []
        self.observed_argv = []
        self.observed_scratch = []

    def _execute_codex_attempt(self, argv, *, scratch, prompt, timeout_ms, progress):
        self.observed_timeouts.append(timeout_ms)
        self.observed_prompts.append(prompt)
        self.observed_argv.append(argv)
        self.observed_scratch.append(scratch)
        if len(self.observed_timeouts) == 1 and not self.complete_first:
            (scratch / "work" / "progress.md").write_text("Partial reduction; one case remains.")
            if self.tamper_input:
                target = scratch / "inputs" / "target.bin"
                target.chmod(0o600)
                target.write_bytes(b"changed")
            return _ProcessCapture(-9, self.first_events, b"", timeout_ms, True, self.first_limits, "",
                                   peak_memory_bytes=self.first_peak_memory_bytes)
        if self.fail_finalizer:
            return _ProcessCapture(-9, b"", b"", timeout_ms, True, (), "")
        outputs = (self.emitted_outputs if self.output_provider is None
                   else self.output_provider(scratch, self._adaptive_local.envelope))
        entries = []
        for index, (media_type, payload) in enumerate(outputs):
            relative = f"result-{index:03d}.bin"
            (scratch / "outputs" / relative).write_bytes(payload)
            entries.append({"media_type": media_type, "path": relative, "role": "research_report",
                            "sha256": sha256_digest(payload), "size_bytes": len(payload)})
        request = json.loads((scratch / "control" / "request.json").read_bytes())
        (scratch / "raw" / "last-message.json").write_bytes(canonical_json_bytes({
            "execution_metadata_digest": request["execution_metadata_digest"],
            "outputs": entries, "schema_version": CODEX_MANIFEST_SCHEMA_VERSION,
            "status": "completed", "summary": "Consolidated interrupted research.",
        }))
        events = b'\n'.join(canonical_json_bytes(item) for item in (
            {"thread_id": "finalizer", "type": "thread.started"}, {"type": "turn.started"},
            {"type": "turn.completed", "usage": {"cached_input_tokens": 0, "input_tokens": 2, "output_tokens": 1}},
        )) + b'\n'
        return _ProcessCapture(0, events if self.final_events is None else self.final_events,
                               b"", 9, False, (), "", peak_memory_bytes=self.final_peak_memory_bytes)


class AdaptiveCodexWorkerBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-adaptive-codex-worker-"
        )
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.scratch_root = self.root / "scratch"
        self.scratch_root.mkdir()
        executable = self.root / "codex"
        executable.write_bytes(b"#!/bin/sh\nexit 99\n")
        executable.chmod(
            executable.stat().st_mode
            | stat.S_IXUSR
            | stat.S_IXGRP
            | stat.S_IXOTH
        )
        config = CodexWorkerConfig(
            codex_executable=executable,
            model="synthetic-codex",
            scratch_root=self.scratch_root,
            output_role_specs=(
                CodexOutputRoleSpec(
                    role="research_report",
                    min_count=1,
                    max_count=8,
                ),
            ),
            max_wall_time_ms=10_000,
            max_total_input_bytes=1024 * 1024,
            max_prompt_bytes=1024 * 1024,
            max_stdout_bytes=1024 * 1024,
            max_stderr_bytes=1024 * 1024,
            max_event_count=128,
            max_event_bytes=64 * 1024,
            max_last_message_bytes=1024 * 1024,
            max_output_file_bytes=1024 * 1024,
            max_total_output_bytes=4 * 1024 * 1024,
            max_output_entries=16,
            retain_scratch=False,
        )
        self.base_worker = CodexCliResearchWorker(config, environment={})
        self.target = b"Prove the exact finite graph statement."
        self.target_digest = sha256_digest(self.target)
        self.node_digest = digest("current-adaptive-node")
        self.campaign_digest = digest("current-child-campaign")
        self.binding = AdaptiveExecutionBinding(
            exploration_digest=digest("exploration"),
            node_digest=self.node_digest,
            child_campaign_digest=self.campaign_digest,
            allowed_dependency_node_digests=(digest("parent-node"),),
        )
        binding_bytes = self.binding.to_bytes()
        self.binding_digest = sha256_digest(binding_bytes)
        self.inputs = {
            self.target_digest: self.target,
            self.binding_digest: binding_bytes,
        }
        self.envelope = ResearchNodeEnvelope(
            node_id="adaptive-test-node",
            frontier_digest=digest("frontier"),
            target_digest=self.target_digest,
            context_digests=(self.binding_digest,),
            instruction="Perform one synthetic adaptive research turn.",
            budget=ResearchResourceBudget(
                max_output_blobs=16,
                max_output_blob_bytes=1024 * 1024,
                max_total_output_bytes=4 * 1024 * 1024,
                max_wall_time_ms=10_000,
                max_peak_memory_bytes=1024 * 1024 * 1024,
                max_tool_calls=0,
                max_network_requests=0,
            ),
            tool_policy=ResearchToolPolicy(
                sandbox_policy_digest=digest("sandbox"),
                allowed_tool_ids=(),
            ),
            network_policy=ResearchNetworkPolicy(mode="disabled"),
        )

    def packet(
        self,
        envelope: ResearchNodeEnvelope | None = None,
    ) -> AdaptiveResearchPacket:
        selected_envelope = self.envelope if envelope is None else envelope
        return AdaptiveResearchPacket(
            exploration_digest=self.binding.exploration_digest,
            node_digest=self.node_digest,
            child_campaign_digest=self.campaign_digest,
            node_envelope_digest=selected_envelope.payload_digest,
            target_input_digest=self.target_digest,
            context_input_digests=selected_envelope.context_digests,
            status=AdaptivePacketStatus.PROGRESS,
            summary="A concrete synthetic reduction was recorded.",
            progress_claims=(
                AdaptiveProgressClaim(
                    claim_id="synthetic_reduction",
                    statement="The target reduces to one bounded case.",
                    basis="Direct calculation from the exact target.",
                    related_input_digests=(self.target_digest,),
                ),
            ),
            blockers=(),
            citations=(),
            workspace_checkpoint_output_digest=None,
            successor_intents=(),
        )

    def parent_checkpoint(self) -> AdaptiveWorkspaceCheckpoint:
        workspace = self.root / "parent-workspace"
        workspace.mkdir()
        (workspace / "seed.txt").write_bytes(b"parent seed")
        return AdaptiveWorkspaceCheckpoint.capture(
            workspace,
            source_node_digest=digest("parent-node"),
            limits=AdaptiveCheckpointLimits(
                max_files=8,
                max_directories=8,
                max_file_bytes=1024,
                max_total_bytes=4096,
            ),
        )

    def assert_scratch_removed(self) -> None:
        self.assertEqual(tuple(self.scratch_root.iterdir()), ())

    def restore_recovery_workspace(
        self,
        result,
        destination_name: str,
    ) -> Path:
        manifests = tuple(
            artifact
            for artifact in result.retained_artifacts
            if artifact.media_type
            == ADAPTIVE_ATTEMPT_WORKSPACE_MANIFEST_MEDIA_TYPE
        )
        self.assertEqual(len(manifests), 1)
        blobs = {
            artifact.payload_digest: artifact.payload
            for artifact in result.retained_artifacts
            if artifact.media_type == ADAPTIVE_ATTEMPT_WORKSPACE_BLOB_MEDIA_TYPE
        }
        checkpoint = AdaptiveWorkspaceCheckpoint.from_manifest_bytes(
            manifests[0].payload,
            blobs,
        )
        destination = self.root / destination_name
        checkpoint.restore_into(destination)
        return destination

    def action_with_checkpoint(
        self,
        checkpoint: AdaptiveWorkspaceCheckpoint,
    ) -> tuple[ResearchNodeEnvelope, dict[str, bytes]]:
        additions = {
            checkpoint.manifest_digest: checkpoint.manifest_bytes,
            **checkpoint.blob_payloads(),
        }
        inputs = {**self.inputs, **additions}
        envelope = replace(
            self.envelope,
            context_digests=tuple(
                sorted({self.binding_digest, *additions})
            ),
        )
        return envelope, inputs

    def run_boundary(
        self,
        boundary: _FakeAdaptiveCodexBoundary,
        outputs: tuple[tuple[str, bytes], ...] | None = None,
        *,
        envelope: ResearchNodeEnvelope | None = None,
        inputs: dict[str, bytes] | None = None,
    ):
        selected_envelope = self.envelope if envelope is None else envelope
        selected_inputs = self.inputs if inputs is None else inputs
        boundary.emitted_outputs = (
            (
                ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
                self.packet(selected_envelope).to_bytes(),
            ),
        ) if outputs is None else outputs
        return boundary.run(selected_envelope, selected_inputs)

    def test_restores_captures_patches_and_retains_exact_artifacts(self) -> None:
        parent = self.parent_checkpoint()
        observed: list[bytes] = []

        def write_workspace(work: Path) -> None:
            observed.append((work / "seed.txt").read_bytes())
            (work / "seed.txt").write_bytes(b"continued seed")
            (work / "proof.txt").write_bytes(b"candidate proof notes")

        boundary = _FakeAdaptiveCodexBoundary(
            self.base_worker,
            workspace_writer=write_workspace,
        )
        envelope, inputs = self.action_with_checkpoint(parent)
        result = self.run_boundary(
            boundary,
            envelope=envelope,
            inputs=inputs,
        )

        self.assertTrue(result.succeeded)
        self.assertEqual(observed, [b"parent seed"])
        self.assertIsNone(result.scratch_directory)
        self.assert_scratch_removed()

        packet_payloads = tuple(
            payload
            for media_type, payload in result.outputs
            if media_type == ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE
        )
        manifest_payloads = tuple(
            payload
            for media_type, payload in result.outputs
            if media_type == ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE
        )
        blob_payloads = tuple(
            payload
            for media_type, payload in result.outputs
            if media_type
            == ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE
        )
        self.assertEqual(len(packet_payloads), 1)
        self.assertEqual(len(manifest_payloads), 1)
        patched = AdaptiveResearchPacket.from_bytes(packet_payloads[0])
        manifest = AdaptiveWorkspaceCheckpointManifest.from_bytes(
            manifest_payloads[0]
        )
        self.assertEqual(
            patched.workspace_checkpoint_output_digest,
            sha256_digest(manifest_payloads[0]),
        )
        self.assertEqual(manifest.source_node_digest, self.node_digest)
        self.assertEqual(manifest.parent_checkpoint_digest, parent.manifest_digest)
        checkpoint = AdaptiveWorkspaceCheckpoint.from_manifest_bytes(
            manifest_payloads[0],
            {sha256_digest(payload): payload for payload in blob_payloads},
        )
        restored = self.root / "restored-result"
        checkpoint.restore_into(restored)
        self.assertEqual((restored / "seed.txt").read_bytes(), b"continued seed")
        self.assertEqual(
            (restored / "proof.txt").read_bytes(),
            b"candidate proof notes",
        )

        self.assertEqual(result.telemetry.output_files, len(result.outputs))
        self.assertEqual(
            result.telemetry.output_bytes,
            sum(len(payload) for _media_type, payload in result.outputs),
        )
        retained_payloads = {
            (artifact.media_type, artifact.payload)
            for artifact in result.retained_artifacts
        }
        for output in result.outputs:
            self.assertIn(output, retained_payloads)
        retained_telemetry = next(
            artifact
            for artifact in result.retained_artifacts
            if artifact.path == "raw/telemetry.json"
        )
        self.assertEqual(
            json.loads(retained_telemetry.payload)["output_files"],
            len(result.outputs),
        )

        worker_identity = digest("adaptive-worker-identity")
        checker = AdaptiveResearchPacketChecker(
            expected_worker_identity_digest=worker_identity,
            implementation_identity_digest=digest("packet-checker-implementation"),
        )
        submission = ResearchSubmission(
            node_envelope_digest=envelope.payload_digest,
            worker_identity_digest=worker_identity,
            outputs=tuple(
                ResearchOutputBlob.capture(media_type, payload)
                for media_type, payload in result.outputs
            ),
        )
        checked = checker.check(envelope, submission, inputs)
        self.assertEqual(checked.verdict, ResearchCheckVerdict.VALID_CANDIDATE)

    def test_empty_checkpoint_and_duplicate_content_blob_deduplication(self) -> None:
        empty = _FakeAdaptiveCodexBoundary(self.base_worker)
        empty_result = self.run_boundary(empty)
        self.assertTrue(empty_result.succeeded)
        empty_manifest_payload = next(
            payload
            for media_type, payload in empty_result.outputs
            if media_type == ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE
        )
        empty_manifest = AdaptiveWorkspaceCheckpointManifest.from_bytes(
            empty_manifest_payload
        )
        self.assertEqual(empty_manifest.files, ())
        self.assertFalse(
            any(
                media_type
                == ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE
                for media_type, _payload in empty_result.outputs
            )
        )
        self.assert_scratch_removed()

        def duplicate_files(work: Path) -> None:
            (work / "a.txt").write_bytes(b"same exact bytes")
            (work / "b.txt").write_bytes(b"same exact bytes")

        dedup = _FakeAdaptiveCodexBoundary(
            self.base_worker,
            workspace_writer=duplicate_files,
        )
        dedup_result = self.run_boundary(dedup)
        dedup_manifest_payload = next(
            payload
            for media_type, payload in dedup_result.outputs
            if media_type == ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE
        )
        dedup_manifest = AdaptiveWorkspaceCheckpointManifest.from_bytes(
            dedup_manifest_payload
        )
        blob_outputs = tuple(
            payload
            for media_type, payload in dedup_result.outputs
            if media_type
            == ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE
        )
        self.assertEqual(len(dedup_manifest.files), 2)
        self.assertEqual(len(blob_outputs), 1)
        self.assertEqual(blob_outputs[0], b"same exact bytes")
        self.assert_scratch_removed()

        shared_payload = b"declared output also retained in checkpoint"

        def overlapping_declared_output(work: Path) -> None:
            (work / "shared.bin").write_bytes(shared_payload)

        overlap = _FakeAdaptiveCodexBoundary(
            self.base_worker,
            workspace_writer=overlapping_declared_output,
        )
        overlap_result = self.run_boundary(
            overlap,
            (
                (
                    ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
                    self.packet().to_bytes(),
                ),
                ("application/octet-stream", shared_payload),
            ),
        )
        self.assertTrue(overlap_result.succeeded)
        shared_outputs = tuple(
            media_type
            for media_type, payload in overlap_result.outputs
            if payload == shared_payload
        )
        self.assertEqual(
            shared_outputs,
            (
                "application/octet-stream",
                ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE,
            ),
        )
        worker_identity = digest("overlap-worker-identity")
        submission = ResearchSubmission(
            node_envelope_digest=self.envelope.payload_digest,
            worker_identity_digest=worker_identity,
            outputs=tuple(
                ResearchOutputBlob.capture(media_type, payload)
                for media_type, payload in overlap_result.outputs
            ),
        )
        checked = AdaptiveResearchPacketChecker(
            expected_worker_identity_digest=worker_identity,
            implementation_identity_digest=digest(
                "overlap-checker-implementation"
            ),
        ).check(self.envelope, submission, self.inputs)
        self.assertEqual(checked.verdict, ResearchCheckVerdict.VALID_CANDIDATE)
        self.assert_scratch_removed()

    def test_malformed_or_multiple_packets_fail_without_checkpoint_outputs(self) -> None:
        cases = {
            "malformed": (
                (ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, b"{}"),
            ),
            "multiple": (
                (ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, self.packet().to_bytes()),
                (ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, self.packet().to_bytes()),
            ),
        }
        for label, outputs in cases.items():
            with self.subTest(label=label):
                boundary = _FakeAdaptiveCodexBoundary(self.base_worker)
                result = self.run_boundary(boundary, outputs)
                self.assertFalse(result.succeeded)
                self.assertEqual(result.telemetry.status, "invalid_output")
                self.assertEqual(result.outputs, ())
                self.assertFalse(
                    any(
                        artifact.media_type
                        in {
                            ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE,
                            ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE,
                        }
                        for artifact in result.retained_artifacts
                    )
                )
                self.assert_scratch_removed()

    def test_checkpoint_cap_omits_only_continuation_and_keeps_valid_packet(self) -> None:
        def oversized(work: Path) -> None:
            (work / "oversized.bin").write_bytes(b"12345")

        boundary = _FakeAdaptiveCodexBoundary(
            self.base_worker,
            checkpoint_limits=AdaptiveCheckpointLimits(
                max_files=1,
                max_directories=1,
                max_file_bytes=4,
                max_total_bytes=4,
            ),
            workspace_writer=oversized,
        )
        original_outputs = (
            (
                ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
                self.packet().to_bytes(),
            ),
            ("text/plain; charset=utf-8", b"durable auxiliary report"),
        )
        result = self.run_boundary(boundary, original_outputs)

        self.assertTrue(result.succeeded)
        self.assertEqual(result.telemetry.status, "succeeded")
        self.assertEqual(result.outputs, original_outputs)
        self.assertEqual(len(result.outputs), 2)
        self.assertEqual(result.outputs[0][0], ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE)
        packet = AdaptiveResearchPacket.from_bytes(result.outputs[0][1])
        self.assertIsNone(packet.workspace_checkpoint_output_digest)
        self.assertIn("adaptive-checkpoint-omitted", result.telemetry.diagnostic)
        retained_telemetry = next(
            artifact
            for artifact in result.retained_artifacts
            if artifact.path == "raw/telemetry.json"
        )
        self.assertIn(
            "adaptive-checkpoint-omitted",
            json.loads(retained_telemetry.payload)["diagnostic"],
        )
        worker_identity = digest("adaptive-worker-identity")
        checker = AdaptiveResearchPacketChecker(
            expected_worker_identity_digest=worker_identity,
            implementation_identity_digest=digest("packet-checker-implementation"),
        )
        submission = ResearchSubmission(
            node_envelope_digest=self.envelope.payload_digest,
            worker_identity_digest=worker_identity,
            outputs=tuple(
                ResearchOutputBlob.capture(media_type, payload)
                for media_type, payload in result.outputs
            ),
        )
        checked = checker.check(self.envelope, submission, self.inputs)
        self.assertEqual(checked.verdict, ResearchCheckVerdict.VALID_CANDIDATE)
        self.assert_scratch_removed()

    def test_attachment_budget_omits_checkpoint_but_preserves_base_outputs(
        self,
    ) -> None:
        baseline_packet_size = len(self.packet().to_bytes())

        def budget(
            *,
            max_output_blobs: int = 16,
            max_output_blob_bytes: int = 1024 * 1024,
            max_total_output_bytes: int = 4 * 1024 * 1024,
        ) -> ResearchResourceBudget:
            return ResearchResourceBudget(
                max_output_blobs=max_output_blobs,
                max_output_blob_bytes=max_output_blob_bytes,
                max_total_output_bytes=max_total_output_bytes,
                max_wall_time_ms=10_000,
                max_peak_memory_bytes=1024 * 1024 * 1024,
                max_tool_calls=0,
                max_network_requests=0,
            )

        def large_checkpoint_blob(work: Path) -> None:
            (work / "large.bin").write_bytes(b"x" * 4096)

        cases = (
            (
                "count",
                replace(self.envelope, budget=budget(max_output_blobs=1)),
                None,
            ),
            (
                "aggregate_bytes",
                replace(
                    self.envelope,
                    budget=budget(
                        max_output_blob_bytes=baseline_packet_size + 1,
                        max_total_output_bytes=baseline_packet_size + 1,
                    ),
                ),
                None,
            ),
            (
                "per_blob_bytes",
                replace(
                    self.envelope,
                    budget=budget(
                        max_output_blob_bytes=baseline_packet_size + 1,
                    ),
                ),
                large_checkpoint_blob,
            ),
        )
        for label, envelope, writer in cases:
            with self.subTest(label=label):
                boundary = _FakeAdaptiveCodexBoundary(
                    self.base_worker,
                    workspace_writer=writer,
                )
                result = self.run_boundary(
                    boundary,
                    envelope=envelope,
                )
                self.assertTrue(result.succeeded)
                self.assertEqual(result.telemetry.status, "succeeded")
                self.assertEqual(len(result.outputs), 1)
                self.assertEqual(
                    result.outputs[0][0],
                    ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
                )
                packet = AdaptiveResearchPacket.from_bytes(result.outputs[0][1])
                self.assertIsNone(packet.workspace_checkpoint_output_digest)
                self.assertIn(
                    "adaptive-checkpoint-omitted",
                    result.telemetry.diagnostic,
                )
                self.assertFalse(
                    any(
                        artifact.media_type
                        in {
                            ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE,
                            ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE,
                        }
                        for artifact in result.retained_artifacts
                    )
                )
                self.assert_scratch_removed()

    def test_unsafe_checkpoint_shape_still_fails_closed(self) -> None:
        def special_file(work: Path) -> None:
            (work / "unsafe.fifo").unlink(missing_ok=True)
            os.mkfifo(work / "unsafe.fifo")

        boundary = _FakeAdaptiveCodexBoundary(
            self.base_worker,
            workspace_writer=special_file,
        )
        result = self.run_boundary(boundary)

        self.assertFalse(result.succeeded)
        self.assertEqual(result.telemetry.status, "invalid_output")
        self.assertEqual(result.outputs, ())
        self.assertIn("postprocess-failed", result.telemetry.diagnostic)
        self.assert_scratch_removed()

    def test_exact_capacity_failure_retries_in_same_workspace(self) -> None:
        boundary = _RetryingAdaptiveCodexBoundary(self.base_worker)
        result = self.run_boundary(boundary)

        self.assertTrue(result.succeeded)
        self.assertEqual(boundary.launch_count, 2)
        self.assertEqual(len(set(boundary.observed_scratch)), 1)
        self.assertGreater(boundary.observed_timeouts[0], 0)
        self.assertLessEqual(boundary.observed_timeouts[0], 10_000)
        self.assertLess(
            boundary.observed_timeouts[1],
            boundary.observed_timeouts[0],
        )
        self.assertEqual(
            boundary.observed_prompts[0],
            boundary.observed_prompts[1],
        )
        self.assertGreaterEqual(result.telemetry.wall_time_ms, 16)
        self.assertLess(result.telemetry.wall_time_ms, 10_000)
        self.assertEqual(result.telemetry.event_count, 8)
        self.assertEqual(result.telemetry.tool_calls, 0)
        self.assertEqual(result.telemetry.network_requests, 0)
        self.assertIsNone(result.telemetry.input_tokens)
        self.assertIn(
            "provider-model-capacity-retries:1",
            result.telemetry.diagnostic,
        )
        retained = {artifact.path: artifact for artifact in result.retained_artifacts}
        self.assertIn("raw/attempts/001/events.jsonl", retained)
        self.assertIn("raw/attempts/001/stderr.bin", retained)
        retry_summary = json.loads(retained["raw/retry-summary.json"].payload)
        accounting = json.loads(retained['raw/token-accounting.json'].payload)
        inputs = accounting['measurements']['input_tokens']
        self.assertIsNone(inputs['total'])
        self.assertEqual(inputs['known_subtotal'], 11)
        self.assertEqual((inputs['measured_groups'], inputs['expected_groups']), (1, 2))
        self.assertEqual(retry_summary["attempts"], 2)
        self.assertEqual(retry_summary["cause"], "provider_model_capacity")
        self.assertEqual(retry_summary["model"], "synthetic-codex")
        self.assertEqual(retry_summary["retry_backoff_ms"], 0)

        manifest_payload = next(
            payload
            for media_type, payload in result.outputs
            if media_type == ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE
        )
        blob_payloads = {
            sha256_digest(payload): payload
            for media_type, payload in result.outputs
            if media_type
            == ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE
        }
        checkpoint = AdaptiveWorkspaceCheckpoint.from_manifest_bytes(
            manifest_payload,
            blob_payloads,
        )
        restored = self.root / "capacity-retry-restored"
        checkpoint.restore_into(restored)
        self.assertEqual(
            (restored / "partial.txt").read_bytes(),
            b"progress from attempt 1",
        )
        self.assert_scratch_removed()

    def test_503_then_exact_capacity_failure_uses_existing_bounded_retry(self):
        from tests.test_research_codex_reconnect import SERVICE_UNAVAILABLE
        boundary = _RetryingAdaptiveCodexBoundary(self.base_worker)
        execute = boundary._execute_codex_attempt
        def with_notice(*args, **kwargs):
            result = execute(*args, **kwargs)
            if result.exit_code == 1:
                lines = result.stdout.splitlines()
                lines.insert(2, canonical_json_bytes(SERVICE_UNAVAILABLE))
                return replace(result, stdout=b"\n".join(lines) + b"\n")
            return result
        with patch.object(boundary, "_execute_codex_attempt", side_effect=with_notice):
            result = self.run_boundary(boundary)
        self.assertTrue(result.succeeded, result.telemetry.diagnostic)
        self.assertEqual(boundary.launch_count, 2)
        self.assertEqual(len(set(boundary.observed_scratch)), 1)
        self.assertLess(boundary.observed_timeouts[1], boundary.observed_timeouts[0])
        self.assertIn("provider-model-capacity-retries:1", result.telemetry.diagnostic)

    def test_capacity_retry_resamples_campaign_deadline_before_relaunch(self) -> None:
        allowances = iter((10_000, 9_999, 9_999, 0))
        worker = CodexCliResearchWorker(
            self.base_worker.config,
            environment={},
            wall_time_limit_ms=lambda: next(allowances),
        )
        boundary = _RetryingAdaptiveCodexBoundary(worker)

        result = self.run_boundary(boundary)

        self.assertFalse(result.succeeded)
        self.assertEqual(boundary.launch_count, 1)
        self.assertEqual(result.telemetry.status, "timed_out")
        self.assertEqual(
            result.telemetry.diagnostic,
            "campaign-wall-deadline",
        )
        restored = self.restore_recovery_workspace(
            result,
            "deadline-recovery",
        )
        self.assertEqual(
            (restored / "partial.txt").read_bytes(),
            b"progress from attempt 1",
        )
        self.assertEqual(result.outputs, ())
        self.assert_scratch_removed()

    def test_capacity_retries_are_bounded_and_failure_is_retained(self) -> None:
        boundary = _RetryingAdaptiveCodexBoundary(
            self.base_worker,
            capacity_failures=5,
        )
        result = self.run_boundary(boundary)

        self.assertFalse(result.succeeded)
        self.assertEqual(boundary.launch_count, 3)
        self.assertEqual(len(set(boundary.observed_scratch)), 1)
        self.assertEqual(result.telemetry.status, "process_failed")
        self.assertGreaterEqual(result.telemetry.wall_time_ms, 21)
        self.assertLess(result.telemetry.wall_time_ms, 10_000)
        self.assertEqual(result.telemetry.event_count, 15)
        self.assertIn(
            "provider-model-capacity-retries-exhausted:2",
            result.telemetry.diagnostic,
        )
        retained_paths = {
            artifact.path for artifact in result.retained_artifacts
        }
        self.assertIn("raw/attempts/001/events.jsonl", retained_paths)
        self.assertIn("raw/attempts/002/events.jsonl", retained_paths)
        self.assertIn("raw/events.jsonl", retained_paths)
        self.assert_scratch_removed()

    def test_capacity_can_recover_past_two_retries_with_bounded_retention(self) -> None:
        boundary = _RetryingAdaptiveCodexBoundary(self.base_worker, capacity_failures=6,
                                                retry_capacity_until_deadline=True)
        with patch.object(boundary, '_capacity_delay_ms', return_value=0):
            result = self.run_boundary(boundary)
        self.assertTrue(result.succeeded)
        self.assertEqual(boundary.launch_count, 7)
        self.assertEqual(len(set(boundary.observed_scratch)), 1)
        self.assertIn('provider-model-capacity-retries:6', result.telemetry.diagnostic)
        retained = {artifact.path: artifact for artifact in result.retained_artifacts}
        summary = json.loads(retained['raw/retry-summary.json'].payload)
        self.assertEqual(summary['model_capacity_retries'], 6)
        self.assertEqual(summary['total_attempts'], 7)
        self.assertIn('raw/attempts/002/events.jsonl', retained)
        self.assertNotIn('raw/attempts/003/events.jsonl', retained)

    def test_rate_limit_retries_past_the_capacity_bound_and_retain_two_attempts(self) -> None:
        from proofgraph_research import adaptive_codex_worker as module
        boundary = _RetryingAdaptiveCodexBoundary(
            self.base_worker, capacity_failures=6,
            failure_message="stream error: exceeded retry limit, last status: 429 Too Many Requests",
        )
        with patch.object(module, "ADAPTIVE_RATE_LIMIT_FIRST_DELAY_MS", 0):
            result = self.run_boundary(boundary)

        self.assertTrue(result.succeeded)
        self.assertEqual(boundary.launch_count, 7)
        self.assertEqual(len(set(boundary.observed_scratch)), 1)
        self.assertIn("provider-rate-limit-retries:6", result.telemetry.diagnostic)
        self.assertNotIn("provider-model-capacity-retries", result.telemetry.diagnostic)
        retained = {artifact.path: artifact for artifact in result.retained_artifacts}
        self.assertIn("raw/attempts/002/events.jsonl", retained)
        self.assertNotIn("raw/attempts/003/events.jsonl", retained)
        summary = json.loads(retained["raw/retry-summary.json"].payload)
        self.assertEqual((summary["cause"], summary["rate_limit_retries"]), ("provider_rate_limit", 6))

    def test_usage_limit_and_long_waits_stop_at_the_node_allowance(self) -> None:
        from proofgraph_research import adaptive_codex_worker as module
        boundary = _RetryingAdaptiveCodexBoundary(
            self.base_worker, capacity_failures=6,
            failure_message="You've hit your usage limit. Try again at 3:05 PM.",
        )
        # The next wait exceeds what remains of the node allowance.
        with patch.object(module, "ADAPTIVE_RATE_LIMIT_FIRST_DELAY_MS", 60 * 60 * 1000), \
             patch.object(module, "ADAPTIVE_RATE_LIMIT_MAX_DELAY_MS", 60 * 60 * 1000):
            result = self.run_boundary(boundary)

        self.assertFalse(result.succeeded)
        self.assertEqual(boundary.launch_count, 1)
        self.assertEqual(result.telemetry.status, "process_failed")
        self.assertNotIn("provider-rate-limit-retries", result.telemetry.diagnostic)
        exhausted = self.base_worker._rate_limit_failure(_ProcessCapture(1, b"\n".join((
            canonical_json_bytes({"type": "turn.started"}),
            canonical_json_bytes({"message": "You've hit your usage limit.", "type": "error"}),
            canonical_json_bytes({"error": {"message": "You've hit your usage limit."}, "type": "turn.failed"}),
        )) + b"\n", b"", 1, False, (), ""))
        self.assertEqual(exhausted, ("exhausted", None))

    def test_omitted_rate_limit_streams_still_count_completed_tools_and_bytes(self) -> None:
        from proofgraph_research import adaptive_codex_worker as module
        envelope = replace(self.envelope, budget=replace(self.envelope.budget, max_tool_calls=8),
                           tool_policy=replace(self.envelope.tool_policy, allowed_tool_ids=(CODEX_COMMAND_TOOL,)))
        boundary = _RetryingAdaptiveCodexBoundary(self.base_worker, capacity_failures=6,
                                                failure_message="429 Too Many Requests")
        original = boundary._execute_codex_attempt
        failed_stdout = []

        def capture(*args, **kwargs):
            result = original(*args, **kwargs)
            if result.exit_code:
                lines = result.stdout.splitlines()
                lines.insert(2, canonical_json_bytes({"type": "item.completed", "item": {
                    "id": "completed-command", "type": "command_execution",
                }}))
                result = replace(result, stdout=b"\n".join(lines) + b"\n", peak_memory_bytes=4096)
                failed_stdout.append(result.stdout)
            return result

        boundary._execute_codex_attempt = capture
        with patch.object(module, "ADAPTIVE_RATE_LIMIT_FIRST_DELAY_MS", 0):
            result = self.run_boundary(boundary, envelope=envelope)
        self.assertTrue(result.succeeded, result.telemetry.diagnostic)
        self.assertEqual(result.telemetry.tool_calls, 6)
        self.assertEqual(result.telemetry.event_count, 6 * 6 + 3)
        self.assertGreater(result.telemetry.stdout_bytes, sum(map(len, failed_stdout)))
        self.assertEqual(len([item for item in result.retained_artifacts
                              if item.path.endswith("events.jsonl")]), 3)

    def test_early_usage_wrapup_shortens_existing_finalization_and_exempts_accumulators(self) -> None:
        from proofgraph_research.usage_limits import UsageMonitor
        boundary, envelope = self.finalization_fixture()
        envelope = self.deadline_envelope(envelope, research_ms=60_000, handoff_ms=120_000)
        monitor = UsageMonitor()
        boundary._usage_monitor = monitor
        original = boundary._execute_codex_attempt

        def trigger(*args, **kwargs):
            result = original(*args, **kwargs)
            if len(boundary.observed_timeouts) == 1:
                monitor.request_research_handoff(1000)
            return result

        boundary._execute_codex_attempt = trigger
        result = self.run_boundary(boundary, envelope=envelope)
        self.assertTrue(result.succeeded, result.telemetry.diagnostic)
        self.assertEqual(len(boundary.observed_timeouts), 2)
        self.assertLessEqual(boundary.observed_timeouts[1], 1000)
        self.assertIn(b"Use this time to finish and submit", boundary.observed_prompts[1])
        boundary._adaptive_local.campaign_deadline = {"role": "accumulator"}
        self.assertIsNone(boundary._early_handoff_remaining_ms())

    def test_running_research_process_observes_early_handoff_without_waiting_for_node_timeout(self) -> None:
        import sys
        import threading
        from types import SimpleNamespace
        from proofgraph_research.usage_limits import UsageMonitor
        monitor = UsageMonitor()
        boundary = AdaptiveCodexWorkerBoundary(CodexCliResearchWorker(
            self.base_worker.config, environment={}, usage_monitor=monitor))
        scratch = self.scratch_root / "live-handoff"
        scratch.mkdir()
        timer = threading.Timer(0.05, monitor.request_research_handoff)
        timer.start()
        started = time.monotonic()
        try:
            result = boundary._execute_codex_attempt((sys.executable, "-c", "import time; time.sleep(30)"),
                scratch=scratch, prompt=b"", timeout_ms=30_000,
                progress=SimpleNamespace(enabled=False, emit=lambda *args, **kwargs: None))
        finally:
            timer.join()
        self.assertTrue(result.timed_out)
        self.assertLess(time.monotonic() - started, 2)

    def test_capacity_retry_stops_if_protected_input_was_changed(self) -> None:
        boundary = _RetryingAdaptiveCodexBoundary(
            self.base_worker,
            tamper_target=True,
        )
        result = self.run_boundary(boundary)

        self.assertFalse(result.succeeded)
        self.assertEqual(boundary.launch_count, 1)
        self.assertEqual(result.telemetry.status, "process_failed")
        self.assertNotIn(
            "provider-model-capacity-retries",
            result.telemetry.diagnostic,
        )
        self.assert_scratch_removed()

    def finalization_fixture(self, *, wall_time_limit_ms=None, **options):
        envelope = replace(self.envelope, budget=replace(
            self.envelope.budget, max_wall_time_ms=120_000, max_tool_calls=8,
        ), tool_policy=replace(self.envelope.tool_policy,
                               allowed_tool_ids=(CODEX_COMMAND_TOOL,)))
        worker = CodexCliResearchWorker(
            replace(self.base_worker.config, max_wall_time_ms=120_000),
            environment={}, wall_time_limit_ms=wall_time_limit_ms,
        )
        boundary = _FinalizingAdaptiveCodexBoundary(worker, **options)
        boundary.emitted_outputs = ((ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, self.packet(envelope).to_bytes()),)
        return boundary, envelope

    def deadline_envelope(self, envelope, *, role="research", research_ms=30_000,
                          handoff_ms=90_000, accumulator_ms=120_000):
        now = time.time_ns() // 1_000_000
        descriptor = {
            "profile": "proofgraph.campaign-deadline/1", "role": role,
            "research_cutoff_unix_ms": now + research_ms,
            "handoff_cutoff_unix_ms": now + handoff_ms,
            "accumulation_cutoff_unix_ms": now + accumulator_ms,
            "synthesis_cutoff_unix_ms": now + 180_000,
            "deadline_unix_ms": now + 240_000,
            "execution_cutoff_unix_ms": now + {
                "research": handoff_ms, "accumulator": accumulator_ms,
                "synthesis": 180_000,
            }[role],
        }
        return replace(envelope, instruction=envelope.instruction + deadline_instruction(descriptor))

    def test_campaign_research_cutoff_reserves_handoff_and_informs_worker(self):
        boundary, envelope = self.finalization_fixture()
        envelope = self.deadline_envelope(envelope)
        boundary.emitted_outputs = ((ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, self.packet(envelope).to_bytes()),)
        result = boundary.run(envelope, self.inputs)
        self.assertTrue(result.succeeded, result.telemetry.diagnostic)
        self.assertEqual(len(boundary.observed_timeouts), 2)
        self.assertLessEqual(boundary.observed_timeouts[0], 30_000)
        self.assertGreater(boundary.observed_timeouts[1], 45_000)
        self.assertLessEqual(sum(boundary.observed_timeouts), 90_000)
        self.assertIn(b"Current UTC:", boundary.observed_prompts[0])
        self.assertIn(b"Role: research", boundary.observed_prompts[0])
        self.assertIn(b"Handoff closes:", boundary.observed_prompts[0])
        self.assertFalse(hasattr(boundary._adaptive_local, "campaign_deadline"))

    def test_accumulator_gets_full_window_without_research_cutoff_or_soft_restart(self):
        boundary, envelope = self.finalization_fixture(complete_first=True)
        envelope = self.deadline_envelope(envelope, role="accumulator", research_ms=-20_000,
                                          handoff_ms=-10_000)
        boundary.emitted_outputs = ((ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, self.packet(envelope).to_bytes()),)
        result = boundary.run(envelope, self.inputs)
        self.assertTrue(result.succeeded, result.telemetry.diagnostic)
        self.assertEqual(len(boundary.observed_timeouts), 1)
        self.assertGreater(boundary.observed_timeouts[0], 119_000)
        self.assertIn(b"Role: accumulator", boundary.observed_prompts[0])
        self.assertIn(b"no later reporting invocation", boundary.observed_prompts[0])

    def test_editor_timeout_remains_hard_bounded_without_second_consolidation(self):
        boundary, envelope = self.finalization_fixture()
        envelope = self.deadline_envelope(envelope, role="synthesis", research_ms=-20_000,
                                          handoff_ms=-10_000, accumulator_ms=-5_000)
        result = boundary.run(envelope, self.inputs)
        self.assertEqual(len(boundary.observed_timeouts), 1)
        self.assertGreater(boundary.observed_timeouts[0], 119_000)
        self.assertLessEqual(boundary.observed_timeouts[0], 120_000)
        self.assertEqual(result.telemetry.status, "timed_out")
        self.assertEqual(result.outputs, ())
        self.assertFalse(hasattr(boundary._adaptive_local, "consolidation_only"))
        self.assert_scratch_removed()

    def test_expired_research_action_cannot_borrow_accumulator_time(self):
        boundary, envelope = self.finalization_fixture()
        envelope = self.deadline_envelope(envelope, research_ms=-20_000, handoff_ms=-10_000)
        result = boundary.run(envelope, self.inputs)
        self.assertEqual(result.telemetry.diagnostic, "campaign-wall-deadline-before-launch")
        self.assertEqual(boundary.observed_timeouts, [])

    def test_role_deadline_cannot_be_extended_by_wall_clock_rollback(self):
        boundary, envelope = self.finalization_fixture()
        descriptor = parse_deadline_instruction(self.deadline_envelope(envelope).instruction)
        boundary._adaptive_local.campaign_deadline = descriptor
        boundary._adaptive_local.deadline_monotonic_ns = {
            "execution_cutoff_unix_ms": 90_000_000_000,
        }
        rolled_back_wall = descriptor["execution_cutoff_unix_ms"] - 120_000
        with patch("proofgraph_research.adaptive_codex_worker.time.time_ns", return_value=rolled_back_wall * 1_000_000), \
             patch("proofgraph_research.adaptive_codex_worker.time.monotonic_ns", return_value=5_000_000_000):
            self.assertEqual(boundary._external_wall_time_limit_ms(), 85_000)
        boundary._clear_run_state()

    def test_malformed_or_duplicate_campaign_deadline_rejected_before_launch(self):
        for suffix in (
            '\nPROOFGRAPH_CAMPAIGN_DEADLINE_V1 {"profile":"wrong"}\n',
            self.deadline_envelope(self.envelope).instruction * 2,
        ):
            boundary, envelope = self.finalization_fixture()
            envelope = replace(envelope, instruction=envelope.instruction + suffix)
            result = boundary.run(envelope, self.inputs)
            self.assertEqual(result.telemetry.status, "policy_rejected")
            self.assertEqual(boundary.observed_timeouts, [])

    def test_campaign_handoff_skips_new_research_even_for_short_node(self):
        boundary, envelope = self.finalization_fixture()
        envelope = self.deadline_envelope(envelope, research_ms=-1_000, handoff_ms=60_000)
        boundary.observed_timeouts.append(0)  # Make fake subprocess behave as its finalizer.
        boundary.emitted_outputs = ((ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, self.packet(envelope).to_bytes()),)
        result = boundary.run(envelope, self.inputs)
        self.assertTrue(result.succeeded, result.telemetry.diagnostic)
        self.assertEqual(len(boundary.observed_prompts), 1)
        self.assertIn(b"ADAPTIVE HANDOFF FINALIZATION", boundary.observed_prompts[0])

    def test_soft_timeout_finalizes_within_original_budget_and_retains_evidence(self):
        boundary, envelope = self.finalization_fixture()
        result = boundary.run(envelope, self.inputs)
        self.assertTrue(result.succeeded, result.telemetry.diagnostic)
        self.assertEqual(len(boundary.observed_timeouts), 2)
        self.assertLessEqual(boundary.observed_timeouts[0], 96_000)
        self.assertLessEqual(sum(boundary.observed_timeouts), 120_000)
        self.assertGreaterEqual(result.telemetry.wall_time_ms, boundary.observed_timeouts[0] + 9)
        self.assertLessEqual(result.telemetry.wall_time_ms, 120_000)
        self.assertEqual(len(set(boundary.observed_scratch)), 1)
        self.assertIn(b"ADAPTIVE HANDOFF FINALIZATION", boundary.observed_prompts[-1])
        self.assertTrue(boundary.observed_prompts[-1].startswith(boundary.observed_prompts[0]))
        self.assertIn("adaptive-finalization-after-soft-timeout", result.telemetry.diagnostic)
        self.assertNotIn("provider-model-capacity", result.telemetry.diagnostic)
        retained = {item.path: item for item in result.retained_artifacts}
        report = json.loads(retained["raw/finalization-summary.json"].payload)
        self.assertTrue(report["preceding_attempts"][0]["timed_out"])
        self.assertEqual(report["reserve_ms"], 24_000)
        self.assertEqual(retained["raw/finalization-prompt.txt"].payload, boundary.observed_prompts[-1])
        self.assert_scratch_removed()

    def test_finalization_timeout_is_bounded_and_keeps_unaccepted_workspace(self):
        boundary, envelope = self.finalization_fixture(fail_finalizer=True)
        result = boundary.run(envelope, self.inputs)
        self.assertEqual(len(boundary.observed_timeouts), 2)
        self.assertEqual(result.telemetry.status, "timed_out")
        self.assertEqual(result.outputs, ())
        recovered = self.restore_recovery_workspace(result, "finalization-timeout-recovery")
        self.assertIn("one case remains", (recovered / "progress.md").read_text())
        self.assert_scratch_removed()

    def test_discovery_finalization_keeps_boundary_without_restarting_research_brief(self):
        boundary, envelope = self.finalization_fixture()
        with patch("proofgraph_research.discovery_prompt.discovery_runtime_guide",
                   return_value="READY-TO-USE DISCOVERY PATHS\npacket-emitter --complete-manifest\n"):
            result = boundary.run(envelope, self.inputs)
        self.assertTrue(result.succeeded, result.telemetry.diagnostic)
        final = boundary.observed_prompts[-1]
        self.assertIn(b"Maximum declared output bytes:", final)
        self.assertIn(b"control/output-schema.json", final)
        self.assertIn(b"READY-TO-USE DISCOVERY PATHS", final)
        self.assertIn(b"control/envelope.json", final)
        self.assertIn(b"submit it without rewriting", final)
        self.assertNotIn(b"<research_instruction>", final)

    def test_consolidation_uses_compact_math_first_prompt_with_original_boundary(self):
        boundary, envelope = self.finalization_fixture(complete_first=True)
        with patch("proofgraph_research.discovery_prompt.discovery_runtime_guide",
                   return_value="READY-TO-USE DISCOVERY PATHS\nREAD FIRST: inputs/brief.md\npacket-emitter --complete-manifest\n"):
            result = boundary.run(envelope, self.inputs)
        self.assertTrue(result.succeeded, result.telemetry.diagnostic)
        self.assertEqual(len(boundary.observed_timeouts), 1)
        self.assertGreater(boundary.observed_timeouts[0], 119_000)
        self.assertFalse(hasattr(boundary._adaptive_local, "consolidation_only"))
        prompt = boundary.observed_prompts[0]
        self.assertIn(b"Maximum declared output bytes:", prompt)
        self.assertIn(b"control/output-schema.json", prompt)
        self.assertIn(b"CONSOLIDATION TASK, not new exploration:", prompt)
        self.assertIn(b"READ FIRST: inputs/brief.md", prompt)
        self.assertIn(b"citation_ids", prompt)
        self.assertIn(b"[a-z][a-z0-9_]{0,63}", prompt)
        self.assertNotIn(b"<research_instruction>", prompt)
        from proofgraph_research.discovery_prompt import compact_handoff_prompt
        final = compact_handoff_prompt(prompt, "READ FIRST: inputs/brief.md\n")
        self.assertIn(b"Maximum declared output bytes:", final)
        self.assertIn(b"Reference only if existing findings need clarification:", final)
        self.assertIn(b"fix that field and resubmit immediately", final)
        self.assertNotIn(b"CONSOLIDATION TASK, not new exploration:", final)
        self.assertNotIn(b"READ FIRST:", final)

    def test_finalization_rechecks_campaign_deadline(self):
        allowances = iter((120_000, 120_000, 120_000, 0))
        boundary, envelope = self.finalization_fixture(wall_time_limit_ms=lambda: next(allowances))
        result = boundary.run(envelope, self.inputs)
        self.assertEqual(len(boundary.observed_timeouts), 1)
        self.assertEqual(result.telemetry.status, "timed_out")
        self.assertEqual(result.outputs, ())

    def test_finalization_refuses_input_tampering_or_limit_failure(self):
        for options in ({"tamper_input": True}, {"first_limits": ("stdout",)}):
            with self.subTest(options=options):
                boundary, envelope = self.finalization_fixture(**options)
                result = boundary.run(envelope, self.inputs)
                self.assertEqual(len(boundary.observed_timeouts), 1)
                self.assertEqual(result.outputs, ())

    def test_finalization_does_not_extend_exhausted_tool_budget(self):
        boundary, envelope = self.finalization_fixture()
        envelope = replace(envelope, budget=replace(envelope.budget, max_tool_calls=0))
        result = boundary.run(envelope, self.inputs)
        self.assertEqual(len(boundary.observed_timeouts), 1)
        self.assertEqual(result.outputs, ())

    def test_finalization_is_not_a_provider_failure_retry(self):
        boundary, envelope = self.finalization_fixture(first_events=canonical_json_bytes({
            "type": "turn.failed", "error": {"message": "Authentication expired"},
        }) + b"\n")
        result = boundary.run(envelope, self.inputs)
        self.assertEqual(len(boundary.observed_timeouts), 1)
        self.assertEqual(result.outputs, ())

    def test_finalization_keeps_native_manager_bounds_aligned_with_each_attempt(self):
        boundary, envelope = self.finalization_fixture()
        def invocation(scratch, *, max_runtime_ms=None):
            return ("fake-native-manager", str(max_runtime_ms))
        with patch.object(boundary, "build_argv", side_effect=invocation):
            result = boundary.run(envelope, self.inputs)
        self.assertTrue(result.succeeded)
        self.assertEqual([int(item[-1]) for item in boundary.observed_argv], boundary.observed_timeouts)
        self.assertEqual(result.invocation_argv, boundary.observed_argv[-1])
        report = json.loads(next(item.payload for item in result.retained_artifacts
                                 if item.path == "raw/finalization-summary.json"))
        self.assertEqual(report["preceding_attempts"][0]["invocation_argv"], list(boundary.observed_argv[0]))

    def test_finalization_tool_use_is_checked_across_both_invocations(self):
        def events(count, completed):
            records = [{"type": "turn.started"}]
            records.extend({"type": "item.completed", "item": {
                "id": f"cmd-{i}", "type": "command_execution",
            }} for i in range(count))
            if completed:
                records.append({"type": "turn.completed"})
            return b"\n".join(canonical_json_bytes(item) for item in records) + b"\n"
        boundary, envelope = self.finalization_fixture(first_events=events(7, False))
        boundary.final_events = events(2, True)
        result = boundary.run(envelope, self.inputs)
        self.assertEqual(len(boundary.observed_timeouts), 2)
        self.assertEqual(result.telemetry.tool_calls, 9)
        self.assertEqual(result.telemetry.status, "tool_policy_violated")
        self.assertEqual(result.outputs, ())

    def test_finalization_preserves_partial_memory_measurement(self):
        for first, final, expected in ((None, 200, None), (300, 200, 300)):
            with self.subTest(first=first, final=final):
                boundary, envelope = self.finalization_fixture()
                boundary.first_peak_memory_bytes = first
                boundary.final_peak_memory_bytes = final
                result = boundary.run(envelope, self.inputs)
                self.assertTrue(result.succeeded)
                self.assertEqual(result.telemetry.peak_memory_bytes, expected)
                summary = next(item for item in result.retained_artifacts
                               if item.path == "raw/finalization-summary.json")
                values = json.loads(summary.payload)
                self.assertEqual(values["preceding_attempts"][0]["peak_memory_bytes"], first)
                self.assertEqual(values["final_attempt_peak_memory_bytes"], final)

    def test_finalization_missing_memory_does_not_hide_known_overrun(self):
        boundary, envelope = self.finalization_fixture()
        boundary.final_peak_memory_bytes = envelope.budget.max_peak_memory_bytes + 1
        result = boundary.run(envelope, self.inputs)
        self.assertEqual(result.telemetry.status, "channel_limit_exceeded")
        self.assertIn("peak_memory_bytes", result.telemetry.limit_exceeded)
        self.assertIsNone(result.telemetry.peak_memory_bytes)
        self.assertEqual(result.outputs, ())

    def test_capacity_classifier_fails_closed_on_lookalikes(self) -> None:
        capacity_events = b"\n".join(
            (
                canonical_json_bytes(
                    {"thread_id": "capacity-thread", "type": "thread.started"}
                ),
                canonical_json_bytes({"type": "turn.started"}),
                canonical_json_bytes(
                    {
                        "message": CODEX_MODEL_CAPACITY_ERROR_MESSAGE,
                        "type": "error",
                    }
                ),
                canonical_json_bytes(
                    {
                        "item": {
                            "id": "capacity-todo",
                            "type": "todo_list",
                        },
                        "type": "item.completed",
                    }
                ),
                canonical_json_bytes(
                    {
                        "error": {
                            "message": CODEX_MODEL_CAPACITY_ERROR_MESSAGE,
                        },
                        "type": "turn.failed",
                    }
                ),
            )
        ) + b"\n"
        exact = _ProcessCapture(1, capacity_events, b"", 1, False, (), "")
        self.assertTrue(
            self.base_worker._is_transient_model_capacity_failure(exact)
        )

        stderr_only = _ProcessCapture(
            1,
            b"",
            CODEX_MODEL_CAPACITY_ERROR_MESSAGE.encode("utf-8"),
            1,
            False,
            (),
            "",
        )
        wrong_exit = replace(exact, exit_code=0)
        completed_after_failure = replace(
            exact,
            stdout=capacity_events
            + canonical_json_bytes({"type": "turn.completed"})
            + b"\n",
        )
        unrelated_error = replace(
            exact,
            stdout=canonical_json_bytes(
                {"message": "another provider failure", "type": "error"}
            )
            + b"\n"
            + capacity_events,
        )
        for label, process in (
            ("stderr-only", stderr_only),
            ("successful-exit", wrong_exit),
            ("nonterminal-failure", completed_after_failure),
            ("additional-failure", unrelated_error),
        ):
            with self.subTest(label=label):
                self.assertFalse(
                    self.base_worker._is_transient_model_capacity_failure(
                        process
                    )
                )

    def test_over_limit_restore_fails_before_launch_and_cleans_scratch(self) -> None:
        parent = self.parent_checkpoint()
        boundary = _FakeAdaptiveCodexBoundary(
            self.base_worker,
            input_checkpoint=parent,
            checkpoint_limits=AdaptiveCheckpointLimits(
                max_files=1,
                max_directories=1,
                max_file_bytes=4,
                max_total_bytes=4,
            ),
        )
        envelope, inputs = self.action_with_checkpoint(parent)
        result = self.run_boundary(
            boundary,
            envelope=envelope,
            inputs=inputs,
        )

        self.assertFalse(result.succeeded)
        self.assertEqual(result.telemetry.status, "launch_failed")
        self.assertEqual(boundary.launch_count, 0)
        self.assertEqual(result.outputs, ())
        self.assert_scratch_removed()

    def test_unsuccessful_run_does_not_invent_outputs_and_cleans_scratch(self) -> None:
        def leave_note(work: Path) -> None:
            (work / "partial.txt").write_bytes(b"partial work")

        boundary = _FakeAdaptiveCodexBoundary(
            self.base_worker,
            workspace_writer=leave_note,
            exit_code=3,
        )
        result = self.run_boundary(boundary)

        self.assertFalse(result.succeeded)
        self.assertEqual(result.telemetry.status, "process_failed")
        self.assertEqual(result.outputs, ())
        self.assertFalse(
            any(
                artifact.media_type
                in {
                    ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE,
                    ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE,
                }
                for artifact in result.retained_artifacts
            )
        )
        restored = self.restore_recovery_workspace(
            result,
            "process-failure-recovery",
        )
        self.assertEqual((restored / "partial.txt").read_bytes(), b"partial work")
        recovery_manifest = next(
            artifact
            for artifact in result.retained_artifacts
            if artifact.media_type
            == ADAPTIVE_ATTEMPT_WORKSPACE_MANIFEST_MEDIA_TYPE
        )
        self.assertEqual(
            AdaptiveWorkspaceCheckpointManifest.from_bytes(
                recovery_manifest.payload
            ).authority,
            "none",
        )
        self.assertEqual(result.outputs, ())

        class StaticBoundary:
            def run(boundary_self, envelope, resolved_inputs):  # type: ignore[no-untyped-def]
                del boundary_self, envelope, resolved_inputs
                return result

        worker_identity = digest("failed-adaptive-worker")
        checker = AdaptiveResearchPacketChecker(
            expected_worker_identity_digest=worker_identity,
            implementation_identity_digest=digest("failed-adaptive-checker"),
        )
        action = ProposedResearchAction(
            ResearchActionBinding(
                node_envelope_digest=self.envelope.payload_digest,
                adapter_id="adaptive-node-v1",
                action_kind="adaptive-research",
                strategy_id="adaptive-codex-v1",
                worker_identity_digest=worker_identity,
                checker_capability=checker.capability,
                checker_identity_digest=checker.checker_identity_digest,
            ).with_digest(),
            self.envelope,
        )
        store = FilesystemContentAddressedStore(self.root / "failed-store")
        attempt = CodexCliResearchExecutor(
            StaticBoundary(),
            worker_identity_digest=worker_identity,
            store=store,
            checkers={checker.checker_identity_digest: checker},
        ).execute(action, self.inputs)
        self.assertIsNotNone(attempt.submission)
        assert attempt.submission is not None
        self.assertFalse(attempt.submission.authority)
        self.assertEqual(len(attempt.submission.outputs), 1)
        self.assertEqual(
            attempt.submission.outputs[0].media_type,
            CODEX_RUN_OBSERVATION_MEDIA_TYPE,
        )
        for artifact in result.retained_artifacts:
            if artifact.path.startswith("recovery/workspace/"):
                self.assertTrue(store.contains_quarantined(artifact.payload_digest))
                self.assertFalse(store.contains(artifact.payload_digest))
        self.assert_scratch_removed()

    def test_failed_workspace_capacity_or_unsafe_shape_preserves_original_failure(
        self,
    ) -> None:
        def oversized(work: Path) -> None:
            (work / "oversized.txt").write_bytes(b"12345")

        oversized_boundary = _FakeAdaptiveCodexBoundary(
            self.base_worker,
            checkpoint_limits=AdaptiveCheckpointLimits(
                max_files=1,
                max_directories=1,
                max_file_bytes=4,
                max_total_bytes=4,
            ),
            workspace_writer=oversized,
            exit_code=3,
        )
        oversized_result = self.run_boundary(oversized_boundary)
        self.assertFalse(oversized_result.succeeded)
        self.assertEqual(oversized_result.telemetry.status, "process_failed")
        self.assertIn("codex-exit:3", oversized_result.telemetry.diagnostic)
        self.assertIn(
            "adaptive-attempt-workspace-omitted:AdaptiveCheckpointCapacityError",
            oversized_result.telemetry.diagnostic,
        )
        self.assertFalse(
            any(
                artifact.media_type
                in {
                    ADAPTIVE_ATTEMPT_WORKSPACE_MANIFEST_MEDIA_TYPE,
                    ADAPTIVE_ATTEMPT_WORKSPACE_BLOB_MEDIA_TYPE,
                }
                for artifact in oversized_result.retained_artifacts
            )
        )
        self.assertEqual(oversized_result.outputs, ())
        self.assert_scratch_removed()

        def unsafe(work: Path) -> None:
            os.symlink("missing", work / "unsafe-link")

        unsafe_boundary = _FakeAdaptiveCodexBoundary(
            self.base_worker,
            workspace_writer=unsafe,
            exit_code=7,
        )
        unsafe_result = self.run_boundary(unsafe_boundary)
        self.assertFalse(unsafe_result.succeeded)
        self.assertEqual(unsafe_result.telemetry.status, "process_failed")
        self.assertIn("codex-exit:7", unsafe_result.telemetry.diagnostic)
        self.assertIn(
            "adaptive-attempt-workspace-omitted:AdaptiveCodexError",
            unsafe_result.telemetry.diagnostic,
        )
        self.assertEqual(unsafe_result.outputs, ())
        self.assert_scratch_removed()


if __name__ == "__main__":
    unittest.main()
