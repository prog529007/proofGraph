"""Test-only packet producer. Never selected by the live network worker CLI."""

from proofgraph.canonical import sha256_digest
from proofgraph_research.adaptive_codex import AdaptiveCheckpointFile, AdaptiveCheckpointLimits, AdaptiveWorkspaceCheckpointManifest
from proofgraph_research.adaptive_packet import (
    ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE,
    ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE, AdaptiveExecutionBinding,
    AdaptivePacketStatus, AdaptiveProgressClaim, AdaptiveResearchPacket,
)
from proofgraph_research.codex_worker import CodexWorkerResult, CodexWorkerTelemetry


class CheckedPacketFixture:
    def __init__(self, *, on_execute=lambda: None, successor_intents=(), additional_outputs=()):
        self.executions = 0
        self.on_execute = on_execute
        self.successor_intents = successor_intents
        self.additional_outputs = additional_outputs

    def run(self, envelope, resolved_inputs):
        bindings = []
        for payload in resolved_inputs.values():
            try:
                bindings.append(AdaptiveExecutionBinding.from_bytes(payload))
            except ValueError:
                continue
        if len(bindings) != 1:
            raise AssertionError("test worker lost its exact execution binding")
        binding = bindings[0]
        self.executions += 1
        self.on_execute()
        checkpoint = b"theorem networkFixture : True := by trivial\n"
        manifest = AdaptiveWorkspaceCheckpointManifest(source_node_digest=binding.node_digest,
            files=(AdaptiveCheckpointFile(path="network-fixture.lean", payload_digest=sha256_digest(checkpoint),
                size_bytes=len(checkpoint), executable=False),),
            limits=AdaptiveCheckpointLimits(max_files=4, max_directories=4, max_file_bytes=1024, max_total_bytes=4096),
            directory_count=0, total_size_bytes=len(checkpoint))
        manifest_bytes = manifest.to_bytes()
        packet = AdaptiveResearchPacket(exploration_digest=binding.exploration_digest, node_digest=binding.node_digest,
            child_campaign_digest=binding.child_campaign_digest, node_envelope_digest=envelope.payload_digest,
            target_input_digest=envelope.target_digest, context_input_digests=envelope.context_digests,
            status=AdaptivePacketStatus.PROGRESS, summary="Test fixture completed across the network boundary.",
            progress_claims=(AdaptiveProgressClaim(claim_id="fixture_progress", statement="The exact bounded transport fixture completed.",
                basis="Test-only deterministic output, not a model or Lean execution.", related_input_digests=(envelope.target_digest,)),),
            blockers=(), citations=(), workspace_checkpoint_output_digest=sha256_digest(manifest_bytes),
            successor_intents=self.successor_intents)
        outputs = ((ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, packet.to_bytes()),
            (ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE, manifest_bytes),
            (ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE, checkpoint), *self.additional_outputs)
        return CodexWorkerResult(outputs=outputs, retained_artifacts=(),
            telemetry=CodexWorkerTelemetry(status="succeeded", diagnostic="", exit_code=0, wall_time_ms=10,
                timed_out=False, limit_exceeded=None, stdout_bytes=0, stderr_bytes=0, event_count=1,
                tool_calls=1, network_requests=0, output_files=len(outputs), output_bytes=sum(len(payload) for _, payload in outputs)),
            invocation_argv=("test-only-checked-packet-fixture",))
