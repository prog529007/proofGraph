from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchSubmission,
    ResearchToolPolicy,
)
from proofgraph_research.adaptive_codex import AdaptiveWorkspaceCheckpoint
from proofgraph_research.adaptive_packet import (
    ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
    ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE,
    ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE,
    AdaptiveBlocker,
    AdaptiveCitation,
    AdaptiveExecutionBinding,
    AdaptiveIntentBudgetHint,
    AdaptivePacketError,
    AdaptivePacketStatus,
    AdaptiveProgressClaim,
    AdaptiveResearchPacket,
    AdaptiveResearchPacketChecker,
    AdaptiveSuccessorIntent,
    AdaptiveSuccessorIntentKind,
    adaptive_research_packet_checker_identity,
)
from proofgraph_research.models import ResearchCheckVerdict
from proofgraph_research.protocols import ResearchChecker


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class AdaptivePacketFixture(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="proofgraph-adaptive-packet-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.target = b"Exact theorem target"
        self.context_a = b"Exact parent result"
        self.context_b = b"Exact graph context manifest"
        self.target_digest = sha256_digest(self.target)
        self.exploration_digest = digest("exploration")
        self.node_digest = digest("adaptive-node")
        self.campaign_digest = digest("child-campaign")
        self.worker_digest = digest("worker")
        self.dependencies = tuple(sorted((digest("dep-one"), digest("dep-two"))))
        self.execution_binding = AdaptiveExecutionBinding(
            exploration_digest=self.exploration_digest,
            node_digest=self.node_digest,
            child_campaign_digest=self.campaign_digest,
            allowed_dependency_node_digests=self.dependencies,
        )
        self.context_digests = tuple(
            sorted(
                (
                    sha256_digest(self.context_a),
                    sha256_digest(self.context_b),
                    self.execution_binding.payload_digest,
                )
            )
        )
        self.inputs = {
            self.target_digest: self.target,
            sha256_digest(self.context_a): self.context_a,
            sha256_digest(self.context_b): self.context_b,
            self.execution_binding.payload_digest: self.execution_binding.to_bytes(),
        }
        self.envelope = ResearchNodeEnvelope(
            node_id="adaptive-packet-node",
            frontier_digest=digest("frontier"),
            target_digest=self.target_digest,
            context_digests=self.context_digests,
            instruction="Explore the exact adaptive node and return one packet.",
            budget=ResearchResourceBudget(
                max_output_blobs=4,
                max_output_blob_bytes=1024 * 1024,
                max_total_output_bytes=4 * 1024 * 1024,
                max_wall_time_ms=60_000,
                max_peak_memory_bytes=1 << 30,
                max_tool_calls=32,
                max_network_requests=16,
            ),
            tool_policy=ResearchToolPolicy(
                sandbox_policy_digest=digest("sandbox"),
                allowed_tool_ids=("codex.command_execution", "codex.web_search"),
            ),
            network_policy=ResearchNetworkPolicy(mode="unrestricted"),
        )
        work = self.root / "work"
        work.mkdir()
        (work / "notes.md").write_bytes(b"checkpointed proof notes\n")
        (work / "copy.md").write_bytes(b"checkpointed proof notes\n")
        self.checkpoint = AdaptiveWorkspaceCheckpoint.capture(
            work,
            source_node_digest=self.node_digest,
        )
        self.checkpoint_output = ResearchOutputBlob.capture(
            ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE,
            self.checkpoint.manifest_bytes,
        )
        self.checkpoint_blob_outputs = tuple(
            ResearchOutputBlob.capture(
                ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE,
                payload,
            )
            for _digest, payload in sorted(self.checkpoint.blob_payloads().items())
        )
        self.checker = AdaptiveResearchPacketChecker(
            expected_worker_identity_digest=self.worker_digest,
            implementation_identity_digest=digest("checker-implementation"),
        )

    def budget_hint(self) -> AdaptiveIntentBudgetHint:
        return AdaptiveIntentBudgetHint(
            max_wall_time_ms=30 * 60 * 1000,
            max_tool_calls=128,
            max_search_events=64,
            max_output_bytes=4 * 1024 * 1024,
        )

    def intent(
        self,
        local_id: str,
        kind: AdaptiveSuccessorIntentKind,
        *,
        existing: tuple[str, ...] = (),
        siblings: tuple[str, ...] = (),
    ) -> AdaptiveSuccessorIntent:
        return AdaptiveSuccessorIntent(
            local_id=local_id,
            kind=kind,
            objective=f"Investigate the {kind.value} direction for {local_id}.",
            expected_output=f"A checked {kind.value} research memo.",
            rationale=f"The current packet identifies a useful {kind.value} direction.",
            priority_hint=700,
            budget_hint=self.budget_hint(),
            existing_dependency_node_digests=existing,
            local_sibling_dependency_ids=siblings,
        )

    def intents(self) -> tuple[AdaptiveSuccessorIntent, ...]:
        return (
            self.intent(
                "critic_lane",
                AdaptiveSuccessorIntentKind.CRITIC,
                existing=(self.dependencies[0],),
            ),
            self.intent(
                "repair_lane",
                AdaptiveSuccessorIntentKind.REPAIR,
                siblings=("critic_lane",),
            ),
            self.intent(
                "continuation_lane",
                AdaptiveSuccessorIntentKind.CONTINUATION,
            ),
            self.intent(
                "alternative_lane",
                AdaptiveSuccessorIntentKind.ALTERNATIVE,
            ),
            self.intent(
                "counterexample_lane",
                AdaptiveSuccessorIntentKind.COUNTEREXAMPLE,
            ),
            self.intent(
                "formalization_lane",
                AdaptiveSuccessorIntentKind.FORMALIZATION,
            ),
            self.intent(
                "join_lane",
                AdaptiveSuccessorIntentKind.JOIN,
                siblings=("continuation_lane", "formalization_lane"),
            ),
            self.intent(
                "deepen_lane",
                AdaptiveSuccessorIntentKind.DEEPEN,
            ),
            self.intent(
                "verify_lane",
                AdaptiveSuccessorIntentKind.VERIFY,
            ),
            self.intent(
                "assumptions_lane",
                AdaptiveSuccessorIntentKind.ASSUMPTION_ANALYSIS,
            ),
            self.intent(
                "literature_lane",
                AdaptiveSuccessorIntentKind.LITERATURE,
            ),
            self.intent(
                "generalize_lane",
                AdaptiveSuccessorIntentKind.GENERALIZE,
            ),
            self.intent(
                "synthesize_lane",
                AdaptiveSuccessorIntentKind.SYNTHESIZE,
            ),
        )

    def packet(
        self,
        *,
        status: AdaptivePacketStatus = AdaptivePacketStatus.PROGRESS,
        checkpoint_digest: str | None | object = ...,  # sentinel
        successor_intents: tuple[AdaptiveSuccessorIntent, ...] | None = None,
        blockers: tuple[AdaptiveBlocker, ...] | None = None,
        **changes: object,
    ) -> AdaptiveResearchPacket:
        if checkpoint_digest is ...:
            selected_checkpoint: str | None = self.checkpoint_output.payload_digest
        else:
            selected_checkpoint = checkpoint_digest  # type: ignore[assignment]
        citation = AdaptiveCitation(
            citation_id="source_one",
            title="Synthetic source for the adaptive packet test",
            url="https://example.test/paper",
            locator="Lemma 3",
            retrieved_payload_digest=digest("retrieved-source"),
        )
        claim = AdaptiveProgressClaim(
            claim_id="reduction_found",
            statement="The target reduces to two explicit finite obligations.",
            basis="The reduction was checked against the exact target and parent context.",
            related_input_digests=(self.target_digest,),
            citation_ids=("source_one",),
        )
        default_blockers = (
            AdaptiveBlocker(
                code="remaining_case",
                description="One boundary case remains unresolved.",
                related_input_digests=(self.context_digests[0],),
            ),
        )
        values: dict[str, object] = {
            "exploration_digest": self.exploration_digest,
            "node_digest": self.node_digest,
            "child_campaign_digest": self.campaign_digest,
            "node_envelope_digest": self.envelope.payload_digest,
            "target_input_digest": self.target_digest,
            "context_input_digests": self.context_digests,
            "status": status,
            "summary": "Made a concrete reduction and proposed independent follow-ups.",
            "progress_claims": (claim,),
            "blockers": default_blockers if blockers is None else blockers,
            "citations": (citation,),
            "workspace_checkpoint_output_digest": selected_checkpoint,
            "successor_intents": (
                self.intents() if successor_intents is None else successor_intents
            ),
        }
        values.update(changes)
        return AdaptiveResearchPacket(**values)  # type: ignore[arg-type]

    def submission(
        self,
        packet: AdaptiveResearchPacket,
        *,
        envelope: ResearchNodeEnvelope | None = None,
        include_checkpoint: bool = True,
        worker_digest: str | None = None,
        extra_outputs: tuple[ResearchOutputBlob, ...] = (),
    ) -> ResearchSubmission:
        selected_envelope = self.envelope if envelope is None else envelope
        packet_output = ResearchOutputBlob.capture(
            ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
            packet.to_bytes(),
        )
        outputs = [packet_output]
        if include_checkpoint:
            outputs.append(self.checkpoint_output)
            outputs.extend(self.checkpoint_blob_outputs)
        outputs.extend(extra_outputs)
        return ResearchSubmission(
            node_envelope_digest=selected_envelope.payload_digest,
            worker_identity_digest=worker_digest or self.worker_digest,
            outputs=tuple(outputs),
        )


class AdaptivePacketSchemaTests(AdaptivePacketFixture):
    def test_execution_binding_is_canonical_and_authority_none(self) -> None:
        payload = self.execution_binding.to_bytes()
        self.assertEqual(payload, canonical_json_bytes(json.loads(payload)))
        self.assertEqual(AdaptiveExecutionBinding.from_bytes(payload), self.execution_binding)
        self.assertEqual(self.execution_binding.authority_effect, "none")
        self.assertFalse(self.execution_binding.authority)
        self.assertFalse(self.execution_binding.closure_created)
        self.assertFalse(self.execution_binding.authoritative_status_created)

        raw = self.execution_binding.to_dict()
        raw["authority"] = True
        with self.assertRaisesRegex(AdaptivePacketError, "constants changed"):
            AdaptiveExecutionBinding.from_bytes(canonical_json_bytes(raw))

    def test_canonical_round_trip_supports_all_graph_native_intent_kinds(self) -> None:
        packet = self.packet()
        payload = packet.to_bytes()
        self.assertEqual(payload, canonical_json_bytes(json.loads(payload)))
        self.assertEqual(AdaptiveResearchPacket.from_bytes(payload), packet)
        self.assertEqual(packet.authority_effect, "none")
        self.assertFalse(packet.authority)
        self.assertFalse(packet.closure_created)
        self.assertFalse(packet.authoritative_status_created)
        self.assertEqual(
            tuple(intent.kind for intent in packet.successor_intents),
            (
                AdaptiveSuccessorIntentKind.CRITIC,
                AdaptiveSuccessorIntentKind.REPAIR,
                AdaptiveSuccessorIntentKind.CONTINUATION,
                AdaptiveSuccessorIntentKind.ALTERNATIVE,
                AdaptiveSuccessorIntentKind.COUNTEREXAMPLE,
                AdaptiveSuccessorIntentKind.FORMALIZATION,
                AdaptiveSuccessorIntentKind.JOIN,
                AdaptiveSuccessorIntentKind.DEEPEN,
                AdaptiveSuccessorIntentKind.VERIFY,
                AdaptiveSuccessorIntentKind.ASSUMPTION_ANALYSIS,
                AdaptiveSuccessorIntentKind.LITERATURE,
                AdaptiveSuccessorIntentKind.GENERALIZE,
                AdaptiveSuccessorIntentKind.SYNTHESIZE,
            ),
        )

    def test_sibling_references_are_backward_only_and_repair_binds_a_critic(self) -> None:
        forward = self.intent(
            "join_first",
            AdaptiveSuccessorIntentKind.JOIN,
            siblings=("later_one", "later_two"),
        )
        later_one = self.intent(
            "later_one",
            AdaptiveSuccessorIntentKind.CONTINUATION,
        )
        later_two = self.intent(
            "later_two",
            AdaptiveSuccessorIntentKind.FORMALIZATION,
        )
        with self.assertRaisesRegex(AdaptivePacketError, "prior intents"):
            self.packet(successor_intents=(forward, later_one, later_two))

        alternative = self.intent(
            "alternative_first",
            AdaptiveSuccessorIntentKind.ALTERNATIVE,
        )
        repair = self.intent(
            "repair_second",
            AdaptiveSuccessorIntentKind.REPAIR,
            siblings=("alternative_first",),
        )
        with self.assertRaisesRegex(AdaptivePacketError, "prior critic"):
            self.packet(successor_intents=(alternative, repair))

        with self.assertRaisesRegex(AdaptivePacketError, "at least two"):
            self.intent(
                "bad_join",
                AdaptiveSuccessorIntentKind.JOIN,
                siblings=("only_one",),
            )

    def test_authority_root_worker_checker_and_campaign_selection_are_forbidden(self) -> None:
        raw = self.packet().to_dict()
        raw["authority"] = True
        with self.assertRaisesRegex(AdaptivePacketError, "constants changed"):
            AdaptiveResearchPacket.from_bytes(canonical_json_bytes(raw))

        for forbidden, value in (
            ("worker_identity_digest", digest("chosen-worker")),
            ("checker_identity_digest", digest("chosen-checker")),
            ("campaign_digest", digest("chosen-campaign")),
            ("root_node_digest", digest("chosen-root")),
        ):
            raw = self.packet().to_dict()
            raw["successor_intents"][0][forbidden] = value
            with self.subTest(forbidden=forbidden):
                with self.assertRaisesRegex(AdaptivePacketError, "inexact fields"):
                    AdaptiveResearchPacket.from_bytes(canonical_json_bytes(raw))

        raw = self.packet().to_dict()
        raw["successor_intents"][0]["kind"] = "root"
        with self.assertRaisesRegex(AdaptivePacketError, "unsupported"):
            AdaptiveResearchPacket.from_bytes(canonical_json_bytes(raw))

        raw = self.packet().to_dict()
        raw["action_digest"] = digest("model-selected-action")
        with self.assertRaisesRegex(AdaptivePacketError, "inexact fields"):
            AdaptiveResearchPacket.from_bytes(canonical_json_bytes(raw))

    def test_packet_rejects_noncanonical_duplicate_and_unbound_claim_references(self) -> None:
        packet = self.packet()
        duplicate = packet.to_bytes()[:-1] + b',"authority":false}'
        with self.assertRaisesRegex(AdaptivePacketError, "strict JSON"):
            AdaptiveResearchPacket.from_bytes(duplicate)
        pretty = json.dumps(packet.to_dict(), indent=2).encode("utf-8")
        with self.assertRaisesRegex(AdaptivePacketError, "not canonical"):
            AdaptiveResearchPacket.from_bytes(pretty)

        bad_claim = AdaptiveProgressClaim(
            claim_id="bad_claim",
            statement="This names bytes outside the node inputs.",
            basis="No valid basis exists.",
            related_input_digests=(digest("unknown-input"),),
        )
        with self.assertRaisesRegex(AdaptivePacketError, "unbound input"):
            self.packet(progress_claims=(bad_claim,))

    def test_status_specific_honesty_requirements_are_structural(self) -> None:
        for status in (
            AdaptivePacketStatus.BLOCKED,
            AdaptivePacketStatus.EXHAUSTED,
            AdaptivePacketStatus.INCONCLUSIVE,
        ):
            with self.subTest(status=status):
                with self.assertRaisesRegex(AdaptivePacketError, "requires blockers"):
                    self.packet(status=status, blockers=())
        with self.assertRaisesRegex(AdaptivePacketError, "requires progress claims"):
            self.packet(
                status=AdaptivePacketStatus.CANDIDATE,
                progress_claims=(),
            )
        with self.assertRaisesRegex(AdaptivePacketError, "claims or successor"):
            self.packet(
                status=AdaptivePacketStatus.PROGRESS,
                progress_claims=(),
                successor_intents=(),
            )


class AdaptivePacketCheckerTests(AdaptivePacketFixture):
    def test_checker_identity_is_static_and_excludes_dynamic_node_state(self) -> None:
        other = AdaptiveResearchPacketChecker(
            expected_worker_identity_digest=self.worker_digest,
            implementation_identity_digest=digest("checker-implementation"),
        )
        expected = adaptive_research_packet_checker_identity(
            implementation_identity_digest=digest("checker-implementation"),
            expected_worker_identity_digest=self.worker_digest,
        )
        self.assertEqual(self.checker.checker_identity_digest, expected)
        self.assertEqual(other.checker_identity_digest, expected)

        different_worker = AdaptiveResearchPacketChecker(
            expected_worker_identity_digest=digest("different-worker"),
            implementation_identity_digest=digest("checker-implementation"),
        )
        self.assertNotEqual(
            different_worker.checker_identity_digest,
            self.checker.checker_identity_digest,
        )

        # The same checker instance validates a second node/campaign when the
        # action carries that node's exact execution binding.
        second_binding = AdaptiveExecutionBinding(
            exploration_digest=digest("second-exploration"),
            node_digest=digest("second-node"),
            child_campaign_digest=digest("second-campaign"),
            allowed_dependency_node_digests=(),
        )
        base_contexts = (sha256_digest(self.context_a), sha256_digest(self.context_b))
        second_envelope = replace(
            self.envelope,
            node_id="adaptive-packet-second-node",
            context_digests=tuple(
                sorted((*base_contexts, second_binding.payload_digest))
            ),
        )
        second_packet = replace(
            self.packet(
                checkpoint_digest=None,
                blockers=(),
                successor_intents=(),
            ),
            exploration_digest=second_binding.exploration_digest,
            node_digest=second_binding.node_digest,
            child_campaign_digest=second_binding.child_campaign_digest,
            node_envelope_digest=second_envelope.payload_digest,
            context_input_digests=second_envelope.context_digests,
        )
        second_inputs = {
            self.target_digest: self.target,
            sha256_digest(self.context_a): self.context_a,
            sha256_digest(self.context_b): self.context_b,
            second_binding.payload_digest: second_binding.to_bytes(),
        }
        accepted = self.checker.check(
            second_envelope,
            self.submission(
                second_packet,
                envelope=second_envelope,
                include_checkpoint=False,
            ),
            second_inputs,
        )
        self.assertEqual(accepted.verdict, ResearchCheckVerdict.VALID_CANDIDATE)

    def test_checker_rejects_missing_duplicate_and_swapped_execution_bindings(self) -> None:
        base_contexts = tuple(
            sorted((sha256_digest(self.context_a), sha256_digest(self.context_b)))
        )

        missing_envelope = replace(self.envelope, context_digests=base_contexts)
        missing_inputs = {
            digest_value: self.inputs[digest_value]
            for digest_value in (self.target_digest, *base_contexts)
        }
        missing_packet = replace(
            self.packet(checkpoint_digest=None, blockers=()),
            node_envelope_digest=missing_envelope.payload_digest,
            context_input_digests=missing_envelope.context_digests,
        )
        missing = self.checker.check(
            missing_envelope,
            self.submission(
                missing_packet,
                envelope=missing_envelope,
                include_checkpoint=False,
            ),
            missing_inputs,
        )
        self.assertEqual(
            missing.reason_codes,
            ("adaptive-packet-execution-binding-invalid",),
        )

        other_binding = AdaptiveExecutionBinding(
            exploration_digest=digest("other-exploration"),
            node_digest=digest("other-node"),
            child_campaign_digest=digest("other-campaign"),
            allowed_dependency_node_digests=(),
        )
        duplicate_contexts = tuple(
            sorted((*self.context_digests, other_binding.payload_digest))
        )
        duplicate_envelope = replace(
            self.envelope,
            context_digests=duplicate_contexts,
        )
        duplicate_inputs = dict(self.inputs)
        duplicate_inputs[other_binding.payload_digest] = other_binding.to_bytes()
        duplicate_packet = replace(
            self.packet(checkpoint_digest=None, blockers=()),
            node_envelope_digest=duplicate_envelope.payload_digest,
            context_input_digests=duplicate_envelope.context_digests,
        )
        duplicate = self.checker.check(
            duplicate_envelope,
            self.submission(
                duplicate_packet,
                envelope=duplicate_envelope,
                include_checkpoint=False,
            ),
            duplicate_inputs,
        )
        self.assertEqual(
            duplicate.reason_codes,
            ("adaptive-packet-execution-binding-invalid",),
        )

        swapped_contexts = tuple(sorted((*base_contexts, other_binding.payload_digest)))
        swapped_envelope = replace(self.envelope, context_digests=swapped_contexts)
        swapped_inputs = {
            self.target_digest: self.target,
            sha256_digest(self.context_a): self.context_a,
            sha256_digest(self.context_b): self.context_b,
            other_binding.payload_digest: other_binding.to_bytes(),
        }
        swapped_packet = replace(
            self.packet(checkpoint_digest=None, blockers=()),
            node_envelope_digest=swapped_envelope.payload_digest,
            context_input_digests=swapped_envelope.context_digests,
        )
        swapped = self.checker.check(
            swapped_envelope,
            self.submission(
                swapped_packet,
                envelope=swapped_envelope,
                include_checkpoint=False,
            ),
            swapped_inputs,
        )
        self.assertEqual(
            swapped.reason_codes,
            ("adaptive-packet-causal-binding-invalid",),
        )

    def test_checker_accepts_one_exact_packet_and_bound_checkpoint(self) -> None:
        packet = self.packet()
        submission = self.submission(packet)
        outcome = self.checker.check(self.envelope, submission, self.inputs)

        self.assertIsInstance(self.checker, ResearchChecker)
        self.assertEqual(outcome.verdict, ResearchCheckVerdict.VALID_CANDIDATE)
        self.assertEqual(
            outcome.checked_output_digests,
            tuple(
                sorted(
                    (
                        sha256_digest(packet.to_bytes()),
                        self.checkpoint_output.payload_digest,
                        *(item.payload_digest for item in self.checkpoint_blob_outputs),
                    )
                )
            ),
        )
        self.assertEqual(outcome.reason_codes, ("adaptive-research-packet-valid",))

    def test_checker_accepts_packet_without_checkpoint_and_marks_honest_stops_inconclusive(
        self,
    ) -> None:
        no_checkpoint = self.packet(checkpoint_digest=None)
        outcome = self.checker.check(
            self.envelope,
            self.submission(no_checkpoint, include_checkpoint=False),
            self.inputs,
        )
        self.assertEqual(outcome.verdict, ResearchCheckVerdict.VALID_CANDIDATE)
        self.assertEqual(outcome.checked_output_digests, (no_checkpoint.payload_digest,))

        for status in (
            AdaptivePacketStatus.BLOCKED,
            AdaptivePacketStatus.EXHAUSTED,
            AdaptivePacketStatus.INCONCLUSIVE,
        ):
            with self.subTest(status=status):
                packet = self.packet(status=status, checkpoint_digest=None)
                outcome = self.checker.check(
                    self.envelope,
                    self.submission(packet, include_checkpoint=False),
                    self.inputs,
                )
                self.assertEqual(outcome.verdict, ResearchCheckVerdict.INCONCLUSIVE)
                self.assertEqual(outcome.checked_output_digests, (packet.payload_digest,))
                self.assertEqual(
                    outcome.reason_codes,
                    (f"adaptive-packet-{status.value}",),
                )

    def test_checker_rejects_wrong_worker_inputs_and_exact_causal_bindings(self) -> None:
        packet = self.packet()
        wrong_worker = self.checker.check(
            self.envelope,
            self.submission(packet, worker_digest=digest("other-worker")),
            self.inputs,
        )
        self.assertEqual(wrong_worker.verdict, ResearchCheckVerdict.INVALID_CANDIDATE)
        self.assertEqual(
            wrong_worker.reason_codes,
            ("adaptive-packet-worker-binding-invalid",),
        )

        tampered_inputs = dict(self.inputs)
        tampered_inputs[self.target_digest] = b"tampered target"
        invalid_inputs = self.checker.check(
            self.envelope,
            self.submission(packet),
            tampered_inputs,
        )
        self.assertEqual(
            invalid_inputs.reason_codes,
            ("adaptive-packet-input-binding-invalid",),
        )

        wrong_campaign = replace(
            packet,
            child_campaign_digest=digest("other-campaign"),
        )
        invalid_binding = self.checker.check(
            self.envelope,
            self.submission(wrong_campaign),
            self.inputs,
        )
        self.assertEqual(
            invalid_binding.reason_codes,
            ("adaptive-packet-causal-binding-invalid",),
        )

        unknown_dependency = self.intent(
            "unknown_dependency",
            AdaptiveSuccessorIntentKind.CONTINUATION,
            existing=(digest("not-in-exploration"),),
        )
        packet = self.packet(successor_intents=(unknown_dependency,))
        invalid_dependency = self.checker.check(
            self.envelope,
            self.submission(packet),
            self.inputs,
        )
        self.assertEqual(
            invalid_dependency.reason_codes,
            ("adaptive-packet-causal-binding-invalid",),
        )

    def test_checker_checkpoint_presence_identity_and_source_are_exact(self) -> None:
        packet = self.packet()
        missing = self.checker.check(
            self.envelope,
            self.submission(packet, include_checkpoint=False),
            self.inputs,
        )
        self.assertEqual(
            missing.reason_codes,
            ("adaptive-packet-checkpoint-output-missing",),
        )

        packet_output = ResearchOutputBlob.capture(
            ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
            packet.to_bytes(),
        )
        missing_blob_submission = ResearchSubmission(
            node_envelope_digest=self.envelope.payload_digest,
            worker_identity_digest=self.worker_digest,
            outputs=(packet_output, self.checkpoint_output),
        )
        missing_blob = self.checker.check(
            self.envelope,
            missing_blob_submission,
            self.inputs,
        )
        self.assertEqual(
            missing_blob.reason_codes,
            ("adaptive-packet-checkpoint-blob-inventory-invalid",),
        )

        duplicate_blob_submission = ResearchSubmission(
            node_envelope_digest=self.envelope.payload_digest,
            worker_identity_digest=self.worker_digest,
            outputs=(
                packet_output,
                self.checkpoint_output,
                *self.checkpoint_blob_outputs,
                self.checkpoint_blob_outputs[0],
            ),
        )
        duplicate_blob = self.checker.check(
            self.envelope,
            duplicate_blob_submission,
            self.inputs,
        )
        self.assertEqual(
            duplicate_blob.reason_codes,
            ("adaptive-packet-checkpoint-blob-inventory-invalid",),
        )

        no_checkpoint = self.packet(checkpoint_digest=None)
        unbound = self.checker.check(
            self.envelope,
            self.submission(no_checkpoint, include_checkpoint=True),
            self.inputs,
        )
        self.assertEqual(
            unbound.reason_codes,
            ("adaptive-packet-unbound-checkpoint-output",),
        )

        wrong_work = self.root / "wrong-work"
        wrong_work.mkdir()
        (wrong_work / "state.txt").write_bytes(b"wrong source")
        wrong_checkpoint = AdaptiveWorkspaceCheckpoint.capture(
            wrong_work,
            source_node_digest=digest("other-node"),
        )
        wrong_output = ResearchOutputBlob.capture(
            ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE,
            wrong_checkpoint.manifest_bytes,
        )
        wrong_blobs = tuple(
            ResearchOutputBlob.capture(
                ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE,
                payload,
            )
            for _digest, payload in sorted(wrong_checkpoint.blob_payloads().items())
        )
        packet = self.packet(
            checkpoint_digest=wrong_output.payload_digest,
        )
        submission = ResearchSubmission(
            node_envelope_digest=self.envelope.payload_digest,
            worker_identity_digest=self.worker_digest,
            outputs=(
                ResearchOutputBlob.capture(
                    ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
                    packet.to_bytes(),
                ),
                wrong_output,
                *wrong_blobs,
            ),
        )
        invalid = self.checker.check(self.envelope, submission, self.inputs)
        self.assertEqual(
            invalid.reason_codes,
            ("adaptive-packet-checkpoint-invalid",),
        )

    def test_checker_model_shape_failures_return_reason_codes_without_throwing(self) -> None:
        malformed = ResearchSubmission(
            node_envelope_digest=self.envelope.payload_digest,
            worker_identity_digest=self.worker_digest,
            outputs=(
                ResearchOutputBlob.capture(
                    ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
                    b'{"not":"the packet"}',
                ),
            ),
        )
        outcome = self.checker.check(self.envelope, malformed, self.inputs)
        self.assertEqual(outcome.verdict, ResearchCheckVerdict.INVALID_CANDIDATE)
        self.assertEqual(outcome.reason_codes, ("adaptive-packet-schema-invalid",))

        duplicate_packet = ResearchOutputBlob.capture(
            ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
            self.packet().to_bytes(),
        )
        duplicate_shape = ResearchSubmission(
            node_envelope_digest=self.envelope.payload_digest,
            worker_identity_digest=self.worker_digest,
            outputs=(duplicate_packet, duplicate_packet),
        )
        outcome = self.checker.check(self.envelope, duplicate_shape, self.inputs)
        self.assertEqual(
            outcome.reason_codes,
            ("adaptive-packet-output-shape-invalid",),
        )

        extra = ResearchOutputBlob.capture(
            "text/plain",
            b"bounded auxiliary proof memo",
        )
        outcome = self.checker.check(
            self.envelope,
            self.submission(self.packet(), extra_outputs=(extra,)),
            self.inputs,
        )
        self.assertEqual(outcome.verdict, ResearchCheckVerdict.VALID_CANDIDATE)
        self.assertNotIn(extra.payload_digest, outcome.checked_output_digests)

        # Even programmer-shaped wrong objects return a checker outcome rather
        # than turning model output validation into a coordinator exception.
        outcome = self.checker.check(  # type: ignore[arg-type]
            self.envelope,
            object(),
            self.inputs,
        )
        self.assertEqual(
            outcome.reason_codes,
            ("adaptive-packet-submission-invalid",),
        )


if __name__ == "__main__":
    unittest.main()
