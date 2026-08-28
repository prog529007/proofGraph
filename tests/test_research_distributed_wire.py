from __future__ import annotations

from dataclasses import replace
import json
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import (
    NO_AUTHORITY,
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchNodeTelemetry,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchToolPolicy,
    wrap_worker_outputs,
)
from proofgraph_research.distributed_contract import (
    ResearchWorkCompletion,
    ResearchWorkOrder,
)
from proofgraph_research.distributed_wire import (
    MAX_COMPLETION_BUNDLE_BYTES,
    MAX_WORK_BUNDLE_BYTES,
    CompletionBundle,
    DistributedWireError,
    WorkBundle,
)
from proofgraph_research.models import (
    CheckedResearchAttempt,
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCheckVerdict,
    bind_check_outcome,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class ResearchDistributedWireTests(unittest.TestCase):
    def setUp(self) -> None:
        self.target = b"distributed-wire-target"
        self.context = b"distributed-wire-context"
        self.target_blob = ResearchOutputBlob.capture(
            "application/octet-stream", self.target
        )
        self.context_blob = ResearchOutputBlob.capture(
            "application/octet-stream", self.context
        )
        self.envelope = ResearchNodeEnvelope(
            node_id="distributed-wire-node",
            frontier_digest=digest("distributed-wire-frontier"),
            target_digest=self.target_blob.payload_digest,
            context_digests=(self.context_blob.payload_digest,),
            instruction="Return one deterministic candidate.",
            budget=ResearchResourceBudget(
                max_output_blobs=2,
                max_output_blob_bytes=1024,
                max_total_output_bytes=2048,
                max_wall_time_ms=1000,
                max_peak_memory_bytes=1024 * 1024,
                max_tool_calls=0,
                max_network_requests=0,
            ),
            tool_policy=ResearchToolPolicy(digest("distributed-wire-sandbox"), ()),
            network_policy=ResearchNetworkPolicy(),
        )
        self.binding = ResearchActionBinding(
            node_envelope_digest=self.envelope.payload_digest,
            adapter_id="distributed-wire-fixture",
            action_kind="search",
            strategy_id="distributed-wire-fixture",
            worker_identity_digest=digest("distributed-wire-worker"),
            checker_capability="distributed-wire-check",
            checker_identity_digest=digest("distributed-wire-checker"),
        ).with_digest()
        self.action = ProposedResearchAction(
            self.binding,
            self.envelope,
            tuple(sorted(
                (self.target_blob, self.context_blob),
                key=lambda item: item.payload_digest,
            )),
        )
        input_digests = tuple(
            sorted((self.target_blob.payload_digest, self.context_blob.payload_digest))
        )
        self.work = ResearchWorkOrder(
            campaign_digest=digest("distributed-wire-campaign"),
            decision_digest=digest("distributed-wire-decision"),
            ordinal=3,
            frontier_digest=self.envelope.frontier_digest,
            coordinator_derivation_identity_digest=digest(
                "distributed-wire-coordinator"
            ),
            action_digest=self.binding.action_digest,
            node_envelope_digest=self.envelope.payload_digest,
            worker_identity_digest=self.binding.worker_identity_digest,
            checker_identity_digest=self.binding.checker_identity_digest,
            input_blob_digests=input_digests,
        ).with_digest()
        self.inputs = {
            self.target_blob.payload_digest: self.target,
            self.context_blob.payload_digest: self.context,
        }
        self.work_bundle = WorkBundle.bind(self.work, self.action, self.inputs)

    def _attempt(self) -> CheckedResearchAttempt:
        action = self.work_bundle.action
        submission = wrap_worker_outputs(
            action.envelope,
            action.binding.worker_identity_digest,
            (
                ("application/octet-stream", b"candidate-one"),
                ("text/plain", b"candidate-two"),
            ),
        )
        check = bind_check_outcome(
            action,
            submission,
            RawResearchCheckOutcome(
                ResearchCheckVerdict.VALID_CANDIDATE,
                (submission.outputs[0].payload_digest,),
                ("distributed-wire-valid",),
            ),
        )
        telemetry = ResearchNodeTelemetry(
            action.envelope.payload_digest,
            action.binding.worker_identity_digest,
            "submitted",
            submission.payload_digest,
            "",
            "measured",
            5,
            4096,
            0,
            0,
        )
        return CheckedResearchAttempt(action, submission, telemetry, check)

    @staticmethod
    def _wire_dict(payload: bytes) -> dict[str, object]:
        result = json.loads(payload.decode("utf-8"))
        assert type(result) is dict
        return result

    def test_work_bundle_round_trip_preserves_work_identity_and_strips_blobs(self) -> None:
        payload = self.work_bundle.to_bytes()
        restored = WorkBundle.from_bytes(payload)

        self.assertEqual(restored, self.work_bundle)
        self.assertEqual(restored.to_bytes(), payload)
        self.assertEqual(restored.work_order.work_digest, self.work.work_digest)
        self.assertEqual(restored.action.binding.action_digest, self.binding.action_digest)
        self.assertEqual(restored.action.new_input_blobs, ())
        self.assertEqual(
            tuple(item.payload_digest for item in restored.input_manifest),
            self.work.input_blob_digests,
        )
        self.assertEqual(
            tuple(item.size_bytes for item in restored.input_manifest),
            tuple(len(self.inputs[item]) for item in self.work.input_blob_digests),
        )
        self.assertEqual(restored.authority_effect, NO_AUTHORITY)
        self.assertFalse(restored.closure_created)
        self.assertFalse(restored.authoritative_status_created)
        # Ordinary input bytes are intentionally not duplicated into the JSON.
        self.assertNotIn("payload_base64", payload.decode("utf-8"))

    def test_separately_transferred_inputs_are_exactly_rehashed(self) -> None:
        self.assertEqual(
            self.work_bundle.require_input_payloads(self.inputs),
            {key: self.inputs[key] for key in self.work.input_blob_digests},
        )
        missing = dict(self.inputs)
        missing.pop(self.target_blob.payload_digest)
        with self.assertRaisesRegex(DistributedWireError, "manifest"):
            self.work_bundle.require_input_payloads(missing)
        wrong = dict(self.inputs)
        wrong[self.target_blob.payload_digest] = b"same-size-but-wrong-bytes"
        with self.assertRaisesRegex(DistributedWireError, "digest or size"):
            self.work_bundle.require_input_payloads(wrong)
        extra = dict(self.inputs)
        extra[digest("unexpected-input")] = b"unexpected"
        with self.assertRaisesRegex(DistributedWireError, "manifest"):
            self.work_bundle.require_input_payloads(extra)

    def test_work_bundle_rejects_manifest_and_action_substitution(self) -> None:
        raw = self._wire_dict(self.work_bundle.to_bytes())
        manifest = raw["input_manifest"]
        assert type(manifest) is list and type(manifest[0]) is dict
        manifest[0]["size_bytes"] += 1
        tampered_size = canonical_json_bytes(raw)
        restored = WorkBundle.from_bytes(tampered_size)
        with self.assertRaisesRegex(DistributedWireError, "digest or size"):
            restored.require_input_payloads(self.inputs)

        raw = self._wire_dict(self.work_bundle.to_bytes())
        binding = raw["action_binding"]
        assert type(binding) is dict
        binding["worker_identity_digest"] = digest("substituted-worker")
        # Its record identity is now invalid even before work cross-binding.
        with self.assertRaises(DistributedWireError):
            WorkBundle.from_bytes(canonical_json_bytes(raw))

        raw = self._wire_dict(self.work_bundle.to_bytes())
        manifest = raw["input_manifest"]
        assert type(manifest) is list and type(manifest[0]) is dict
        manifest[0]["payload_digest"] = digest("substituted-input")
        with self.assertRaisesRegex(DistributedWireError, "manifest"):
            WorkBundle.from_bytes(canonical_json_bytes(raw))

    def test_completion_round_trip_reconstructs_every_exact_component(self) -> None:
        attempt = self._attempt()
        bundle = CompletionBundle.bind(self.work_bundle, attempt)
        payload = bundle.to_bytes()
        restored = CompletionBundle.from_bytes(payload, self.work_bundle)
        restored_attempt = restored.checked_attempt(self.work_bundle)

        self.assertEqual(restored, bundle)
        self.assertEqual(restored.to_bytes(), payload)
        self.assertEqual(restored_attempt, attempt)
        self.assertEqual(
            restored.completion,
            ResearchWorkCompletion.bind(self.work, attempt),
        )
        self.assertEqual(
            restored.completion.completion_digest,
            bundle.completion.completion_digest,
        )
        assert restored.submission is not None
        self.assertEqual(
            tuple(item.payload for item in restored.submission.outputs),
            (b"candidate-one", b"candidate-two"),
        )
        self.assertEqual(restored.authority_effect, NO_AUTHORITY)
        self.assertFalse(restored.closure_created)
        self.assertFalse(restored.authoritative_status_created)

    def test_failed_completion_without_submission_or_check_round_trips(self) -> None:
        action = self.work_bundle.action
        telemetry = ResearchNodeTelemetry(
            action.envelope.payload_digest,
            action.binding.worker_identity_digest,
            "failed",
            None,
            "bounded worker failure",
            "measured",
            7,
            8192,
            0,
            0,
        )
        attempt = CheckedResearchAttempt(action, None, telemetry, None)
        bundle = CompletionBundle.bind(self.work_bundle, attempt)
        restored = CompletionBundle.from_bytes(bundle.to_bytes(), self.work_bundle)

        self.assertIsNone(restored.submission)
        self.assertIsNone(restored.check_result)
        self.assertEqual(restored.checked_attempt(self.work_bundle), attempt)

    def test_completion_rejects_component_and_work_substitution(self) -> None:
        bundle = CompletionBundle.bind(self.work_bundle, self._attempt())
        raw = self._wire_dict(bundle.to_bytes())
        telemetry = raw["telemetry"]
        assert type(telemetry) is dict
        telemetry["diagnostic"] = "tampered telemetry bytes"
        with self.assertRaisesRegex(DistributedWireError, "components"):
            CompletionBundle.from_bytes(canonical_json_bytes(raw), self.work_bundle)

        raw = self._wire_dict(bundle.to_bytes())
        submission = raw["submission"]
        assert type(submission) is dict
        outputs = submission["outputs"]
        assert type(outputs) is list and type(outputs[0]) is dict
        outputs[0]["payload_base64"] = "!!!!"
        with self.assertRaises(DistributedWireError):
            CompletionBundle.from_bytes(canonical_json_bytes(raw), self.work_bundle)

        raw = self._wire_dict(bundle.to_bytes())
        submission = raw["submission"]
        assert type(submission) is dict
        outputs = submission["outputs"]
        assert type(outputs) is list and type(outputs[0]) is dict
        outputs[0]["payload_digest"] = digest("substituted-output")
        with self.assertRaises(DistributedWireError):
            CompletionBundle.from_bytes(canonical_json_bytes(raw), self.work_bundle)

        raw = self._wire_dict(bundle.to_bytes())
        submission = raw["submission"]
        assert type(submission) is dict
        outputs = submission["outputs"]
        assert type(outputs) is list and type(outputs[0]) is dict
        outputs[0]["size_bytes"] += 1
        with self.assertRaises(DistributedWireError):
            CompletionBundle.from_bytes(canonical_json_bytes(raw), self.work_bundle)

        other_work = replace(
            self.work,
            work_digest="",
            decision_digest=digest("another-decision"),
        ).with_digest()
        other_bundle = WorkBundle.bind(other_work, self.action, self.inputs)
        with self.assertRaisesRegex(DistributedWireError, "another work"):
            CompletionBundle.from_bytes(bundle.to_bytes(), other_bundle)

    def test_canonical_top_level_and_exact_fields_are_required(self) -> None:
        payload = self.work_bundle.to_bytes()
        self.assertTrue(payload.startswith(b'{"action_binding"'))
        with self.assertRaisesRegex(DistributedWireError, "canonical"):
            WorkBundle.from_bytes(payload + b"\n")

        duplicate = payload[:-1] + b',"schema_version":1}'
        with self.assertRaisesRegex(DistributedWireError, "strict JSON"):
            WorkBundle.from_bytes(duplicate)

        raw = self._wire_dict(payload)
        raw["unexpected"] = False
        with self.assertRaisesRegex(DistributedWireError, "inexact fields"):
            WorkBundle.from_bytes(canonical_json_bytes(raw))

        raw = self._wire_dict(payload)
        raw["schema_version"] = True
        with self.assertRaisesRegex(DistributedWireError, "schema_version"):
            WorkBundle.from_bytes(canonical_json_bytes(raw))

    def test_bundle_caps_are_checked_before_json_parsing(self) -> None:
        with self.assertRaisesRegex(DistributedWireError, "byte cap"):
            WorkBundle.from_bytes(b"{" + b" " * MAX_WORK_BUNDLE_BYTES)
        with self.assertRaisesRegex(DistributedWireError, "byte cap"):
            CompletionBundle.from_bytes(
                b"{" + b" " * MAX_COMPLETION_BUNDLE_BYTES,
                self.work_bundle,
            )


if __name__ == "__main__":
    unittest.main()
