from __future__ import annotations

import ast
from dataclasses import replace
import json
from pathlib import Path
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import (
    MAX_CONTEXT_DIGESTS,
    MAX_INSTRUCTION_BYTES,
    MAX_OUTPUT_BLOB_BYTES,
    MAX_OUTPUT_BLOBS,
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchNodeTelemetry,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchSchemaError,
    ResearchSubmission,
    ResearchToolPolicy,
    ResearchTranscript,
    ResearchWorker,
    wrap_worker_outputs,
)


ROOT = Path(__file__).resolve().parents[1]


def digest(label: str) -> str:
    return sha256_digest(label.encode("ascii"))


def envelope(
    *,
    max_blobs: int = 3,
    max_blob_bytes: int = 1024,
    max_total_bytes: int = 2048,
) -> ResearchNodeEnvelope:
    return ResearchNodeEnvelope(
        node_id="open-research-node-1",
        frontier_digest=digest("frontier"),
        target_digest=digest("target"),
        context_digests=tuple(sorted((digest("context-a"), digest("context-b")))),
        instruction="Explore freely. Scratch work and output formats are unconstrained.\n",
        budget=ResearchResourceBudget(
            max_output_blobs=max_blobs,
            max_output_blob_bytes=max_blob_bytes,
            max_total_output_bytes=max_total_bytes,
            max_wall_time_ms=60_000,
            max_peak_memory_bytes=256 * 1024 * 1024,
            max_tool_calls=2,
            max_network_requests=0,
        ),
        tool_policy=ResearchToolPolicy(
            sandbox_policy_digest=digest("sandbox"),
            allowed_tool_ids=("lean", "python"),
        ),
        network_policy=ResearchNetworkPolicy(),
    )


class ExampleWorker:
    def __call__(self, node: ResearchNodeEnvelope) -> tuple[tuple[str, bytes], ...]:
        node.__post_init__()
        # Deliberately not JSON and not even UTF-8: model output is opaque.
        return (("application/x-anything", b"scratch\x00\xff{not-json}"),)


class ResearchHandoffTests(unittest.TestCase):
    def test_worker_returns_opaque_bytes_and_framework_wraps_them(self) -> None:
        node = envelope()
        worker: ResearchWorker = ExampleWorker()
        raw = worker(node)
        submission = wrap_worker_outputs(
            node,
            digest("worker-build"),
            raw,
            claimed_scope_digest=digest("claimed-scope-hint"),
            intended_relation="whatever relation the worker intended",
            dependency_digests=(digest("dependency-a"),),
        )
        self.assertEqual(submission.outputs[0].payload, raw[0][1])
        self.assertEqual(submission.outputs[0].payload_digest, sha256_digest(raw[0][1]))
        self.assertEqual(
            ResearchSubmission.from_bytes(submission.to_bytes(), envelope=node),
            submission,
        )
        self.assertEqual(ResearchNodeEnvelope.from_bytes(node.to_bytes()), node)
        self.assertEqual(submission.proofgraph_records(), ())
        self.assertEqual(node.proofgraph_records(), ())

    def test_external_submission_parser_is_exact_and_request_bound(self) -> None:
        node = envelope()
        submission = wrap_worker_outputs(
            node, digest("worker"), (("text/plain", b"free-form theorem idea"),)
        )
        for malformed in (
            submission.to_bytes() + b"\n",
            submission.to_bytes().replace(b'"authority":false', b'"authority": false'),
            submission.to_bytes().replace(
                b'"authority":false', b'"authority":false,"authority":false', 1
            ),
            bytearray(submission.to_bytes()),
        ):
            with self.subTest(malformed=type(malformed).__name__):
                with self.assertRaises(ResearchSchemaError):
                    ResearchSubmission.from_bytes(malformed)  # type: ignore[arg-type]

        other = replace(node, node_id="open-research-node-2")
        with self.assertRaisesRegex(ResearchSchemaError, "another node"):
            ResearchSubmission.from_bytes(submission.to_bytes(), envelope=other)

    def test_hostile_json_depth_float_and_huge_integer_fail_closed(self) -> None:
        deep = b'{"x":' + (b"[" * 17) + (b"]" * 17) + b"}"
        huge_integer = b'{"schema_version":' + (b"9" * 100) + b"}"
        floating = b'{"schema_version":1.0}'
        for payload in (deep, huge_integer, floating, b"[]", b"\xff"):
            with self.subTest(payload=payload[:24]):
                with self.assertRaises(ResearchSchemaError):
                    ResearchNodeEnvelope.from_bytes(payload)
        for host in (
            "bad\x00host",
            "user@example.com",
            "example.com?x",
            "*.example.com",
            "example.com:443",
            "Example.com",
            "example.com.",
        ):
            with self.subTest(host=host):
                with self.assertRaises(ResearchSchemaError):
                    ResearchNetworkPolicy(mode="allowlist", allowed_hosts=(host,))

    def test_network_policy_modes_are_exact_and_round_trip(self) -> None:
        policies = (
            ResearchNetworkPolicy(),
            ResearchNetworkPolicy(
                mode="allowlist",
                allowed_hosts=("example.com", "sub.example.com"),
            ),
            ResearchNetworkPolicy(mode="unrestricted"),
        )
        for policy in policies:
            with self.subTest(mode=policy.mode):
                self.assertEqual(
                    ResearchNetworkPolicy.from_dict(policy.to_dict()),
                    policy,
                )

        invalid = (
            {"mode": "open", "allowed_hosts": ()},
            {"mode": "allowlist", "allowed_hosts": ()},
            {"mode": "disabled", "allowed_hosts": ("example.com",)},
            {"mode": "unrestricted", "allowed_hosts": ("example.com",)},
        )
        for values in invalid:
            with self.subTest(values=values):
                with self.assertRaises(ResearchSchemaError):
                    ResearchNetworkPolicy(**values)  # type: ignore[arg-type]

        unrestricted = replace(
            envelope(),
            budget=replace(envelope().budget, max_network_requests=7),
            network_policy=ResearchNetworkPolicy(mode="unrestricted"),
        )
        self.assertEqual(
            ResearchNodeEnvelope.from_bytes(unrestricted.to_bytes()),
            unrestricted,
        )

    def test_hard_and_per_node_caps_reject_cap_plus_one(self) -> None:
        base = envelope(max_blobs=1, max_blob_bytes=8, max_total_bytes=8)
        with self.assertRaises(ResearchSchemaError):
            wrap_worker_outputs(
                base,
                digest("worker"),
                (("application/octet-stream", b"123456789"),),
            )
        with self.assertRaises(ResearchSchemaError):
            wrap_worker_outputs(
                base,
                digest("worker"),
                (("text/plain", b"a"), ("text/plain", b"b")),
            )
        with self.assertRaises(ResearchSchemaError):
            replace(base, instruction="x" * (MAX_INSTRUCTION_BYTES + 1))
        with self.assertRaises(ResearchSchemaError):
            replace(
                base,
                context_digests=tuple(
                    sorted(digest(f"context-{index}") for index in range(MAX_CONTEXT_DIGESTS + 1))
                ),
            )
        with self.assertRaises(ResearchSchemaError):
            replace(base.budget, max_output_blobs=MAX_OUTPUT_BLOBS + 1)
        with self.assertRaises(ResearchSchemaError):
            wrap_worker_outputs(
                envelope(max_blob_bytes=MAX_OUTPUT_BLOB_BYTES),
                digest("worker"),
                (("application/octet-stream", b"x" * (MAX_OUTPUT_BLOB_BYTES + 1)),),
            )
        with self.assertRaisesRegex(ResearchSchemaError, "base64 length"):
            ResearchOutputBlob.from_dict(
                {
                    "media_type": "application/octet-stream",
                    "payload_base64": "A"
                    * (4 * ((MAX_OUTPUT_BLOB_BYTES + 2) // 3) + 1),
                    "payload_digest": digest("oversized-base64"),
                    "size_bytes": 1,
                }
            )

        aggregate = wrap_worker_outputs(
            envelope(max_blobs=1, max_blob_bytes=8, max_total_bytes=8),
            digest("worker"),
            (("text/plain", b"x"),),
        ).to_dict()
        aggregate["outputs"] = [
            {
                "media_type": "application/octet-stream",
                "payload_base64": "",
                "payload_digest": digest(f"declared-{index}"),
                "size_bytes": MAX_OUTPUT_BLOB_BYTES,
            }
            for index in range(5)
        ]
        with self.assertRaisesRegex(ResearchSchemaError, "aggregate"):
            ResearchSubmission.from_dict(aggregate)

    def test_mutable_aliases_and_post_init_corruption_are_rejected(self) -> None:
        node = envelope()
        with self.assertRaises(ResearchSchemaError):
            replace(node, context_digests=list(node.context_digests))  # type: ignore[arg-type]
        with self.assertRaises(ResearchSchemaError):
            wrap_worker_outputs(
                node,
                digest("worker"),
                (("application/octet-stream", bytearray(b"mutable")),),  # type: ignore[arg-type]
            )
        with self.assertRaises(ResearchSchemaError):
            wrap_worker_outputs(
                node,
                digest("worker"),
                [("text/plain", b"mutable container")],  # type: ignore[arg-type]
            )

        submission = wrap_worker_outputs(
            node, digest("worker"), (("text/plain", b"immutable"),)
        )
        object.__setattr__(submission, "authority", True)
        with self.assertRaises(ResearchSchemaError):
            submission.to_bytes()

    def test_authority_and_status_escalation_are_impossible_on_wire(self) -> None:
        node = envelope()
        submission = wrap_worker_outputs(
            node, digest("worker"), (("text/plain", b"candidate only"),)
        )
        mutations = (
            (ResearchNodeEnvelope, node.to_dict(), "authority", True),
            (ResearchNodeEnvelope, node.to_dict(), "claim_status", "proved"),
            (ResearchNodeEnvelope, node.to_dict(), "authority_effect", "closes-claim"),
            (ResearchSubmission, submission.to_dict(), "core_records_created", True),
            (ResearchSubmission, submission.to_dict(), "producer_trust", "validator"),
            (ResearchSubmission, submission.to_dict(), "claim_status", "proved"),
        )
        for model, value, field, replacement in mutations:
            with self.subTest(model=model.__name__, field=field):
                value[field] = replacement
                with self.assertRaises(ResearchSchemaError):
                    model.from_bytes(canonical_json_bytes(value))

    def test_failure_inconclusive_and_submitted_telemetry_remain_facts(self) -> None:
        node = envelope()
        worker_digest = digest("worker")
        submission = wrap_worker_outputs(
            node, worker_digest, (("text/plain", b"unfinished exploration"),)
        )
        submitted = ResearchNodeTelemetry(
            node.payload_digest,
            worker_digest,
            "submitted",
            submission.payload_digest,
            "",
            "measured",
            12,
            4096,
            1,
            0,
        )
        submitted.require_for(node, submission)
        self.assertEqual(
            ResearchNodeTelemetry.from_bytes(submitted.to_bytes()), submitted
        )
        inconclusive = ResearchNodeTelemetry(
            node.payload_digest,
            worker_digest,
            "inconclusive",
            None,
            "budget ended without a retained candidate",
            "measured",
            60_000,
            4096,
            2,
            0,
        )
        inconclusive.require_for(node, None)
        with self.assertRaisesRegex(ResearchSchemaError, "budget"):
            replace(inconclusive, tool_calls=3).require_for(node, None)
        exceeded = replace(
            inconclusive,
            measurement_state="measured_budget_exceeded",
            tool_calls=3,
        )
        exceeded.require_for(node, None)
        self.assertEqual(
            ResearchNodeTelemetry.from_bytes(exceeded.to_bytes()),
            exceeded,
        )
        with self.assertRaisesRegex(ResearchSchemaError, "within the node budget"):
            replace(exceeded, tool_calls=2).require_for(node, None)

        imported = ResearchNodeTelemetry(
            node.payload_digest,
            worker_digest,
            "submitted",
            submission.payload_digest,
            "historical orchestrated worker output; counters were not observed",
            "unmeasured_external_import",
            None,
            None,
            None,
            None,
        )
        imported.require_for(node, submission)
        self.assertEqual(
            ResearchNodeTelemetry.from_bytes(imported.to_bytes()), imported
        )
        partially_measured = ResearchNodeTelemetry(
            node.payload_digest,
            worker_digest,
            "submitted",
            submission.payload_digest,
            "external process peak memory was not observed",
            "partially_measured_external_import",
            12,
            None,
            1,
            0,
        )
        partially_measured.require_for(node, submission)
        self.assertEqual(
            ResearchNodeTelemetry.from_bytes(partially_measured.to_bytes()),
            partially_measured,
        )
        with self.assertRaisesRegex(ResearchSchemaError, "both measured and unmeasured"):
            replace(partially_measured, peak_memory_bytes=4096)
        with self.assertRaisesRegex(ResearchSchemaError, "both measured and unmeasured"):
            replace(
                partially_measured,
                wall_time_ms=None,
                tool_calls=None,
                network_requests=None,
            )
        with self.assertRaisesRegex(ResearchSchemaError, "compute budget"):
            replace(partially_measured, wall_time_ms=60_001).require_for(
                node, submission
            )
        partially_exceeded = replace(
            partially_measured,
            measurement_state="partially_measured_budget_exceeded",
            wall_time_ms=60_001,
        )
        partially_exceeded.require_for(node, submission)
        self.assertEqual(
            ResearchNodeTelemetry.from_bytes(partially_exceeded.to_bytes()),
            partially_exceeded,
        )
        with self.assertRaisesRegex(ResearchSchemaError, "within the node budget"):
            replace(partially_exceeded, wall_time_ms=60_000).require_for(
                node, submission
            )
        with self.assertRaisesRegex(ResearchSchemaError, "must all be null"):
            replace(imported, tool_calls=0)
        with self.assertRaisesRegex(ResearchSchemaError, "only submitted"):
            replace(imported, outcome="failed")
        with self.assertRaisesRegex(ResearchSchemaError, "only submitted"):
            replace(inconclusive, submission_digest=submission.payload_digest)
        with self.assertRaisesRegex(ResearchSchemaError, "envelope has wrong type"):
            imported.require_for(None, submission)  # type: ignore[arg-type]
        with self.assertRaisesRegex(ResearchSchemaError, "submission has wrong type"):
            imported.require_for(node, object())  # type: ignore[arg-type]

        for field, hostile in (("outcome", []), ("measurement_state", {})):
            wire = imported.to_dict()
            wire[field] = hostile
            with self.subTest(field=field):
                with self.assertRaises(ResearchSchemaError):
                    ResearchNodeTelemetry.from_bytes(canonical_json_bytes(wire))

    def test_transcript_is_deterministic_and_exports_only_non_core_records(self) -> None:
        node = envelope()
        worker_digest = digest("worker")
        submission = wrap_worker_outputs(
            node, worker_digest, (("text/markdown", b"# Candidate\n"),)
        )
        telemetry = ResearchNodeTelemetry(
            node.payload_digest,
            worker_digest,
            "submitted",
            submission.payload_digest,
            "retained",
            "measured",
            4,
            1024,
            0,
            0,
        )
        transcript = ResearchTranscript("spider-campaign-research").append(
            node, submission, telemetry
        )
        self.assertEqual(
            ResearchTranscript.from_bytes(transcript.to_bytes()), transcript
        )
        self.assertEqual(transcript.to_bytes(), transcript.to_bytes())
        records = transcript.export_records()
        self.assertEqual(len(records), 1)
        record = json.loads(records[0])
        self.assertFalse(record["authority"])
        self.assertFalse(record["core_record"])
        self.assertEqual(record["schema_version"], 1)
        self.assertEqual(record["submission_digest"], submission.payload_digest)
        self.assertEqual(transcript.proofgraph_records(), ())

    def test_module_has_no_core_record_runtime_or_ledger_import(self) -> None:
        source = (ROOT / "src" / "proofgraph" / "research.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(source)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
            elif isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
        self.assertFalse(
            imported
            & {
                "proofgraph.models",
                "proofgraph.graph",
                "proofgraph.runtime",
                "proofgraph.ledger",
                ".models",
                ".graph",
                ".runtime",
                ".ledger",
            }
        )
        for forbidden in (
            "Claim(",
            "EvidenceEdge(",
            "ClosureRecord(",
            "ClaimStatus.",
        ):
            self.assertNotIn(forbidden, source)


if __name__ == "__main__":
    unittest.main()
