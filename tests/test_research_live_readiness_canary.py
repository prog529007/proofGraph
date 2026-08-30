from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph_research.codex_worker import CodexOutputRoleSpec, CodexWorkerConfig
from proofgraph_research.live_readiness_canary import (
    LIVE_READINESS_CAPACITY_MARKER,
    LIVE_READINESS_OUTPUT_ROLE,
    LIVE_READINESS_SOURCE_MARKER,
    ConcurrentLiveReadinessReport,
    LiveReadinessActionEvidence,
    LiveReadinessCanaryError,
    build_live_readiness_requests,
    live_readiness_worker_config,
    write_live_readiness_report,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class LiveReadinessCanaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve()
        self.codex = self.root / "codex"
        self.codex.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        self.codex.chmod(0o700)
        self.scratch = self.root / "scratch"
        self.scratch.mkdir(mode=0o700)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def config(self, *, internet: bool) -> CodexWorkerConfig:
        return CodexWorkerConfig(
            codex_executable=self.codex,
            model="fixture-model",
            scratch_root=self.scratch,
            output_role_specs=(
                CodexOutputRoleSpec(
                    role="fixture",
                    min_count=1,
                    max_count=1,
                    media_types=("application/json",),
                ),
            ),
            internet_access=internet,
            max_wall_time_ms=20 * 60 * 1000,
            max_output_file_bytes=128 * 1024,
            max_total_output_bytes=128 * 1024,
            max_output_entries=4,
        )

    def evidence(self, *, source: bool) -> LiveReadinessActionEvidence:
        return LiveReadinessActionEvidence(
            node_id=("live-readiness-source" if source else "live-readiness-capacity"),
            envelope_digest=digest("source-envelope" if source else "capacity-envelope"),
            target_digest=digest("source-target" if source else "capacity-target"),
            output_digest=digest("source-output" if source else "capacity-output"),
            started_offset_ms=3 if source else 1,
            finished_offset_ms=103 if source else 91,
            wall_time_ms=100 if source else 90,
            event_count=8,
            tool_calls=2,
            network_requests=1 if source else 0,
            source_url="https://arxiv.org/abs/2507.12737" if source else None,
        )

    def test_requests_are_fixed_internet_enabled_authority_inert_actions(self) -> None:
        capacity, source = build_live_readiness_requests()
        capacity_envelope, capacity_inputs = capacity
        source_envelope, source_inputs = source
        self.assertEqual(
            (capacity_envelope.node_id, source_envelope.node_id),
            ("live-readiness-capacity", "live-readiness-source"),
        )
        for envelope, inputs in (capacity, source):
            self.assertEqual(envelope.network_policy.mode, "unrestricted")
            self.assertGreater(envelope.budget.max_network_requests, 0)
            self.assertIn("codex.web_search", envelope.tool_policy.allowed_tool_ids)
            self.assertEqual(set(inputs), {envelope.target_digest})
            self.assertEqual(envelope.authority_effect, "none")
            self.assertFalse(envelope.authority)
        self.assertIn(LIVE_READINESS_CAPACITY_MARKER, capacity_envelope.instruction)
        self.assertIn(LIVE_READINESS_SOURCE_MARKER, source_envelope.instruction)

    def test_worker_config_requires_internet_and_freezes_one_output(self) -> None:
        with self.assertRaisesRegex(LiveReadinessCanaryError, "internet-enabled"):
            live_readiness_worker_config(self.config(internet=False))
        configured = live_readiness_worker_config(self.config(internet=True))
        self.assertTrue(configured.internet_access)
        self.assertEqual(configured.max_wall_time_ms, 10 * 60 * 1000)
        self.assertEqual(configured.max_output_entries, 1)
        self.assertEqual(
            configured.output_role_specs[0].role,
            LIVE_READINESS_OUTPUT_ROLE,
        )

    def test_report_is_canonical_secret_free_and_created_once(self) -> None:
        report = ConcurrentLiveReadinessReport(
            model="fixture-model",
            actions=(self.evidence(source=False), self.evidence(source=True)),
            overlap_ms=88,
        )
        payload = report.to_bytes()
        self.assertEqual(
            json.dumps(
                json.loads(payload), sort_keys=True, separators=(",", ":")
            ).encode("utf-8"),
            payload,
        )
        self.assertNotIn(b"token", payload)
        destination = self.root / "evidence" / "live-readiness.json"
        self.assertEqual(
            write_live_readiness_report(report, destination),
            report.payload_digest,
        )
        self.assertEqual(destination.read_bytes(), payload)
        self.assertEqual(destination.stat().st_mode & 0o077, 0)
        with self.assertRaises(FileExistsError):
            write_live_readiness_report(report, destination)

    def test_report_rejects_no_overlap_and_nonpublic_source_url(self) -> None:
        with self.assertRaisesRegex(LiveReadinessCanaryError, "overlap"):
            ConcurrentLiveReadinessReport(
                model="fixture-model",
                actions=(self.evidence(source=False), self.evidence(source=True)),
                overlap_ms=0,
            )
        source = self.evidence(source=True)
        with self.assertRaisesRegex(LiveReadinessCanaryError, "public HTTPS"):
            LiveReadinessActionEvidence(
                node_id=source.node_id,
                envelope_digest=source.envelope_digest,
                target_digest=source.target_digest,
                output_digest=source.output_digest,
                started_offset_ms=source.started_offset_ms,
                finished_offset_ms=source.finished_offset_ms,
                wall_time_ms=source.wall_time_ms,
                event_count=source.event_count,
                tool_calls=source.tool_calls,
                network_requests=source.network_requests,
                source_url="https://user@example.test/source",
            )


if __name__ == "__main__":
    unittest.main()
