from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.live_readiness_canary import (
    ConcurrentLiveReadinessReport,
    LiveReadinessActionEvidence,
    build_live_readiness_requests,
    write_live_readiness_report,
)
from proofgraph_target_pilots.live_launch_permit import (
    TOTAL_COLORING_LIVE_READINESS_MAX_AGE_MS,
    TotalColoringLiveLaunchPermit,
    TotalColoringLiveLaunchPermitError,
    bind_total_coloring_live_launch_permit,
    prepare_total_coloring_live_launch_permit,
    verify_total_coloring_live_launch_permit,
    write_total_coloring_live_launch_permit,
)


MODEL = "gpt-5.6-sol"
TARGET = b'{"problem":"total-coloring-delta-6"}'
BOOTSTRAP_DIGEST = sha256_digest(b"fixture-total-coloring-bootstrap")
NOW_MS = 2_000_000_000_000


def _run_git(root: Path, *arguments: str) -> None:
    subprocess.run(
        ("git", "-C", root.as_posix(), *arguments),
        check=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


class TotalColoringLiveLaunchPermitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve()
        self.repository = self.root / "repository"
        self.repository.mkdir(mode=0o700)
        _run_git(self.repository, "init", "--quiet")
        _run_git(self.repository, "config", "user.name", "ProofGraph Test")
        _run_git(self.repository, "config", "user.email", "test@proofgraph.invalid")
        (self.repository / "README").write_text("frozen source\n", encoding="utf-8")
        _run_git(self.repository, "add", "README")
        _run_git(self.repository, "commit", "--quiet", "-m", "fixture")
        self.repository_patch = patch(
            "proofgraph_target_pilots.live_launch_permit."
            "TOTAL_COLORING_LIVE_REPOSITORY_ROOT",
            self.repository,
        )
        self.repository_patch.start()

        self.report_path = self.root / "live-readiness.json"
        self.report = self._report()
        write_live_readiness_report(self.report, self.report_path)
        self.report_mtime_ns = (NOW_MS - 1_000) * 1_000_000
        os.utime(
            self.report_path,
            ns=(self.report_mtime_ns, self.report_mtime_ns),
            follow_symlinks=False,
        )
        self.report_digest = self.report.payload_digest

    def tearDown(self) -> None:
        self.repository_patch.stop()
        self.temporary.cleanup()

    def _report(self) -> ConcurrentLiveReadinessReport:
        requests = build_live_readiness_requests()
        evidence: list[LiveReadinessActionEvidence] = []
        for index, (envelope, _inputs) in enumerate(requests):
            source = envelope.node_id == "live-readiness-source"
            evidence.append(
                LiveReadinessActionEvidence(
                    node_id=envelope.node_id,
                    envelope_digest=envelope.payload_digest,
                    target_digest=envelope.target_digest,
                    output_digest=sha256_digest(
                        f"fixture-output-{index}".encode("ascii")
                    ),
                    started_offset_ms=index,
                    finished_offset_ms=100 + index,
                    wall_time_ms=100,
                    event_count=6,
                    tool_calls=2,
                    network_requests=1 if source else 0,
                    source_url=(
                        "https://arxiv.org/abs/2507.12737" if source else None
                    ),
                )
            )
        return ConcurrentLiveReadinessReport(
            model=MODEL,
            actions=tuple(evidence),
            overlap_ms=99,
        )

    def _prepare(self):
        return prepare_total_coloring_live_launch_permit(
            self.report_path,
            expected_live_readiness_report_digest=self.report_digest,
            expected_model=MODEL,
            target_snapshot_payload=TARGET,
            now_unix_ms=NOW_MS,
        )

    def _permit(self):
        return bind_total_coloring_live_launch_permit(
            self._prepare(),
            bootstrap_digest=BOOTSTRAP_DIGEST,
            bootstrap_model=MODEL,
            now_unix_ms=NOW_MS,
        )

    def _write_permit(self):
        permit = self._permit()
        path = self.root / "live-launch-permit.json"
        digest = write_total_coloring_live_launch_permit(permit, path)
        return permit, path, digest

    def _verify(self, path: Path, digest: str, **overrides: object):
        arguments: dict[str, object] = {
            "expected_permit_digest": digest,
            "expected_live_readiness_report_digest": self.report_digest,
            "expected_model": MODEL,
            "target_snapshot_payload": TARGET,
            "bootstrap_digest": BOOTSTRAP_DIGEST,
            "bootstrap_model": MODEL,
            "now_unix_ms": NOW_MS + 1,
        }
        arguments.update(overrides)
        return verify_total_coloring_live_launch_permit(
            path,
            self.report_path,
            **arguments,  # type: ignore[arg-type]
        )

    def test_two_phase_permit_is_canonical_authority_inert_and_revalidated(self) -> None:
        prepared = self._prepare()
        self.assertEqual(prepared.model, MODEL)
        self.assertEqual(prepared.live_readiness_report_digest, self.report_digest)
        self.assertEqual(prepared.target_snapshot_digest, sha256_digest(TARGET))
        self.assertEqual(
            prepared.expires_at_unix_ms,
            NOW_MS - 1_000 + TOTAL_COLORING_LIVE_READINESS_MAX_AGE_MS,
        )
        permit, path, digest = self._write_permit()
        payload = path.read_bytes()
        self.assertEqual(payload, permit.to_bytes())
        self.assertEqual(
            canonical_json_bytes(json.loads(payload.decode("utf-8"))), payload
        )
        self.assertEqual(TotalColoringLiveLaunchPermit.from_bytes(payload), permit)
        self.assertEqual(digest, permit.payload_digest)
        self.assertEqual(path.stat().st_mode & 0o077, 0)
        self.assertFalse(permit.mathematical_authority)
        self.assertEqual(permit.authority_effect, "none")
        lower = payload.lower()
        for forbidden in (
            b"auth_token",
            b"bearer",
            b"secret",
            b"private_key",
            b"/root/",
        ):
            self.assertNotIn(forbidden, lower)
        self.assertEqual(self._verify(path, digest), permit)
        with self.assertRaises(FileExistsError):
            write_total_coloring_live_launch_permit(permit, path)

    def test_wrong_report_digest_model_and_fixed_action_fail_closed(self) -> None:
        with self.assertRaisesRegex(TotalColoringLiveLaunchPermitError, "retained digest"):
            prepare_total_coloring_live_launch_permit(
                self.report_path,
                expected_live_readiness_report_digest=sha256_digest(b"wrong"),
                expected_model=MODEL,
                target_snapshot_payload=TARGET,
                now_unix_ms=NOW_MS,
            )
        with self.assertRaisesRegex(TotalColoringLiveLaunchPermitError, "model differs"):
            prepare_total_coloring_live_launch_permit(
                self.report_path,
                expected_live_readiness_report_digest=self.report_digest,
                expected_model="gpt-5.6-terra",
                target_snapshot_payload=TARGET,
                now_unix_ms=NOW_MS,
            )
        first = self.report.actions[0]
        bad_report = replace(
            self.report,
            actions=(
                replace(first, envelope_digest=sha256_digest(b"wrong")),
                self.report.actions[1],
            ),
        )
        bad_path = self.root / "wrong-action.json"
        write_live_readiness_report(bad_report, bad_path)
        os.utime(bad_path, ns=(self.report_mtime_ns, self.report_mtime_ns))
        with self.assertRaisesRegex(TotalColoringLiveLaunchPermitError, "fixed canary action"):
            prepare_total_coloring_live_launch_permit(
                bad_path,
                expected_live_readiness_report_digest=bad_report.payload_digest,
                expected_model=MODEL,
                target_snapshot_payload=TARGET,
                now_unix_ms=NOW_MS,
            )

    def test_malformed_noncanonical_and_secret_bearing_reports_fail_closed(self) -> None:
        raw = json.loads(self.report.to_bytes())
        raw["auth_token"] = "do-not-retain-this"
        secret_path = self.root / "secret-report.json"
        secret_path.write_bytes(canonical_json_bytes(raw))
        secret_path.chmod(0o600)
        os.utime(secret_path, ns=(self.report_mtime_ns, self.report_mtime_ns))
        with self.assertRaisesRegex(TotalColoringLiveLaunchPermitError, "inexact fields"):
            prepare_total_coloring_live_launch_permit(
                secret_path,
                expected_live_readiness_report_digest=sha256_digest(secret_path.read_bytes()),
                expected_model=MODEL,
                target_snapshot_payload=TARGET,
                now_unix_ms=NOW_MS,
            )

        noncanonical_path = self.root / "noncanonical-report.json"
        noncanonical_path.write_text(
            json.dumps(json.loads(self.report.to_bytes()), indent=2), encoding="utf-8"
        )
        noncanonical_path.chmod(0o600)
        os.utime(noncanonical_path, ns=(self.report_mtime_ns, self.report_mtime_ns))
        with self.assertRaisesRegex(TotalColoringLiveLaunchPermitError, "not canonical"):
            prepare_total_coloring_live_launch_permit(
                noncanonical_path,
                expected_live_readiness_report_digest=sha256_digest(
                    noncanonical_path.read_bytes()
                ),
                expected_model=MODEL,
                target_snapshot_payload=TARGET,
                now_unix_ms=NOW_MS,
            )

    def test_old_future_or_mutated_readiness_evidence_fails_closed(self) -> None:
        with self.assertRaisesRegex(TotalColoringLiveLaunchPermitError, "too old"):
            prepare_total_coloring_live_launch_permit(
                self.report_path,
                expected_live_readiness_report_digest=self.report_digest,
                expected_model=MODEL,
                target_snapshot_payload=TARGET,
                now_unix_ms=(
                    NOW_MS - 1_000 + TOTAL_COLORING_LIVE_READINESS_MAX_AGE_MS + 1
                ),
            )
        with self.assertRaisesRegex(TotalColoringLiveLaunchPermitError, "future"):
            prepare_total_coloring_live_launch_permit(
                self.report_path,
                expected_live_readiness_report_digest=self.report_digest,
                expected_model=MODEL,
                target_snapshot_payload=TARGET,
                now_unix_ms=NOW_MS - 7_000,
            )

        permit, path, digest = self._write_permit()
        changed_ns = self.report_mtime_ns + 1_000_000
        os.utime(self.report_path, ns=(changed_ns, changed_ns), follow_symlinks=False)
        with self.assertRaisesRegex(TotalColoringLiveLaunchPermitError, "timestamp changed"):
            self._verify(path, digest)
        self.assertEqual(permit.live_readiness_report_digest, self.report_digest)

    def test_dirty_or_changed_repository_fails_closed(self) -> None:
        (self.repository / "dirty").write_text("uncommitted\n", encoding="utf-8")
        with self.assertRaisesRegex(TotalColoringLiveLaunchPermitError, "clean Git checkout"):
            self._prepare()
        _run_git(self.repository, "add", "dirty")
        _run_git(self.repository, "commit", "--quiet", "-m", "second")

        permit, path, digest = self._write_permit()
        (self.repository / "third").write_text("new commit\n", encoding="utf-8")
        _run_git(self.repository, "add", "third")
        _run_git(self.repository, "commit", "--quiet", "-m", "third")
        with self.assertRaisesRegex(TotalColoringLiveLaunchPermitError, "commit/tree changed"):
            self._verify(path, digest)
        self.assertNotEqual(
            permit.git_identity.commit,
            subprocess.run(
                ("git", "-C", self.repository.as_posix(), "rev-parse", "HEAD"),
                check=True,
                stdout=subprocess.PIPE,
                text=True,
            ).stdout.strip(),
        )

    def test_all_external_bindings_are_checked_at_worker_start(self) -> None:
        _permit, path, digest = self._write_permit()
        cases = (
            ({"expected_permit_digest": sha256_digest(b"wrong-permit")}, "permit differs"),
            ({"expected_model": "gpt-5.6-terra"}, "model bindings differ"),
            ({"target_snapshot_payload": TARGET + b"changed"}, "target snapshot differs"),
            ({"bootstrap_digest": sha256_digest(b"wrong-bootstrap")}, "bootstrap differs"),
            ({"bootstrap_model": "gpt-5.6-terra"}, "model bindings differ"),
            (
                {
                    "now_unix_ms": (
                        NOW_MS - 1_000 + TOTAL_COLORING_LIVE_READINESS_MAX_AGE_MS + 1
                    )
                },
                "too old",
            ),
        )
        for overrides, diagnostic in cases:
            with self.subTest(overrides=overrides):
                with self.assertRaisesRegex(TotalColoringLiveLaunchPermitError, diagnostic):
                    self._verify(path, digest, **overrides)

        with self.assertRaisesRegex(TotalColoringLiveLaunchPermitError, "bootstrap model"):
            bind_total_coloring_live_launch_permit(
                self._prepare(),
                bootstrap_digest=BOOTSTRAP_DIGEST,
                bootstrap_model="gpt-5.6-terra",
                now_unix_ms=NOW_MS,
            )

    def test_world_readable_report_and_symlink_are_rejected(self) -> None:
        self.report_path.chmod(0o644)
        with self.assertRaisesRegex(TotalColoringLiveLaunchPermitError, "owner-only"):
            self._prepare()
        self.report_path.chmod(0o600)
        link = self.root / "report-link.json"
        link.symlink_to(self.report_path)
        with self.assertRaisesRegex(TotalColoringLiveLaunchPermitError, "regular file"):
            prepare_total_coloring_live_launch_permit(
                link,
                expected_live_readiness_report_digest=self.report_digest,
                expected_model=MODEL,
                target_snapshot_payload=TARGET,
                now_unix_ms=NOW_MS,
            )


if __name__ == "__main__":
    unittest.main()
