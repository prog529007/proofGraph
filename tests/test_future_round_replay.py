from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.future_round_replay import (
    FUTURE_ROUND_REPLAY_RECEIPT_TYPE,
    FutureRoundReplayError,
    FutureRoundReplayFile,
    FutureRoundReplaySpec,
    MAX_REPLAY_DOCUMENT_BYTES,
    MAX_REPLAY_FILES,
    materialize_future_round_replay,
    plan_future_round_replay,
    verify_future_round_replay,
)


class FutureRoundReplayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="proofgraph-future-round-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / "repository"
        self.root.mkdir()
        (self.root / "parent").mkdir()
        (self.root / "reviewed").mkdir()
        self.parent = b'{"round":12,"state":"sealed"}'
        self.output = b"reviewed round thirteen result\n"
        (self.root / "parent/snapshot.json").write_bytes(self.parent)
        (self.root / "reviewed/result.md").write_bytes(self.output)

    def spec(self) -> FutureRoundReplaySpec:
        return FutureRoundReplaySpec(
            round_number=13,
            round_id="spider-universal-round-13",
            parent_round_number=12,
            parent_snapshot_digest=sha256_digest(self.parent),
            max_total_bytes=4096,
            files=(
                FutureRoundReplayFile(
                    source_path="parent/snapshot.json",
                    destination_path="inputs/parent.snapshot.json",
                    role="parent_snapshot",
                    media_type="application/json",
                    byte_length=len(self.parent),
                    payload_digest=sha256_digest(self.parent),
                ),
                FutureRoundReplayFile(
                    source_path="reviewed/result.md",
                    destination_path="outputs/result.md",
                    role="reviewed_output",
                    media_type="text/markdown; charset=utf-8",
                    byte_length=len(self.output),
                    payload_digest=sha256_digest(self.output),
                ),
            ),
        )

    def test_spec_is_canonical_and_rejects_historical_rounds(self) -> None:
        spec = self.spec()
        payload = spec.to_bytes()
        self.assertEqual(FutureRoundReplaySpec.from_bytes(payload), spec)
        self.assertEqual(payload, canonical_json_bytes(json.loads(payload)))
        with self.assertRaisesRegex(FutureRoundReplayError, "canonical JSON"):
            FutureRoundReplaySpec.from_bytes(
                payload.replace(
                    b'"max_total_bytes":4096',
                    b'"max_total_bytes":NaN',
                )
            )
        with self.assertRaisesRegex(FutureRoundReplayError, "canonical JSON"):
            FutureRoundReplaySpec.from_bytes(
                payload.replace(
                    b'"profile":',
                    b'"profile":"duplicate","profile":',
                )
            )
        with self.assertRaisesRegex(FutureRoundReplayError, "byte cap"):
            FutureRoundReplaySpec.from_bytes(b" " * (MAX_REPLAY_DOCUMENT_BYTES + 1))
        with self.assertRaisesRegex(ValueError, "round 13"):
            replace(spec, round_number=12, parent_round_number=11)
        with self.assertRaisesRegex(ValueError, "file count"):
            replace(spec, files=(spec.files[0],) * (MAX_REPLAY_FILES + 1))
        with self.assertRaisesRegex(ValueError, "relative POSIX path"):
            replace(
                spec,
                files=(
                    replace(spec.files[0], destination_path="../escape"),
                    spec.files[1],
                ),
            )

    def test_materialization_is_exact_non_authoritative_and_verifiable(self) -> None:
        spec = self.spec()
        workspace = Path(self.temporary.name) / "round-13-workspace"
        source_before = {
            item.relative_to(self.root).as_posix(): item.read_bytes()
            for item in self.root.rglob("*")
            if item.is_file()
        }

        receipt = materialize_future_round_replay(
            spec,
            repository_root=self.root,
            workspace_root=workspace,
        )

        self.assertEqual(receipt["type"], FUTURE_ROUND_REPLAY_RECEIPT_TYPE)
        self.assertEqual(receipt["authority_effect"], "none")
        self.assertFalse(receipt["core_records_created"])
        self.assertFalse(receipt["historical_rounds_modified"])
        self.assertEqual(
            (workspace / "inputs/parent.snapshot.json").read_bytes(),
            self.parent,
        )
        self.assertEqual((workspace / "outputs/result.md").read_bytes(), self.output)
        self.assertEqual(verify_future_round_replay(spec, workspace_root=workspace), receipt)
        self.assertEqual(
            {
                item.relative_to(self.root).as_posix(): item.read_bytes()
                for item in self.root.rglob("*")
                if item.is_file()
            },
            source_before,
        )
        with self.assertRaisesRegex(FutureRoundReplayError, "must not already exist"):
            materialize_future_round_replay(
                spec,
                repository_root=self.root,
                workspace_root=workspace,
            )

    def test_preflight_failure_performs_no_workspace_write(self) -> None:
        spec = self.spec()
        workspace = Path(self.temporary.name) / "rejected-workspace"
        (self.root / "reviewed/result.md").write_bytes(b"changed")
        with self.assertRaisesRegex(FutureRoundReplayError, "byte length changed"):
            plan_future_round_replay(spec, repository_root=self.root)
        with self.assertRaises(FutureRoundReplayError):
            materialize_future_round_replay(
                spec,
                repository_root=self.root,
                workspace_root=workspace,
            )
        self.assertFalse(workspace.exists())

    def test_verification_rejects_tampering_and_extra_inventory(self) -> None:
        spec = self.spec()
        workspace = Path(self.temporary.name) / "tampered-workspace"
        materialize_future_round_replay(
            spec,
            repository_root=self.root,
            workspace_root=workspace,
        )
        (workspace / "outputs/result.md").write_bytes(b"tampered")
        with self.assertRaisesRegex(FutureRoundReplayError, "output changed"):
            verify_future_round_replay(spec, workspace_root=workspace)

        (workspace / "outputs/result.md").write_bytes(self.output)
        (workspace / "unexpected.txt").write_bytes(b"extra")
        with self.assertRaisesRegex(FutureRoundReplayError, "inventory changed"):
            verify_future_round_replay(spec, workspace_root=workspace)

    def test_verification_rejects_a_symlinked_output_boundary(self) -> None:
        spec = self.spec()
        workspace = Path(self.temporary.name) / "linked-workspace"
        materialize_future_round_replay(
            spec,
            repository_root=self.root,
            workspace_root=workspace,
        )
        output = workspace / "outputs/result.md"
        output.unlink()
        output.symlink_to(self.root / "reviewed/result.md")
        with self.assertRaisesRegex(FutureRoundReplayError, "traverses a symlink"):
            verify_future_round_replay(spec, workspace_root=workspace)


if __name__ == "__main__":
    unittest.main()
