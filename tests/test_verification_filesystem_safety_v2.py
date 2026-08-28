"""Tests for descriptor-bound Darwin custody and durability primitives."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from proofgraph import _verification_filesystem_safety_v2 as safety


class VerificationFilesystemSafetyV2Tests(unittest.TestCase):
    def test_non_darwin_acl_check_is_a_noop(self) -> None:
        with mock.patch.object(safety.sys, "platform", "linux"):
            safety.require_no_extended_darwin_acl_v2(-1, label="fixture")

    def test_darwin_durable_sync_orders_fsync_before_full_barrier(self) -> None:
        events: list[tuple[str, int, int | None]] = []

        def fsync(descriptor: int) -> None:
            events.append(("fsync", descriptor, None))

        def fullsync(descriptor: int, command: int) -> int:
            events.append(("fcntl", descriptor, command))
            return 0

        with (
            mock.patch.object(safety.sys, "platform", "darwin"),
            mock.patch.object(safety.os, "fsync", side_effect=fsync),
            mock.patch.object(
                safety.fcntl,
                "F_FULLFSYNC",
                12345,
                create=True,
            ),
            mock.patch.object(safety.fcntl, "fcntl", side_effect=fullsync),
        ):
            safety.durable_sync_v2(17)

        self.assertEqual(events, [("fsync", 17, None), ("fcntl", 17, 12345)])

    def test_durable_sync_fails_closed_when_full_barrier_is_unavailable(self) -> None:
        with (
            mock.patch.object(safety.sys, "platform", "darwin"),
            mock.patch.object(safety.os, "fsync") as fsync,
            mock.patch.object(
                safety.fcntl,
                "F_FULLFSYNC",
                None,
                create=True,
            ),
            self.assertRaisesRegex(OSError, "F_FULLFSYNC is unavailable"),
        ):
            safety.durable_sync_v2(18)
        fsync.assert_called_once_with(18)

    @unittest.skipUnless(sys.platform == "darwin", "requires native Darwin ACLs")
    def test_real_darwin_extended_acl_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "record"
            path.write_bytes(b"record")
            path.chmod(0o600)
            completed = subprocess.run(
                ["/bin/chmod", "+a", "everyone allow read", path.as_posix()],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr.decode())
            descriptor = os.open(path, os.O_RDONLY)
            try:
                with self.assertRaisesRegex(OSError, "extended ACL"):
                    safety.require_no_extended_darwin_acl_v2(
                        descriptor,
                        label="fixture record",
                    )
            finally:
                os.close(descriptor)


if __name__ == "__main__":
    unittest.main()
