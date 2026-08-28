"""Tests for the shared non-destructive mode-gated publication primitive."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from proofgraph import _verification_mode_gated_publication_v2 as publication
from proofgraph._verification_mode_gated_publication_v2 import (
    ModeGatedPublicationV2Error,
    publish_mode_gated_file_v2,
)


class ModeGatedPublicationV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.parent = Path(self._temporary.name).resolve()
        self.parent.chmod(0o700)
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        self.parent_descriptor = os.open(self.parent, flags)

    def tearDown(self) -> None:
        os.close(self.parent_descriptor)
        self._temporary.cleanup()

    def _publish(self, name: str = "record.json", **kwargs):
        return publish_mode_gated_file_v2(
            parent_descriptor=self.parent_descriptor,
            name=name,
            payload=b'{"record":"complete"}',
            maximum_bytes=1024,
            label="test record",
            **kwargs,
        )

    def test_final_name_is_mode_0600_while_writable_and_closed_before_commit(
        self,
    ) -> None:
        target = self.parent / "record.json"
        real_open = os.open
        real_close = os.close
        real_write = os.write
        real_fchmod = os.fchmod
        writable_descriptor: int | None = None
        writable_closed = False
        observed_writable_name = False

        def tracked_open(path, flags, mode=0o777, *, dir_fd=None):
            nonlocal writable_descriptor
            descriptor = real_open(path, flags, mode, dir_fd=dir_fd)
            if path == target.name and flags & os.O_RDWR:
                writable_descriptor = descriptor
            return descriptor

        def tracked_close(descriptor):
            nonlocal writable_closed
            if descriptor == writable_descriptor:
                writable_closed = True
            return real_close(descriptor)

        def checked_write(descriptor, payload):
            nonlocal observed_writable_name
            if descriptor == writable_descriptor:
                metadata = target.stat(follow_symlinks=False)
                self.assertEqual(stat.S_IMODE(metadata.st_mode), 0o600)
                self.assertEqual(metadata.st_nlink, 1)
                observed_writable_name = True
            return real_write(descriptor, payload)

        def checked_fchmod(descriptor, mode):
            if mode == 0o400:
                self.assertTrue(writable_closed)
                self.assertNotEqual(descriptor, writable_descriptor)
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            return real_fchmod(descriptor, mode)

        with (
            mock.patch.object(publication.os, "open", side_effect=tracked_open),
            mock.patch.object(publication.os, "close", side_effect=tracked_close),
            mock.patch.object(publication.os, "write", side_effect=checked_write),
            mock.patch.object(publication.os, "fchmod", side_effect=checked_fchmod),
        ):
            result = self._publish()

        self.assertTrue(observed_writable_name)
        self.assertTrue(writable_closed)
        metadata = target.stat(follow_symlinks=False)
        self.assertEqual(stat.S_IMODE(metadata.st_mode), 0o400)
        self.assertEqual(metadata.st_nlink, 1)
        self.assertEqual(result.identity[0:2], (metadata.st_dev, metadata.st_ino))

    def test_restrictive_umask_is_normalized_to_exact_modes(self) -> None:
        target = self.parent / "umask.json"
        previous_umask = os.umask(0o777)
        try:
            self._publish(target.name)
        finally:
            os.umask(previous_umask)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o400)
        self.assertEqual(target.read_bytes(), b'{"record":"complete"}')

    def test_callbacks_run_before_commit_and_on_commit_precedes_reader_close(
        self,
    ) -> None:
        target = self.parent / "callbacks.json"
        events: list[str] = []
        real_close = os.close
        read_descriptor: int | None = None

        def parent_stable() -> None:
            self.assertTrue(self.parent.exists())
            events.append("parent")

        def precommit() -> None:
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            events.append("precommit")

        def on_commit(identity: tuple[int, ...]) -> None:
            metadata = target.stat(follow_symlinks=False)
            self.assertEqual(stat.S_IMODE(metadata.st_mode), 0o400)
            self.assertEqual(identity[0:2], (metadata.st_dev, metadata.st_ino))
            events.append("commit")

        def tracked_close(descriptor: int) -> None:
            nonlocal read_descriptor
            if "commit" in events:
                metadata = os.fstat(descriptor)
                if (
                    stat.S_ISREG(metadata.st_mode)
                    and stat.S_IMODE(metadata.st_mode) == 0o400
                ):
                    read_descriptor = descriptor
                    events.append("reader-close")
            return real_close(descriptor)

        with mock.patch.object(publication.os, "close", side_effect=tracked_close):
            self._publish(
                target.name,
                require_parent_stable=parent_stable,
                precommit_check=precommit,
                on_commit=on_commit,
            )

        self.assertGreaterEqual(events.count("parent"), 3)
        self.assertEqual(events.count("precommit"), 1)
        self.assertEqual(events.count("commit"), 1)
        self.assertIsNotNone(read_descriptor)
        self.assertLess(events.index("precommit"), events.index("commit"))
        self.assertLess(events.index("commit"), events.index("reader-close"))

    def test_precommit_failure_preserves_mode_0600_residue_without_unlink(self) -> None:
        target = self.parent / "incomplete.json"

        def reject() -> None:
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            raise RuntimeError("injected precommit rejection")

        with mock.patch.object(
            publication.os,
            "unlink",
            side_effect=AssertionError("publication must never unlink"),
            create=True,
        ), self.assertRaises(ModeGatedPublicationV2Error) as raised:
            self._publish(target.name, precommit_check=reject)

        self.assertTrue(raised.exception.target_created)
        self.assertFalse(raised.exception.commit_may_be_visible)
        self.assertIn("failed before commit", str(raised.exception))
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
        self.assertEqual(target.read_bytes(), b'{"record":"complete"}')

    def test_existing_target_is_never_overwritten_or_deleted(self) -> None:
        target = self.parent / "occupied.json"
        target.write_bytes(b"foreign record")
        target.chmod(0o400)
        before = target.stat(follow_symlinks=False)

        with self.assertRaises(ModeGatedPublicationV2Error) as raised:
            self._publish(target.name)

        after = target.stat(follow_symlinks=False)
        self.assertFalse(raised.exception.target_created)
        self.assertFalse(raised.exception.commit_may_be_visible)
        self.assertIn("already exists", str(raised.exception))
        self.assertEqual((after.st_dev, after.st_ino), (before.st_dev, before.st_ino))
        self.assertEqual(target.read_bytes(), b"foreign record")

    def test_failure_after_mode_gate_is_explicitly_ambiguous_and_preserved(self) -> None:
        target = self.parent / "ambiguous.json"
        real_fchmod = os.fchmod
        real_sync = publication.durable_sync_v2
        committed = False

        def tracked_fchmod(descriptor: int, mode: int) -> None:
            nonlocal committed
            real_fchmod(descriptor, mode)
            if mode == 0o400:
                committed = True

        def fail_first_postcommit_sync(descriptor: int) -> None:
            if committed:
                raise OSError("injected postcommit sync failure")
            real_sync(descriptor)

        with (
            mock.patch.object(publication.os, "fchmod", side_effect=tracked_fchmod),
            mock.patch.object(
                publication,
                "durable_sync_v2",
                side_effect=fail_first_postcommit_sync,
            ),
            self.assertRaises(ModeGatedPublicationV2Error) as raised,
        ):
            self._publish(target.name)

        self.assertTrue(raised.exception.target_created)
        self.assertTrue(raised.exception.commit_may_be_visible)
        self.assertIn("commit outcome is ambiguous", str(raised.exception))
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o400)
        self.assertEqual(target.read_bytes(), b'{"record":"complete"}')

    def test_on_commit_base_exception_is_ambiguous_after_state_transfer(self) -> None:
        target = self.parent / "on-commit-interruption.json"
        observed_identity: tuple[int, ...] | None = None

        def interrupt_after_state_transfer(identity: tuple[int, ...]) -> None:
            nonlocal observed_identity
            observed_identity = identity
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o400)
            raise KeyboardInterrupt("injected on-commit interruption")

        with self.assertRaises(ModeGatedPublicationV2Error) as raised:
            self._publish(
                target.name,
                on_commit=interrupt_after_state_transfer,
            )

        self.assertIsNotNone(observed_identity)
        self.assertTrue(raised.exception.commit_may_be_visible)
        metadata = target.stat(follow_symlinks=False)
        self.assertEqual(stat.S_IMODE(metadata.st_mode), 0o400)
        assert observed_identity is not None
        self.assertEqual(
            observed_identity[0:2],
            (metadata.st_dev, metadata.st_ino),
        )

    def test_writable_close_base_exception_is_precommit_and_descriptor_not_retried(
        self,
    ) -> None:
        target = self.parent / "writable-close.json"
        real_open = os.open
        real_close = os.close
        writable_descriptor: int | None = None
        replacement_descriptor: int | None = None
        injected = False

        def tracked_open(path, flags, mode=0o777, *, dir_fd=None):
            nonlocal writable_descriptor
            descriptor = real_open(path, flags, mode, dir_fd=dir_fd)
            if path == target.name and flags & os.O_RDWR:
                writable_descriptor = descriptor
            return descriptor

        def close_then_reuse_and_interrupt(descriptor: int) -> None:
            nonlocal injected, replacement_descriptor
            if descriptor == writable_descriptor and not injected:
                injected = True
                real_close(descriptor)
                replacement_descriptor = real_open(os.devnull, os.O_RDONLY)
                self.assertEqual(replacement_descriptor, descriptor)
                raise KeyboardInterrupt("injected writable close interruption")
            return real_close(descriptor)

        try:
            with (
                mock.patch.object(publication.os, "open", side_effect=tracked_open),
                mock.patch.object(
                    publication.os,
                    "close",
                    side_effect=close_then_reuse_and_interrupt,
                ),
                self.assertRaises(ModeGatedPublicationV2Error) as raised,
            ):
                self._publish(target.name)
            self.assertTrue(raised.exception.target_created)
            self.assertFalse(raised.exception.commit_may_be_visible)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            self.assertIsNotNone(replacement_descriptor)
            os.fstat(replacement_descriptor)  # type: ignore[arg-type]
        finally:
            if replacement_descriptor is not None:
                real_close(replacement_descriptor)

    def test_reader_close_base_exception_after_commit_is_ambiguous(self) -> None:
        target = self.parent / "reader-close.json"
        real_close = os.close
        injected = False

        def close_then_interrupt(descriptor: int) -> None:
            nonlocal injected
            metadata = os.fstat(descriptor)
            real_close(descriptor)
            if stat.S_ISREG(metadata.st_mode) and stat.S_IMODE(metadata.st_mode) == 0o400:
                injected = True
                raise KeyboardInterrupt("injected reader close interruption")

        with (
            mock.patch.object(
                publication.os,
                "close",
                side_effect=close_then_interrupt,
            ),
            self.assertRaises(ModeGatedPublicationV2Error) as raised,
        ):
            self._publish(target.name)

        self.assertTrue(injected)
        self.assertTrue(raised.exception.commit_may_be_visible)
        self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o400)


if __name__ == "__main__":
    unittest.main()
