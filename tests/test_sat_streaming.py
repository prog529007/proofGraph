from __future__ import annotations

from dataclasses import replace
import hashlib
import mmap
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from proofgraph_sat.errors import SATSafetyLimitError, SATSchemaError
from proofgraph_sat.lrat_models import MAX_LRAT_PROOF_BYTES
from proofgraph_sat.streaming import (
    DEFAULT_STREAMING_CHUNK_BYTES,
    LocalFileCAS,
    MAX_STREAMING_BLOB_BYTES,
    MAX_STREAMING_CHUNK_BYTES,
    STREAMING_STORAGE_PROFILE,
    StreamingBlobIdentity,
    StreamingLimits,
)


class StreamingIdentityTests(unittest.TestCase):
    def test_canonical_round_trip_and_strict_types(self) -> None:
        identity = StreamingBlobIdentity(
            payload_digest="sha256:" + hashlib.sha256(b"proof").hexdigest(),
            byte_count=5,
            media_type="application/x-lrat",
            content_profile="dense-full-lrat-text-v1",
        )
        self.assertEqual(identity.storage_profile, STREAMING_STORAGE_PROFILE)
        self.assertEqual(StreamingBlobIdentity.from_bytes(identity.to_bytes()), identity)
        self.assertTrue(identity.identity_digest.startswith("sha256:"))
        for field, value in (
            ("schema_version", True),
            ("byte_count", 5.0),
            ("media_type", "Application/x-lrat"),
            ("content_profile", "bad profile"),
            ("storage_profile", "other"),
        ):
            with self.subTest(field=field):
                corrupt = replace(identity)
                object.__setattr__(corrupt, field, value)
                with self.assertRaises((SATSafetyLimitError, SATSchemaError)):
                    corrupt.to_bytes()
        with self.assertRaises(SATSchemaError):
            StreamingBlobIdentity.from_bytes(bytearray(identity.to_bytes()))  # type: ignore[arg-type]

    def test_limits_are_absolute_exact_and_revalidated(self) -> None:
        self.assertEqual(StreamingLimits().max_bytes, MAX_STREAMING_BLOB_BYTES)
        self.assertEqual(StreamingLimits().chunk_bytes, DEFAULT_STREAMING_CHUNK_BYTES)
        for limits in (
            StreamingLimits(max_bytes=1, chunk_bytes=1),
            StreamingLimits(
                max_bytes=MAX_STREAMING_BLOB_BYTES,
                chunk_bytes=MAX_STREAMING_CHUNK_BYTES,
            ),
        ):
            self.assertGreater(limits.max_bytes, 0)
        for field, value in (
            ("max_bytes", True),
            ("max_bytes", 0),
            ("max_bytes", MAX_STREAMING_BLOB_BYTES + 1),
            ("chunk_bytes", 0),
            ("chunk_bytes", MAX_STREAMING_CHUNK_BYTES + 1),
        ):
            with self.subTest(field=field):
                with self.assertRaises(SATSafetyLimitError):
                    StreamingLimits(**{field: value})


class LocalFileCASTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="proofgraph-sat-cas-")
        self.root = Path(self.temporary.name).resolve()
        self.cas_root = self.root / "cas"
        self.cas_root.mkdir()
        self.source = self.root / "proof.lrat"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_streaming_put_deduplicate_and_same_fd_verified_read(self) -> None:
        payload = (b"1234567890abcdef" * 200_000) + b"\n"
        self.source.write_bytes(payload)
        limits = StreamingLimits(max_bytes=len(payload), chunk_bytes=4096)
        with LocalFileCAS(self.cas_root, limits=limits) as cas:
            first = cas.put_file(
                self.source,
                media_type="application/x-lrat",
                content_profile="dense-full-lrat-text-v1",
            )
            second = cas.put_file(
                self.source,
                media_type="application/x-lrat",
                content_profile="dense-full-lrat-text-v1",
            )
            self.assertEqual(first, second)
            self.assertEqual(first.byte_count, len(payload))
            self.assertEqual(
                first.payload_digest,
                "sha256:" + hashlib.sha256(payload).hexdigest(),
            )
            entries = tuple(path.name for path in self.cas_root.iterdir())
            self.assertEqual(entries, ("sha256-" + first.payload_digest[7:],))
            with cas.open_verified(first) as stream:
                # The consumer sees a private sealed snapshot, never the live
                # directory entry or CAS inode.
                final = self.cas_root / entries[0]
                moved = self.cas_root / "moved"
                final.rename(moved)
                final.write_bytes(b"corrupt replacement")
                self.assertEqual(stream.read(), payload)
            with self.assertRaises(SATSchemaError):
                with cas.open_verified(first):
                    pass

    def test_expected_identity_rejects_transient_source_substitution(self) -> None:
        payload = b"original source bytes\n"
        observed_mutation = b"X" + payload[1:]
        self.source.write_bytes(payload)
        expected = StreamingBlobIdentity(
            payload_digest="sha256:" + hashlib.sha256(payload).hexdigest(),
            byte_count=len(payload),
            media_type="application/octet-stream",
            content_profile="opaque-test-v1",
        )
        writer = os.open(self.source, os.O_WRONLY)
        real_read = os.read

        def transient_reader() -> object:
            changed = False

            def read(fd: int, size: int) -> bytes:
                nonlocal changed
                if not changed:
                    os.pwrite(writer, b"X", 0)
                    block = real_read(fd, size)
                    os.pwrite(writer, payload[:1], 0)
                    changed = True
                    return block
                return real_read(fd, size)

            return mock.patch("proofgraph_sat.streaming.os.read", side_effect=read)

        try:
            # Model a filesystem timestamp quantum that cannot reveal the
            # transient write. Ordinary capture honestly identifies the bytes
            # it observed; it does not claim they were a stable source image.
            with LocalFileCAS(self.cas_root) as cas:
                with transient_reader(), mock.patch(
                    "proofgraph_sat.streaming._stable_stat_key",
                    return_value=(1,),
                ):
                    captured = cas.put_file(
                        self.source,
                        media_type="application/octet-stream",
                        content_profile="opaque-test-v1",
                    )
                self.assertEqual(
                    captured.payload_digest,
                    "sha256:" + hashlib.sha256(observed_mutation).hexdigest(),
                )
                self.assertEqual(self.source.read_bytes(), payload)

                with transient_reader(), mock.patch(
                    "proofgraph_sat.streaming._stable_stat_key",
                    return_value=(1,),
                ):
                    with self.assertRaises(SATSchemaError):
                        cas.put_expected_file(self.source, expected)

                self.assertEqual(cas.put_expected_file(self.source, expected), expected)
                with self.assertRaises(SATSchemaError):
                    cas.put_expected_file(self.source, replace(expected, byte_count=1))
        finally:
            os.close(writer)

    def test_corruption_writable_entry_wrong_identity_and_closed_cas_reject(self) -> None:
        self.source.write_bytes(b"proof bytes\n")
        cas = LocalFileCAS(self.cas_root)
        identity = cas.put_file(
            self.source,
            media_type="application/x-lrat",
            content_profile="dense-full-lrat-text-v1",
        )
        final = self.cas_root / ("sha256-" + identity.payload_digest[7:])
        final.chmod(0o644)
        with self.assertRaises(SATSchemaError):
            with cas.open_verified(identity):
                pass
        final.chmod(0o444)
        wrong = replace(identity, byte_count=identity.byte_count + 1)
        with self.assertRaises(SATSchemaError):
            with cas.open_verified(wrong):
                pass
        cas.close()
        with self.assertRaises(SATSchemaError):
            cas.put_file(
                self.source,
                media_type="application/x-lrat",
                content_profile="dense-full-lrat-text-v1",
            )

    def test_caps_special_files_symlinks_and_relative_paths_fail_closed(self) -> None:
        self.source.write_bytes(b"123456789")
        with LocalFileCAS(
            self.cas_root, limits=StreamingLimits(max_bytes=8, chunk_bytes=4)
        ) as cas:
            with self.assertRaises(SATSafetyLimitError):
                cas.put_file(
                    self.source,
                    media_type="application/x-lrat",
                    content_profile="dense-full-lrat-text-v1",
                )
            with self.assertRaises(SATSchemaError):
                cas.put_file(
                    Path("relative.lrat"),
                    media_type="application/x-lrat",
                    content_profile="dense-full-lrat-text-v1",
                )

        symlink = self.root / "proof-link"
        symlink.symlink_to(self.source)
        with LocalFileCAS(self.cas_root) as cas:
            with self.assertRaises(SATSchemaError):
                cas.put_file(
                    symlink,
                    media_type="application/x-lrat",
                    content_profile="dense-full-lrat-text-v1",
                )

        fifo = self.root / "proof-fifo"
        os.mkfifo(fifo)
        with LocalFileCAS(self.cas_root) as cas:
            with self.assertRaises(SATSchemaError):
                cas.put_file(
                    fifo,
                    media_type="application/x-lrat",
                    content_profile="dense-full-lrat-text-v1",
                )

        root_link = self.root / "cas-link"
        root_link.symlink_to(self.cas_root, target_is_directory=True)
        with self.assertRaises(SATSchemaError):
            LocalFileCAS(root_link)

        class ForgedPath(type(Path("/"))):
            @property
            def parts(self) -> tuple[str, ...]:
                return ("/", "tmp/symlink-smuggle")

        with LocalFileCAS(self.cas_root) as cas:
            with self.assertRaises(SATSchemaError):
                cas.put_file(
                    ForgedPath("/ignored"),
                    media_type="application/octet-stream",
                    content_profile="opaque-test-v1",
                )

    def test_caller_limit_alias_and_internal_corruption_cannot_expand_caps(self) -> None:
        self.source.write_bytes(b"12345")
        caller_limits = StreamingLimits(max_bytes=4, chunk_bytes=4)
        with LocalFileCAS(self.cas_root, limits=caller_limits) as cas:
            object.__setattr__(caller_limits, "max_bytes", 5)
            with self.assertRaises(SATSafetyLimitError):
                cas.put_file(
                    self.source,
                    media_type="application/octet-stream",
                    content_profile="opaque-test-v1",
                )
            object.__setattr__(cas._limits, "max_bytes", True)
            with self.assertRaises(SATSafetyLimitError):
                cas.put_file(
                    self.source,
                    media_type="application/octet-stream",
                    content_profile="opaque-test-v1",
                )

    def test_root_descriptor_is_not_redirected_by_path_replacement(self) -> None:
        self.source.write_bytes(b"descriptor pinned\n")
        cas = LocalFileCAS(self.cas_root)
        moved_root = self.root / "original-cas"
        self.cas_root.rename(moved_root)
        self.cas_root.mkdir()
        identity = cas.put_file(
            self.source,
            media_type="application/octet-stream",
            content_profile="opaque-test-v1",
        )
        expected_name = "sha256-" + identity.payload_digest[7:]
        self.assertTrue((moved_root / expected_name).is_file())
        self.assertFalse((self.cas_root / expected_name).exists())
        with cas.open_verified(identity) as stream:
            self.assertEqual(stream.read(), b"descriptor pinned\n")
        cas.close()

    def test_existing_symlink_entry_and_staging_failure_leave_no_acceptance(self) -> None:
        self.source.write_bytes(b"same bytes\n")
        digest = hashlib.sha256(self.source.read_bytes()).hexdigest()
        target = self.root / "attacker"
        target.write_bytes(self.source.read_bytes())
        (self.cas_root / ("sha256-" + digest)).symlink_to(target)
        with LocalFileCAS(self.cas_root) as cas:
            with self.assertRaises(SATSchemaError):
                cas.put_file(
                    self.source,
                    media_type="application/octet-stream",
                    content_profile="opaque-test-v1",
                )
        self.assertFalse(any(path.name.startswith(".stage-") for path in self.cas_root.iterdir()))

    def test_multi_link_blob_and_insecure_root_are_rejected(self) -> None:
        self.source.write_bytes(b"hard-link boundary\n")
        with LocalFileCAS(self.cas_root) as cas:
            identity = cas.put_file(
                self.source,
                media_type="application/octet-stream",
                content_profile="opaque-test-v1",
            )
            final = self.cas_root / ("sha256-" + identity.payload_digest[7:])
            os.link(final, self.root / "external-link")
            with self.assertRaises(SATSchemaError):
                with cas.open_verified(identity):
                    pass

        insecure = self.root / "insecure-cas"
        insecure.mkdir(mode=0o777)
        insecure.chmod(0o777)
        with self.assertRaises(SATSchemaError):
            LocalFileCAS(insecure)

    def test_blob_larger_than_in_memory_lrat_profile_stays_streamed(self) -> None:
        block = b"x" * (1024 * 1024)
        with self.source.open("wb") as stream:
            for _ in range(MAX_LRAT_PROOF_BYTES // len(block)):
                stream.write(block)
            stream.write(b"\n")
        byte_count = MAX_LRAT_PROOF_BYTES + 1
        with LocalFileCAS(
            self.cas_root,
            limits=StreamingLimits(max_bytes=byte_count, chunk_bytes=len(block)),
        ) as cas:
            identity = cas.put_file(
                self.source,
                media_type="application/x-lrat",
                content_profile="future-streaming-lrat-test-v1",
            )
            self.assertEqual(identity.byte_count, byte_count)
            with cas.open_verified(identity) as stream:
                observed = 0
                while block_read := stream.read(len(block)):
                    observed += len(block_read)
                self.assertEqual(observed, byte_count)

    def test_retained_writer_cannot_change_the_sealed_consumer_snapshot(self) -> None:
        payload = b"original verified payload\n"
        self.source.write_bytes(payload)
        with LocalFileCAS(self.cas_root) as cas:
            identity = cas.put_file(
                self.source,
                media_type="application/octet-stream",
                content_profile="opaque-test-v1",
            )
            final = self.cas_root / ("sha256-" + identity.payload_digest[7:])
            writer = os.open(final, os.O_WRONLY)
            try:
                with cas.open_verified(identity) as stream:
                    os.pwrite(writer, b"X", 0)
                    os.fsync(writer)
                    stream.seek(0)
                    self.assertEqual(stream.read(), payload)
                    with self.assertRaises(OSError):
                        os.pwrite(stream.fileno(), b"Y", 0)
                    with self.assertRaises((OSError, ValueError)):
                        mmap.mmap(stream.fileno(), 1, access=mmap.ACCESS_WRITE)
                    os.pwrite(writer, payload[:1], 0)
                    os.fsync(writer)
                with cas.open_verified(identity) as stream:
                    self.assertEqual(stream.read(), payload)
            finally:
                os.close(writer)

    def test_descriptor_failures_translate_and_do_not_leak(self) -> None:
        self.source.write_bytes(b"descriptor lifecycle\n")
        with LocalFileCAS(self.cas_root) as cas:
            identity = cas.put_file(
                self.source,
                media_type="application/octet-stream",
                content_profile="opaque-test-v1",
            )
            before = len(tuple(Path("/proc/self/fd").iterdir()))
            with mock.patch(
                "proofgraph_sat.streaming.os.fstat",
                side_effect=OSError("injected fstat failure"),
            ):
                with self.assertRaises(SATSchemaError):
                    with cas.open_verified(identity):
                        pass
            self.assertEqual(len(tuple(Path("/proc/self/fd").iterdir())), before)

            with mock.patch(
                "proofgraph_sat.streaming.os.fdopen",
                side_effect=OSError("injected fdopen failure"),
            ):
                with self.assertRaises(SATSchemaError):
                    with cas.open_verified(identity):
                        pass
            self.assertEqual(len(tuple(Path("/proc/self/fd").iterdir())), before)

    def test_staging_and_directory_sync_failures_are_typed(self) -> None:
        self.source.write_bytes(b"durability boundary\n")
        with LocalFileCAS(self.cas_root) as cas:
            with mock.patch(
                "proofgraph_sat.streaming.os.fsync",
                side_effect=OSError("injected staging fsync failure"),
            ):
                with self.assertRaises(SATSchemaError):
                    cas.put_file(
                        self.source,
                        media_type="application/octet-stream",
                        content_profile="opaque-test-v1",
                    )
            self.assertFalse(any(self.cas_root.iterdir()))

            with mock.patch(
                "proofgraph_sat.streaming.os.fchmod",
                side_effect=OSError("injected staging chmod failure"),
            ):
                with self.assertRaises(SATSchemaError):
                    cas.put_file(
                        self.source,
                        media_type="application/octet-stream",
                        content_profile="opaque-test-v1",
                    )
            self.assertFalse(any(self.cas_root.iterdir()))

            real_fsync = os.fsync

            def fail_root_sync(fd: int) -> None:
                if fd == cas._root_fd:
                    raise OSError("injected root fsync failure")
                real_fsync(fd)

            with mock.patch(
                "proofgraph_sat.streaming.os.fsync", side_effect=fail_root_sync
            ):
                with self.assertRaises(SATSchemaError):
                    cas.put_file(
                        self.source,
                        media_type="application/octet-stream",
                        content_profile="opaque-test-v1",
                    )
            # The content-addressed link may already exist, but no identity was
            # returned. A later call must reverify before returning one.
            self.assertEqual(len(tuple(self.cas_root.iterdir())), 1)
            identity = cas.put_file(
                self.source,
                media_type="application/octet-stream",
                content_profile="opaque-test-v1",
            )
            with cas.open_verified(identity) as stream:
                self.assertEqual(stream.read(), self.source.read_bytes())


if __name__ == "__main__":
    unittest.main()
