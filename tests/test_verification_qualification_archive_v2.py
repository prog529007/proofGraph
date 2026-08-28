from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.verification_qualification_archive_v2 import (
    LINUX_QUALIFICATION_BUNDLE_KIND_V2,
    MAC_VM_QUALIFICATION_BUNDLE_KIND_V2,
    QualificationBundleArchiveV2,
    VerificationQualificationArchiveV2Error,
    export_qualification_bundle_archive_v2,
    import_linux_qualification_bundle_archive_v2,
    import_mac_vm_qualification_bundle_archive_v2,
    import_qualification_bundle_archive_v2,
    read_qualification_bundle_archive_v2,
    write_qualification_bundle_archive_v2,
)
from proofgraph.verification_qualification_v2 import (
    VerificationQualificationBundleV2,
    VerificationQualificationV2Error,
    require_harness_issued_qualification_bundle_v2,
    review_qualification_bundle_v2,
)
from proofgraph.verification_vm_qualification_v2 import (
    MacHostedLinuxVMQualificationBundleV2,
    MacHostedLinuxVMQualificationV2Error,
    require_harness_issued_mac_hosted_linux_vm_qualification_bundle_v2,
    review_mac_hosted_linux_vm_qualification_bundle_v2,
)
import proofgraph.verification_qualification_archive_v2 as archive_v2
from tests import test_verification_qualification_v2 as linux_fixture_module
from tests import test_verification_vm_qualification_v2 as mac_fixture_module


def _unsafe_ustar(entries: tuple[tuple[str, bytes], ...]) -> bytes:
    """Build headers for parser adversaries without applying inventory checks."""

    output = bytearray()
    for path, payload in entries:
        output.extend(archive_v2._ustar_header(path, len(payload)))
        output.extend(payload)
        output.extend(b"\0" * ((-len(payload)) % 512))
    output.extend(b"\0" * 1024)
    return bytes(output)


def _replace_member_and_rebind_inventory(
    archive: QualificationBundleArchiveV2,
    *,
    path: str,
    payload: bytes,
) -> bytes:
    members = list(archive_v2._decode_ustar(archive.archive_bytes))
    manifest = archive_v2._parse_manifest(members[0][1])
    inventory = tuple(
        replace(
            entry,
            payload_digest=sha256_digest(payload),
            size_bytes=len(payload),
        )
        if entry.path == path
        else entry
        for entry in manifest.entries
    )
    manifest = replace(
        manifest,
        manifest_digest="",
        entries=inventory,
    ).with_digest()
    rebound = [
        ("manifest.json", canonical_json_bytes(manifest.to_dict())),
        *(
            (member_path, payload if member_path == path else member_payload)
            for member_path, member_payload in members[1:]
        ),
    ]
    return archive_v2._encode_ustar(tuple(rebound))


def _mutate_second_header(
    archive: QualificationBundleArchiveV2,
    mutation,
) -> bytes:
    raw = bytearray(archive.archive_bytes)
    manifest_size = len(archive_v2._decode_ustar(archive.archive_bytes)[0][1])
    offset = 512 + ((manifest_size + 511) // 512) * 512
    header = bytearray(raw[offset : offset + 512])
    mutation(header)
    header[148:156] = b"        "
    header[148:156] = f"{sum(header):06o}".encode("ascii") + b"\0 "
    raw[offset : offset + 512] = header
    return bytes(raw)


def _linux_bundle_with_arbitrary_blob(
    bundle: VerificationQualificationBundleV2,
) -> tuple[VerificationQualificationBundleV2, bytes]:
    # The nested operational archive is deliberately opaque binary evidence,
    # yet is semantically indexed and reviewed by the enclosing qualification.
    # Use that real blob instead of corrupting a fixed JSON observation merely
    # to exercise the outer tar encoder.
    payload = next(
        item.payload
        for item in bundle.blobs
        if item.payload_digest
        == bundle.report.operational_qualification_archive_digest
    )
    return bundle, payload


class VerificationQualificationArchiveV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        linux_fixture = linux_fixture_module.VerificationQualificationV2Fixture(
            methodName="runTest"
        )
        linux_fixture.setUp()
        try:
            cls.linux_bundle = linux_fixture.run_bundle()
        finally:
            linux_fixture.doCleanups()

        mac_fixture = mac_fixture_module.MacHostedLinuxVMQualificationV2Tests(
            methodName="runTest"
        )
        mac_fixture.setUp()
        try:
            cls.mac_bundle = mac_fixture._run()
        finally:
            mac_fixture.tearDown()

    def test_linux_archive_is_deterministic_content_addressed_and_round_trips(
        self,
    ) -> None:
        first = export_qualification_bundle_archive_v2(self.linux_bundle)
        second = export_qualification_bundle_archive_v2(self.linux_bundle)
        self.assertEqual(first.archive_bytes, second.archive_bytes)
        self.assertEqual(first.archive_digest, sha256_digest(first.archive_bytes))
        self.assertEqual(first.bundle_kind, LINUX_QUALIFICATION_BUNDLE_KIND_V2)

        imported = import_linux_qualification_bundle_archive_v2(first)
        self.assertIs(type(imported), VerificationQualificationBundleV2)
        self.assertEqual(imported.report, self.linux_bundle.report)
        self.assertEqual(imported.probe_evidence, self.linux_bundle.probe_evidence)
        self.assertEqual(
            imported.structural_evidence, self.linux_bundle.structural_evidence
        )
        self.assertEqual(imported.blobs, self.linux_bundle.blobs)
        self.assertIs(review_qualification_bundle_v2(imported), imported.report)
        with self.assertRaisesRegex(VerificationQualificationV2Error, "not issued"):
            require_harness_issued_qualification_bundle_v2(imported)

    def test_mac_vm_archive_is_deterministic_and_import_stays_unissued(self) -> None:
        first = export_qualification_bundle_archive_v2(self.mac_bundle)
        second = export_qualification_bundle_archive_v2(self.mac_bundle)
        self.assertEqual(first.archive_bytes, second.archive_bytes)
        self.assertEqual(first.archive_digest, sha256_digest(first.archive_bytes))
        self.assertEqual(first.bundle_kind, MAC_VM_QUALIFICATION_BUNDLE_KIND_V2)

        imported = import_mac_vm_qualification_bundle_archive_v2(first.archive_bytes)
        self.assertIs(type(imported), MacHostedLinuxVMQualificationBundleV2)
        self.assertEqual(imported.report, self.mac_bundle.report)
        self.assertEqual(imported.probe_evidence, self.mac_bundle.probe_evidence)
        self.assertEqual(
            imported.structural_evidence, self.mac_bundle.structural_evidence
        )
        self.assertEqual(imported.blobs, self.mac_bundle.blobs)
        self.assertIs(
            review_mac_hosted_linux_vm_qualification_bundle_v2(imported),
            imported.report,
        )
        with self.assertRaisesRegex(
            MacHostedLinuxVMQualificationV2Error, "not identity-sealed"
        ):
            require_harness_issued_mac_hosted_linux_vm_qualification_bundle_v2(
                imported
            )

    def test_arbitrary_evidence_blob_bytes_survive_without_json_encoding(self) -> None:
        bundle, payload = _linux_bundle_with_arbitrary_blob(self.linux_bundle)
        archive = export_qualification_bundle_archive_v2(bundle)
        imported = import_linux_qualification_bundle_archive_v2(archive)
        self.assertIn(payload, tuple(item.payload for item in imported.blobs))
        members = dict(archive_v2._decode_ustar(archive.archive_bytes))
        digest = sha256_digest(payload).removeprefix("sha256:")
        self.assertEqual(members[f"blobs/sha256/{digest}"], payload)

    def test_typed_imports_reject_cross_kind_packages(self) -> None:
        linux = export_qualification_bundle_archive_v2(self.linux_bundle)
        mac = export_qualification_bundle_archive_v2(self.mac_bundle)
        with self.assertRaisesRegex(
            VerificationQualificationArchiveV2Error, "kind differs"
        ):
            import_mac_vm_qualification_bundle_archive_v2(linux)
        with self.assertRaisesRegex(
            VerificationQualificationArchiveV2Error, "kind differs"
        ):
            import_linux_qualification_bundle_archive_v2(mac)

    def test_forged_cross_kind_manifest_cannot_reinterpret_records(self) -> None:
        archive = export_qualification_bundle_archive_v2(self.linux_bundle)
        members = list(archive_v2._decode_ustar(archive.archive_bytes))
        manifest = archive_v2._parse_manifest(members[0][1])
        manifest = replace(
            manifest,
            manifest_digest="",
            bundle_kind=MAC_VM_QUALIFICATION_BUNDLE_KIND_V2,
        ).with_digest()
        members[0] = ("manifest.json", canonical_json_bytes(manifest.to_dict()))
        forged = archive_v2._encode_ustar(tuple(members))
        with self.assertRaises(VerificationQualificationArchiveV2Error):
            import_qualification_bundle_archive_v2(forged)

    def test_missing_extra_and_substituted_members_fail_closed(self) -> None:
        archive = export_qualification_bundle_archive_v2(self.linux_bundle)
        members = list(archive_v2._decode_ustar(archive.archive_bytes))
        manifest = archive_v2._parse_manifest(members[0][1])
        blob_path = next(item.path for item in manifest.entries if item.role == "blob")
        missing = archive_v2._encode_ustar(
            tuple(item for item in members if item[0] != blob_path)
        )
        extra = archive_v2._encode_ustar(
            (
                members[0],
                *tuple(sorted((*members[1:], ("zz-extra", b"extra")))),
            )
        )
        substituted_members = [
            (path, payload + b"x" if path == blob_path else payload)
            for path, payload in members
        ]
        substituted = archive_v2._encode_ustar(tuple(substituted_members))
        for payload in (missing, extra, substituted):
            with self.subTest(case=sha256_digest(payload)):
                with self.assertRaises(VerificationQualificationArchiveV2Error):
                    import_qualification_bundle_archive_v2(payload)

    def test_duplicate_traversal_link_and_noncanonical_metadata_fail_closed(self) -> None:
        archive = export_qualification_bundle_archive_v2(self.linux_bundle)
        members = list(archive_v2._decode_ustar(archive.archive_bytes))
        duplicate = _unsafe_ustar(
            tuple((members[0], members[1], members[1], *members[2:]))
        )

        def traversal(header: bytearray) -> None:
            header[:100] = b"\0" * 100
            header[:9] = b"../escape"

        traversing = _mutate_second_header(archive, traversal)
        linked = _mutate_second_header(
            archive, lambda header: header.__setitem__(156, ord("2"))
        )
        noncanonical_mode = _mutate_second_header(
            archive, lambda header: header.__setitem__(slice(100, 108), b"0000644\0")
        )
        for payload in (duplicate, traversing, linked, noncanonical_mode):
            with self.subTest(case=sha256_digest(payload)):
                with self.assertRaises(VerificationQualificationArchiveV2Error):
                    import_qualification_bundle_archive_v2(payload)

    def test_noncanonical_json_fails_even_when_inventory_is_rebound(self) -> None:
        archive = export_qualification_bundle_archive_v2(self.linux_bundle)
        members = dict(archive_v2._decode_ustar(archive.archive_bytes))
        noncanonical_report = members["records/report.json"] + b"\n"
        rebound = _replace_member_and_rebind_inventory(
            archive,
            path="records/report.json",
            payload=noncanonical_report,
        )
        with self.assertRaisesRegex(
            VerificationQualificationArchiveV2Error, "canonical"
        ):
            import_qualification_bundle_archive_v2(rebound)

    def test_truncation_trailing_blocks_and_mutated_wrapper_fail_closed(self) -> None:
        archive = export_qualification_bundle_archive_v2(self.linux_bundle)
        trailing = archive.archive_bytes + b"\0" * 512
        truncated = archive.archive_bytes[:-512]
        forged_wrapper = export_qualification_bundle_archive_v2(self.linux_bundle)
        object.__setattr__(
            forged_wrapper,
            "manifest_digest",
            sha256_digest(b"forged-manifest"),
        )
        for payload in (trailing, truncated, forged_wrapper):
            with self.subTest(case=type(payload).__name__):
                with self.assertRaises(VerificationQualificationArchiveV2Error):
                    import_qualification_bundle_archive_v2(payload)

    def test_exclusive_file_write_and_stable_read_round_trip(self) -> None:
        archive = export_qualification_bundle_archive_v2(self.linux_bundle)
        with tempfile.TemporaryDirectory(prefix="pg-qualification-archive-") as root:
            target = Path(root) / "linux-qualification.tar"
            written = write_qualification_bundle_archive_v2(target, archive)
            self.assertEqual(written, target.resolve())
            self.assertEqual(target.read_bytes(), archive.archive_bytes)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o400)

            loaded = read_qualification_bundle_archive_v2(target)
            self.assertEqual(loaded.archive_bytes, archive.archive_bytes)
            self.assertEqual(loaded.archive_digest, archive.archive_digest)
            self.assertEqual(loaded.manifest_digest, archive.manifest_digest)
            imported = import_linux_qualification_bundle_archive_v2(loaded)
            self.assertEqual(imported.report, self.linux_bundle.report)
            with self.assertRaisesRegex(
                VerificationQualificationV2Error, "not issued"
            ):
                require_harness_issued_qualification_bundle_v2(imported)

            with self.assertRaisesRegex(
                VerificationQualificationArchiveV2Error, "already exists"
            ):
                write_qualification_bundle_archive_v2(target, archive)
            self.assertEqual(target.read_bytes(), archive.archive_bytes)

    def test_file_helpers_reject_links_special_files_and_excessive_inputs(self) -> None:
        archive = export_qualification_bundle_archive_v2(self.linux_bundle)
        with tempfile.TemporaryDirectory(prefix="pg-qualification-archive-") as root:
            directory = Path(root)
            target = directory / "qualification.tar"
            write_qualification_bundle_archive_v2(target, archive)
            link = directory / "qualification-link.tar"
            link.symlink_to(target)
            with self.assertRaises(VerificationQualificationArchiveV2Error):
                read_qualification_bundle_archive_v2(link)
            with self.assertRaises(VerificationQualificationArchiveV2Error):
                read_qualification_bundle_archive_v2(directory)

            excessive = directory / "excessive.tar"
            excessive.write_bytes(b"x" * 65)
            excessive.chmod(0o400)
            with mock.patch.object(
                archive_v2,
                "MAX_QUALIFICATION_BUNDLE_ARCHIVE_V2_BYTES",
                64,
            ):
                with self.assertRaisesRegex(
                    VerificationQualificationArchiveV2Error, "within bounds"
                ):
                    read_qualification_bundle_archive_v2(excessive)

            hardlink = directory / "qualification-hardlink.tar"
            hardlink.hardlink_to(target)
            with self.assertRaisesRegex(
                VerificationQualificationArchiveV2Error,
                "one trusted-owner 0400 regular inode",
            ):
                read_qualification_bundle_archive_v2(target)
            hardlink.unlink()

            target.chmod(0o600)
            with self.assertRaisesRegex(
                VerificationQualificationArchiveV2Error,
                "one trusted-owner 0400 regular inode",
            ):
                read_qualification_bundle_archive_v2(target)

    def test_failed_file_write_preserves_invalid_residue_and_existing_target(
        self,
    ) -> None:
        archive = export_qualification_bundle_archive_v2(self.linux_bundle)
        with tempfile.TemporaryDirectory(prefix="pg-qualification-archive-") as root:
            target = Path(root) / "qualification.tar"
            with mock.patch.object(
                archive_v2.os,
                "write",
                side_effect=OSError("simulated write failure"),
            ):
                with self.assertRaisesRegex(
                    VerificationQualificationArchiveV2Error,
                    "failed before commit",
                ):
                    write_qualification_bundle_archive_v2(target, archive)
            self.assertTrue(target.exists())
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            with self.assertRaisesRegex(
                VerificationQualificationArchiveV2Error,
                "one trusted-owner 0400 regular inode",
            ):
                read_qualification_bundle_archive_v2(target)

            existing = Path(root) / "existing.tar"
            existing.write_bytes(b"owner data")
            with self.assertRaisesRegex(
                VerificationQualificationArchiveV2Error, "already exists"
            ):
                write_qualification_bundle_archive_v2(existing, archive)
            self.assertEqual(existing.read_bytes(), b"owner data")

    def test_file_helpers_reject_unsafe_parent(self) -> None:
        archive = export_qualification_bundle_archive_v2(self.linux_bundle)
        with tempfile.TemporaryDirectory(prefix="pg-qualification-archive-") as root:
            shared_parent = Path(root) / "shared"
            shared_parent.mkdir(mode=0o700)
            shared_parent.chmod(0o777)
            with self.assertRaisesRegex(
                VerificationQualificationArchiveV2Error,
                "not shared-writable",
            ):
                write_qualification_bundle_archive_v2(
                    shared_parent / "qualification.tar",
                    archive,
                )

    def test_stable_reader_detects_descriptor_identity_drift(self) -> None:
        archive = export_qualification_bundle_archive_v2(self.linux_bundle)
        with tempfile.TemporaryDirectory(prefix="pg-qualification-archive-") as root:
            target = Path(root) / "qualification.tar"
            write_qualification_bundle_archive_v2(target, archive)
            with mock.patch.object(
                archive_v2,
                "_stable_file_identity",
                side_effect=((1,), (2,)),
            ):
                with self.assertRaisesRegex(
                    VerificationQualificationArchiveV2Error,
                    "changed while being read",
                ):
                    read_qualification_bundle_archive_v2(target)

    def test_stable_reader_detects_named_leaf_substitution_while_parsing(
        self,
    ) -> None:
        archive = export_qualification_bundle_archive_v2(self.linux_bundle)
        with tempfile.TemporaryDirectory(prefix="pg-qualification-archive-") as root:
            target = Path(root) / "qualification.tar"
            write_qualification_bundle_archive_v2(target, archive)
            original_import = archive_v2._import_archive_bytes

            def import_then_substitute(*arguments, **keywords):
                imported = original_import(*arguments, **keywords)
                target.unlink()
                target.write_bytes(archive.archive_bytes)
                target.chmod(0o400)
                return imported

            with mock.patch.object(
                archive_v2,
                "_import_archive_bytes",
                side_effect=import_then_substitute,
            ):
                with self.assertRaisesRegex(
                    VerificationQualificationArchiveV2Error,
                    "path changed while being parsed",
                ):
                    read_qualification_bundle_archive_v2(target)


if __name__ == "__main__":
    unittest.main()
