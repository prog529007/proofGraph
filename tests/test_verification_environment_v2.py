from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.canonical import SchemaValidationError, sha256_digest
from proofgraph.verification_environment_v2 import (
    CRITICAL_CLOSURE_EXACT_CAPABILITY,
    CriticalToolchainFileV2,
    VerificationEnvironmentManifestV2,
    VerificationEnvironmentV2Error,
    capture_verification_environment_v2,
    critical_toolchain_manifest_digest,
    require_current_verification_environment_v2,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class VerificationEnvironmentV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve(strict=True)
        os.chmod(self.root, 0o700)
        self.checker = self.root / "checker"
        self.checker.write_bytes(b"exact checker bytes")
        self.checker.chmod(0o500)
        self.runtime_data = self.root / "runtime.dat"
        self.runtime_data.write_bytes(b"exact runtime data")
        self.runtime_data.chmod(0o400)
        self.platform = ("linux", "x86_64", "6.8.0-qualified")
        self.identity_kwargs = {
            "isolation_backend": "linux-landlock6-seccomp-rlimit/2",
            "executor_interface_digest": digest("executor-interface"),
            "executor_implementation_digest": digest("executor-implementation"),
            "executor_configuration_digest": digest("executor-configuration"),
            "coordinator_runtime_implementation_digest": digest("coordinator-runtime"),
        }

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def capture(
        self,
        critical_files: tuple[tuple[str, Path], ...] | None = None,
    ) -> VerificationEnvironmentManifestV2:
        selected = (
            (
                ("runtime.data", self.runtime_data),
                ("checker.primary", self.checker),
            )
            if critical_files is None
            else critical_files
        )
        with patch(
            "proofgraph.verification_environment_v2._native_linux_identity",
            return_value=self.platform,
        ):
            return capture_verification_environment_v2(
                critical_files=selected,
                **self.identity_kwargs,
            )

    def require_current(self, manifest: object) -> VerificationEnvironmentManifestV2:
        with patch(
            "proofgraph.verification_environment_v2._native_linux_identity",
            return_value=self.platform,
        ):
            return require_current_verification_environment_v2(manifest)

    def test_capture_is_canonical_sorted_and_rechecks_full_inventory(self) -> None:
        manifest = self.capture()
        self.assertTrue(manifest.verify_digest())
        self.assertIs(self.require_current(manifest), manifest)
        self.assertEqual(manifest.operating_system, "linux")
        self.assertEqual(manifest.architecture, "x86_64")
        self.assertEqual(manifest.kernel_release, "6.8.0-qualified")
        self.assertEqual(
            tuple(item.role for item in manifest.critical_files),
            ("checker.primary", "runtime.data"),
        )
        checker = manifest.critical_files[0]
        self.assertEqual(checker.absolute_path, self.checker.as_posix())
        self.assertEqual(checker.content_digest, sha256_digest(self.checker.read_bytes()))
        self.assertEqual(checker.size_bytes, self.checker.stat().st_size)
        self.assertEqual(checker.link_count, 1)
        self.assertTrue(checker.executable)
        self.assertEqual(
            manifest.toolchain_manifest_digest,
            critical_toolchain_manifest_digest(manifest.critical_files),
        )
        self.assertEqual(
            CRITICAL_CLOSURE_EXACT_CAPABILITY,
            "toolchain.critical-closure-exact",
        )

    def test_toolchain_content_identity_is_path_independent_but_deployment_is_not(self) -> None:
        first = self.capture()
        relocated_root = self.root / "relocated"
        relocated_root.mkdir(mode=0o700)
        relocated_checker = relocated_root / "checker-copy"
        relocated_checker.write_bytes(self.checker.read_bytes())
        relocated_checker.chmod(0o500)
        relocated_data = relocated_root / "runtime-copy.dat"
        relocated_data.write_bytes(self.runtime_data.read_bytes())
        relocated_data.chmod(0o400)
        second = self.capture(
            (
                ("checker.primary", relocated_checker),
                ("runtime.data", relocated_data),
            )
        )
        self.assertEqual(
            first.toolchain_manifest_digest,
            second.toolchain_manifest_digest,
        )
        self.assertNotEqual(
            first.environment_manifest_digest,
            second.environment_manifest_digest,
        )
        self.assertNotEqual(
            tuple(item.absolute_path for item in first.critical_files),
            tuple(item.absolute_path for item in second.critical_files),
        )

    def test_exact_round_trip_and_forged_record_digest_are_checked(self) -> None:
        manifest = self.capture()
        decoded = VerificationEnvironmentManifestV2.from_dict(manifest.to_dict())
        self.assertEqual(decoded, manifest)
        self.assertIs(self.require_current(decoded), decoded)

        forged = manifest.to_dict()
        forged["kernel_release"] = "6.8.1-substituted"
        with self.assertRaisesRegex(Exception, "digest"):
            VerificationEnvironmentManifestV2.from_dict(forged)
        forged = manifest.to_dict()
        forged["unknown"] = "field"
        with self.assertRaises(SchemaValidationError):
            VerificationEnvironmentManifestV2.from_dict(forged)
        with self.assertRaisesRegex(VerificationEnvironmentV2Error, "exact"):
            self.require_current(object())

    def test_structurally_valid_self_assertion_cannot_forge_current_filesystem(self) -> None:
        manifest = self.capture()
        original = manifest.critical_files[0]
        fabricated = replace(original, inode=original.inode + 10_000_000)
        forged = replace(
            manifest,
            environment_manifest_digest="",
            critical_files=(fabricated, *manifest.critical_files[1:]),
        ).with_digest()
        self.assertTrue(forged.verify_digest())
        with self.assertRaisesRegex(
            VerificationEnvironmentV2Error,
            "drifted",
        ):
            self.require_current(forged)

    def test_rejects_wrong_platform_and_kernel(self) -> None:
        manifest = self.capture()
        for current in (
            ("darwin", "arm64", "22.6.0"),
            ("linux", "aarch64", manifest.kernel_release),
            ("linux", "x86_64", "6.9.0-different"),
        ):
            with self.subTest(current=current), patch(
                "proofgraph.verification_environment_v2._native_linux_identity",
                return_value=current,
            ), self.assertRaisesRegex(
                VerificationEnvironmentV2Error,
                "differs",
            ):
                require_current_verification_environment_v2(manifest)

    def test_rejects_wrong_path_independent_toolchain_digest(self) -> None:
        manifest = self.capture()
        with self.assertRaisesRegex(SchemaValidationError, "path-independent"):
            replace(manifest, toolchain_manifest_digest=digest("wrong-toolchain"))

        altered = replace(
            manifest.critical_files[0],
            content_digest=digest("invented-content"),
        )
        with self.assertRaisesRegex(SchemaValidationError, "path-independent"):
            replace(manifest, critical_files=(altered, *manifest.critical_files[1:]))

    def test_rejects_symlink_special_shared_writable_and_hardlinked_files(self) -> None:
        symlink = self.root / "checker-link"
        symlink.symlink_to(self.checker)
        shared = self.root / "shared"
        shared.write_bytes(b"shared")
        shared.chmod(0o522)
        fifo = self.root / "fifo"
        os.mkfifo(fifo, 0o400)
        hardlink = self.root / "checker-hardlink"
        os.link(self.checker, hardlink)

        cases = (
            (("checker.link", symlink), "symbolic link"),
            (("runtime.shared", shared), "shared|writable"),
            (("runtime.fifo", fifo), "regular file"),
            (("checker.primary", self.checker), "hard link"),
        )
        for source, message in cases:
            with self.subTest(path=source[1]), self.assertRaisesRegex(
                VerificationEnvironmentV2Error,
                message,
            ):
                self.capture((source,))

    def test_rejects_duplicate_role_path_and_inode_inventory(self) -> None:
        other = self.root / "other"
        other.write_bytes(b"other")
        other.chmod(0o400)
        invalid = (
            (
                ("runtime.data", self.runtime_data),
                ("runtime.data", other),
            ),
            (
                ("runtime.first", self.runtime_data),
                ("runtime.second", self.runtime_data),
            ),
        )
        for sources in invalid:
            with self.subTest(sources=sources), self.assertRaisesRegex(
                (SchemaValidationError, VerificationEnvironmentV2Error),
                "duplicate|hard link",
            ):
                self.capture(sources)

        manifest = self.capture((("checker.primary", other),))
        duplicate_inode = replace(
            manifest.critical_files[0],
            role="runtime.second",
            absolute_path=(self.root / "imaginary").as_posix(),
        )
        with self.assertRaisesRegex(SchemaValidationError, "duplicate inode"):
            VerificationEnvironmentManifestV2(
                operating_system=manifest.operating_system,
                architecture=manifest.architecture,
                kernel_release=manifest.kernel_release,
                isolation_backend=manifest.isolation_backend,
                executor_interface_digest=manifest.executor_interface_digest,
                executor_implementation_digest=manifest.executor_implementation_digest,
                executor_configuration_digest=manifest.executor_configuration_digest,
                coordinator_runtime_implementation_digest=(
                    manifest.coordinator_runtime_implementation_digest
                ),
                toolchain_manifest_digest=digest("placeholder"),
                critical_files=(manifest.critical_files[0], duplicate_inode),
            )

    def test_recheck_detects_bytes_mode_and_timestamp_drift(self) -> None:
        for mutation in ("bytes", "mode", "timestamp"):
            with self.subTest(mutation=mutation):
                self.checker.chmod(0o700)
                self.checker.write_bytes(b"exact checker bytes")
                self.checker.chmod(0o500)
                manifest = self.capture((("checker.primary", self.checker),))
                if mutation == "bytes":
                    self.checker.chmod(0o700)
                    self.checker.write_bytes(b"changed checker byte")
                    self.checker.chmod(0o500)
                elif mutation == "mode":
                    self.checker.chmod(0o400)
                else:
                    current = self.checker.stat()
                    os.utime(
                        self.checker,
                        ns=(current.st_atime_ns, current.st_mtime_ns + 1_000_000),
                    )
                with self.assertRaises(VerificationEnvironmentV2Error):
                    self.require_current(manifest)

    def test_capture_detects_mutation_while_streaming(self) -> None:
        real_read = os.read
        changed = False

        def mutating_read(descriptor: int, count: int) -> bytes:
            nonlocal changed
            payload = real_read(descriptor, count)
            if payload and not changed:
                changed = True
                self.checker.chmod(0o700)
                self.checker.write_bytes(b"mutated during read")
            return payload

        with patch(
            "proofgraph.verification_environment_v2.os.read",
            side_effect=mutating_read,
        ), self.assertRaisesRegex(
            VerificationEnvironmentV2Error,
            "changed|grew|truncated",
        ):
            self.capture((("checker.primary", self.checker),))


if __name__ == "__main__":
    unittest.main()
