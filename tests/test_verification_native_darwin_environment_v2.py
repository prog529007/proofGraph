from __future__ import annotations

from pathlib import Path
import os
import sys
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.verification_environment_v2 import (
    CriticalToolchainFileV2,
    critical_toolchain_manifest_digest,
)
from proofgraph.verification_native_darwin_environment_v2 import (
    NativeDarwinVerificationEnvironmentManifestV2,
    NativeDarwinVerificationEnvironmentV2Error,
    _capture_native_darwin_critical_file_v2,
    capture_native_darwin_verification_environment_v2,
    parse_native_darwin_verification_environment_v2,
    require_current_native_darwin_verification_environment_v2,
)


class NativeDarwinVerificationEnvironmentV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.file = CriticalToolchainFileV2(
            role="checker.primary",
            absolute_path="/opt/proofgraph/checker",
            content_digest=sha256_digest(b"checker"),
            size_bytes=7,
            mode=0o500,
            owner_uid=501,
            owner_gid=20,
            device=1,
            inode=4,
            link_count=1,
            mtime_ns=3,
            ctime_ns=4,
            executable=True,
        )
        self.coordinator = CriticalToolchainFileV2(
            role="coordinator.runner-executable",
            absolute_path=Path(sys.executable).resolve(strict=True).as_posix(),
            content_digest=sha256_digest(b"coordinator"),
            size_bytes=11,
            mode=0o500,
            owner_uid=501,
            owner_gid=20,
            device=1,
            inode=2,
            link_count=1,
            mtime_ns=3,
            ctime_ns=4,
            executable=True,
        )
        self.runtime = CriticalToolchainFileV2(
            role="coordinator.runtime.0001",
            absolute_path="/opt/proofgraph/lib/python-runtime",
            content_digest=sha256_digest(b"runtime"),
            size_bytes=7,
            mode=0o400,
            owner_uid=501,
            owner_gid=20,
            device=1,
            inode=3,
            link_count=1,
            mtime_ns=3,
            ctime_ns=4,
            executable=False,
        )
        inventory = tuple(
            sorted(
                (self.file, self.coordinator, self.runtime),
                key=lambda item: (item.role, item.absolute_path),
            )
        )
        self.inventory = inventory
        self.manifest = NativeDarwinVerificationEnvironmentManifestV2(
            operating_system="darwin",
            architecture="arm64",
            kernel_release="22.6.0",
            macos_product_version="13.5",
            macos_build_version="22G74",
            isolation_backend="darwin-seatbelt-v2",
            executor_interface_digest=sha256_digest(b"interface"),
            executor_implementation_digest=sha256_digest(b"executor"),
            executor_configuration_digest=sha256_digest(b"configuration"),
            coordinator_runtime_implementation_digest=sha256_digest(b"runtime"),
            toolchain_manifest_digest=critical_toolchain_manifest_digest(inventory),
            critical_files=inventory,
        ).with_digest()

    def test_round_trip_is_generation_separated_and_canonical(self) -> None:
        payload = canonical_json_bytes(self.manifest.to_dict())
        parsed = parse_native_darwin_verification_environment_v2(payload)
        self.assertEqual(parsed, self.manifest)
        self.assertEqual(parsed.operating_system, "darwin")

        noncanonical = payload[:-1] + b" }"
        with self.assertRaises(NativeDarwinVerificationEnvironmentV2Error):
            parse_native_darwin_verification_environment_v2(noncanonical)

    def test_capture_and_current_recheck_bind_exact_platform_and_files(self) -> None:
        platform = ("darwin", "arm64", "22.6.0", "13.5", "22G74")
        records = {item.role: item for item in self.inventory}
        with (
            mock.patch(
                "proofgraph.verification_native_darwin_environment_v2."
                "native_darwin_platform_identity_v2",
                return_value=platform,
            ),
            mock.patch(
                "proofgraph.verification_native_darwin_environment_v2."
                "_capture_native_darwin_critical_file_v2",
                side_effect=lambda role, _path: records[role],
            ) as capture,
        ):
            manifest = capture_native_darwin_verification_environment_v2(
                critical_files=tuple(
                    (item.role, Path(item.absolute_path)) for item in self.inventory
                ),
                isolation_backend="darwin-seatbelt-v2",
                executor_interface_digest=sha256_digest(b"interface"),
                executor_implementation_digest=sha256_digest(b"executor"),
                executor_configuration_digest=sha256_digest(b"configuration"),
                coordinator_runtime_implementation_digest=sha256_digest(b"runtime"),
            )
            self.assertIs(
                require_current_native_darwin_verification_environment_v2(manifest),
                manifest,
            )
            self.assertEqual(capture.call_count, 7)

    def test_current_recheck_rejects_os_build_or_file_drift(self) -> None:
        with mock.patch(
            "proofgraph.verification_native_darwin_environment_v2."
            "native_darwin_platform_identity_v2",
            return_value=("darwin", "arm64", "22.6.0", "13.5.1", "22G90"),
        ):
            with self.assertRaises(NativeDarwinVerificationEnvironmentV2Error):
                require_current_native_darwin_verification_environment_v2(self.manifest)

        drifted = CriticalToolchainFileV2(
            **{
                **self.file.to_dict(),
                "content_digest": sha256_digest(b"drifted"),
            }
        )
        with (
            mock.patch(
                "proofgraph.verification_native_darwin_environment_v2."
                "native_darwin_platform_identity_v2",
                return_value=("darwin", "arm64", "22.6.0", "13.5", "22G74"),
            ),
            mock.patch(
                "proofgraph.verification_native_darwin_environment_v2."
                "_capture_native_darwin_critical_file_v2",
                side_effect=lambda role, _path: (
                    drifted
                    if role == self.file.role
                    else {item.role: item for item in self.inventory}[role]
                ),
            ),
        ):
            with self.assertRaises(NativeDarwinVerificationEnvironmentV2Error):
                require_current_native_darwin_verification_environment_v2(self.manifest)

    def test_schema_and_current_recheck_bind_the_running_coordinator(self) -> None:
        with self.assertRaisesRegex(
            ValueError, "exactly one coordinator runner executable"
        ):
            NativeDarwinVerificationEnvironmentManifestV2(
                operating_system="darwin",
                architecture="arm64",
                kernel_release="22.6.0",
                macos_product_version="13.5",
                macos_build_version="22G74",
                isolation_backend="darwin-seatbelt-v2",
                executor_interface_digest=sha256_digest(b"interface"),
                executor_implementation_digest=sha256_digest(b"executor"),
                executor_configuration_digest=sha256_digest(b"configuration"),
                coordinator_runtime_implementation_digest=sha256_digest(b"runtime"),
                toolchain_manifest_digest=critical_toolchain_manifest_digest((self.file,)),
                critical_files=(self.file,),
            )

        records = {item.role: item for item in self.inventory}
        with (
            mock.patch(
                "proofgraph.verification_native_darwin_environment_v2."
                "native_darwin_platform_identity_v2",
                return_value=("darwin", "arm64", "22.6.0", "13.5", "22G74"),
            ),
            mock.patch(
                "proofgraph.verification_native_darwin_environment_v2.sys.executable",
                "/bin/sh",
            ),
            mock.patch(
                "proofgraph.verification_native_darwin_environment_v2."
                "_capture_native_darwin_critical_file_v2",
                side_effect=lambda role, _path: records[role],
            ),
        ):
            with self.assertRaisesRegex(
                NativeDarwinVerificationEnvironmentV2Error,
                "current coordinator Python differs",
            ):
                require_current_native_darwin_verification_environment_v2(self.manifest)

    def test_native_capture_rejects_unprovable_extended_acl_custody(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-darwin-environment-acl-") as raw:
            path = Path(raw).resolve(strict=True) / "critical.bin"
            path.write_bytes(b"critical")
            os.chmod(path, 0o400)
            with (
                mock.patch(
                    "proofgraph.verification_native_darwin_environment_v2."
                    "sys.platform",
                    "darwin",
                ),
                mock.patch(
                    "proofgraph.verification_native_darwin_environment_v2."
                    "require_no_extended_darwin_acl_v2",
                    side_effect=OSError("unsafe ACL"),
                ),
                self.assertRaisesRegex(
                    NativeDarwinVerificationEnvironmentV2Error,
                    "extended-ACL custody",
                ),
            ):
                _capture_native_darwin_critical_file_v2(
                    "checker.primary",
                    path,
                )


if __name__ == "__main__":
    unittest.main()
