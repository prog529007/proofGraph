from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import NO_AUTHORITY
from proofgraph_research import adaptive_linux_platform as platform_module
from proofgraph_research.adaptive_linux_platform import (
    ADAPTIVE_LINUX_ARM64_PROFILE,
    ADAPTIVE_LINUX_X86_64_PROFILE,
    ELFDATA2LSB,
    ELFCLASS64,
    EM_AARCH64,
    EM_X86_64,
    ET_DYN,
    ET_REL,
    AdaptiveLinuxPlatformError,
    inspect_adaptive_linux_elf,
    resolve_adaptive_linux_profile,
)


def _elf64(machine: int, *, executable_type: int = ET_DYN) -> bytes:
    payload = bytearray(64)
    payload[:4] = b"\x7fELF"
    payload[4] = ELFCLASS64
    payload[5] = ELFDATA2LSB
    payload[6] = 1
    payload[16:18] = executable_type.to_bytes(2, "little")
    payload[18:20] = machine.to_bytes(2, "little")
    payload[20:24] = (1).to_bytes(4, "little")
    payload[52:54] = (64).to_bytes(2, "little")
    return bytes(payload)


class _Uname:
    def __init__(self, machine: str, *, sysname: str = "Linux") -> None:
        self.machine = machine
        self.sysname = sysname


class AdaptiveLinuxPlatformTests(unittest.TestCase):
    def _executable(self, root: Path, name: str, payload: bytes) -> Path:
        path = root / name
        path.write_bytes(payload)
        path.chmod(0o755)
        return path

    def test_profiles_are_static_distinct_canonical_and_authority_inert(self) -> None:
        default = resolve_adaptive_linux_profile()
        x86 = resolve_adaptive_linux_profile(ADAPTIVE_LINUX_X86_64_PROFILE)
        arm = resolve_adaptive_linux_profile(ADAPTIVE_LINUX_ARM64_PROFILE)

        self.assertIs(default, x86)
        self.assertEqual((x86.profile, x86.architecture), ("linux-x86_64", "x86_64"))
        self.assertEqual((arm.profile, arm.architecture), ("linux-arm64", "aarch64"))
        self.assertEqual(x86.elf_machine, 62)
        self.assertEqual(arm.elf_machine, 183)
        self.assertEqual(x86.authority_effect, NO_AUTHORITY)
        self.assertEqual(x86.identity_dict["kernel_architecture"], "x86_64")
        self.assertEqual(x86.identity_dict["elf_requirements"]["class"], "ELF64")
        self.assertEqual(
            x86.identity_dict["elf_requirements"]["data_encoding"],
            "little-endian",
        )
        self.assertEqual(x86.identity_dict["elf_requirements"]["machine"], 62)
        self.assertEqual(x86.identity_dict["authority_effect"], NO_AUTHORITY)
        self.assertEqual(x86.identity_dict["purpose"], "adaptive-worker-operational-platform")
        self.assertNotEqual(x86.identity_digest, arm.identity_digest)
        self.assertEqual(
            x86.identity_digest,
            sha256_digest(canonical_json_bytes(x86.identity_dict)),
        )
        self.assertNotIn("path", canonical_json_bytes(x86.identity_dict).decode("ascii"))

    def test_resolver_never_auto_selects_or_accepts_aliases(self) -> None:
        for name in ("linux-aarch64", "aarch64", "arm64", "", True, None):
            with self.subTest(name=name):
                with self.assertRaises(AdaptiveLinuxPlatformError):
                    resolve_adaptive_linux_profile(name)  # type: ignore[arg-type]

    def test_bounded_elf_inspection_accepts_native_exec_and_pie_headers(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            x86 = self._executable(root, "x86", _elf64(EM_X86_64, executable_type=2))
            arm = self._executable(root, "arm", _elf64(EM_AARCH64))
            real_read = os.read
            requested: list[int] = []

            def read(descriptor: int, count: int) -> bytes:
                requested.append(count)
                return real_read(descriptor, count)

            with mock.patch.object(platform_module.os, "read", side_effect=read):
                self.assertEqual(inspect_adaptive_linux_elf(x86).machine, EM_X86_64)
                self.assertEqual(inspect_adaptive_linux_elf(arm).machine, EM_AARCH64)
            self.assertEqual(requested, [64, 64])

    def test_executable_validation_rejects_cross_architecture_and_unsafe_paths(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            x86 = self._executable(root, "x86", _elf64(EM_X86_64))
            arm = self._executable(root, "arm", _elf64(EM_AARCH64))
            self.assertEqual(
                resolve_adaptive_linux_profile(ADAPTIVE_LINUX_X86_64_PROFILE)
                .require_executable(x86)
                .machine,
                EM_X86_64,
            )
            with self.assertRaisesRegex(AdaptiveLinuxPlatformError, "architecture"):
                resolve_adaptive_linux_profile(
                    ADAPTIVE_LINUX_ARM64_PROFILE
                ).require_executable(x86)

            link = root / "link"
            link.symlink_to(arm)
            non_executable = root / "non-executable"
            non_executable.write_bytes(_elf64(EM_AARCH64))
            directory = root / "directory"
            directory.mkdir()
            for path in (link, non_executable, directory, Path("relative")):
                with self.subTest(path=path):
                    with self.assertRaises(AdaptiveLinuxPlatformError):
                        inspect_adaptive_linux_elf(path)

    def test_generic_elf_inspection_supports_nonexecutable_objects_and_libraries(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            relocatable = root / "startup.o"
            relocatable.write_bytes(_elf64(EM_AARCH64, executable_type=ET_REL))
            shared = root / "runtime.so"
            shared.write_bytes(_elf64(EM_AARCH64, executable_type=ET_DYN))
            profile = resolve_adaptive_linux_profile(ADAPTIVE_LINUX_ARM64_PROFILE)

            self.assertEqual(
                profile.require_elf(
                    relocatable,
                    executable=False,
                    allowed_types=frozenset({ET_REL}),
                ).executable_type,
                ET_REL,
            )
            self.assertEqual(
                profile.require_elf(
                    shared,
                    executable=False,
                    allowed_types=frozenset({ET_DYN}),
                ).executable_type,
                ET_DYN,
            )
            with self.assertRaises(AdaptiveLinuxPlatformError):
                inspect_adaptive_linux_elf(
                    relocatable,
                    require_executable=True,
                    allowed_types=frozenset({ET_REL}),
                )

    def test_malformed_elf_headers_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            cases: dict[str, bytes] = {
                "truncated": b"\x7fELF",
                "not-elf": b"X" * 64,
                "elf32": _elf64(EM_X86_64)[:4] + b"\x01" + _elf64(EM_X86_64)[5:],
                "big-endian": _elf64(EM_X86_64)[:5] + b"\x02" + _elf64(EM_X86_64)[6:],
                "bad-ident-version": _elf64(EM_X86_64)[:6] + b"\x02" + _elf64(EM_X86_64)[7:],
                "relocatable": _elf64(EM_X86_64, executable_type=1),
                "unknown-machine": _elf64(0),
            }
            malformed_version = bytearray(_elf64(EM_X86_64))
            malformed_version[20:24] = (2).to_bytes(4, "little")
            cases["bad-version"] = bytes(malformed_version)
            malformed_size = bytearray(_elf64(EM_X86_64))
            malformed_size[52:54] = (63).to_bytes(2, "little")
            cases["bad-header-size"] = bytes(malformed_size)

            for name, payload in cases.items():
                with self.subTest(name=name):
                    path = self._executable(root, name, payload)
                    if name == "unknown-machine":
                        with self.assertRaisesRegex(
                            AdaptiveLinuxPlatformError, "architecture"
                        ):
                            resolve_adaptive_linux_profile().require_executable(path)
                    else:
                        with self.assertRaises(AdaptiveLinuxPlatformError):
                            inspect_adaptive_linux_elf(path)

    def test_current_host_requires_linux_known_kernel_and_matching_python_elf(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            x86_python = self._executable(root, "python-x86", _elf64(EM_X86_64))
            arm_python = self._executable(root, "python-arm", _elf64(EM_AARCH64))
            x86 = resolve_adaptive_linux_profile(ADAPTIVE_LINUX_X86_64_PROFILE)
            arm = resolve_adaptive_linux_profile(ADAPTIVE_LINUX_ARM64_PROFILE)

            with (
                mock.patch.object(platform_module.sys, "platform", "linux"),
                mock.patch.object(platform_module.sys, "executable", str(x86_python)),
                mock.patch.object(platform_module.os, "uname", return_value=_Uname("amd64")),
                mock.patch.object(
                    platform_module,
                    "_known_translation_indicators_absent",
                    return_value=True,
                ),
            ):
                self.assertEqual(x86.require_current_host().machine, EM_X86_64)
            with (
                mock.patch.object(platform_module.sys, "platform", "linux"),
                mock.patch.object(platform_module.sys, "executable", str(arm_python)),
                mock.patch.object(platform_module.os, "uname", return_value=_Uname("arm64")),
                mock.patch.object(
                    platform_module,
                    "_known_translation_indicators_absent",
                    return_value=True,
                ),
            ):
                self.assertEqual(arm.require_current_host().machine, EM_AARCH64)

            with mock.patch.object(platform_module.sys, "platform", "darwin"):
                with self.assertRaisesRegex(AdaptiveLinuxPlatformError, "native Linux"):
                    x86.require_current_host()
            with (
                mock.patch.object(platform_module.sys, "platform", "linux"),
                mock.patch.object(platform_module.os, "uname", return_value=_Uname("riscv64")),
            ):
                with self.assertRaisesRegex(AdaptiveLinuxPlatformError, "unsupported"):
                    x86.require_current_host()

    def test_current_host_rejects_profile_and_translation_mismatches(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            x86_python = self._executable(root, "python-x86", _elf64(EM_X86_64))
            x86 = resolve_adaptive_linux_profile(ADAPTIVE_LINUX_X86_64_PROFILE)
            arm = resolve_adaptive_linux_profile(ADAPTIVE_LINUX_ARM64_PROFILE)

            with (
                mock.patch.object(platform_module.sys, "platform", "linux"),
                mock.patch.object(platform_module.sys, "executable", str(x86_python)),
                mock.patch.object(platform_module.os, "uname", return_value=_Uname("aarch64")),
                mock.patch.object(
                    platform_module,
                    "_known_translation_indicators_absent",
                    return_value=True,
                ),
            ):
                with self.assertRaisesRegex(AdaptiveLinuxPlatformError, "profile"):
                    x86.require_current_host()
                with self.assertRaisesRegex(AdaptiveLinuxPlatformError, "architecture"):
                    arm.require_current_host()
            with (
                mock.patch.object(platform_module.sys, "platform", "linux"),
                mock.patch.object(platform_module.sys, "executable", str(x86_python)),
                mock.patch.object(
                    platform_module.os,
                    "uname",
                    return_value=_Uname("x86_64", sysname="NotLinux"),
                ),
                mock.patch.object(
                    platform_module,
                    "_known_translation_indicators_absent",
                    return_value=True,
                ),
            ):
                with self.assertRaisesRegex(AdaptiveLinuxPlatformError, "Linux kernel"):
                    x86.require_current_host()

    def test_current_host_rejects_known_or_unobservable_translation(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            python = self._executable(Path(raw), "python-x86", _elf64(EM_X86_64))
            profile = resolve_adaptive_linux_profile(ADAPTIVE_LINUX_X86_64_PROFILE)
            with (
                mock.patch.object(platform_module.sys, "platform", "linux"),
                mock.patch.object(platform_module.sys, "executable", str(python)),
                mock.patch.object(
                    platform_module.os,
                    "uname",
                    return_value=_Uname("x86_64"),
                ),
                mock.patch.object(
                    platform_module,
                    "_known_translation_indicators_absent",
                    return_value=False,
                ),
            ):
                with self.assertRaisesRegex(AdaptiveLinuxPlatformError, "translated"):
                    profile.require_current_host()

    def test_known_translation_probe_is_bounded_and_architecture_specific(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            proc = Path(raw)
            (proc / "self").mkdir()
            maps = proc / "self" / "maps"
            cpuinfo = proc / "cpuinfo"
            maps.write_text("00400000-00401000 r-xp /usr/bin/python\n", encoding="ascii")
            cpuinfo.write_text(
                "processor\t: 0\nFeatures\t: fp asimd\nCPU architecture: 8\n",
                encoding="ascii",
            )
            self.assertTrue(
                platform_module._known_translation_indicators_absent(
                    "aarch64", proc_root=proc, environment={}
                )
            )
            maps.write_text(
                "00400000-00401000 r-xp /usr/bin/qemu-aarch64-static\n",
                encoding="ascii",
            )
            self.assertFalse(
                platform_module._known_translation_indicators_absent(
                    "aarch64", proc_root=proc, environment={}
                )
            )
            maps.write_text("00400000-00401000 r-xp /usr/bin/python\n", encoding="ascii")
            self.assertFalse(
                platform_module._known_translation_indicators_absent(
                    "aarch64", proc_root=proc, environment={"QEMU_CPU": "max"}
                )
            )


if __name__ == "__main__":
    unittest.main()
