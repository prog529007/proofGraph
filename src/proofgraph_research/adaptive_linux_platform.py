"""Native Linux architecture selection for authority-inert adaptive workers.

This module is deliberately separate from :mod:`proofgraph.sandbox`.  The
core verifier sandbox retains its existing x86-64-only authority boundary;
these profiles describe only which native Linux process may host an adaptive
research worker.

Kernel architecture names are not sufficient on their own because translated
processes can report a host architecture that differs from the executable
they run.  Each profile therefore checks both ``uname`` and the bounded ELF
header of the current Python interpreter.  The same bounded check is exposed
for the native executables assembled into a worker runtime.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import stat
import sys
from typing import Final

from proofgraph.canonical import SCHEMA_VERSION, canonical_json_bytes, sha256_digest
from proofgraph.research import NO_AUTHORITY


ADAPTIVE_LINUX_X86_64_PROFILE: Final[str] = "linux-x86_64"
ADAPTIVE_LINUX_ARM64_PROFILE: Final[str] = "linux-arm64"
ADAPTIVE_LINUX_PLATFORM_IDENTITY_PROFILE: Final[str] = (
    "proofgraph.research.adaptive-linux-platform/1"
)

ELFCLASS64: Final[int] = 2
ELFDATA2LSB: Final[int] = 1
EM_X86_64: Final[int] = 62
EM_AARCH64: Final[int] = 183
ET_EXEC: Final[int] = 2
ET_DYN: Final[int] = 3
ET_REL: Final[int] = 1

_ELF_HEADER_BYTES: Final[int] = 64
_ELF_IDENT_VERSION: Final[int] = 1
_ELF_HEADER_VERSION: Final[int] = 1
_MAX_PATH_BYTES: Final[int] = 4096
_MAX_PROC_PROBE_BYTES: Final[int] = 1024 * 1024
_QEMU_USER_ENVIRONMENT_KEYS: Final[tuple[str, ...]] = (
    "QEMU_CPU",
    "QEMU_LD_PREFIX",
)
_QEMU_USER_MAP_MARKERS: Final[dict[str, tuple[str, ...]]] = {
    "x86_64": ("qemu-x86_64", "qemu-x86_64-static", "x86_64-binfmt-p"),
    "aarch64": ("qemu-aarch64", "qemu-aarch64-static", "aarch64-binfmt-p"),
}
_ARCHITECTURE_ALIASES: Final[dict[str, str]] = {
    "amd64": "x86_64",
    "arm64": "aarch64",
    "x86_64": "x86_64",
    "aarch64": "aarch64",
}


class AdaptiveLinuxPlatformError(ValueError):
    """A native adaptive-worker Linux platform could not be established."""


@dataclass(frozen=True, slots=True)
class AdaptiveLinuxELFHeader:
    """The architecture-bearing fields from one bounded ELF64 header read."""

    elf_class: int
    data_encoding: int
    machine: int
    executable_type: int

    @property
    def endian(self) -> str:
        return "little" if self.data_encoding == ELFDATA2LSB else "unsupported"


def _exact_absolute_path(path: object) -> Path:
    if type(path) is not type(Path()):
        raise AdaptiveLinuxPlatformError("ELF path must be an exact pathlib.Path")
    if not path.is_absolute():
        raise AdaptiveLinuxPlatformError("ELF path must be absolute")
    try:
        encoded = os.fsencode(path)
    except (TypeError, UnicodeError, ValueError) as exc:
        raise AdaptiveLinuxPlatformError("ELF path is not encodable") from exc
    if not encoded or len(encoded) > _MAX_PATH_BYTES or b"\x00" in encoded:
        raise AdaptiveLinuxPlatformError("ELF path is outside its byte bound")
    return path


def _read_exact_header(descriptor: int) -> bytes:
    chunks: list[bytes] = []
    remaining = _ELF_HEADER_BYTES
    while remaining:
        chunk = os.read(descriptor, remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    payload = b"".join(chunks)
    if len(payload) != _ELF_HEADER_BYTES:
        raise AdaptiveLinuxPlatformError("executable has a truncated ELF64 header")
    return payload


def inspect_adaptive_linux_elf(
    path: Path,
    *,
    require_executable: bool = True,
    allowed_types: frozenset[int] = frozenset({ET_EXEC, ET_DYN}),
) -> AdaptiveLinuxELFHeader:
    """Read and validate one architecture-bearing ELF64 header.

    The function reads exactly the fixed 64-byte ELF64 header, regardless of
    file size.  It rejects symbolic links, non-regular files, replacements
    racing the descriptor open, and (by default) files without an execute bit.
    ``require_executable=False`` and an explicit ``allowed_types`` set permit
    the same parser to validate shared libraries and relocatable compiler
    outputs.  Content digests and full runtime identities remain the
    responsibility of the adaptive live-runtime builder.
    """

    if type(require_executable) is not bool:
        raise AdaptiveLinuxPlatformError("require_executable must be boolean")
    if (
        type(allowed_types) is not frozenset
        or not allowed_types
        or any(type(item) is not int for item in allowed_types)
        or not allowed_types <= {ET_REL, ET_EXEC, ET_DYN}
    ):
        raise AdaptiveLinuxPlatformError("allowed ELF types are malformed")
    if require_executable and not allowed_types <= {ET_EXEC, ET_DYN}:
        raise AdaptiveLinuxPlatformError(
            "executable ELF inspection cannot admit relocatable objects"
        )
    selected = _exact_absolute_path(path)
    try:
        before = selected.lstat()
    except OSError as exc:
        raise AdaptiveLinuxPlatformError("ELF path is unavailable") from exc
    if stat.S_ISLNK(before.st_mode):
        raise AdaptiveLinuxPlatformError("ELF path must not be a symbolic link")
    if not stat.S_ISREG(before.st_mode):
        raise AdaptiveLinuxPlatformError("ELF path must be a regular file")
    if require_executable and (
        not before.st_mode & 0o111 or not os.access(selected, os.X_OK)
    ):
        raise AdaptiveLinuxPlatformError("ELF path has no executable permission")

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(selected, flags)
    except OSError as exc:
        raise AdaptiveLinuxPlatformError("ELF path could not be opened safely") from exc
    try:
        after = os.fstat(descriptor)
        stable_fields = (
            "st_dev",
            "st_ino",
            "st_mode",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        if (
            not stat.S_ISREG(after.st_mode)
            or any(
                getattr(before, field) != getattr(after, field)
                for field in stable_fields
            )
        ):
            raise AdaptiveLinuxPlatformError("ELF file changed during inspection")
        if after.st_size < _ELF_HEADER_BYTES:
            raise AdaptiveLinuxPlatformError("executable has a truncated ELF64 header")
        payload = _read_exact_header(descriptor)
        final = os.fstat(descriptor)
        if any(
            getattr(after, field) != getattr(final, field)
            for field in stable_fields
        ):
            raise AdaptiveLinuxPlatformError("ELF file changed during inspection")
    finally:
        os.close(descriptor)

    if payload[:4] != b"\x7fELF":
        raise AdaptiveLinuxPlatformError("executable is not ELF")
    elf_class = payload[4]
    data_encoding = payload[5]
    if payload[6] != _ELF_IDENT_VERSION:
        raise AdaptiveLinuxPlatformError("executable has an unsupported ELF identity version")
    if elf_class != ELFCLASS64:
        raise AdaptiveLinuxPlatformError("executable must be ELF64")
    if data_encoding != ELFDATA2LSB:
        raise AdaptiveLinuxPlatformError("executable must be little-endian ELF")
    executable_type = int.from_bytes(payload[16:18], "little")
    machine = int.from_bytes(payload[18:20], "little")
    version = int.from_bytes(payload[20:24], "little")
    header_size = int.from_bytes(payload[52:54], "little")
    if version != _ELF_HEADER_VERSION or header_size != _ELF_HEADER_BYTES:
        raise AdaptiveLinuxPlatformError("executable has a malformed ELF64 header")
    if executable_type not in allowed_types:
        raise AdaptiveLinuxPlatformError("ELF file type is outside the allowed set")
    return AdaptiveLinuxELFHeader(
        elf_class=elf_class,
        data_encoding=data_encoding,
        machine=machine,
        executable_type=executable_type,
    )


def _canonical_kernel_architecture(machine: object) -> str:
    if type(machine) is not str:
        raise AdaptiveLinuxPlatformError("Linux kernel architecture is malformed")
    architecture = _ARCHITECTURE_ALIASES.get(machine.lower())
    if architecture is None:
        raise AdaptiveLinuxPlatformError("Linux kernel architecture is unsupported")
    return architecture


def _bounded_proc_text(path: Path) -> str | None:
    try:
        with path.open("rb") as stream:
            payload = stream.read(_MAX_PROC_PROBE_BYTES + 1)
    except OSError:
        return None
    if len(payload) > _MAX_PROC_PROBE_BYTES:
        return None
    return payload.decode("utf-8", errors="replace")


def _known_translation_indicators_absent(
    architecture: str,
    *,
    proc_root: Path = Path("/proc"),
    environment: object = None,
) -> bool:
    """Reject known qemu-user process shapes without claiming attestation."""

    if architecture not in _QEMU_USER_MAP_MARKERS:
        return False
    selected_environment = os.environ if environment is None else environment
    if not hasattr(selected_environment, "get"):
        return False
    if any(selected_environment.get(name) for name in _QEMU_USER_ENVIRONMENT_KEYS):
        return False
    maps = _bounded_proc_text(proc_root / "self" / "maps")
    cpuinfo = _bounded_proc_text(proc_root / "cpuinfo")
    if maps is None or cpuinfo is None:
        return False
    lowered_maps = maps.lower()
    all_markers = tuple(
        marker
        for markers in _QEMU_USER_MAP_MARKERS.values()
        for marker in markers
    )
    if any(marker in lowered_maps for marker in all_markers):
        return False
    lowered_cpuinfo = cpuinfo.lower()
    x86_cpu_shape = "vendor_id" in lowered_cpuinfo and "flags" in lowered_cpuinfo
    arm_cpu_shape = (
        "cpu architecture" in lowered_cpuinfo
        or "aarch64" in lowered_cpuinfo
        or "features\t" in lowered_cpuinfo
    )
    if architecture == "x86_64":
        return x86_cpu_shape and not arm_cpu_shape
    return (
        "processor" in lowered_cpuinfo
        and "features" in lowered_cpuinfo
        and arm_cpu_shape
        and not x86_cpu_shape
    )


@dataclass(frozen=True, slots=True)
class AdaptiveLinuxPlatformProfile:
    """One static, canonical adaptive-worker native Linux profile."""

    profile: str
    architecture: str
    elf_machine: int
    authority_effect: str = NO_AUTHORITY

    def __post_init__(self) -> None:
        expected = {
            ADAPTIVE_LINUX_X86_64_PROFILE: ("x86_64", EM_X86_64),
            ADAPTIVE_LINUX_ARM64_PROFILE: ("aarch64", EM_AARCH64),
        }.get(self.profile)
        if (
            expected is None
            or (self.architecture, self.elf_machine) != expected
            or self.authority_effect != NO_AUTHORITY
        ):
            raise AdaptiveLinuxPlatformError("adaptive Linux profile is not a frozen profile")

    @property
    def identity_dict(self) -> dict[str, object]:
        """Return the path-independent, authority-inert profile identity."""

        return {
            "authority_effect": NO_AUTHORITY,
            "elf_requirements": {
                "class": "ELF64",
                "data_encoding": "little-endian",
                "executable_types": ["ET_EXEC", "ET_DYN"],
                "machine": self.elf_machine,
            },
            "kernel_architecture": self.architecture,
            "operating_system": "linux",
            "profile": ADAPTIVE_LINUX_PLATFORM_IDENTITY_PROFILE,
            "profile_name": self.profile,
            "purpose": "adaptive-worker-operational-platform",
            "schema_version": SCHEMA_VERSION,
            "translation_policy": "known-user-mode-translation-indicators-forbidden",
        }

    @property
    def identity_digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.identity_dict))

    def require_elf(
        self,
        path: Path,
        *,
        executable: bool,
        allowed_types: frozenset[int],
    ) -> AdaptiveLinuxELFHeader:
        """Require one bounded ELF inspection to match this architecture."""

        header = inspect_adaptive_linux_elf(
            path,
            require_executable=executable,
            allowed_types=allowed_types,
        )
        if header.machine != self.elf_machine:
            raise AdaptiveLinuxPlatformError(
                "ELF architecture differs from the adaptive Linux profile"
            )
        return header

    def require_executable(self, path: Path) -> AdaptiveLinuxELFHeader:
        """Require one real executable to match this profile's native ELF."""

        return self.require_elf(
            path,
            executable=True,
            allowed_types=frozenset({ET_EXEC, ET_DYN}),
        )

    def require_current_host(self) -> AdaptiveLinuxELFHeader:
        """Require native Linux and a matching current Python executable."""

        if sys.platform != "linux" or os.name != "posix":
            raise AdaptiveLinuxPlatformError("adaptive worker requires native Linux")
        try:
            kernel = os.uname()
        except OSError as exc:
            raise AdaptiveLinuxPlatformError("Linux kernel identity is unavailable") from exc
        if kernel.sysname != "Linux":
            raise AdaptiveLinuxPlatformError("adaptive worker requires the Linux kernel")
        architecture = _canonical_kernel_architecture(kernel.machine)
        if architecture != self.architecture:
            raise AdaptiveLinuxPlatformError(
                "Linux kernel architecture differs from the adaptive Linux profile"
            )
        if not _known_translation_indicators_absent(architecture):
            raise AdaptiveLinuxPlatformError(
                "known translated Linux execution indicators are present or unavailable"
            )
        if type(sys.executable) is not str or not sys.executable:
            raise AdaptiveLinuxPlatformError("current Python executable is unavailable")
        try:
            python = Path(sys.executable).resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise AdaptiveLinuxPlatformError(
                "current Python executable does not resolve"
            ) from exc
        header = self.require_executable(python)
        expected_machine = {
            "x86_64": EM_X86_64,
            "aarch64": EM_AARCH64,
        }[architecture]
        if header.machine != expected_machine:
            # Kept separate from the profile check above so the native
            # kernel/executable invariant remains explicit if profiles grow.
            raise AdaptiveLinuxPlatformError(
                "current Python is translated across kernel architectures"
            )
        return header


_X86_64 = AdaptiveLinuxPlatformProfile(
    ADAPTIVE_LINUX_X86_64_PROFILE,
    "x86_64",
    EM_X86_64,
)
_ARM64 = AdaptiveLinuxPlatformProfile(
    ADAPTIVE_LINUX_ARM64_PROFILE,
    "aarch64",
    EM_AARCH64,
)


def resolve_adaptive_linux_profile(
    name: str = ADAPTIVE_LINUX_X86_64_PROFILE,
) -> AdaptiveLinuxPlatformProfile:
    """Resolve one explicit frozen profile without host-based auto-selection."""

    if type(name) is not str:
        raise AdaptiveLinuxPlatformError("adaptive Linux profile name must be a string")
    profiles = {
        ADAPTIVE_LINUX_X86_64_PROFILE: _X86_64,
        ADAPTIVE_LINUX_ARM64_PROFILE: _ARM64,
    }
    try:
        return profiles[name]
    except KeyError as exc:
        raise AdaptiveLinuxPlatformError("adaptive Linux profile is unsupported") from exc


__all__ = [
    "ADAPTIVE_LINUX_ARM64_PROFILE",
    "ADAPTIVE_LINUX_PLATFORM_IDENTITY_PROFILE",
    "ADAPTIVE_LINUX_X86_64_PROFILE",
    "AdaptiveLinuxELFHeader",
    "AdaptiveLinuxPlatformError",
    "AdaptiveLinuxPlatformProfile",
    "ELFCLASS64",
    "ELFDATA2LSB",
    "EM_AARCH64",
    "EM_X86_64",
    "ET_DYN",
    "ET_EXEC",
    "ET_REL",
    "inspect_adaptive_linux_elf",
    "resolve_adaptive_linux_profile",
]
