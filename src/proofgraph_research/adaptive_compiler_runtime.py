"""Identity-bound host GCC runtime for Adaptive ProofGraph research nodes.

This is intentionally a direct Linux POC boundary, not a compiler packaging
system.  It discovers the host's selected GCC/G++ drivers, the helper and
header trees needed for ordinary standard C/C++ programs, and the exact
linker/runtime file closure those programs rely on.  The resulting digest is
part of the adaptive worker identity.  The model-visible tool schema remains
unchanged: compilation is an ordinary shell capability inside the existing
authority-inert Codex sandbox.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import tempfile

from proofgraph.canonical import (
    SCHEMA_VERSION,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph_spider_research import end_to_end_live as _spider_live

from .adaptive_codex import AdaptiveCodexToolchain, adaptive_codex_worker_config
from .adaptive_linux_platform import (
    ADAPTIVE_LINUX_ARM64_PROFILE,
    ADAPTIVE_LINUX_X86_64_PROFILE,
    AdaptiveLinuxPlatformError,
    AdaptiveLinuxPlatformProfile,
    ET_DYN,
    ET_EXEC,
    ET_REL,
    resolve_adaptive_linux_profile,
)
from .codex_worker import (
    CODEX_BUBBLEWRAP_AUTH_MOUNT,
    CODEX_BUBBLEWRAP_PERMISSION_PROFILE,
    CodexCliResearchWorker,
    CodexFilesystemIsolation,
)


ADAPTIVE_STANDARD_C_CXX_RUNTIME_PROFILE = (
    "proofgraph.research.adaptive-standard-c-cxx-runtime/1"
)
ADAPTIVE_STANDARD_C_CXX_RUNTIME_AARCH64_PROFILE = (
    "proofgraph.research.adaptive-standard-c-cxx-runtime-aarch64/1"
)

_STANDARD_LINK_INPUTS: tuple[str, ...] = (
    "Scrt1.o",
    "crt1.o",
    "crtbeginS.o",
    "crtendS.o",
    "crti.o",
    "crtn.o",
    "ld-linux-x86-64.so.2",
    "libc.so",
    "libc.so.6",
    "libc_nonshared.a",
    "libgcc.a",
    "libgcc_s.so.1",
    "libm.so",
    "libm.so.6",
    "libmvec.so.1",
    "libstdc++.so",
    "libstdc++.so.6",
)
_STANDARD_LINK_INPUTS_BY_ARCHITECTURE: dict[str, tuple[str, ...]] = {
    "x86_64": _STANDARD_LINK_INPUTS,
    "aarch64": tuple(
        "ld-linux-aarch64.so.1" if name == "ld-linux-x86-64.so.2" else name
        for name in _STANDARD_LINK_INPUTS
        if name != "libmvec.so.1"
    ),
}
_OPTIONAL_STANDARD_LINK_INPUTS_BY_ARCHITECTURE: dict[str, tuple[str, ...]] = {
    "x86_64": (),
    "aarch64": ("libmvec.so.1",),
}
_LINUX_PROFILE_BY_ARCHITECTURE = {
    "x86_64": ADAPTIVE_LINUX_X86_64_PROFILE,
    "aarch64": ADAPTIVE_LINUX_ARM64_PROFILE,
}
_RUNTIME_PROFILE_BY_ARCHITECTURE = {
    "x86_64": ADAPTIVE_STANDARD_C_CXX_RUNTIME_PROFILE,
    "aarch64": ADAPTIVE_STANDARD_C_CXX_RUNTIME_AARCH64_PROFILE,
}
_ELF_MAGIC = b"\x7fELF"
_ARCHIVE_MAGIC = b"!<arch>\n"
_COMPILER_TARGET = re.compile(
    r"(?P<architecture>x86_64|aarch64)(?:-[A-Za-z0-9_+.]+)+"
)
_MAX_DEPENDENCY_FILES = 256
_MAX_DEPENDENCY_BYTES = 512 * 1024 * 1024
_MAX_STANDARD_COMPILER_RUNTIME_ROOTS = 32
_MAX_STANDARD_COMPILER_RUNTIME_ROOT_ENTRIES = 65_536
_MAX_STANDARD_COMPILER_RUNTIME_ROOT_BYTES = 1 << 30
_MAX_STANDARD_COMPILER_RUNTIME_ROOT_IDENTITY_BYTES = 32 << 20
_MAX_STANDARD_COMPILER_RUNTIME_TOTAL_ENTRIES = 131_072
_MAX_STANDARD_COMPILER_RUNTIME_TOTAL_BYTES = 2 << 30
_LDD_ABSOLUTE_PATH = re.compile(r"(?P<path>/[^\s(]+)")
_GCC_DEFAULT_PIE_STARTFILE_PATH = re.compile(
    r"(?P<path>/[^\s\"']*/Scrt1\.o)(?=[\s\"']|$)"
)
_GCC_HELPER_LAYOUTS: tuple[tuple[str, str], ...] = (
    ("lib", "gcc"),
    ("libexec", "gcc"),
)


class AdaptiveCompilerRuntimeError(ValueError):
    """The selected host compiler runtime is unavailable, changed, or unsafe."""


def _architecture_profile(architecture: str) -> AdaptiveLinuxPlatformProfile:
    if type(architecture) is not str:
        raise AdaptiveCompilerRuntimeError(
            "standard compiler architecture must be an exact string"
        )
    profile_name = _LINUX_PROFILE_BY_ARCHITECTURE.get(architecture)
    if profile_name is None:
        raise AdaptiveCompilerRuntimeError(
            f"unsupported standard compiler architecture {architecture!r}"
        )
    try:
        return resolve_adaptive_linux_profile(profile_name)
    except AdaptiveLinuxPlatformError as exc:  # pragma: no cover - frozen mapping.
        raise AdaptiveCompilerRuntimeError(
            "standard compiler architecture profile is unavailable"
        ) from exc


def _runtime_profile(architecture: str) -> str:
    _architecture_profile(architecture)
    return _RUNTIME_PROFILE_BY_ARCHITECTURE[architecture]


def _require_executable_architecture(
    path: Path,
    *,
    architecture: str,
    label: str,
) -> None:
    _require_path_architecture(
        path,
        architecture=architecture,
        executable=True,
        allowed_types=frozenset({ET_EXEC, ET_DYN}),
        label=label,
    )


def _require_path_architecture(
    path: Path,
    *,
    architecture: str,
    executable: bool,
    allowed_types: frozenset[int],
    label: str,
) -> None:
    try:
        _architecture_profile(architecture).require_elf(
            path,
            executable=executable,
            allowed_types=allowed_types,
        )
    except AdaptiveLinuxPlatformError as exc:
        raise AdaptiveCompilerRuntimeError(
            f"{label} does not match standard compiler architecture "
            f"{architecture!r}: {exc}"
        ) from exc


def _require_elf_payload(
    payload: bytes,
    *,
    architecture: str,
    allowed_types: tuple[int, ...],
    label: str,
) -> None:
    profile = _architecture_profile(architecture)
    if (
        len(payload) < 64
        or payload[:4] != _ELF_MAGIC
        or payload[4] != 2
        or payload[5] != 1
        or payload[6] != 1
        or int.from_bytes(payload[20:24], "little") != 1
        or int.from_bytes(payload[52:54], "little") != 64
    ):
        raise AdaptiveCompilerRuntimeError(
            f"{label} is not a well-formed little-endian ELF64 file"
        )
    elf_type = int.from_bytes(payload[16:18], "little")
    machine = int.from_bytes(payload[18:20], "little")
    if machine != profile.elf_machine:
        raise AdaptiveCompilerRuntimeError(
            f"{label} ELF architecture does not match {architecture!r}"
        )
    if elf_type not in allowed_types:
        raise AdaptiveCompilerRuntimeError(
            f"{label} has an unexpected ELF file type"
        )


def _require_archive_payload(
    payload: bytes,
    *,
    architecture: str,
    label: str,
) -> None:
    """Require every ELF member of one ordinary ar archive to match the target."""

    if not payload.startswith(_ARCHIVE_MAGIC):
        raise AdaptiveCompilerRuntimeError(f"{label} is not an ordinary ar archive")
    offset = len(_ARCHIVE_MAGIC)
    elf_members = 0
    while offset < len(payload):
        if len(payload) - offset < 60:
            raise AdaptiveCompilerRuntimeError(f"{label} has a truncated ar header")
        header = payload[offset : offset + 60]
        if header[58:60] != b"`\n":
            raise AdaptiveCompilerRuntimeError(f"{label} has a malformed ar header")
        try:
            member_size = int(header[48:58].decode("ascii").strip())
            member_name = header[:16].decode("ascii").strip()
        except (UnicodeError, ValueError) as exc:
            raise AdaptiveCompilerRuntimeError(
                f"{label} has malformed ar metadata"
            ) from exc
        member_start = offset + 60
        member_end = member_start + member_size
        if member_size < 0 or member_end > len(payload):
            raise AdaptiveCompilerRuntimeError(f"{label} has an invalid ar member size")
        member = payload[member_start:member_end]
        if member_name.startswith("#1/"):
            try:
                name_bytes = int(member_name[3:])
            except ValueError as exc:
                raise AdaptiveCompilerRuntimeError(
                    f"{label} has malformed extended ar metadata"
                ) from exc
            if name_bytes < 0 or name_bytes > len(member):
                raise AdaptiveCompilerRuntimeError(
                    f"{label} has an invalid extended ar name"
                )
            member = member[name_bytes:]
        if member.startswith(_ELF_MAGIC):
            _require_elf_payload(
                member,
                architecture=architecture,
                allowed_types=(ET_REL,),
                label=f"{label} member",
            )
            elf_members += 1
        offset = member_end + (member_size % 2)
    if offset != len(payload) or elf_members == 0:
        raise AdaptiveCompilerRuntimeError(
            f"{label} has no complete architecture-bearing ELF member"
        )


def _require_linker_script_payload(payload: bytes, *, label: str) -> None:
    if len(payload) > 1024 * 1024 or b"\x00" in payload:
        raise AdaptiveCompilerRuntimeError(f"{label} is not a bounded linker script")
    try:
        text = payload.decode("ascii", errors="strict")
    except UnicodeError as exc:
        raise AdaptiveCompilerRuntimeError(f"{label} is not an ASCII linker script") from exc
    if "GNU ld script" not in text or not any(
        directive in text for directive in ("GROUP", "INPUT")
    ):
        raise AdaptiveCompilerRuntimeError(f"{label} is not a recognized linker script")


def _environment() -> dict[str, str]:
    return {
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/usr/bin:/bin",
        "TMPDIR": "/tmp",
        "TZ": "UTC",
    }


def _which(name: str) -> Path:
    selected = shutil.which(name, path="/usr/bin:/bin")
    if selected is None:
        raise AdaptiveCompilerRuntimeError(
            f"required standard compiler program {name!r} is absent"
        )
    try:
        return Path(selected).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise AdaptiveCompilerRuntimeError(
            f"required standard compiler program {name!r} does not resolve"
        ) from exc


def _file_identity(
    path: Path,
    *,
    architecture: str | None = None,
    allowed_elf_types: tuple[int, ...] = (),
    archive: bool = False,
    allow_linker_script: bool = False,
    label: str | None = None,
) -> dict[str, object]:
    try:
        resolved = path.resolve(strict=True)
        before = resolved.stat(follow_symlinks=False)
        payload = resolved.read_bytes()
        after = resolved.stat(follow_symlinks=False)
    except (OSError, RuntimeError) as exc:
        raise AdaptiveCompilerRuntimeError(
            f"standard compiler runtime file {path} could not be captured"
        ) from exc
    if (
        not stat.S_ISREG(before.st_mode)
        or len(payload) != before.st_size
        or before.st_dev != after.st_dev
        or before.st_ino != after.st_ino
        or before.st_mode != after.st_mode
        or before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
        or before.st_ctime_ns != after.st_ctime_ns
    ):
        raise AdaptiveCompilerRuntimeError(
            f"standard compiler runtime file {path} is not stable and regular"
        )
    if architecture is not None:
        selected_label = path.as_posix() if label is None else label
        if archive:
            _require_archive_payload(
                payload,
                architecture=architecture,
                label=selected_label,
            )
        elif allow_linker_script and not payload.startswith(_ELF_MAGIC):
            _require_linker_script_payload(payload, label=selected_label)
        else:
            if not allowed_elf_types:
                raise AdaptiveCompilerRuntimeError(
                    "architecture-bound file identity omitted its ELF type"
                )
            _require_elf_payload(
                payload,
                architecture=architecture,
                allowed_types=allowed_elf_types,
                label=selected_label,
            )
    return {
        "declared_path": path.as_posix(),
        "mode": stat.S_IMODE(before.st_mode),
        "resolved_path": resolved.as_posix(),
        "payload_digest": sha256_digest(payload),
        "size_bytes": len(payload),
    }


def _probe(
    compiler: Path,
    arguments: tuple[str, ...],
    *,
    input_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    try:
        completed = subprocess.run(
            (compiler.as_posix(), *arguments),
            input=input_bytes,
            check=False,
            capture_output=True,
            cwd=Path("/"),
            env=_environment(),
            timeout=20,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise AdaptiveCompilerRuntimeError(
            f"could not inspect standard compiler {compiler}"
        ) from exc
    if completed.returncode != 0:
        diagnostic = completed.stderr[-4096:].decode("utf-8", errors="replace")
        raise AdaptiveCompilerRuntimeError(
            f"standard compiler probe failed for {compiler}: {diagnostic}"
        )
    return completed


def _reported_compiler_target(compiler: Path) -> tuple[str, str]:
    completed = _probe(compiler, ("-dumpmachine",))
    try:
        target = completed.stdout.decode("ascii", errors="strict").strip()
    except UnicodeError as exc:
        raise AdaptiveCompilerRuntimeError(
            "standard compiler returned a non-ASCII target"
        ) from exc
    match = _COMPILER_TARGET.fullmatch(target)
    if match is None or len(target) > 255:
        raise AdaptiveCompilerRuntimeError(
            f"standard compiler returned an unsupported target {target!r}"
        )
    return target, match.group("architecture")


def _require_compiler_target_and_output(
    c_compiler: Path,
    cxx_compiler: Path,
    *,
    architecture: str,
) -> None:
    c_target, c_architecture = _reported_compiler_target(c_compiler)
    cxx_target, cxx_architecture = _reported_compiler_target(cxx_compiler)
    if c_target != cxx_target:
        raise AdaptiveCompilerRuntimeError(
            "standard C and C++ compilers report different target triples"
        )
    if c_architecture != architecture or cxx_architecture != architecture:
        raise AdaptiveCompilerRuntimeError(
            "standard compiler target architecture differs from the selected "
            f"runtime architecture {architecture!r}"
        )

    sources = (
        ("c", c_compiler, b"int main(void) { return 0; }\n"),
        ("c++", cxx_compiler, b"int main() { return 0; }\n"),
    )
    try:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-adaptive-compiler-target-"
        ) as temporary:
            root = Path(temporary).resolve(strict=True)
            for language, compiler, source in sources:
                output = root / ("c-output" if language == "c" else "cxx-output")
                _probe(
                    compiler,
                    ("-x", language, "-", "-o", output.as_posix()),
                    input_bytes=source,
                )
                _require_path_architecture(
                    output,
                    architecture=architecture,
                    executable=True,
                    allowed_types=frozenset({ET_EXEC, ET_DYN}),
                    label=f"standard {language} compiler output",
                )
                _file_identity(
                    output,
                    architecture=architecture,
                    allowed_elf_types=(ET_EXEC, ET_DYN),
                    label=f"standard {language} compiler output",
                )
    except AdaptiveCompilerRuntimeError:
        raise
    except (OSError, RuntimeError) as exc:
        raise AdaptiveCompilerRuntimeError(
            "standard compiler target output could not be inspected"
        ) from exc


def _reported_path(
    compiler: Path,
    option: str,
    *,
    directory: bool = False,
    bare_program_name: str | None = None,
) -> tuple[str, Path]:
    completed = _probe(compiler, (option,))
    try:
        reported = completed.stdout.decode("utf-8", errors="strict").strip()
    except UnicodeError as exc:
        raise AdaptiveCompilerRuntimeError(
            "standard compiler returned a non-UTF-8 runtime path"
        ) from exc
    candidate = Path(reported)
    if not reported:
        raise AdaptiveCompilerRuntimeError(
            f"standard compiler did not resolve {option!r} to an absolute path"
        )
    if not candidate.is_absolute():
        # GCC documents that -print-prog-name may return the unchanged program
        # basename when the driver will find that helper through PATH.  Resolve
        # only that exact basename through the same fixed PATH used by probes;
        # never broaden -print-file-name or accept a relative path containing
        # directories.
        if bare_program_name is None or reported != bare_program_name:
            raise AdaptiveCompilerRuntimeError(
                f"standard compiler did not resolve {option!r} to an absolute path"
            )
        candidate = _which(bare_program_name)
        if not candidate.is_absolute():  # pragma: no cover - _which contract.
            raise AdaptiveCompilerRuntimeError(
                f"standard compiler path for {option!r} is not absolute"
            )
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise AdaptiveCompilerRuntimeError(
            f"standard compiler path for {option!r} does not resolve"
        ) from exc
    valid = resolved.is_dir() if directory else resolved.is_file()
    if not valid:
        raise AdaptiveCompilerRuntimeError(
            f"standard compiler path for {option!r} has the wrong type"
        )
    if bare_program_name is not None and not os.access(resolved, os.X_OK):
        raise AdaptiveCompilerRuntimeError(
            f"standard compiler program for {option!r} is not executable"
        )
    return reported, resolved


def _gcc_helper_root(path: Path) -> Path:
    """Return the narrow GCC helper directory for a canonical frontend."""

    parts = path.parts
    if not any(
        tuple(parts[index : index + 2]) in _GCC_HELPER_LAYOUTS
        for index in range(len(parts) - 1)
    ):
        raise AdaptiveCompilerRuntimeError(
            "host GCC frontend is outside a recognized GCC helper layout"
        )
    return path.parent


def _require_worker_program_selection(
    *,
    c_compiler: Path,
    cxx_compiler: Path,
    command_search_paths: tuple[Path, ...],
) -> None:
    """Require worker PATH to select each GCC helper reported as a basename."""

    if (
        type(command_search_paths) is not tuple
        or not command_search_paths
        or len(command_search_paths) > 16
        or len(set(command_search_paths)) != len(command_search_paths)
    ):
        raise AdaptiveCompilerRuntimeError(
            "worker command search paths must be a bounded unique tuple"
        )
    for path in command_search_paths:
        if (
            type(path) is not type(Path())
            or not path.is_absolute()
            or Path(os.path.normpath(path.as_posix())) != path
        ):
            raise AdaptiveCompilerRuntimeError(
                "worker command search path is not canonical and absolute"
            )
    search_path = os.pathsep.join(path.as_posix() for path in command_search_paths)
    for compiler, program_name in (
        (c_compiler, "as"),
        (c_compiler, "cc1"),
        (cxx_compiler, "cc1plus"),
        (c_compiler, "ld"),
    ):
        reported, captured = _reported_path(
            compiler,
            f"-print-prog-name={program_name}",
            bare_program_name=program_name,
        )
        if reported != program_name:
            continue
        selected = shutil.which(program_name, path=search_path)
        if selected is None:
            raise AdaptiveCompilerRuntimeError(
                f"worker command path does not expose bound GCC program {program_name!r}"
            )
        try:
            worker_program = Path(selected).resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise AdaptiveCompilerRuntimeError(
                f"worker command path program {program_name!r} does not resolve"
            ) from exc
        if worker_program != captured:
            raise AdaptiveCompilerRuntimeError(
                f"worker command path shadows bound GCC program {program_name!r}"
            )


def _default_pie_startfile(compiler: Path) -> Path:
    """Resolve the startup object selected by this GCC's default PIE link."""

    completed = _probe(
        compiler,
        ("-###", "-x", "c", "-", "-o", os.devnull),
        input_bytes=b"int main(void) { return 0; }\n",
    )
    try:
        diagnostic = completed.stderr.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise AdaptiveCompilerRuntimeError(
            "standard compiler returned a non-UTF-8 default link trace"
        ) from exc
    candidates: set[Path] = set()
    for match in _GCC_DEFAULT_PIE_STARTFILE_PATH.finditer(diagnostic):
        try:
            candidate = Path(match.group("path")).resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise AdaptiveCompilerRuntimeError(
                "standard compiler default PIE startfile does not resolve"
            ) from exc
        if not candidate.is_file():
            raise AdaptiveCompilerRuntimeError(
                "standard compiler default PIE startfile is not a file"
            )
        candidates.add(candidate)
    if len(candidates) != 1:
        raise AdaptiveCompilerRuntimeError(
            "standard compiler did not select one Scrt1.o default PIE startfile"
        )
    return next(iter(candidates))


def _include_search_paths(compiler: Path, language: str) -> tuple[Path, ...]:
    completed = _probe(
        compiler,
        ("-E", "-x", language, "-v", "-"),
        input_bytes=b"",
    )
    try:
        lines = completed.stderr.decode("utf-8", errors="strict").splitlines()
    except UnicodeError as exc:
        raise AdaptiveCompilerRuntimeError(
            "standard compiler returned a non-UTF-8 include search path"
        ) from exc
    collecting = False
    found_end = False
    result: list[Path] = []
    for line in lines:
        stripped = line.strip()
        if stripped == "#include <...> search starts here:":
            collecting = True
            continue
        if not collecting:
            continue
        if stripped == "End of search list.":
            found_end = True
            break
        suffix = " (framework directory)"
        if stripped.endswith(suffix):
            stripped = stripped[: -len(suffix)]
        candidate = Path(stripped)
        if not candidate.is_absolute():
            continue
        try:
            resolved = candidate.resolve(strict=True)
        except (OSError, RuntimeError):
            continue
        if resolved.is_dir() and resolved not in result:
            result.append(resolved)
    if not collecting or not found_end or not result:
        raise AdaptiveCompilerRuntimeError(
            f"standard compiler {compiler} exposed no include search path"
        )
    return tuple(result)


def _minimal_nonempty_roots(paths: Sequence[Path]) -> tuple[Path, ...]:
    retained: list[Path] = []
    for path in sorted(set(paths), key=lambda item: (len(item.parts), item.as_posix())):
        try:
            nonempty = any(path.iterdir())
        except OSError as exc:
            raise AdaptiveCompilerRuntimeError(
                f"could not inspect standard compiler runtime root {path}"
            ) from exc
        if not nonempty:
            continue
        if any(path == root or root in path.parents for root in retained):
            continue
        retained.append(path)
    return tuple(sorted(retained, key=lambda item: item.as_posix()))


def _runtime_tree_identities(roots: tuple[Path, ...]) -> list[dict[str, object]]:
    """Capture every model-visible compiler byte under compiler-specific caps."""

    if len(roots) > _MAX_STANDARD_COMPILER_RUNTIME_ROOTS:
        raise AdaptiveCompilerRuntimeError(
            "standard compiler runtime root count exceeds its bound: "
            f"{len(roots)} > {_MAX_STANDARD_COMPILER_RUNTIME_ROOTS}"
        )
    identities: list[dict[str, object]] = []
    total_entries = 0
    total_bytes = 0
    for root in roots:
        try:
            identity = _spider_live._bounded_runtime_root_identity_dict(
                root,
                max_directory_entries=(
                    _MAX_STANDARD_COMPILER_RUNTIME_ROOT_ENTRIES
                ),
                max_directory_bytes=_MAX_STANDARD_COMPILER_RUNTIME_ROOT_BYTES,
                max_identity_bytes=(
                    _MAX_STANDARD_COMPILER_RUNTIME_ROOT_IDENTITY_BYTES
                ),
            )
        except (OSError, RuntimeError, ValueError) as exc:
            raise AdaptiveCompilerRuntimeError(
                f"standard compiler runtime root {root} could not be captured: {exc}"
            ) from exc
        entry_count = identity["entry_count"]
        root_bytes = identity["total_bytes"]
        if type(entry_count) is not int or type(root_bytes) is not int:
            raise AdaptiveCompilerRuntimeError(
                f"standard compiler runtime root {root} returned invalid counts"
            )
        total_entries += entry_count
        total_bytes += root_bytes
        if (
            total_entries > _MAX_STANDARD_COMPILER_RUNTIME_TOTAL_ENTRIES
            or total_bytes > _MAX_STANDARD_COMPILER_RUNTIME_TOTAL_BYTES
        ):
            raise AdaptiveCompilerRuntimeError(
                "standard compiler runtime inventory exceeds its aggregate bounds: "
                f"roots={len(identities) + 1}, entries={total_entries}, "
                f"bytes={total_bytes}"
            )
        identities.append(identity)
    return identities


def _dynamic_dependencies(paths: Sequence[Path]) -> tuple[Path, ...]:
    ldd = _which("ldd")
    pending = list(paths)
    inspected: set[Path] = set()
    dependencies: set[Path] = set()
    total_bytes = 0
    while pending:
        resolved = pending.pop().resolve(strict=True)
        if resolved in inspected:
            continue
        inspected.add(resolved)
        try:
            completed = subprocess.run(
                (ldd.as_posix(), resolved.as_posix()),
                check=False,
                capture_output=True,
                cwd=Path("/"),
                env=_environment(),
                timeout=20,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise AdaptiveCompilerRuntimeError(
                f"could not inspect dynamic dependencies of {resolved}"
            ) from exc
        text = (completed.stdout + b"\n" + completed.stderr).decode(
            "utf-8", errors="replace"
        )
        if "=> not found" in text:
            raise AdaptiveCompilerRuntimeError(
                "standard compiler has an unresolved dynamic dependency: "
                + text[-4096:]
            )
        if completed.returncode != 0 and not any(
            marker in text
            for marker in ("not a dynamic executable", "statically linked")
        ):
            raise AdaptiveCompilerRuntimeError(
                f"could not resolve dynamic dependencies of {resolved}: {text[-4096:]}"
            )
        for line in text.splitlines():
            match = _LDD_ABSOLUTE_PATH.search(line)
            if match is None:
                continue
            candidate = Path(match.group("path"))
            try:
                dependency = candidate.resolve(strict=True)
                metadata = dependency.stat(follow_symlinks=False)
            except (OSError, RuntimeError) as exc:
                raise AdaptiveCompilerRuntimeError(
                    f"dynamic compiler dependency {candidate} does not resolve"
                ) from exc
            if not stat.S_ISREG(metadata.st_mode):
                raise AdaptiveCompilerRuntimeError(
                    f"dynamic compiler dependency {candidate} is not regular"
                )
            if dependency in dependencies:
                continue
            dependencies.add(dependency)
            total_bytes += metadata.st_size
            if (
                len(dependencies) > _MAX_DEPENDENCY_FILES
                or total_bytes > _MAX_DEPENDENCY_BYTES
            ):
                raise AdaptiveCompilerRuntimeError(
                    "standard compiler dependency closure exceeds its bound"
                )
            pending.append(dependency)
    return tuple(sorted(dependencies, key=lambda item: item.as_posix()))


def _aliases(
    c_compiler: Path,
    cxx_compiler: Path,
) -> tuple[list[dict[str, object]], tuple[Path, ...]]:
    expected = {
        "c++": cxx_compiler,
        "cc": c_compiler,
        "g++": cxx_compiler,
        "gcc": c_compiler,
    }
    aliases: list[dict[str, object]] = []
    support_roots: set[Path] = set()
    compiler_parents = {c_compiler.parent, cxx_compiler.parent}
    for name in sorted(expected):
        selected = shutil.which(name, path="/usr/bin:/bin")
        if selected is None:
            raise AdaptiveCompilerRuntimeError(
                f"standard compiler alias {name!r} is absent"
            )
        declared = Path(selected)
        resolved = declared.resolve(strict=True)
        if resolved != expected[name]:
            raise AdaptiveCompilerRuntimeError(
                f"standard compiler alias {name!r} resolves outside the bound runtime"
            )
        chain: list[dict[str, str]] = []
        current = declared
        for _hop in range(16):
            if not current.is_symlink():
                break
            target = os.readlink(current)
            chain.append({"path": current.as_posix(), "target": target})
            next_path = Path(target)
            if not next_path.is_absolute():
                next_path = current.parent / next_path
            current = Path(os.path.normpath(next_path.as_posix()))
            if current.parent not in compiler_parents:
                support_roots.add(current.parent)
        else:
            raise AdaptiveCompilerRuntimeError(
                f"standard compiler alias {name!r} has an excessive symlink chain"
            )
        aliases.append(
            {
                "declared_path": declared.as_posix(),
                "name": name,
                "resolved_path": resolved.as_posix(),
                "symlink_chain": chain,
            }
        )
    return aliases, tuple(sorted(support_roots, key=lambda item: item.as_posix()))


def _captured_link_inputs(
    c_compiler: Path,
    cxx_compiler: Path,
    *,
    architecture: str = "x86_64",
) -> tuple[list[dict[str, object]], dict[str, Path]]:
    """Capture the named standard-link inputs and their canonical paths."""

    _architecture_profile(architecture)
    identities: list[dict[str, object]] = []
    paths: dict[str, Path] = {}
    names = list(_STANDARD_LINK_INPUTS_BY_ARCHITECTURE[architecture])
    for optional_name in _OPTIONAL_STANDARD_LINK_INPUTS_BY_ARCHITECTURE[architecture]:
        completed = _probe(c_compiler, (f"-print-file-name={optional_name}",))
        try:
            reported = completed.stdout.decode("utf-8", errors="strict").strip()
        except UnicodeError as exc:
            raise AdaptiveCompilerRuntimeError(
                "standard compiler returned a non-UTF-8 optional runtime path"
            ) from exc
        # GCC returns the input basename unchanged when this optional target
        # library is absent.  Any other value is processed by the same strict
        # absolute-path capture below (and cannot silently become optional).
        if reported != optional_name:
            names.append(optional_name)
    for name in names:
        compiler = cxx_compiler if name.startswith("libstdc++") else c_compiler
        reported, resolved = _reported_path(
            compiler, f"-print-file-name={name}"
        )
        if name.endswith(".a"):
            identity = _file_identity(
                resolved,
                architecture=architecture,
                archive=True,
                label=f"standard link input {name!r}",
            )
        else:
            allowed_types = (ET_REL,) if name.endswith(".o") else (ET_DYN,)
            allow_linker_script = name in {"libc.so", "libm.so"}
            if not allow_linker_script:
                _require_path_architecture(
                    resolved,
                    architecture=architecture,
                    executable=False,
                    allowed_types=frozenset(allowed_types),
                    label=f"standard link input {name!r}",
                )
            identity = _file_identity(
                resolved,
                architecture=architecture,
                allowed_elf_types=allowed_types,
                allow_linker_script=allow_linker_script,
                label=f"standard link input {name!r}",
            )
        identities.append(
            {
                "identity": identity,
                "name": name,
                "reported_path": reported,
            }
        )
        paths[name] = resolved
    return identities, paths


def _capture(
    c_compiler: Path,
    cxx_compiler: Path,
    *,
    architecture: str = "x86_64",
) -> tuple[tuple[Path, ...], str]:
    _architecture_profile(architecture)
    try:
        canonical_c = c_compiler.resolve(strict=True)
        canonical_cxx = cxx_compiler.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise AdaptiveCompilerRuntimeError(
            "standard C/C++ compiler does not resolve"
        ) from exc
    for compiler, label in ((canonical_c, "C"), (canonical_cxx, "C++")):
        if not compiler.is_file() or not os.access(compiler, os.X_OK):
            raise AdaptiveCompilerRuntimeError(
                f"standard {label} compiler is not a canonical executable"
            )
        _require_executable_architecture(
            compiler,
            architecture=architecture,
            label=f"standard {label} compiler",
        )

    _require_compiler_target_and_output(
        canonical_c,
        canonical_cxx,
        architecture=architecture,
    )

    programs: list[dict[str, object]] = []
    program_paths: list[Path] = [canonical_c, canonical_cxx]
    program_paths_by_role: dict[str, Path] = {}
    for role, compiler, program_name in (
        ("assembler", canonical_c, "as"),
        ("c_frontend", canonical_c, "cc1"),
        ("cxx_frontend", canonical_cxx, "cc1plus"),
        ("linker", canonical_c, "ld"),
    ):
        option = f"-print-prog-name={program_name}"
        reported, resolved = _reported_path(
            compiler,
            option,
            bare_program_name=program_name,
        )
        _require_executable_architecture(
            resolved,
            architecture=architecture,
            label=f"standard compiler {role}",
        )
        program_paths_by_role[role] = resolved
        programs.append(
            {
                "identity": _file_identity(
                    resolved,
                    architecture=architecture,
                    allowed_elf_types=(ET_EXEC, ET_DYN),
                    label=f"standard compiler {role}",
                ),
                "reported_path": reported,
                "role": role,
            }
        )
        program_paths.append(resolved)

    _c_reported, c_private_include = _reported_path(
        canonical_c, "-print-file-name=include", directory=True
    )
    _cxx_reported, cxx_private_include = _reported_path(
        canonical_cxx, "-print-file-name=include", directory=True
    )
    private_roots = {c_private_include.parent, cxx_private_include.parent}
    helper_roots = {
        _gcc_helper_root(program_paths_by_role[role])
        for role in ("c_frontend", "cxx_frontend")
    }
    include_paths = {
        *_include_search_paths(canonical_c, "c"),
        *_include_search_paths(canonical_cxx, "c++"),
    }
    aliases, alias_support_roots = _aliases(canonical_c, canonical_cxx)
    roots = _minimal_nonempty_roots(
        (*private_roots, *helper_roots, *include_paths, *alias_support_roots)
    )
    if not helper_roots or Path("/usr/include") not in roots:
        raise AdaptiveCompilerRuntimeError(
            "host GCC did not expose its helper and standard include roots"
        )

    if architecture == "x86_64":
        link_inputs, link_input_paths = _captured_link_inputs(
            canonical_c,
            canonical_cxx,
        )
    else:
        link_inputs, link_input_paths = _captured_link_inputs(
            canonical_c,
            canonical_cxx,
            architecture=architecture,
        )
    default_pie_startfile = _default_pie_startfile(canonical_c)
    if link_input_paths["Scrt1.o"] != default_pie_startfile:
        raise AdaptiveCompilerRuntimeError(
            "standard compiler default PIE startfile is outside captured link inputs"
        )
    link_paths = list(link_input_paths.values())

    dependencies = _dynamic_dependencies((*program_paths, *link_paths))
    tree_identities = _runtime_tree_identities(roots)
    dynamic_dependency_identities: list[dict[str, object]] = []
    for path in dependencies:
        _require_path_architecture(
            path,
            architecture=architecture,
            executable=False,
            allowed_types=frozenset({ET_DYN}),
            label="standard compiler dynamic dependency",
        )
        dynamic_dependency_identities.append(
            _file_identity(
                path,
                architecture=architecture,
                allowed_elf_types=(ET_DYN,),
                label="standard compiler dynamic dependency",
            )
        )
    manifest = {
        "aliases": aliases,
        "c_compiler": _file_identity(
            canonical_c,
            architecture=architecture,
            allowed_elf_types=(ET_EXEC, ET_DYN),
            label="standard C compiler",
        ),
        "cxx_compiler": _file_identity(
            canonical_cxx,
            architecture=architecture,
            allowed_elf_types=(ET_EXEC, ET_DYN),
            label="standard C++ compiler",
        ),
        "default_pie_startfile": default_pie_startfile.as_posix(),
        "dynamic_dependencies": dynamic_dependency_identities,
        "link_inputs": link_inputs,
        "model_read_only_roots": [path.as_posix() for path in roots],
        "profile": _runtime_profile(architecture),
        "programs": programs,
        "schema_version": SCHEMA_VERSION,
        "tree_identities": tree_identities,
    }
    return roots, sha256_digest(canonical_json_bytes(manifest))


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveStandardCCxxRuntime:
    """One exact host-GCC runtime for ordinary C/C++ research programs."""

    c_compiler: Path
    cxx_compiler: Path
    model_read_only_roots: tuple[Path, ...]
    identity_digest: str
    architecture: str = "x86_64"

    @classmethod
    def capture_host_gcc(
        cls,
        *,
        architecture: str = "x86_64",
    ) -> "AdaptiveStandardCCxxRuntime":
        _architecture_profile(architecture)
        c_compiler = _which("gcc")
        cxx_compiler = _which("g++")
        if architecture == "x86_64":
            return cls.capture(
                c_compiler=c_compiler,
                cxx_compiler=cxx_compiler,
            )
        return cls.capture(
            c_compiler=c_compiler,
            cxx_compiler=cxx_compiler,
            architecture=architecture,
        )

    @classmethod
    def capture(
        cls,
        *,
        c_compiler: Path,
        cxx_compiler: Path,
        architecture: str = "x86_64",
    ) -> "AdaptiveStandardCCxxRuntime":
        _architecture_profile(architecture)
        if architecture == "x86_64":
            roots, identity = _capture(c_compiler, cxx_compiler)
        else:
            roots, identity = _capture(
                c_compiler,
                cxx_compiler,
                architecture=architecture,
            )
        if architecture == "x86_64":
            return cls(
                c_compiler=c_compiler.resolve(strict=True),
                cxx_compiler=cxx_compiler.resolve(strict=True),
                model_read_only_roots=roots,
                identity_digest=identity,
            )
        return cls(
            c_compiler=c_compiler.resolve(strict=True),
            cxx_compiler=cxx_compiler.resolve(strict=True),
            model_read_only_roots=roots,
            identity_digest=identity,
            architecture=architecture,
        )

    @property
    def profile(self) -> str:
        return _runtime_profile(self.architecture)

    def __post_init__(self) -> None:
        _architecture_profile(self.architecture)
        validate_digest(self.identity_digest)
        if (
            type(self.model_read_only_roots) is not tuple
            or not self.model_read_only_roots
            or self.model_read_only_roots
            != tuple(
                sorted(
                    set(self.model_read_only_roots),
                    key=lambda item: item.as_posix(),
                )
            )
        ):
            raise AdaptiveCompilerRuntimeError(
                "standard compiler roots must be a sorted unique tuple"
            )
        for compiler in (self.c_compiler, self.cxx_compiler):
            if (
                type(compiler) is not type(Path())
                or not compiler.is_absolute()
                or compiler.resolve(strict=True) != compiler
                or not compiler.is_file()
                or not os.access(compiler, os.X_OK)
            ):
                raise AdaptiveCompilerRuntimeError(
                    "standard compiler path is not a canonical executable"
                )

    def require_current_identity(self) -> None:
        self.__post_init__()
        if self.architecture == "x86_64":
            roots, identity = _capture(self.c_compiler, self.cxx_compiler)
        else:
            roots, identity = _capture(
                self.c_compiler,
                self.cxx_compiler,
                architecture=self.architecture,
            )
        if roots != self.model_read_only_roots or identity != self.identity_digest:
            raise AdaptiveCompilerRuntimeError(
                "identity-bound standard C/C++ runtime changed after discovery"
            )

    def require_worker_program_selection(
        self,
        command_search_paths: tuple[Path, ...],
    ) -> None:
        """Require worker PATH to select every identity-bound bare GCC helper."""

        self.__post_init__()
        _require_worker_program_selection(
            c_compiler=self.c_compiler,
            cxx_compiler=self.cxx_compiler,
            command_search_paths=command_search_paths,
        )


_ARM64_PYTHON_CANARY_SOURCE = """\
import hashlib
import json
from pathlib import Path
import sqlite3
import ssl
import zlib

payload = json.dumps({"answer": 42}, sort_keys=True).encode("ascii")
assert json.loads(payload)["answer"] == 42
assert zlib.decompress(zlib.compress(payload)) == payload
assert len(hashlib.sha256(payload).digest()) == 32
assert ssl.OPENSSL_VERSION
assert Path("/workspace").is_absolute()
with sqlite3.connect(":memory:") as database:
    assert database.execute("SELECT 6 * 7").fetchone() == (42,)
print("python:ok")
"""


def verify_nested_standard_c_cxx_runtime(
    *,
    runtime: AdaptiveStandardCCxxRuntime,
    codex_executable: Path,
    bubblewrap_executable: Path,
    codex_home: Path,
    toolchain: AdaptiveCodexToolchain,
    isolation_read_only_paths: tuple[Path, ...],
    model_client: str = "codex",
) -> None:
    """Exercise C/C++ and ARM Python/Lean through outer bwrap and inner policy.

    The Codex client offers a model-free ``codex sandbox`` probe, so the
    canary runs through the exact inner permission profile.  Claude Code
    applies its sandbox only around real tool calls; its canary runs inside
    the outer namespace alone and additionally starts a nested bubblewrap
    namespace there, the way the client's sandbox does, so that a host that
    forbids nested user namespaces or the bound ``/proc`` fails here rather
    than at the node's wall-time limit.  The client version must be a
    qualified one, and the runner settings document must be accepted by the
    client, which is checked without a model call.
    """

    claude = model_client == "claude-code"
    runtime.require_current_identity()
    runtime.require_worker_program_selection(toolchain.command_search_paths)
    if claude:
        from .model_client import load_claude_credential
        auth_source = load_claude_credential(codex_home).source
    else:
        auth_source = codex_home / "auth.json"
    if runtime.architecture == "aarch64" and auth_source is not None:
        try:
            auth_metadata = auth_source.stat(follow_symlinks=False)
        except OSError as exc:
            raise AdaptiveCompilerRuntimeError(
                "outer Codex authentication file is unavailable for the ARM64 canary"
            ) from exc
        if not stat.S_ISREG(auth_metadata.st_mode) or not os.access(auth_source, os.R_OK):
            raise AdaptiveCompilerRuntimeError(
                "outer Codex authentication file is not a readable regular file"
            )
    c_source = """\
#include <stdint.h>
#include <stdio.h>
int main(void) {
    uint32_t value = UINT32_C(41) + UINT32_C(1);
    return printf("c:%u\\n", value) == 5 ? 0 : 1;
}
"""
    cxx_source = """\
#include <algorithm>
#include <iostream>
#include <vector>
int main() {
    std::vector<int> values{6, 7, 3};
    std::sort(values.begin(), values.end());
    std::cout << "cxx:" << values.back() << "\\n";
    return values.back() == 7 ? 0 : 1;
}
"""
    try:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-adaptive-c-cxx-canary-"
        ) as temporary:
            scratch = Path(temporary).resolve(strict=True)
            (scratch / "canary.c").write_text(c_source, encoding="utf-8")
            (scratch / "canary.cc").write_text(cxx_source, encoding="utf-8")
            if runtime.architecture == "aarch64":
                (scratch / "canary.lean").write_text(
                    "theorem adaptiveCanary : 1 + 1 = 2 := by decide\n",
                    encoding="utf-8",
                )
                (scratch / "canary.py").write_text(
                    _ARM64_PYTHON_CANARY_SOURCE, encoding="utf-8",
                )
                (scratch / "canary.cnf").write_bytes(b"p cnf 1 1\n1 0\n")
            isolation = CodexFilesystemIsolation(
                mode="bubblewrap",
                bubblewrap_executable=bubblewrap_executable,
                read_only_paths=isolation_read_only_paths,
                codex_home=codex_home,
                # Match the live worker, including private x86_64 installations
                # outside the inner sandbox's default minimal runtime paths.
                bind_codex_runtime_executable=not claude,
                model_client=model_client,
            )
            config = adaptive_codex_worker_config(
                codex_executable=codex_executable,
                scratch_root=scratch,
                filesystem_isolation=isolation,
                toolchain=toolchain,
                model_client=model_client,
            )
            worker = CodexCliResearchWorker(config, environment={})
            if claude:
                _qualify_claude_client(codex_executable, codex_home, config, scratch)
            outer_argv = worker.build_argv(scratch)
            codex_index = max(
                index
                for index, value in enumerate(outer_argv)
                if value == codex_executable.as_posix()
            )
            if not claude:
                permission_key = (
                    f"permissions.{CODEX_BUBBLEWRAP_PERMISSION_PROFILE}.filesystem"
                )
                permission_value = dict(config.effective_config)[permission_key]
            shell = next(
                tool.executable_path
                for tool in toolchain.tools
                if tool.name == "shell"
            )
            commands = [
                "set -eu",
                "test ! -r /proc/self/status",
                "cc -std=c17 -O0 /workspace/canary.c -o /workspace/c-canary",
                "/workspace/c-canary",
                "c++ -std=c++17 -O0 /workspace/canary.cc -o /workspace/cxx-canary",
                "/workspace/cxx-canary",
            ]
            if runtime.architecture == "aarch64":
                base_commands = commands[1:]
                commands = [
                    "set -eu",
                    "proofgraph_canary_phase=start",
                    "trap 'proofgraph_canary_exit=$?; "
                    'if test "$proofgraph_canary_exit" -ne 0; then '
                    'printf "%s\\n" "proofgraph-arm64-canary:'
                    '${proofgraph_canary_phase}:exit=${proofgraph_canary_exit}" >&2; '
                    "fi' EXIT",
                ]
                for phase, phase_command in zip(
                    ("proc-denial", "c-compile", "c-execute", "cxx-compile", "cxx-execute"),
                    base_commands, strict=True,
                ):
                    commands.extend((f"proofgraph_canary_phase={phase}", phase_command))
                python = next(
                    tool.executable_path
                    for tool in toolchain.tools
                    if tool.name == "python"
                )
                cadical = next(
                    tool.executable_path
                    for tool in toolchain.tools
                    if tool.name == "cadical"
                )
                for phase, phase_command in (
                    *(() if claude else (
                        ("auth-mount-denial", "test ! -r " + shlex.quote(CODEX_BUBBLEWRAP_AUTH_MOUNT)),
                    )),
                    *(() if auth_source is None else (
                        ("auth-source-denial", "test ! -r " + shlex.quote(auth_source.as_posix())),
                    )),
                    ("python-stdlib", " ".join(shlex.quote(item) for item in (
                            python.as_posix(), "-I", "-S", "-B", "/workspace/canary.py",
                        ))),
                    ("cadical-sat", "proofgraph_cadical_exit=0; "
                     + shlex.quote(cadical.as_posix())
                     + " -q /workspace/canary.cnf > /workspace/cadical-output.txt"
                     + " || proofgraph_cadical_exit=$?; "
                     + 'test "$proofgraph_cadical_exit" -eq 10'),
                    ("cadical-output", "grep -Fqx 's SATISFIABLE' /workspace/cadical-output.txt"),
                    ("lean-theorem", "lean /workspace/canary.lean"),
                    ("lake-version", "lake --version > /workspace/lake-version.txt"),
                    ("lake-output", "test -s /workspace/lake-version.txt"),
                ):
                    commands.extend((f"proofgraph_canary_phase={phase}", phase_command))
            command = "\n".join(commands)
            if claude:
                # Outer namespace only; /proc is unmounted for the canary by
                # the outer policy's inner-sandbox equivalent being absent, so
                # drop the proc-denial phase that only the inner profile enforces.
                commands = [
                    item for item in commands
                    if item not in ("test ! -r /proc/self/status", "proofgraph_canary_phase=proc-denial")
                ]
                commands.extend((
                    "proofgraph_canary_phase=nested-sandbox",
                    "bwrap --unshare-all --share-net --die-with-parent --ro-bind / / "
                    "--dev /dev --tmpfs /tmp -- /usr/bin/true",
                ))
                command = "\n".join(commands)
                sandbox_argv = (shell.as_posix(), "-c", command)
            else:
                sandbox_argv = (
                    codex_executable.as_posix(),
                    "sandbox",
                    "--permission-profile",
                    CODEX_BUBBLEWRAP_PERMISSION_PROFILE,
                    "--cd",
                    "/workspace",
                    "--config",
                    f"{permission_key}={permission_value}",
                    "--",
                    shell.as_posix(),
                    "-c",
                    command,
                )
            completed = subprocess.run(
                (*outer_argv[:codex_index], *sandbox_argv),
                check=False,
                capture_output=True,
                cwd=scratch,
                env=_environment(),
                timeout=90,
            )
    except AdaptiveCompilerRuntimeError:
        raise
    except (OSError, StopIteration, ValueError, subprocess.SubprocessError) as exc:
        raise AdaptiveCompilerRuntimeError(
            "nested standard C/C++ compiler canary could not run"
        ) from exc
    expected = b"c:42\ncxx:7\n"
    if runtime.architecture == "aarch64":
        expected += b"python:ok\n"
    if completed.returncode != 0 or completed.stdout != expected:
        diagnostic = (completed.stdout + b"\n" + completed.stderr)[-8192:].decode(
            "utf-8", errors="replace"
        )
        raise AdaptiveCompilerRuntimeError(
            f"nested standard C/C++ compiler canary failed (exit {completed.returncode}): "
            + diagnostic
        )


def _qualify_claude_client(executable, home, config, scratch):
    """Refuse an unqualified client version or a rejected settings document."""
    from .model_client import (
        CLAUDE_LOGIN_FILE, CLAUDE_RUNNER_ENVIRONMENT, CLAUDE_STATE_DIRECTORY, ModelClientError, claude_argv,
        config_to_settings, load_claude_credential, probe_claude_settings_acceptance,
        require_qualified_claude_version, substitute_workspace, sync_claude_login,
    )
    state = scratch / CLAUDE_STATE_DIRECTORY
    state.mkdir(mode=0o700)
    credential = load_claude_credential(home)
    if credential.login is not None:
        (state / CLAUDE_LOGIN_FILE).write_bytes(credential.login)
        (state / CLAUDE_LOGIN_FILE).chmod(0o600)
    environment = {**_environment(), "HOME": scratch.as_posix(), "CLAUDE_CONFIG_DIR": state.as_posix(),
                   **CLAUDE_RUNNER_ENVIRONMENT}
    try:
        version_text = subprocess.check_output((executable.as_posix(), "--version"), timeout=30,
                                               env=environment).decode(errors="replace")
        require_qualified_claude_version(version_text)
        settings = substitute_workspace(config_to_settings(config.effective_config), scratch)
        argv = claude_argv(executable=executable, model=config.model, effort="low", schema={"type": "object"},
                           settings=settings, max_budget_usd=None, internet_access=False)
        probe_claude_settings_acceptance(argv, cwd=scratch, environment=environment,
                                         debug_log=scratch / "settings-probe.log")
    except (ModelClientError, OSError, subprocess.SubprocessError) as exc:
        raise AdaptiveCompilerRuntimeError(f"Claude Code client qualification failed: {exc}") from exc
    finally:
        # An expiring sign-in can be refreshed during the probe; keep the
        # source current, as a campaign attempt does.
        sync_claude_login(credential, state / CLAUDE_LOGIN_FILE)


__all__ = [
    "ADAPTIVE_STANDARD_C_CXX_RUNTIME_AARCH64_PROFILE",
    "ADAPTIVE_STANDARD_C_CXX_RUNTIME_PROFILE",
    "AdaptiveCompilerRuntimeError",
    "AdaptiveStandardCCxxRuntime",
    "verify_nested_standard_c_cxx_runtime",
]
