"""Identity-bound launcher for Lean inside the model-command sandbox.

Lean discovers its installation by reading ``/proc/<pid>/exe``.  ProofGraph's
model-command boundary intentionally denies all of ``/proc``.  The formalizer
and repair roles therefore invoke Lean and Lake through a tiny, immutable
launcher runtime.  Its wrappers preload an interposer which answers only the
calling Lean/Lake process's executable-path query from ``AT_EXECFN`` and
delegates every other ``readlink`` call to libc.

The launcher is not part of the repository checkout or campaign state.  Its
source, compiler, canonical build command, wrappers, shared object, pinned
toolchain, and command-tree environment are all recorded in a canonical
manifest.  Production discovery rebuilds the shared object and requires the
bytes to match before accepting an existing runtime.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import tempfile
from typing import Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest


class LeanRoleRuntimeError(ValueError):
    """The dedicated Lean-role launcher is absent, changed, or unsafe."""


LEAN_ROLE_RUNTIME_PROFILE: Final[str] = (
    "proofgraph.spiders.research.lean-role-launcher-runtime/1"
)
LEAN_ROLE_RUNTIME_MANIFEST_TYPE: Final[str] = (
    "proofgraph.spiders.research/LeanRoleLauncherManifest@1"
)
SPIDER_LEAN_ROLE_RUNTIME_ROOT: Final[Path] = Path(
    "/root/.local/share/proofgraph/lean-role-runtime-v1"
)
SPIDER_LEAN_ROLE_RUNTIME_COMPILER: Final[Path] = Path(
    "/usr/bin/x86_64-linux-gnu-gcc-15"
)
LEAN_ROLE_RUNTIME_COMPILE_ARGV: Final[tuple[str, ...]] = (
    SPIDER_LEAN_ROLE_RUNTIME_COMPILER.as_posix(),
    "-shared",
    "-fPIC",
    "-O2",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-pthread",
    "-x",
    "c",
    "-",
    "-o",
    "lib/lean-app-path.so",
    "-ldl",
)
LEAN_ROLE_RUNTIME_SOURCE: Final[bytes] = b'''#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <unistd.h>

extern char *program_invocation_short_name;

typedef ssize_t (*readlink_fn)(const char *, char *, size_t);
typedef ssize_t (*readlinkat_fn)(int, const char *, char *, size_t);

static pthread_once_t resolve_once = PTHREAD_ONCE_INIT;
static readlink_fn real_readlink = NULL;
static readlinkat_fn real_readlinkat = NULL;

static void resolve_symbols(void) {
    real_readlink = (readlink_fn)dlsym(RTLD_NEXT, "readlink");
    real_readlinkat = (readlinkat_fn)dlsym(RTLD_NEXT, "readlinkat");
}

static ssize_t own_executable(const char *path, char *buffer, size_t size) {
    char proc_path[64];
    char expected[4096];
    const char *root;
    const char *name;
    const char *execfn;
    int proc_length;
    int expected_length;
    size_t count;

    if (path == NULL)
        return -2;
    proc_length = snprintf(
        proc_path, sizeof(proc_path), "/proc/%ld/exe", (long)getpid()
    );
    if (proc_length < 0 || (size_t)proc_length >= sizeof(proc_path) ||
        strcmp(path, proc_path) != 0)
        return -2;

    root = getenv("PROOFGRAPH_LEAN_SYSROOT");
    name = program_invocation_short_name;
    execfn = (const char *)getauxval(AT_EXECFN);
    if (root == NULL || name == NULL || execfn == NULL ||
        (strcmp(name, "lean") != 0 && strcmp(name, "lake") != 0))
        return -2;
    expected_length = snprintf(
        expected, sizeof(expected), "%s/bin/%s", root, name
    );
    if (expected_length < 0 || (size_t)expected_length >= sizeof(expected)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    if (strcmp(execfn, expected) != 0)
        return -2;
    if (size == 0) {
        errno = EINVAL;
        return -1;
    }
    count = (size_t)expected_length < size ? (size_t)expected_length : size;
    memcpy(buffer, execfn, count);
    return (ssize_t)count;
}

ssize_t readlink(const char *path, char *buffer, size_t size) {
    ssize_t result = own_executable(path, buffer, size);
    if (result != -2)
        return result;
    if (pthread_once(&resolve_once, resolve_symbols) != 0 || real_readlink == NULL) {
        errno = ENOSYS;
        return -1;
    }
    return real_readlink(path, buffer, size);
}

ssize_t readlinkat(int fd, const char *path, char *buffer, size_t size) {
    ssize_t result = own_executable(path, buffer, size);
    if (result != -2)
        return result;
    if (pthread_once(&resolve_once, resolve_symbols) != 0 ||
        real_readlinkat == NULL) {
        errno = ENOSYS;
        return -1;
    }
    return real_readlinkat(fd, path, buffer, size);
}
'''

_RUNTIME_FILES: Final[frozenset[str]] = frozenset(
    {
        "bin/lake",
        "bin/lean",
        "lib/lean-app-path.so",
        "manifest.json",
        "src/lean-app-path.c",
    }
)
_RUNTIME_DIRECTORIES: Final[frozenset[str]] = frozenset({"bin", "lib", "src"})
_MAX_MANIFEST_BYTES = 64 * 1024
_MAX_RUNTIME_FILE_BYTES = 16 * 1024 * 1024


def _fail(message: str) -> None:
    raise LeanRoleRuntimeError(message)


def _compile_argv(compiler: Path) -> tuple[str, ...]:
    return (compiler.as_posix(), *LEAN_ROLE_RUNTIME_COMPILE_ARGV[1:])


def _canonical_directory(path: Path, label: str) -> Path:
    if type(path) is not type(Path()) or not path.is_absolute() or path.is_symlink():
        _fail(f"{label} must be a canonical absolute directory")
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise LeanRoleRuntimeError(f"{label} does not resolve") from exc
    if resolved != path or not path.is_dir():
        _fail(f"{label} must be a canonical absolute directory")
    return path


def _canonical_file(path: Path, label: str, *, executable: bool = False) -> Path:
    if type(path) is not type(Path()) or not path.is_absolute() or path.is_symlink():
        _fail(f"{label} must be a canonical absolute regular file")
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise LeanRoleRuntimeError(f"{label} does not resolve") from exc
    if resolved != path or not path.is_file():
        _fail(f"{label} must be a canonical absolute regular file")
    if executable and not os.access(path, os.X_OK):
        _fail(f"{label} must be executable")
    return path


def _file_digest(
    path: Path,
    label: str,
    *,
    compiler_input: bool = False,
) -> tuple[str, int]:
    _canonical_file(path, label)
    metadata = path.stat(follow_symlinks=False)
    if compiler_input:
        if (
            metadata.st_uid not in {0, os.geteuid()}
            or metadata.st_mode & 0o022
        ):
            _fail(f"{label} ownership or mode is unsafe")
    elif metadata.st_uid != os.geteuid():
        _fail(f"{label} is outside its byte bound")
    if (
        metadata.st_nlink != 1
        or not 0 < metadata.st_size <= _MAX_RUNTIME_FILE_BYTES
    ):
        _fail(f"{label} is outside its byte bound")
    payload = path.read_bytes()
    after = path.stat(follow_symlinks=False)
    if (
        len(payload) != metadata.st_size
        or metadata.st_dev != after.st_dev
        or metadata.st_ino != after.st_ino
        or metadata.st_size != after.st_size
        or metadata.st_mtime_ns != after.st_mtime_ns
    ):
        _fail(f"{label} changed while it was read")
    return sha256_digest(payload), len(payload)


def _wrapper_bytes(runtime_root: Path, toolchain_root: Path, command: str) -> bytes:
    runtime_library = runtime_root / "lib" / "lean-app-path.so"
    library_path = ":".join(
        (
            (toolchain_root / "lib" / "lean").as_posix(),
            (toolchain_root / "lib").as_posix(),
        )
    )
    values = {
        "LD_LIBRARY_PATH": library_path,
        "LD_PRELOAD": runtime_library.as_posix(),
        "LEAN_SYSROOT": toolchain_root.as_posix(),
        "PROOFGRAPH_LEAN_SYSROOT": toolchain_root.as_posix(),
    }
    lines = ["#!/bin/sh", "set -eu"]
    for name, value in values.items():
        lines.append(f"export {name}={shlex.quote(value)}")
    lines.append(
        f"exec {shlex.quote((toolchain_root / 'bin' / command).as_posix())} \"$@\""
    )
    return ("\n".join(lines) + "\n").encode("utf-8")


def _compiler_identity(compiler: Path) -> dict[str, object]:
    _canonical_file(compiler, "Lean-role runtime compiler", executable=True)
    digest, size = _file_digest(
        compiler,
        "Lean-role runtime compiler",
        compiler_input=True,
    )
    return {
        "path": compiler.as_posix(),
        "payload_digest": digest,
        "size_bytes": size,
    }


def _expected_manifest(
    runtime_root: Path,
    toolchain_root: Path,
    toolchain_digest: str,
    toolchain_identity_profile: str,
    compiler: Path,
    library_digest: str,
    library_size: int,
) -> dict[str, object]:
    try:
        validate_digest(toolchain_digest)
    except (TypeError, ValueError) as exc:
        raise LeanRoleRuntimeError("Lean-role toolchain digest is malformed") from exc
    if (
        type(toolchain_identity_profile) is not str
        or not toolchain_identity_profile
        or len(toolchain_identity_profile.encode("utf-8")) > 256
    ):
        _fail("Lean-role toolchain identity profile is malformed")
    wrappers = []
    for command in ("lake", "lean"):
        payload = _wrapper_bytes(runtime_root, toolchain_root, command)
        wrappers.append(
            {
                "command": command,
                "path": f"bin/{command}",
                "payload_digest": sha256_digest(payload),
                "size_bytes": len(payload),
            }
        )
    return {
        "compile_argv": list(_compile_argv(compiler)),
        "compiler": _compiler_identity(compiler),
        "environment": {
            "LD_LIBRARY_PATH": ":".join(
                (
                    (toolchain_root / "lib" / "lean").as_posix(),
                    (toolchain_root / "lib").as_posix(),
                )
            ),
            "LD_PRELOAD": (
                runtime_root / "lib" / "lean-app-path.so"
            ).as_posix(),
            "LEAN_SYSROOT": toolchain_root.as_posix(),
            "PROOFGRAPH_LEAN_SYSROOT": toolchain_root.as_posix(),
        },
        "interposer": {
            "path": "lib/lean-app-path.so",
            "payload_digest": library_digest,
            "size_bytes": library_size,
        },
        "proc_policy": "deny-with-own-executable-query-interposed",
        "profile": LEAN_ROLE_RUNTIME_PROFILE,
        "runtime_root": runtime_root.as_posix(),
        "schema_version": 1,
        "source": {
            "path": "src/lean-app-path.c",
            "payload_digest": sha256_digest(LEAN_ROLE_RUNTIME_SOURCE),
            "size_bytes": len(LEAN_ROLE_RUNTIME_SOURCE),
        },
        "toolchain": {
            "identity_profile": toolchain_identity_profile,
            "payload_digest": toolchain_digest,
            "root": toolchain_root.as_posix(),
        },
        "type": LEAN_ROLE_RUNTIME_MANIFEST_TYPE,
        "wrappers": wrappers,
    }


def inspect_lean_role_runtime(
    runtime_root: Path,
    *,
    toolchain_root: Path,
    toolchain_digest: str,
    toolchain_identity_profile: str,
    compiler: Path = SPIDER_LEAN_ROLE_RUNTIME_COMPILER,
) -> tuple[str, str]:
    """Validate every launcher byte and return ``(profile, manifest digest)``."""

    _canonical_directory(runtime_root, "Lean-role runtime root")
    _canonical_directory(toolchain_root, "Lean-role toolchain root")
    root_metadata = runtime_root.stat(follow_symlinks=False)
    parent_metadata = runtime_root.parent.stat(follow_symlinks=False)
    if (
        root_metadata.st_uid != os.geteuid()
        or root_metadata.st_nlink < 2
        or parent_metadata.st_uid != os.geteuid()
        or parent_metadata.st_mode & 0o022
    ):
        _fail("Lean-role runtime root or parent ownership is unsafe")
    observed_directories: set[str] = set()
    observed_files: set[str] = set()
    try:
        for current, directory_names, file_names in os.walk(
            runtime_root, topdown=True, followlinks=False
        ):
            directory_names.sort()
            file_names.sort()
            current_path = Path(current)
            for name in directory_names:
                child = current_path / name
                metadata = child.stat(follow_symlinks=False)
                if (
                    child.is_symlink()
                    or not child.is_dir()
                    or metadata.st_uid != os.geteuid()
                    or metadata.st_nlink < 2
                ):
                    _fail("Lean-role runtime contains an unsafe directory")
                observed_directories.add(child.relative_to(runtime_root).as_posix())
            for name in file_names:
                child = current_path / name
                metadata = child.stat(follow_symlinks=False)
                if (
                    child.is_symlink()
                    or not child.is_file()
                    or metadata.st_uid != os.geteuid()
                    or metadata.st_nlink != 1
                ):
                    _fail("Lean-role runtime contains an unsafe file")
                observed_files.add(child.relative_to(runtime_root).as_posix())
    except OSError as exc:
        raise LeanRoleRuntimeError("Lean-role runtime inventory failed") from exc
    if observed_directories != set(_RUNTIME_DIRECTORIES) or observed_files != set(
        _RUNTIME_FILES
    ):
        _fail("Lean-role runtime inventory differs from its closed layout")

    expected_modes = {
        "bin": 0o555,
        "lib": 0o555,
        "src": 0o555,
        "bin/lake": 0o555,
        "bin/lean": 0o555,
        "lib/lean-app-path.so": 0o444,
        "manifest.json": 0o444,
        "src/lean-app-path.c": 0o444,
    }
    for relative, expected_mode in expected_modes.items():
        observed_mode = stat.S_IMODE(
            (runtime_root / relative).stat(follow_symlinks=False).st_mode
        )
        if observed_mode != expected_mode:
            _fail(f"Lean-role runtime mode changed for {relative}")
    if stat.S_IMODE(runtime_root.stat(follow_symlinks=False).st_mode) != 0o555:
        _fail("Lean-role runtime root must be immutable")
    if (runtime_root / "src" / "lean-app-path.c").read_bytes() != LEAN_ROLE_RUNTIME_SOURCE:
        _fail("Lean-role interposer source changed")
    for command in ("lake", "lean"):
        if (runtime_root / "bin" / command).read_bytes() != _wrapper_bytes(
            runtime_root, toolchain_root, command
        ):
            _fail(f"Lean-role {command} wrapper changed")

    library_digest, library_size = _file_digest(
        runtime_root / "lib" / "lean-app-path.so",
        "Lean-role interposer library",
    )
    manifest_path = runtime_root / "manifest.json"
    manifest_payload = manifest_path.read_bytes()
    if not 0 < len(manifest_payload) <= _MAX_MANIFEST_BYTES:
        _fail("Lean-role runtime manifest exceeds its byte bound")
    try:
        manifest = json.loads(manifest_payload)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise LeanRoleRuntimeError("Lean-role runtime manifest is malformed") from exc
    expected = _expected_manifest(
        runtime_root,
        toolchain_root,
        toolchain_digest,
        toolchain_identity_profile,
        compiler,
        library_digest,
        library_size,
    )
    if manifest != expected or canonical_json_bytes(manifest) != manifest_payload:
        _fail("Lean-role runtime manifest differs from its exact identity")
    return LEAN_ROLE_RUNTIME_PROFILE, sha256_digest(manifest_payload)


def _materialize_runtime(
    runtime_root: Path,
    *,
    toolchain_root: Path,
    toolchain_digest: str,
    toolchain_identity_profile: str,
    compiler: Path,
) -> None:
    compiler_identity_before = _compiler_identity(compiler)
    for relative in _RUNTIME_DIRECTORIES:
        (runtime_root / relative).mkdir(parents=True, mode=0o700)
    source_path = runtime_root / "src" / "lean-app-path.c"
    source_path.write_bytes(LEAN_ROLE_RUNTIME_SOURCE)
    try:
        completed = subprocess.run(
            _compile_argv(compiler),
            cwd=runtime_root,
            input=LEAN_ROLE_RUNTIME_SOURCE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
            env={
                "HOME": "/nonexistent",
                "LANG": "C",
                "LC_ALL": "C",
                "PATH": "/usr/bin:/bin",
                "TZ": "UTC",
            },
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise LeanRoleRuntimeError("Lean-role interposer compilation failed") from exc
    if completed.returncode != 0 or completed.stdout or completed.stderr:
        _fail("Lean-role interposer compiler returned unexpected output")
    if _compiler_identity(compiler) != compiler_identity_before:
        _fail("Lean-role runtime compiler changed during compilation")
    library_path = runtime_root / "lib" / "lean-app-path.so"
    library_digest, library_size = _file_digest(
        library_path, "new Lean-role interposer library"
    )
    for command in ("lake", "lean"):
        wrapper = runtime_root / "bin" / command
        wrapper.write_bytes(_wrapper_bytes(runtime_root, toolchain_root, command))
        wrapper.chmod(0o555)
    source_path.chmod(0o444)
    library_path.chmod(0o444)
    manifest = _expected_manifest(
        runtime_root,
        toolchain_root,
        toolchain_digest,
        toolchain_identity_profile,
        compiler,
        library_digest,
        library_size,
    )
    manifest_path = runtime_root / "manifest.json"
    manifest_path.write_bytes(canonical_json_bytes(manifest))
    manifest_path.chmod(0o444)
    for relative in _RUNTIME_DIRECTORIES:
        (runtime_root / relative).chmod(0o555)
    runtime_root.chmod(0o555)


def ensure_lean_role_runtime(
    runtime_root: Path,
    *,
    toolchain_root: Path,
    toolchain_digest: str,
    toolchain_identity_profile: str,
    compiler: Path = SPIDER_LEAN_ROLE_RUNTIME_COMPILER,
) -> tuple[str, str]:
    """Create or reproducibly verify the immutable role-only launcher."""

    if type(runtime_root) is not type(Path()) or not runtime_root.is_absolute():
        _fail("Lean-role runtime target must be an absolute Path")
    _canonical_directory(toolchain_root, "Lean-role toolchain root")
    _canonical_file(compiler, "Lean-role runtime compiler", executable=True)
    parent = runtime_root.parent
    parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    if parent.is_symlink():
        _fail("Lean-role runtime parent must not be a symbolic link")
    parent = parent.resolve(strict=True)
    if runtime_root.parent != parent:
        _fail("Lean-role runtime parent must be canonical")
    parent_metadata = parent.stat(follow_symlinks=False)
    if parent_metadata.st_uid != os.geteuid() or parent_metadata.st_mode & 0o022:
        _fail("Lean-role runtime parent ownership or mode is unsafe")

    temporary_path: Path | None = None
    try:
        temporary_path = Path(
            tempfile.mkdtemp(prefix=".lean-role-runtime-build-", dir=parent)
        ).resolve(strict=True)
        # Wrapper and manifest bytes bind the final location, so materialize a
        # staging tree then rewrite its final-path-dependent files below.
        _materialize_runtime(
            temporary_path,
            toolchain_root=toolchain_root,
            toolchain_digest=toolchain_digest,
            toolchain_identity_profile=toolchain_identity_profile,
            compiler=compiler,
        )
        candidate_library = (temporary_path / "lib" / "lean-app-path.so").read_bytes()
        if runtime_root.exists():
            profile, manifest_digest = inspect_lean_role_runtime(
                runtime_root,
                toolchain_root=toolchain_root,
                toolchain_digest=toolchain_digest,
                toolchain_identity_profile=toolchain_identity_profile,
                compiler=compiler,
            )
            if (
                runtime_root / "lib" / "lean-app-path.so"
            ).read_bytes() != candidate_library:
                _fail("Lean-role interposer is not reproducible from its bound source")
            return profile, manifest_digest

        # Re-materialize final-path-dependent wrappers and manifest while the
        # staging root is still private, then atomically install the directory.
        temporary_path.chmod(0o755)
        for relative in _RUNTIME_DIRECTORIES:
            (temporary_path / relative).chmod(0o755)
        for command in ("lake", "lean"):
            wrapper_path = temporary_path / "bin" / command
            wrapper_path.chmod(0o755)
            wrapper_path.write_bytes(
                _wrapper_bytes(runtime_root, toolchain_root, command)
            )
            wrapper_path.chmod(0o555)
        library_digest = sha256_digest(candidate_library)
        manifest = _expected_manifest(
            runtime_root,
            toolchain_root,
            toolchain_digest,
            toolchain_identity_profile,
            compiler,
            library_digest,
            len(candidate_library),
        )
        manifest_path = temporary_path / "manifest.json"
        manifest_path.chmod(0o600)
        manifest_path.write_bytes(canonical_json_bytes(manifest))
        manifest_path.chmod(0o444)
        for relative in _RUNTIME_DIRECTORIES:
            (temporary_path / relative).chmod(0o555)
        temporary_path.chmod(0o555)
        try:
            os.rename(temporary_path, runtime_root)
            temporary_path = None
        except OSError:
            if not runtime_root.exists():
                raise
        return inspect_lean_role_runtime(
            runtime_root,
            toolchain_root=toolchain_root,
            toolchain_digest=toolchain_digest,
            toolchain_identity_profile=toolchain_identity_profile,
            compiler=compiler,
        )
    finally:
        if temporary_path is not None and temporary_path.exists():
            for current, directory_names, file_names in os.walk(
                temporary_path, topdown=False
            ):
                current_path = Path(current)
                current_path.chmod(0o700)
                for name in directory_names:
                    (current_path / name).chmod(0o700)
                for name in file_names:
                    (current_path / name).chmod(0o600)
            shutil.rmtree(temporary_path)


__all__ = [
    "LEAN_ROLE_RUNTIME_COMPILE_ARGV",
    "LEAN_ROLE_RUNTIME_MANIFEST_TYPE",
    "LEAN_ROLE_RUNTIME_PROFILE",
    "LEAN_ROLE_RUNTIME_SOURCE",
    "LeanRoleRuntimeError",
    "SPIDER_LEAN_ROLE_RUNTIME_COMPILER",
    "SPIDER_LEAN_ROLE_RUNTIME_ROOT",
    "ensure_lean_role_runtime",
    "inspect_lean_role_runtime",
]
