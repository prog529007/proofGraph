"""Reference local executor with fail-closed Linux isolation."""

from __future__ import annotations

from collections.abc import Mapping
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import time

from .errors import IsolationError, SchemaError
from .interfaces import ExecutionRequest, ExecutionResult
from .sandbox import SandboxLimits, sandbox_capabilities
from .canonical import canonical_json_bytes, sha256_digest


_SAFE_ENVIRONMENT_KEY = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
_SAFE_EXECUTABLE_ALIAS = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
_BLOCKED_ENVIRONMENT_KEYS = {
    "BASH_ENV",
    "ENV",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "PYTHONINSPECT",
    "PYTHONSTARTUP",
}


class LocalExecutor:
    """Run a declared command with read-only inputs and one output tree.

    The evidence trust classification remains independent of this execution
    isolation. Sandbox success says only that the process controls were
    installed; it never promotes the process output.
    """

    interface_version = "core.executor/1"
    isolation_backend = "linux-landlock-seccomp/1"

    def __init__(
        self,
        *,
        system_read_paths: tuple[Path, ...] | None = None,
        additional_read_paths: tuple[Path, ...] = (),
        executable_overrides: Mapping[str, Path] | None = None,
    ):
        """Create an executor with an explicit ambient-tool resolution map.

        Reproduction manifests name portable command aliases such as ``lean``.
        A caller may bind an alias to an already installed, pinned executable;
        the executable and its installation root are then added to the
        read-only Landlock allowlist so dynamically loaded tool files remain
        available. No ambient ``PATH`` entry is added or consulted beyond the
        small default system path used when an alias has no explicit binding.
        """

        selected_system_paths = (
            self._default_system_paths()
            if system_read_paths is None
            else tuple(system_read_paths)
        )
        selected_additional_paths: list[Path] = []
        for raw_path in additional_read_paths:
            candidate = Path(raw_path)
            if candidate.is_symlink():
                raise SchemaError("additional read path must not be a symbolic link")
            try:
                resolved = candidate.resolve(strict=True)
            except (OSError, RuntimeError, TypeError) as exc:
                raise SchemaError("additional read path does not resolve") from exc
            if resolved in {Path("/"), Path("/root"), Path("/tmp")}:
                raise SchemaError(f"refusing broad additional read path: {resolved}")
            if not resolved.is_file() and not resolved.is_dir():
                raise SchemaError("additional read path must be a file or directory")
            selected_additional_paths.append(resolved)
        resolved_overrides: dict[str, Path] = {}
        for alias, raw_path in (executable_overrides or {}).items():
            if (
                not isinstance(alias, str)
                or _SAFE_EXECUTABLE_ALIAS.fullmatch(alias) is None
                or "/" in alias
            ):
                raise SchemaError(f"unsafe executable alias: {alias!r}")
            try:
                resolved = Path(raw_path).resolve(strict=True)
            except (OSError, RuntimeError, TypeError) as exc:
                raise SchemaError(
                    f"executable override does not resolve: {alias!r}"
                ) from exc
            if not resolved.is_file() or not os.access(resolved, os.X_OK):
                raise SchemaError(f"executable override is not executable: {alias!r}")
            resolved_overrides[alias] = resolved
        self._executable_overrides = resolved_overrides
        override_read_roots = tuple(
            path.parent.parent if path.parent.name == "bin" else path
            for path in resolved_overrides.values()
        )
        self._system_read_paths = tuple(
            dict.fromkeys(
                (
                    *selected_system_paths,
                    *selected_additional_paths,
                    *override_read_roots,
                    *resolved_overrides.values(),
                )
            )
        )

    @staticmethod
    def _default_system_paths() -> tuple[Path, ...]:
        candidates = (
            Path("/usr"),
            Path("/bin"),
            Path("/lib"),
            Path("/lib64"),
            Path("/etc/ld.so.cache"),
            Path("/etc/localtime"),
            Path("/dev/null"),
            Path("/dev/urandom"),
            Path("/root/.elan"),
            Path(__file__).resolve().parents[1],
        )
        unique: list[Path] = []
        for candidate in candidates:
            if not candidate.exists():
                continue
            resolved = candidate.resolve()
            if resolved not in unique:
                unique.append(resolved)
        return tuple(unique)

    @staticmethod
    def _validate_environment(environment: object) -> dict[str, str]:
        if not isinstance(environment, dict) and not hasattr(environment, "items"):
            raise SchemaError("execution environment must be a mapping")
        result: dict[str, str] = {}
        for key, value in environment.items():  # type: ignore[union-attr]
            if not isinstance(key, str) or not _SAFE_ENVIRONMENT_KEY.fullmatch(key):
                raise SchemaError(f"unsafe environment key: {key!r}")
            if key in _BLOCKED_ENVIRONMENT_KEYS:
                raise SchemaError(f"blocked environment key: {key}")
            if not isinstance(value, str) or "\x00" in value:
                raise SchemaError(f"environment value for {key} must be a safe string")
            result[key] = value
        return result

    def _resolve_command(self, command: tuple[str, ...]) -> tuple[str, ...]:
        if not command or any(not isinstance(part, str) or "\x00" in part for part in command):
            raise SchemaError("command must be a non-empty tuple of safe strings")
        resolved, _digest = self.resolved_executable_identity(command[0])
        return (str(resolved), *command[1:])

    def resolved_executable_identity(self, executable: str) -> tuple[Path, str]:
        """Resolve one frozen command alias and hash the exact executable bytes."""

        if (
            not isinstance(executable, str)
            or not executable
            or "\x00" in executable
        ):
            raise SchemaError("executable alias must be a non-empty safe string")
        if "/" in executable:
            resolved = Path(executable).resolve(strict=True)
        elif executable in self._executable_overrides:
            resolved = self._executable_overrides[executable]
        else:
            found = shutil.which(executable, path="/usr/local/bin:/usr/bin:/bin")
            if found is None:
                raise SchemaError(f"executable not found in frozen PATH: {executable}")
            resolved = Path(found).resolve(strict=True)
        if not resolved.is_file() or not os.access(resolved, os.X_OK):
            raise SchemaError(f"command is not executable: {resolved}")
        return resolved, sha256_digest(resolved.read_bytes())

    @classmethod
    def authority_digest(cls) -> str:
        """Identify the exact built-in executor/isolation implementation closure."""

        module_root = Path(__file__).resolve().parent
        source_digests = {
            name: sha256_digest((module_root / name).read_bytes())
            for name in (
                "executor.py",
                "interfaces.py",
                "sandbox.py",
                "sandbox_worker.py",
            )
        }
        return sha256_digest(
            canonical_json_bytes(
                {
                    "schema_version": 1,
                    "executor_interface_version": cls.interface_version,
                    "isolation_backend": cls.isolation_backend,
                    "source_digests": source_digests,
                }
            )
        )

    @staticmethod
    def _ensure_narrow_output(output: Path) -> Path:
        output.mkdir(parents=True, exist_ok=True)
        resolved = output.resolve(strict=True)
        forbidden = {Path("/"), Path("/root"), Path("/tmp")}
        if resolved in forbidden:
            raise IsolationError(f"refusing broad writable sandbox path: {resolved}")
        return resolved

    @staticmethod
    def _output_paths(output: Path) -> tuple[Path, ...]:
        paths: list[Path] = []
        for path in sorted(output.rglob("*")):
            if path.is_symlink():
                raise IsolationError(f"sandbox output contains a symbolic link: {path}")
            if path.is_file():
                paths.append(path)
            elif not path.is_dir():
                raise IsolationError(f"sandbox output contains a special file: {path}")
        return tuple(paths)

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        if request.network_policy != "disabled":
            raise IsolationError(
                f"local Phase 1 executor supports only disabled network, got "
                f"{request.network_policy!r}"
            )
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            raise IsolationError(
                "host cannot enforce Landlock filesystem and seccomp network isolation"
            )
        if request.process_limit not in {None, 1}:
            raise IsolationError("only process_limit=1 or no explicit limit is enforceable")
        command = self._resolve_command(request.command)
        working = request.working_directory.resolve(strict=True)
        if not working.is_dir():
            raise SchemaError("working_directory must be a directory")
        output = self._ensure_narrow_output(request.output_directory)
        inputs = tuple(path.resolve(strict=True) for path in request.input_paths)
        for read_only in (working, *inputs):
            if output == read_only or output in read_only.parents:
                raise IsolationError("output directory cannot contain a read-only input")

        environment = {
            "HOME": "/nonexistent",
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "PROOFGRAPH_OUTPUT_DIR": str(output),
            "PYTHONHASHSEED": "0",
            "TZ": "UTC",
        }
        environment.update(self._validate_environment(request.environment))

        worker = [
            sys.executable,
            "-m",
            "proofgraph.sandbox_worker",
            "--cwd",
            str(working),
        ]
        for path in (*self._system_read_paths, working, *inputs):
            worker.extend(("--read-only", str(path)))
        worker.extend(("--read-write", str(output)))
        worker.extend(("--environment-json", json.dumps(environment, sort_keys=True)))
        if request.timeout_seconds is not None:
            if request.timeout_seconds <= 0:
                raise SchemaError("timeout_seconds must be positive")
            worker.extend(("--cpu-seconds", str(request.timeout_seconds)))
        if request.memory_bytes is not None:
            worker.extend(("--memory-bytes", str(request.memory_bytes)))
        if request.process_limit is not None:
            worker.extend(("--process-limit", str(request.process_limit)))
        worker.extend(("--", *command))

        started = time.monotonic()
        process = subprocess.Popen(
            worker,
            cwd=working,
            env={
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "PYTHONPATH": str(Path(__file__).resolve().parents[1]),
                "PYTHONHASHSEED": "0",
            },
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        timed_out = False
        try:
            stdout, stderr = process.communicate(timeout=request.timeout_seconds)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(process.pid, signal.SIGKILL)
            stdout, stderr = process.communicate()
        elapsed = time.monotonic() - started

        if timed_out:
            status = "timed_out"
        elif process.returncode == 125:
            status = "sandbox_failure"
        elif process.returncode == 0:
            status = "succeeded"
        elif process.returncode is not None and process.returncode < 0:
            status = "signaled"
        else:
            status = "failed"
        try:
            outputs = self._output_paths(output)
        except IsolationError as exc:
            status = "invalid_output"
            stderr += f"\n{exc}".encode("utf-8")
            outputs = ()
        return ExecutionResult(
            exit_code=process.returncode,
            exit_status=status,
            stdout=stdout,
            stderr=stderr,
            wall_time_seconds=elapsed,
            timed_out=timed_out,
            peak_memory_bytes=None,
            isolation_backend=self.isolation_backend,
            output_paths=outputs,
        )
