"""Narrow, package-driven orchestration for one-root discovery campaigns.

The runner deliberately delegates mathematical validation and closure to an
explicit hook.  It schedules and executes candidates, keeps raw outputs in the
runtime quarantine, imports only canonically decoded registered artifacts, and
records every scheduling and output-role decision.  Neither a successful
process nor a decoded candidate is treated as evidence by this module.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
import selectors
import signal
import stat
import subprocess
import sys
import sysconfig
import time
import math
from pathlib import Path, PurePosixPath
import re
from typing import Any, ClassVar, Protocol, cast

from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_artifact_kind,
    validate_digest,
)
from .closure import ClosureRepository
from .domain_registry import DomainPackRegistry, DomainRegistryError
from .graph import DependencyClosure, EvidenceEdgeKind
from .errors import IsolationError, SchemaError
from .executor import LocalExecutor
from .interfaces import ExecutionRequest, ExecutionResult, Executor
from .models import (
    Artifact,
    AttemptEvent,
    AttemptRecord,
    AuditRecord,
    CampaignActivationRecord,
    CampaignSpec,
    Claim,
    ClaimStatus,
    ClosureRecord,
    ClosureRouteSubject,
    EvidenceEdge,
    NodeSpec,
    ProblemManifest,
    ReproductionRecord,
    StrictModel,
    ValidationRecord,
)
from .onboarding import (
    CampaignActivationRecordV2,
    CampaignExecutionPolicy,
    CampaignPlan,
    LoadedCampaignPackage,
    ProblemProfileRegistry,
)
from .sandbox import sandbox_capabilities
from .runtime import (
    AttemptRunResult,
    CandidateImportResult,
    RuntimeReferenceError,
    RuntimeWorkspace,
    TelemetryContext,
)
from .scheduler import CandidateAction, DeterministicScheduler


NODE_COMMAND_SPEC_KIND = "NodeCommandSpec"
NODE_COMMAND_SPEC_V2_KIND = "NodeCommandSpecV2"
CAMPAIGN_RUN_POLICY_KIND = "CampaignRunPolicy"
CAMPAIGN_CANDIDATE_ACTION_KIND = "CampaignCandidateAction"
CAMPAIGN_SCHEDULING_DECISION_KIND = "CampaignSchedulingDecision"
ATTEMPT_OUTPUT_BINDING_KIND = "AttemptOutputBinding"
CAMPAIGN_EXECUTION_RECEIPT_KIND = "CampaignExecutionReceipt"
PRODUCER_ISOLATION_RECEIPT_KIND = "ProducerIsolationReceipt"
PRODUCER_ISOLATION_RECEIPT_V2_KIND = "ProducerIsolationReceiptV2"

_PRODUCTION_CAMPAIGN_NETWORK_POLICY = {"mode": "forbidden"}
_PRODUCTION_TOOL_AND_MODEL_POLICY = {"models": ()}
_REPOSITORY_WITHHELD_CLASSIFICATION = "repository_withheld"
_SEALED_RUNTIME_FILESYSTEM_POLICY = "sealed-production-runtime-v1"
_DECLARED_PROBLEM_INPUT_CLASSIFICATION = "declared_problem_input"
_AMBIENT_PATH_EXECUTABLE_SOURCE = "ambient_path"
_SEALED_EXTERNAL_EXECUTABLE_SOURCE = "sealed_external"
_EXECUTABLE_SOURCES = frozenset(
    {_AMBIENT_PATH_EXECUTABLE_SOURCE, _SEALED_EXTERNAL_EXECUTABLE_SOURCE}
)
_PRODUCER_RAW_EXIT_STATUSES = frozenset(
    {
        "executor_crashed",
        "failed",
        "invalid_output",
        "sandbox_failure",
        "signaled",
        "succeeded",
        "timed_out",
    }
)

_TOKEN_RE = re.compile(r"\A[a-z][a-z0-9_.-]{0,63}\Z")
_ENVIRONMENT_RE = re.compile(r"\A[A-Z_][A-Z0-9_]{0,63}\Z")
_UTC_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?Z\Z"
)
_MATERIALIZED_PROBLEM_INPUT_RE = re.compile(
    r"\A\.\./inputs/[0-9]{4}-[0-9a-f]{64}\.bin\Z"
)
_BLOCKED_ENVIRONMENT = frozenset(
    {
        "BASH_ENV",
        "ENV",
        "LD_AUDIT",
        "LD_LIBRARY_PATH",
        "LD_PRELOAD",
        "PYTHONINSPECT",
        "PYTHONSTARTUP",
    }
)
_LEAF_EDGE_KINDS = frozenset(
    {EvidenceEdgeKind.VERIFIED_BY.value, EvidenceEdgeKind.REFUTES.value}
)
_OUTPUT_DISPOSITIONS = frozenset({"imported", "rejected"})
_RUNNER_PROVENANCE_KEYS = frozenset(
    {
        "campaign_plan_digest",
        "command_spec_digest",
        "producer_attempt",
        "node_spec_digest",
        "quarantined_payload_digest",
        "selected_action_digest",
        "output_role",
    }
)
MAX_CANDIDATE_PROVENANCE_BYTES = 64 * 1024
MAX_CANDIDATE_PROVENANCE_NODES = 1024
MAX_CANDIDATE_PROVENANCE_DEPTH = 12
MAX_CANDIDATE_PROVENANCE_KEYS = 256


class CampaignRunnerError(ValueError):
    """A campaign plan or its durable execution trace failed closed."""


def _trimmed(name: str, value: object) -> str:
    if type(value) is not str or not value or value.strip() != value:
        raise SchemaValidationError(f"{name} must be a nonempty trimmed string")
    return value


def _token(name: str, value: object) -> str:
    if type(value) is not str or _TOKEN_RE.fullmatch(value) is None:
        raise SchemaValidationError(f"{name} must be a lowercase identifier token")
    return value


def _positive_int(name: str, value: object) -> int:
    if type(value) is not int or value <= 0:
        raise SchemaValidationError(f"{name} must be a positive integer")
    return value


def _nonnegative_int(name: str, value: object) -> int:
    if type(value) is not int or value < 0:
        raise SchemaValidationError(f"{name} must be a nonnegative integer")
    return value


def _nonnegative_number(name: str, value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SchemaValidationError(f"{name} must be numeric")
    result = float(value)
    if not math.isfinite(result) or result < 0:
        raise SchemaValidationError(f"{name} must be finite and nonnegative")
    return result


def _positive_number(name: str, value: object) -> float:
    result = _nonnegative_number(name, value)
    if result <= 0:
        raise SchemaValidationError(f"{name} must be positive")
    return result


def _relative_path(name: str, value: object) -> str:
    if type(value) is not str or not value or "\\" in value or "\x00" in value:
        raise SchemaValidationError(f"{name} must be a canonical relative POSIX path")
    candidate = PurePosixPath(value)
    if (
        candidate.is_absolute()
        or candidate.as_posix() != value
        or any(part in {"", ".", ".."} for part in candidate.parts)
    ):
        raise SchemaValidationError(f"{name} must be a canonical relative POSIX path")
    return value


def _absolute_path(name: str, value: object) -> str:
    if type(value) is not str or not value or "\x00" in value:
        raise SchemaValidationError(f"{name} must be a canonical absolute path")
    candidate = Path(value)
    if not candidate.is_absolute() or os.path.normpath(value) != value:
        raise SchemaValidationError(f"{name} must be a canonical absolute path")
    return value


def _materialized_problem_input_path(name: str, value: object) -> str:
    if (
        type(value) is not str
        or _MATERIALIZED_PROBLEM_INPUT_RE.fullmatch(value) is None
    ):
        raise SchemaValidationError(
            f"{name} must name the exact versioned runtime input layout"
        )
    return value


def _require_nonoverlapping_relative_paths(
    name: str, paths: Sequence[str]
) -> None:
    parsed = tuple(PurePosixPath(path) for path in paths)
    for index, first in enumerate(parsed):
        for second in parsed[index + 1 :]:
            if first == second or first in second.parents or second in first.parents:
                raise SchemaValidationError(
                    f"{name} paths must be unique and non-overlapping"
                )


def _declared_input_placeholder(role: str) -> str:
    return "{" + role + "}"


def _timestamp(name: str, value: object) -> str:
    if type(value) is not str or _UTC_RE.fullmatch(value) is None:
        raise SchemaValidationError(f"{name} must be an RFC 3339 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
    except ValueError as exc:
        raise SchemaValidationError(f"{name} is not a valid timestamp") from exc
    if parsed.tzinfo != timezone.utc:
        raise SchemaValidationError(f"{name} must use UTC")
    return value


def _timestamp_instant(value: str) -> datetime:
    _timestamp("timestamp", value)
    return datetime.fromisoformat(value.removesuffix("Z") + "+00:00")


def _node_spec_digest(node_spec: NodeSpec) -> str:
    return sha256_digest(canonical_json_bytes(node_spec.to_dict()))


def _canonical_candidate_provenance(value: object) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise CampaignRunnerError(
            "candidate provenance factory must return one JSON object"
        )
    if len(value) > MAX_CANDIDATE_PROVENANCE_KEYS:
        raise CampaignRunnerError("candidate provenance exceeds its key cap")
    nodes = 0

    def visit(item: object, depth: int) -> None:
        nonlocal nodes
        nodes += 1
        if nodes > MAX_CANDIDATE_PROVENANCE_NODES:
            raise CampaignRunnerError("candidate provenance exceeds its node cap")
        if depth > MAX_CANDIDATE_PROVENANCE_DEPTH:
            raise CampaignRunnerError("candidate provenance exceeds its depth cap")
        if item is None or type(item) in {bool, int, float, str}:
            if isinstance(item, str) and len(item) > 4096:
                raise CampaignRunnerError(
                    "candidate provenance contains an overlong string"
                )
            return
        if isinstance(item, Mapping):
            if len(item) > MAX_CANDIDATE_PROVENANCE_KEYS:
                raise CampaignRunnerError(
                    "candidate provenance object exceeds its key cap"
                )
            for key, child in item.items():
                if type(key) is not str or not key or len(key) > 128 or "\x00" in key:
                    raise CampaignRunnerError(
                        "candidate provenance keys must be short nonempty strings"
                    )
                visit(child, depth + 1)
            return
        if isinstance(item, (tuple, list)):
            for child in item:
                visit(child, depth + 1)
            return
        raise CampaignRunnerError("candidate provenance contains non-JSON data")

    visit(value, 0)
    try:
        payload = canonical_json_bytes(value)
        if len(payload) > MAX_CANDIDATE_PROVENANCE_BYTES:
            raise CampaignRunnerError("candidate provenance exceeds its byte cap")
        decoded = json.loads(payload.decode("utf-8"))
    except CampaignRunnerError:
        raise
    except Exception as exc:
        raise CampaignRunnerError(
            "candidate provenance is not canonical JSON data"
        ) from exc
    if type(decoded) is not dict:
        raise CampaignRunnerError("candidate provenance must encode one JSON object")
    if set(decoded) & _RUNNER_PROVENANCE_KEYS:
        raise CampaignRunnerError(
            "candidate provenance cannot override runner-owned fields"
        )
    return decoded


class BoundedLocalCampaignExecutor(LocalExecutor):
    """Exact production executor with bounded capture before bytes enter runtime.

    The base ``LocalExecutor`` supplies command resolution and Linux sandbox
    construction.  This override replaces unbounded ``communicate()`` capture
    with chunked, ceiling-aware pipe reads and rejects oversized files using
    metadata before ``RuntimeWorkspace`` can call ``read_bytes`` on them.
    """

    interface_version = "core.campaign-executor/1"

    @staticmethod
    def _production_system_paths() -> tuple[Path, ...]:
        """Return the sealed runtime-only read allowlist for producer code.

        ``LocalExecutor`` includes the ProofGraph source root in its default
        allowlist so validator commands can import framework modules.  A
        discovery producer must not inherit that authority: domain packages
        and framework fixtures may contain known witnesses.  The sandbox
        worker imports its own modules before installing Landlock, so the
        target process needs only the ambient runtime/tool paths after the
        restriction is active.
        """

        framework_source_root = Path(__file__).resolve().parents[1]
        raw_candidates = (
            sysconfig.get_path("stdlib"),
            sysconfig.get_config_var("LIBDIR"),
            "/etc/ld.so.cache",
            "/etc/localtime",
            "/dev/null",
            "/dev/urandom",
        )
        selected: list[Path] = []
        for raw_candidate in raw_candidates:
            if type(raw_candidate) is not str or not raw_candidate:
                continue
            candidate = Path(raw_candidate)
            if not candidate.exists():
                continue
            resolved = candidate.resolve(strict=True)
            if (
                resolved == framework_source_root
                or resolved in framework_source_root.parents
                or framework_source_root in resolved.parents
            ):
                continue
            if resolved not in selected:
                selected.append(resolved)
        return tuple(selected)

    def __init__(
        self,
        *,
        max_stdout_bytes: int,
        max_stderr_bytes: int,
        max_output_file_bytes: int,
        max_aggregate_output_bytes: int,
        max_output_entries: int = 4096,
        external_executables: Mapping[str, Path] | None = None,
    ) -> None:
        policy = CampaignExecutionPolicy(
            mode="production",
            executor_authority_digest=self.authority_digest(),
            executor_interface_version=self.interface_version,
            isolation_backend=self.isolation_backend,
            max_stdout_bytes=max_stdout_bytes,
            max_stderr_bytes=max_stderr_bytes,
            max_output_file_bytes=max_output_file_bytes,
            max_aggregate_output_bytes=max_aggregate_output_bytes,
            max_output_entries=max_output_entries,
        ).with_digest()
        self.execution_policy = policy
        # Production discovery uses the exact built-in ambient read allowlist.
        # A v2 producer may additionally bind a pathless alias to one exact
        # executable file.  Unlike LocalExecutor's general-purpose override
        # facility, this does not add the tool's installation directory (or
        # any parent) to the sandbox read roots.
        super().__init__(system_read_paths=self._production_system_paths())
        resolved_external: dict[str, Path] = {}
        external_digests: dict[str, str] = {}
        for alias, raw_path in (external_executables or {}).items():
            if type(alias) is not str or _TOKEN_RE.fullmatch(alias) is None or "/" in alias:
                raise SchemaError(f"unsafe external executable alias: {alias!r}")
            if type(raw_path) is not type(Path()) or not raw_path.is_absolute():
                raise SchemaError(
                    "external executable path must be an exact absolute Path"
                )
            if raw_path.is_symlink():
                raise SchemaError(
                    f"external executable must not be a symbolic link: {alias!r}"
                )
            try:
                resolved = raw_path.resolve(strict=True)
            except (OSError, RuntimeError, TypeError) as exc:
                raise SchemaError(
                    f"external executable does not resolve: {alias!r}"
                ) from exc
            if resolved != raw_path or not resolved.is_file() or not os.access(
                resolved, os.X_OK
            ):
                raise SchemaError(
                    f"external executable must be canonical, regular, and executable: {alias!r}"
                )
            resolved_external[alias] = resolved
            external_digests[alias] = sha256_digest(resolved.read_bytes())
        self._executable_overrides = resolved_external
        self._external_executable_digests = external_digests

    def require_sealed_configuration(self) -> None:
        if type(self) is not BoundedLocalCampaignExecutor:
            raise IsolationError("production campaign executor type was substituted")
        if set(vars(self)) != {
            "execution_policy",
            "_executable_overrides",
            "_external_executable_digests",
            "_system_read_paths",
        }:
            raise IsolationError(
                "production campaign executor has unreviewed instance state"
            )
        if (
            type(self.execution_policy) is not CampaignExecutionPolicy
            or type(self._executable_overrides) is not dict
            or type(self._external_executable_digests) is not dict
            or set(self._external_executable_digests)
            != set(self._executable_overrides)
            or type(self._system_read_paths) is not tuple
            or self._system_read_paths != self._production_system_paths()
            or any(type(path) is not type(Path()) for path in self._system_read_paths)
        ):
            raise IsolationError(
                "production campaign executor read/command authority drifted"
            )
        for alias, path in self._executable_overrides.items():
            if (
                _TOKEN_RE.fullmatch(alias) is None
                or "/" in alias
                or type(path) is not type(Path())
                or not path.is_absolute()
                or path.is_symlink()
            ):
                raise IsolationError(
                    "production external executable binding drifted"
                )
            try:
                resolved = path.resolve(strict=True)
            except (OSError, RuntimeError, TypeError) as exc:
                raise IsolationError(
                    "production external executable binding no longer resolves"
                ) from exc
            if (
                resolved != path
                or not resolved.is_file()
                or not os.access(resolved, os.X_OK)
                or sha256_digest(resolved.read_bytes())
                != self._external_executable_digests[alias]
            ):
                raise IsolationError(
                    "production external executable binding drifted"
                )
        self.execution_policy.require_valid_digest()

    def require_external_executable_bindings(
        self,
        *,
        sealed_bindings: Mapping[str, str],
        ambient_aliases: Sequence[str],
    ) -> None:
        """Require the executor map to be exactly the plan's sealed tool set."""

        self.require_sealed_configuration()
        if set(self._executable_overrides) != set(sealed_bindings):
            raise IsolationError(
                "production external executable map is missing, extra, or unused"
            )
        if set(ambient_aliases) & set(self._executable_overrides):
            raise IsolationError(
                "ambient executable alias cannot be supplied by an external binding"
            )
        for alias, expected_digest in sealed_bindings.items():
            validate_digest(expected_digest)
            resolved, observed_digest = self.resolved_executable_identity(alias)
            if (
                resolved != self._executable_overrides[alias]
                or self._external_executable_digests[alias] != expected_digest
                or observed_digest != expected_digest
            ):
                raise IsolationError(
                    "production external executable differs from its digest binding"
                )

    @staticmethod
    def _resolved_paths_overlap(first: Path, second: Path) -> bool:
        """Return whether two already-resolved paths contain one another."""

        return (
            first == second
            or first in second.parents
            or second in first.parents
        )

    def require_repository_withheld_path_separation(
        self,
        *,
        campaign_package_root: Path,
        problem_package_root: Path,
        executable: str,
        executable_digest: str,
        executable_source: str = _AMBIENT_PATH_EXECUTABLE_SOURCE,
    ) -> Path:
        """Verify the exact path premise behind repository-withheld receipts.

        The loaded, published campaign package (including its embedded problem
        package view) and the ProofGraph source/repository trees must be
        disjoint from every ambient system-read root in both containment
        directions.  The resolved command executable is the sole additional
        tool-path exception: its exact bytes are digest-bound and its path must
        still lie outside every sensitive root.

        The builder's original source directory is not retained by
        :class:`LoadedCampaignPackage`, so this check deliberately makes no
        claim about that no-longer-authoritative path.
        """

        self.require_sealed_configuration()
        if executable_source not in _EXECUTABLE_SOURCES:
            raise IsolationError("production executable source is unsupported")
        externally_bound = executable in self._executable_overrides
        if externally_bound != (
            executable_source == _SEALED_EXTERNAL_EXECUTABLE_SOURCE
        ):
            raise IsolationError(
                "production executable alias/source binding differs"
            )
        concrete_path_type = type(Path())
        framework_source_root = Path(__file__).resolve(strict=True).parents[1]
        repository_root = framework_source_root.parent
        raw_sensitive_roots = (
            ("loaded published campaign package", campaign_package_root),
            ("embedded loaded problem package", problem_package_root),
            ("ProofGraph source", framework_source_root),
            ("ProofGraph repository", repository_root),
        )
        sensitive_roots: list[tuple[str, Path]] = []
        for label, raw_root in raw_sensitive_roots:
            if type(raw_root) is not concrete_path_type:
                raise IsolationError(f"{label} root must be an exact Path")
            try:
                resolved_root = raw_root.resolve(strict=True)
            except (OSError, RuntimeError, TypeError) as exc:
                raise IsolationError(f"{label} root does not resolve") from exc
            if not resolved_root.is_dir():
                raise IsolationError(f"{label} root must be a directory")
            sensitive_roots.append((label, resolved_root))

        system_read_roots: list[Path] = []
        for raw_root in self._system_read_paths:
            try:
                resolved_root = raw_root.resolve(strict=True)
            except (OSError, RuntimeError, TypeError) as exc:
                raise IsolationError(
                    "production system-read root does not resolve"
                ) from exc
            system_read_roots.append(resolved_root)

        for label, sensitive_root in sensitive_roots:
            for system_root in system_read_roots:
                if self._resolved_paths_overlap(sensitive_root, system_root):
                    raise IsolationError(
                        f"{label} root overlaps production system-read root"
                    )

        try:
            resolved_executable, observed_digest = (
                self.resolved_executable_identity(executable)
            )
            validate_digest(observed_digest)
        except Exception as exc:
            raise IsolationError(
                "production command executable does not resolve exactly"
            ) from exc
        if observed_digest != executable_digest:
            raise IsolationError(
                "production command executable differs from its digest binding"
            )
        resolved_executable = resolved_executable.resolve(strict=True)
        for label, sensitive_root in sensitive_roots:
            if (
                resolved_executable == sensitive_root
                or sensitive_root in resolved_executable.parents
            ):
                raise IsolationError(
                    f"production command executable lies inside {label} root"
                )
        return resolved_executable

    @classmethod
    def authority_digest(cls) -> str:
        return sha256_digest(
            canonical_json_bytes(
                {
                    "schema_version": 1,
                    "authority": "proofgraph.bounded-local-campaign-executor/1",
                    "base_executor_authority_digest": LocalExecutor.authority_digest(),
                    "campaign_module_digest": sha256_digest(Path(__file__).read_bytes()),
                    "executor_interface_version": cls.interface_version,
                    "isolation_backend": cls.isolation_backend,
                    "system_read_paths": tuple(
                        str(path) for path in cls._production_system_paths()
                    ),
                }
            )
        )

    @staticmethod
    def _bounded_pipe_capture(
        process: subprocess.Popen[bytes],
        *,
        stdout_limit: int,
        stderr_limit: int,
        timeout_seconds: float | None,
    ) -> tuple[bytes, bytes, bool, bool]:
        if process.stdout is None or process.stderr is None:
            raise IsolationError("bounded executor pipes were not created")
        selector = selectors.DefaultSelector()
        streams = {
            process.stdout.fileno(): (process.stdout, bytearray(), stdout_limit),
            process.stderr.fileno(): (process.stderr, bytearray(), stderr_limit),
        }
        stdout_descriptor = process.stdout.fileno()
        stderr_descriptor = process.stderr.fileno()
        started = time.monotonic()
        timed_out = False
        exceeded = False
        killed = False

        def kill_process_group() -> None:
            nonlocal killed
            if killed:
                return
            killed = True
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

        try:
            for descriptor, (stream, _buffer, _limit) in streams.items():
                os.set_blocking(descriptor, False)
                selector.register(stream, selectors.EVENT_READ, descriptor)
            while selector.get_map():
                remaining: float | None = None
                if timeout_seconds is not None:
                    remaining = timeout_seconds - (time.monotonic() - started)
                    if remaining <= 0 and not killed:
                        timed_out = True
                        kill_process_group()
                    remaining = max(0.0, remaining)
                events = selector.select(
                    0.1 if remaining is None else min(0.1, remaining)
                )
                for key, _mask in events:
                    descriptor = key.data
                    stream, buffer, limit = streams[descriptor]
                    try:
                        chunk = os.read(descriptor, 64 * 1024)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(stream)
                        stream.close()
                        continue
                    available = max(0, limit - len(buffer))
                    buffer.extend(chunk[:available])
                    if len(chunk) > available:
                        exceeded = True
                        kill_process_group()
                if process.poll() is not None and not events:
                    # Pipes will report EOF on the next select iteration.
                    continue
        except BaseException:
            if process.poll() is None:
                kill_process_group()
            process.wait()
            raise
        finally:
            for stream, _buffer, _limit in streams.values():
                if not stream.closed:
                    stream.close()
            selector.close()
        process.wait()
        return (
            bytes(streams[stdout_descriptor][1]),
            bytes(streams[stderr_descriptor][1]),
            timed_out,
            exceeded,
        )

    @staticmethod
    def _bounded_output_paths(
        output: Path, policy: CampaignExecutionPolicy
    ) -> tuple[Path, ...]:
        candidates: list[Path] = []
        entry_count = 0
        aggregate = 0
        directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        file_flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
        if hasattr(os, "O_NOFOLLOW"):
            directory_flags |= os.O_NOFOLLOW
            file_flags |= os.O_NOFOLLOW
        root_descriptor = os.open(output, directory_flags)
        frames: list[tuple[int, Any, PurePosixPath, int]] = []
        try:
            frames.append(
                (root_descriptor, os.scandir(root_descriptor), PurePosixPath(), 0)
            )
            root_descriptor = -1
            while frames:
                descriptor, iterator, relative_root, observed_children = frames[-1]
                try:
                    entry = next(iterator)
                except StopIteration:
                    iterator.close()
                    os.close(descriptor)
                    frames.pop()
                    if relative_root.parts and observed_children == 0:
                        raise IsolationError(
                            "sandbox output contains an unreviewed empty directory"
                        )
                    continue
                frames[-1] = (
                    descriptor,
                    iterator,
                    relative_root,
                    observed_children + 1,
                )
                entry_count += 1
                if entry_count > policy.max_output_entries:
                    raise IsolationError("sandbox output exceeds entry-count cap")
                preliminary = entry.stat(follow_symlinks=False)
                relative = relative_root / entry.name
                if stat.S_ISLNK(preliminary.st_mode):
                    raise IsolationError("sandbox output contains a symbolic link")
                if stat.S_ISDIR(preliminary.st_mode):
                    if len(relative.parts) > 64:
                        raise IsolationError("sandbox output exceeds path-depth cap")
                    child_descriptor = os.open(
                        entry.name, directory_flags, dir_fd=descriptor
                    )
                    child_metadata = os.fstat(child_descriptor)
                    if (
                        child_metadata.st_dev != preliminary.st_dev
                        or child_metadata.st_ino != preliminary.st_ino
                    ):
                        os.close(child_descriptor)
                        raise IsolationError(
                            "sandbox output directory changed during capture"
                        )
                    frames.append(
                        (
                            child_descriptor,
                            os.scandir(child_descriptor),
                            relative,
                            0,
                        )
                    )
                    continue
                if not stat.S_ISREG(preliminary.st_mode):
                    raise IsolationError("sandbox output contains a special file")
                file_descriptor = os.open(entry.name, file_flags, dir_fd=descriptor)
                try:
                    metadata = os.fstat(file_descriptor)
                finally:
                    os.close(file_descriptor)
                if (
                    not stat.S_ISREG(metadata.st_mode)
                    or metadata.st_dev != preliminary.st_dev
                    or metadata.st_ino != preliminary.st_ino
                ):
                    raise IsolationError("sandbox output file changed during capture")
                if metadata.st_size > policy.max_output_file_bytes:
                    raise IsolationError("sandbox output exceeds per-file byte cap")
                aggregate += metadata.st_size
                if aggregate > policy.max_aggregate_output_bytes:
                    raise IsolationError("sandbox outputs exceed aggregate byte cap")
                candidates.append(output.joinpath(*relative.parts))
        finally:
            for descriptor, iterator, _relative, _children in reversed(frames):
                iterator.close()
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            if root_descriptor >= 0:
                os.close(root_descriptor)
        return tuple(sorted(candidates))

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        self.require_sealed_configuration()
        policy = self.execution_policy
        policy.require_valid_digest()
        if request.network_policy != "disabled":
            raise IsolationError("bounded campaign executor requires disabled network")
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
        for path in (*self._system_read_paths, Path(command[0]), working, *inputs):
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
        worker.extend(("--file-size-bytes", str(policy.max_output_file_bytes)))
        worker.extend(("--", *command))

        # Re-establish the exact-file binding at the last boundary before
        # spawn.  This deliberately does not convert the tool's parent into a
        # readable sandbox root.
        self.require_sealed_configuration()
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
        stdout, stderr, timed_out, stream_limit_exceeded = self._bounded_pipe_capture(
            process,
            stdout_limit=policy.max_stdout_bytes,
            stderr_limit=policy.max_stderr_bytes,
            timeout_seconds=request.timeout_seconds,
        )
        elapsed = time.monotonic() - started
        if timed_out:
            status = "timed_out"
        elif stream_limit_exceeded:
            status = "invalid_output"
        elif process.returncode == 125:
            status = "sandbox_failure"
        elif process.returncode == 0:
            status = "succeeded"
        elif process.returncode is not None and process.returncode < 0:
            status = "signaled"
        else:
            status = "failed"

        outputs: tuple[Path, ...] = ()
        if not stream_limit_exceeded:
            try:
                outputs = self._bounded_output_paths(output, policy)
            except (IsolationError, OSError):
                status = "invalid_output"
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


@dataclass(frozen=True, slots=True, kw_only=True)
class NodeOutputSpec(StrictModel):
    """The sole named file output produced by a narrow v1 strategy node."""

    role: str
    artifact_kind: str
    relative_path: str
    media_type: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _token("NodeOutputSpec.role", self.role)
        validate_artifact_kind(self.artifact_kind)
        _relative_path("NodeOutputSpec.relative_path", self.relative_path)
        _trimmed("NodeOutputSpec.media_type", self.media_type)


@dataclass(frozen=True, slots=True, kw_only=True)
class NodeCommandSpec(StrictModel):
    """Exact executable binding for one registered candidate strategy."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    strategy_id: str
    node_spec: NodeSpec
    executable_digest: str
    argv: tuple[str, ...]
    environment: Mapping[str, str]
    outputs: tuple[NodeOutputSpec, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.digest:
            validate_digest(self.digest)
        validate_digest(self.executable_digest)
        _token("NodeCommandSpec.strategy_id", self.strategy_id)
        if not self.argv or any(
            type(part) is not str or not part or "\x00" in part for part in self.argv
        ):
            raise SchemaValidationError(
                "NodeCommandSpec.argv must be a nonempty array of safe strings"
            )
        for key, value in self.environment.items():
            if _ENVIRONMENT_RE.fullmatch(key) is None or key in _BLOCKED_ENVIRONMENT:
                raise SchemaValidationError(
                    f"NodeCommandSpec.environment has unsafe key {key!r}"
                )
            if type(value) is not str or "\x00" in value:
                raise SchemaValidationError(
                    "NodeCommandSpec.environment values must be safe strings"
                )
        # The initial generic runner intentionally supports one root-produced
        # candidate and no artifact-fed follow-up node.
        if self.node_spec.input_types:
            raise SchemaValidationError(
                "NodeCommandSpec v1 does not support input artifact types"
            )
        if len(self.outputs) != 1:
            raise SchemaValidationError(
                "NodeCommandSpec v1 requires exactly one candidate output"
            )
        output = self.outputs[0]
        if self.node_spec.output_types != (output.artifact_kind,):
            raise SchemaValidationError(
                "NodeCommandSpec output must exactly match NodeSpec.output_types"
            )

    @property
    def node_spec_digest(self) -> str:
        return _node_spec_digest(self.node_spec)


@dataclass(frozen=True, slots=True, kw_only=True)
class DeclaredProblemInputSpec(StrictModel):
    """Reviewed declaration of one exact producer-visible problem input.

    The classification is not a claim that the bytes are witness-free.  It
    records the review decision that this exact Artifact may be exposed to the
    producer while repository/package paths remain withheld by the sandbox.
    """

    role: str
    artifact_kind: str
    artifact_digest: str
    relative_path: str
    classification: str = _DECLARED_PROBLEM_INPUT_CLASSIFICATION

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _token("DeclaredProblemInputSpec.role", self.role)
        validate_artifact_kind(self.artifact_kind)
        validate_digest(self.artifact_digest)
        _materialized_problem_input_path(
            "DeclaredProblemInputSpec.relative_path", self.relative_path
        )
        if self.classification != _DECLARED_PROBLEM_INPUT_CLASSIFICATION:
            raise SchemaValidationError(
                "DeclaredProblemInputSpec.classification must be "
                f"{_DECLARED_PROBLEM_INPUT_CLASSIFICATION!r}"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class NodeCommandSpecV2(StrictModel):
    """Input-bound producer command with explicit raw exit-code semantics."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    strategy_id: str
    node_spec: NodeSpec
    executable_alias: str
    executable_source: str
    executable_digest: str
    argv_template: tuple[str, ...]
    environment: Mapping[str, str]
    declared_problem_inputs: tuple[DeclaredProblemInputSpec, ...]
    outputs: tuple[NodeOutputSpec, ...]
    expected_exit_code: int

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.digest:
            validate_digest(self.digest)
        _token("NodeCommandSpecV2.strategy_id", self.strategy_id)
        _token("NodeCommandSpecV2.executable_alias", self.executable_alias)
        if self.executable_source not in _EXECUTABLE_SOURCES:
            raise SchemaValidationError(
                "NodeCommandSpecV2.executable_source is unsupported"
            )
        validate_digest(self.executable_digest)
        if not self.argv_template or self.argv_template[0] != self.executable_alias:
            raise SchemaValidationError(
                "NodeCommandSpecV2.argv_template must begin with executable_alias"
            )
        if any(
            type(part) is not str or not part or "\x00" in part
            for part in self.argv_template
        ):
            raise SchemaValidationError(
                "NodeCommandSpecV2.argv_template must contain safe strings"
            )
        for key, value in self.environment.items():
            if _ENVIRONMENT_RE.fullmatch(key) is None or key in _BLOCKED_ENVIRONMENT:
                raise SchemaValidationError(
                    f"NodeCommandSpecV2.environment has unsafe key {key!r}"
                )
            if type(value) is not str or "\x00" in value:
                raise SchemaValidationError(
                    "NodeCommandSpecV2.environment values must be safe strings"
                )
        if type(self.expected_exit_code) is not int or not (
            0 <= self.expected_exit_code <= 255
        ):
            raise SchemaValidationError(
                "NodeCommandSpecV2.expected_exit_code must be an integer between 0 and 255"
            )
        if not self.declared_problem_inputs:
            raise SchemaValidationError(
                "NodeCommandSpecV2 requires at least one declared problem input"
            )
        roles = tuple(item.role for item in self.declared_problem_inputs)
        if roles != tuple(sorted(roles)) or len(roles) != len(set(roles)):
            raise SchemaValidationError(
                "NodeCommandSpecV2 declared input roles must be sorted and unique"
            )
        artifact_digests = tuple(
            item.artifact_digest for item in self.declared_problem_inputs
        )
        if len(artifact_digests) != len(set(artifact_digests)):
            raise SchemaValidationError(
                "NodeCommandSpecV2 declared input Artifacts must be unique"
            )
        _require_nonoverlapping_relative_paths(
            "NodeCommandSpecV2.declared_problem_inputs",
            tuple(item.relative_path for item in self.declared_problem_inputs),
        )
        placeholders = tuple(
            _declared_input_placeholder(role) for role in roles
        )
        observed_placeholders = tuple(
            argument
            for argument in self.argv_template[1:]
            if argument.startswith("{") or argument.endswith("}")
        )
        if (
            tuple(sorted(observed_placeholders)) != tuple(sorted(placeholders))
            or len(observed_placeholders) != len(placeholders)
        ):
            raise SchemaValidationError(
                "NodeCommandSpecV2.argv_template must reference every declared input role exactly once"
            )
        expected_input_types = tuple(
            sorted({item.artifact_kind for item in self.declared_problem_inputs})
        )
        if self.node_spec.input_types != expected_input_types:
            raise SchemaValidationError(
                "NodeCommandSpecV2 inputs must exactly match NodeSpec.input_types"
            )
        if len(self.outputs) != 1:
            raise SchemaValidationError(
                "NodeCommandSpecV2 requires exactly one candidate output"
            )
        output = self.outputs[0]
        if self.node_spec.output_types != (output.artifact_kind,):
            raise SchemaValidationError(
                "NodeCommandSpecV2 output must exactly match NodeSpec.output_types"
            )

    @property
    def node_spec_digest(self) -> str:
        return _node_spec_digest(self.node_spec)

    @property
    def argv(self) -> tuple[str, ...]:
        """Resolve role placeholders to their run-stable relative paths."""

        by_placeholder = {
            _declared_input_placeholder(item.role): item.relative_path
            for item in self.declared_problem_inputs
        }
        return tuple(by_placeholder.get(part, part) for part in self.argv_template)


ProducerNodeCommand = NodeCommandSpec | NodeCommandSpecV2


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignRunPolicy(StrictModel):
    """Closed attempt, retry, wall-time, and stopping policy for runner v1."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    max_attempts: int
    max_wall_seconds: float
    max_retries_per_action: int
    stop_on_eligible_route: bool
    allowed_edge_kinds: tuple[str, ...]

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.digest:
            validate_digest(self.digest)
        _positive_int("CampaignRunPolicy.max_attempts", self.max_attempts)
        object.__setattr__(
            self,
            "max_wall_seconds",
            _positive_number(
                "CampaignRunPolicy.max_wall_seconds", self.max_wall_seconds
            ),
        )
        _nonnegative_int(
            "CampaignRunPolicy.max_retries_per_action", self.max_retries_per_action
        )
        if type(self.stop_on_eligible_route) is not bool:
            raise SchemaValidationError(
                "CampaignRunPolicy.stop_on_eligible_route must be boolean"
            )
        if (
            not self.allowed_edge_kinds
            or self.allowed_edge_kinds != tuple(sorted(set(self.allowed_edge_kinds)))
            or any(kind not in _LEAF_EDGE_KINDS for kind in self.allowed_edge_kinds)
        ):
            raise SchemaValidationError(
                "CampaignRunPolicy.allowed_edge_kinds must be a sorted nonempty "
                "subset of verified_by/refutes"
            )

    @classmethod
    def from_campaign_plan(
        cls,
        plan: CampaignPlan,
        *,
        allowed_edge_kinds: tuple[str, ...],
    ) -> "CampaignRunPolicy":
        """Derive the exact v1 limits and stop semantics from a frozen plan."""

        if type(plan) is not CampaignPlan:
            raise TypeError("plan must be an exact CampaignPlan")
        plan.require_valid_digest()
        return cls(
            max_attempts=plan.budget.max_attempts,
            max_wall_seconds=float(plan.budget.max_wall_time_seconds),
            max_retries_per_action=plan.budget.max_retries_per_action,
            stop_on_eligible_route=plan.stop_policy.stop_on_first_eligible_route,
            allowed_edge_kinds=allowed_edge_kinds,
        ).with_digest()


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignCandidateAction(StrictModel):
    """Durable scheduler input bound to one campaign plan and command."""

    IDENTITY_FIELD: ClassVar[str] = "action_digest"

    schema_version: int = SCHEMA_VERSION
    action_digest: str = ""
    campaign_plan_digest: str
    campaign_spec_digest: str
    root_claim_digest: str
    command_spec_digest: str
    node_spec_digest: str
    strategy_id: str
    expected_edge_kind: str
    root_leverage: float
    probability_of_progress: float
    checkability: float
    information_gain: float
    reuse_value: float
    diversity_bonus: float
    expected_cost: float
    correlation_penalty: float

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        for name in (
            "action_digest",
            "campaign_plan_digest",
            "campaign_spec_digest",
            "root_claim_digest",
            "command_spec_digest",
            "node_spec_digest",
        ):
            value = getattr(self, name)
            if name == "action_digest" and value == "":
                continue
            validate_digest(value)
        _token("CampaignCandidateAction.strategy_id", self.strategy_id)
        if self.expected_edge_kind not in _LEAF_EDGE_KINDS:
            raise SchemaValidationError(
                "CampaignCandidateAction.expected_edge_kind must be verified_by or refutes"
            )
        for name in (
            "root_leverage",
            "probability_of_progress",
            "checkability",
            "information_gain",
            "reuse_value",
            "diversity_bonus",
            "expected_cost",
            "correlation_penalty",
        ):
            value = _nonnegative_number(
                f"CampaignCandidateAction.{name}", getattr(self, name)
            )
            object.__setattr__(self, name, value)
        if self.probability_of_progress > 1 or self.checkability > 1:
            raise SchemaValidationError(
                "candidate progress probability and checkability must not exceed one"
            )
        if self.expected_cost <= 0:
            raise SchemaValidationError("candidate expected_cost must be positive")

    def scheduler_action(self) -> CandidateAction:
        self.require_valid_digest()
        return CandidateAction(
            action_digest=self.action_digest,
            claim_digest=self.root_claim_digest,
            node_spec_digest=self.node_spec_digest,
            strategy_id=self.strategy_id,
            root_leverage=self.root_leverage,
            probability_of_progress=self.probability_of_progress,
            checkability=self.checkability,
            information_gain=self.information_gain,
            reuse_value=self.reuse_value,
            diversity_bonus=self.diversity_bonus,
            expected_cost=self.expected_cost,
            correlation_penalty=self.correlation_penalty,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignSchedulingDecision(StrictModel):
    """Durable, replayable result of one deterministic frontier choice."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    campaign_plan_digest: str
    campaign_spec_digest: str
    run_policy_digest: str
    attempt_ordinal: int
    attempt_id: str
    candidate_action_digests: tuple[str, ...]
    selected_action_digest: str
    selection_probability: float
    scheduled_at: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        for name in (
            "digest",
            "campaign_plan_digest",
            "campaign_spec_digest",
            "run_policy_digest",
            "selected_action_digest",
        ):
            value = getattr(self, name)
            if name == "digest" and value == "":
                continue
            validate_digest(value)
        _nonnegative_int(
            "CampaignSchedulingDecision.attempt_ordinal", self.attempt_ordinal
        )
        _trimmed("CampaignSchedulingDecision.attempt_id", self.attempt_id)
        if not self.candidate_action_digests or len(
            self.candidate_action_digests
        ) != len(set(self.candidate_action_digests)):
            raise SchemaValidationError(
                "scheduling decision candidates must be nonempty and unique"
            )
        for digest in self.candidate_action_digests:
            validate_digest(digest)
        if self.selected_action_digest not in self.candidate_action_digests:
            raise SchemaValidationError(
                "selected action must occur in scheduling decision candidates"
            )
        probability = _nonnegative_number(
            "CampaignSchedulingDecision.selection_probability",
            self.selection_probability,
        )
        if probability > 1:
            raise SchemaValidationError("selection probability must not exceed one")
        object.__setattr__(self, "selection_probability", probability)
        _timestamp("CampaignSchedulingDecision.scheduled_at", self.scheduled_at)


@dataclass(frozen=True, slots=True, kw_only=True)
class AttemptOutputBinding(StrictModel):
    """Durable disposition of one attempt's declared candidate output role."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    campaign_plan_digest: str
    campaign_spec_digest: str
    attempt_id: str
    action_digest: str
    execution_receipt_digest: str
    output_role: str
    source_path: str
    artifact_kind: str
    disposition: str
    diagnostic_class: str
    bound_at: str
    quarantined_payload_digest: str | None = None
    artifact_digest: str | None = None
    edge_digest: str | None = None
    dependency_closure_digest: str | None = None
    closure_record_digest: str | None = None

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        for name in (
            "digest",
            "campaign_plan_digest",
            "campaign_spec_digest",
            "action_digest",
            "execution_receipt_digest",
            "quarantined_payload_digest",
            "artifact_digest",
            "edge_digest",
            "dependency_closure_digest",
            "closure_record_digest",
        ):
            value = getattr(self, name)
            if value is None or (name == "digest" and value == ""):
                continue
            validate_digest(value)
        _trimmed("AttemptOutputBinding.attempt_id", self.attempt_id)
        _token("AttemptOutputBinding.output_role", self.output_role)
        _relative_path("AttemptOutputBinding.source_path", self.source_path)
        validate_artifact_kind(self.artifact_kind)
        _token("AttemptOutputBinding.diagnostic_class", self.diagnostic_class)
        _timestamp("AttemptOutputBinding.bound_at", self.bound_at)
        if self.disposition not in _OUTPUT_DISPOSITIONS:
            raise SchemaValidationError(
                "AttemptOutputBinding.disposition must be imported or rejected"
            )
        if self.disposition == "imported":
            if any(
                value is None
                for value in (
                    self.quarantined_payload_digest,
                    self.artifact_digest,
                    self.edge_digest,
                    self.dependency_closure_digest,
                )
            ):
                raise SchemaValidationError(
                    "imported output binding lacks artifact/route identities"
                )
        elif any(
            value is not None
            for value in (
                self.artifact_digest,
                self.edge_digest,
                self.dependency_closure_digest,
                self.closure_record_digest,
            )
        ):
            raise SchemaValidationError(
                "rejected output binding cannot name promoted evidence"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignExecutionReceipt(StrictModel):
    """Runner-derived receipt for one exact terminal execution capture."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    campaign_plan_digest: str
    attempt_id: str
    terminal_event_digest: str
    execution_policy_digest: str
    executor_authority_digest: str
    executor_interface_version: str
    isolation_backend: str
    exit_status: str
    stdout_digest: str
    stdout_byte_length: int
    stderr_digest: str
    stderr_byte_length: int
    output_digests: tuple[str, ...]
    output_byte_lengths: tuple[int, ...]
    output_relative_paths: tuple[str, ...]
    aggregate_output_bytes: int
    cache_hit: bool
    issued_at: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        for name in (
            "digest",
            "campaign_plan_digest",
            "terminal_event_digest",
            "execution_policy_digest",
            "executor_authority_digest",
            "stdout_digest",
            "stderr_digest",
        ):
            value = getattr(self, name)
            if name == "digest" and value == "":
                continue
            validate_digest(value)
        _trimmed("CampaignExecutionReceipt.attempt_id", self.attempt_id)
        _trimmed(
            "CampaignExecutionReceipt.executor_interface_version",
            self.executor_interface_version,
        )
        _trimmed("CampaignExecutionReceipt.isolation_backend", self.isolation_backend)
        _trimmed("CampaignExecutionReceipt.exit_status", self.exit_status)
        _timestamp("CampaignExecutionReceipt.issued_at", self.issued_at)
        if type(self.cache_hit) is not bool:
            raise SchemaValidationError(
                "CampaignExecutionReceipt.cache_hit must be boolean"
            )
        for name in ("stdout_byte_length", "stderr_byte_length", "aggregate_output_bytes"):
            _nonnegative_int(f"CampaignExecutionReceipt.{name}", getattr(self, name))
        if len(self.output_digests) != len(self.output_byte_lengths):
            raise SchemaValidationError(
                "CampaignExecutionReceipt output digests/lengths differ"
            )
        if not self.cache_hit and len(self.output_digests) != len(
            self.output_relative_paths
        ):
            raise SchemaValidationError(
                "non-cache CampaignExecutionReceipt must bind every output path"
            )
        if self.cache_hit and self.output_relative_paths:
            raise SchemaValidationError(
                "cache CampaignExecutionReceipt cannot invent output paths"
            )
        if len(self.output_relative_paths) != len(set(self.output_relative_paths)):
            raise SchemaValidationError(
                "CampaignExecutionReceipt output paths must be unique"
            )
        if self.output_relative_paths != tuple(sorted(self.output_relative_paths)):
            raise SchemaValidationError(
                "CampaignExecutionReceipt output paths must be sorted"
            )
        for path in self.output_relative_paths:
            _relative_path("CampaignExecutionReceipt.output_relative_paths[]", path)
        for digest_value in self.output_digests:
            validate_digest(digest_value)
        for length in self.output_byte_lengths:
            _nonnegative_int("CampaignExecutionReceipt.output_byte_lengths[]", length)
        if sum(self.output_byte_lengths) != self.aggregate_output_bytes:
            raise SchemaValidationError(
                "CampaignExecutionReceipt.aggregate_output_bytes differs from outputs"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class ProducerIsolationReceipt(StrictModel):
    """Exact, deliberately limited isolation claim for one producer attempt.

    This record attests only that the built-in production executor withheld
    the loaded published campaign/problem package and the ProofGraph
    source/repository trees, and disabled network/process expansion for the
    exact command.  The original builder source directory is not retained, so
    no claim is made about it.  The digest-bound executable is an explicit tool
    exception.  Ambient language/runtime directories are reviewed executor
    dependencies, not a content-frozen capsule; the legacy filesystem-policy
    string is a policy identifier, not a content-seal assertion.  This record
    therefore cannot claim either a fully closed read universe or mathematical
    originality.
    """

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    classification: str = _REPOSITORY_WITHHELD_CLASSIFICATION
    campaign_plan_digest: str
    campaign_spec_digest: str
    command_spec_digest: str
    node_spec_digest: str
    attempt_id: str
    execution_receipt_digest: str
    execution_policy_digest: str
    executor_authority_digest: str
    tool_and_model_policy_digest: str
    input_artifact_digests: tuple[str, ...]
    network_policy: str = "disabled"
    filesystem_policy: str = _SEALED_RUNTIME_FILESYSTEM_POLICY
    repository_package_withheld: bool = True
    ambient_runtime_content_frozen: bool = False
    originality_claimed: bool = False
    issued_at: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        for name in (
            "digest",
            "campaign_plan_digest",
            "campaign_spec_digest",
            "command_spec_digest",
            "node_spec_digest",
            "execution_receipt_digest",
            "execution_policy_digest",
            "executor_authority_digest",
            "tool_and_model_policy_digest",
        ):
            value = getattr(self, name)
            if name == "digest" and value == "":
                continue
            validate_digest(value)
        _trimmed("ProducerIsolationReceipt.attempt_id", self.attempt_id)
        _timestamp("ProducerIsolationReceipt.issued_at", self.issued_at)
        for digest_value in self.input_artifact_digests:
            validate_digest(digest_value)
        if self.input_artifact_digests:
            raise SchemaValidationError(
                "ProducerIsolationReceipt requires an empty input artifact set"
            )
        if self.classification != _REPOSITORY_WITHHELD_CLASSIFICATION:
            raise SchemaValidationError(
                "ProducerIsolationReceipt.classification must be "
                f"{_REPOSITORY_WITHHELD_CLASSIFICATION!r}"
            )
        if self.network_policy != "disabled":
            raise SchemaValidationError(
                "ProducerIsolationReceipt.network_policy must be 'disabled'"
            )
        if self.filesystem_policy != _SEALED_RUNTIME_FILESYSTEM_POLICY:
            raise SchemaValidationError(
                "ProducerIsolationReceipt.filesystem_policy must name the reviewed "
                "production filesystem policy"
            )
        if self.repository_package_withheld is not True:
            raise SchemaValidationError(
                "ProducerIsolationReceipt must assert loaded-package and "
                "ProofGraph-repository withholding"
            )
        if self.ambient_runtime_content_frozen is not False:
            raise SchemaValidationError(
                "ProducerIsolationReceipt cannot claim frozen ambient runtime content"
            )
        if self.originality_claimed is not False:
            raise SchemaValidationError(
                "ProducerIsolationReceipt cannot claim mathematical originality"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class DeclaredProblemInputBinding(StrictModel):
    """Exact Artifact-envelope and payload facts materialized for one role."""

    role: str
    artifact_kind: str
    artifact_digest: str
    artifact_envelope_digest: str
    payload_digest: str
    relative_path: str
    classification: str = _DECLARED_PROBLEM_INPUT_CLASSIFICATION

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        _token("DeclaredProblemInputBinding.role", self.role)
        validate_artifact_kind(self.artifact_kind)
        for value in (
            self.artifact_digest,
            self.artifact_envelope_digest,
            self.payload_digest,
        ):
            validate_digest(value)
        _materialized_problem_input_path(
            "DeclaredProblemInputBinding.relative_path", self.relative_path
        )
        if self.classification != _DECLARED_PROBLEM_INPUT_CLASSIFICATION:
            raise SchemaValidationError(
                "DeclaredProblemInputBinding.classification must be "
                f"{_DECLARED_PROBLEM_INPUT_CLASSIFICATION!r}"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class ProducerIsolationReceiptV2(StrictModel):
    """Repository-withheld receipt for an input-bound producer attempt.

    The receipt preserves raw terminal facts even when the expected semantic
    exit does not match.  It attests the execution/isolation boundary only; it
    is neither a successful-candidate assertion nor mathematical evidence.
    """

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    classification: str = _REPOSITORY_WITHHELD_CLASSIFICATION
    campaign_plan_digest: str
    campaign_spec_digest: str
    command_spec_digest: str
    node_spec_digest: str
    attempt_id: str
    execution_receipt_digest: str
    execution_policy_digest: str
    executor_authority_digest: str
    tool_and_model_policy_digest: str
    input_artifact_digests: tuple[str, ...]
    declared_problem_inputs: tuple[DeclaredProblemInputBinding, ...]
    executable_source: str
    executable_alias: str
    executable_digest: str
    resolved_executable_path: str
    raw_exit_status: str
    raw_exit_code: int | None = None
    expected_exit_code: int
    timed_out: bool
    network_policy: str = "disabled"
    filesystem_policy: str = _SEALED_RUNTIME_FILESYSTEM_POLICY
    repository_package_withheld: bool = True
    ambient_runtime_content_frozen: bool = False
    originality_claimed: bool = False
    issued_at: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        for name in (
            "digest",
            "campaign_plan_digest",
            "campaign_spec_digest",
            "command_spec_digest",
            "node_spec_digest",
            "execution_receipt_digest",
            "execution_policy_digest",
            "executor_authority_digest",
            "tool_and_model_policy_digest",
            "executable_digest",
        ):
            value = getattr(self, name)
            if name == "digest" and value == "":
                continue
            validate_digest(value)
        _trimmed("ProducerIsolationReceiptV2.attempt_id", self.attempt_id)
        _timestamp("ProducerIsolationReceiptV2.issued_at", self.issued_at)
        if self.classification != _REPOSITORY_WITHHELD_CLASSIFICATION:
            raise SchemaValidationError(
                "ProducerIsolationReceiptV2.classification must be "
                f"{_REPOSITORY_WITHHELD_CLASSIFICATION!r}"
            )
        roles = tuple(item.role for item in self.declared_problem_inputs)
        if roles != tuple(sorted(roles)) or len(roles) != len(set(roles)):
            raise SchemaValidationError(
                "ProducerIsolationReceiptV2 input roles must be sorted and unique"
            )
        _require_nonoverlapping_relative_paths(
            "ProducerIsolationReceiptV2.declared_problem_inputs",
            tuple(item.relative_path for item in self.declared_problem_inputs),
        )
        if self.input_artifact_digests != tuple(
            item.artifact_digest for item in self.declared_problem_inputs
        ):
            raise SchemaValidationError(
                "ProducerIsolationReceiptV2 input digest array differs from its bindings"
            )
        if not self.input_artifact_digests:
            raise SchemaValidationError(
                "ProducerIsolationReceiptV2 requires declared problem inputs"
            )
        if self.executable_source not in _EXECUTABLE_SOURCES:
            raise SchemaValidationError(
                "ProducerIsolationReceiptV2.executable_source is unsupported"
            )
        _token(
            "ProducerIsolationReceiptV2.executable_alias", self.executable_alias
        )
        _absolute_path(
            "ProducerIsolationReceiptV2.resolved_executable_path",
            self.resolved_executable_path,
        )
        _trimmed("ProducerIsolationReceiptV2.raw_exit_status", self.raw_exit_status)
        if self.raw_exit_status not in _PRODUCER_RAW_EXIT_STATUSES:
            raise SchemaValidationError(
                "ProducerIsolationReceiptV2.raw_exit_status is unsupported"
            )
        if self.raw_exit_code is not None and type(self.raw_exit_code) is not int:
            raise SchemaValidationError(
                "ProducerIsolationReceiptV2.raw_exit_code must be an integer or omitted"
            )
        if type(self.expected_exit_code) is not int or not (
            0 <= self.expected_exit_code <= 255
        ):
            raise SchemaValidationError(
                "ProducerIsolationReceiptV2.expected_exit_code must be an integer between 0 and 255"
            )
        if type(self.timed_out) is not bool:
            raise SchemaValidationError(
                "ProducerIsolationReceiptV2.timed_out must be boolean"
            )
        if self.timed_out != (self.raw_exit_status == "timed_out"):
            raise SchemaValidationError(
                "ProducerIsolationReceiptV2 timeout flag/status differ"
            )
        if self.raw_exit_status == "executor_crashed":
            if self.raw_exit_code is not None:
                raise SchemaValidationError(
                    "executor_crashed receipt cannot carry a raw exit code"
                )
        elif self.raw_exit_code is None:
            raise SchemaValidationError(
                "process terminal receipt must carry its raw exit code"
            )
        elif self.raw_exit_status == "succeeded" and self.raw_exit_code != 0:
            raise SchemaValidationError(
                "succeeded receipt must carry raw exit code zero"
            )
        elif self.raw_exit_status == "failed" and not (
            self.raw_exit_code > 0 and self.raw_exit_code != 125
        ):
            raise SchemaValidationError(
                "failed receipt must carry an ordinary positive raw exit code"
            )
        elif self.raw_exit_status == "sandbox_failure" and self.raw_exit_code != 125:
            raise SchemaValidationError(
                "sandbox_failure receipt must carry raw exit code 125"
            )
        elif self.raw_exit_status in {"signaled", "timed_out"} and not (
            self.raw_exit_code < 0
        ):
            raise SchemaValidationError(
                "signaled/timed_out receipt must carry a negative raw exit code"
            )
        if self.network_policy != "disabled":
            raise SchemaValidationError(
                "ProducerIsolationReceiptV2.network_policy must be 'disabled'"
            )
        if self.filesystem_policy != _SEALED_RUNTIME_FILESYSTEM_POLICY:
            raise SchemaValidationError(
                "ProducerIsolationReceiptV2.filesystem_policy is unsupported"
            )
        if self.repository_package_withheld is not True:
            raise SchemaValidationError(
                "ProducerIsolationReceiptV2 must assert repository/package withholding"
            )
        if self.ambient_runtime_content_frozen is not False:
            raise SchemaValidationError(
                "ProducerIsolationReceiptV2 cannot claim frozen ambient runtime content"
            )
        if self.originality_claimed is not False:
            raise SchemaValidationError(
                "ProducerIsolationReceiptV2 cannot claim mathematical originality"
            )


_RUNNER_RECORD_TYPES: Mapping[str, type[StrictModel]] = {
    NODE_COMMAND_SPEC_KIND: NodeCommandSpec,
    NODE_COMMAND_SPEC_V2_KIND: NodeCommandSpecV2,
    CAMPAIGN_RUN_POLICY_KIND: CampaignRunPolicy,
    CAMPAIGN_CANDIDATE_ACTION_KIND: CampaignCandidateAction,
    CAMPAIGN_SCHEDULING_DECISION_KIND: CampaignSchedulingDecision,
    ATTEMPT_OUTPUT_BINDING_KIND: AttemptOutputBinding,
    CAMPAIGN_EXECUTION_RECEIPT_KIND: CampaignExecutionReceipt,
    PRODUCER_ISOLATION_RECEIPT_KIND: ProducerIsolationReceipt,
    PRODUCER_ISOLATION_RECEIPT_V2_KIND: ProducerIsolationReceiptV2,
}


def persist_campaign_record(
    workspace: RuntimeWorkspace, record: StrictModel
) -> str:
    """Persist one runner-owned record without widening runtime's closed registry."""

    exact_types = {record_type: kind for kind, record_type in _RUNNER_RECORD_TYPES.items()}
    try:
        kind = exact_types[type(record)]
    except KeyError as exc:
        raise TypeError("record is not a runner-owned durable schema") from exc
    record.require_valid_digest()
    payload = canonical_json_bytes(record.to_dict())
    reparsed = type(record).from_dict(json.loads(payload.decode("utf-8")))
    if reparsed != record:
        raise CampaignRunnerError("runner record failed canonical round trip")
    envelope_digest = workspace.storage.put_bytes(payload)
    persisted = workspace.ledger.append_record(
        kind,
        payload,
        identity_field=cast(str, type(record).IDENTITY_FIELD),
        expected_id=cast(str, getattr(record, type(record).IDENTITY_FIELD)),
    )
    if persisted.envelope_digest != envelope_digest:
        raise CampaignRunnerError("runner record envelope identity mismatch")
    return persisted.content_id


def campaign_records(
    workspace: RuntimeWorkspace, record_type: type[StrictModel]
) -> tuple[Any, ...]:
    """Strictly parse all records of one runner-owned schema."""

    try:
        kind = {value: key for key, value in _RUNNER_RECORD_TYPES.items()}[record_type]
    except KeyError as exc:
        raise TypeError("record_type is not a runner-owned durable schema") from exc
    parsed: list[StrictModel] = []
    for indexed in workspace.ledger.records(kind=kind):
        try:
            decoded = json.loads(indexed.canonical_bytes.decode("utf-8"))
            if canonical_json_bytes(decoded) != indexed.canonical_bytes:
                raise ValueError("record is not canonical")
            record = record_type.from_dict(decoded)
            record.require_valid_digest()
        except Exception as exc:
            raise CampaignRunnerError(
                f"invalid durable {kind} record {indexed.content_id}"
            ) from exc
        if getattr(record, record_type.IDENTITY_FIELD) != indexed.content_id:
            raise CampaignRunnerError(f"durable {kind} identity differs from ledger")
        parsed.append(record)
    return tuple(parsed)


@dataclass(frozen=True, slots=True)
class PreparedCampaign:
    campaign_plan_digest: str
    loaded_package: LoadedCampaignPackage
    campaign: CampaignSpec
    activation: CampaignActivationRecord
    root_claim: Claim
    run_policy: CampaignRunPolicy
    command_specs: tuple[ProducerNodeCommand, ...]
    actions: tuple[CampaignCandidateAction, ...]


@dataclass(frozen=True, slots=True)
class CampaignTelemetryRequest:
    prepared: PreparedCampaign
    action: CampaignCandidateAction
    decision: CampaignSchedulingDecision
    attempts_used_before: int
    attempts_remaining_after: int


@dataclass(frozen=True, slots=True)
class LeafRouteRequest:
    """Exact imported leaf route passed to authoritative domain validation."""

    prepared: PreparedCampaign
    action: CampaignCandidateAction
    decision: CampaignSchedulingDecision
    command_spec: ProducerNodeCommand
    imported_candidate: CandidateImportResult
    decoded_payload: object
    edge: EvidenceEdge
    dependency_closure: DependencyClosure
    requested_status: ClaimStatus


@dataclass(frozen=True, slots=True)
class CandidateProvenanceRequest:
    """Non-authoritative context for deterministic candidate metadata."""

    prepared: PreparedCampaign
    action: CampaignCandidateAction
    decision: CampaignSchedulingDecision
    command_spec: ProducerNodeCommand
    payload_digest: str
    payload: bytes
    decoded_payload: object

    def __post_init__(self) -> None:
        if type(self.prepared) is not PreparedCampaign:
            raise TypeError("prepared must be an exact PreparedCampaign")
        if type(self.action) is not CampaignCandidateAction:
            raise TypeError("action must be an exact CampaignCandidateAction")
        if type(self.decision) is not CampaignSchedulingDecision:
            raise TypeError("decision must be an exact CampaignSchedulingDecision")
        if type(self.command_spec) not in {NodeCommandSpec, NodeCommandSpecV2}:
            raise TypeError("command_spec must be an exact producer command spec")
        validate_digest(self.payload_digest)
        if type(self.payload) is not bytes:
            raise TypeError("payload must be exact bytes")
        if sha256_digest(self.payload) != self.payload_digest:
            raise CampaignRunnerError(
                "candidate provenance request payload digest differs"
            )


class CandidateProvenanceFactory(Protocol):
    def __call__(
        self, request: CandidateProvenanceRequest
    ) -> Mapping[str, Any]: ...


class TelemetryFactory(Protocol):
    def __call__(self, request: CampaignTelemetryRequest) -> TelemetryContext: ...


@dataclass(frozen=True, slots=True)
class LeafRouteEvaluation:
    """Authoritative repository snapshot and the closure it deems eligible."""

    closure: ClosureRecord
    repository: ClosureRepository


class LeafRouteEvaluator(Protocol):
    def __call__(self, request: LeafRouteRequest) -> LeafRouteEvaluation | None: ...


@dataclass(frozen=True, slots=True)
class CampaignRunResult:
    status: ClaimStatus
    stop_reason: str
    attempt_ids: tuple[str, ...]
    output_bindings: tuple[AttemptOutputBinding, ...]
    closure: ClosureRecord | None


@dataclass(frozen=True, slots=True)
class _AttemptCompletion:
    attempt_id: str
    status: str
    raw_exit_status: str
    raw_exit_code: int | None
    timed_out: bool
    terminal_event: AttemptEvent
    output_digests: tuple[str, ...]
    output_paths: tuple[Path, ...]
    cache_hit: bool
    stdout_digest: str
    stderr_digest: str
    stdout_byte_length: int
    stderr_byte_length: int
    output_byte_lengths: tuple[int, ...]
    output_relative_paths: tuple[str, ...]
    isolation_backend: str


class CampaignRunner:
    """Deterministically execute a frozen one-root campaign frontier."""

    interface_version = "core.campaign-runner/1"

    def __init__(
        self,
        workspace: RuntimeWorkspace,
        *,
        executor: Executor,
        domain_registry: DomainPackRegistry,
        profile_registry: ProblemProfileRegistry,
        telemetry_factory: TelemetryFactory,
        candidate_provenance_factory: CandidateProvenanceFactory | None = None,
        leaf_route_evaluator: LeafRouteEvaluator | None = None,
        timestamp_factory: Callable[[], str] | None = None,
        allow_unverified_test_executor: bool = False,
    ) -> None:
        if type(workspace) is not RuntimeWorkspace:
            raise TypeError("workspace must be an exact RuntimeWorkspace")
        if not isinstance(executor, Executor):
            raise TypeError("executor must implement the Executor protocol")
        if type(domain_registry) is not DomainPackRegistry:
            raise TypeError("domain_registry must be an exact DomainPackRegistry")
        if type(profile_registry) is not ProblemProfileRegistry:
            raise TypeError("profile_registry must be an exact ProblemProfileRegistry")
        if not profile_registry.frozen:
            raise CampaignRunnerError("profile_registry must be frozen")
        if not callable(telemetry_factory):
            raise TypeError("telemetry_factory must be callable")
        if candidate_provenance_factory is not None and not callable(
            candidate_provenance_factory
        ):
            raise TypeError("candidate_provenance_factory must be callable")
        if leaf_route_evaluator is not None and not callable(leaf_route_evaluator):
            raise TypeError("leaf_route_evaluator must be callable")
        if type(allow_unverified_test_executor) is not bool:
            raise TypeError("allow_unverified_test_executor must be boolean")
        self.workspace = workspace
        self.executor = executor
        self.domain_registry = domain_registry
        self.profile_registry = profile_registry
        self.telemetry_factory = telemetry_factory
        self.candidate_provenance_factory = candidate_provenance_factory
        self.leaf_route_evaluator = leaf_route_evaluator
        self._timestamp_factory = timestamp_factory
        self._allow_unverified_test_executor = allow_unverified_test_executor

    def prepare(
        self,
        *,
        loaded_package: LoadedCampaignPackage,
        campaign_activation_digest: str,
        root_claim_digest: str,
        run_policy: CampaignRunPolicy,
        command_specs: Sequence[ProducerNodeCommand],
        actions: Sequence[CampaignCandidateAction],
    ) -> PreparedCampaign:
        """Reverify activation/plan bindings and persist the frozen frontier."""

        loaded = self._require_loaded_package(loaded_package)
        self._require_executor_authority(loaded)
        plan_digest = loaded.campaign_plan.digest
        activation = cast(
            CampaignActivationRecord,
            self.workspace.load_typed_record(
                campaign_activation_digest,
                expected_type=CampaignActivationRecord,
            ),
        )
        campaign = cast(
            CampaignSpec,
            self.workspace.load_typed_record(
                activation.campaign_spec_digest, expected_type=CampaignSpec
            ),
        )
        manifest = cast(
            ProblemManifest,
            self.workspace.load_typed_record(
                activation.problem_manifest_digest,
                expected_type=ProblemManifest,
            ),
        )
        root = cast(
            Claim,
            self.workspace.load_typed_record(root_claim_digest, expected_type=Claim),
        )
        if campaign.root_claim.get("claim_digest") != root.claim_digest:
            raise CampaignRunnerError(
                "root claim differs from the activated CampaignSpec"
            )
        if campaign.problem_version != root.problem_version:
            raise CampaignRunnerError("root claim belongs to another problem version")
        if type(run_policy) is not CampaignRunPolicy:
            raise TypeError("run_policy must be an exact CampaignRunPolicy")
        run_policy.require_valid_digest()
        campaign_attempt_budget = campaign.budget.get("attempts")
        if (
            type(campaign_attempt_budget) is not int
            or campaign_attempt_budget <= 0
            or run_policy.max_attempts > campaign_attempt_budget
        ):
            raise CampaignRunnerError(
                "run policy exceeds or cannot resolve CampaignSpec attempt budget"
            )

        commands = tuple(command_specs)
        frontier = tuple(actions)
        if not commands or any(
            type(item) not in {NodeCommandSpec, NodeCommandSpecV2}
            for item in commands
        ):
            raise CampaignRunnerError(
                "command_specs must be a nonempty sequence of exact producer command specs"
            )
        if not frontier or any(
            type(item) is not CampaignCandidateAction for item in frontier
        ):
            raise CampaignRunnerError(
                "actions must be a nonempty sequence of exact CampaignCandidateAction values"
            )
        if tuple(item.strategy_id for item in commands) != tuple(
            sorted(item.strategy_id for item in commands)
        ):
            raise CampaignRunnerError("command specs must be sorted by strategy_id")
        if len({item.strategy_id for item in commands}) != len(commands):
            raise CampaignRunnerError("command specs contain duplicate strategies")
        if loaded.profile.execution_policy.mode == "production":
            executor = cast(BoundedLocalCampaignExecutor, self.executor)
            sealed_bindings: dict[str, str] = {}
            ambient_aliases: list[str] = []
            for command in commands:
                if type(command) is NodeCommandSpecV2:
                    if (
                        command.executable_source
                        == _SEALED_EXTERNAL_EXECUTABLE_SOURCE
                    ):
                        prior = sealed_bindings.setdefault(
                            command.executable_alias, command.executable_digest
                        )
                        if prior != command.executable_digest:
                            raise CampaignRunnerError(
                                "sealed executable alias has conflicting digests"
                            )
                    else:
                        ambient_aliases.append(command.executable_alias)
                else:
                    ambient_aliases.append(command.argv[0])
            try:
                executor.require_external_executable_bindings(
                    sealed_bindings=sealed_bindings,
                    ambient_aliases=tuple(ambient_aliases),
                )
            except Exception as exc:
                raise CampaignRunnerError(
                    "production external executable bindings differ from the plan"
                ) from exc
        if tuple(item.action_digest for item in frontier) != tuple(
            sorted(item.action_digest for item in frontier)
        ):
            raise CampaignRunnerError("candidate actions must be sorted by digest")
        if len({item.action_digest for item in frontier}) != len(frontier):
            raise CampaignRunnerError("candidate action identities collide")

        self._validate_plan_bindings(
            loaded,
            campaign=campaign,
            activation=activation,
            manifest=manifest,
            root=root,
            run_policy=run_policy,
            strategy_ids=tuple(item.strategy_id for item in commands),
        )

        command_by_digest = {item.digest: item for item in commands}
        action_by_strategy: dict[str, CampaignCandidateAction] = {}
        for action in frontier:
            if action.strategy_id in action_by_strategy:
                raise CampaignRunnerError(
                    "runner v1 requires exactly one action per reviewed strategy"
                )
            action_by_strategy[action.strategy_id] = action
        if set(action_by_strategy) != {item.strategy_id for item in commands}:
            raise CampaignRunnerError(
                "runner v1 requires exactly one action per reviewed strategy"
            )
        expected_command_bindings = tuple(
            (
                item.strategy_id,
                item.digest,
                action_by_strategy[item.strategy_id].expected_edge_kind,
            )
            for item in commands
        )
        observed_command_bindings = tuple(
            (
                item.strategy_id,
                item.command_spec_digest,
                item.expected_edge_kind,
            )
            for item in loaded.profile.strategy_command_bindings
        )
        if observed_command_bindings != expected_command_bindings:
            raise CampaignRunnerError(
                "command specs differ from the reviewed problem profile bindings"
            )
        reviewed_edge_kinds = tuple(
            sorted({item.expected_edge_kind for item in loaded.profile.strategy_command_bindings})
        )
        if run_policy.allowed_edge_kinds != reviewed_edge_kinds:
            raise CampaignRunnerError(
                "CampaignRunPolicy edge kinds differ from reviewed strategy bindings"
            )
        domain_registration = self.domain_registry.pack(
            loaded.profile.domain_pack_and_version
        )
        if (
            domain_registration.registration_digest
            != loaded.profile.domain_pack_registration_digest
        ):
            raise CampaignRunnerError(
                "trusted domain registration differs from the reviewed profile"
            )
        for command in commands:
            command.require_valid_digest()
            self._declared_problem_input_bindings(command, root=root)
            if (
                command.node_spec.domain_pack_and_version
                != root.logical_scope.domain_pack_and_version
            ):
                raise CampaignRunnerError("command node uses a different domain pack")
            if command.node_spec.network_policy != {"mode": "disabled"}:
                raise CampaignRunnerError(
                    "command node network policy must be exactly disabled"
                )
            limits = command.node_spec.resource_limits
            if set(limits) != {"wall_seconds", "memory_bytes", "process_limit"}:
                raise CampaignRunnerError(
                    "command node resource limits must use the exact bounded schema"
                )
            wall = limits["wall_seconds"]
            memory = limits["memory_bytes"]
            processes = limits["process_limit"]
            if (
                isinstance(wall, bool)
                or not isinstance(wall, (int, float))
                or not math.isfinite(float(wall))
                or float(wall) <= 0
                or float(wall) > run_policy.max_wall_seconds
                or type(memory) is not int
                or not 1 <= memory <= 1 << 40
                or type(processes) is not int
                or processes != 1
            ):
                raise CampaignRunnerError(
                    "command node resource limits exceed the campaign safety bounds"
                )
            retry_attempts = command.node_spec.retry_policy.get("max_attempts")
            if (
                set(command.node_spec.retry_policy) != {"max_attempts"}
                or type(retry_attempts) is not int
                or retry_attempts != run_policy.max_retries_per_action + 1
            ):
                raise CampaignRunnerError(
                    "NodeSpec retry policy differs from CampaignRunPolicy"
                )
            output = command.outputs[0]
            if output.artifact_kind not in loaded.profile.accepted_artifact_kinds:
                raise CampaignRunnerError(
                    "command output kind is absent from the problem profile"
                )
            if not set(command.node_spec.required_validation_capabilities) <= set(
                loaded.profile.required_validation_capabilities
            ):
                raise CampaignRunnerError(
                    "command validator capabilities exceed the problem profile"
                )
            self.domain_registry.artifact_kind(
                command.node_spec.domain_pack_and_version, output.artifact_kind
            )
            if loaded.profile.execution_policy.mode == "production":
                self._require_producer_path_separation(loaded, command)
            else:
                self._require_executable_identity(command)
        for action in frontier:
            action.require_valid_digest()
            if (
                action.campaign_plan_digest != plan_digest
                or action.campaign_spec_digest != campaign.digest
                or action.root_claim_digest != root.claim_digest
            ):
                raise CampaignRunnerError("candidate action campaign binding differs")
            command = command_by_digest.get(action.command_spec_digest)
            if command is None:
                raise CampaignRunnerError(
                    "candidate action names an unknown command spec"
                )
            if (
                action.strategy_id != command.strategy_id
                or action.node_spec_digest != command.node_spec_digest
            ):
                raise CampaignRunnerError(
                    "candidate action strategy/node binding differs"
                )
            if action.expected_edge_kind not in run_policy.allowed_edge_kinds:
                raise CampaignRunnerError(
                    "candidate action edge kind is forbidden by run policy"
                )

        normalized = self.domain_registry.normalize_scope(
            root.logical_scope.domain_pack_and_version,
            root.logical_scope.scope_payload,
        )
        if sha256_digest(normalized) != root.logical_scope.normalized_scope_digest:
            raise CampaignRunnerError("root claim scope is not canonically normalized")

        persist_campaign_record(self.workspace, run_policy)
        for command in commands:
            persist_campaign_record(self.workspace, command)
        for action in frontier:
            persist_campaign_record(self.workspace, action)
        return PreparedCampaign(
            campaign_plan_digest=plan_digest,
            loaded_package=loaded,
            campaign=campaign,
            activation=activation,
            root_claim=root,
            run_policy=run_policy,
            command_specs=commands,
            actions=frontier,
        )

    def run(self, prepared: PreparedCampaign) -> CampaignRunResult:
        """Run or safely continue the prepared campaign until its stop condition."""

        return self._drive(prepared)

    def resume(self, prepared: PreparedCampaign) -> CampaignRunResult:
        """Resume scheduled/running work and continue from durable decisions."""

        return self._drive(prepared)

    def _drive(self, prepared: PreparedCampaign) -> CampaignRunResult:
        self._require_prepared(prepared)
        commands = {item.digest: item for item in prepared.command_specs}
        actions = {item.action_digest: item for item in prepared.actions}
        scheduler = DeterministicScheduler(prepared.run_policy.digest)

        while True:
            decisions = self._decisions(prepared)
            bindings, eligible_closures = self._bindings(prepared, decisions)
            binding_by_attempt = {item.attempt_id: item for item in bindings}
            closure = self._eligible_closure(eligible_closures)
            if closure is not None and prepared.run_policy.stop_on_eligible_route:
                return self._result(
                    prepared,
                    decisions,
                    bindings,
                    closure=closure,
                    stop_reason="eligible_route",
                )

            unfinished = next(
                (
                    decision
                    for decision in decisions
                    if decision.attempt_id not in binding_by_attempt
                ),
                None,
            )
            if unfinished is not None:
                action = actions.get(unfinished.selected_action_digest)
                if action is None:
                    raise CampaignRunnerError(
                        "durable decision names an action outside the prepared frontier"
                    )
                command = commands[action.command_spec_digest]
                self._execute_or_process(
                    prepared, unfinished, action, command
                )
                continue

            wall_used = self._wall_seconds(decisions)
            if len(decisions) >= prepared.run_policy.max_attempts:
                return self._result(
                    prepared,
                    decisions,
                    bindings,
                    closure=closure,
                    stop_reason="attempt_budget_exhausted",
                )
            if wall_used >= prepared.run_policy.max_wall_seconds:
                return self._result(
                    prepared,
                    decisions,
                    bindings,
                    closure=closure,
                    stop_reason="wall_budget_exhausted",
                )

            counts = {
                digest: sum(
                    decision.selected_action_digest == digest for decision in decisions
                )
                for digest in actions
            }
            eligible = tuple(
                action
                for action in prepared.actions
                if counts[action.action_digest]
                <= prepared.run_policy.max_retries_per_action
            )
            if not eligible:
                return self._result(
                    prepared,
                    decisions,
                    bindings,
                    closure=closure,
                    stop_reason="frontier_exhausted",
                )
            selected = scheduler.select(
                tuple(action.scheduler_action() for action in eligible)
            )
            ordinal = len(decisions)
            action = actions[selected.selected.action_digest]
            scheduled_at = self._timestamp()
            activation_v2 = prepared.loaded_package.activation
            assert activation_v2 is not None
            if _timestamp_instant(scheduled_at) < _timestamp_instant(
                activation_v2.activated_at
            ):
                raise CampaignRunnerError(
                    "campaign scheduling timestamp predates v2 activation"
                )
            decision = CampaignSchedulingDecision(
                campaign_plan_digest=prepared.campaign_plan_digest,
                campaign_spec_digest=prepared.campaign.digest,
                run_policy_digest=prepared.run_policy.digest,
                attempt_ordinal=ordinal,
                attempt_id=self._attempt_id(prepared, ordinal, action),
                candidate_action_digests=tuple(
                    item.action_digest for item in selected.candidates
                ),
                selected_action_digest=action.action_digest,
                selection_probability=selected.selection_probability,
                scheduled_at=scheduled_at,
            ).with_digest()
            persist_campaign_record(self.workspace, decision)

    def _declared_problem_input_bindings(
        self,
        command: ProducerNodeCommand,
        *,
        root: Claim,
    ) -> tuple[DeclaredProblemInputBinding, ...]:
        """Re-derive exact materialized-input facts from the durable CAS."""

        if type(command) is NodeCommandSpec:
            return ()
        bindings: list[DeclaredProblemInputBinding] = []
        for index, declared in enumerate(command.declared_problem_inputs):
            try:
                artifact = cast(
                    Artifact,
                    self.workspace.load_typed_record(
                        declared.artifact_digest, expected_type=Artifact
                    ),
                )
                indexed = self.workspace.ledger.get_record(
                    declared.artifact_digest
                )
                if (
                    indexed.kind != "Artifact"
                    or indexed.content_id != artifact.artifact_digest
                    or sha256_digest(indexed.canonical_bytes)
                    != indexed.envelope_digest
                    or self.workspace.storage.get(indexed.envelope_digest)
                    != indexed.canonical_bytes
                    or canonical_json_bytes(artifact.to_dict())
                    != indexed.canonical_bytes
                ):
                    raise CampaignRunnerError(
                        "declared problem input Artifact envelope differs"
                    )
                payload = self.workspace.storage.get(artifact.payload_digest)
            except Exception as exc:
                if isinstance(exc, CampaignRunnerError):
                    raise
                raise CampaignRunnerError(
                    "declared problem input Artifact is missing or invalid"
                ) from exc
            if sha256_digest(payload) != artifact.payload_digest:
                raise CampaignRunnerError(
                    "declared problem input payload differs from its digest"
                )
            expected_relative_path = (
                f"../inputs/{index:04d}-{artifact.payload_digest[7:]}.bin"
            )
            if (
                artifact.kind != declared.artifact_kind
                or artifact.problem_version != root.problem_version
                or artifact.domain_pack_and_version
                != command.node_spec.domain_pack_and_version
                or artifact.logical_scope != root.logical_scope
                or declared.relative_path != expected_relative_path
            ):
                raise CampaignRunnerError(
                    "declared problem input differs from the command/problem scope"
                )
            bindings.append(
                DeclaredProblemInputBinding(
                    role=declared.role,
                    artifact_kind=artifact.kind,
                    artifact_digest=artifact.artifact_digest,
                    artifact_envelope_digest=indexed.envelope_digest,
                    payload_digest=artifact.payload_digest,
                    relative_path=expected_relative_path,
                )
            )
        return tuple(bindings)

    def _runtime_configuration(
        self,
        prepared: PreparedCampaign,
        action: CampaignCandidateAction,
        command: ProducerNodeCommand,
    ) -> Mapping[str, Any]:
        configuration: dict[str, Any] = {
            "campaign_plan_digest": prepared.campaign_plan_digest,
            "command": list(command.argv),
            "command_spec_digest": command.digest,
            "selected_action_digest": action.action_digest,
        }
        if type(command) is NodeCommandSpecV2:
            bindings = self._declared_problem_input_bindings(
                command, root=prepared.root_claim
            )
            configuration["producer_execution"] = {
                "classification": _DECLARED_PROBLEM_INPUT_CLASSIFICATION,
                "executable_alias": command.executable_alias,
                "executable_digest": command.executable_digest,
                "executable_source": command.executable_source,
                "expected_exit_code": command.expected_exit_code,
                "input_bindings": [item.to_dict() for item in bindings],
                "schema_version": SCHEMA_VERSION,
            }
        return configuration

    @staticmethod
    def _command_input_artifact_digests(
        command: ProducerNodeCommand,
    ) -> tuple[str, ...]:
        if type(command) is NodeCommandSpec:
            return ()
        return tuple(
            item.artifact_digest for item in command.declared_problem_inputs
        )

    @staticmethod
    def _semantic_exit_matches(
        command: ProducerNodeCommand,
        completion: _AttemptCompletion,
    ) -> bool:
        if type(command) is NodeCommandSpec:
            return completion.status == "succeeded"
        expected_status = (
            "succeeded" if command.expected_exit_code == 0 else "failed"
        )
        return (
            not completion.cache_hit
            and not completion.timed_out
            and completion.raw_exit_code == command.expected_exit_code
            and completion.raw_exit_status == expected_status
            and completion.status == expected_status
            and completion.terminal_event.event_type == expected_status
            and completion.terminal_event.exit_status == expected_status
        )

    def _execute_or_process(
        self,
        prepared: PreparedCampaign,
        decision: CampaignSchedulingDecision,
        action: CampaignCandidateAction,
        command: ProducerNodeCommand,
    ) -> None:
        self._require_executable_identity(command)
        try:
            indexed_attempt = self.workspace.ledger.get_attempt(decision.attempt_id)
        except KeyError:
            indexed_attempt = None
        if indexed_attempt is None:
            attempt = self.workspace.schedule_attempt(
                attempt_id=decision.attempt_id,
                campaign_id=prepared.campaign.campaign_id,
                campaign_activation_digest=prepared.activation.digest,
                node_spec=command.node_spec,
                configuration=self._runtime_configuration(
                    prepared, action, command
                ),
                environment=command.environment,
                input_artifact_digests=(
                    self._command_input_artifact_digests(command)
                ),
                scheduled_at=decision.scheduled_at,
            )
            if attempt.node_spec_digest != action.node_spec_digest:
                raise CampaignRunnerError("scheduled node identity differs from action")

        self._require_attempt_context(prepared, decision, action, command)

        state = self.workspace.derive_attempt_state(decision.attempt_id)
        run_result: AttemptRunResult | None = None
        if state.status in {"scheduled", "running"}:
            telemetry = self.telemetry_factory(
                CampaignTelemetryRequest(
                    prepared=prepared,
                    action=action,
                    decision=decision,
                    attempts_used_before=decision.attempt_ordinal,
                    attempts_remaining_after=max(
                        0,
                        prepared.run_policy.max_attempts
                        - decision.attempt_ordinal
                        - 1,
                    ),
                )
            )
            self._validate_telemetry(prepared, action, decision, telemetry)
            # Re-hash after telemetry and immediately before runtime enters the
            # executor/materialization boundary.
            self._require_executable_identity(command)
            if state.status == "scheduled":
                run_result = self.workspace.run_attempt(
                    decision.attempt_id, self.executor, telemetry
                )
            else:
                run_result = self.workspace.resume_attempt(
                    decision.attempt_id, self.executor, telemetry
                )
        existing_receipt = (
            None
            if run_result is not None
            else self._receipt_for_attempt(prepared, decision.attempt_id)
        )
        completion = self._completion(
            decision.attempt_id, run_result, existing_receipt=existing_receipt
        )
        # Completion and later replay never rely only on the pre-spawn check.
        self._require_executable_identity(command)
        receipt = self._execution_receipt(prepared, completion)
        persist_campaign_record(self.workspace, receipt)
        if prepared.loaded_package.profile.execution_policy.mode == "production":
            isolation_receipt = self._producer_isolation_receipt(
                prepared,
                decision,
                action,
                command,
                completion,
                receipt,
            )
            persist_campaign_record(self.workspace, isolation_receipt)
            self._require_producer_isolation_receipt(
                prepared,
                decision,
                action,
                command,
                completion,
                receipt,
            )
        binding = self._process_completion(
            prepared, decision, action, command, completion, receipt
        )
        persist_campaign_record(self.workspace, binding)

    def _candidate_provenance(
        self,
        *,
        prepared: PreparedCampaign,
        action: CampaignCandidateAction,
        decision: CampaignSchedulingDecision,
        command: ProducerNodeCommand,
        payload_digest: str,
        payload: bytes,
        decoded_payload: object,
    ) -> Mapping[str, Any]:
        factory = self.candidate_provenance_factory
        if factory is None:
            return {}
        context_before = tuple(
            canonical_json_bytes(item.to_dict())
            for item in (action, decision, command)
        )
        request = CandidateProvenanceRequest(
            prepared=prepared,
            action=action,
            decision=decision,
            command_spec=command,
            payload_digest=payload_digest,
            payload=payload,
            decoded_payload=decoded_payload,
        )
        try:
            raw = factory(request)
        except Exception as exc:
            raise CampaignRunnerError(
                f"candidate provenance factory failed: {type(exc).__name__}: {exc}"
            ) from exc
        canonical = _canonical_candidate_provenance(raw)
        try:
            context_after = tuple(
                canonical_json_bytes(item.to_dict())
                for item in (action, decision, command)
            )
        except Exception as exc:
            raise CampaignRunnerError(
                "candidate provenance factory corrupted its request context"
            ) from exc
        if (
            self.candidate_provenance_factory is not factory
            or context_after != context_before
        ):
            raise CampaignRunnerError(
                "candidate provenance factory or request context mutated"
            )
        # Reverify the complete loaded package, executor, profile/domain and
        # prepared frontier after exposing the read-only request to app code.
        self._require_prepared(prepared)
        return canonical

    def _process_completion(
        self,
        prepared: PreparedCampaign,
        decision: CampaignSchedulingDecision,
        action: CampaignCandidateAction,
        command: ProducerNodeCommand,
        completion: _AttemptCompletion,
        receipt: CampaignExecutionReceipt,
    ) -> AttemptOutputBinding:
        output_spec = command.outputs[0]
        common = {
            "campaign_plan_digest": prepared.campaign_plan_digest,
            "campaign_spec_digest": prepared.campaign.digest,
            "attempt_id": decision.attempt_id,
            "action_digest": action.action_digest,
            "execution_receipt_digest": receipt.digest,
            "output_role": output_spec.role,
            "source_path": output_spec.relative_path,
            "artifact_kind": output_spec.artifact_kind,
            "bound_at": completion.terminal_event.timestamp,
        }
        if not self._semantic_exit_matches(command, completion):
            if type(command) is NodeCommandSpecV2 and completion.timed_out:
                diagnostic = "timed_out"
            elif type(command) is NodeCommandSpecV2 and (
                completion.raw_exit_code != command.expected_exit_code
            ):
                diagnostic = "unexpected_exit_code"
            else:
                diagnostic = self._diagnostic_token(completion.status)
            return AttemptOutputBinding(
                **common,
                disposition="rejected",
                diagnostic_class=diagnostic,
            ).with_digest()
        if len(completion.output_digests) != 1:
            return AttemptOutputBinding(
                **common,
                disposition="rejected",
                diagnostic_class="output_count",
            ).with_digest()
        payload_digest = completion.output_digests[0]
        if completion.cache_hit:
            # Runtime cache records bind output bytes but v1 does not persist
            # the originating relative output paths.  Do not guess a role from
            # byte order or accept a cached payload without that role proof.
            return AttemptOutputBinding(
                **common,
                disposition="rejected",
                diagnostic_class="cache_output_role",
                quarantined_payload_digest=payload_digest,
            ).with_digest()
        try:
            payload = self.workspace.storage.get_quarantined(payload_digest)
        except Exception:
            return AttemptOutputBinding(
                **common,
                disposition="rejected",
                diagnostic_class="missing_quarantine",
            ).with_digest()
        if len(completion.output_relative_paths) != 1:
            return AttemptOutputBinding(
                **common,
                disposition="rejected",
                diagnostic_class="output_role",
                quarantined_payload_digest=payload_digest,
            ).with_digest()
        if completion.output_relative_paths[0] != output_spec.relative_path:
            return AttemptOutputBinding(
                **common,
                disposition="rejected",
                diagnostic_class="output_role",
                quarantined_payload_digest=payload_digest,
            ).with_digest()
        try:
            decoded = self.domain_registry.decode_artifact(
                command.node_spec.domain_pack_and_version,
                output_spec.artifact_kind,
                payload,
            )
        except DomainRegistryError:
            return AttemptOutputBinding(
                **common,
                disposition="rejected",
                diagnostic_class="artifact_schema",
                quarantined_payload_digest=payload_digest,
            ).with_digest()

        candidate_provenance = self._candidate_provenance(
            prepared=prepared,
            action=action,
            decision=decision,
            command=command,
            payload_digest=payload_digest,
            payload=payload,
            decoded_payload=decoded,
        )
        # The hook receives an untrusted decoded convenience value.  Decode
        # again from immutable quarantine bytes so hook-side mutation cannot
        # alter the object passed to mathematical validation.
        try:
            decoded = self.domain_registry.decode_artifact(
                command.node_spec.domain_pack_and_version,
                output_spec.artifact_kind,
                payload,
            )
        except DomainRegistryError as exc:
            raise CampaignRunnerError(
                "candidate artifact decoder drifted during provenance derivation"
            ) from exc

        runner_provenance = {
            "campaign_plan_digest": prepared.campaign_plan_digest,
            "command_spec_digest": command.digest,
            "producer_attempt": decision.attempt_id,
            "node_spec_digest": action.node_spec_digest,
            "quarantined_payload_digest": payload_digest,
            "selected_action_digest": action.action_digest,
            "output_role": output_spec.role,
        }

        artifact = Artifact(
            payload_digest=payload_digest,
            kind=output_spec.artifact_kind,
            problem_version=prepared.campaign.problem_version,
            domain_pack_and_version=command.node_spec.domain_pack_and_version,
            logical_scope=prepared.root_claim.logical_scope,
            producer_attempt=decision.attempt_id,
            parent_artifact_digests=self._command_input_artifact_digests(
                command
            ),
            declared_trust_requirements={
                "required_validation_capabilities": list(
                    command.node_spec.required_validation_capabilities
                )
            },
            provenance={**candidate_provenance, **runner_provenance},
            media_type=output_spec.media_type,
        ).with_digest()
        state = self.workspace.derive_attempt_state(decision.attempt_id)
        if state.imported_artifact_digests and state.imported_artifact_digests != (
            artifact.artifact_digest,
        ):
            raise CampaignRunnerError(
                "candidate provenance did not rederive identically on replay"
            )
        try:
            imported = self.workspace.import_candidate(artifact, payload)
        except Exception:
            return AttemptOutputBinding(
                **common,
                disposition="rejected",
                diagnostic_class="artifact_import",
                quarantined_payload_digest=payload_digest,
            ).with_digest()

        edge = EvidenceEdge(
            kind=action.expected_edge_kind,
            parent_claim_digest=prepared.root_claim.claim_digest,
            child_claim_digests=(),
            evidence_artifact_digests=(artifact.artifact_digest,),
        ).with_digest()
        dependency = DependencyClosure(
            root_claim_digest=prepared.root_claim.claim_digest,
            claim_digests=(prepared.root_claim.claim_digest,),
            edge_digests=(edge.edge_digest,),
            artifact_digests=tuple(
                sorted(
                    {
                        prepared.root_claim.statement_artifact_digest,
                        artifact.artifact_digest,
                        *self._command_input_artifact_digests(command),
                    }
                )
            ),
            child_closure_digests=(),
        ).with_digest()
        self.workspace.persist_typed_record(edge)
        self.workspace.persist_typed_record(dependency)

        requested_status = (
            ClaimStatus.PROVED
            if action.expected_edge_kind == EvidenceEdgeKind.VERIFIED_BY.value
            else ClaimStatus.DISPROVED
        )
        closure: ClosureRecord | None = None
        if self.leaf_route_evaluator is not None:
            evaluation = self.leaf_route_evaluator(
                LeafRouteRequest(
                    prepared=prepared,
                    action=action,
                    decision=decision,
                    command_spec=command,
                    imported_candidate=imported,
                    decoded_payload=decoded,
                    edge=edge,
                    dependency_closure=dependency,
                    requested_status=requested_status,
                )
            )
            if evaluation is not None:
                closure = self._require_closure(
                    prepared, edge, dependency, requested_status, evaluation
                )
        return AttemptOutputBinding(
            **common,
            disposition="imported",
            diagnostic_class="eligible" if closure is not None else "unresolved",
            quarantined_payload_digest=payload_digest,
            artifact_digest=artifact.artifact_digest,
            edge_digest=edge.edge_digest,
            dependency_closure_digest=dependency.digest,
            closure_record_digest=None if closure is None else closure.digest,
        ).with_digest()

    def _require_closure(
        self,
        prepared: PreparedCampaign,
        edge: EvidenceEdge,
        dependency: DependencyClosure,
        status: ClaimStatus,
        evaluation: LeafRouteEvaluation,
    ) -> ClosureRecord:
        if type(evaluation) is not LeafRouteEvaluation:
            raise CampaignRunnerError(
                "leaf route evaluator must return an exact LeafRouteEvaluation or None"
            )
        closure = evaluation.closure
        repository = evaluation.repository
        if type(closure) is not ClosureRecord or type(repository) is not ClosureRepository:
            raise CampaignRunnerError(
                "LeafRouteEvaluation requires exact closure and repository types"
            )
        closure.require_valid_digest()
        if (
            closure.claim_digest != prepared.root_claim.claim_digest
            or closure.logical_scope != prepared.root_claim.logical_scope
            or closure.acceptance_policy_digest
            != prepared.campaign.acceptance_policy_digest
            or closure.derived_status is not status
            or closure.supporting_edge_digest != edge.edge_digest
            or closure.dependency_closure_digest != dependency.digest
        ):
            raise CampaignRunnerError(
                "leaf route evaluator returned a closure for another exact route"
            )
        # The evaluator must have used the existing validation/closure machinery
        # over an exact immutable repository.  Merely persisting or returning a
        # constructed ClosureRecord cannot confer authority.
        try:
            eligible = repository.require_eligible(closure)
        except Exception as exc:
            raise CampaignRunnerError(
                f"leaf route repository rejected closure eligibility: {exc}"
            ) from exc
        if eligible != closure:
            raise CampaignRunnerError("closure repository returned another closure")
        if (
            repository.problem_manifest_digest
            != prepared.activation.problem_manifest_digest
            or repository.policy.digest
            != prepared.campaign.acceptance_policy_digest
            or repository.registry.digest
            != prepared.activation.validator_registry_digest
            or repository.claim(prepared.root_claim.claim_digest)
            != prepared.root_claim
            or repository.edge(edge.edge_digest) != edge
            or repository.dependency(dependency.digest) != dependency
        ):
            raise CampaignRunnerError(
                "eligible closure repository differs from the active exact route"
            )
        persisted = cast(
            ClosureRecord,
            self.workspace.load_typed_record(
                closure.digest, expected_type=ClosureRecord
            ),
        )
        if persisted != closure:
            raise CampaignRunnerError("durable closure differs from evaluator result")
        durable_sets = (
            (repository.claims, Claim),
            (repository.edges, EvidenceEdge),
            (repository.artifacts, Artifact),
            (repository.dependency_closures, DependencyClosure),
            (repository.validations, ValidationRecord),
            (repository.audits, AuditRecord),
            (repository.reproductions, ReproductionRecord),
            (repository.closures, ClosureRecord),
            (repository.route_subjects, ClosureRouteSubject),
        )
        for records, expected_type in durable_sets:
            for record in records:
                identity = getattr(record, cast(str, type(record).IDENTITY_FIELD))
                observed = self.workspace.load_typed_record(
                    identity, expected_type=expected_type
                )
                if observed != record:
                    raise CampaignRunnerError(
                        "closure repository contains a non-durable or drifting record"
                    )
        return closure

    def _completion(
        self,
        attempt_id: str,
        run_result: AttemptRunResult | None,
        *,
        existing_receipt: CampaignExecutionReceipt | None = None,
    ) -> _AttemptCompletion:
        if run_result is not None:
            if (
                run_result.terminal_event.output_blob_digests
                != run_result.quarantined_output_digests
                or run_result.terminal_event.diagnostic_blob_digests
                != (
                    run_result.quarantined_stdout_digest,
                    run_result.quarantined_stderr_digest,
                )
            ):
                raise CampaignRunnerError(
                    "run result capture digests differ from its terminal event"
                )
            relative_paths: list[str] = []
            if not run_result.cache_hit:
                execution_number = run_result.terminal_event.sequence_number - 1
                output_root = (
                    self.workspace.layout.runs
                    / attempt_id
                    / f"execution-{execution_number}"
                    / "output"
                ).resolve(strict=True)
                for path in run_result.execution.output_paths:
                    try:
                        relative = (
                            path.resolve(strict=True)
                            .relative_to(output_root)
                            .as_posix()
                        )
                        _relative_path("executor output relative path", relative)
                    except Exception as exc:
                        raise CampaignRunnerError(
                            "live execution output path escaped its exact output root"
                        ) from exc
                    relative_paths.append(relative)
            if tuple(relative_paths) != tuple(sorted(relative_paths)):
                raise CampaignRunnerError(
                    "live execution output paths are not canonical and sorted"
                )
            status = (
                "succeeded"
                if run_result.terminal_event.event_type == "cache_hit"
                else run_result.terminal_event.event_type
            )
            usage = run_result.terminal_event.resource_usage
            if (
                usage is None
                or usage.get("exit_code") != run_result.execution.exit_code
                or usage.get("timed_out") is not run_result.execution.timed_out
                or run_result.terminal_event.exit_status
                != run_result.execution.exit_status
            ):
                raise CampaignRunnerError(
                    "live execution raw terminal facts are inconsistent"
                )
            return _AttemptCompletion(
                attempt_id=attempt_id,
                status=status,
                raw_exit_status=run_result.execution.exit_status,
                raw_exit_code=run_result.execution.exit_code,
                timed_out=run_result.execution.timed_out,
                terminal_event=run_result.terminal_event,
                output_digests=run_result.quarantined_output_digests,
                output_paths=run_result.execution.output_paths,
                cache_hit=run_result.cache_hit,
                stdout_digest=run_result.quarantined_stdout_digest,
                stderr_digest=run_result.quarantined_stderr_digest,
                stdout_byte_length=len(run_result.execution.stdout),
                stderr_byte_length=len(run_result.execution.stderr),
                output_byte_lengths=tuple(
                    len(self.workspace.storage.get_quarantined(item))
                    for item in run_result.quarantined_output_digests
                ),
                output_relative_paths=tuple(relative_paths),
                isolation_backend=run_result.execution.isolation_backend,
            )
        if existing_receipt is None:
            raise CampaignRunnerError(
                "terminal attempt without a durable execution receipt is unrecoverable"
            )
        state = self.workspace.derive_attempt_state(attempt_id)
        if state.status in {"scheduled", "running"} or state.terminal_event_digest is None:
            raise CampaignRunnerError("attempt has no terminal completion to process")
        terminal = next(
            (
                AttemptEvent.from_dict(
                    json.loads(event.canonical_bytes.decode("utf-8"))
                )
                for event in self.workspace.ledger.events(attempt_id)
                if event.event_id == state.terminal_event_digest
            ),
            None,
        )
        if terminal is None:
            raise CampaignRunnerError("terminal attempt event is missing")
        if (
            terminal.diagnostic_blob_digests is None
            or len(terminal.diagnostic_blob_digests) != 2
        ):
            raise CampaignRunnerError(
                "terminal attempt lacks exact stdout/stderr capture identities"
            )
        usage = terminal.resource_usage
        if (
            usage is None
            or "exit_code" not in usage
            or "timed_out" not in usage
            or terminal.exit_status is None
            or (
                usage["exit_code"] is not None
                and type(usage["exit_code"]) is not int
            )
            or type(usage["timed_out"]) is not bool
        ):
            raise CampaignRunnerError(
                "terminal attempt lacks exact raw exit facts"
            )
        return _AttemptCompletion(
            attempt_id=attempt_id,
            status=state.status,
            raw_exit_status=terminal.exit_status,
            raw_exit_code=cast(int | None, usage["exit_code"]),
            timed_out=cast(bool, usage["timed_out"]),
            terminal_event=terminal,
            output_digests=terminal.output_blob_digests or (),
            output_paths=(),
            cache_hit=state.cache_hit,
            stdout_digest=terminal.diagnostic_blob_digests[0],
            stderr_digest=terminal.diagnostic_blob_digests[1],
            stdout_byte_length=len(
                self.workspace.storage.get_quarantined(
                    terminal.diagnostic_blob_digests[0]
                )
            ),
            stderr_byte_length=len(
                self.workspace.storage.get_quarantined(
                    terminal.diagnostic_blob_digests[1]
                )
            ),
            output_byte_lengths=tuple(
                len(self.workspace.storage.get_quarantined(item))
                for item in (terminal.output_blob_digests or ())
            ),
            output_relative_paths=existing_receipt.output_relative_paths,
            isolation_backend=str(
                (terminal.resource_usage or {}).get("isolation_backend", "")
            ),
        )

    def _execution_receipt(
        self,
        prepared: PreparedCampaign,
        completion: _AttemptCompletion,
    ) -> CampaignExecutionReceipt:
        policy = prepared.loaded_package.profile.execution_policy
        if (
            completion.stdout_byte_length > policy.max_stdout_bytes
            or completion.stderr_byte_length > policy.max_stderr_bytes
            or any(
                length > policy.max_output_file_bytes
                for length in completion.output_byte_lengths
            )
            or sum(completion.output_byte_lengths)
            > policy.max_aggregate_output_bytes
            or len(completion.output_byte_lengths) > policy.max_output_entries
        ):
            raise CampaignRunnerError(
                "terminal execution capture exceeds the reviewed output caps"
            )
        if not completion.stdout_digest or not completion.stderr_digest:
            raise CampaignRunnerError(
                "terminal attempt lacks exact stdout/stderr capture digests"
            )
        validate_digest(completion.stdout_digest)
        validate_digest(completion.stderr_digest)
        if policy.mode == "production":
            authority = BoundedLocalCampaignExecutor.authority_digest()
            interface = BoundedLocalCampaignExecutor.interface_version
            if completion.cache_hit:
                isolation = "proofgraph-cache/1"
            else:
                isolation = BoundedLocalCampaignExecutor.isolation_backend
                if completion.isolation_backend != isolation:
                    raise CampaignRunnerError(
                        "production completion reports another isolation backend"
                    )
        else:
            authority = policy.executor_authority_digest
            interface = policy.executor_interface_version
            isolation = completion.isolation_backend
        if authority != policy.executor_authority_digest:
            raise CampaignRunnerError(
                "terminal execution authority differs from reviewed policy"
            )
        return CampaignExecutionReceipt(
            campaign_plan_digest=prepared.campaign_plan_digest,
            attempt_id=completion.attempt_id,
            terminal_event_digest=completion.terminal_event.digest,
            execution_policy_digest=policy.digest,
            executor_authority_digest=authority,
            executor_interface_version=interface,
            isolation_backend=isolation,
            exit_status=completion.terminal_event.exit_status or completion.status,
            stdout_digest=completion.stdout_digest,
            stdout_byte_length=completion.stdout_byte_length,
            stderr_digest=completion.stderr_digest,
            stderr_byte_length=completion.stderr_byte_length,
            output_digests=completion.output_digests,
            output_byte_lengths=completion.output_byte_lengths,
            output_relative_paths=completion.output_relative_paths,
            aggregate_output_bytes=sum(completion.output_byte_lengths),
            cache_hit=completion.cache_hit,
            issued_at=completion.terminal_event.timestamp,
        ).with_digest()

    def _require_execution_receipt(
        self,
        prepared: PreparedCampaign,
        completion: _AttemptCompletion,
    ) -> CampaignExecutionReceipt:
        expected = self._execution_receipt(prepared, completion)
        matches = tuple(
            cast(CampaignExecutionReceipt, item)
            for item in campaign_records(self.workspace, CampaignExecutionReceipt)
            if item.attempt_id == completion.attempt_id
            and item.campaign_plan_digest == prepared.campaign_plan_digest
        )
        if matches != (expected,):
            raise CampaignRunnerError(
                "attempt lacks one exact durable execution receipt"
            )
        return matches[0]

    def _producer_isolation_receipt(
        self,
        prepared: PreparedCampaign,
        decision: CampaignSchedulingDecision,
        action: CampaignCandidateAction,
        command: ProducerNodeCommand,
        completion: _AttemptCompletion,
        execution_receipt: CampaignExecutionReceipt,
    ) -> ProducerIsolationReceipt | ProducerIsolationReceiptV2:
        """Derive the exact limited isolation claim for a production attempt."""

        if type(command) is NodeCommandSpecV2:
            return self._producer_isolation_receipt_v2(
                prepared,
                decision,
                action,
                command,
                completion,
                execution_receipt,
            )

        policy = prepared.loaded_package.profile.execution_policy
        if policy.mode != "production":
            raise CampaignRunnerError(
                "repository-withheld receipts require a production execution policy"
            )
        self._require_producer_path_separation(
            prepared.loaded_package, command
        )
        if completion.cache_hit or execution_receipt.cache_hit:
            raise CampaignRunnerError(
                "repository-withheld authority cannot be issued from a cache hit"
            )
        if completion.attempt_id != decision.attempt_id or (
            execution_receipt.attempt_id != decision.attempt_id
        ):
            raise CampaignRunnerError(
                "repository-withheld receipt attempt binding differs"
            )
        if (
            execution_receipt.campaign_plan_digest
            != prepared.campaign_plan_digest
            or execution_receipt.terminal_event_digest
            != completion.terminal_event.digest
            or execution_receipt.execution_policy_digest != policy.digest
            or execution_receipt.executor_authority_digest
            != BoundedLocalCampaignExecutor.authority_digest()
            or execution_receipt.executor_interface_version
            != BoundedLocalCampaignExecutor.interface_version
            or execution_receipt.isolation_backend
            != BoundedLocalCampaignExecutor.isolation_backend
        ):
            raise CampaignRunnerError(
                "repository-withheld receipt execution authority differs"
            )
        if (
            prepared.campaign.network_policy
            != _PRODUCTION_CAMPAIGN_NETWORK_POLICY
            or prepared.campaign.tool_and_model_policy
            != _PRODUCTION_TOOL_AND_MODEL_POLICY
            or command.node_spec.network_policy != {"mode": "disabled"}
            or command.node_spec.input_types
            or action.command_spec_digest != command.digest
            or action.node_spec_digest != command.node_spec_digest
        ):
            raise CampaignRunnerError(
                "repository-withheld receipt producer policy differs"
            )
        self._require_attempt_context(prepared, decision, action, command)
        return ProducerIsolationReceipt(
            campaign_plan_digest=prepared.campaign_plan_digest,
            campaign_spec_digest=prepared.campaign.digest,
            command_spec_digest=command.digest,
            node_spec_digest=command.node_spec_digest,
            attempt_id=decision.attempt_id,
            execution_receipt_digest=execution_receipt.digest,
            execution_policy_digest=policy.digest,
            executor_authority_digest=policy.executor_authority_digest,
            tool_and_model_policy_digest=sha256_digest(
                canonical_json_bytes(prepared.campaign.tool_and_model_policy)
            ),
            input_artifact_digests=(),
            issued_at=completion.terminal_event.timestamp,
        ).with_digest()

    def _producer_isolation_receipt_v2(
        self,
        prepared: PreparedCampaign,
        decision: CampaignSchedulingDecision,
        action: CampaignCandidateAction,
        command: NodeCommandSpecV2,
        completion: _AttemptCompletion,
        execution_receipt: CampaignExecutionReceipt,
        *,
        provenance_path: str | None = None,
    ) -> ProducerIsolationReceiptV2:
        """Derive V2 authority while treating the host path as provenance."""

        policy = prepared.loaded_package.profile.execution_policy
        if policy.mode != "production":
            raise CampaignRunnerError(
                "repository-withheld receipts require a production execution policy"
            )
        resolved_path = self._require_producer_path_separation(
            prepared.loaded_package, command
        )
        if completion.cache_hit or execution_receipt.cache_hit:
            raise CampaignRunnerError(
                "repository-withheld authority cannot be issued from a cache hit"
            )
        if (
            completion.attempt_id != decision.attempt_id
            or execution_receipt.attempt_id != decision.attempt_id
            or execution_receipt.campaign_plan_digest
            != prepared.campaign_plan_digest
            or execution_receipt.terminal_event_digest
            != completion.terminal_event.digest
            or execution_receipt.execution_policy_digest != policy.digest
            or execution_receipt.executor_authority_digest
            != BoundedLocalCampaignExecutor.authority_digest()
            or execution_receipt.executor_interface_version
            != BoundedLocalCampaignExecutor.interface_version
            or execution_receipt.isolation_backend
            != BoundedLocalCampaignExecutor.isolation_backend
            or execution_receipt.exit_status != completion.raw_exit_status
        ):
            raise CampaignRunnerError(
                "repository-withheld V2 execution authority/facts differ"
            )
        if (
            prepared.campaign.network_policy
            != _PRODUCTION_CAMPAIGN_NETWORK_POLICY
            or prepared.campaign.tool_and_model_policy
            != _PRODUCTION_TOOL_AND_MODEL_POLICY
            or command.node_spec.network_policy != {"mode": "disabled"}
            or action.command_spec_digest != command.digest
            or action.node_spec_digest != command.node_spec_digest
        ):
            raise CampaignRunnerError(
                "repository-withheld V2 producer policy differs"
            )
        self._require_attempt_context(prepared, decision, action, command)
        bindings = self._declared_problem_input_bindings(
            command, root=prepared.root_claim
        )
        selected_path = (
            str(resolved_path)
            if provenance_path is None
            else _absolute_path(
                "ProducerIsolationReceiptV2.resolved_executable_path",
                provenance_path,
            )
        )
        return ProducerIsolationReceiptV2(
            campaign_plan_digest=prepared.campaign_plan_digest,
            campaign_spec_digest=prepared.campaign.digest,
            command_spec_digest=command.digest,
            node_spec_digest=command.node_spec_digest,
            attempt_id=decision.attempt_id,
            execution_receipt_digest=execution_receipt.digest,
            execution_policy_digest=policy.digest,
            executor_authority_digest=policy.executor_authority_digest,
            tool_and_model_policy_digest=sha256_digest(
                canonical_json_bytes(prepared.campaign.tool_and_model_policy)
            ),
            input_artifact_digests=tuple(
                item.artifact_digest for item in bindings
            ),
            declared_problem_inputs=bindings,
            executable_source=command.executable_source,
            executable_alias=command.executable_alias,
            executable_digest=command.executable_digest,
            resolved_executable_path=selected_path,
            raw_exit_status=completion.raw_exit_status,
            raw_exit_code=completion.raw_exit_code,
            expected_exit_code=command.expected_exit_code,
            timed_out=completion.timed_out,
            issued_at=completion.terminal_event.timestamp,
        ).with_digest()

    def _require_producer_isolation_receipt(
        self,
        prepared: PreparedCampaign,
        decision: CampaignSchedulingDecision,
        action: CampaignCandidateAction,
        command: ProducerNodeCommand,
        completion: _AttemptCompletion,
        execution_receipt: CampaignExecutionReceipt,
    ) -> ProducerIsolationReceipt | ProducerIsolationReceiptV2:
        if type(command) is NodeCommandSpecV2:
            matches_v2 = tuple(
                cast(ProducerIsolationReceiptV2, item)
                for item in campaign_records(
                    self.workspace, ProducerIsolationReceiptV2
                )
                if item.attempt_id == completion.attempt_id
                and item.campaign_plan_digest == prepared.campaign_plan_digest
            )
            if len(matches_v2) != 1:
                raise CampaignRunnerError(
                    "attempt lacks one exact durable repository-withheld V2 receipt"
                )
            expected_v2 = self._producer_isolation_receipt_v2(
                prepared,
                decision,
                action,
                command,
                completion,
                execution_receipt,
                provenance_path=matches_v2[0].resolved_executable_path,
            )
            if matches_v2 != (expected_v2,):
                raise CampaignRunnerError(
                    "attempt lacks one exact durable repository-withheld V2 receipt"
                )
            return matches_v2[0]
        expected = self._producer_isolation_receipt(
            prepared,
            decision,
            action,
            command,
            completion,
            execution_receipt,
        )
        matches = tuple(
            cast(ProducerIsolationReceipt, item)
            for item in campaign_records(self.workspace, ProducerIsolationReceipt)
            if item.attempt_id == completion.attempt_id
            and item.campaign_plan_digest == prepared.campaign_plan_digest
        )
        if matches != (expected,):
            raise CampaignRunnerError(
                "attempt lacks one exact durable repository-withheld receipt"
            )
        return matches[0]

    def _receipt_for_attempt(
        self, prepared: PreparedCampaign, attempt_id: str
    ) -> CampaignExecutionReceipt:
        matches = tuple(
            cast(CampaignExecutionReceipt, item)
            for item in campaign_records(self.workspace, CampaignExecutionReceipt)
            if item.campaign_plan_digest == prepared.campaign_plan_digest
            and item.attempt_id == attempt_id
        )
        if len(matches) != 1:
            raise CampaignRunnerError(
                "terminal attempt without one durable execution receipt is unrecoverable"
            )
        return matches[0]

    def _decisions(
        self, prepared: PreparedCampaign
    ) -> tuple[CampaignSchedulingDecision, ...]:
        records = tuple(
            cast(CampaignSchedulingDecision, item)
            for item in campaign_records(
                self.workspace, CampaignSchedulingDecision
            )
            if item.campaign_plan_digest == prepared.campaign_plan_digest
        )
        ordered = tuple(sorted(records, key=lambda item: item.attempt_ordinal))
        if len(ordered) > prepared.run_policy.max_attempts:
            raise CampaignRunnerError(
                "durable scheduling decisions exceed the campaign attempt budget"
            )
        if tuple(item.attempt_ordinal for item in ordered) != tuple(range(len(ordered))):
            raise CampaignRunnerError(
                "campaign scheduling decision ordinals are not contiguous"
            )
        if len({item.attempt_id for item in ordered}) != len(ordered):
            raise CampaignRunnerError("campaign scheduling attempt IDs collide")
        activation_v2 = cast(
            CampaignActivationRecordV2, prepared.loaded_package.activation
        )
        scheduler = DeterministicScheduler(prepared.run_policy.digest)
        counts = {item.action_digest: 0 for item in prepared.actions}
        for ordinal, item in enumerate(ordered):
            eligible = tuple(
                action
                for action in prepared.actions
                if counts[action.action_digest]
                <= prepared.run_policy.max_retries_per_action
            )
            if not eligible:
                raise CampaignRunnerError(
                    "durable scheduling decision exceeds the eligible frontier"
                )
            expected = scheduler.select(
                tuple(action.scheduler_action() for action in eligible)
            )
            selected_action = next(
                action
                for action in eligible
                if action.action_digest == expected.selected.action_digest
            )
            if (
                item.campaign_spec_digest != prepared.campaign.digest
                or item.run_policy_digest != prepared.run_policy.digest
                or item.candidate_action_digests
                != tuple(action.action_digest for action in expected.candidates)
                or item.selected_action_digest != expected.selected.action_digest
                or item.selection_probability != expected.selection_probability
                or item.attempt_id
                != self._attempt_id(prepared, ordinal, selected_action)
                or _timestamp_instant(item.scheduled_at)
                < _timestamp_instant(activation_v2.activated_at)
            ):
                raise CampaignRunnerError(
                    "durable scheduling decision is not a deterministic replay"
                )
            counts[item.selected_action_digest] += 1
        return ordered

    def _bindings(
        self,
        prepared: PreparedCampaign,
        decisions: Sequence[CampaignSchedulingDecision],
    ) -> tuple[tuple[AttemptOutputBinding, ...], tuple[ClosureRecord, ...]]:
        records = tuple(
            cast(AttemptOutputBinding, item)
            for item in campaign_records(self.workspace, AttemptOutputBinding)
            if item.campaign_plan_digest == prepared.campaign_plan_digest
        )
        if len({item.attempt_id for item in records}) != len(records):
            raise CampaignRunnerError("attempt has multiple output binding records")
        decision_by_attempt = {item.attempt_id: item for item in decisions}
        action_by_digest = {
            item.action_digest: item for item in prepared.actions
        }
        command_by_digest = {item.digest: item for item in prepared.command_specs}
        isolation_records = tuple(
            cast(ProducerIsolationReceipt, item)
            for item in campaign_records(self.workspace, ProducerIsolationReceipt)
            if item.campaign_plan_digest == prepared.campaign_plan_digest
        )
        isolation_records_v2 = tuple(
            cast(ProducerIsolationReceiptV2, item)
            for item in campaign_records(
                self.workspace, ProducerIsolationReceiptV2
            )
            if item.campaign_plan_digest == prepared.campaign_plan_digest
        )
        all_isolation_records = (*isolation_records, *isolation_records_v2)
        production = (
            prepared.loaded_package.profile.execution_policy.mode == "production"
        )
        if not production and all_isolation_records:
            raise CampaignRunnerError(
                "non-production campaign cannot carry repository-withheld authority"
            )
        if len({item.attempt_id for item in all_isolation_records}) != len(
            all_isolation_records
        ):
            raise CampaignRunnerError(
                "attempt has multiple repository-withheld receipt records"
            )
        expected_tool_policy_digest = sha256_digest(
            canonical_json_bytes(prepared.campaign.tool_and_model_policy)
        )
        expected_execution_policy = (
            prepared.loaded_package.profile.execution_policy
        )
        if any(
            item.attempt_id not in decision_by_attempt
            or item.campaign_spec_digest != prepared.campaign.digest
            or item.execution_policy_digest != expected_execution_policy.digest
            or item.executor_authority_digest
            != expected_execution_policy.executor_authority_digest
            or item.tool_and_model_policy_digest != expected_tool_policy_digest
            for item in all_isolation_records
        ):
            raise CampaignRunnerError(
                "repository-withheld receipt belongs to another attempt or policy"
            )
        eligible_closures: list[ClosureRecord] = []
        for binding in records:
            decision = decision_by_attempt.get(binding.attempt_id)
            if decision is None:
                raise CampaignRunnerError(
                    "durable output binding has no exact scheduling decision"
                )
            action = action_by_digest.get(binding.action_digest)
            if (
                binding.campaign_spec_digest != prepared.campaign.digest
                or action is None
                or decision.selected_action_digest != binding.action_digest
            ):
                raise CampaignRunnerError(
                    "durable output binding decision/action differs"
                )
            command = command_by_digest[action.command_spec_digest]
            matching_isolation_types = {
                type(item)
                for item in all_isolation_records
                if item.attempt_id == binding.attempt_id
            }
            if production and matching_isolation_types != {
                ProducerIsolationReceiptV2
                if type(command) is NodeCommandSpecV2
                else ProducerIsolationReceipt
            }:
                raise CampaignRunnerError(
                    "repository-withheld receipt version differs from its command"
                )
            output = command.outputs[0]
            if (
                binding.output_role != output.role
                or binding.source_path != output.relative_path
                or binding.artifact_kind != output.artifact_kind
            ):
                raise CampaignRunnerError(
                    "durable output binding role differs from its command"
                )
            self._require_attempt_context(
                prepared, decision, action, command, require_terminal=True
            )
            state = self.workspace.derive_attempt_state(binding.attempt_id)
            if binding.disposition == "imported":
                if (
                    binding.artifact_digest is None
                    or state.imported_artifact_digests
                    != (binding.artifact_digest,)
                ):
                    raise CampaignRunnerError(
                        "imported output binding lacks an exact candidate-import event"
                    )
            receipt = self._receipt_for_attempt(prepared, binding.attempt_id)
            if receipt.digest != binding.execution_receipt_digest:
                raise CampaignRunnerError(
                    "durable output binding names another execution receipt"
                )
            completion = self._completion(
                binding.attempt_id, None, existing_receipt=receipt
            )
            if prepared.loaded_package.profile.execution_policy.mode == "production":
                self._require_producer_isolation_receipt(
                    prepared,
                    decision,
                    action,
                    command,
                    completion,
                    receipt,
                )
            expected = self._process_completion(
                prepared,
                decision,
                action,
                command,
                completion,
                self._require_execution_receipt(prepared, completion),
            )
            if expected != binding:
                raise CampaignRunnerError(
                    "durable output binding is not derived from its exact attempt"
                )
            if expected.closure_record_digest is not None:
                eligible_closures.append(
                    cast(
                        ClosureRecord,
                        self.workspace.load_typed_record(
                            expected.closure_record_digest,
                            expected_type=ClosureRecord,
                        ),
                    )
                )
        activation_v2 = cast(
            CampaignActivationRecordV2, prepared.loaded_package.activation
        )
        if any(
            _timestamp_instant(item.bound_at)
            < _timestamp_instant(activation_v2.activated_at)
            for item in records
        ):
            raise CampaignRunnerError("durable output binding predates v2 activation")
        return (
            tuple(sorted(records, key=lambda item: item.attempt_id)),
            tuple(sorted(eligible_closures, key=lambda item: item.digest)),
        )

    @staticmethod
    def _eligible_closure(
        closures: Sequence[ClosureRecord],
    ) -> ClosureRecord | None:
        """Select only closures re-established during binding reconstruction."""

        if not closures:
            return None
        statuses = {item.derived_status for item in closures}
        if len(statuses) != 1:
            raise CampaignRunnerError("campaign contains contradictory eligible closures")
        return sorted(closures, key=lambda item: item.digest)[0]

    def _require_attempt_context(
        self,
        prepared: PreparedCampaign,
        decision: CampaignSchedulingDecision,
        action: CampaignCandidateAction,
        command: ProducerNodeCommand,
        *,
        require_terminal: bool = False,
    ) -> None:
        try:
            indexed = self.workspace.ledger.get_attempt(decision.attempt_id)
            attempt = AttemptRecord.from_dict(
                json.loads(indexed.record.canonical_bytes.decode("utf-8"))
            )
            configuration = self.workspace._load_mapping_record(
                attempt.configuration_digest, "RuntimeConfiguration"
            )
            environment = self.workspace._load_mapping_record(
                attempt.environment_digest, "RuntimeEnvironment"
            )
        except Exception as exc:
            raise CampaignRunnerError(
                "durable scheduling decision lacks an exact runtime attempt"
            ) from exc
        expected_configuration = self._runtime_configuration(
            prepared, action, command
        )
        expected_node_digest = _node_spec_digest(command.node_spec)
        if (
            attempt.attempt_id != decision.attempt_id
            or attempt.campaign_id != prepared.campaign.campaign_id
            or attempt.campaign_spec_digest != prepared.campaign.digest
            or attempt.campaign_activation_digest != prepared.activation.digest
            or action.node_spec_digest != expected_node_digest
            or attempt.node_spec_digest
            != sha256_digest(canonical_json_bytes(command.node_spec.to_dict()))
            or attempt.parent_attempt_ids
            or attempt.input_artifact_digests
            != self._command_input_artifact_digests(command)
            or attempt.scheduled_at != decision.scheduled_at
            or canonical_json_bytes(configuration)
            != canonical_json_bytes(expected_configuration)
            or dict(environment) != dict(command.environment)
        ):
            raise CampaignRunnerError(
                "runtime attempt differs from its scheduling decision/command"
            )
        if require_terminal:
            state = self.workspace.derive_attempt_state(decision.attempt_id)
            if state.terminal_event_digest is None or state.status in {
                "scheduled",
                "running",
            }:
                raise CampaignRunnerError(
                    "durable output binding has no exact terminal attempt"
                )
            try:
                self.workspace._validate_attempt_events(attempt, set())
            except Exception as exc:
                raise CampaignRunnerError(
                    "durable output binding attempt stream failed integrity checks"
                ) from exc

    def _wall_seconds(
        self, decisions: Sequence[CampaignSchedulingDecision]
    ) -> float:
        total = 0.0
        for decision in decisions:
            try:
                state = self.workspace.derive_attempt_state(decision.attempt_id)
            except Exception:
                continue
            if state.terminal_event_digest is None:
                continue
            event = next(
                (
                    item
                    for item in self.workspace.ledger.events(decision.attempt_id)
                    if item.event_id == state.terminal_event_digest
                ),
                None,
            )
            if event is None:
                raise CampaignRunnerError("terminal event disappeared")
            parsed = AttemptEvent.from_dict(
                json.loads(event.canonical_bytes.decode("utf-8"))
            )
            value = (parsed.resource_usage or {}).get("wall_time_seconds", 0.0)
            total += _nonnegative_number("attempt wall_time_seconds", value)
        return total

    @staticmethod
    def _validate_telemetry(
        prepared: PreparedCampaign,
        action: CampaignCandidateAction,
        decision: CampaignSchedulingDecision,
        telemetry: TelemetryContext,
    ) -> None:
        if type(telemetry) is not TelemetryContext:
            raise CampaignRunnerError(
                "telemetry factory must return an exact TelemetryContext"
            )
        expected = {
            "problem_version": prepared.campaign.problem_version,
            "claim_digest": prepared.root_claim.claim_digest,
            "strategy_id": action.strategy_id,
            "scheduler_policy_digest": prepared.run_policy.digest,
            "candidate_action_digests": decision.candidate_action_digests,
            "selected_action_digest": action.action_digest,
            "selection_probability": decision.selection_probability,
        }
        for name, value in expected.items():
            if getattr(telemetry, name) != value:
                raise CampaignRunnerError(
                    f"telemetry factory returned inconsistent {name}"
                )

    def _require_loaded_package(
        self, loaded_package: LoadedCampaignPackage
    ) -> LoadedCampaignPackage:
        if type(loaded_package) is not LoadedCampaignPackage:
            raise CampaignRunnerError(
                "prepare requires an exact LoadedCampaignPackage"
            )
        if (
            loaded_package.semantic_valid is not True
            or loaded_package.approved is not True
            or loaded_package.approval is None
            or loaded_package.preflight is None
            or type(loaded_package.activation) is not CampaignActivationRecordV2
        ):
            raise CampaignRunnerError(
                "campaign package lacks approval, successful preflight, or v2 activation"
            )
        mode = loaded_package.profile.execution_policy.mode
        if mode == "production":
            if (
                loaded_package.execution_ready is not True
                or loaded_package.unverified_test_ready is not False
            ):
                raise CampaignRunnerError(
                    "production campaign package is not execution_ready"
                )
        elif mode == "unverified_test":
            if (
                not self._allow_unverified_test_executor
                and getattr(self.executor, "unverified_test_executor", None)
                is not True
            ) or (
                loaded_package.execution_ready is not False
                or loaded_package.unverified_test_ready is not True
            ):
                raise CampaignRunnerError(
                    "unverified test package requires the explicit test-only runner opt-in"
                )
        else:
            raise CampaignRunnerError("campaign execution policy mode is unsupported")
        try:
            fresh = loaded_package.reverify(self.profile_registry)
        except Exception as exc:
            raise CampaignRunnerError(
                f"campaign package failed exact reverification: {exc}"
            ) from exc
        if fresh != loaded_package:
            raise CampaignRunnerError("campaign package changed during reverification")
        return loaded_package

    def _require_executor_authority(
        self, loaded_package: LoadedCampaignPackage
    ) -> None:
        policy = loaded_package.profile.execution_policy
        policy.require_valid_digest()
        if loaded_package.campaign_plan.execution_policy != policy:
            raise CampaignRunnerError(
                "campaign execution policy differs from the reviewed profile"
            )
        if policy.mode == "production":
            if type(self.executor) is not BoundedLocalCampaignExecutor:
                raise CampaignRunnerError(
                    "production campaigns require exact BoundedLocalCampaignExecutor"
                )
            executor = cast(BoundedLocalCampaignExecutor, self.executor)
            try:
                executor.require_sealed_configuration()
            except Exception as exc:
                raise CampaignRunnerError(
                    "production executor instance authority drifted"
                ) from exc
            if (
                executor.execution_policy != policy
                or executor.authority_digest() != policy.executor_authority_digest
                or executor.interface_version != policy.executor_interface_version
                or executor.isolation_backend != policy.isolation_backend
            ):
                raise CampaignRunnerError(
                    "production executor identity or byte caps differ from activation"
                )
            return
        authority = getattr(self.executor, "authority_digest", None)
        if not callable(authority):
            raise CampaignRunnerError(
                "unverified test executor must expose its labeled authority digest"
            )
        try:
            observed_authority = authority()
            validate_digest(observed_authority)
        except Exception as exc:
            raise CampaignRunnerError(
                "unverified test executor authority is invalid"
            ) from exc
        if (
            observed_authority != policy.executor_authority_digest
            or getattr(self.executor, "interface_version", None)
            != policy.executor_interface_version
            or getattr(self.executor, "isolation_backend", None)
            != policy.isolation_backend
        ):
            raise CampaignRunnerError(
                "unverified test executor differs from its labeled policy"
            )

    def _require_producer_path_separation(
        self,
        loaded_package: LoadedCampaignPackage,
        command: ProducerNodeCommand,
    ) -> Path:
        """Re-establish the filesystem premise for one production command."""

        if type(self.executor) is not BoundedLocalCampaignExecutor:
            raise CampaignRunnerError(
                "repository-withheld path separation requires the exact "
                "production executor"
            )
        executor = cast(BoundedLocalCampaignExecutor, self.executor)
        try:
            return executor.require_repository_withheld_path_separation(
                campaign_package_root=loaded_package.package_root,
                problem_package_root=loaded_package.problem_package.package_root,
                executable=command.argv[0],
                executable_digest=command.executable_digest,
                executable_source=(
                    command.executable_source
                    if type(command) is NodeCommandSpecV2
                    else _AMBIENT_PATH_EXECUTABLE_SOURCE
                ),
            )
        except Exception as exc:
            raise CampaignRunnerError(
                "repository-withheld path separation failed"
            ) from exc

    def _require_executable_identity(self, command: ProducerNodeCommand) -> None:
        resolver = getattr(self.executor, "resolved_executable_identity", None)
        if not callable(resolver):
            raise CampaignRunnerError(
                "executor cannot resolve the command's exact executable identity"
            )
        try:
            executable_alias = (
                command.executable_alias
                if type(command) is NodeCommandSpecV2
                else command.argv[0]
            )
            _resolved_path, executable_digest = resolver(executable_alias)
            validate_digest(executable_digest)
        except Exception as exc:
            raise CampaignRunnerError(
                "executor could not resolve the command executable"
            ) from exc
        if executable_digest != command.executable_digest:
            raise CampaignRunnerError(
                "command executable differs from its command spec"
            )

    @staticmethod
    def _validate_plan_bindings(
        loaded: LoadedCampaignPackage,
        *,
        campaign: CampaignSpec,
        activation: CampaignActivationRecord,
        manifest: ProblemManifest,
        root: Claim,
        run_policy: CampaignRunPolicy,
        strategy_ids: tuple[str, ...],
    ) -> None:
        if type(loaded) is not LoadedCampaignPackage:
            raise CampaignRunnerError("loaded campaign package type differs")
        campaign_plan = loaded.campaign_plan
        if type(campaign_plan) is not CampaignPlan:
            raise CampaignRunnerError("loaded CampaignPlan type differs")
        activation_v2 = loaded.activation
        if type(activation_v2) is not CampaignActivationRecordV2:
            raise CampaignRunnerError("loaded v2 activation type differs")
        if (
            activation_v2.campaign_plan_digest != campaign_plan.digest
            or activation_v2.campaign_id != campaign_plan.campaign_id
            or activation_v2.problem_profile_digest != loaded.profile.digest
            or activation_v2.package_lock_root_digest
            != loaded.package_lock_root.digest
            or activation_v2.semantic_review_request_digest
            != loaded.semantic_review_request.digest
            or activation_v2.semantic_review_approval_digest
            != loaded.approval.digest
            or activation_v2.preflight_receipt_digest != loaded.preflight.digest
            or activation_v2.semantic_fingerprint
            != campaign_plan.semantic_fingerprint
            or activation_v2.problem_manifest_digest
            != activation.problem_manifest_digest
            or activation_v2.acceptance_policy_digest
            != activation.acceptance_policy_digest
            or activation_v2.validator_registry_digest
            != activation.validator_registry_digest
        ):
            raise CampaignRunnerError(
                "v2 activation differs from the legacy runtime activation bridge"
            )
        if (
            campaign_plan.profile_id != loaded.profile.profile_id
            or campaign_plan.profile_version != loaded.profile.profile_version
            or campaign_plan.problem_profile_digest != loaded.profile.digest
        ):
            raise CampaignRunnerError(
                "CampaignPlan profile binding differs from the loaded profile"
            )
        problem = loaded.problem_package
        if (
            problem.manifest != manifest
            or problem.acceptance_policy.digest
            != activation.acceptance_policy_digest
            or problem.validator_registry.digest
            != activation.validator_registry_digest
        ):
            raise CampaignRunnerError(
                "loaded package differs from legacy runtime records"
            )
        if loaded.profile.execution_policy.mode == "production":
            if campaign.network_policy != _PRODUCTION_CAMPAIGN_NETWORK_POLICY:
                raise CampaignRunnerError(
                    "production CampaignSpec.network_policy must be exactly forbidden"
                )
            if (
                campaign.tool_and_model_policy
                != _PRODUCTION_TOOL_AND_MODEL_POLICY
            ):
                raise CampaignRunnerError(
                    "production CampaignSpec.tool_and_model_policy must forbid "
                    "external models"
                )
        required = {
            "campaign_id": campaign.campaign_id,
            "version": campaign.version,
            "problem_id": manifest.id,
            "problem_version": campaign.problem_version,
            "problem_manifest_digest": activation.problem_manifest_digest,
            "semantic_fingerprint": campaign.knowledge_snapshot.get(
                "semantic_fingerprint"
            ),
            "acceptance_policy_digest": campaign.acceptance_policy_digest,
            "validator_registry_digest": activation.validator_registry_digest,
            "network_policy": "disabled",
        }
        for name, expected in required.items():
            observed = getattr(campaign_plan, name, None)
            if observed != expected:
                raise CampaignRunnerError(
                    f"CampaignPlan.{name} differs from runner input"
                )
        if getattr(campaign_plan, "root_claim", None) != campaign.root_claim:
            raise CampaignRunnerError(
                "CampaignPlan.root_claim differs from the activated CampaignSpec"
            )
        if campaign.root_claim.get("claim_digest") != root.claim_digest:
            raise CampaignRunnerError("CampaignPlan root claim identity differs")
        if getattr(campaign_plan, "strategy_ids", None) != strategy_ids:
            raise CampaignRunnerError(
                "CampaignPlan.strategy_ids differ from the command registry"
            )
        if (
            loaded.profile.domain_pack_and_version
            != root.logical_scope.domain_pack_and_version
        ):
            raise CampaignRunnerError(
                "problem profile domain pack differs from root claim scope"
            )
        if loaded.profile.root_claim_kind != root.kind:
            raise CampaignRunnerError(
                "problem profile root claim kind differs from the root claim"
            )
        if loaded.profile.route_template != "leaf-evidence-route-v1":
            raise CampaignRunnerError("problem profile route template is unsupported")
        budget = getattr(campaign_plan, "budget", None)
        budget_expected = {
            "max_attempts": run_policy.max_attempts,
            "max_wall_time_seconds": int(run_policy.max_wall_seconds),
            "max_retries_per_action": run_policy.max_retries_per_action,
        }
        if budget is None or any(
            getattr(budget, name, None) != expected
            for name, expected in budget_expected.items()
        ):
            raise CampaignRunnerError(
                "CampaignRunPolicy limits differ from CampaignPlan.budget"
            )
        if run_policy.max_wall_seconds != float(
            budget_expected["max_wall_time_seconds"]
        ):
            raise CampaignRunnerError(
                "CampaignRunPolicy wall limit is not the exact plan limit"
            )
        stop = getattr(campaign_plan, "stop_policy", None)
        if (
            stop is None
            or getattr(stop, "stop_on_first_eligible_route", None)
            is not run_policy.stop_on_eligible_route
            or getattr(stop, "budget_exhaustion_outcome", None) != "unresolved"
            or getattr(stop, "strategy_exhaustion_outcome", None) != "unresolved"
        ):
            raise CampaignRunnerError(
                "CampaignRunPolicy stopping semantics differ from CampaignPlan"
            )

    @staticmethod
    def _attempt_id(
        prepared: PreparedCampaign,
        ordinal: int,
        action: CampaignCandidateAction,
    ) -> str:
        return (
            f"campaign-{prepared.campaign.digest[7:19]}-"
            f"{ordinal:04d}-{action.action_digest[7:19]}"
        )

    def _timestamp(self) -> str:
        if self._timestamp_factory is not None:
            value = self._timestamp_factory()
        else:
            # RuntimeWorkspace owns chronology validation; sharing its source
            # ensures the decision and scheduled attempt receive one timestamp.
            value = self.workspace._timestamp()
        return _timestamp("campaign runner timestamp", value)

    @staticmethod
    def _diagnostic_token(value: str) -> str:
        normalized = re.sub(r"[^a-z0-9_.-]+", "_", value.lower()).strip("_.-")
        return normalized if _TOKEN_RE.fullmatch(normalized) else "execution_failure"

    def _require_prepared(self, prepared: PreparedCampaign) -> None:
        if type(prepared) is not PreparedCampaign:
            raise TypeError("prepared must be an exact PreparedCampaign")
        loaded = self._require_loaded_package(prepared.loaded_package)
        if prepared.campaign_plan_digest != loaded.campaign_plan.digest:
            raise CampaignRunnerError("prepared campaign plan binding differs")
        # Re-run the complete authority-facing preparation gate on every
        # run/resume.  Besides package bytes and approval state, this reparses
        # every digest-bearing command/action and checks current executable and
        # trusted domain implementation identities before any scheduling.
        refreshed = self.prepare(
            loaded_package=loaded,
            campaign_activation_digest=prepared.activation.digest,
            root_claim_digest=prepared.root_claim.claim_digest,
            run_policy=prepared.run_policy,
            command_specs=prepared.command_specs,
            actions=prepared.actions,
        )
        if refreshed != prepared:
            raise CampaignRunnerError("prepared campaign changed on reverification")

    @staticmethod
    def _result(
        prepared: PreparedCampaign,
        decisions: Sequence[CampaignSchedulingDecision],
        bindings: Sequence[AttemptOutputBinding],
        *,
        closure: ClosureRecord | None,
        stop_reason: str,
    ) -> CampaignRunResult:
        return CampaignRunResult(
            status=(
                ClaimStatus.UNRESOLVED
                if closure is None
                else closure.derived_status
            ),
            stop_reason=stop_reason,
            attempt_ids=tuple(item.attempt_id for item in decisions),
            output_bindings=tuple(bindings),
            closure=closure,
        )


__all__ = [
    "ATTEMPT_OUTPUT_BINDING_KIND",
    "CAMPAIGN_EXECUTION_RECEIPT_KIND",
    "CAMPAIGN_CANDIDATE_ACTION_KIND",
    "CAMPAIGN_RUN_POLICY_KIND",
    "CAMPAIGN_SCHEDULING_DECISION_KIND",
    "NODE_COMMAND_SPEC_KIND",
    "NODE_COMMAND_SPEC_V2_KIND",
    "PRODUCER_ISOLATION_RECEIPT_KIND",
    "PRODUCER_ISOLATION_RECEIPT_V2_KIND",
    "AttemptOutputBinding",
    "BoundedLocalCampaignExecutor",
    "CandidateProvenanceFactory",
    "CandidateProvenanceRequest",
    "CampaignCandidateAction",
    "CampaignExecutionReceipt",
    "CampaignRunPolicy",
    "CampaignRunResult",
    "CampaignRunner",
    "CampaignRunnerError",
    "CampaignSchedulingDecision",
    "CampaignTelemetryRequest",
    "DeclaredProblemInputBinding",
    "DeclaredProblemInputSpec",
    "LeafRouteRequest",
    "LeafRouteEvaluation",
    "NodeCommandSpec",
    "NodeCommandSpecV2",
    "NodeOutputSpec",
    "PreparedCampaign",
    "ProducerIsolationReceipt",
    "ProducerIsolationReceiptV2",
    "ProducerNodeCommand",
    "campaign_records",
    "persist_campaign_record",
]
