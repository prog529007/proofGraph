"""Bounded, authority-inert native Linux runtime-trace evidence.

This module turns one or more complete ``strace -ff`` output streams into a
canonical record bound to an exact :class:`NativeLinuxVerifierCandidateV2`.
It retains successful, failed, and successfully opened but unresolved paths,
and it snapshots every regular file that is still safely readable after the
trace.  The record is useful discovery and review input only.

In particular, a trace samples executed paths.  It cannot prove that an
unexecuted path has no additional dependency, cannot authenticate a host or
operator, and is deliberately not accepted as a
``NativeRuntimeClosureBasisEvidenceV2``.  Only an independently reviewed
declarative image or package-dependency closure can cross that later boundary.
"""

from __future__ import annotations

import ast
import base64
from contextlib import ExitStack
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import secrets
import signal
import stat
import subprocess
import sys
import time
from typing import ClassVar, Final, Mapping

from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .errors import IntegrityError
from .models import StrictModel
from ._verification_mode_gated_publication_v2 import (
    ModeGatedPublicationV2Error,
    publish_mode_gated_file_v2,
)
from .verification_deployment_v2 import (
    NativeLinuxVerifierCandidateV2,
    parse_verifier_candidate_v2,
    verifier_candidate_v2_bytes,
)
from .verification_environment_v2 import require_current_verification_environment_v2


NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_EVIDENCE_V2_RECORD_TYPE: Final = (
    "proofgraph.native-linux-runtime-closure-trace-evidence/2"
)
NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_INVENTORY_SOURCE_V2: Final = (
    "runtime-trace-discovery-only"
)
NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_COMPLETENESS_V2: Final = "not-established"
NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_AUTHORITY_EFFECT_V2: Final = "none"
NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_EXTERNAL_CAPTURE_V2: Final = (
    "externally-acquired-direct-trace/2"
)
NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_CLEAN_HANDOFF_V2: Final = (
    "proofgraph-descriptor-clean-handoff/2"
)
NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_OPERATOR_IMPLEMENTATION_V2_PROFILE: Final = (
    "proofgraph.native-linux-runtime-closure-trace-operator-implementation/2"
)

_OPERATOR_IMPLEMENTATION_SOURCE_SET_NAMES: Final = (
    "_verification_filesystem_safety_v2.py",
    "_verification_mode_gated_publication_v2.py",
    "_verification_trace_exec_handoff_v2.py",
    "canonical.py",
    "errors.py",
    "models.py",
    "verification_deployment_v2.py",
    "verification_environment_v2.py",
    "verification_native_linux_runtime_closure_cli_v2.py",
    "verification_native_linux_runtime_closure_v2.py",
    "verification_reproducer_binding_v2.py",
)

MAX_NATIVE_LINUX_RUNTIME_TRACE_STREAMS_V2: Final = 512
MAX_NATIVE_LINUX_RUNTIME_TRACE_STREAM_BYTES_V2: Final = 16 * 1024 * 1024
MAX_NATIVE_LINUX_RUNTIME_TRACE_AGGREGATE_BYTES_V2: Final = 32 * 1024 * 1024
MAX_NATIVE_LINUX_RUNTIME_TRACE_OBSERVATIONS_V2: Final = 200_000
MAX_NATIVE_LINUX_RUNTIME_TRACE_FILES_V2: Final = 4096
MAX_NATIVE_LINUX_RUNTIME_TRACE_FILE_BYTES_V2: Final = 1024 * 1024 * 1024
MAX_NATIVE_LINUX_RUNTIME_TRACE_AGGREGATE_FILE_BYTES_V2: Final = 8 * 1024 * 1024 * 1024
MAX_NATIVE_LINUX_RUNTIME_TRACE_EVIDENCE_V2_BYTES: Final = 192 * 1024 * 1024
MAX_NATIVE_LINUX_RUNTIME_TRACE_COMMAND_ARGUMENTS_V2: Final = 256
MAX_NATIVE_LINUX_RUNTIME_TRACE_ENVIRONMENT_V2: Final = 128
MAX_NATIVE_LINUX_RUNTIME_TRACE_TIMEOUT_SECONDS_V2: Final = 300
MAX_NATIVE_LINUX_RUNTIME_TRACE_POSTPROCESS_SECONDS_V2: Final = 300

_READ_CHUNK_BYTES: Final = 1024 * 1024
_STRACE_STRING_LIMIT: Final = 65_535
_STRACE_VERSION_OUTPUT_BYTES: Final = 64 * 1024
_STRACE_VERSION_TIMEOUT_SECONDS: Final = 10
_MINIMUM_STRACE_VERSION: Final = (6, 6)
_MAX_PATH_BYTES: Final = 65_536
_MAX_TEXT_BYTES: Final = 4096
_MAX_JSON_DEPTH: Final = 96
_MAX_JSON_ITEMS: Final = 4_000_000
_MAX_LINUX_FILE_DESCRIPTOR: Final = (1 << 31) - 1
_STREAM_ID_RE = re.compile(r"\A[0-9]{1,20}\Z")
_ERRNO_RE = re.compile(r"\A[A-Z][A-Z0-9_]{0,63}\Z")
_ENVIRONMENT_KEY_RE = re.compile(r"\A[A-Z_][A-Z0-9_]{0,63}\Z")
_TIMESTAMP_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?Z\Z"
)
_OPEN_PREFIX_RE = re.compile(r"\A(open|openat|openat2)\(")
_EXEC_PREFIX_RE = re.compile(r"\A(execve|execveat)\(")
_SUCCESS_RESULT_RE = re.compile(r"\A(-?[0-9]+)(?:<[^>]*>)?(?:\s|\Z)")
_FAILURE_RESULT_RE = re.compile(r"\A-1\s+([A-Z][A-Z0-9_]*)")
_PID_PREFIX_RE = re.compile(r"\A(?:\[pid\s+[0-9]+\]|[0-9]+)\s+")

_ALLOWED_SYSCALLS: Final = frozenset({"open", "openat", "openat2"})
_ALLOWED_RESOLUTION_STATUSES: Final = frozenset(
    {"failed", "resolved-success", "unresolved-success"}
)
_ALLOWED_FILE_KINDS: Final = frozenset({"regular", "non-regular", "unavailable"})

DEFAULT_NATIVE_LINUX_RUNTIME_TRACE_ENVIRONMENT_V2: Final = (
    ("HOME", "/nonexistent"),
    ("LANG", "C.UTF-8"),
    ("LC_ALL", "C.UTF-8"),
    ("PATH", ""),
    ("PYTHONHASHSEED", "0"),
    ("TZ", "UTC"),
)

# The caller-selected environment belongs only to the final candidate exec.
# In particular, dynamic-loader controls such as LD_PRELOAD must remain inert
# data while the pinned tracer and Python handoff still hold operator
# capabilities.  The handoff applies the selected environment only after it
# has closed every descriptor other than stdio and the pinned target.
_NATIVE_LINUX_RUNTIME_TRACE_BOOTSTRAP_ENVIRONMENT_V2: Final = (
    ("HOME", "/nonexistent"),
    ("LANG", "C.UTF-8"),
    ("LC_ALL", "C.UTF-8"),
    ("PATH", ""),
    ("PYTHONHASHSEED", "0"),
    ("TZ", "UTC"),
)


class NativeLinuxRuntimeClosureTraceV2Error(IntegrityError):
    """Native Linux runtime-trace evidence is unsafe or inconsistent."""


def native_linux_runtime_closure_trace_operator_v2_implementation_digest() -> str:
    """Identify the defined source set for this trace-only producer."""

    root = Path(__file__).resolve().parent
    try:
        source_digests = {
            name: sha256_digest((root / name).read_bytes())
            for name in _OPERATOR_IMPLEMENTATION_SOURCE_SET_NAMES
        }
    except OSError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "runtime-closure trace operator source set is unavailable"
        ) from exc
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": (
                    NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_OPERATOR_IMPLEMENTATION_V2_PROFILE
                ),
                "source_digests": source_digests,
            }
        )
    )


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _require_digest(value: object, *, field: str, draft: bool = False) -> None:
    if draft and value == "":
        return
    try:
        validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field, "must be a canonical SHA-256 digest") from exc


def _require_text(value: object, *, field: str, maximum: int = _MAX_TEXT_BYTES) -> None:
    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or "\x00" in value
        or len(value.encode("utf-8")) > maximum
    ):
        raise _schema_error(field, "must be bounded, nonempty, and trimmed")


def _require_absolute_path(
    value: object,
    *,
    field: str,
    allow_root: bool = False,
) -> str:
    if (
        type(value) is not str
        or not value
        or value.startswith("//")
        or (value == "/" and not allow_root)
        or "\x00" in value
    ):
        qualifier = "" if allow_root else " non-root"
        raise _schema_error(field, f"must be a normalized absolute{qualifier} POSIX path")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise _schema_error(field, "must be valid UTF-8") from exc
    candidate = PurePosixPath(value)
    if (
        len(encoded) > _MAX_PATH_BYTES
        or not candidate.is_absolute()
        or candidate.as_posix() != value
        or any(part in {"", ".", ".."} for part in candidate.parts[1:])
    ):
        qualifier = "" if allow_root else " non-root"
        raise _schema_error(field, f"must be a normalized absolute{qualifier} POSIX path")
    return value


def _require_timestamp(value: object, *, field: str) -> None:
    if type(value) is not str or _TIMESTAMP_RE.fullmatch(value) is None:
        raise _schema_error(field, "must be a canonical RFC 3339 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
    except ValueError as exc:
        raise _schema_error(field, "is not a valid timestamp") from exc
    if parsed.tzinfo != timezone.utc:
        raise _schema_error(field, "must use UTC")


def _canonical_timestamp(value: datetime) -> str:
    if value.tzinfo != timezone.utc:
        raise NativeLinuxRuntimeClosureTraceV2Error("trace capture time must use UTC")
    timespec = "microseconds" if value.microsecond else "seconds"
    return value.isoformat(timespec=timespec).removesuffix("+00:00") + "Z"


def _require_postprocess_deadline(deadline: float | None) -> None:
    if deadline is not None and time.monotonic() >= deadline:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "runtime-trace postprocessing exceeded its hard time bound"
        )


def _require_string_tuple(
    values: object,
    *,
    field: str,
    maximum: int,
    sorted_unique: bool,
    paths: bool = False,
) -> tuple[str, ...]:
    if type(values) is not tuple or len(values) > maximum:
        raise _schema_error(field, "must be a bounded immutable string array")
    if any(type(value) is not str for value in values):
        raise _schema_error(field, "must contain exact strings")
    result = values
    if sorted_unique and tuple(sorted(set(result))) != result:
        raise _schema_error(field, "must be sorted without duplicates")
    for index, value in enumerate(result):
        if paths:
            _require_absolute_path(value, field=f"{field}[{index}]")
        elif not value or "\x00" in value or len(value.encode("utf-8")) > _MAX_PATH_BYTES:
            raise _schema_error(f"{field}[{index}]", "is absent or excessive")
    return result


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeLinuxRuntimeTraceStreamV2(StrictModel):
    """One complete per-process stream emitted by ``strace -ff``."""

    stream_id: str
    payload_base64: str
    payload_digest: str
    size_bytes: int

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if _STREAM_ID_RE.fullmatch(self.stream_id) is None:
            raise _schema_error(f"{name}.stream_id", "must be a decimal process id")
        _require_digest(self.payload_digest, field=f"{name}.payload_digest")
        if (
            type(self.size_bytes) is not int
            or self.size_bytes < 0
            or self.size_bytes > MAX_NATIVE_LINUX_RUNTIME_TRACE_STREAM_BYTES_V2
        ):
            raise _schema_error(f"{name}.size_bytes", "is outside the stream byte bound")
        try:
            payload = base64.b64decode(self.payload_base64, validate=True)
        except (ValueError, TypeError) as exc:
            raise _schema_error(f"{name}.payload_base64", "is not canonical base64") from exc
        if (
            base64.b64encode(payload).decode("ascii") != self.payload_base64
            or len(payload) != self.size_bytes
            or sha256_digest(payload) != self.payload_digest
            or (payload and not payload.endswith(b"\n"))
        ):
            raise _schema_error(
                name,
                "payload bytes, digest, size, base64, or final-line boundary differ",
            )

    @classmethod
    def capture(cls, *, stream_id: str, payload: bytes) -> "NativeLinuxRuntimeTraceStreamV2":
        if type(payload) is not bytes:
            raise NativeLinuxRuntimeClosureTraceV2Error("trace stream payload must be bytes")
        return cls(
            stream_id=stream_id,
            payload_base64=base64.b64encode(payload).decode("ascii"),
            payload_digest=sha256_digest(payload),
            size_bytes=len(payload),
        )

    @property
    def payload(self) -> bytes:
        return base64.b64decode(self.payload_base64, validate=True)

    def manifest_object(self) -> dict[str, object]:
        return {
            "stream_id": self.stream_id,
            "payload_digest": self.payload_digest,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeLinuxRuntimeTraceObservationV2(StrictModel):
    """One retained open/openat/openat2 outcome, including failed opens."""

    stream_id: str
    line_number: int
    syscall: str
    raw_path: str
    succeeded: bool
    resolution_status: str
    dirfd_expression: str | None = None
    result_fd: int | None = None
    failure_errno: str | None = None
    lexical_absolute_path: str | None = None
    captured_absolute_path: str | None = None
    file_kind: str | None = None
    capture_diagnostic: str | None = None

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if _STREAM_ID_RE.fullmatch(self.stream_id) is None:
            raise _schema_error(f"{name}.stream_id", "must be a decimal process id")
        if type(self.line_number) is not int or self.line_number <= 0:
            raise _schema_error(f"{name}.line_number", "must be positive")
        if self.syscall not in _ALLOWED_SYSCALLS:
            raise _schema_error(f"{name}.syscall", "is unsupported")
        if (
            type(self.raw_path) is not str
            or "\x00" in self.raw_path
            or len(self.raw_path.encode("utf-8")) > _MAX_PATH_BYTES
        ):
            raise _schema_error(f"{name}.raw_path", "is invalid or excessive")
        if type(self.succeeded) is not bool:
            raise _schema_error(f"{name}.succeeded", "must be an exact boolean")
        if self.resolution_status not in _ALLOWED_RESOLUTION_STATUSES:
            raise _schema_error(f"{name}.resolution_status", "is unsupported")
        if self.dirfd_expression is not None:
            _require_text(
                self.dirfd_expression,
                field=f"{name}.dirfd_expression",
                maximum=_MAX_PATH_BYTES,
            )
        if self.lexical_absolute_path is not None:
            _require_absolute_path(
                self.lexical_absolute_path,
                field=f"{name}.lexical_absolute_path",
                allow_root=True,
            )
        if self.captured_absolute_path is not None:
            _require_absolute_path(
                self.captured_absolute_path,
                field=f"{name}.captured_absolute_path",
                allow_root=True,
            )
        if self.file_kind is not None and self.file_kind not in _ALLOWED_FILE_KINDS:
            raise _schema_error(f"{name}.file_kind", "is unsupported")
        if self.capture_diagnostic is not None:
            _require_text(
                self.capture_diagnostic,
                field=f"{name}.capture_diagnostic",
                maximum=256,
            )
        if self.resolution_status == "failed":
            if (
                self.succeeded
                or self.result_fd is not None
                or self.failure_errno is None
                or _ERRNO_RE.fullmatch(self.failure_errno) is None
                or self.lexical_absolute_path is not None
                or self.captured_absolute_path is not None
                or self.file_kind is not None
                or self.capture_diagnostic is not None
            ):
                raise _schema_error(name, "failed observation fields are inconsistent")
        elif self.resolution_status == "unresolved-success":
            if (
                not self.succeeded
                or type(self.result_fd) is not int
                or not 0 <= self.result_fd <= _MAX_LINUX_FILE_DESCRIPTOR
                or self.failure_errno is not None
                or self.lexical_absolute_path is not None
                or self.captured_absolute_path is not None
                or self.file_kind is not None
                or self.capture_diagnostic is None
            ):
                raise _schema_error(name, "unresolved-success fields are inconsistent")
        else:
            if (
                not self.succeeded
                or type(self.result_fd) is not int
                or not 0 <= self.result_fd <= _MAX_LINUX_FILE_DESCRIPTOR
                or self.failure_errno is not None
                or self.lexical_absolute_path is None
                or self.file_kind is None
            ):
                raise _schema_error(name, "resolved-success fields are inconsistent")
            if self.file_kind == "unavailable":
                if self.captured_absolute_path is not None or self.capture_diagnostic is None:
                    raise _schema_error(name, "unavailable path must retain a diagnostic")
            elif self.captured_absolute_path is None or self.capture_diagnostic is not None:
                raise _schema_error(name, "captured path fields are inconsistent")

    def syntax_object(self) -> dict[str, object]:
        result: dict[str, object] = {
            "stream_id": self.stream_id,
            "line_number": self.line_number,
            "syscall": self.syscall,
            "raw_path": self.raw_path,
            "succeeded": self.succeeded,
            "resolution_status": self.resolution_status,
        }
        for field in (
            "dirfd_expression",
            "result_fd",
            "failure_errno",
            "lexical_absolute_path",
        ):
            value = getattr(self, field)
            if value is not None:
                result[field] = value
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeLinuxRuntimeTraceFileV2(StrictModel):
    """Exact post-trace snapshot of one observed regular file."""

    absolute_path: str
    content_digest: str
    size_bytes: int
    mode: int
    owner_uid: int
    owner_gid: int
    device: int
    inode: int
    link_count: int
    mtime_ns: int
    ctime_ns: int
    executable: bool
    eligible_for_candidate_inventory: bool

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        _require_absolute_path(self.absolute_path, field=f"{name}.absolute_path")
        _require_digest(self.content_digest, field=f"{name}.content_digest")
        for field in (
            "size_bytes",
            "mode",
            "owner_uid",
            "owner_gid",
            "device",
            "inode",
            "link_count",
            "mtime_ns",
            "ctime_ns",
        ):
            value = getattr(self, field)
            if type(value) is not int or value < 0:
                raise _schema_error(f"{name}.{field}", "must be nonnegative")
        if self.size_bytes > MAX_NATIVE_LINUX_RUNTIME_TRACE_FILE_BYTES_V2:
            raise _schema_error(f"{name}.size_bytes", "exceeds the file byte bound")
        if self.mode > 0o7777 or self.inode == 0 or self.link_count == 0:
            raise _schema_error(name, "contains invalid regular-file metadata")
        if type(self.executable) is not bool or self.executable != bool(self.mode & 0o111):
            raise _schema_error(f"{name}.executable", "differs from the captured mode")
        expected_eligibility = self.link_count == 1 and not bool(self.mode & 0o022)
        if (
            type(self.eligible_for_candidate_inventory) is not bool
            or self.eligible_for_candidate_inventory != expected_eligibility
        ):
            raise _schema_error(
                f"{name}.eligible_for_candidate_inventory",
                "differs from single-link/non-writable candidate requirements",
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeLinuxRuntimeClosureTraceEvidenceV2(StrictModel):
    """Canonical trace-only discovery evidence bound to one exact candidate."""

    IDENTITY_FIELD: ClassVar[str] = "evidence_digest"

    schema_version: int = SCHEMA_VERSION
    evidence_digest: str = ""
    record_type: str = NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_EVIDENCE_V2_RECORD_TYPE
    operator_implementation_digest: str
    candidate: NativeLinuxVerifierCandidateV2
    candidate_digest: str
    environment_manifest_digest: str
    configured_runtime_inventory_digest: str
    configured_runtime_paths: tuple[str, ...]
    declared_critical_paths: tuple[str, ...]
    tracer_file: NativeLinuxRuntimeTraceFileV2
    launcher_file: NativeLinuxRuntimeTraceFileV2 | None = None
    launcher_descriptor: int | None = None
    command: tuple[str, ...]
    trace_cwd: str
    trace_environment: tuple[tuple[str, str], ...]
    timeout_seconds: int
    captured_at: str
    command_return_code: int
    timed_out: bool
    trace_execution_succeeded: bool
    trace_capture_profile: str = (
        NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_EXTERNAL_CAPTURE_V2
    )
    target_handoff_stream_id: str | None = None
    target_handoff_line_number: int | None = None
    streams: tuple[NativeLinuxRuntimeTraceStreamV2, ...]
    trace_streams_digest: str
    observations: tuple[NativeLinuxRuntimeTraceObservationV2, ...]
    observations_digest: str
    observed_files: tuple[NativeLinuxRuntimeTraceFileV2, ...]
    observed_files_digest: str
    configured_paths_observed: tuple[str, ...]
    configured_paths_unobserved: tuple[str, ...]
    undeclared_regular_paths: tuple[str, ...]
    successful_unresolved_observation_count: int
    inventory_source: str = NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_INVENTORY_SOURCE_V2
    closure_completeness: str = NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_COMPLETENESS_V2
    trace_only_evidence: bool = True
    accepted_as_native_runtime_closure_basis: bool = False
    declarative_closure_basis_created: bool = False
    independent_review_created: bool = False
    authority_effect: str = NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_AUTHORITY_EFFECT_V2
    qualification_created: bool = False
    deployment_review_created: bool = False
    approval_created: bool = False
    activation_created: bool = False
    trust_allowlist_modified: bool = False
    claim_status_modified: bool = False
    research_journal_modified: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_EVIDENCE_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        _require_digest(self.evidence_digest, field=f"{name}.evidence_digest", draft=True)
        for field in (
            "operator_implementation_digest",
            "candidate_digest",
            "environment_manifest_digest",
            "configured_runtime_inventory_digest",
            "trace_streams_digest",
            "observations_digest",
            "observed_files_digest",
        ):
            _require_digest(getattr(self, field), field=f"{name}.{field}")
        if type(self.candidate) is not NativeLinuxVerifierCandidateV2:
            raise _schema_error(f"{name}.candidate", "must be exact native Linux V2")
        try:
            payload = verifier_candidate_v2_bytes(self.candidate)
            reparsed = parse_verifier_candidate_v2(payload)
        except Exception as exc:
            raise _schema_error(f"{name}.candidate", "is not canonical and exact") from exc
        if type(reparsed) is not NativeLinuxVerifierCandidateV2 or reparsed != self.candidate:
            raise _schema_error(f"{name}.candidate", "changed across strict replay")
        expected_candidate = {
            "candidate_digest": self.candidate.candidate_digest,
            "environment_manifest_digest": (
                self.candidate.environment_manifest.environment_manifest_digest
            ),
        }
        for field, expected in expected_candidate.items():
            if getattr(self, field) != expected:
                raise _schema_error(f"{name}.{field}", "differs from the exact candidate")
        configured, declared = _candidate_path_sets(self.candidate)
        if self.configured_runtime_paths != configured:
            raise _schema_error(
                f"{name}.configured_runtime_paths", "differs from candidate configuration"
            )
        if self.declared_critical_paths != declared:
            raise _schema_error(
                f"{name}.declared_critical_paths", "differs from candidate environment"
            )
        expected_configured_digest = _configured_inventory_digest(configured)
        if self.configured_runtime_inventory_digest != expected_configured_digest:
            raise _schema_error(
                f"{name}.configured_runtime_inventory_digest",
                "differs from configured runtime paths",
            )
        _require_string_tuple(
            self.command,
            field=f"{name}.command",
            maximum=MAX_NATIVE_LINUX_RUNTIME_TRACE_COMMAND_ARGUMENTS_V2,
            sorted_unique=False,
        )
        if not self.command:
            raise _schema_error(f"{name}.command", "must not be empty")
        _require_absolute_path(self.command[0], field=f"{name}.command[0]")
        if self.command[0] not in _candidate_executable_paths(self.candidate):
            raise _schema_error(
                f"{name}.command[0]",
                "is not an exact configured candidate executable path",
            )
        _require_absolute_path(
            self.trace_cwd,
            field=f"{name}.trace_cwd",
            allow_root=True,
        )
        _require_trace_environment(self.trace_environment, field=f"{name}.trace_environment")
        if (
            type(self.timeout_seconds) is not int
            or not 1 <= self.timeout_seconds <= MAX_NATIVE_LINUX_RUNTIME_TRACE_TIMEOUT_SECONDS_V2
        ):
            raise _schema_error(f"{name}.timeout_seconds", "is outside the hard bound")
        _require_timestamp(self.captured_at, field=f"{name}.captured_at")
        if (
            type(self.command_return_code) is not int
            or not -255 <= self.command_return_code <= 255
        ):
            raise _schema_error(f"{name}.command_return_code", "is outside the process bound")
        if type(self.timed_out) is not bool or type(self.trace_execution_succeeded) is not bool:
            raise _schema_error(name, "execution status fields must be exact booleans")
        if self.trace_execution_succeeded != (
            not self.timed_out and self.command_return_code == 0
        ):
            raise _schema_error(f"{name}.trace_execution_succeeded", "is inconsistent")
        _require_exact_streams(self.streams)
        if self.trace_streams_digest != _streams_digest(self.streams):
            raise _schema_error(f"{name}.trace_streams_digest", "differs from streams")
        _require_trace_capture_boundary(
            streams=self.streams,
            command_path=self.command[0],
            trace_capture_profile=self.trace_capture_profile,
            target_handoff_stream_id=self.target_handoff_stream_id,
            target_handoff_line_number=self.target_handoff_line_number,
            launcher_file=self.launcher_file,
            launcher_descriptor=self.launcher_descriptor,
        )
        _require_exact_observations(self.observations, self.streams)
        if self.observations_digest != _observations_digest(self.observations):
            raise _schema_error(f"{name}.observations_digest", "differs from observations")
        _require_exact_files(self.observed_files, field=f"{name}.observed_files")
        if self.observed_files_digest != _files_digest(self.observed_files):
            raise _schema_error(f"{name}.observed_files_digest", "differs from files")
        if type(self.tracer_file) is not NativeLinuxRuntimeTraceFileV2:
            raise _schema_error(f"{name}.tracer_file", "has an inexact type")
        if (
            not self.tracer_file.executable
            or not self.tracer_file.eligible_for_candidate_inventory
        ):
            raise _schema_error(f"{name}.tracer_file", "must be an exact safe executable")
        if self.launcher_file is not None:
            if type(self.launcher_file) is not NativeLinuxRuntimeTraceFileV2:
                raise _schema_error(f"{name}.launcher_file", "has an inexact type")
            if (
                not self.launcher_file.executable
                or not self.launcher_file.eligible_for_candidate_inventory
            ):
                raise _schema_error(
                    f"{name}.launcher_file",
                    "must be an exact safe executable",
                )
            launcher_path = self.candidate.deployment_configuration.configuration[
                "launcher_python"
            ]["path"]
            if self.launcher_file.absolute_path != launcher_path:
                raise _schema_error(
                    f"{name}.launcher_file",
                    "differs from the configured candidate launcher path",
                )
            _require_trace_file_matches_candidate_critical(
                candidate=self.candidate,
                observed=self.launcher_file,
                label=f"{name}.launcher_file",
                schema=True,
            )

        observed_paths = _successful_observed_paths(self.observations)
        expected_observed = tuple(sorted(set(configured).intersection(observed_paths)))
        expected_unobserved = tuple(sorted(set(configured).difference(observed_paths)))
        regular_paths = tuple(
            sorted(
                {
                    item.captured_absolute_path
                    for item in self.observations
                    if item.file_kind == "regular"
                    and item.captured_absolute_path is not None
                }
            )
        )
        expected_undeclared = tuple(sorted(set(regular_paths).difference(declared)))
        expected_unresolved = sum(
            item.resolution_status == "unresolved-success" for item in self.observations
        )
        expected_sets = {
            "configured_paths_observed": expected_observed,
            "configured_paths_unobserved": expected_unobserved,
            "undeclared_regular_paths": expected_undeclared,
        }
        for field, expected in expected_sets.items():
            actual = getattr(self, field)
            _require_string_tuple(
                actual,
                field=f"{name}.{field}",
                maximum=MAX_NATIVE_LINUX_RUNTIME_TRACE_FILES_V2,
                sorted_unique=True,
                paths=True,
            )
            if actual != expected:
                raise _schema_error(f"{name}.{field}", "differs from trace observations")
        if (
            type(self.successful_unresolved_observation_count) is not int
            or self.successful_unresolved_observation_count != expected_unresolved
        ):
            raise _schema_error(
                f"{name}.successful_unresolved_observation_count",
                "differs from trace observations",
            )
        file_paths = tuple(item.absolute_path for item in self.observed_files)
        if file_paths != regular_paths:
            raise _schema_error(
                f"{name}.observed_files", "differs from observed regular-file paths"
            )
        _replay_observation_syntax(
            self.streams,
            self.observations,
            Path(self.trace_cwd),
            target_handoff_stream_id=self.target_handoff_stream_id,
            target_handoff_line_number=self.target_handoff_line_number,
        )
        if (
            self.inventory_source
            != NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_INVENTORY_SOURCE_V2
            or self.closure_completeness
            != NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_COMPLETENESS_V2
            or self.trace_only_evidence is not True
            or self.accepted_as_native_runtime_closure_basis is not False
            or self.declarative_closure_basis_created is not False
            or self.independent_review_created is not False
            or self.authority_effect
            != NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_AUTHORITY_EFFECT_V2
            or self.qualification_created
            or self.deployment_review_created
            or self.approval_created
            or self.activation_created
            or self.trust_allowlist_modified
            or self.claim_status_modified
            or self.research_journal_modified
        ):
            raise _schema_error(name, "must remain trace-only and authority-inert")


@dataclass(frozen=True, slots=True)
class _SyntacticObservation:
    stream_id: str
    line_number: int
    syscall: str
    raw_path: str
    succeeded: bool
    resolution_status: str
    dirfd_expression: str | None
    result_fd: int | None
    failure_errno: str | None
    lexical_absolute_path: str | None
    resolution_expression: str | None
    diagnostic: str | None

    def syntax_object(self) -> dict[str, object]:
        result: dict[str, object] = {
            "stream_id": self.stream_id,
            "line_number": self.line_number,
            "syscall": self.syscall,
            "raw_path": self.raw_path,
            "succeeded": self.succeeded,
            "resolution_status": self.resolution_status,
        }
        for field in (
            "dirfd_expression",
            "result_fd",
            "failure_errno",
            "lexical_absolute_path",
        ):
            value = getattr(self, field)
            if value is not None:
                result[field] = value
        return result


def _candidate_path_sets(
    candidate: NativeLinuxVerifierCandidateV2,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    configuration = candidate.deployment_configuration.configuration
    configured: set[str] = {
        configuration["launcher_python"]["path"],
        configuration["worker"]["path"],
        *(item["path"] for item in configuration["system_read_paths"]),
    }
    for binding in configuration["executable_bindings"].values():
        configured.add(binding["executable"]["path"])
        configured.update(item["path"] for item in binding["runtime_read_paths"])
        configured.update(item["path"] for item in binding["runtime_execute_paths"])
    declared = {
        item.absolute_path for item in candidate.environment_manifest.critical_files
    }
    if not configured.issubset(declared):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "candidate environment omits a configured runtime path"
        )
    return tuple(sorted(configured)), tuple(sorted(declared))


def _candidate_executable_paths(
    candidate: NativeLinuxVerifierCandidateV2,
) -> tuple[str, ...]:
    configuration = candidate.deployment_configuration.configuration
    executable_paths = {configuration["launcher_python"]["path"]}
    for binding in configuration["executable_bindings"].values():
        executable_paths.add(binding["executable"]["path"])
        executable_paths.update(
            item["path"] for item in binding["runtime_execute_paths"]
        )
    return tuple(sorted(executable_paths))


def _configured_inventory_digest(paths: tuple[str, ...]) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.native-linux-configured-runtime-paths/2",
                "paths": list(paths),
            }
        )
    )


def _streams_digest(streams: tuple[NativeLinuxRuntimeTraceStreamV2, ...]) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.native-linux-runtime-trace-streams/2",
                "streams": [item.manifest_object() for item in streams],
            }
        )
    )


def _observations_digest(
    observations: tuple[NativeLinuxRuntimeTraceObservationV2, ...],
) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.native-linux-runtime-trace-observations/2",
                "observations": [item.to_dict() for item in observations],
            }
        )
    )


def _files_digest(files: tuple[NativeLinuxRuntimeTraceFileV2, ...]) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.native-linux-runtime-trace-files/2",
                "files": [item.to_dict() for item in files],
            }
        )
    )


def _require_trace_environment(
    values: object, *, field: str
) -> tuple[tuple[str, str], ...]:
    if type(values) is not tuple or len(values) > MAX_NATIVE_LINUX_RUNTIME_TRACE_ENVIRONMENT_V2:
        raise _schema_error(field, "must be a bounded immutable key/value array")
    if values != tuple(sorted(set(values))):
        raise _schema_error(field, "must be sorted without duplicates")
    if len({item[0] for item in values if type(item) is tuple and item}) != len(values):
        raise _schema_error(field, "must not repeat environment keys")
    for index, item in enumerate(values):
        if (
            type(item) is not tuple
            or len(item) != 2
            or type(item[0]) is not str
            or type(item[1]) is not str
            or _ENVIRONMENT_KEY_RE.fullmatch(item[0]) is None
            or "\x00" in item[1]
            or len(item[1].encode("utf-8")) > _MAX_TEXT_BYTES
        ):
            raise _schema_error(f"{field}[{index}]", "is not a canonical environment entry")
    return values


def _require_exact_streams(streams: object) -> None:
    if (
        type(streams) is not tuple
        or not streams
        or len(streams) > MAX_NATIVE_LINUX_RUNTIME_TRACE_STREAMS_V2
        or any(type(item) is not NativeLinuxRuntimeTraceStreamV2 for item in streams)
    ):
        raise _schema_error("streams", "must contain bounded exact trace streams")
    if streams != tuple(sorted(streams, key=lambda item: int(item.stream_id))):
        raise _schema_error("streams", "must be sorted by numeric stream id")
    if len({item.stream_id for item in streams}) != len(streams):
        raise _schema_error("streams", "contains duplicate stream ids")
    if (
        sum(item.size_bytes for item in streams)
        > MAX_NATIVE_LINUX_RUNTIME_TRACE_AGGREGATE_BYTES_V2
    ):
        raise _schema_error("streams", "exceeds the aggregate trace byte bound")


def _require_exact_observations(
    observations: object,
    streams: tuple[NativeLinuxRuntimeTraceStreamV2, ...],
) -> None:
    if (
        type(observations) is not tuple
        or len(observations) > MAX_NATIVE_LINUX_RUNTIME_TRACE_OBSERVATIONS_V2
        or any(type(item) is not NativeLinuxRuntimeTraceObservationV2 for item in observations)
    ):
        raise _schema_error("observations", "must contain bounded exact observations")
    expected = tuple(
        sorted(observations, key=lambda item: (int(item.stream_id), item.line_number))
    )
    if observations != expected:
        raise _schema_error("observations", "must be ordered by stream and line")
    keys = tuple((item.stream_id, item.line_number) for item in observations)
    if len(set(keys)) != len(keys):
        raise _schema_error("observations", "contains duplicate source lines")
    stream_ids = {item.stream_id for item in streams}
    if any(item.stream_id not in stream_ids for item in observations):
        raise _schema_error("observations", "references an absent trace stream")


def _require_exact_files(files: object, *, field: str) -> None:
    if (
        type(files) is not tuple
        or len(files) > MAX_NATIVE_LINUX_RUNTIME_TRACE_FILES_V2
        or any(type(item) is not NativeLinuxRuntimeTraceFileV2 for item in files)
    ):
        raise _schema_error(field, "must contain bounded exact regular files")
    if files != tuple(sorted(files, key=lambda item: item.absolute_path)):
        raise _schema_error(field, "must be path-sorted")
    if len({item.absolute_path for item in files}) != len(files):
        raise _schema_error(field, "contains duplicate paths")
    if (
        sum(item.size_bytes for item in files)
        > MAX_NATIVE_LINUX_RUNTIME_TRACE_AGGREGATE_FILE_BYTES_V2
    ):
        raise _schema_error(field, "exceeds the aggregate file byte bound")


def _line_body(line: str) -> str:
    return _PID_PREFIX_RE.sub("", line.strip(), count=1)


def _quoted_argument(line: str, start: int, *, label: str) -> tuple[str, int]:
    cursor = start
    while cursor < len(line) and line[cursor].isspace():
        cursor += 1
    if cursor >= len(line) or line[cursor] != '"':
        raise NativeLinuxRuntimeClosureTraceV2Error(f"{label} has no quoted pathname")
    end = cursor + 1
    escaped = False
    while end < len(line):
        character = line[end]
        if escaped:
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == '"':
            break
        end += 1
    if end >= len(line) or line[end] != '"':
        raise NativeLinuxRuntimeClosureTraceV2Error(f"{label} has a truncated pathname")
    suffix = line[end + 1 :].lstrip()
    if suffix.startswith("..."):
        raise NativeLinuxRuntimeClosureTraceV2Error(f"{label} has a truncated pathname")
    literal = line[cursor : end + 1]
    try:
        escaped_value = ast.literal_eval(literal)
    except (SyntaxError, ValueError) as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            f"{label} has an invalid escaped pathname"
        ) from exc
    if type(escaped_value) is not str:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            f"{label} has an invalid escaped pathname"
        )
    try:
        value = escaped_value.encode("latin-1").decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError) as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            f"{label} pathname is not canonical UTF-8"
        ) from exc
    if "\x00" in value or len(value.encode("utf-8")) > _MAX_PATH_BYTES:
        raise NativeLinuxRuntimeClosureTraceV2Error(f"{label} pathname is invalid or excessive")
    return value, end + 1


def _first_argument_end(line: str, start: int, *, label: str) -> int:
    """Find a syscall's first comma outside a ``-yy`` fd annotation."""

    in_annotation = False
    escaped = False
    for cursor in range(start, len(line)):
        character = line[cursor]
        if escaped:
            escaped = False
            continue
        if in_annotation:
            if character == "\\":
                escaped = True
            elif character == ">":
                in_annotation = False
            continue
        if character == "<":
            in_annotation = True
        elif character == ",":
            if not line[start:cursor].strip():
                break
            return cursor
    raise NativeLinuxRuntimeClosureTraceV2Error(
        f"{label} has an unparseable first argument"
    )


def _syscall_result(line: str, *, label: str) -> str:
    """Return the result after the outer syscall close, not pathname text."""

    opening = line.find("(")
    if opening <= 0:
        raise NativeLinuxRuntimeClosureTraceV2Error(f"{label} is incomplete")
    depth = 0
    in_string = False
    in_annotation = False
    escaped = False
    for cursor in range(opening, len(line)):
        character = line[cursor]
        if escaped:
            escaped = False
            continue
        if in_string:
            if character == "\\":
                escaped = True
            elif character == '"':
                in_string = False
            continue
        if in_annotation:
            if character == "\\":
                escaped = True
            elif character == ">":
                in_annotation = False
            continue
        if character == '"':
            in_string = True
        elif character == "<":
            in_annotation = True
        elif character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
            if depth < 0:
                break
            if depth == 0:
                suffix = line[cursor + 1 :]
                result = re.fullmatch(r"\s+=\s+(.+)", suffix)
                if result is not None:
                    return result.group(1)
                break
    raise NativeLinuxRuntimeClosureTraceV2Error(f"{label} is incomplete")


def _normalized_join(base: str, raw_path: str) -> tuple[str, str]:
    resolution_expression = posixpath.join(base, raw_path)
    try:
        encoded_expression = resolution_expression.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace pathname resolution expression is not valid UTF-8"
        ) from exc
    if (
        not resolution_expression.startswith("/")
        or "\x00" in resolution_expression
        or len(encoded_expression) > _MAX_PATH_BYTES
    ):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace pathname did not form a bounded absolute resolution expression"
        )
    normalized = posixpath.normpath(resolution_expression)
    if not normalized.startswith("/"):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace pathname did not resolve to a normalized absolute path"
        )
    _require_absolute_path(normalized, field="trace resolved path", allow_root=True)
    # Keep the uncollapsed expression for post-trace filesystem resolution.
    # Collapsing ``..`` before following an earlier symlink can select a file
    # different from the one Linux pathname traversal selected.
    return normalized, resolution_expression


def _dirfd_base(expression: str) -> str | None:
    annotation = re.search(r"<(/[^>]*)>", expression)
    if annotation is None:
        return None
    value = annotation.group(1)
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError:
        return None
    if (
        not value.startswith("/")
        or value.startswith("//")
        # strace -yy escapes bytes inside fd annotations independently from
        # quoted syscall strings. Until that grammar is decoded exactly, an
        # escaped base must remain unresolved rather than name the wrong file.
        or "\\" in value
        or "\x00" in value
        or len(encoded) > _MAX_PATH_BYTES
    ):
        return None
    return value


def _parse_open_line(
    *,
    stream_id: str,
    line_number: int,
    line: str,
    initial_cwd: Path,
    cwd_uncertain: bool,
) -> _SyntacticObservation:
    match = _OPEN_PREFIX_RE.match(line)
    if match is None:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            f"unparseable traced open syscall at stream {stream_id} line {line_number}"
        )
    syscall = match.group(1)
    dirfd: str | None = None
    if syscall == "open":
        path_start = match.end()
    else:
        first_argument_end = _first_argument_end(
            line,
            match.end(),
            label=f"stream {stream_id} line {line_number}",
        )
        dirfd = line[match.end() : first_argument_end].strip()
        path_start = first_argument_end + 1
    raw_path, _ = _quoted_argument(
        line,
        path_start,
        label=f"stream {stream_id} line {line_number}",
    )
    if "<unfinished ...>" in line or "<... " in line:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            f"traced syscall is incomplete at stream {stream_id} line {line_number}"
        )
    raw_result = _syscall_result(
        line,
        label=f"traced syscall at stream {stream_id} line {line_number}",
    )
    failure = _FAILURE_RESULT_RE.match(raw_result)
    if failure is not None:
        return _SyntacticObservation(
            stream_id=stream_id,
            line_number=line_number,
            syscall=syscall,
            raw_path=raw_path,
            succeeded=False,
            resolution_status="failed",
            dirfd_expression=dirfd,
            result_fd=None,
            failure_errno=failure.group(1),
            lexical_absolute_path=None,
            resolution_expression=None,
            diagnostic=None,
        )
    success = _SUCCESS_RESULT_RE.match(raw_result)
    if success is None or len(success.group(1).lstrip("-")) > 10:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            f"traced syscall result is unparseable at stream {stream_id} line {line_number}"
        )
    result_fd = int(success.group(1))
    if not 0 <= result_fd <= _MAX_LINUX_FILE_DESCRIPTOR:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            f"traced syscall result is outside the fd bound at stream {stream_id} "
            f"line {line_number}"
        )
    diagnostic: str | None = None
    lexical: str | None = None
    resolution_expression: str | None = None
    if raw_path.startswith("/"):
        lexical, resolution_expression = _normalized_join("/", raw_path)
    elif syscall == "open":
        # ``-ff`` does not encode process lineage or a child's inherited cwd.
        # Even before a retained chdir/fchdir, resolving a relative open from
        # the operator's initial cwd would therefore be an unsupported guess.
        diagnostic = (
            "relative-open-after-cwd-change"
            if cwd_uncertain
            else "relative-open-cwd-unbound"
        )
    elif dirfd is not None and dirfd.startswith("AT_FDCWD"):
        annotated = _dirfd_base(dirfd)
        if annotated is not None:
            lexical, resolution_expression = _normalized_join(annotated, raw_path)
        else:
            diagnostic = (
                "relative-at-fdcwd-after-cwd-change"
                if cwd_uncertain
                else "relative-at-fdcwd-cwd-unbound"
            )
    elif dirfd is not None:
        annotated = _dirfd_base(dirfd)
        if annotated is None:
            diagnostic = "relative-openat-dirfd-has-no-path-annotation"
        else:
            lexical, resolution_expression = _normalized_join(annotated, raw_path)
    if lexical is None:
        return _SyntacticObservation(
            stream_id=stream_id,
            line_number=line_number,
            syscall=syscall,
            raw_path=raw_path,
            succeeded=True,
            resolution_status="unresolved-success",
            dirfd_expression=dirfd,
            result_fd=result_fd,
            failure_errno=None,
            lexical_absolute_path=None,
            resolution_expression=None,
            diagnostic=diagnostic or "successful-path-resolution-unavailable",
        )
    return _SyntacticObservation(
        stream_id=stream_id,
        line_number=line_number,
        syscall=syscall,
        raw_path=raw_path,
        succeeded=True,
        resolution_status="resolved-success",
        dirfd_expression=dirfd,
        result_fd=result_fd,
        failure_errno=None,
        lexical_absolute_path=lexical,
        resolution_expression=resolution_expression,
        diagnostic=None,
    )


def _control_succeeded(line: str) -> bool:
    raw_result = _syscall_result(line, label="traced cwd-control syscall")
    success = _SUCCESS_RESULT_RE.match(raw_result)
    if success is None or len(success.group(1).lstrip("-")) > 10:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "traced cwd-control syscall result is unparseable"
        )
    return int(success.group(1)) >= 0


def _parse_stream_syntax(
    stream: NativeLinuxRuntimeTraceStreamV2,
    *,
    initial_cwd: Path,
    start_line_number: int = 1,
) -> tuple[_SyntacticObservation, ...]:
    try:
        text = stream.payload.decode("ascii", errors="strict")
    except UnicodeError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            f"trace stream {stream.stream_id} is not escaped ASCII"
        ) from exc
    observations: list[_SyntacticObservation] = []
    cwd_uncertain = False
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        if line_number < start_line_number:
            continue
        line = _line_body(raw_line)
        if not line:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                f"trace stream {stream.stream_id} contains an empty line"
            )
        if line.startswith(("chdir(", "fchdir(")):
            if _control_succeeded(line):
                cwd_uncertain = True
            continue
        if _OPEN_PREFIX_RE.match(line) is not None:
            observations.append(
                _parse_open_line(
                    stream_id=stream.stream_id,
                    line_number=line_number,
                    line=line,
                    initial_cwd=initial_cwd,
                    cwd_uncertain=cwd_uncertain,
                )
            )
            continue
        if _EXEC_PREFIX_RE.match(line) is not None:
            # Capture retains later target exec transitions so loader opens in
            # the new image remain visible.  Exec calls are process controls,
            # not file observations in this discovery schema.
            continue
        if any(token in line for token in ("open(", "openat(", "openat2(")):
            raise NativeLinuxRuntimeClosureTraceV2Error(
                f"unparseable traced open syscall at stream {stream.stream_id} line {line_number}"
            )
        # Signal and process-exit diagnostics may still appear with -qq.  They
        # are retained byte-for-byte in the stream but are not file observations.
        if line.startswith(("--- ", "+++ ", "??? ")):
            continue
        raise NativeLinuxRuntimeClosureTraceV2Error(
            f"unexpected trace content at stream {stream.stream_id} line {line_number}"
        )
    return tuple(observations)


def _syntactic_observations(
    streams: tuple[NativeLinuxRuntimeTraceStreamV2, ...],
    *,
    initial_cwd: Path,
    target_handoff_stream_id: str | None = None,
    target_handoff_line_number: int | None = None,
) -> tuple[_SyntacticObservation, ...]:
    result: list[_SyntacticObservation] = []
    for stream in streams:
        start_line_number = (
            target_handoff_line_number
            if stream.stream_id == target_handoff_stream_id
            and target_handoff_line_number is not None
            else 1
        )
        result.extend(
            _parse_stream_syntax(
                stream,
                initial_cwd=initial_cwd,
                start_line_number=start_line_number,
            )
        )
        if len(result) > MAX_NATIVE_LINUX_RUNTIME_TRACE_OBSERVATIONS_V2:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "trace observation count exceeds its hard bound"
            )
    return tuple(sorted(result, key=lambda item: (int(item.stream_id), item.line_number)))


def _file_metadata_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _capture_regular_file(
    path: Path,
    *,
    deadline: float | None = None,
) -> NativeLinuxRuntimeTraceFileV2:
    _require_postprocess_deadline(deadline)
    try:
        resolved = path.resolve(strict=True)
        before_path = resolved.lstat()
    except (OSError, RuntimeError) as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error("path-unavailable-after-trace") from exc
    if not stat.S_ISREG(before_path.st_mode):
        raise NativeLinuxRuntimeClosureTraceV2Error("non-regular-after-trace")
    if before_path.st_size > MAX_NATIVE_LINUX_RUNTIME_TRACE_FILE_BYTES_V2:
        raise NativeLinuxRuntimeClosureTraceV2Error("regular-file-exceeds-byte-bound")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(resolved, flags)
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or _file_metadata_identity(before) != _file_metadata_identity(before_path)
        ):
            raise NativeLinuxRuntimeClosureTraceV2Error("regular-file-changed-before-capture")
        hasher = hashlib.sha256()
        remaining = before.st_size
        while remaining:
            _require_postprocess_deadline(deadline)
            chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
            if not chunk:
                raise NativeLinuxRuntimeClosureTraceV2Error(
                    "regular-file-truncated-during-capture"
                )
            hasher.update(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise NativeLinuxRuntimeClosureTraceV2Error("regular-file-grew-during-capture")
        after = os.fstat(descriptor)
        _require_postprocess_deadline(deadline)
        if _file_metadata_identity(after) != _file_metadata_identity(before):
            raise NativeLinuxRuntimeClosureTraceV2Error("regular-file-changed-during-capture")
    except NativeLinuxRuntimeClosureTraceV2Error:
        raise
    except OSError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error("regular-file-cannot-be-captured") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
    try:
        final = resolved.lstat()
    except OSError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error("regular-file-path-disappeared") from exc
    if _file_metadata_identity(final) != _file_metadata_identity(before):
        raise NativeLinuxRuntimeClosureTraceV2Error("regular-file-path-changed-after-capture")
    _require_postprocess_deadline(deadline)
    return NativeLinuxRuntimeTraceFileV2(
        absolute_path=resolved.as_posix(),
        content_digest=f"sha256:{hasher.hexdigest()}",
        size_bytes=before.st_size,
        mode=stat.S_IMODE(before.st_mode),
        owner_uid=before.st_uid,
        owner_gid=before.st_gid,
        device=before.st_dev,
        inode=before.st_ino,
        link_count=before.st_nlink,
        mtime_ns=before.st_mtime_ns,
        ctime_ns=before.st_ctime_ns,
        executable=bool(stat.S_IMODE(before.st_mode) & 0o111),
        eligible_for_candidate_inventory=(before.st_nlink == 1 and not before.st_mode & 0o022),
    )


def _require_trace_file_matches_candidate_critical(
    *,
    candidate: NativeLinuxVerifierCandidateV2,
    observed: NativeLinuxRuntimeTraceFileV2,
    label: str,
    schema: bool = False,
) -> None:
    expected = next(
        (
            item
            for item in candidate.environment_manifest.critical_files
            if item.absolute_path == observed.absolute_path
        ),
        None,
    )
    comparisons = (
        "content_digest",
        "size_bytes",
        "mode",
        "owner_uid",
        "owner_gid",
        "device",
        "inode",
        "link_count",
        "mtime_ns",
        "ctime_ns",
        "executable",
    )
    if expected is None or any(
        getattr(observed, field) != getattr(expected, field)
        for field in comparisons
    ):
        if schema:
            raise _schema_error(label, "differs from the candidate critical-file identity")
        raise NativeLinuxRuntimeClosureTraceV2Error(
            f"{label} differs from the exact candidate critical-file identity"
        )


def _trace_file_matches_metadata(
    captured: NativeLinuxRuntimeTraceFileV2,
    metadata: os.stat_result,
) -> bool:
    return (
        captured.size_bytes == metadata.st_size
        and captured.mode == stat.S_IMODE(metadata.st_mode)
        and captured.owner_uid == metadata.st_uid
        and captured.owner_gid == metadata.st_gid
        and captured.device == metadata.st_dev
        and captured.inode == metadata.st_ino
        and captured.link_count == metadata.st_nlink
        and captured.mtime_ns == metadata.st_mtime_ns
        and captured.ctime_ns == metadata.st_ctime_ns
    )


def _open_pinned_trace_executable(
    path: Path,
    *,
    label: str,
) -> tuple[int, NativeLinuxRuntimeTraceFileV2]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            f"{label} cannot be pinned for execution"
        ) from exc
    try:
        before = os.fstat(descriptor)
        captured = _capture_regular_file(path)
        after = os.fstat(descriptor)
        if (
            _file_metadata_identity(before) != _file_metadata_identity(after)
            or not _trace_file_matches_metadata(captured, after)
            or not captured.executable
            or not captured.eligible_for_candidate_inventory
        ):
            raise NativeLinuxRuntimeClosureTraceV2Error(
                f"{label} changed while being pinned"
            )
        return descriptor, captured
    except BaseException:
        os.close(descriptor)
        raise


def _open_pinned_trace_operator_source(
    path: Path,
    *,
    label: str,
) -> tuple[int, NativeLinuxRuntimeTraceFileV2]:
    """Pin one single-link, non-writable regular operator source file."""

    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            f"{label} cannot be pinned"
        ) from exc
    try:
        before = os.fstat(descriptor)
        captured = _capture_regular_file(path)
        after = os.fstat(descriptor)
        if (
            _file_metadata_identity(before) != _file_metadata_identity(after)
            or not _trace_file_matches_metadata(captured, after)
            or not captured.eligible_for_candidate_inventory
        ):
            raise NativeLinuxRuntimeClosureTraceV2Error(
                f"{label} changed while being pinned"
            )
        return descriptor, captured
    except BaseException:
        os.close(descriptor)
        raise


def _read_pinned_trace_operator_source(
    descriptor: int,
    captured: NativeLinuxRuntimeTraceFileV2,
) -> str:
    if captured.size_bytes <= 0 or captured.size_bytes > _MAX_PATH_BYTES:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace exec handoff source exceeds its byte bound"
        )
    before = os.fstat(descriptor)
    os.lseek(descriptor, 0, os.SEEK_SET)
    chunks: list[bytes] = []
    remaining = captured.size_bytes
    while remaining:
        chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
        if not chunk:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "trace exec handoff source ended early"
            )
        chunks.append(chunk)
        remaining -= len(chunk)
    if os.read(descriptor, 1):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace exec handoff source grew during readback"
        )
    after = os.fstat(descriptor)
    payload = b"".join(chunks)
    if (
        _file_metadata_identity(before) != _file_metadata_identity(after)
        or not _trace_file_matches_metadata(captured, after)
        or sha256_digest(payload) != captured.content_digest
    ):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace exec handoff source changed during readback"
        )
    try:
        source = payload.decode("ascii", errors="strict")
    except UnicodeError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace exec handoff source must be exact ASCII"
        ) from exc
    if "\x00" in source:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace exec handoff source contains NUL"
        )
    return source


def _require_pinned_elf_executable(
    descriptor: int,
    captured: NativeLinuxRuntimeTraceFileV2,
    *,
    label: str,
) -> None:
    try:
        magic = os.pread(descriptor, 4, 0)
        metadata = os.fstat(descriptor)
    except OSError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            f"{label} ELF identity cannot be inspected"
        ) from exc
    if magic != b"\x7fELF" or not _trace_file_matches_metadata(captured, metadata):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            f"{label} must be one pinned ELF executable; invoke scripts through "
            "their explicitly configured interpreter"
        )


def capture_native_linux_runtime_trace_file_v2(
    path: Path,
) -> NativeLinuxRuntimeTraceFileV2:
    """Capture one exact regular file for an independently acquired trace."""

    selected = _normalized_absolute_path(path, label="runtime trace file")
    return _capture_regular_file(selected)


def _materialize_observations(
    syntactic: tuple[_SyntacticObservation, ...],
    *,
    deadline: float | None = None,
) -> tuple[
    tuple[NativeLinuxRuntimeTraceObservationV2, ...],
    tuple[NativeLinuxRuntimeTraceFileV2, ...],
]:
    captured: dict[str, NativeLinuxRuntimeTraceFileV2] = {}
    outcomes: dict[str, tuple[str, str | None, str | None]] = {}
    total_bytes = 0
    for item in syntactic:
        _require_postprocess_deadline(deadline)
        path = item.lexical_absolute_path
        resolution_expression = item.resolution_expression
        if (
            item.resolution_status != "resolved-success"
            or path is None
            or resolution_expression is None
            or resolution_expression in outcomes
        ):
            continue
        try:
            resolved = Path(resolution_expression).resolve(strict=True)
            metadata = resolved.lstat()
        except (OSError, RuntimeError):
            outcomes[resolution_expression] = (
                "unavailable",
                None,
                "path-unavailable-after-trace",
            )
            continue
        if not stat.S_ISREG(metadata.st_mode):
            outcomes[resolution_expression] = (
                "non-regular",
                resolved.as_posix(),
                None,
            )
            continue
        try:
            retained = _capture_regular_file(resolved, deadline=deadline)
        except NativeLinuxRuntimeClosureTraceV2Error as exc:
            outcomes[resolution_expression] = ("unavailable", None, str(exc))
            continue
        previous = captured.get(retained.absolute_path)
        if previous is not None and previous != retained:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "one observed regular file changed across post-trace aliases"
            )
        if previous is None:
            total_bytes += retained.size_bytes
            if total_bytes > MAX_NATIVE_LINUX_RUNTIME_TRACE_AGGREGATE_FILE_BYTES_V2:
                raise NativeLinuxRuntimeClosureTraceV2Error(
                    "observed regular files exceed the aggregate byte bound"
                )
            captured[retained.absolute_path] = retained
        outcomes[resolution_expression] = (
            "regular",
            retained.absolute_path,
            None,
        )
        if len(captured) > MAX_NATIVE_LINUX_RUNTIME_TRACE_FILES_V2:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "observed regular file count exceeds its hard bound"
            )

    observations: list[NativeLinuxRuntimeTraceObservationV2] = []
    for item in syntactic:
        _require_postprocess_deadline(deadline)
        common = {
            "stream_id": item.stream_id,
            "line_number": item.line_number,
            "syscall": item.syscall,
            "raw_path": item.raw_path,
            "succeeded": item.succeeded,
            "resolution_status": item.resolution_status,
            "dirfd_expression": item.dirfd_expression,
            "result_fd": item.result_fd,
            "failure_errno": item.failure_errno,
            "lexical_absolute_path": item.lexical_absolute_path,
        }
        if item.resolution_status == "unresolved-success":
            common["capture_diagnostic"] = item.diagnostic
        elif item.resolution_status == "resolved-success":
            kind, captured_path, diagnostic = outcomes[
                item.resolution_expression  # type: ignore[index]
            ]
            common.update(
                {
                    "captured_absolute_path": captured_path,
                    "file_kind": kind,
                    "capture_diagnostic": diagnostic,
                }
            )
        observations.append(NativeLinuxRuntimeTraceObservationV2(**common))
    return (
        tuple(observations),
        tuple(sorted(captured.values(), key=lambda item: item.absolute_path)),
    )


def _successful_observed_paths(
    observations: tuple[NativeLinuxRuntimeTraceObservationV2, ...],
) -> set[str]:
    return {
        item.captured_absolute_path or item.lexical_absolute_path
        for item in observations
        if item.succeeded
        and (item.captured_absolute_path is not None or item.lexical_absolute_path is not None)
    }


def _replay_observation_syntax(
    streams: tuple[NativeLinuxRuntimeTraceStreamV2, ...],
    observations: tuple[NativeLinuxRuntimeTraceObservationV2, ...],
    cwd: Path,
    *,
    target_handoff_stream_id: str | None,
    target_handoff_line_number: int | None,
) -> None:
    parsed = _syntactic_observations(
        streams,
        initial_cwd=cwd,
        target_handoff_stream_id=target_handoff_stream_id,
        target_handoff_line_number=target_handoff_line_number,
    )
    if tuple(item.syntax_object() for item in parsed) != tuple(
        item.syntax_object() for item in observations
    ):
        raise _schema_error(
            "observations", "do not exactly replay from the retained trace streams"
        )


def build_native_linux_runtime_closure_trace_evidence_v2(
    *,
    candidate: NativeLinuxVerifierCandidateV2,
    tracer_file: NativeLinuxRuntimeTraceFileV2,
    launcher_file: NativeLinuxRuntimeTraceFileV2 | None = None,
    launcher_descriptor: int | None = None,
    command: tuple[str, ...],
    trace_cwd: Path,
    trace_environment: tuple[tuple[str, str], ...],
    timeout_seconds: int,
    captured_at: str,
    command_return_code: int,
    timed_out: bool,
    trace_stream_payloads: Mapping[str, bytes],
    operator_implementation_digest: str | None = None,
    trace_capture_profile: str = (
        NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_EXTERNAL_CAPTURE_V2
    ),
    target_handoff_stream_id: str | None = None,
    target_handoff_line_number: int | None = None,
    _postprocess_deadline: float | None = None,
) -> NativeLinuxRuntimeClosureTraceEvidenceV2:
    """Build and replay one trace-only evidence record.

    This public builder is useful for independently acquired ``strace -ff``
    streams.  It makes no completeness or authority decision.
    """

    local_postprocess_deadline = time.monotonic() + (
        MAX_NATIVE_LINUX_RUNTIME_TRACE_POSTPROCESS_SECONDS_V2
    )
    if _postprocess_deadline is None:
        _postprocess_deadline = local_postprocess_deadline
    else:
        _postprocess_deadline = min(
            _postprocess_deadline,
            local_postprocess_deadline,
        )
    _require_postprocess_deadline(_postprocess_deadline)
    if operator_implementation_digest is None:
        operator_implementation_digest = (
            native_linux_runtime_closure_trace_operator_v2_implementation_digest()
        )
    _require_digest(
        operator_implementation_digest,
        field="operator_implementation_digest",
    )
    if type(candidate) is not NativeLinuxVerifierCandidateV2:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "runtime trace requires an exact native Linux candidate"
        )
    try:
        candidate.require_valid_digest()
        reparsed = parse_verifier_candidate_v2(verifier_candidate_v2_bytes(candidate))
    except Exception as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "runtime trace candidate is malformed or mutated"
        ) from exc
    if type(reparsed) is not NativeLinuxVerifierCandidateV2 or reparsed != candidate:
        raise NativeLinuxRuntimeClosureTraceV2Error("runtime trace candidate is inexact")
    if type(tracer_file) is not NativeLinuxRuntimeTraceFileV2:
        raise NativeLinuxRuntimeClosureTraceV2Error("tracer file identity is inexact")
    if not isinstance(trace_stream_payloads, Mapping) or not trace_stream_payloads:
        raise NativeLinuxRuntimeClosureTraceV2Error("trace streams are absent")
    if len(trace_stream_payloads) > MAX_NATIVE_LINUX_RUNTIME_TRACE_STREAMS_V2:
        raise NativeLinuxRuntimeClosureTraceV2Error("trace stream count exceeds its hard bound")
    try:
        streams = tuple(
            sorted(
                (
                    NativeLinuxRuntimeTraceStreamV2.capture(
                        stream_id=stream_id,
                        payload=payload,
                    )
                    for stream_id, payload in trace_stream_payloads.items()
                ),
                key=lambda item: int(item.stream_id),
            )
        )
    except Exception as exc:
        if isinstance(exc, NativeLinuxRuntimeClosureTraceV2Error):
            raise
        raise NativeLinuxRuntimeClosureTraceV2Error("trace streams are malformed") from exc
    _require_exact_streams(streams)
    if type(trace_cwd) is not type(Path()) or not trace_cwd.is_absolute():
        raise NativeLinuxRuntimeClosureTraceV2Error("trace cwd must be one exact absolute Path")
    cwd_value = PurePosixPath(trace_cwd.as_posix()).as_posix()
    _require_absolute_path(cwd_value, field="trace_cwd", allow_root=True)
    _require_trace_capture_boundary(
        streams=streams,
        command_path=command[0],
        trace_capture_profile=trace_capture_profile,
        target_handoff_stream_id=target_handoff_stream_id,
        target_handoff_line_number=target_handoff_line_number,
        launcher_file=launcher_file,
        launcher_descriptor=launcher_descriptor,
    )
    syntactic = _syntactic_observations(
        streams,
        initial_cwd=trace_cwd,
        target_handoff_stream_id=target_handoff_stream_id,
        target_handoff_line_number=target_handoff_line_number,
    )
    _require_postprocess_deadline(_postprocess_deadline)
    observations, observed_files = _materialize_observations(
        syntactic,
        deadline=_postprocess_deadline,
    )
    configured, declared = _candidate_path_sets(candidate)
    observed_paths = _successful_observed_paths(observations)
    regular_paths = {
        item.absolute_path for item in observed_files
    }
    evidence = NativeLinuxRuntimeClosureTraceEvidenceV2(
        operator_implementation_digest=operator_implementation_digest,
        candidate=candidate,
        candidate_digest=candidate.candidate_digest,
        environment_manifest_digest=(
            candidate.environment_manifest.environment_manifest_digest
        ),
        configured_runtime_inventory_digest=_configured_inventory_digest(configured),
        configured_runtime_paths=configured,
        declared_critical_paths=declared,
        tracer_file=tracer_file,
        launcher_file=launcher_file,
        launcher_descriptor=launcher_descriptor,
        command=command,
        trace_cwd=cwd_value,
        trace_environment=trace_environment,
        timeout_seconds=timeout_seconds,
        captured_at=captured_at,
        command_return_code=command_return_code,
        timed_out=timed_out,
        trace_execution_succeeded=(not timed_out and command_return_code == 0),
        trace_capture_profile=trace_capture_profile,
        target_handoff_stream_id=target_handoff_stream_id,
        target_handoff_line_number=target_handoff_line_number,
        streams=streams,
        trace_streams_digest=_streams_digest(streams),
        observations=observations,
        observations_digest=_observations_digest(observations),
        observed_files=observed_files,
        observed_files_digest=_files_digest(observed_files),
        configured_paths_observed=tuple(sorted(set(configured).intersection(observed_paths))),
        configured_paths_unobserved=tuple(sorted(set(configured).difference(observed_paths))),
        undeclared_regular_paths=tuple(sorted(regular_paths.difference(declared))),
        successful_unresolved_observation_count=sum(
            item.resolution_status == "unresolved-success" for item in observations
        ),
    ).with_digest()
    _require_postprocess_deadline(_postprocess_deadline)
    return evidence


def native_linux_runtime_closure_trace_evidence_v2_bytes(
    evidence: NativeLinuxRuntimeClosureTraceEvidenceV2,
) -> bytes:
    """Serialize one exact trace-only evidence record."""

    if type(evidence) is not NativeLinuxRuntimeClosureTraceEvidenceV2:
        raise NativeLinuxRuntimeClosureTraceV2Error("trace evidence type is inexact")
    try:
        evidence.require_valid_digest()
        payload = canonical_json_bytes(evidence.to_dict())
        reparsed = parse_native_linux_runtime_closure_trace_evidence_v2(payload)
    except NativeLinuxRuntimeClosureTraceV2Error:
        raise
    except Exception as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace evidence cannot be serialized safely"
        ) from exc
    if reparsed != evidence or len(payload) > MAX_NATIVE_LINUX_RUNTIME_TRACE_EVIDENCE_V2_BYTES:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace evidence is mutated or exceeds its byte bound"
        )
    return payload


def _unique_object(items: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in items:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _bounded_int(value: str) -> int:
    if len(value.lstrip("-")) > 20:
        raise ValueError("JSON integer exceeds its digit bound")
    return int(value)


def _reject_float(value: str) -> float:
    raise ValueError(f"JSON float is forbidden: {value}")


def _reject_constant(value: str) -> None:
    raise ValueError(f"JSON constant is forbidden: {value}")


def _require_json_shape(
    value: object,
    *,
    depth: int = 0,
    counter: list[int] | None = None,
) -> None:
    if counter is None:
        counter = [0]
    counter[0] += 1
    if depth > _MAX_JSON_DEPTH or counter[0] > _MAX_JSON_ITEMS:
        raise NativeLinuxRuntimeClosureTraceV2Error("trace evidence JSON exceeds its shape bound")
    if isinstance(value, dict):
        for key, item in value.items():
            if type(key) is not str:
                raise NativeLinuxRuntimeClosureTraceV2Error("trace evidence JSON key is not text")
            _require_json_shape(item, depth=depth + 1, counter=counter)
    elif isinstance(value, list):
        for item in value:
            _require_json_shape(item, depth=depth + 1, counter=counter)
    elif value is not None and type(value) not in (str, int, bool):
        raise NativeLinuxRuntimeClosureTraceV2Error("trace evidence JSON value is unsupported")


def parse_native_linux_runtime_closure_trace_evidence_v2(
    payload: bytes,
) -> NativeLinuxRuntimeClosureTraceEvidenceV2:
    """Strictly parse and replay canonical trace-only evidence."""

    if (
        type(payload) is not bytes
        or not payload
        or len(payload) > MAX_NATIVE_LINUX_RUNTIME_TRACE_EVIDENCE_V2_BYTES
    ):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace evidence payload is absent or excessive"
        )
    try:
        decoded = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_int=_bounded_int,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except (
        UnicodeError,
        json.JSONDecodeError,
        MemoryError,
        OverflowError,
        RecursionError,
        TypeError,
        ValueError,
    ) as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace evidence payload is not strict UTF-8 JSON"
        ) from exc
    _require_json_shape(decoded)
    if type(decoded) is not dict or canonical_json_bytes(decoded) != payload:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace evidence payload is not one canonical JSON object"
        )
    try:
        evidence = NativeLinuxRuntimeClosureTraceEvidenceV2.from_dict(decoded)
    except Exception as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace evidence record is malformed, mutated, or misbound"
        ) from exc
    if type(evidence) is not NativeLinuxRuntimeClosureTraceEvidenceV2:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace evidence parser returned an inexact type"
        )
    return evidence


def _normalized_absolute_path(
    path: object,
    *,
    label: str,
    allow_root: bool = False,
) -> Path:
    if (
        type(path) is not type(Path())
        or not path.is_absolute()
        or path.as_posix().startswith("//")
        or (path.name in {"", ".", ".."} and not (allow_root and path == Path("/")))
    ):
        raise NativeLinuxRuntimeClosureTraceV2Error(f"{label} must be one exact absolute Path")
    _require_absolute_path(path.as_posix(), field=label, allow_root=allow_root)
    return path


def _require_no_symlink_components(path: Path, *, allow_missing_leaf: bool) -> os.stat_result:
    cursor = Path(path.anchor)
    components = path.parts[1:]
    last: os.stat_result | None = None
    for index, component in enumerate(components):
        cursor = cursor / component
        try:
            last = cursor.lstat()
        except FileNotFoundError:
            if allow_missing_leaf and index == len(components) - 1:
                break
            raise NativeLinuxRuntimeClosureTraceV2Error(
                f"trace evidence path component is unavailable: {cursor}"
            )
        except OSError as exc:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                f"trace evidence path component cannot be inspected: {cursor}"
            ) from exc
        if stat.S_ISLNK(last.st_mode):
            raise NativeLinuxRuntimeClosureTraceV2Error(
                f"trace evidence path contains a symbolic link: {cursor}"
            )
    if last is None:
        raise NativeLinuxRuntimeClosureTraceV2Error("trace evidence path has no parent")
    return last


def _private_parent(path: Path) -> tuple[Path, str, int, tuple[int, ...]]:
    selected = _normalized_absolute_path(path, label="trace evidence path")
    parent = selected.parent
    _require_no_symlink_components(parent, allow_missing_leaf=False)
    try:
        named = parent.stat(follow_symlinks=False)
    except OSError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace evidence parent is unavailable"
        ) from exc
    if (
        not stat.S_ISDIR(named.st_mode)
        or named.st_uid != os.geteuid()
        or stat.S_IMODE(named.st_mode) != 0o700
    ):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace evidence parent must be current-user-owned mode-0700"
        )
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(parent, flags)
    except OSError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace evidence parent cannot be opened"
        ) from exc
    observed = os.fstat(descriptor)
    identity = _trace_evidence_parent_identity(named)
    if identity != _trace_evidence_parent_identity(observed):
        os.close(descriptor)
        raise NativeLinuxRuntimeClosureTraceV2Error("trace evidence parent changed while opening")
    return parent, selected.name, descriptor, identity


def _safe_file_identity(
    metadata: os.stat_result,
    *,
    size: int | None = None,
    link_count: int = 1,
) -> tuple[int, ...]:
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o400
        or metadata.st_nlink != link_count
        or (size is not None and metadata.st_size != size)
    ):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace evidence file must be one current-user-owned mode-0400 "
            f"regular file with link count {link_count}"
        )
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _trace_evidence_parent_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
    )


def _require_trace_evidence_parent_stable(
    parent: Path,
    descriptor: int,
    expected_identity: tuple[int, ...],
) -> None:
    named = _require_no_symlink_components(parent, allow_missing_leaf=False)
    try:
        opened = os.fstat(descriptor)
    except OSError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace evidence parent identity became unavailable"
        ) from exc
    for observed in (named, opened):
        if (
            not stat.S_ISDIR(observed.st_mode)
            or observed.st_uid != os.geteuid()
            or stat.S_IMODE(observed.st_mode) != 0o700
        ):
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "trace evidence parent must remain current-user-owned mode-0700"
            )
    if (
        _trace_evidence_parent_identity(named) != expected_identity
        or _trace_evidence_parent_identity(opened) != expected_identity
    ):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace evidence parent path was substituted"
        )


def _require_trace_evidence_payload_at_v2(
    parent_descriptor: int,
    name: str,
    descriptor: int,
    payload: bytes,
    *,
    expected_link_count: int,
) -> None:
    """Require one named descriptor to retain the exact frozen payload."""

    before = os.fstat(descriptor)
    named_before = os.stat(
        name,
        dir_fd=parent_descriptor,
        follow_symlinks=False,
    )
    identity = _safe_file_identity(
        before,
        size=len(payload),
        link_count=expected_link_count,
    )
    if _safe_file_identity(
        named_before,
        size=len(payload),
        link_count=expected_link_count,
    ) != identity:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace evidence named target differs from its opened descriptor"
        )
    os.lseek(descriptor, 0, os.SEEK_SET)
    offset = 0
    while offset < len(payload):
        chunk = os.read(
            descriptor,
            min(len(payload) - offset, _READ_CHUNK_BYTES),
        )
        if not chunk or chunk != payload[offset : offset + len(chunk)]:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "trace evidence payload readback differs from input"
            )
        offset += len(chunk)
    if os.read(descriptor, 1):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace evidence payload grew during readback"
        )
    after = os.fstat(descriptor)
    named_after = os.stat(
        name,
        dir_fd=parent_descriptor,
        follow_symlinks=False,
    )
    if (
        _safe_file_identity(
            after,
            size=len(payload),
            link_count=expected_link_count,
        )
        != identity
        or _safe_file_identity(
            named_after,
            size=len(payload),
            link_count=expected_link_count,
        )
        != identity
    ):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace evidence target changed during payload readback"
        )


def _write_native_linux_runtime_closure_trace_evidence_at_v2(
    *,
    parent: Path,
    name: str,
    parent_descriptor: int,
    parent_identity: tuple[int, ...],
    payload: bytes,
) -> None:
    """Publish trace evidence through a non-destructive mode-gated commit."""

    try:
        publish_mode_gated_file_v2(
            parent_descriptor=parent_descriptor,
            name=name,
            payload=payload,
            maximum_bytes=MAX_NATIVE_LINUX_RUNTIME_TRACE_EVIDENCE_V2_BYTES,
            label="runtime-closure trace evidence",
            require_parent_stable=lambda: _require_trace_evidence_parent_stable(
                parent,
                parent_descriptor,
                parent_identity,
            ),
        )
    except ModeGatedPublicationV2Error as exc:
        if isinstance(exc.__cause__, FileExistsError):
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "trace evidence target already exists"
            ) from exc
        if exc.commit_may_be_visible:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "trace evidence commit outcome is ambiguous; the final target "
                "was preserved and requires independent verification"
            ) from exc
        if exc.target_created:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "trace evidence publication failed before commit; its mode-0600 "
                "incomplete target was preserved"
            ) from exc
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace evidence target could not be published safely"
        ) from exc


def write_native_linux_runtime_closure_trace_evidence_v2(
    path: Path,
    evidence: NativeLinuxRuntimeClosureTraceEvidenceV2,
) -> Path:
    """Durably publish one trace-only record through a mode-gated commit."""

    payload = native_linux_runtime_closure_trace_evidence_v2_bytes(evidence)
    parent, name, parent_fd, parent_identity = _private_parent(path)
    try:
        _write_native_linux_runtime_closure_trace_evidence_at_v2(
            parent=parent,
            name=name,
            parent_descriptor=parent_fd,
            parent_identity=parent_identity,
            payload=payload,
        )
    finally:
        try:
            os.close(parent_fd)
        except OSError:
            # The helper completed all durability checks or preserved an
            # explicitly incomplete/ambiguous final target. This read-only
            # close has no pending data and cannot change that result.
            pass
    return parent / name


def read_native_linux_runtime_closure_trace_evidence_v2(
    path: Path,
) -> NativeLinuxRuntimeClosureTraceEvidenceV2:
    """Boundedly read, stability-check, and replay one evidence file."""

    parent, name, parent_fd, parent_identity = _private_parent(path)
    descriptor: int | None = None
    try:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(name, flags, dir_fd=parent_fd)
        before = os.fstat(descriptor)
        identity = _safe_file_identity(before)
        if (
            before.st_size <= 0
            or before.st_size > MAX_NATIVE_LINUX_RUNTIME_TRACE_EVIDENCE_V2_BYTES
        ):
            raise NativeLinuxRuntimeClosureTraceV2Error("trace evidence file size is unsafe")
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
            if not chunk:
                raise NativeLinuxRuntimeClosureTraceV2Error("trace evidence file ended early")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise NativeLinuxRuntimeClosureTraceV2Error("trace evidence file grew while reading")
        after = os.fstat(descriptor)
        if _safe_file_identity(after, size=before.st_size) != identity:
            raise NativeLinuxRuntimeClosureTraceV2Error("trace evidence changed while reading")
        evidence = parse_native_linux_runtime_closure_trace_evidence_v2(b"".join(chunks))
        named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        observed_parent = os.fstat(parent_fd)
        if (
            _safe_file_identity(named, size=before.st_size) != identity
            or parent_identity
            != _trace_evidence_parent_identity(observed_parent)
        ):
            raise NativeLinuxRuntimeClosureTraceV2Error("trace evidence path or parent changed")
        _require_trace_evidence_parent_stable(
            parent,
            parent_fd,
            parent_identity,
        )
        return evidence
    except NativeLinuxRuntimeClosureTraceV2Error:
        raise
    except OSError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace evidence file cannot be read safely"
        ) from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
        os.close(parent_fd)


def recheck_native_linux_runtime_closure_trace_evidence_v2(
    evidence: NativeLinuxRuntimeClosureTraceEvidenceV2,
) -> NativeLinuxRuntimeClosureTraceEvidenceV2:
    """Rehash every retained observed file and the tracer against the live host."""

    if type(evidence) is not NativeLinuxRuntimeClosureTraceEvidenceV2:
        raise NativeLinuxRuntimeClosureTraceV2Error("live recheck requires exact evidence")
    native_linux_runtime_closure_trace_evidence_v2_bytes(evidence)
    executable_files = (
        (evidence.tracer_file,)
        if evidence.launcher_file is None
        else (evidence.tracer_file, evidence.launcher_file)
    )
    for expected in (*executable_files, *evidence.observed_files):
        try:
            observed = _capture_regular_file(Path(expected.absolute_path))
        except NativeLinuxRuntimeClosureTraceV2Error as exc:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                f"live trace file recheck failed: {expected.absolute_path}"
            ) from exc
        if observed != expected:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                f"live trace file identity changed: {expected.absolute_path}"
            )
    return evidence


def _require_live_private_directory(path: Path, *, label: str) -> Path:
    selected = _normalized_absolute_path(path, label=label).resolve(strict=True)
    metadata = selected.stat(follow_symlinks=False)
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            f"{label} must be current-user-owned mode-0700"
        )
    return selected


def _require_live_trace_cwd(path: Path) -> Path:
    selected = _normalized_absolute_path(
        path,
        label="trace cwd",
        allow_root=True,
    ).resolve(strict=True)
    _require_absolute_path(
        selected.as_posix(),
        field="trace cwd",
        allow_root=True,
    )
    metadata = selected.stat(follow_symlinks=False)
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid not in {0, os.geteuid()}
        or bool(stat.S_IMODE(metadata.st_mode) & 0o022)
    ):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace cwd must be root/current-user-owned and not group/world writable"
        )
    return selected


def _trace_output_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _trace_output_directory_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
    )


def _open_pinned_trace_cwd(directory: Path) -> tuple[int, tuple[int, ...]]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor = -1
    try:
        named = directory.lstat()
        descriptor = os.open(directory, flags)
        opened = os.fstat(descriptor)
    except OSError as exc:
        if descriptor >= 0:
            try:
                os.close(descriptor)
            except OSError:
                pass
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace cwd cannot be pinned"
        ) from exc
    identity = _trace_output_directory_identity(opened)
    if (
        _trace_output_directory_identity(named) != identity
        or not stat.S_ISDIR(opened.st_mode)
        or opened.st_uid not in {0, os.geteuid()}
        or bool(stat.S_IMODE(opened.st_mode) & 0o022)
    ):
        os.close(descriptor)
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace cwd changed while being pinned"
        )
    return descriptor, identity


def _require_pinned_trace_cwd_stable(
    directory: Path,
    descriptor: int,
    identity: tuple[int, ...],
) -> None:
    try:
        named = directory.lstat()
        opened = os.fstat(descriptor)
    except OSError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace cwd identity cannot be inspected"
        ) from exc
    if (
        _trace_output_directory_identity(named) != identity
        or _trace_output_directory_identity(opened) != identity
        or not stat.S_ISDIR(opened.st_mode)
        or opened.st_uid not in {0, os.geteuid()}
        or bool(stat.S_IMODE(opened.st_mode) & 0o022)
    ):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace cwd path was substituted"
        )


def _require_trace_output_directory_stable(
    directory: Path,
    descriptor: int,
    expected_identity: tuple[int, ...],
) -> None:
    try:
        named = directory.lstat()
        opened = os.fstat(descriptor)
    except OSError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "strace output directory identity cannot be inspected"
        ) from exc
    for observed in (named, opened):
        if (
            not stat.S_ISDIR(observed.st_mode)
            or observed.st_uid != os.geteuid()
            or stat.S_IMODE(observed.st_mode) != 0o700
        ):
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "strace output directory identity is unsafe"
            )
    if (
        _trace_output_directory_identity(named) != expected_identity
        or _trace_output_directory_identity(opened) != expected_identity
    ):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "strace output directory path was substituted"
        )


def _open_trace_output_directory(directory: Path) -> tuple[int, tuple[int, ...]]:
    selected = _normalized_absolute_path(
        directory,
        label="strace output directory",
    )
    try:
        named = selected.lstat()
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(selected, flags)
    except OSError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "strace output directory cannot be pinned"
        ) from exc
    identity = _trace_output_directory_identity(named)
    try:
        _require_trace_output_directory_stable(selected, descriptor, identity)
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor, identity


def _create_trace_output_directory(
    scratch: Path,
) -> tuple[str, Path, int, tuple[int, ...], int, tuple[int, ...]]:
    """Reserve and pin one unpredictable child below an exact scratch root."""

    scratch_descriptor, scratch_identity = _open_trace_output_directory(scratch)
    name: str | None = None
    try:
        for _ in range(128):
            candidate = f".proofgraph-runtime-trace-{secrets.token_hex(16)}"
            try:
                os.mkdir(candidate, 0o700, dir_fd=scratch_descriptor)
            except FileExistsError:
                continue
            name = candidate
            break
        if name is None:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "cannot reserve a unique strace output directory"
            )
        directory = scratch / name
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(name, flags, dir_fd=scratch_descriptor)
        except OSError as exc:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "new strace output directory cannot be pinned; the caller's "
                "umask must retain owner read/search permission"
            ) from exc
        try:
            # Normalize owner bits through the pinned inode. A caller whose
            # process umask removes owner search/read permission may prevent
            # the initial open and is rejected without touching another name.
            os.fchmod(descriptor, 0o700)
            identity = _trace_output_directory_identity(os.fstat(descriptor))
            _require_trace_output_directory_stable(directory, descriptor, identity)
            _require_trace_output_directory_stable(
                scratch,
                scratch_descriptor,
                scratch_identity,
            )
            named = os.stat(name, dir_fd=scratch_descriptor, follow_symlinks=False)
            if _trace_output_directory_identity(named) != identity:
                raise NativeLinuxRuntimeClosureTraceV2Error(
                    "new strace output directory differs from its pinned inode"
                )
            return (
                name,
                directory,
                scratch_descriptor,
                scratch_identity,
                descriptor,
                identity,
            )
        except BaseException:
            os.close(descriptor)
            raise
    except BaseException:
        os.close(scratch_descriptor)
        raise


def _cleanup_trace_output_directory(
    *,
    scratch: Path,
    scratch_descriptor: int,
    scratch_identity: tuple[int, ...],
    directory_name: str,
    directory: Path,
    directory_descriptor: int,
    directory_identity: tuple[int, ...],
    prefix: Path,
) -> None:
    """Boundedly remove only the exact private trace files created here.

    This is temporary, authority-inert evidence collection. Cleanup first
    proves both pinned directory capabilities and the complete bounded member
    inventory. Any unexpected name or substitution leaves the residue in
    place and fails the capture rather than recursively deleting a path.
    """

    _require_trace_output_directory_stable(
        scratch,
        scratch_descriptor,
        scratch_identity,
    )
    _require_trace_output_directory_stable(
        directory,
        directory_descriptor,
        directory_identity,
    )
    named_directory = os.stat(
        directory_name,
        dir_fd=scratch_descriptor,
        follow_symlinks=False,
    )
    if _trace_output_directory_identity(named_directory) != directory_identity:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "strace output directory changed before cleanup"
        )
    entries = _inspect_trace_output_directory(
        prefix,
        directory_descriptor=directory_descriptor,
        directory_identity=directory_identity,
    )
    for path, _suffix, expected_size, expected_identity in entries:
        current = os.stat(
            path.name,
            dir_fd=directory_descriptor,
            follow_symlinks=False,
        )
        if (
            _trace_output_identity(current) != expected_identity
            or current.st_size != expected_size
        ):
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "strace output changed before bounded cleanup"
            )
    for path, _suffix, _expected_size, expected_identity in entries:
        current = os.stat(
            path.name,
            dir_fd=directory_descriptor,
            follow_symlinks=False,
        )
        if _trace_output_identity(current) != expected_identity:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "strace output changed during bounded cleanup"
            )
        os.unlink(path.name, dir_fd=directory_descriptor)
    if _inspect_trace_output_directory(
        prefix,
        directory_descriptor=directory_descriptor,
        directory_identity=directory_identity,
    ):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "strace output directory is not empty after bounded cleanup"
        )
    os.fsync(directory_descriptor)
    _require_trace_output_directory_stable(
        scratch,
        scratch_descriptor,
        scratch_identity,
    )
    named_directory = os.stat(
        directory_name,
        dir_fd=scratch_descriptor,
        follow_symlinks=False,
    )
    if _trace_output_directory_identity(named_directory) != directory_identity:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "strace output directory changed before final cleanup"
        )
    os.rmdir(directory_name, dir_fd=scratch_descriptor)
    os.fsync(scratch_descriptor)
    try:
        os.stat(
            directory_name,
            dir_fd=scratch_descriptor,
            follow_symlinks=False,
        )
    except FileNotFoundError:
        pass
    else:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "strace output directory remained after bounded cleanup"
        )
    _require_trace_output_directory_stable(
        scratch,
        scratch_descriptor,
        scratch_identity,
    )


def _inspect_trace_output_directory(
    prefix: Path,
    *,
    directory_descriptor: int | None = None,
    directory_identity: tuple[int, ...] | None = None,
) -> tuple[tuple[Path, str, int, tuple[int, ...]], ...]:
    if (directory_descriptor is None) != (directory_identity is None):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "strace output directory capability is incomplete"
        )
    owned_descriptor: int | None = None
    if directory_descriptor is None:
        owned_descriptor, selected_identity = _open_trace_output_directory(prefix.parent)
        selected_descriptor = owned_descriptor
    else:
        selected_descriptor = directory_descriptor
        selected_identity = directory_identity
    entries: list[tuple[Path, str, int, tuple[int, ...]]] = []
    aggregate = 0
    try:
        _require_trace_output_directory_stable(
            prefix.parent,
            selected_descriptor,
            selected_identity,  # type: ignore[arg-type]
        )
        try:
            with os.scandir(selected_descriptor) as directory_entries:
                for entry in directory_entries:
                    if len(entries) >= MAX_NATIVE_LINUX_RUNTIME_TRACE_STREAMS_V2:
                        raise NativeLinuxRuntimeClosureTraceV2Error(
                            "strace output file count exceeds its hard bound"
                        )
                    entry_name = entry.name
                    expected_prefix = prefix.name + "."
                    if not entry_name.startswith(expected_prefix):
                        raise NativeLinuxRuntimeClosureTraceV2Error(
                            "strace created an unexpected output name"
                        )
                    suffix = entry_name.removeprefix(expected_prefix)
                    if _STREAM_ID_RE.fullmatch(suffix) is None:
                        raise NativeLinuxRuntimeClosureTraceV2Error(
                            "strace created an unexpected output name"
                        )
                    metadata = os.stat(
                        entry_name,
                        dir_fd=selected_descriptor,
                        follow_symlinks=False,
                    )
                    if (
                        not stat.S_ISREG(metadata.st_mode)
                        or metadata.st_uid != os.geteuid()
                        or metadata.st_nlink != 1
                        or bool(stat.S_IMODE(metadata.st_mode) & 0o022)
                        or metadata.st_size < 0
                        or metadata.st_size
                        > MAX_NATIVE_LINUX_RUNTIME_TRACE_STREAM_BYTES_V2
                    ):
                        raise NativeLinuxRuntimeClosureTraceV2Error(
                            "strace output file identity is unsafe"
                        )
                    aggregate += metadata.st_size
                    if aggregate > MAX_NATIVE_LINUX_RUNTIME_TRACE_AGGREGATE_BYTES_V2:
                        raise NativeLinuxRuntimeClosureTraceV2Error(
                            "strace output exceeds aggregate bound"
                        )
                    entries.append(
                        (
                            prefix.parent / entry_name,
                            suffix,
                            metadata.st_size,
                            _trace_output_identity(metadata),
                        )
                    )
        except NativeLinuxRuntimeClosureTraceV2Error:
            raise
        except OSError as exc:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "strace output directory cannot be inspected"
            ) from exc
        _require_trace_output_directory_stable(
            prefix.parent,
            selected_descriptor,
            selected_identity,  # type: ignore[arg-type]
        )
        return tuple(sorted(entries, key=lambda item: int(item[1])))
    finally:
        if owned_descriptor is not None:
            os.close(owned_descriptor)


def _collect_trace_streams(
    prefix: Path,
    *,
    directory_descriptor: int | None = None,
    directory_identity: tuple[int, ...] | None = None,
    deadline: float | None = None,
) -> dict[str, bytes]:
    if (directory_descriptor is None) != (directory_identity is None):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "strace output directory capability is incomplete"
        )
    owned_descriptor: int | None = None
    if directory_descriptor is None:
        owned_descriptor, selected_identity = _open_trace_output_directory(prefix.parent)
        selected_descriptor = owned_descriptor
    else:
        selected_descriptor = directory_descriptor
        selected_identity = directory_identity
    streams: dict[str, bytes] = {}
    aggregate = 0
    try:
        entries = _inspect_trace_output_directory(
            prefix,
            directory_descriptor=selected_descriptor,
            directory_identity=selected_identity,
        )
        for path, suffix, expected_size, expected_identity in entries:
            _require_postprocess_deadline(deadline)
            descriptor: int | None = None
            try:
                named_before = os.stat(
                    path.name,
                    dir_fd=selected_descriptor,
                    follow_symlinks=False,
                )
                flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
                flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(
                    os, "O_NONBLOCK", 0
                )
                descriptor = os.open(path.name, flags, dir_fd=selected_descriptor)
                before = os.fstat(descriptor)
                identity = _trace_output_identity(before)
                if (
                    _trace_output_identity(named_before) != identity
                    or identity != expected_identity
                    or before.st_size != expected_size
                    or not stat.S_ISREG(before.st_mode)
                    or before.st_uid != os.geteuid()
                    or before.st_nlink != 1
                    or bool(stat.S_IMODE(before.st_mode) & 0o022)
                ):
                    raise NativeLinuxRuntimeClosureTraceV2Error(
                        "strace output changed before reading"
                    )
                chunks: list[bytes] = []
                remaining = before.st_size
                while remaining:
                    _require_postprocess_deadline(deadline)
                    chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
                    if not chunk:
                        raise NativeLinuxRuntimeClosureTraceV2Error(
                            "strace output ended early while reading"
                        )
                    chunks.append(chunk)
                    remaining -= len(chunk)
                if os.read(descriptor, 1):
                    raise NativeLinuxRuntimeClosureTraceV2Error(
                        "strace output grew while reading"
                    )
                after = os.fstat(descriptor)
                named_after = os.stat(
                    path.name,
                    dir_fd=selected_descriptor,
                    follow_symlinks=False,
                )
                if (
                    _trace_output_identity(after) != identity
                    or _trace_output_identity(named_after) != identity
                ):
                    raise NativeLinuxRuntimeClosureTraceV2Error(
                        "strace output changed while reading"
                    )
                payload = b"".join(chunks)
            except NativeLinuxRuntimeClosureTraceV2Error:
                raise
            except OSError as exc:
                raise NativeLinuxRuntimeClosureTraceV2Error(
                    "strace output cannot be read safely"
                ) from exc
            finally:
                if descriptor is not None:
                    os.close(descriptor)
            aggregate += len(payload)
            if aggregate > MAX_NATIVE_LINUX_RUNTIME_TRACE_AGGREGATE_BYTES_V2:
                raise NativeLinuxRuntimeClosureTraceV2Error(
                    "strace output exceeds aggregate bound"
                )
            streams[suffix] = payload
        _require_postprocess_deadline(deadline)
        if (
            _inspect_trace_output_directory(
                prefix,
                directory_descriptor=selected_descriptor,
                directory_identity=selected_identity,
            )
            != entries
        ):
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "strace output directory changed after reading"
            )
        if not streams:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "strace produced no per-process streams"
            )
        return streams
    finally:
        if owned_descriptor is not None:
            os.close(owned_descriptor)


def _exec_call_succeeded(line: str, *, label: str) -> bool:
    try:
        result = _SUCCESS_RESULT_RE.match(_syscall_result(line, label=label))
        return result is not None and int(result.group(1)) == 0
    except ValueError:
        return False


def _is_exact_target_handoff_line(line: str, *, command_path: str) -> bool:
    prefix = "execveat(3<"
    if not line.startswith(prefix):
        return False
    annotation_end = line.find(">", len(prefix))
    return (
        annotation_end >= 0
        and line[len(prefix) : annotation_end] == command_path
        and line[annotation_end + 1 :].startswith(', "",')
        and "AT_EMPTY_PATH" in line
        and _exec_call_succeeded(line, label="trace handoff target exec")
    )


def _is_exact_launcher_exec_line(line: str, *, launcher_descriptor: int) -> bool:
    return (
        line.startswith(f'execve("/proc/self/fd/{launcher_descriptor}",')
        and _exec_call_succeeded(line, label="trace handoff launcher exec")
    )


def _require_trace_capture_boundary(
    *,
    streams: tuple[NativeLinuxRuntimeTraceStreamV2, ...],
    command_path: str,
    trace_capture_profile: str,
    target_handoff_stream_id: str | None,
    target_handoff_line_number: int | None,
    launcher_file: NativeLinuxRuntimeTraceFileV2 | None,
    launcher_descriptor: int | None,
) -> None:
    if trace_capture_profile == NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_EXTERNAL_CAPTURE_V2:
        if (
            target_handoff_stream_id is not None
            or target_handoff_line_number is not None
            or launcher_file is not None
            or launcher_descriptor is not None
        ):
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "external trace capture must not claim ProofGraph launcher or "
                "handoff facts"
            )
        return
    if trace_capture_profile != NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_CLEAN_HANDOFF_V2:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace capture profile is unsupported"
        )
    if (
        type(target_handoff_stream_id) is not str
        or _STREAM_ID_RE.fullmatch(target_handoff_stream_id) is None
        or type(target_handoff_line_number) is not int
        or target_handoff_line_number < 2
        or type(launcher_file) is not NativeLinuxRuntimeTraceFileV2
        or type(launcher_descriptor) is not int
        or not 3 <= launcher_descriptor <= _MAX_LINUX_FILE_DESCRIPTOR
    ):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "descriptor-clean trace handoff boundary is malformed"
        )
    selected = next(
        (item for item in streams if item.stream_id == target_handoff_stream_id),
        None,
    )
    if selected is None:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace handoff boundary references an absent stream"
        )
    try:
        lines = selected.payload.decode("ascii", errors="strict").splitlines()
    except UnicodeError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace handoff stream is not escaped ASCII"
        ) from exc
    if target_handoff_line_number > len(lines):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace handoff boundary exceeds its stream"
        )
    boundary_index = target_handoff_line_number - 1
    boundary = _line_body(lines[boundary_index])
    if not _is_exact_target_handoff_line(boundary, command_path=command_path):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace handoff boundary is not the exact successful target exec"
        )
    if not lines or not _is_exact_launcher_exec_line(
        _line_body(lines[0]),
        launcher_descriptor=launcher_descriptor,
    ):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace handoff boundary lacks its exact initial descriptor-bound "
            "launcher exec"
        )


def _locate_target_handoff(
    streams: Mapping[str, bytes],
    *,
    launcher_descriptor: int,
    command_path: Path,
) -> tuple[str, int]:
    """Locate the exact live handoff while retaining every raw trace byte.

    The handoff is a single process and never forks.  Its initial descriptor-
    path Python exec and later successful ``execveat(AT_EMPTY_PATH)`` therefore
    identify exactly one root stream.  The returned line number is one-based.
    """

    if (
        type(launcher_descriptor) is not int
        or launcher_descriptor < 3
        or type(command_path) is not type(Path())
        or not command_path.is_absolute()
    ):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace handoff identity is invalid"
        )
    selected: tuple[str, int] | None = None
    for stream_id, payload in streams.items():
        try:
            raw_lines = payload.decode("ascii", errors="strict").splitlines()
        except UnicodeError as exc:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "trace handoff stream is not escaped ASCII"
            ) from exc
        if not raw_lines or not _is_exact_launcher_exec_line(
            _line_body(raw_lines[0]),
            launcher_descriptor=launcher_descriptor,
        ):
            continue
        for line_index, raw_line in enumerate(raw_lines[1:], start=1):
            line = _line_body(raw_line)
            if not _is_exact_target_handoff_line(
                line,
                command_path=command_path.as_posix(),
            ):
                continue
            if selected is not None:
                raise NativeLinuxRuntimeClosureTraceV2Error(
                    "trace contains multiple initial target handoffs"
                )
            selected = (stream_id, line_index + 1)
            break
    if selected is None:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace did not retain the exact descriptor-bound target handoff"
        )
    return selected


@dataclass(slots=True)
class _TraceProcessGroupLifecycle:
    """Track whether a tracer can still reach its private output directory.

    ``launch_attempted`` becomes true before entering ``Popen``.  An
    asynchronous exception can otherwise arrive after the OS creates a child
    but before Python returns its identity, and pathname cleanup could remove
    trace output from beneath that untracked process.
    """

    launch_attempted: bool = False
    started: bool = False
    absence_proven: bool = True

    def mark_launch_attempted(self) -> None:
        if self.launch_attempted:
            raise AssertionError("strace launch was attempted more than once")
        self.launch_attempted = True
        self.absence_proven = False

    def mark_started(self) -> None:
        if not self.launch_attempted:
            raise AssertionError("strace started before its launch attempt was marked")
        self.started = True

    def mark_absent(self) -> None:
        if not self.started:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "cannot prove absence for a strace process whose identity was not captured"
            )
        self.absence_proven = True

    @property
    def cleanup_safe(self) -> bool:
        return not self.launch_attempted or self.absence_proven


def _kill_and_reap_trace_process(
    process: subprocess.Popen[bytes],
    *,
    lifecycle: _TraceProcessGroupLifecycle | None = None,
) -> int:
    """Kill/reap strace and prove its complete process group is absent."""

    termination_error: BaseException | None = None
    leader_reap_error: BaseException | None = None
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError as exc:
        termination_error = exc
        if process.poll() is None:
            try:
                process.kill()
            except OSError as fallback:
                termination_error = fallback
    try:
        return_code = process.wait(timeout=10)
    except subprocess.TimeoutExpired as exc:
        leader_reap_error = exc
        try:
            process.kill()
            return_code = process.wait(timeout=10)
            leader_reap_error = None
        except (OSError, subprocess.TimeoutExpired) as fallback:
            leader_reap_error = fallback
            return_code = process.returncode if process.returncode is not None else 255
    except OSError as exc:
        leader_reap_error = exc
        return_code = process.returncode if process.returncode is not None else 255

    deadline = time.monotonic() + 10.0
    while True:
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            if lifecycle is not None:
                lifecycle.mark_absent()
            break
        except PermissionError as exc:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "cannot prove the strace process group was removed"
            ) from exc
        except OSError as exc:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "cannot inspect the strace process group after termination"
            ) from exc
        if time.monotonic() >= deadline:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "strace process group remained after bounded termination"
            ) from termination_error
        time.sleep(0.01)
    if leader_reap_error is not None:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "strace process could not be reaped after SIGKILL"
        ) from leader_reap_error
    return return_code


def _require_trace_process_group_absent(
    process: subprocess.Popen[bytes],
    *,
    lifecycle: _TraceProcessGroupLifecycle,
) -> None:
    try:
        os.killpg(process.pid, 0)
    except ProcessLookupError:
        lifecycle.mark_absent()
        return
    except PermissionError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "cannot prove the strace process group was removed"
        ) from exc
    except OSError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "cannot inspect the strace process group"
        ) from exc
    failure = NativeLinuxRuntimeClosureTraceV2Error(
        "strace left a residual process-group member"
    )
    try:
        _kill_and_reap_trace_process(process, lifecycle=lifecycle)
    except BaseException as teardown_failure:
        failure.add_note(
            "residual strace process-group termination/revalidation also failed: "
            f"{teardown_failure!r}"
        )
    raise failure


def _bounded_process_output(
    process: subprocess.Popen[bytes],
    *,
    maximum_bytes: int,
    deadline: float,
    label: str,
) -> bytes:
    if process.stdout is None:
        raise NativeLinuxRuntimeClosureTraceV2Error(f"{label} output pipe is absent")
    descriptor = process.stdout.fileno()
    try:
        os.set_blocking(descriptor, False)
    except OSError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            f"{label} output pipe cannot be bounded"
        ) from exc
    chunks: list[bytes] = []
    size = 0
    while True:
        if time.monotonic() >= deadline:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                f"{label} exceeded its hard time bound"
            )
        try:
            chunk = os.read(
                descriptor,
                min(_READ_CHUNK_BYTES, maximum_bytes + 1 - size),
            )
        except BlockingIOError:
            time.sleep(0.01)
            continue
        except OSError as exc:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                f"{label} output cannot be read safely"
            ) from exc
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
        if size > maximum_bytes:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                f"{label} output exceeds its hard byte bound"
            )
    return b"".join(chunks)


def _parse_strace_version_output(payload: bytes) -> tuple[int, int, int]:
    if type(payload) is not bytes or not payload or len(payload) > (
        _STRACE_VERSION_OUTPUT_BYTES
    ):
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "pinned strace version output is absent or excessive"
        )
    try:
        text = payload.decode("ascii", errors="strict")
    except UnicodeError as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "pinned strace version output is not exact ASCII"
        ) from exc
    match = re.match(
        r"\Astrace -- version ([0-9]{1,6})\.([0-9]{1,6})"
        r"(?:\.([0-9]{1,6}))?(?:\n|\Z)",
        text,
    )
    if match is None:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "pinned tracer did not report a canonical strace version"
        )
    version = tuple(int(value or "0") for value in match.groups())
    if version[:2] < _MINIMUM_STRACE_VERSION:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "pinned strace must be version 6.6 or newer"
        )
    return version  # type: ignore[return-value]


def _require_pinned_strace_version(
    *,
    descriptor: int,
    tracer_path: Path,
) -> tuple[int, int, int]:
    """Execute and bound ``--version`` through the exact pinned tracer fd."""

    lifecycle = _TraceProcessGroupLifecycle()
    process: subprocess.Popen[bytes] | None = None
    deadline = time.monotonic() + _STRACE_VERSION_TIMEOUT_SECONDS
    try:
        lifecycle.mark_launch_attempted()
        process = subprocess.Popen(
            (tracer_path.as_posix(), "--version"),
            executable=f"/proc/self/fd/{descriptor}",
            env={"LC_ALL": "C", "PATH": ""},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
            pass_fds=(descriptor,),
            umask=0o077,
        )
        lifecycle.mark_started()
        payload = _bounded_process_output(
            process,
            maximum_bytes=_STRACE_VERSION_OUTPUT_BYTES,
            deadline=deadline,
            label="pinned strace version probe",
        )
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "pinned strace version probe exceeded its hard time bound"
            )
        try:
            return_code = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "pinned strace version probe exceeded its hard time bound"
            ) from exc
        _require_trace_process_group_absent(process, lifecycle=lifecycle)
        if return_code != 0:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "pinned strace version probe failed"
            )
        return _parse_strace_version_output(payload)
    except BaseException:
        primary = sys.exception()
        if process is not None and not lifecycle.absence_proven:
            try:
                if not lifecycle.started:
                    # Assignment completed, so the returned identity is stable
                    # even if interruption landed before the next statement.
                    lifecycle.mark_started()
                if process.poll() is None:
                    _kill_and_reap_trace_process(process, lifecycle=lifecycle)
                else:
                    process.wait()
                    _require_trace_process_group_absent(
                        process,
                        lifecycle=lifecycle,
                    )
            except BaseException as cleanup_failure:
                if primary is not None:
                    primary.add_note(
                        "pinned strace version-probe cleanup also failed: "
                        f"{cleanup_failure!r}"
                    )
        elif primary is not None and not lifecycle.cleanup_safe:
            primary.add_note(
                "pinned strace version-probe launch identity was not captured; "
                "process-group absence is unproven"
            )
        raise
    finally:
        if process is not None and process.stdout is not None:
            try:
                process.stdout.close()
            except OSError:
                pass


def _require_live_command_matches_candidate(
    *,
    candidate: NativeLinuxVerifierCandidateV2,
    executable: Path,
    deadline: float | None = None,
) -> NativeLinuxRuntimeTraceFileV2:
    observed = _capture_regular_file(executable, deadline=deadline)
    _require_trace_file_matches_candidate_critical(
        candidate=candidate,
        observed=observed,
        label="live trace command",
    )
    return observed


def _require_live_candidate_environment(
    candidate: NativeLinuxVerifierCandidateV2,
) -> None:
    try:
        require_current_verification_environment_v2(candidate.environment_manifest)
    except Exception as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "live native Linux host or declared toolchain differs from the candidate"
        ) from exc


def _require_live_operator_python(candidate: NativeLinuxVerifierCandidateV2) -> None:
    expected = candidate.deployment_configuration.configuration["launcher_python"][
        "path"
    ]
    try:
        observed = Path(sys.executable).resolve(strict=True).as_posix()
    except (OSError, RuntimeError) as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "runtime-closure trace operator Python is unavailable"
        ) from exc
    if observed != expected:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "runtime-closure trace operator is not running under the candidate launcher"
        )


def capture_native_linux_runtime_closure_trace_evidence_v2(
    *,
    candidate: NativeLinuxVerifierCandidateV2,
    tracer_path: Path,
    command: tuple[str, ...],
    trace_cwd: Path,
    scratch_root: Path,
    timeout_seconds: int,
    trace_environment: tuple[
        tuple[str, str], ...
    ] = DEFAULT_NATIVE_LINUX_RUNTIME_TRACE_ENVIRONMENT_V2,
) -> NativeLinuxRuntimeClosureTraceEvidenceV2:
    """Run bounded ``strace -ff`` discovery and return authority-inert evidence."""

    if sys.platform != "linux" or os.name != "posix":
        raise NativeLinuxRuntimeClosureTraceV2Error("live runtime tracing requires native Linux")
    implementation_digest = (
        native_linux_runtime_closure_trace_operator_v2_implementation_digest()
    )
    if (
        type(timeout_seconds) is not int
        or not 1
        <= timeout_seconds
        <= MAX_NATIVE_LINUX_RUNTIME_TRACE_TIMEOUT_SECONDS_V2
    ):
        raise NativeLinuxRuntimeClosureTraceV2Error("trace timeout is outside its hard bound")
    _require_trace_environment(trace_environment, field="trace_environment")
    if type(command) is not tuple or not command:
        raise NativeLinuxRuntimeClosureTraceV2Error("trace command must be a nonempty tuple")
    _require_string_tuple(
        command,
        field="trace command",
        maximum=MAX_NATIVE_LINUX_RUNTIME_TRACE_COMMAND_ARGUMENTS_V2,
        sorted_unique=False,
    )
    if type(candidate) is not NativeLinuxVerifierCandidateV2:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace candidate must be exact native Linux V2"
        )
    try:
        candidate.require_valid_digest()
        reparsed = parse_verifier_candidate_v2(verifier_candidate_v2_bytes(candidate))
        _candidate_path_sets(candidate)
        executable_paths = _candidate_executable_paths(candidate)
    except Exception as exc:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace candidate is malformed or mutated"
        ) from exc
    if type(reparsed) is not NativeLinuxVerifierCandidateV2 or reparsed != candidate:
        raise NativeLinuxRuntimeClosureTraceV2Error("trace candidate is inexact")
    _require_live_operator_python(candidate)
    _require_live_candidate_environment(candidate)
    requested_executable = _normalized_absolute_path(
        Path(command[0]),
        label="trace command executable",
    )
    if requested_executable.as_posix() not in executable_paths:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace command executable is not an exact configured candidate executable path"
        )
    executable = requested_executable.resolve(strict=True)
    if executable != requested_executable:
        raise NativeLinuxRuntimeClosureTraceV2Error(
            "trace command executable does not resolve to its configured candidate path"
        )
    command_file = _require_live_command_matches_candidate(
        candidate=candidate,
        executable=executable,
    )
    normalized_command = (executable.as_posix(), *command[1:])
    tracer = _normalized_absolute_path(tracer_path, label="strace executable").resolve(strict=True)
    cwd = _require_live_trace_cwd(trace_cwd)
    scratch = _require_live_private_directory(scratch_root, label="trace scratch root")
    timed_out = False
    return_code = 255
    with ExitStack() as resources:
        command_descriptor, pinned_command_file = _open_pinned_trace_executable(
            executable,
            label="trace command executable",
        )
        resources.callback(os.close, command_descriptor)
        if pinned_command_file != command_file:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "trace command changed while acquiring its execution capability"
            )
        _require_pinned_elf_executable(
            command_descriptor,
            pinned_command_file,
            label="trace command executable",
        )
        tracer_descriptor, tracer_file = _open_pinned_trace_executable(
            tracer,
            label="strace executable",
        )
        resources.callback(os.close, tracer_descriptor)
        _require_pinned_elf_executable(
            tracer_descriptor,
            tracer_file,
            label="strace executable",
        )
        _require_pinned_strace_version(
            descriptor=tracer_descriptor,
            tracer_path=tracer,
        )
        launcher = Path(sys.executable).resolve(strict=True)
        launcher_descriptor, pinned_launcher_file = _open_pinned_trace_executable(
            launcher,
            label="trace handoff launcher Python",
        )
        resources.callback(os.close, launcher_descriptor)
        _require_pinned_elf_executable(
            launcher_descriptor,
            pinned_launcher_file,
            label="trace handoff launcher Python",
        )
        live_launcher_file = _require_live_command_matches_candidate(
            candidate=candidate,
            executable=launcher,
        )
        if pinned_launcher_file != live_launcher_file:
            raise NativeLinuxRuntimeClosureTraceV2Error(
                "trace handoff launcher changed while acquiring its capability"
            )
        handoff = Path(__file__).resolve().with_name(
            "_verification_trace_exec_handoff_v2.py"
        )
        handoff_descriptor, handoff_file = _open_pinned_trace_operator_source(
            handoff,
            label="trace exec handoff source",
        )
        resources.callback(os.close, handoff_descriptor)
        handoff_source = _read_pinned_trace_operator_source(
            handoff_descriptor,
            handoff_file,
        )
        cwd_descriptor, cwd_identity = _open_pinned_trace_cwd(cwd)
        resources.callback(os.close, cwd_descriptor)
        (
            trace_directory_name,
            trace_directory,
            scratch_descriptor,
            scratch_identity,
            trace_directory_fd,
            trace_directory_identity,
        ) = _create_trace_output_directory(scratch)
        prefix = trace_directory / "trace"
        process_lifecycle = _TraceProcessGroupLifecycle()
        try:
            target_environment_arguments: list[str] = [
                "--target-environment-count",
                str(len(trace_environment)),
            ]
            for key, value in trace_environment:
                target_environment_arguments.extend(
                    ("--target-environment", key, value)
                )
            argv = (
                tracer.as_posix(),
                "-ff",
                "-qq",
                "-yy",
                "--kill-on-exit",
                "-s",
                str(_STRACE_STRING_LIMIT),
                "-e",
                "trace=open,openat,openat2,chdir,fchdir,execve,execveat",
                "-o",
                f"/proc/self/fd/{trace_directory_fd}/{prefix.name}",
                "--",
                f"/proc/self/fd/{launcher_descriptor}",
                "-I",
                "-S",
                "-B",
                "-c",
                handoff_source,
                "--command-fd",
                str(command_descriptor),
                "--cwd-fd",
                str(cwd_descriptor),
                *target_environment_arguments,
                "--",
                *normalized_command,
            )
            process: subprocess.Popen[bytes] | None = None
            try:
                process_lifecycle.mark_launch_attempted()
                process = subprocess.Popen(
                    argv,
                    executable=f"/proc/self/fd/{tracer_descriptor}",
                    cwd="/",
                    env=dict(
                        _NATIVE_LINUX_RUNTIME_TRACE_BOOTSTRAP_ENVIRONMENT_V2
                    ),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                    close_fds=True,
                    pass_fds=(
                        tracer_descriptor,
                        trace_directory_fd,
                        launcher_descriptor,
                        command_descriptor,
                        cwd_descriptor,
                    ),
                    umask=0o077,
                )
                process_lifecycle.mark_started()
                started = time.monotonic()
                while process.poll() is None:
                    _inspect_trace_output_directory(
                        prefix,
                        directory_descriptor=trace_directory_fd,
                        directory_identity=trace_directory_identity,
                    )
                    _require_pinned_trace_cwd_stable(
                        cwd,
                        cwd_descriptor,
                        cwd_identity,
                    )
                    elapsed = time.monotonic() - started
                    if elapsed > timeout_seconds:
                        timed_out = True
                        break
                    time.sleep(0.01)
            except OSError as exc:
                raise NativeLinuxRuntimeClosureTraceV2Error(
                    "strace process could not start or be monitored"
                ) from exc
            finally:
                if process is not None:
                    lifecycle_primary = sys.exception()
                    try:
                        if not process_lifecycle.started:
                            # Popen returned a stable identity even if an
                            # interruption landed before mark_started.
                            process_lifecycle.mark_started()
                        if process.poll() is None:
                            return_code = _kill_and_reap_trace_process(
                                process,
                                lifecycle=process_lifecycle,
                            )
                        else:
                            return_code = process.wait()
                            _require_trace_process_group_absent(
                                process,
                                lifecycle=process_lifecycle,
                            )
                    except BaseException as lifecycle_failure:
                        if lifecycle_primary is None:
                            raise
                        lifecycle_primary.add_note(
                            "strace process-group termination/revalidation also "
                            f"failed: {lifecycle_failure!r}"
                        )
            postprocess_deadline = time.monotonic() + (
                MAX_NATIVE_LINUX_RUNTIME_TRACE_POSTPROCESS_SECONDS_V2
            )
            streams = _collect_trace_streams(
                prefix,
                directory_descriptor=trace_directory_fd,
                directory_identity=trace_directory_identity,
                deadline=postprocess_deadline,
            )
            handoff_stream_id, handoff_line_number = _locate_target_handoff(
                streams,
                launcher_descriptor=launcher_descriptor,
                command_path=executable,
            )
            _require_pinned_trace_cwd_stable(cwd, cwd_descriptor, cwd_identity)
            if not _trace_file_matches_metadata(
                tracer_file,
                os.fstat(tracer_descriptor),
            ):
                raise NativeLinuxRuntimeClosureTraceV2Error(
                    "pinned strace executable changed during capture"
                )
            if not _trace_file_matches_metadata(
                command_file,
                os.fstat(command_descriptor),
            ):
                raise NativeLinuxRuntimeClosureTraceV2Error(
                    "pinned trace command changed during capture"
                )
            if not _trace_file_matches_metadata(
                pinned_launcher_file,
                os.fstat(launcher_descriptor),
            ):
                raise NativeLinuxRuntimeClosureTraceV2Error(
                    "pinned trace handoff launcher changed during capture"
                )
            if not _trace_file_matches_metadata(
                handoff_file,
                os.fstat(handoff_descriptor),
            ):
                raise NativeLinuxRuntimeClosureTraceV2Error(
                    "pinned trace exec handoff changed during capture"
                )
            if _capture_regular_file(
                tracer,
                deadline=postprocess_deadline,
            ) != tracer_file:
                raise NativeLinuxRuntimeClosureTraceV2Error(
                    "strace executable identity changed during capture"
                )
            if _capture_regular_file(
                launcher,
                deadline=postprocess_deadline,
            ) != pinned_launcher_file:
                raise NativeLinuxRuntimeClosureTraceV2Error(
                    "trace handoff launcher identity changed during capture"
                )
            if _capture_regular_file(
                handoff,
                deadline=postprocess_deadline,
            ) != handoff_file:
                raise NativeLinuxRuntimeClosureTraceV2Error(
                    "trace exec handoff identity changed during capture"
                )
            _require_live_command_matches_candidate(
                candidate=candidate,
                executable=executable,
                deadline=postprocess_deadline,
            )
            _require_postprocess_deadline(postprocess_deadline)
            _require_live_candidate_environment(candidate)
            _require_postprocess_deadline(postprocess_deadline)
            evidence = build_native_linux_runtime_closure_trace_evidence_v2(
                candidate=candidate,
                tracer_file=tracer_file,
                launcher_file=pinned_launcher_file,
                launcher_descriptor=launcher_descriptor,
                command=normalized_command,
                trace_cwd=cwd,
                trace_environment=trace_environment,
                timeout_seconds=timeout_seconds,
                captured_at=_canonical_timestamp(datetime.now(timezone.utc)),
                command_return_code=return_code,
                timed_out=timed_out,
                trace_stream_payloads=streams,
                operator_implementation_digest=implementation_digest,
                trace_capture_profile=(
                    NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_CLEAN_HANDOFF_V2
                ),
                target_handoff_stream_id=handoff_stream_id,
                target_handoff_line_number=handoff_line_number,
                _postprocess_deadline=postprocess_deadline,
            )
            _require_postprocess_deadline(postprocess_deadline)
            if (
                native_linux_runtime_closure_trace_operator_v2_implementation_digest()
                != implementation_digest
            ):
                raise NativeLinuxRuntimeClosureTraceV2Error(
                    "runtime-closure trace operator changed during capture"
                )
            _require_postprocess_deadline(postprocess_deadline)
            return evidence
        finally:
            active_failure = sys.exception()
            cleanup_failure: BaseException | None = None
            if not process_lifecycle.cleanup_safe:
                cleanup_failure = NativeLinuxRuntimeClosureTraceV2Error(
                    "strace output residue was preserved because process-group "
                    "absence was not established"
                )
            else:
                try:
                    _cleanup_trace_output_directory(
                        scratch=scratch,
                        scratch_descriptor=scratch_descriptor,
                        scratch_identity=scratch_identity,
                        directory_name=trace_directory_name,
                        directory=trace_directory,
                        directory_descriptor=trace_directory_fd,
                        directory_identity=trace_directory_identity,
                        prefix=prefix,
                    )
                except BaseException as exc:
                    cleanup_failure = exc
            for descriptor in (trace_directory_fd, scratch_descriptor):
                try:
                    os.close(descriptor)
                except BaseException as exc:
                    if cleanup_failure is None:
                        cleanup_failure = exc
            if cleanup_failure is not None:
                if active_failure is None:
                    raise cleanup_failure
                active_failure.add_note(
                    "bounded strace scratch cleanup also failed: "
                    f"{cleanup_failure!r}"
                )


__all__ = [
    "DEFAULT_NATIVE_LINUX_RUNTIME_TRACE_ENVIRONMENT_V2",
    "MAX_NATIVE_LINUX_RUNTIME_TRACE_AGGREGATE_BYTES_V2",
    "MAX_NATIVE_LINUX_RUNTIME_TRACE_EVIDENCE_V2_BYTES",
    "MAX_NATIVE_LINUX_RUNTIME_TRACE_OBSERVATIONS_V2",
    "MAX_NATIVE_LINUX_RUNTIME_TRACE_POSTPROCESS_SECONDS_V2",
    "MAX_NATIVE_LINUX_RUNTIME_TRACE_STREAM_BYTES_V2",
    "NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_AUTHORITY_EFFECT_V2",
    "NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_CLEAN_HANDOFF_V2",
    "NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_COMPLETENESS_V2",
    "NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_EVIDENCE_V2_RECORD_TYPE",
    "NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_EXTERNAL_CAPTURE_V2",
    "NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_INVENTORY_SOURCE_V2",
    "NATIVE_LINUX_RUNTIME_CLOSURE_TRACE_OPERATOR_IMPLEMENTATION_V2_PROFILE",
    "NativeLinuxRuntimeClosureTraceEvidenceV2",
    "NativeLinuxRuntimeClosureTraceV2Error",
    "NativeLinuxRuntimeTraceFileV2",
    "NativeLinuxRuntimeTraceObservationV2",
    "NativeLinuxRuntimeTraceStreamV2",
    "build_native_linux_runtime_closure_trace_evidence_v2",
    "capture_native_linux_runtime_closure_trace_evidence_v2",
    "capture_native_linux_runtime_trace_file_v2",
    "native_linux_runtime_closure_trace_evidence_v2_bytes",
    "native_linux_runtime_closure_trace_operator_v2_implementation_digest",
    "parse_native_linux_runtime_closure_trace_evidence_v2",
    "read_native_linux_runtime_closure_trace_evidence_v2",
    "recheck_native_linux_runtime_closure_trace_evidence_v2",
    "write_native_linux_runtime_closure_trace_evidence_v2",
]
