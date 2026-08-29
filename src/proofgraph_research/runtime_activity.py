"""Disposable, authority-inert progress for an executing research worker.

Canonical campaign state remains entirely in the research ledger and CAS.  A
long external worker cannot append a partial attempt without weakening the
journal's atomic step boundary, however, so a separate replace-only sidecar
reports process activity to local observers.  The sidecar is deliberately:

* excluded from campaign replay, identities, checks, and terminal dossiers;
* bounded, strict canonical JSON with no model-authored prose;
* correlated to the exact open action before it is displayed; and
* heartbeat-expiring, so a crashed runner is reported as stale rather than
  remaining indistinguishable from live execution.

Losing, corrupting, or deleting this file affects only the UI.  It can never
create a graph component, acceptance result, closure, or certification status.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import stat
import tempfile
import threading
import time
from typing import Any, Callable

from proofgraph.canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    validate_digest,
)
from proofgraph.research import NO_AUTHORITY

from .codex_worker import CodexWorkerProgress
from .observer import RESEARCH_OBSERVATION_AUTHORITY, ResearchObservationSnapshot


RUNTIME_ACTIVITY_RECORD_TYPE = "ResearchRuntimeActivity@1"
RUNTIME_ACTIVITY_VIEW_TYPE = "ResearchRuntimeActivityView@1"
DEFAULT_RUNTIME_ACTIVITY_STALE_AFTER_MS = 15_000
MAX_RUNTIME_ACTIVITY_STALE_AFTER_MS = 10 * 60 * 1000
MAX_RUNTIME_ACTIVITY_BYTES = 64 * 1024

_ACTIVITY_STATES = frozenset(
    {"active", "finishing", "settled", "stale", "unavailable"}
)


class ResearchRuntimeActivityError(ValueError):
    """A runtime activity sidecar or configuration is malformed."""


def _nonnegative(value: object, label: str) -> int:
    if type(value) is not int or value < 0:
        raise SchemaValidationError(f"{label} must be a nonnegative integer")
    return value


def _authority_constants(
    authority: object,
    authority_effect: object,
    closure_created: object,
    authoritative_status_created: object,
) -> None:
    if authority != RESEARCH_OBSERVATION_AUTHORITY or authority_effect != NO_AUTHORITY:
        raise SchemaValidationError("runtime activity authority constants changed")
    if closure_created is not False or authoritative_status_created is not False:
        raise SchemaValidationError("runtime activity cannot create authority")


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchRuntimeActivityRecord:
    """One replace-only heartbeat for an exact external worker invocation."""

    schema_version: int = SCHEMA_VERSION
    type: str = RUNTIME_ACTIVITY_RECORD_TYPE
    authority: str = RESEARCH_OBSERVATION_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    campaign_digest: str
    action_digest: str
    node_envelope_digest: str
    phase: str
    sequence: int
    started_at_unix_ms: int
    updated_at_unix_ms: int
    elapsed_ms: int
    event_count: int
    tool_calls: int
    network_requests: int
    stdout_bytes: int
    stderr_bytes: int
    active_tool_types: tuple[str, ...]
    last_event_type: str | None
    last_item_type: str | None

    _FIELDS = frozenset(
        {
            "action_digest",
            "active_tool_types",
            "authority",
            "authority_effect",
            "authoritative_status_created",
            "campaign_digest",
            "closure_created",
            "elapsed_ms",
            "event_count",
            "last_event_type",
            "last_item_type",
            "network_requests",
            "node_envelope_digest",
            "phase",
            "schema_version",
            "sequence",
            "started_at_unix_ms",
            "stderr_bytes",
            "stdout_bytes",
            "tool_calls",
            "type",
            "updated_at_unix_ms",
        }
    )

    def __post_init__(self) -> None:
        if self.schema_version != SCHEMA_VERSION or self.type != RUNTIME_ACTIVITY_RECORD_TYPE:
            raise SchemaValidationError("runtime activity record constants changed")
        _authority_constants(
            self.authority,
            self.authority_effect,
            self.closure_created,
            self.authoritative_status_created,
        )
        for value in (
            self.campaign_digest,
            self.action_digest,
            self.node_envelope_digest,
        ):
            validate_digest(value)
        if self.phase not in CodexWorkerProgress.PHASES:
            raise SchemaValidationError("runtime activity phase is unsupported")
        for name in (
            "sequence",
            "started_at_unix_ms",
            "updated_at_unix_ms",
            "elapsed_ms",
            "event_count",
            "tool_calls",
            "network_requests",
            "stdout_bytes",
            "stderr_bytes",
        ):
            _nonnegative(getattr(self, name), f"runtime activity {name}")
        if self.updated_at_unix_ms < self.started_at_unix_ms:
            raise SchemaValidationError("runtime activity update predates its start")
        if self.active_tool_types != tuple(sorted(set(self.active_tool_types))):
            raise SchemaValidationError(
                "runtime activity active tools must be sorted and duplicate-free"
            )
        for value in self.active_tool_types:
            if value not in CodexWorkerProgress.ITEM_TYPES:
                raise SchemaValidationError("runtime activity tool type is unsupported")
        for value, label in (
            (self.last_event_type, "last event type"),
            (self.last_item_type, "last item type"),
        ):
            if value is not None and (
                type(value) is not str
                or not value
                or len(value.encode("utf-8")) > 128
                or any(character.isspace() for character in value)
            ):
                raise SchemaValidationError(f"runtime activity {label} is invalid")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "action_digest": self.action_digest,
            "active_tool_types": list(self.active_tool_types),
            "authority": self.authority,
            "authority_effect": self.authority_effect,
            "authoritative_status_created": self.authoritative_status_created,
            "campaign_digest": self.campaign_digest,
            "closure_created": self.closure_created,
            "elapsed_ms": self.elapsed_ms,
            "event_count": self.event_count,
            "last_event_type": self.last_event_type,
            "last_item_type": self.last_item_type,
            "network_requests": self.network_requests,
            "node_envelope_digest": self.node_envelope_digest,
            "phase": self.phase,
            "schema_version": self.schema_version,
            "sequence": self.sequence,
            "started_at_unix_ms": self.started_at_unix_ms,
            "stderr_bytes": self.stderr_bytes,
            "stdout_bytes": self.stdout_bytes,
            "tool_calls": self.tool_calls,
            "type": self.type,
            "updated_at_unix_ms": self.updated_at_unix_ms,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ResearchRuntimeActivityRecord":
        raw = _strict_canonical_object(payload)
        if frozenset(raw) != cls._FIELDS:
            raise ResearchRuntimeActivityError("runtime activity has inexact fields")
        tools = raw["active_tool_types"]
        if type(tools) is not list:
            raise ResearchRuntimeActivityError("runtime activity tools must be a list")
        try:
            return cls(
                schema_version=raw["schema_version"],
                type=raw["type"],
                authority=raw["authority"],
                authority_effect=raw["authority_effect"],
                closure_created=raw["closure_created"],
                authoritative_status_created=raw["authoritative_status_created"],
                campaign_digest=raw["campaign_digest"],
                action_digest=raw["action_digest"],
                node_envelope_digest=raw["node_envelope_digest"],
                phase=raw["phase"],
                sequence=raw["sequence"],
                started_at_unix_ms=raw["started_at_unix_ms"],
                updated_at_unix_ms=raw["updated_at_unix_ms"],
                elapsed_ms=raw["elapsed_ms"],
                event_count=raw["event_count"],
                tool_calls=raw["tool_calls"],
                network_requests=raw["network_requests"],
                stdout_bytes=raw["stdout_bytes"],
                stderr_bytes=raw["stderr_bytes"],
                active_tool_types=tuple(tools),
                last_event_type=raw["last_event_type"],
                last_item_type=raw["last_item_type"],
            )
        except (KeyError, TypeError, ValueError, SchemaValidationError) as exc:
            raise ResearchRuntimeActivityError("runtime activity schema is invalid") from exc


@dataclass(frozen=True, slots=True, kw_only=True)
class ResearchRuntimeActivityView:
    """Campaign-correlated activity returned by the read-only web surface."""

    schema_version: int = SCHEMA_VERSION
    type: str = RUNTIME_ACTIVITY_VIEW_TYPE
    authority: str = RESEARCH_OBSERVATION_AUTHORITY
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False
    campaign_digest: str
    state: str
    reason: str
    observed_at_unix_ms: int
    stale_after_ms: int
    age_ms: int | None = None
    ordinal: int | None = None
    action_digest: str | None = None
    node_envelope_digest: str | None = None
    phase: str | None = None
    sequence: int | None = None
    started_at_unix_ms: int | None = None
    updated_at_unix_ms: int | None = None
    elapsed_ms: int | None = None
    event_count: int | None = None
    tool_calls: int | None = None
    network_requests: int | None = None
    stdout_bytes: int | None = None
    stderr_bytes: int | None = None
    active_tool_types: tuple[str, ...] = ()
    last_event_type: str | None = None
    last_item_type: str | None = None

    def __post_init__(self) -> None:
        if self.schema_version != SCHEMA_VERSION or self.type != RUNTIME_ACTIVITY_VIEW_TYPE:
            raise SchemaValidationError("runtime activity view constants changed")
        _authority_constants(
            self.authority,
            self.authority_effect,
            self.closure_created,
            self.authoritative_status_created,
        )
        validate_digest(self.campaign_digest)
        if self.state not in _ACTIVITY_STATES:
            raise SchemaValidationError("runtime activity view state is unsupported")
        if type(self.reason) is not str or not self.reason:
            raise SchemaValidationError("runtime activity view reason is absent")
        _nonnegative(self.observed_at_unix_ms, "runtime activity observation time")
        if not 1 <= self.stale_after_ms <= MAX_RUNTIME_ACTIVITY_STALE_AFTER_MS:
            raise SchemaValidationError("runtime activity stale threshold is invalid")
        for name in (
            "age_ms",
            "ordinal",
            "sequence",
            "started_at_unix_ms",
            "updated_at_unix_ms",
            "elapsed_ms",
            "event_count",
            "tool_calls",
            "network_requests",
            "stdout_bytes",
            "stderr_bytes",
        ):
            value = getattr(self, name)
            if value is not None:
                _nonnegative(value, f"runtime activity view {name}")
        for value in (self.action_digest, self.node_envelope_digest):
            if value is not None:
                validate_digest(value)
        if self.phase is not None and self.phase not in CodexWorkerProgress.PHASES:
            raise SchemaValidationError("runtime activity view phase is unsupported")
        if self.active_tool_types != tuple(sorted(set(self.active_tool_types))):
            raise SchemaValidationError("runtime activity view tools are malformed")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "action_digest": self.action_digest,
            "active_tool_types": list(self.active_tool_types),
            "age_ms": self.age_ms,
            "authority": self.authority,
            "authority_effect": self.authority_effect,
            "authoritative_status_created": self.authoritative_status_created,
            "campaign_digest": self.campaign_digest,
            "closure_created": self.closure_created,
            "elapsed_ms": self.elapsed_ms,
            "event_count": self.event_count,
            "last_event_type": self.last_event_type,
            "last_item_type": self.last_item_type,
            "network_requests": self.network_requests,
            "node_envelope_digest": self.node_envelope_digest,
            "observed_at_unix_ms": self.observed_at_unix_ms,
            "ordinal": self.ordinal,
            "phase": self.phase,
            "reason": self.reason,
            "schema_version": self.schema_version,
            "sequence": self.sequence,
            "stale_after_ms": self.stale_after_ms,
            "started_at_unix_ms": self.started_at_unix_ms,
            "state": self.state,
            "stderr_bytes": self.stderr_bytes,
            "stdout_bytes": self.stdout_bytes,
            "tool_calls": self.tool_calls,
            "type": self.type,
            "updated_at_unix_ms": self.updated_at_unix_ms,
        }


class ResearchRuntimeActivitySink:
    """Bind worker progress to one campaign/action and atomically replace it."""

    def __init__(
        self,
        path: str | Path,
        *,
        campaign_digest: str,
        action_digest: str,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        self.path = _activity_path(path, require_parent=True)
        self.campaign_digest = validate_digest(campaign_digest)
        self.action_digest = validate_digest(action_digest)
        if not callable(clock_ns):
            raise ResearchRuntimeActivityError("activity clock must be callable")
        self._clock_ns = clock_ns
        self._started_at_unix_ms: int | None = None
        self._lock = threading.Lock()

    def __call__(self, progress: CodexWorkerProgress) -> None:
        if type(progress) is not CodexWorkerProgress:
            raise ResearchRuntimeActivityError("activity sink received another type")
        progress.__post_init__()
        with self._lock:
            now_ms = max(0, self._clock_ns() // 1_000_000)
            if self._started_at_unix_ms is None:
                self._started_at_unix_ms = max(0, now_ms - progress.elapsed_ms)
            record = ResearchRuntimeActivityRecord(
                campaign_digest=self.campaign_digest,
                action_digest=self.action_digest,
                node_envelope_digest=progress.node_envelope_digest,
                phase=progress.phase,
                sequence=progress.sequence,
                started_at_unix_ms=self._started_at_unix_ms,
                updated_at_unix_ms=max(now_ms, self._started_at_unix_ms),
                elapsed_ms=progress.elapsed_ms,
                event_count=progress.event_count,
                tool_calls=progress.tool_calls,
                network_requests=progress.network_requests,
                stdout_bytes=progress.stdout_bytes,
                stderr_bytes=progress.stderr_bytes,
                active_tool_types=progress.active_tool_types,
                last_event_type=progress.last_event_type,
                last_item_type=progress.last_item_type,
            )
            _atomic_replace(self.path, record.to_bytes())


class ResearchRuntimeActivityReader:
    """Read and correlate a disposable sidecar with the exact open decision."""

    def __init__(
        self,
        path: str | Path | None,
        *,
        campaign_digest: str,
        stale_after_ms: int = DEFAULT_RUNTIME_ACTIVITY_STALE_AFTER_MS,
        clock_ns: Callable[[], int] = time.time_ns,
    ) -> None:
        self.path = None if path is None else _activity_path(path, require_parent=False)
        self.campaign_digest = validate_digest(campaign_digest)
        if (
            type(stale_after_ms) is not int
            or not 1 <= stale_after_ms <= MAX_RUNTIME_ACTIVITY_STALE_AFTER_MS
        ):
            raise ResearchRuntimeActivityError("activity stale threshold is invalid")
        if not callable(clock_ns):
            raise ResearchRuntimeActivityError("activity clock must be callable")
        self.stale_after_ms = stale_after_ms
        self._clock_ns = clock_ns

    def view(self, snapshot: ResearchObservationSnapshot) -> ResearchRuntimeActivityView:
        if type(snapshot) is not ResearchObservationSnapshot:
            raise ResearchRuntimeActivityError("activity reader requires an exact snapshot")
        snapshot.__post_init__()
        if snapshot.campaign_digest != self.campaign_digest:
            raise ResearchRuntimeActivityError("activity snapshot belongs to another campaign")
        observed = max(0, self._clock_ns() // 1_000_000)
        base = {
            "campaign_digest": self.campaign_digest,
            "observed_at_unix_ms": observed,
            "stale_after_ms": self.stale_after_ms,
        }
        open_attempt = next(
            (item for item in snapshot.attempts if not item.journal_committed),
            None,
        )
        if open_attempt is None:
            return ResearchRuntimeActivityView(
                **base,
                state="settled",
                reason="no_open_decision",
            )
        if self.path is None:
            return ResearchRuntimeActivityView(
                **base,
                state="unavailable",
                reason="activity_sidecar_not_configured",
                ordinal=open_attempt.ordinal,
                action_digest=open_attempt.action_digest,
            )
        try:
            payload = _read_bounded(self.path)
            record = ResearchRuntimeActivityRecord.from_bytes(payload)
        except FileNotFoundError:
            return ResearchRuntimeActivityView(
                **base,
                state="unavailable",
                reason="activity_record_not_yet_written",
                ordinal=open_attempt.ordinal,
                action_digest=open_attempt.action_digest,
            )
        except (OSError, ResearchRuntimeActivityError, SchemaValidationError):
            return ResearchRuntimeActivityView(
                **base,
                state="unavailable",
                reason="activity_record_invalid",
                ordinal=open_attempt.ordinal,
                action_digest=open_attempt.action_digest,
            )
        if (
            record.campaign_digest != self.campaign_digest
            or record.action_digest != open_attempt.action_digest
        ):
            return ResearchRuntimeActivityView(
                **base,
                state="unavailable",
                reason="activity_record_for_another_action",
                ordinal=open_attempt.ordinal,
                action_digest=open_attempt.action_digest,
            )
        age_ms = max(0, observed - record.updated_at_unix_ms)
        if age_ms > self.stale_after_ms:
            activity_state = "stale"
            reason = "activity_heartbeat_expired"
        elif record.phase == "finished":
            activity_state = "finishing"
            reason = "worker_finished_before_step_commit"
        else:
            activity_state = "active"
            reason = "worker_heartbeat_fresh"
        return ResearchRuntimeActivityView(
            **base,
            state=activity_state,
            reason=reason,
            age_ms=age_ms,
            ordinal=open_attempt.ordinal,
            action_digest=record.action_digest,
            node_envelope_digest=record.node_envelope_digest,
            phase=record.phase,
            sequence=record.sequence,
            started_at_unix_ms=record.started_at_unix_ms,
            updated_at_unix_ms=record.updated_at_unix_ms,
            elapsed_ms=record.elapsed_ms,
            event_count=record.event_count,
            tool_calls=record.tool_calls,
            network_requests=record.network_requests,
            stdout_bytes=record.stdout_bytes,
            stderr_bytes=record.stderr_bytes,
            active_tool_types=record.active_tool_types,
            last_event_type=record.last_event_type,
            last_item_type=record.last_item_type,
        )


class ResearchRuntimeActivitySource:
    """Safely read the latest uncorrelated record for a transport relay.

    The distributed worker performs the campaign/action/lease correlation
    before publishing.  This source deliberately does not interpret absence
    as an error and grants no authority to the returned progress record.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = _activity_path(path, require_parent=False)

    def read(self) -> ResearchRuntimeActivityRecord | None:
        try:
            payload = _read_bounded(self.path)
        except FileNotFoundError:
            return None
        return ResearchRuntimeActivityRecord.from_bytes(payload)


def _activity_path(path: str | Path, *, require_parent: bool) -> Path:
    configured = Path(path)
    if not configured.is_absolute():
        raise ResearchRuntimeActivityError("activity sidecar path must be absolute")
    if configured.is_symlink() or (configured.exists() and not configured.is_file()):
        raise ResearchRuntimeActivityError(
            "activity sidecar must be a regular non-symlink file when present"
        )
    parent = configured.parent
    if require_parent and (parent.is_symlink() or not parent.is_dir()):
        raise ResearchRuntimeActivityError("activity sidecar parent must exist")
    return configured


def _strict_canonical_object(payload: bytes) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_RUNTIME_ACTIVITY_BYTES:
        raise ResearchRuntimeActivityError("runtime activity exceeds its byte bound")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate runtime activity key")
            result[key] = value
        return result

    def reject_number(value: str) -> Any:
        raise ValueError(f"unsupported runtime activity number {value!r}")

    try:
        decoded = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_float=reject_number,
            parse_constant=reject_number,
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ResearchRuntimeActivityError("runtime activity is not strict JSON") from exc
    if type(decoded) is not dict or canonical_json_bytes(decoded) != payload:
        raise ResearchRuntimeActivityError("runtime activity is not canonical JSON")
    return decoded


def _read_bounded(path: Path) -> bytes:
    try:
        metadata = path.stat(follow_symlinks=False)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise ResearchRuntimeActivityError(
            "runtime activity sidecar could not be inspected"
        ) from exc
    if not stat.S_ISREG(metadata.st_mode):
        raise ResearchRuntimeActivityError(
            "runtime activity sidecar is not a regular file"
        )
    nofollow = getattr(os, "O_NOFOLLOW", None)
    if nofollow is None:
        # Do not silently fall back to a check-then-follow open on platforms
        # without an atomic no-follow primitive.
        raise ResearchRuntimeActivityError(
            "runtime activity sidecar cannot be opened without following links"
        )
    flags = os.O_RDONLY | os.O_NONBLOCK | nofollow
    flags |= getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(path, flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise ResearchRuntimeActivityError(
            "runtime activity sidecar could not be opened safely"
        ) from exc
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode):
            raise ResearchRuntimeActivityError(
                "runtime activity sidecar changed to a non-regular file"
            )
        payload_buffer = bytearray()
        while len(payload_buffer) <= MAX_RUNTIME_ACTIVITY_BYTES:
            chunk = os.read(
                descriptor,
                MAX_RUNTIME_ACTIVITY_BYTES + 1 - len(payload_buffer),
            )
            if not chunk:
                break
            payload_buffer.extend(chunk)
        payload = bytes(payload_buffer)
    except OSError as exc:
        raise ResearchRuntimeActivityError(
            "runtime activity sidecar could not be read safely"
        ) from exc
    finally:
        os.close(descriptor)
    if not payload or len(payload) > MAX_RUNTIME_ACTIVITY_BYTES:
        raise ResearchRuntimeActivityError("runtime activity sidecar is outside its bound")
    return payload


def _atomic_replace(path: Path, payload: bytes) -> None:
    if not payload or len(payload) > MAX_RUNTIME_ACTIVITY_BYTES:
        raise ResearchRuntimeActivityError("runtime activity payload is outside its bound")
    if path.is_symlink():
        raise ResearchRuntimeActivityError("runtime activity sidecar is a symlink")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=path.parent,
    )
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "wb", closefd=True) as stream:
            descriptor = -1
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


__all__ = [
    "DEFAULT_RUNTIME_ACTIVITY_STALE_AFTER_MS",
    "MAX_RUNTIME_ACTIVITY_STALE_AFTER_MS",
    "ResearchRuntimeActivityError",
    "ResearchRuntimeActivityReader",
    "ResearchRuntimeActivityRecord",
    "ResearchRuntimeActivitySink",
    "ResearchRuntimeActivitySource",
    "ResearchRuntimeActivityView",
]
