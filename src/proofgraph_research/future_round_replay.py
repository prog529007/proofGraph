"""Declarative, authority-inert file replay for research rounds 13 and later.

The historical round materializers are frozen.  This module provides a new,
separate boundary that future materializers can use to verify and stage exact
parent inputs, reviewed outputs, and static context before building any
domain-specific records.  It does not append a ledger, run a worker, retry an
attempt, infer a claim status, or create certification authority.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
from typing import Any, Mapping

from proofgraph.canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph.models import StrictModel
from proofgraph.research import NO_AUTHORITY


FUTURE_ROUND_REPLAY_PROFILE = "proofgraph.research.future-round-replay/1"
FUTURE_ROUND_REPLAY_RECEIPT_TYPE = "proofgraph.research.future-round-replay-receipt/1"
FIRST_SHARED_REPLAY_ROUND = 13
MAX_REPLAY_FILE_BYTES = 64 * 1024 * 1024
MAX_REPLAY_TOTAL_BYTES = 512 * 1024 * 1024
MAX_REPLAY_FILES = 1024
MAX_REPLAY_DOCUMENT_BYTES = 4 * 1024 * 1024
_ROLES = frozenset(
    {"parent_snapshot", "reviewed_output", "routing_plan", "static_context"}
)
_ROUND_ID_RE = re.compile(r"\A[a-z][a-z0-9._-]{0,127}\Z")
_RESERVED_WORKSPACE_PATHS = (
    ".proofgraph-replay-incomplete",
    "future-round-replay.json",
)


class FutureRoundReplayError(ValueError):
    """A future-round replay declaration or filesystem boundary is unsafe."""


def _reject_json_constant(value: str) -> object:
    raise ValueError(f"non-finite JSON constant {value!r}")


def _decode_canonical_object(payload: bytes, *, label: str) -> dict[str, Any]:
    if type(payload) is not bytes:
        raise FutureRoundReplayError(f"{label} must be exact bytes")
    if len(payload) > MAX_REPLAY_DOCUMENT_BYTES:
        raise FutureRoundReplayError(f"{label} exceeds its byte cap")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate JSON key {key!r}")
            result[key] = value
        return result

    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_constant=_reject_json_constant,
        )
        if type(value) is not dict or canonical_json_bytes(value) != payload:
            raise ValueError("payload is not one canonical JSON object")
    except (UnicodeError, TypeError, ValueError) as exc:
        raise FutureRoundReplayError(f"{label} is not canonical JSON") from exc
    return value


def _safe_relative_path(value: object, *, label: str) -> str:
    if type(value) is not str or not value or "\\" in value or "\x00" in value:
        raise SchemaValidationError(f"{label} must be a canonical relative POSIX path")
    selected = PurePosixPath(value)
    if (
        selected.is_absolute()
        or selected.as_posix() != value
        or any(part in {"", ".", ".."} for part in selected.parts)
    ):
        raise SchemaValidationError(f"{label} must be a canonical relative POSIX path")
    return value


def _paths_overlap(first: str, second: str) -> bool:
    first_parts = PurePosixPath(first).parts
    second_parts = PurePosixPath(second).parts
    shared = min(len(first_parts), len(second_parts))
    return first_parts[:shared] == second_parts[:shared]


@dataclass(frozen=True, slots=True, kw_only=True)
class FutureRoundReplayFile(StrictModel):
    """One exact repository source and its future-workspace destination."""

    schema_version: int = SCHEMA_VERSION
    source_path: str
    destination_path: str
    role: str
    media_type: str
    byte_length: int
    payload_digest: str

    def __post_init__(self) -> None:
        super().__post_init__()
        _safe_relative_path(self.source_path, label="FutureRoundReplayFile.source_path")
        _safe_relative_path(
            self.destination_path,
            label="FutureRoundReplayFile.destination_path",
        )
        if self.role not in _ROLES:
            raise SchemaValidationError("future replay file role is unsupported")
        if type(self.media_type) is not str or not self.media_type:
            raise SchemaValidationError("future replay file media_type must be nonempty")
        if (
            type(self.byte_length) is not int
            or not 0 <= self.byte_length <= MAX_REPLAY_FILE_BYTES
        ):
            raise SchemaValidationError("future replay file byte length exceeds its cap")
        validate_digest(self.payload_digest)


@dataclass(frozen=True, slots=True, kw_only=True)
class FutureRoundReplaySpec(StrictModel):
    """Versioned declaration for a future-only, exact file replay."""

    schema_version: int = SCHEMA_VERSION
    profile: str = FUTURE_ROUND_REPLAY_PROFILE
    round_number: int
    round_id: str
    parent_round_number: int
    parent_snapshot_digest: str
    max_total_bytes: int
    files: tuple[FutureRoundReplayFile, ...]
    authority_effect: str = NO_AUTHORITY
    core_records_created: bool = False
    historical_rounds_modified: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.profile != FUTURE_ROUND_REPLAY_PROFILE:
            raise SchemaValidationError("future replay profile changed")
        if type(self.round_number) is not int or self.round_number < FIRST_SHARED_REPLAY_ROUND:
            raise SchemaValidationError("shared replay is restricted to round 13 and later")
        if (
            type(self.parent_round_number) is not int
            or self.parent_round_number < 1
            or self.parent_round_number >= self.round_number
        ):
            raise SchemaValidationError("future replay parent round is invalid")
        if _ROUND_ID_RE.fullmatch(self.round_id) is None:
            raise SchemaValidationError("future replay round_id is invalid")
        validate_digest(self.parent_snapshot_digest)
        if (
            type(self.max_total_bytes) is not int
            or not 1 <= self.max_total_bytes <= MAX_REPLAY_TOTAL_BYTES
        ):
            raise SchemaValidationError("future replay total-byte cap is invalid")
        if not 1 <= len(self.files) <= MAX_REPLAY_FILES:
            raise SchemaValidationError("future replay file count exceeds its cap")
        destinations = tuple(item.destination_path for item in self.files)
        if destinations != tuple(sorted(destinations)) or len(destinations) != len(
            set(destinations)
        ):
            raise SchemaValidationError(
                "future replay destinations must be sorted and unique"
            )
        for index, first in enumerate(destinations):
            if any(
                _paths_overlap(first, reserved)
                for reserved in _RESERVED_WORKSPACE_PATHS
            ):
                raise SchemaValidationError(
                    "future replay destination collides with engine metadata"
                )
            for second in destinations[index + 1 :]:
                if _paths_overlap(first, second):
                    raise SchemaValidationError(
                        "future replay destinations must not contain one another"
                    )
        parents = tuple(item for item in self.files if item.role == "parent_snapshot")
        if len(parents) != 1 or parents[0].payload_digest != self.parent_snapshot_digest:
            raise SchemaValidationError(
                "future replay requires one exactly bound parent snapshot"
            )
        if not any(item.role == "reviewed_output" for item in self.files):
            raise SchemaValidationError("future replay requires a reviewed output")
        total = sum(item.byte_length for item in self.files)
        if total > self.max_total_bytes:
            raise SchemaValidationError("future replay files exceed the total-byte cap")
        if (
            self.authority_effect != NO_AUTHORITY
            or self.core_records_created is not False
            or self.historical_rounds_modified is not False
        ):
            raise SchemaValidationError(
                "future replay cannot create authority, records, or historical edits"
            )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "FutureRoundReplaySpec":
        value = _decode_canonical_object(payload, label="future replay spec")
        try:
            parsed = cls.from_dict(value)
        except (TypeError, ValueError) as exc:
            raise FutureRoundReplayError("future replay spec is invalid") from exc
        assert type(parsed) is cls
        return parsed

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def spec_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class FutureRoundReplayPlan:
    """Fully verified source bytes held before the destination is created."""

    spec: FutureRoundReplaySpec
    payloads: tuple[tuple[FutureRoundReplayFile, bytes], ...]

    def __post_init__(self) -> None:
        if type(self.spec) is not FutureRoundReplaySpec:
            raise FutureRoundReplayError("future replay plan has another spec type")
        self.spec.__post_init__()
        if tuple(item for item, _ in self.payloads) != self.spec.files:
            raise FutureRoundReplayError("future replay plan files differ from its spec")
        for item, payload in self.payloads:
            if (
                type(payload) is not bytes
                or len(payload) != item.byte_length
                or sha256_digest(payload) != item.payload_digest
            ):
                raise FutureRoundReplayError("future replay plan payload changed")


def _repository_root(value: str | Path) -> Path:
    selected = Path(value)
    try:
        if selected.is_symlink() or not selected.is_dir():
            raise FutureRoundReplayError("repository root must be a real directory")
        return selected.resolve(strict=True)
    except OSError as exc:
        raise FutureRoundReplayError("repository root cannot be resolved") from exc


def _workspace_path(value: str | Path, repository_root: Path) -> Path:
    selected = Path(value)
    try:
        absolute = selected.absolute()
        parent = absolute.parent.resolve(strict=True)
    except OSError as exc:
        raise FutureRoundReplayError("workspace parent cannot be resolved") from exc
    workspace = parent / absolute.name
    if workspace == repository_root or workspace in repository_root.parents:
        raise FutureRoundReplayError("workspace cannot replace the repository or an ancestor")
    if workspace.exists() or workspace.is_symlink():
        raise FutureRoundReplayError("future replay workspace must not already exist")
    return workspace


def _read_source(root: Path, item: FutureRoundReplayFile) -> bytes:
    cursor = root
    try:
        for part in PurePosixPath(item.source_path).parts:
            cursor = cursor / part
            if cursor.is_symlink():
                raise FutureRoundReplayError(
                    f"future replay source traverses a symlink: {item.source_path}"
                )
        resolved = cursor.resolve(strict=True)
        resolved.relative_to(root)
        metadata = resolved.stat()
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise FutureRoundReplayError(
                f"future replay source is not a single-link regular file: {item.source_path}"
            )
        if metadata.st_size != item.byte_length:
            raise FutureRoundReplayError(
                f"future replay source byte length changed: {item.source_path}"
            )
        payload = resolved.read_bytes()
    except FutureRoundReplayError:
        raise
    except (OSError, ValueError) as exc:
        raise FutureRoundReplayError(
            f"future replay source cannot be read safely: {item.source_path}"
        ) from exc
    if len(payload) != item.byte_length or sha256_digest(payload) != item.payload_digest:
        raise FutureRoundReplayError(
            f"future replay source digest changed: {item.source_path}"
        )
    return payload


def plan_future_round_replay(
    spec: FutureRoundReplaySpec,
    *,
    repository_root: str | Path,
) -> FutureRoundReplayPlan:
    """Resolve and verify every source before any workspace write occurs."""

    if type(spec) is not FutureRoundReplaySpec:
        raise FutureRoundReplayError("future replay requires an exact spec")
    spec.__post_init__()
    root = _repository_root(repository_root)
    payloads = tuple((item, _read_source(root, item)) for item in spec.files)
    return FutureRoundReplayPlan(spec, payloads)


def _receipt(plan: FutureRoundReplayPlan) -> dict[str, Any]:
    return _receipt_for_spec(plan.spec)


def _receipt_for_spec(spec: FutureRoundReplaySpec) -> dict[str, Any]:
    return {
        "authority_effect": NO_AUTHORITY,
        "core_records_created": False,
        "files": [
            {
                "byte_length": item.byte_length,
                "destination_path": item.destination_path,
                "payload_digest": item.payload_digest,
                "role": item.role,
            }
            for item in spec.files
        ],
        "historical_rounds_modified": False,
        "parent_snapshot_digest": spec.parent_snapshot_digest,
        "round_id": spec.round_id,
        "round_number": spec.round_number,
        "schema_version": SCHEMA_VERSION,
        "spec_digest": spec.spec_digest,
        "total_bytes": sum(item.byte_length for item in spec.files),
        "type": FUTURE_ROUND_REPLAY_RECEIPT_TYPE,
    }


def materialize_future_round_replay(
    spec: FutureRoundReplaySpec,
    *,
    repository_root: str | Path,
    workspace_root: str | Path,
) -> dict[str, Any]:
    """Stage one exact future replay in a new workspace and write a receipt last."""

    root = _repository_root(repository_root)
    plan = plan_future_round_replay(spec, repository_root=root)
    workspace = _workspace_path(workspace_root, root)
    try:
        workspace.mkdir(mode=0o700)
        marker = workspace / ".proofgraph-replay-incomplete"
        marker.write_bytes(spec.spec_digest.encode("ascii") + b"\n")
        marker.chmod(0o600)
        for item, payload in plan.payloads:
            destination = workspace.joinpath(*PurePosixPath(item.destination_path).parts)
            destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            destination.write_bytes(payload)
            destination.chmod(0o600)
        receipt = _receipt(plan)
        receipt_path = workspace / "future-round-replay.json"
        receipt_path.write_bytes(canonical_json_bytes(receipt))
        receipt_path.chmod(0o600)
        marker.unlink()
    except OSError as exc:
        raise FutureRoundReplayError(
            "future replay materialization is incomplete; workspace retained for inspection"
        ) from exc
    return receipt


def _strict_json_file(path: Path) -> Mapping[str, Any]:
    try:
        if path.is_symlink() or not path.is_file():
            raise FutureRoundReplayError("future replay receipt is not a regular file")
        metadata = path.stat()
        if metadata.st_nlink != 1:
            raise FutureRoundReplayError("future replay receipt must have one link")
        if metadata.st_size > MAX_REPLAY_DOCUMENT_BYTES:
            raise FutureRoundReplayError("future replay receipt exceeds its byte cap")
        payload = path.read_bytes()
    except FutureRoundReplayError:
        raise
    except OSError as exc:
        raise FutureRoundReplayError("future replay receipt cannot be read") from exc
    return _decode_canonical_object(payload, label="future replay receipt")


def _workspace_file(workspace: Path, relative: str) -> Path:
    selected = workspace
    try:
        for part in PurePosixPath(relative).parts:
            selected = selected / part
            if selected.is_symlink():
                raise FutureRoundReplayError(
                    f"future replay output traverses a symlink: {relative}"
                )
        resolved = selected.resolve(strict=True)
        resolved.relative_to(workspace)
        metadata = resolved.stat()
    except FutureRoundReplayError:
        raise
    except (OSError, ValueError) as exc:
        raise FutureRoundReplayError(
            f"future replay output cannot be resolved: {relative}"
        ) from exc
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise FutureRoundReplayError(
            f"future replay output is not a single-link regular file: {relative}"
        )
    return resolved


def verify_future_round_replay(
    spec: FutureRoundReplaySpec,
    *,
    workspace_root: str | Path,
) -> dict[str, Any]:
    """Verify a completed workspace against its declaration without writing."""

    if type(spec) is not FutureRoundReplaySpec:
        raise FutureRoundReplayError("future replay requires an exact spec")
    spec.__post_init__()
    workspace = Path(workspace_root)
    try:
        if workspace.is_symlink() or not workspace.is_dir():
            raise FutureRoundReplayError("future replay workspace is not a real directory")
        workspace = workspace.resolve(strict=True)
    except OSError as exc:
        raise FutureRoundReplayError("future replay workspace cannot be resolved") from exc
    if (workspace / ".proofgraph-replay-incomplete").exists():
        raise FutureRoundReplayError("future replay workspace is incomplete")
    receipt = dict(_strict_json_file(workspace / "future-round-replay.json"))
    # Verification deliberately does not need access to original source files.
    expected = _receipt_for_spec(spec)
    if receipt != expected:
        raise FutureRoundReplayError("future replay receipt differs from its spec")
    expected_paths = {"future-round-replay.json"}
    for item in spec.files:
        expected_paths.add(item.destination_path)
        try:
            selected = _workspace_file(workspace, item.destination_path)
            payload = selected.read_bytes()
        except FutureRoundReplayError:
            raise
        except OSError as exc:
            raise FutureRoundReplayError(
                f"future replay output cannot be read: {item.destination_path}"
            ) from exc
        if len(payload) != item.byte_length or sha256_digest(payload) != item.payload_digest:
            raise FutureRoundReplayError(
                f"future replay output changed: {item.destination_path}"
            )
    observed_paths = {
        item.relative_to(workspace).as_posix()
        for item in workspace.rglob("*")
        if item.is_file() or item.is_symlink()
    }
    if observed_paths != expected_paths:
        raise FutureRoundReplayError("future replay workspace inventory changed")
    return receipt


__all__ = [
    "FIRST_SHARED_REPLAY_ROUND",
    "FUTURE_ROUND_REPLAY_PROFILE",
    "FUTURE_ROUND_REPLAY_RECEIPT_TYPE",
    "MAX_REPLAY_DOCUMENT_BYTES",
    "MAX_REPLAY_FILES",
    "FutureRoundReplayError",
    "FutureRoundReplayFile",
    "FutureRoundReplayPlan",
    "FutureRoundReplaySpec",
    "materialize_future_round_replay",
    "plan_future_round_replay",
    "verify_future_round_replay",
]
