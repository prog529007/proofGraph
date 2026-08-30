"""Target-complete archive replay for the distributed Total Coloring pilot.

The generic single-host archive intentionally knows nothing about theorem
adapters.  This companion layer closes that semantic gap without widening the
generic archive's file whitelist:

* the launch manifest's ``bootstrap_manifest_digest`` directly addresses the
  exact Total Coloring bootstrap in ordinary CAS;
* that bootstrap directly addresses the live model boundary and target
  snapshot in ordinary CAS; and
* an authority-inert ledger/CAS index binds the same bootstrap to the terminal
  campaign report.

Reopen starts only from the public launch document, follows those digest
links, and reconstructs the four exact campaign slots in a disposable planning
store.  Successful reports independently replay the restored certificate,
handoff, lemma, and skeptic chains.  Partial-failure reports instead replay all
four journal/broker rows and every terminal-exhaustion or transport-dead-letter
cause without inventing missing artifacts.  Source and restored authority
databases are copied with SQLite's online backup API before any ProofGraph
object opens them, so this verification path never mutates retained authority
state.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import stat
import tempfile
from typing import Any, ClassVar, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research._experimental_sqlite_broker import (
    ExperimentalSQLiteResearchBroker,
)
from proofgraph_research.distributed_archive import (
    CampaignArchiveManifest,
    CampaignArchiveReopenReport,
    GitRepositoryIdentity,
    create_campaign_archive,
    restore_campaign_archive,
    verify_campaign_archive,
)
from proofgraph_research.distributed_contract import ResearchWorkOrder
from proofgraph_research.journal import ResearchJournal
from proofgraph_research.live_readiness_canary import LIVE_READINESS_MAX_REPORT_BYTES
from proofgraph_research.single_vm_launch import PinnedSingleVMLaunchManifest
from proofgraph_research.single_vm_processes import (
    MAX_PINNED_PROCESS_GENERATIONS,
    PINNED_PROCESS_EVENT_PROFILE,
    PINNED_PROCESS_PLAN_PROFILE,
    PINNED_PROCESS_ROLES,
)
from proofgraph_spider_research.end_to_end_live import (
    SpiderLiveCodexBoundaryManifest,
)

from .campaign import (
    TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE,
    TOTAL_COLORING_HANDOFF_MEDIA_TYPE,
)
from .distributed_campaign import (
    DEFAULT_TOTAL_COLORING_TARGET,
    MAX_TOTAL_COLORING_BOOTSTRAP_BYTES,
    MAX_TOTAL_COLORING_BOUNDARY_BYTES,
    MAX_TOTAL_COLORING_REPORT_BYTES,
    TOTAL_COLORING_BOOTSTRAP_FILENAME,
    TOTAL_COLORING_BOUNDARY_FILENAME,
    TOTAL_COLORING_CAUSAL_STAGES,
    TOTAL_COLORING_DISTRIBUTED_REPORT_PROFILE,
    TOTAL_COLORING_LIVE_PERMIT_DIRECTORY,
    TOTAL_COLORING_LIVE_READINESS_DIRECTORY,
    TOTAL_COLORING_OPERATOR_STOP_FAILURE_KIND,
    TOTAL_COLORING_REPORT_FILENAME,
    TOTAL_COLORING_WALL_TIME_FAILURE_KIND,
    TotalColoringDistributedBootstrap,
    _build_bootstrap,
    _target_snapshot,
)
from .live_launch_permit import (
    TOTAL_COLORING_LIVE_LAUNCH_PERMIT_MAX_BYTES,
    TotalColoringLiveLaunchPermit,
    parse_total_coloring_live_readiness_report,
)
from .independent import verify_total_coloring_independent
from .models import TotalColoringCertificate
from .predicates import verify_total_coloring
from .research import TotalColoringRecoloringHandoff
from .theorem import (
    TOTAL_COLORING_LEMMA_MEDIA_TYPE,
    TOTAL_COLORING_SKEPTIC_MEDIA_TYPE,
    TotalColoringLemmaCandidate,
    TotalColoringLemmaTask,
    TotalColoringSkepticReport,
    TotalColoringSkepticTask,
)


TOTAL_COLORING_ARCHIVE_INDEX_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringCampaignArchiveIndex@1"
)
TOTAL_COLORING_ARCHIVE_INDEX_RECORD_KIND: Final[str] = (
    "TotalColoringCampaignArchiveIndex"
)
TOTAL_COLORING_ARCHIVE_REPLAY_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringCampaignArchiveReplay@1"
)
MAX_TOTAL_COLORING_ARCHIVE_INDEX_BYTES: Final[int] = 64 * 1024
MAX_TOTAL_COLORING_TARGET_SNAPSHOT_BYTES: Final[int] = 1024 * 1024
MAX_TOTAL_COLORING_PROCESS_PLAN_BYTES: Final[int] = 1024 * 1024
MAX_TOTAL_COLORING_PROCESS_LIFECYCLE_BYTES: Final[int] = 16 * 1024 * 1024
MAX_TOTAL_COLORING_READINESS_FILES: Final[int] = 64
MAX_TOTAL_COLORING_OPERATIONAL_WALL_OVERRUN_MS: Final[int] = 60_000
_PROCESS_GENERATION = re.compile(r"\Ageneration-([0-9]{4})\Z")
_OPERATIONAL_FAILURE_KINDS: Final[frozenset[str]] = frozenset(
    {
        TOTAL_COLORING_OPERATOR_STOP_FAILURE_KIND,
        TOTAL_COLORING_WALL_TIME_FAILURE_KIND,
    }
)


class TotalColoringArchiveError(RuntimeError):
    """Target metadata or restored campaign state failed closed."""


def _fail(message: str) -> None:
    raise TotalColoringArchiveError(message)


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise TotalColoringArchiveError(
            f"{label} is not a canonical SHA-256 digest"
        ) from exc


def _exact_dict(value: object, fields: frozenset[str], label: str) -> dict[str, Any]:
    if (
        type(value) is not dict
        or frozenset(value) != fields
        or any(type(key) is not str for key in value)
    ):
        _fail(f"{label} has inexact fields")
    return value


def _canonical_object(payload: bytes, maximum: int, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= maximum:
        _fail(f"{label} is empty or exceeds its byte cap")
    try:
        value = json.loads(payload.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise TotalColoringArchiveError(f"{label} is not canonical JSON") from exc
    if type(value) is not dict or canonical_json_bytes(value) != payload:
        _fail(f"{label} is not canonical JSON")
    return value


def _read_regular(path: Path, maximum: int, label: str) -> bytes:
    try:
        before = path.lstat()
    except OSError as exc:
        raise TotalColoringArchiveError(f"{label} is unavailable") from exc
    if (
        stat.S_ISLNK(before.st_mode)
        or not stat.S_ISREG(before.st_mode)
        or before.st_nlink != 1
        or not 0 < before.st_size <= maximum
    ):
        _fail(f"{label} is not a bounded singly linked regular file")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise TotalColoringArchiveError(f"{label} cannot be opened safely") from exc
    try:
        opened = os.fstat(descriptor)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_nlink != 1
            or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino)
        ):
            _fail(f"{label} changed while opening")
        chunks: list[bytes] = []
        observed = 0
        while True:
            chunk = os.read(descriptor, min(1024 * 1024, maximum + 1 - observed))
            if not chunk:
                break
            chunks.append(chunk)
            observed += len(chunk)
            if observed > maximum:
                _fail(f"{label} exceeds its byte cap")
        after = os.fstat(descriptor)
        if (
            (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino)
            or after.st_nlink != 1
            or after.st_size != observed
        ):
            _fail(f"{label} changed while reading")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _read_owner_regular(path: Path, maximum: int, label: str) -> bytes:
    payload = _read_regular(path, maximum, label)
    metadata = path.stat(follow_symlinks=False)
    if metadata.st_uid != os.geteuid() or stat.S_IMODE(metadata.st_mode) != 0o600:
        _fail(f"{label} is not owner-only")
    return payload


def _owner_directory_entries(
    path: Path, *, maximum_entries: int, label: str
) -> tuple[Path, ...]:
    try:
        metadata = path.lstat()
        children = tuple(path.iterdir())
    except OSError as exc:
        raise TotalColoringArchiveError(f"{label} is unavailable") from exc
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        _fail(f"{label} is not an owner-only directory")
    if not 0 < len(children) <= maximum_entries:
        _fail(f"{label} inventory is empty or exceeds its bound")
    return children


def _find_readiness_report(root: Path, expected_digest: str) -> tuple[Path, bytes]:
    digest = _digest(expected_digest, "terminal live readiness report")
    matches: list[tuple[Path, bytes]] = []
    for child in _owner_directory_entries(
        root / TOTAL_COLORING_LIVE_READINESS_DIRECTORY,
        maximum_entries=MAX_TOTAL_COLORING_READINESS_FILES,
        label="live readiness report directory",
    ):
        payload = _read_owner_regular(
            child, LIVE_READINESS_MAX_REPORT_BYTES, "live readiness report"
        )
        if sha256_digest(payload) == digest:
            matches.append((child, payload))
    if len(matches) != 1:
        _fail("terminal digest does not select exactly one readiness report")
    return matches[0]


def _validate_process_plan(
    payload: bytes,
    *,
    live_launch_permit_digest: str,
    live_readiness_report_digest: str,
) -> None:
    raw = _exact_dict(
        _canonical_object(
            payload,
            MAX_TOTAL_COLORING_PROCESS_PLAN_BYTES,
            "pinned process command plan",
        ),
        frozenset({"authority_effect", "commands", "profile", "working_directory"}),
        "pinned process command plan",
    )
    commands = raw["commands"]
    if (
        raw["authority_effect"] != "none"
        or raw["profile"] != PINNED_PROCESS_PLAN_PROFILE
        or type(raw["working_directory"]) is not str
        or not Path(raw["working_directory"]).is_absolute()
        or type(commands) is not list
        or len(commands) != len(PINNED_PROCESS_ROLES)
    ):
        _fail("pinned process command plan constants changed")
    roles: list[str] = []
    for value in commands:
        command = _exact_dict(
            value, frozenset({"argv", "role"}), "pinned process command"
        )
        argv = command["argv"]
        role = command["role"]
        if (
            type(role) is not str
            or type(argv) is not list
            or not argv
            or any(type(argument) is not str or not argument for argument in argv)
            or live_launch_permit_digest not in argv
            or live_readiness_report_digest not in argv
        ):
            _fail("pinned process command does not bind exact launch evidence")
        roles.append(role)
    if tuple(roles) != PINNED_PROCESS_ROLES:
        _fail("pinned process command roles changed")


def _validate_process_lifecycle(
    payload: bytes,
    *,
    generation: int,
    expected_coordinator_exit_code: int,
    expected_operational_failure_kind: str | None = None,
) -> None:
    if expected_coordinator_exit_code not in (0, 2):
        _fail("expected coordinator archive exit code is unsupported")
    if not payload.endswith(b"\n"):
        _fail("pinned process lifecycle is not complete canonical JSONL")
    lines = payload.splitlines()
    if not 1 <= len(lines) <= 4096:
        _fail("pinned process lifecycle event count is outside its bound")
    events: list[dict[str, Any]] = []
    fields = frozenset(
        {
            "authority_effect",
            "event",
            "exit_code",
            "generation",
            "pid",
            "profile",
            "role",
            "sequence",
        }
    )
    for sequence, line in enumerate(lines, start=1):
        event = _exact_dict(
            _canonical_object(
                line,
                64 * 1024,
                "pinned process lifecycle event",
            ),
            fields,
            "pinned process lifecycle event",
        )
        if (
            event["authority_effect"] != "none"
            or event["profile"] != PINNED_PROCESS_EVENT_PROFILE
            or event["generation"] != generation
            or event["sequence"] != sequence
            or event["role"] not in PINNED_PROCESS_ROLES
            or type(event["event"]) is not str
            or event["event"] == "kill-sent"
        ):
            _fail("pinned process lifecycle constants or sequence changed")
        events.append(event)
    event_names = tuple(item["event"] for item in events)
    try:
        ready_index = event_names.index("fleet-ready")
        stopped_index = event_names.index("fleet-stopped")
    except ValueError as exc:
        raise TotalColoringArchiveError(
            "pinned process lifecycle lacks ready/stopped evidence"
        ) from exc
    coordinator_exits = tuple(
        (index, item)
        for index, item in enumerate(events)
        if item["event"] == "exited" and item["role"] == "coordinator"
    )
    coordinator_terminations = tuple(
        (index, item)
        for index, item in enumerate(events)
        if item["event"] == "terminate-sent" and item["role"] == "coordinator"
    )
    if (
        len(coordinator_exits) != 1
        or coordinator_exits[0][1]["exit_code"]
        != expected_coordinator_exit_code
        or not ready_index < coordinator_exits[0][0] < stopped_index
        or stopped_index != len(events) - 1
    ):
        _fail("pinned process lifecycle is not one clean completed generation")
    coordinator_exit_index = coordinator_exits[0][0]
    if expected_operational_failure_kind == TOTAL_COLORING_OPERATOR_STOP_FAILURE_KIND:
        if (
            len(coordinator_terminations) != 1
            or not ready_index
            < coordinator_terminations[0][0]
            < coordinator_exit_index
            or coordinator_terminations[0][1]["exit_code"] is not None
            or type(coordinator_terminations[0][1]["pid"]) is not int
        ):
            _fail("operator-stop report lacks its exact coordinator TERM lifecycle")
    elif expected_operational_failure_kind == TOTAL_COLORING_WALL_TIME_FAILURE_KIND:
        if coordinator_terminations:
            _fail("wall-time report unexpectedly claims a coordinator TERM lifecycle")
    elif expected_operational_failure_kind is not None:
        _fail("process lifecycle received another operational failure kind")


@dataclass(frozen=True, slots=True)
class _RetainedLaunchEvidence:
    permit_payload: bytes
    readiness_payload: bytes
    process_generation: int
    command_plan_payload: bytes
    lifecycle_payload: bytes


def _load_source_launch_evidence(
    *,
    root: Path,
    bootstrap: "TotalColoringDistributedBootstrap",
    target_payload: bytes,
    terminal_report: dict[str, Any],
) -> _RetainedLaunchEvidence:
    permit_digest = _digest(
        terminal_report["live_launch_permit_digest"], "terminal live launch permit"
    )
    readiness_digest = _digest(
        terminal_report["live_readiness_report_digest"],
        "terminal live readiness report",
    )
    permit_path = (
        root
        / TOTAL_COLORING_LIVE_PERMIT_DIRECTORY
        / f"{permit_digest.removeprefix('sha256:')}.json"
    )
    permit_payload = _read_owner_regular(
        permit_path,
        TOTAL_COLORING_LIVE_LAUNCH_PERMIT_MAX_BYTES,
        "live launch permit",
    )
    if sha256_digest(permit_payload) != permit_digest:
        _fail("live launch permit filename/digest changed")
    permit = TotalColoringLiveLaunchPermit.from_bytes(permit_payload)
    report_path, readiness_payload = _find_readiness_report(root, readiness_digest)
    readiness = parse_total_coloring_live_readiness_report(readiness_payload)
    if (
        permit.live_readiness_report_digest != readiness_digest
        or permit.live_readiness_report_modified_at_unix_ns
        != report_path.stat(follow_symlinks=False).st_mtime_ns
        or permit.bootstrap_digest != bootstrap.payload_digest
        or permit.target_snapshot_digest != sha256_digest(target_payload)
        or permit.model != bootstrap.model
        or readiness.model != bootstrap.model
    ):
        _fail("retained launch permit/readiness evidence is cross-wired")

    process_root = root / "ui" / "processes"
    generations: list[tuple[int, Path]] = []
    for child in _owner_directory_entries(
        process_root,
        maximum_entries=MAX_PINNED_PROCESS_GENERATIONS,
        label="pinned process generation directory",
    ):
        match = _PROCESS_GENERATION.fullmatch(child.name)
        if match is None or child.is_symlink() or not child.is_dir():
            _fail("pinned process generation inventory is malformed")
        generations.append((int(match.group(1)), child))
    numbers = tuple(sorted(number for number, _path in generations))
    if numbers != tuple(range(1, len(numbers) + 1)):
        _fail("pinned process generation history is not contiguous")
    selected: _RetainedLaunchEvidence | None = None
    for generation, generation_root in sorted(generations, reverse=True):
        try:
            command_plan = _read_owner_regular(
                generation_root / "command-plan.json",
                MAX_TOTAL_COLORING_PROCESS_PLAN_BYTES,
                "pinned process command plan",
            )
            lifecycle = _read_owner_regular(
                generation_root / "lifecycle.jsonl",
                MAX_TOTAL_COLORING_PROCESS_LIFECYCLE_BYTES,
                "pinned process lifecycle",
            )
            _validate_process_plan(
                command_plan,
                live_launch_permit_digest=permit_digest,
                live_readiness_report_digest=readiness_digest,
            )
            _validate_process_lifecycle(
                lifecycle,
                generation=generation,
                expected_coordinator_exit_code=_coordinator_exit_code_for_report(
                    terminal_report
                ),
                expected_operational_failure_kind=(
                    _operational_failure_kind_for_report(terminal_report)
                ),
            )
        except TotalColoringArchiveError:
            continue
        selected = _RetainedLaunchEvidence(
            permit_payload=permit_payload,
            readiness_payload=readiness_payload,
            process_generation=generation,
            command_plan_payload=command_plan,
            lifecycle_payload=lifecycle,
        )
        break
    if selected is None:
        _fail("no clean process generation binds the terminal launch evidence")
    return selected


def _validate_archived_launch_evidence(
    *,
    archive_manifest: CampaignArchiveManifest,
    index: "TotalColoringArchiveIndex",
    bootstrap: "TotalColoringDistributedBootstrap",
    target_payload: bytes,
    report_payload: bytes,
    store: FilesystemContentAddressedStore,
) -> None:
    payloads: dict[str, bytes] = {}
    for label, digest in (
        ("live launch permit", index.live_launch_permit_digest),
        ("live readiness report", index.live_readiness_report_digest),
        ("process command plan", index.process_command_plan_digest),
        ("process lifecycle", index.process_lifecycle_digest),
    ):
        try:
            payload = store.get(digest)
        except (KeyError, OSError, ValueError) as exc:
            raise TotalColoringArchiveError(
                f"archive-indexed {label} is missing from ordinary CAS"
            ) from exc
        if sha256_digest(payload) != digest:
            _fail(f"archive-indexed {label} bytes changed")
        payloads[label] = payload

    permit = TotalColoringLiveLaunchPermit.from_bytes(payloads["live launch permit"])
    readiness = parse_total_coloring_live_readiness_report(
        payloads["live readiness report"]
    )
    report = _parse_terminal_report_document(report_payload)
    if (
        permit.git_identity != archive_manifest.git_identity
        or permit.bootstrap_digest != bootstrap.payload_digest
        or permit.target_snapshot_digest != sha256_digest(target_payload)
        or permit.live_readiness_report_digest
        != index.live_readiness_report_digest
        or permit.payload_digest != index.live_launch_permit_digest
        or permit.model != bootstrap.model
        or readiness.model != bootstrap.model
        or report["live_launch_permit_digest"]
        != index.live_launch_permit_digest
        or report["live_readiness_report_digest"]
        != index.live_readiness_report_digest
    ):
        _fail("archived launch evidence is cross-wired")
    _validate_process_plan(
        payloads["process command plan"],
        live_launch_permit_digest=index.live_launch_permit_digest,
        live_readiness_report_digest=index.live_readiness_report_digest,
    )
    _validate_process_lifecycle(
        payloads["process lifecycle"],
        generation=index.process_generation,
        expected_coordinator_exit_code=_coordinator_exit_code_for_report(report),
        expected_operational_failure_kind=(
            _operational_failure_kind_for_report(report)
        ),
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class TotalColoringArchiveIndex:
    """Authority-inert digest bridge from launch bootstrap to terminal report."""

    bootstrap_manifest_digest: str
    model_boundary_manifest_digest: str
    target_snapshot_digest: str
    terminal_report_digest: str
    live_launch_permit_digest: str
    live_readiness_report_digest: str
    process_generation: int
    process_command_plan_digest: str
    process_lifecycle_digest: str
    campaign_digests: tuple[str, ...]
    profile: str = TOTAL_COLORING_ARCHIVE_INDEX_PROFILE
    schema_version: int = 1
    authority_effect: str = "none"
    mathematical_authority: bool = False
    negative_claims_enabled: bool = False

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority_effect",
            "bootstrap_manifest_digest",
            "campaign_digests",
            "live_launch_permit_digest",
            "live_readiness_report_digest",
            "mathematical_authority",
            "model_boundary_manifest_digest",
            "negative_claims_enabled",
            "profile",
            "process_command_plan_digest",
            "process_generation",
            "process_lifecycle_digest",
            "schema_version",
            "target_snapshot_digest",
            "terminal_report_digest",
        }
    )

    def __post_init__(self) -> None:
        if (
            self.profile != TOTAL_COLORING_ARCHIVE_INDEX_PROFILE
            or self.schema_version != 1
            or self.authority_effect != "none"
            or self.mathematical_authority is not False
            or self.negative_claims_enabled is not False
        ):
            _fail("Total Coloring archive index authority/profile constants changed")
        for value, label in (
            (self.bootstrap_manifest_digest, "archive bootstrap"),
            (self.model_boundary_manifest_digest, "archive model boundary"),
            (self.target_snapshot_digest, "archive target snapshot"),
            (self.terminal_report_digest, "archive terminal report"),
            (self.live_launch_permit_digest, "archive live launch permit"),
            (self.live_readiness_report_digest, "archive live readiness report"),
            (self.process_command_plan_digest, "archive process command plan"),
            (self.process_lifecycle_digest, "archive process lifecycle"),
        ):
            _digest(value, label)
        if (
            type(self.process_generation) is not int
            or not 1 <= self.process_generation <= MAX_PINNED_PROCESS_GENERATIONS
        ):
            _fail("Total Coloring archive process generation is invalid")
        if (
            type(self.campaign_digests) is not tuple
            or len(self.campaign_digests) != 4
            or self.campaign_digests != tuple(sorted(set(self.campaign_digests)))
        ):
            _fail("Total Coloring archive campaign identities are not four exact IDs")
        for value in self.campaign_digests:
            _digest(value, "archive campaign")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority_effect": self.authority_effect,
            "bootstrap_manifest_digest": self.bootstrap_manifest_digest,
            "campaign_digests": list(self.campaign_digests),
            "live_launch_permit_digest": self.live_launch_permit_digest,
            "live_readiness_report_digest": self.live_readiness_report_digest,
            "mathematical_authority": self.mathematical_authority,
            "model_boundary_manifest_digest": self.model_boundary_manifest_digest,
            "negative_claims_enabled": self.negative_claims_enabled,
            "profile": self.profile,
            "process_command_plan_digest": self.process_command_plan_digest,
            "process_generation": self.process_generation,
            "process_lifecycle_digest": self.process_lifecycle_digest,
            "schema_version": self.schema_version,
            "target_snapshot_digest": self.target_snapshot_digest,
            "terminal_report_digest": self.terminal_report_digest,
        }

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > MAX_TOTAL_COLORING_ARCHIVE_INDEX_BYTES:
            _fail("Total Coloring archive index exceeds its byte cap")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TotalColoringArchiveIndex":
        raw = _exact_dict(
            _canonical_object(
                payload,
                MAX_TOTAL_COLORING_ARCHIVE_INDEX_BYTES,
                "Total Coloring archive index",
            ),
            cls._FIELDS,
            "Total Coloring archive index",
        )
        campaigns = raw["campaign_digests"]
        if type(campaigns) is not list:
            _fail("Total Coloring archive index campaign inventory is malformed")
        result = cls(
            bootstrap_manifest_digest=raw["bootstrap_manifest_digest"],
            model_boundary_manifest_digest=raw[
                "model_boundary_manifest_digest"
            ],
            target_snapshot_digest=raw["target_snapshot_digest"],
            terminal_report_digest=raw["terminal_report_digest"],
            live_launch_permit_digest=raw["live_launch_permit_digest"],
            live_readiness_report_digest=raw["live_readiness_report_digest"],
            process_generation=raw["process_generation"],
            process_command_plan_digest=raw["process_command_plan_digest"],
            process_lifecycle_digest=raw["process_lifecycle_digest"],
            campaign_digests=tuple(campaigns),
            profile=raw["profile"],
            schema_version=raw["schema_version"],
            authority_effect=raw["authority_effect"],
            mathematical_authority=raw["mathematical_authority"],
            negative_claims_enabled=raw["negative_claims_enabled"],
        )
        if result.to_bytes() != payload:
            _fail("Total Coloring archive index bytes changed on parse")
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class TotalColoringArchiveCampaignReplay:
    child_id: str
    campaign_digest: str
    terminal_digest: str
    final_frontier_digest: str
    completed_steps: int
    failed_steps: int
    action_kinds: tuple[str, ...]
    payload_chain: tuple[tuple[str, str], ...]

    def __post_init__(self) -> None:
        if type(self.child_id) is not str or not self.child_id:
            _fail("replayed Total Coloring child ID is empty")
        for value, label in (
            (self.campaign_digest, "replayed campaign"),
            (self.terminal_digest, "replayed campaign terminal"),
            (self.final_frontier_digest, "replayed final frontier"),
        ):
            _digest(value, label)
        if (
            not 4 <= self.completed_steps <= 8
            or self.failed_steps != self.completed_steps - 4
            or len(self.action_kinds) != self.completed_steps
        ):
            _fail("replayed Total Coloring campaign has invalid retry accounting")
        compressed = tuple(
            stage
            for index, stage in enumerate(self.action_kinds)
            if index == 0 or self.action_kinds[index - 1] != stage
        )
        if compressed != TOTAL_COLORING_CAUSAL_STAGES:
            _fail("replayed Total Coloring action order changed")
        if tuple(label for label, _digest_value in self.payload_chain) != (
            "candidate",
            "handoff",
            "lemma",
            "skeptic",
        ):
            _fail("replayed Total Coloring payload-chain labels changed")
        for _label, digest_value in self.payload_chain:
            _digest(digest_value, "replayed payload chain")


@dataclass(frozen=True, slots=True, kw_only=True)
class TotalColoringArchivePartialCampaignReplay:
    """One independently reconstructed row from a partial-failure snapshot."""

    child_id: str
    campaign_digest: str
    terminal_digest: str | None
    final_frontier_digest: str
    completed_steps: int
    failed_steps: int
    action_kinds: tuple[str, ...]
    state: str
    open_work_digest: str | None

    def __post_init__(self) -> None:
        if type(self.child_id) is not str or not self.child_id:
            _fail("partial replay Total Coloring child ID is empty")
        _digest(self.campaign_digest, "partial replay campaign")
        _digest(self.final_frontier_digest, "partial replay frontier")
        if self.terminal_digest is not None:
            _digest(self.terminal_digest, "partial replay campaign terminal")
        if self.open_work_digest is not None:
            _digest(self.open_work_digest, "partial replay open work")
        if (
            type(self.completed_steps) is not int
            or not 0 <= self.completed_steps <= 8
            or type(self.failed_steps) is not int
            or not 0 <= self.failed_steps <= self.completed_steps
            or type(self.action_kinds) is not tuple
            or len(self.action_kinds) not in {
                self.completed_steps,
                self.completed_steps + 1,
            }
            or any(type(item) is not str or not item for item in self.action_kinds)
        ):
            _fail("partial replay Total Coloring step accounting is invalid")
        allowed = {
            "campaign_terminal_failure",
            TOTAL_COLORING_OPERATOR_STOP_FAILURE_KIND,
            TOTAL_COLORING_WALL_TIME_FAILURE_KIND,
            "complete_causal_chain",
            "in_progress",
            "not_started",
            "transport_dead_letter",
        }
        if self.state not in allowed:
            _fail("partial replay Total Coloring state is unsupported")
        terminal_state = self.state in {
            "campaign_terminal_failure",
            "complete_causal_chain",
        }
        open_state = self.state in {
            "in_progress",
            "transport_dead_letter",
        }
        operational_state = self.state in _OPERATIONAL_FAILURE_KINDS
        if (self.terminal_digest is not None) != terminal_state:
            _fail("partial replay Total Coloring state bindings differ")
        if operational_state:
            if self.terminal_digest is not None:
                _fail("operational partial replay unexpectedly grants a terminal")
        elif (self.open_work_digest is not None) != open_state:
            _fail("partial replay Total Coloring state bindings differ")


@dataclass(frozen=True, slots=True, kw_only=True)
class TotalColoringArchiveReplayReport:
    archive_manifest_digest: str
    archive_index_digest: str
    bootstrap_manifest_digest: str
    model_boundary_manifest_digest: str
    target_snapshot_digest: str
    terminal_report_digest: str
    live_launch_permit_digest: str
    live_readiness_report_digest: str
    process_generation: int
    process_command_plan_digest: str
    process_lifecycle_digest: str
    campaigns: tuple[
        TotalColoringArchiveCampaignReplay
        | TotalColoringArchivePartialCampaignReplay,
        ...,
    ]
    broker_integrity_passed: bool
    outcome: str = "success"
    failure_count: int = 0
    profile: str = TOTAL_COLORING_ARCHIVE_REPLAY_PROFILE
    schema_version: int = 1
    authority_effect: str = "none"
    mathematical_authority: bool = False

    def __post_init__(self) -> None:
        if (
            self.profile != TOTAL_COLORING_ARCHIVE_REPLAY_PROFILE
            or self.schema_version != 1
            or self.authority_effect != "none"
            or self.mathematical_authority is not False
            or self.broker_integrity_passed is not True
            or self.outcome not in {"success", "partial_failure"}
            or type(self.failure_count) is not int
            or not 0 <= self.failure_count <= 4
        ):
            _fail("Total Coloring archive replay authority/profile constants changed")
        for value, label in (
            (self.archive_manifest_digest, "replayed archive manifest"),
            (self.archive_index_digest, "replayed archive index"),
            (self.bootstrap_manifest_digest, "replayed bootstrap"),
            (self.model_boundary_manifest_digest, "replayed model boundary"),
            (self.target_snapshot_digest, "replayed target snapshot"),
            (self.terminal_report_digest, "replayed terminal report"),
            (self.live_launch_permit_digest, "replayed live launch permit"),
            (self.live_readiness_report_digest, "replayed live readiness report"),
            (self.process_command_plan_digest, "replayed process command plan"),
            (self.process_lifecycle_digest, "replayed process lifecycle"),
        ):
            _digest(value, label)
        if (
            type(self.process_generation) is not int
            or not 1 <= self.process_generation <= MAX_PINNED_PROCESS_GENERATIONS
        ):
            _fail("replayed process generation is invalid")
        if (
            type(self.campaigns) is not tuple
            or len(self.campaigns) != 4
        ):
            _fail("Total Coloring archive replay lacks four exact campaigns")
        expected_type = (
            TotalColoringArchiveCampaignReplay
            if self.outcome == "success"
            else TotalColoringArchivePartialCampaignReplay
        )
        if (
            (self.outcome == "success" and self.failure_count != 0)
            or (self.outcome == "partial_failure" and self.failure_count < 1)
            or any(type(item) is not expected_type for item in self.campaigns)
        ):
            _fail("Total Coloring archive replay outcome/campaign type changed")
        for item in self.campaigns:
            item.__post_init__()
        if tuple(item.child_id for item in self.campaigns) != tuple(
            sorted(item.child_id for item in self.campaigns)
        ):
            _fail("Total Coloring archive replay campaigns are not canonical")


@dataclass(frozen=True, slots=True, kw_only=True)
class CreatedTotalColoringCampaignArchive:
    manifest: CampaignArchiveManifest
    index: TotalColoringArchiveIndex
    generic_reopen: CampaignArchiveReopenReport
    target_replay: TotalColoringArchiveReplayReport


def _load_target_components(
    *,
    launch: PinnedSingleVMLaunchManifest,
    store: FilesystemContentAddressedStore,
) -> tuple[
    TotalColoringDistributedBootstrap,
    SpiderLiveCodexBoundaryManifest,
    bytes,
]:
    try:
        bootstrap_payload = store.get(launch.bootstrap_manifest_digest)
    except (KeyError, OSError, ValueError) as exc:
        raise TotalColoringArchiveError(
            "launch bootstrap digest is missing from restored ordinary CAS"
        ) from exc
    bootstrap = TotalColoringDistributedBootstrap.from_bytes(bootstrap_payload)
    if (
        bootstrap.payload_digest != launch.bootstrap_manifest_digest
        or bootstrap.campaign_digests != launch.campaign_digests
        or bootstrap.route_inventory != launch.route_inventory
        or bootstrap.coordinator_identity_digest
        != launch.coordinator_identity_digest
        or bootstrap.maximum_attempt_wall_time_ms
        != launch.budgets.maximum_attempt_wall_time_ms
        or bootstrap.maximum_model_tool_calls_per_attempt
        != launch.budgets.maximum_model_tool_calls_per_attempt
        or bootstrap.maximum_model_network_requests_per_attempt
        != launch.budgets.maximum_model_network_requests_per_attempt
    ):
        _fail("restored Total Coloring bootstrap differs from public launch")
    try:
        boundary_payload = store.get(bootstrap.model_boundary_manifest_digest)
        target_payload = store.get(bootstrap.target_snapshot_digest)
    except (KeyError, OSError, ValueError) as exc:
        raise TotalColoringArchiveError(
            "bootstrap-linked model boundary or target snapshot is missing from CAS"
        ) from exc
    boundary = SpiderLiveCodexBoundaryManifest.from_bytes(boundary_payload)
    if (
        boundary.payload_digest != bootstrap.model_boundary_manifest_digest
        or boundary.model != bootstrap.model
        or boundary.boundary_profile != bootstrap.model_boundary_profile
    ):
        _fail("restored Total Coloring model boundary differs from bootstrap")
    _canonical_object(
        target_payload,
        MAX_TOTAL_COLORING_TARGET_SNAPSHOT_BYTES,
        "restored Total Coloring target snapshot",
    )
    if sha256_digest(target_payload) != bootstrap.target_snapshot_digest:
        _fail("restored Total Coloring target snapshot differs from bootstrap")
    return bootstrap, boundary, target_payload


def _sqlite_online_backup(source: Path, destination: Path, label: str) -> None:
    try:
        metadata = source.lstat()
    except OSError as exc:
        raise TotalColoringArchiveError(f"{label} is unavailable") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        _fail(f"{label} is not a regular SQLite file")
    destination.parent.mkdir(parents=True, exist_ok=True)
    source_connection: sqlite3.Connection | None = None
    destination_connection: sqlite3.Connection | None = None
    try:
        source_connection = sqlite3.connect(
            f"file:{source.as_posix()}?mode=ro",
            uri=True,
            isolation_level=None,
            timeout=30,
        )
        source_connection.execute("PRAGMA query_only = ON")
        destination_connection = sqlite3.connect(destination, isolation_level=None)
        source_connection.backup(destination_connection)
    except sqlite3.Error as exc:
        raise TotalColoringArchiveError(f"cannot snapshot {label}") from exc
    finally:
        if destination_connection is not None:
            destination_connection.close()
        if source_connection is not None:
            source_connection.close()


def _load_archive_index(
    ledger: SQLiteLedger,
    store: FilesystemContentAddressedStore,
    bootstrap: TotalColoringDistributedBootstrap,
) -> TotalColoringArchiveIndex:
    matches: list[TotalColoringArchiveIndex] = []
    for record in ledger.records(kind=TOTAL_COLORING_ARCHIVE_INDEX_RECORD_KIND):
        try:
            index = TotalColoringArchiveIndex.from_bytes(record.canonical_bytes)
        except (TypeError, ValueError, RuntimeError) as exc:
            raise TotalColoringArchiveError(
                "ledger contains a malformed Total Coloring archive index"
            ) from exc
        if record.content_id != index.payload_digest:
            _fail("Total Coloring archive index ledger identity changed")
        if index.bootstrap_manifest_digest == bootstrap.payload_digest:
            try:
                indexed_payload = store.get(index.payload_digest)
            except (KeyError, OSError, ValueError) as exc:
                raise TotalColoringArchiveError(
                    "ledger-linked Total Coloring archive index is absent from CAS"
                ) from exc
            if indexed_payload != index.to_bytes():
                _fail("ledger and CAS Total Coloring archive index bytes differ")
            matches.append(index)
    if len(matches) != 1:
        _fail("launch bootstrap does not select exactly one archive index")
    index = matches[0]
    if (
        index.model_boundary_manifest_digest
        != bootstrap.model_boundary_manifest_digest
        or index.target_snapshot_digest != bootstrap.target_snapshot_digest
        or index.campaign_digests != bootstrap.campaign_digests
    ):
        _fail("Total Coloring archive index is cross-wired to its bootstrap")
    return index


_REPORT_FIELDS = frozenset(
    {
        "authority_effect",
        "bootstrap_digest",
        "campaigns",
        "coordinator_epoch",
        "live_launch_permit_digest",
        "live_readiness_report_digest",
        "mathematical_authority",
        "negative_claims_enabled",
        "profile",
        "schema_version",
        "wall_time_ms",
    }
)
_PARTIAL_REPORT_FIELDS = frozenset(
    {
        *_REPORT_FIELDS,
        "failures",
        "outcome",
    }
)
_REPORT_CAMPAIGN_FIELDS = frozenset(
    {
        "action_kinds_in_order",
        "campaign_digest",
        "child_id",
        "completed_steps",
        "cross_principal_handoffs_observed",
        "execution_principals_in_order",
        "failed_steps",
        "final_frontier_digest",
        "graph_payload_digest",
        "payload_chain",
        "stop_reason",
    }
)
_PARTIAL_REPORT_CAMPAIGN_FIELDS = frozenset(
    {
        "action_kinds_in_order",
        "campaign_digest",
        "child_id",
        "completed_steps",
        "failed_steps",
        "final_frontier_digest",
        "graph_payload_digest",
        "open_work",
        "state",
        "stop_reason",
    }
)
_PARTIAL_REPORT_OPEN_WORK_FIELDS = frozenset(
    {"action_kind", "decision_digest", "status", "work_digest"}
)
_PARTIAL_REPORT_FAILURE_FIELDS = frozenset(
    {
        "action_kind",
        "campaign_digest",
        "child_id",
        "dead_letter_reason",
        "decision_digest",
        "delivery_count",
        "failure_kind",
        "max_deliveries",
        "stop_reason",
        "work_digest",
    }
)


def _parse_terminal_report_document(payload: bytes) -> dict[str, Any]:
    report = _canonical_object(
        payload,
        MAX_TOTAL_COLORING_REPORT_BYTES,
        "Total Coloring terminal report",
    )
    fields = frozenset(report)
    if fields == _REPORT_FIELDS:
        return _exact_dict(report, _REPORT_FIELDS, "Total Coloring terminal report")
    if fields == _PARTIAL_REPORT_FIELDS:
        parsed = _exact_dict(
            report,
            _PARTIAL_REPORT_FIELDS,
            "Total Coloring partial-failure report",
        )
        if parsed["outcome"] != "partial_failure":
            _fail("Total Coloring partial-failure report outcome changed")
        return parsed
    _fail("Total Coloring terminal report has inexact fields")


def _coordinator_exit_code_for_report(report: dict[str, Any]) -> int:
    if frozenset(report) == _REPORT_FIELDS:
        return 0
    if (
        frozenset(report) == _PARTIAL_REPORT_FIELDS
        and report.get("outcome") == "partial_failure"
    ):
        return 2
    _fail("Total Coloring report cannot select a process exit code")


def _operational_failure_kind_for_report(
    report: dict[str, Any],
) -> str | None:
    """Select the one lifecycle-bound operational stop, if present."""

    if frozenset(report) == _REPORT_FIELDS:
        return None
    if frozenset(report) != _PARTIAL_REPORT_FIELDS:
        _fail("operational failure lookup received another report shape")
    failures = report["failures"]
    if type(failures) is not list:
        _fail("operational partial failure inventory is not an array")
    operational = []
    for value in failures:
        if type(value) is not dict:
            _fail("operational partial failure row is not an object")
        kind = value.get("failure_kind")
        if kind in _OPERATIONAL_FAILURE_KINDS:
            operational.append(kind)
    if not operational:
        return None
    if len(operational) != 1 or len(failures) != 1:
        _fail("operational stop must be the sole exact partial failure")
    return operational[0]


def _validate_report_constants(
    report: dict[str, Any], bootstrap: TotalColoringDistributedBootstrap
) -> None:
    if (
        report["profile"] != TOTAL_COLORING_DISTRIBUTED_REPORT_PROFILE
        or report["schema_version"] != 1
        or report["authority_effect"] != "none"
        or report["mathematical_authority"] is not False
        or report["negative_claims_enabled"] is not False
        or report["bootstrap_digest"] != bootstrap.payload_digest
        or type(report["coordinator_epoch"]) is not int
        or report["coordinator_epoch"] < 1
        or type(report["wall_time_ms"]) is not int
        or report["wall_time_ms"] < 0
    ):
        _fail("Total Coloring terminal report constants or bootstrap changed")
    _digest(report["live_launch_permit_digest"], "terminal live launch permit")
    _digest(
        report["live_readiness_report_digest"],
        "terminal live readiness report",
    )


def _validate_success_terminal_report(
    *,
    report: dict[str, Any],
    bootstrap: TotalColoringDistributedBootstrap,
    slots: tuple,
    journal: ResearchJournal,
    store: FilesystemContentAddressedStore,
    broker: ExperimentalSQLiteResearchBroker,
) -> tuple[TotalColoringArchiveCampaignReplay, ...]:
    _exact_dict(report, _REPORT_FIELDS, "Total Coloring terminal report")
    _validate_report_constants(report, bootstrap)
    raw_rows = report["campaigns"]
    if type(raw_rows) is not list or len(raw_rows) != 4:
        _fail("Total Coloring terminal report does not contain four campaigns")
    row_by_campaign: dict[str, dict[str, Any]] = {}
    for value in raw_rows:
        row = _exact_dict(value, _REPORT_CAMPAIGN_FIELDS, "terminal campaign row")
        campaign_digest = _digest(row["campaign_digest"], "terminal row campaign")
        if campaign_digest in row_by_campaign:
            _fail("Total Coloring terminal report repeats a campaign")
        row_by_campaign[campaign_digest] = row

    slot_by_campaign = {item.campaign_digest: item for item in slots}
    if set(row_by_campaign) != set(slot_by_campaign):
        _fail("Total Coloring terminal report campaign inventory changed")
    replayed: list[TotalColoringArchiveCampaignReplay] = []
    for child in bootstrap.children:
        slot = slot_by_campaign[child.campaign_digest]
        row = row_by_campaign[child.campaign_digest]
        state = journal.resume(child.campaign_digest)
        if (
            state.spec != slot.spec
            or state.initial_graph != slot.initial_graph
            or state.campaign_terminal is None
            or state.open_decision is not None
            or not 4 <= state.completed_steps <= 8
            or state.failed_steps != state.completed_steps - 4
        ):
            _fail("restored Total Coloring journal is not an exact terminal slot")
        actions = tuple(
            journal.load_proposed_action(decision.selected_action_digest)
            for decision in state.decisions
        )
        action_kinds = tuple(item.binding.action_kind for item in actions)
        compressed_action_kinds = tuple(
            stage
            for index, stage in enumerate(action_kinds)
            if index == 0 or action_kinds[index - 1] != stage
        )
        if (
            compressed_action_kinds != TOTAL_COLORING_CAUSAL_STAGES
            or len(action_kinds) != state.completed_steps
        ):
            _fail("restored Total Coloring journal causal stages changed")
        principals: list[str] = []
        for decision, action in zip(state.decisions, actions, strict=True):
            work = ResearchWorkOrder.bind(decision, action)
            consumer = broker.state(work.work_digest).lease_consumer_id
            if type(consumer) is not str or ":" not in consumer:
                _fail("restored Total Coloring work lost consumer attribution")
            principals.append(consumer.split(":", 1)[0])
        handoff_index = action_kinds.index(TOTAL_COLORING_CAUSAL_STAGES[1])
        lemma_index = action_kinds.index(TOTAL_COLORING_CAUSAL_STAGES[2])
        skeptic_index = action_kinds.index(TOTAL_COLORING_CAUSAL_STAGES[3])
        if (
            principals[handoff_index - 1] == principals[handoff_index]
            or principals[skeptic_index - 1] == principals[skeptic_index]
        ):
            _fail("restored Total Coloring causal handoffs did not cross principals")

        artifacts = {item.artifact_digest: item for item in state.initial_graph.artifacts}
        for terminal in state.step_terminals:
            delta = journal.load_delta(terminal.delta_digest)
            for artifact in delta.artifacts:
                prior = artifacts.get(artifact.artifact_digest)
                if prior is not None and prior != artifact:
                    _fail("restored Total Coloring artifact identity forked")
                artifacts[artifact.artifact_digest] = artifact

        def one(media_type: str):  # type: ignore[no-untyped-def]
            matches = tuple(
                item for item in artifacts.values() if item.media_type == media_type
            )
            if len(matches) != 1:
                _fail(f"restored campaign lacks exactly one {media_type} artifact")
            return matches[0]

        candidate_artifact = one(TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE)
        handoff_artifact = one(TOTAL_COLORING_HANDOFF_MEDIA_TYPE)
        lemma_artifact = one(TOTAL_COLORING_LEMMA_MEDIA_TYPE)
        skeptic_artifact = one(TOTAL_COLORING_SKEPTIC_MEDIA_TYPE)
        try:
            certificate = TotalColoringCertificate.from_bytes(
                store.get(candidate_artifact.payload_digest)
            )
            handoff = TotalColoringRecoloringHandoff.from_bytes(
                store.get(handoff_artifact.payload_digest)
            )
            lemma = TotalColoringLemmaCandidate.from_bytes(
                store.get(lemma_artifact.payload_digest)
            )
            skeptic = TotalColoringSkepticReport.from_bytes(
                store.get(skeptic_artifact.payload_digest)
            )
            lemma_task = TotalColoringLemmaTask.from_bytes(
                store.get(actions[lemma_index].envelope.target_digest)
            )
            skeptic_task = TotalColoringSkepticTask.from_bytes(
                store.get(actions[skeptic_index].envelope.target_digest)
            )
        except (KeyError, OSError, TypeError, ValueError, RuntimeError) as exc:
            raise TotalColoringArchiveError(
                "restored Total Coloring causal payload cannot be parsed"
            ) from exc
        if not (
            verify_total_coloring(child.graph, certificate)
            and verify_total_coloring_independent(child.graph, certificate)
        ):
            _fail("restored Total Coloring certificate failed independent replay")
        if (
            certificate.graph_payload_digest != child.graph_payload_digest
            or handoff.graph_payload_digest != child.graph_payload_digest
            or handoff.certificate_payload_digest
            != candidate_artifact.payload_digest
            or lemma.source_handoff_payload_digests
            != (handoff_artifact.payload_digest,)
            or skeptic.lemma_candidate_payload_digest
            != lemma_artifact.payload_digest
            or lemma_task.source_handoff_payload_digests
            != (handoff_artifact.payload_digest,)
            or lemma_task.target_snapshot_digest != bootstrap.target_snapshot_digest
            or skeptic_task.source_handoff_payload_digests
            != (handoff_artifact.payload_digest,)
            or skeptic_task.lemma_candidate_payload_digest
            != lemma_artifact.payload_digest
            or skeptic_task.target_snapshot_digest != bootstrap.target_snapshot_digest
        ):
            _fail("restored Total Coloring candidate/handoff/lemma/skeptic chain changed")
        chain = (
            ("candidate", candidate_artifact.payload_digest),
            ("handoff", handoff_artifact.payload_digest),
            ("lemma", lemma_artifact.payload_digest),
            ("skeptic", skeptic_artifact.payload_digest),
        )
        expected_row = {
            "action_kinds_in_order": list(action_kinds),
            "campaign_digest": child.campaign_digest,
            "child_id": child.child_id,
            "completed_steps": state.completed_steps,
            "cross_principal_handoffs_observed": True,
            "execution_principals_in_order": principals,
            "failed_steps": state.failed_steps,
            "final_frontier_digest": state.frontier_digest,
            "graph_payload_digest": child.graph_payload_digest,
            "payload_chain": {label: digest_value for label, digest_value in chain},
            "stop_reason": state.campaign_terminal.stop_reason.value,
        }
        if row != expected_row:
            _fail("Total Coloring terminal report differs from journal replay")
        replayed.append(
            TotalColoringArchiveCampaignReplay(
                child_id=child.child_id,
                campaign_digest=child.campaign_digest,
                terminal_digest=state.campaign_terminal.campaign_terminal_digest,
                final_frontier_digest=state.frontier_digest,
                completed_steps=state.completed_steps,
                failed_steps=state.failed_steps,
                action_kinds=action_kinds,
                payload_chain=chain,
            )
        )
    return tuple(replayed)


def _journal_artifact_media_types(state: Any, journal: ResearchJournal) -> tuple[str, ...]:
    artifacts = {
        item.artifact_digest: item for item in state.initial_graph.artifacts
    }
    for terminal in state.step_terminals:
        delta = journal.load_delta(terminal.delta_digest)
        for artifact in delta.artifacts:
            prior = artifacts.get(artifact.artifact_digest)
            if prior is not None and prior != artifact:
                _fail("restored partial Total Coloring artifact identity forked")
            artifacts[artifact.artifact_digest] = artifact
    return tuple(item.media_type for item in artifacts.values())


def _partial_state_has_complete_chain(
    *,
    state: Any,
    action_kinds: tuple[str, ...],
    journal: ResearchJournal,
) -> bool:
    compressed = tuple(
        stage
        for index, stage in enumerate(action_kinds)
        if index == 0 or action_kinds[index - 1] != stage
    )
    media_types = _journal_artifact_media_types(state, journal)
    required = (
        TOTAL_COLORING_CERTIFICATE_MEDIA_TYPE,
        TOTAL_COLORING_HANDOFF_MEDIA_TYPE,
        TOTAL_COLORING_LEMMA_MEDIA_TYPE,
        TOTAL_COLORING_SKEPTIC_MEDIA_TYPE,
    )
    return (
        state.campaign_terminal is not None
        and compressed == TOTAL_COLORING_CAUSAL_STAGES
        and len(action_kinds) == state.completed_steps
        and 4 <= state.completed_steps <= 8
        and state.failed_steps == state.completed_steps - 4
        and all(media_types.count(media_type) == 1 for media_type in required)
    )


def _validate_partial_failure_report(
    *,
    report: dict[str, Any],
    bootstrap: TotalColoringDistributedBootstrap,
    slots: tuple,
    journal: ResearchJournal,
    broker: ExperimentalSQLiteResearchBroker,
    maximum_campaign_wall_time_ms: int,
) -> tuple[
    tuple[TotalColoringArchivePartialCampaignReplay, ...],
    int,
]:
    _exact_dict(
        report,
        _PARTIAL_REPORT_FIELDS,
        "Total Coloring partial-failure report",
    )
    _validate_report_constants(report, bootstrap)
    if report["outcome"] != "partial_failure":
        _fail("Total Coloring partial-failure report outcome changed")
    raw_rows = report["campaigns"]
    raw_failures = report["failures"]
    if (
        type(raw_rows) is not list
        or len(raw_rows) != 4
        or type(raw_failures) is not list
        or not 1 <= len(raw_failures) <= 4
    ):
        _fail("Total Coloring partial report inventory is invalid")

    operational_failure_kind = _operational_failure_kind_for_report(report)
    if (
        type(maximum_campaign_wall_time_ms) is not int
        or maximum_campaign_wall_time_ms <= 0
    ):
        _fail("Total Coloring archive campaign wall-time bound is invalid")
    if operational_failure_kind == TOTAL_COLORING_WALL_TIME_FAILURE_KIND and not (
        maximum_campaign_wall_time_ms
        <= report["wall_time_ms"]
        <= maximum_campaign_wall_time_ms
        + MAX_TOTAL_COLORING_OPERATIONAL_WALL_OVERRUN_MS
    ):
        _fail("operational campaign wall-time trigger is absent, false, or unbounded")

    parsed_rows = tuple(
        _exact_dict(
            value,
            _PARTIAL_REPORT_CAMPAIGN_FIELDS,
            "partial campaign row",
        )
        for value in raw_rows
    )
    parsed_failures = tuple(
        _exact_dict(
            value,
            _PARTIAL_REPORT_FAILURE_FIELDS,
            "partial campaign failure",
        )
        for value in raw_failures
    )
    expected_campaign_order = tuple(
        child.campaign_digest for child in bootstrap.children
    )
    observed_campaign_order = tuple(
        _digest(row["campaign_digest"], "partial row campaign")
        for row in parsed_rows
    )
    if observed_campaign_order != expected_campaign_order:
        _fail("Total Coloring partial report campaign order changed")
    slot_by_campaign = {item.campaign_digest: item for item in slots}
    if set(slot_by_campaign) != set(expected_campaign_order):
        _fail("restored Total Coloring partial slot inventory changed")

    expected_failures: list[dict[str, Any]] = []
    natural_failure_count = 0
    operational_failure_selected = False
    replayed: list[TotalColoringArchivePartialCampaignReplay] = []
    for child, row in zip(bootstrap.children, parsed_rows, strict=True):
        slot = slot_by_campaign[child.campaign_digest]
        state = journal.resume(child.campaign_digest)
        if state.spec != slot.spec or state.initial_graph != slot.initial_graph:
            _fail("restored Total Coloring partial journal slot changed")
        actions = tuple(
            journal.load_proposed_action(decision.selected_action_digest)
            for decision in state.decisions
        )
        for decision, action in zip(state.decisions, actions, strict=True):
            ResearchWorkOrder.bind(decision, action)
        action_kinds = tuple(item.binding.action_kind for item in actions)
        open_work: dict[str, Any] | None = None
        open_work_digest: str | None = None
        stop_reason = (
            None
            if state.campaign_terminal is None
            else state.campaign_terminal.stop_reason.value
        )
        if state.campaign_terminal is not None:
            if state.open_decision is not None:
                _fail("restored terminal partial campaign retained open work")
            complete = _partial_state_has_complete_chain(
                state=state,
                action_kinds=action_kinds,
                journal=journal,
            )
            state_label = (
                "complete_causal_chain"
                if complete
                else "campaign_terminal_failure"
            )
            if not complete:
                expected_failures.append(
                    {
                        "action_kind": None,
                        "campaign_digest": child.campaign_digest,
                        "child_id": child.child_id,
                        "dead_letter_reason": None,
                        "decision_digest": None,
                        "delivery_count": None,
                        "failure_kind": (
                            "campaign_terminal_without_causal_chain"
                        ),
                        "max_deliveries": None,
                        "stop_reason": stop_reason,
                        "work_digest": None,
                    }
                )
                natural_failure_count += 1
        elif state.open_decision is None:
            state_label = "not_started"
        else:
            decision = state.open_decision
            action = actions[-1]
            work = ResearchWorkOrder.bind(decision, action)
            work_state = broker.state(work.work_digest)
            if (
                work_state.campaign_digest != child.campaign_digest
                or work_state.decision_digest != decision.decision_digest
            ):
                _fail("restored Total Coloring partial broker work is cross-wired")
            open_work_digest = work.work_digest
            open_work = {
                "action_kind": action.binding.action_kind,
                "decision_digest": decision.decision_digest,
                "status": work_state.status,
                "work_digest": work.work_digest,
            }
            if work_state.status == "dead_letter":
                state_label = "transport_dead_letter"
                expected_failures.append(
                    {
                        "action_kind": action.binding.action_kind,
                        "campaign_digest": child.campaign_digest,
                        "child_id": child.child_id,
                        "dead_letter_reason": work_state.dead_letter_reason,
                        "decision_digest": decision.decision_digest,
                        "delivery_count": work_state.delivery_count,
                        "failure_kind": "transport_dead_letter",
                        "max_deliveries": work_state.max_deliveries,
                        "stop_reason": None,
                        "work_digest": work.work_digest,
                    }
                )
                natural_failure_count += 1
            else:
                state_label = "in_progress"

        if (
            operational_failure_kind is not None
            and not operational_failure_selected
            and state_label != "complete_causal_chain"
        ):
            expected_failures.append(
                {
                    "action_kind": (
                        None if open_work is None else open_work["action_kind"]
                    ),
                    "campaign_digest": child.campaign_digest,
                    "child_id": child.child_id,
                    "dead_letter_reason": None,
                    "decision_digest": (
                        None if open_work is None else open_work["decision_digest"]
                    ),
                    "delivery_count": None,
                    "failure_kind": operational_failure_kind,
                    "max_deliveries": None,
                    "stop_reason": stop_reason,
                    "work_digest": (
                        None if open_work is None else open_work["work_digest"]
                    ),
                }
            )
            state_label = operational_failure_kind
            operational_failure_selected = True

        expected_row = {
            "action_kinds_in_order": list(action_kinds),
            "campaign_digest": child.campaign_digest,
            "child_id": child.child_id,
            "completed_steps": state.completed_steps,
            "failed_steps": state.failed_steps,
            "final_frontier_digest": state.frontier_digest,
            "graph_payload_digest": child.graph_payload_digest,
            "open_work": open_work,
            "state": state_label,
            "stop_reason": stop_reason,
        }
        if row != expected_row:
            _fail("Total Coloring partial report row differs from journal/broker replay")
        replayed.append(
            TotalColoringArchivePartialCampaignReplay(
                child_id=child.child_id,
                campaign_digest=child.campaign_digest,
                terminal_digest=(
                    None
                    if state.campaign_terminal is None
                    else state.campaign_terminal.campaign_terminal_digest
                ),
                final_frontier_digest=state.frontier_digest,
                completed_steps=state.completed_steps,
                failed_steps=state.failed_steps,
                action_kinds=action_kinds,
                state=state_label,
                open_work_digest=open_work_digest,
            )
        )

    if operational_failure_kind is not None and (
        natural_failure_count != 0 or not operational_failure_selected
    ):
        _fail("operational stop conflicts with retained natural failure state")
    expected_failures.sort(
        key=lambda item: (item["campaign_digest"], item["failure_kind"])
    )
    if list(parsed_failures) != expected_failures:
        _fail("Total Coloring partial failures differ from journal/broker replay")
    return tuple(replayed), len(expected_failures)


def _validate_terminal_report(
    *,
    payload: bytes,
    bootstrap: TotalColoringDistributedBootstrap,
    slots: tuple,
    journal: ResearchJournal,
    store: FilesystemContentAddressedStore,
    broker: ExperimentalSQLiteResearchBroker,
    maximum_campaign_wall_time_ms: int,
) -> tuple[
    tuple[
        TotalColoringArchiveCampaignReplay
        | TotalColoringArchivePartialCampaignReplay,
        ...,
    ],
    str,
    int,
]:
    report = _parse_terminal_report_document(payload)
    if frozenset(report) == _REPORT_FIELDS:
        campaigns = _validate_success_terminal_report(
            report=report,
            bootstrap=bootstrap,
            slots=slots,
            journal=journal,
            store=store,
            broker=broker,
        )
        return campaigns, "success", 0
    campaigns, failure_count = _validate_partial_failure_report(
        report=report,
        bootstrap=bootstrap,
        slots=slots,
        journal=journal,
        broker=broker,
        maximum_campaign_wall_time_ms=maximum_campaign_wall_time_ms,
    )
    return campaigns, "partial_failure", failure_count


def _replay_databases(
    *,
    ledger_path: Path,
    broker_path: Path,
    store: FilesystemContentAddressedStore,
    bootstrap: TotalColoringDistributedBootstrap,
    boundary: SpiderLiveCodexBoundaryManifest,
    target_payload: bytes,
    report_payload: bytes,
    require_index: bool,
    maximum_campaign_wall_time_ms: int,
) -> tuple[
    TotalColoringArchiveIndex | None,
    tuple[
        TotalColoringArchiveCampaignReplay
        | TotalColoringArchivePartialCampaignReplay,
        ...,
    ],
    str,
    int,
]:
    with tempfile.TemporaryDirectory(prefix="proofgraph-total-archive-replay-") as raw:
        temporary = Path(raw)
        planning_store = FilesystemContentAddressedStore(temporary / "planning-cas")
        rebuilt, slots = _build_bootstrap(
            model=bootstrap.model,
            boundary_manifest=boundary,
            target_snapshot_payload=target_payload,
            store=planning_store,
            live=True,
        )
        if rebuilt != bootstrap:
            _fail("restored Total Coloring slots differ from archived bootstrap")
        copied_ledger = temporary / "authority.sqlite3"
        copied_broker = temporary / "broker.sqlite3"
        _sqlite_online_backup(ledger_path, copied_ledger, "authority ledger")
        _sqlite_online_backup(broker_path, copied_broker, "broker/control database")
        ledger = SQLiteLedger(copied_ledger)
        broker = ExperimentalSQLiteResearchBroker(copied_broker, store)
        try:
            ledger.validate_integrity()
            broker.check_integrity()
            index = (
                _load_archive_index(ledger, store, bootstrap)
                if require_index
                else None
            )
            replayed, outcome, failure_count = _validate_terminal_report(
                payload=report_payload,
                bootstrap=bootstrap,
                slots=slots,
                journal=ResearchJournal(ledger, store),
                store=store,
                broker=broker,
                maximum_campaign_wall_time_ms=maximum_campaign_wall_time_ms,
            )
        finally:
            broker.close()
            ledger.close()
    return index, replayed, outcome, failure_count


def materialize_total_coloring_archive_metadata(
    run_root: str | os.PathLike[str],
    *,
    target_snapshot_path: Path = DEFAULT_TOTAL_COLORING_TARGET,
) -> TotalColoringArchiveIndex:
    """Validate a paused terminal run, then add its digest-only archive bridge.

    This operation adds ordinary CAS objects and one authority-inert canonical
    ledger record.  It neither changes a campaign journal nor grants proof
    authority.  Call it only after campaign mutation has been paused.
    """

    root = Path(run_root).resolve(strict=True)
    if root.is_symlink() or not root.is_dir():
        _fail("Total Coloring run root is unsafe")
    launch = PinnedSingleVMLaunchManifest.from_bytes(
        _read_regular(root / "launch-manifest.json", 2 * 1024 * 1024, "launch manifest")
    )
    if launch.paths.run_root.resolve(strict=True) != root:
        _fail("Total Coloring launch manifest belongs to another run root")
    bootstrap_payload = _read_regular(
        root / TOTAL_COLORING_BOOTSTRAP_FILENAME,
        MAX_TOTAL_COLORING_BOOTSTRAP_BYTES,
        "Total Coloring bootstrap",
    )
    bootstrap = TotalColoringDistributedBootstrap.from_bytes(bootstrap_payload)
    if bootstrap.payload_digest != launch.bootstrap_manifest_digest:
        _fail("Total Coloring owner bootstrap differs from public launch")
    boundary_payload = _read_regular(
        root / TOTAL_COLORING_BOUNDARY_FILENAME,
        MAX_TOTAL_COLORING_BOUNDARY_BYTES,
        "Total Coloring model boundary",
    )
    boundary = SpiderLiveCodexBoundaryManifest.from_bytes(boundary_payload)
    target_payload = _target_snapshot(target_snapshot_path)
    report_payload = _read_regular(
        root / TOTAL_COLORING_REPORT_FILENAME,
        MAX_TOTAL_COLORING_REPORT_BYTES,
        "Total Coloring terminal report",
    )
    terminal_report = _parse_terminal_report_document(report_payload)
    if (
        boundary.payload_digest != bootstrap.model_boundary_manifest_digest
        or sha256_digest(target_payload) != bootstrap.target_snapshot_digest
    ):
        _fail("Total Coloring bootstrap-linked owner metadata changed")
    store = FilesystemContentAddressedStore(launch.paths.authority_store_root)
    launch_evidence = _load_source_launch_evidence(
        root=root,
        bootstrap=bootstrap,
        target_payload=target_payload,
        terminal_report=terminal_report,
    )

    # Prove the exact source state is replayable before appending its inert
    # discoverability record.  The validation works only on online backups.
    _replay_databases(
        ledger_path=launch.paths.authority_ledger_path,
        broker_path=launch.paths.broker_database_path,
        store=store,
        bootstrap=bootstrap,
        boundary=boundary,
        target_payload=target_payload,
        report_payload=report_payload,
        require_index=False,
        maximum_campaign_wall_time_ms=(
            launch.budgets.maximum_campaign_wall_time_ms
        ),
    )
    for payload, expected in (
        (bootstrap_payload, bootstrap.payload_digest),
        (boundary_payload, boundary.payload_digest),
        (target_payload, bootstrap.target_snapshot_digest),
        (report_payload, sha256_digest(report_payload)),
        (
            launch_evidence.permit_payload,
            terminal_report["live_launch_permit_digest"],
        ),
        (
            launch_evidence.readiness_payload,
            terminal_report["live_readiness_report_digest"],
        ),
        (
            launch_evidence.command_plan_payload,
            sha256_digest(launch_evidence.command_plan_payload),
        ),
        (
            launch_evidence.lifecycle_payload,
            sha256_digest(launch_evidence.lifecycle_payload),
        ),
    ):
        store.put(payload, expected_id=expected)
    index = TotalColoringArchiveIndex(
        bootstrap_manifest_digest=bootstrap.payload_digest,
        model_boundary_manifest_digest=boundary.payload_digest,
        target_snapshot_digest=bootstrap.target_snapshot_digest,
        terminal_report_digest=sha256_digest(report_payload),
        live_launch_permit_digest=terminal_report["live_launch_permit_digest"],
        live_readiness_report_digest=terminal_report[
            "live_readiness_report_digest"
        ],
        process_generation=launch_evidence.process_generation,
        process_command_plan_digest=sha256_digest(
            launch_evidence.command_plan_payload
        ),
        process_lifecycle_digest=sha256_digest(
            launch_evidence.lifecycle_payload
        ),
        campaign_digests=bootstrap.campaign_digests,
    )
    store.put(index.to_bytes(), expected_id=index.payload_digest)
    ledger = SQLiteLedger(launch.paths.authority_ledger_path)
    try:
        record = ledger.append_record(
            TOTAL_COLORING_ARCHIVE_INDEX_RECORD_KIND,
            index.to_bytes(),
            expected_id=index.payload_digest,
        )
        if record.content_id != index.payload_digest:
            _fail("persisted Total Coloring archive index identity changed")
        ledger.validate_integrity()
    finally:
        ledger.close()
    return index


def reopen_total_coloring_campaign_archive(
    restored_root: str | os.PathLike[str],
    *,
    expected_manifest_digest: str | None = None,
) -> TotalColoringArchiveReplayReport:
    """Follow public/CAS links and replay a restored target-complete archive."""

    root = Path(restored_root).resolve(strict=True)
    manifest = verify_campaign_archive(
        root,
        expected_manifest_digest=expected_manifest_digest,
    )
    roles = {item.role: item for item in manifest.files}
    launch_item = roles["public-launch-manifest"]
    launch_payload = _read_regular(
        root.joinpath(*PurePosixPath(launch_item.path).parts),
        2 * 1024 * 1024,
        "restored public launch manifest",
    )
    launch = PinnedSingleVMLaunchManifest.from_bytes(launch_payload)
    store = FilesystemContentAddressedStore(root / "cas")
    bootstrap, boundary, target_payload = _load_target_components(
        launch=launch,
        store=store,
    )
    ledger_path = root / "sqlite" / "authority-ledger.sqlite3"
    broker_path = root / "sqlite" / "broker-control.sqlite3"

    # Load the index from an inert backup first; then fetch the report it names
    # and perform the full journal/payload replay on a second disposable copy.
    with tempfile.TemporaryDirectory(prefix="proofgraph-total-index-replay-") as raw:
        copied = Path(raw) / "authority.sqlite3"
        _sqlite_online_backup(ledger_path, copied, "restored authority ledger")
        ledger = SQLiteLedger(copied)
        try:
            ledger.validate_integrity()
            index = _load_archive_index(ledger, store, bootstrap)
        finally:
            ledger.close()
    try:
        report_payload = store.get(index.terminal_report_digest)
    except (KeyError, OSError, ValueError) as exc:
        raise TotalColoringArchiveError(
            "archive-indexed terminal report is missing from ordinary CAS"
        ) from exc
    if sha256_digest(report_payload) != index.terminal_report_digest:
        _fail("archive-indexed terminal report bytes changed")
    _validate_archived_launch_evidence(
        archive_manifest=manifest,
        index=index,
        bootstrap=bootstrap,
        target_payload=target_payload,
        report_payload=report_payload,
        store=store,
    )
    replay_index, campaigns, outcome, failure_count = _replay_databases(
        ledger_path=ledger_path,
        broker_path=broker_path,
        store=store,
        bootstrap=bootstrap,
        boundary=boundary,
        target_payload=target_payload,
        report_payload=report_payload,
        require_index=True,
        maximum_campaign_wall_time_ms=(
            launch.budgets.maximum_campaign_wall_time_ms
        ),
    )
    if replay_index != index:
        _fail("Total Coloring archive index changed between independent replays")
    return TotalColoringArchiveReplayReport(
        archive_manifest_digest=manifest.manifest_digest,
        archive_index_digest=index.payload_digest,
        bootstrap_manifest_digest=bootstrap.payload_digest,
        model_boundary_manifest_digest=boundary.payload_digest,
        target_snapshot_digest=bootstrap.target_snapshot_digest,
        terminal_report_digest=index.terminal_report_digest,
        live_launch_permit_digest=index.live_launch_permit_digest,
        live_readiness_report_digest=index.live_readiness_report_digest,
        process_generation=index.process_generation,
        process_command_plan_digest=index.process_command_plan_digest,
        process_lifecycle_digest=index.process_lifecycle_digest,
        campaigns=campaigns,
        broker_integrity_passed=True,
        outcome=outcome,
        failure_count=failure_count,
    )


def create_total_coloring_campaign_archive(
    run_root: str | os.PathLike[str],
    archive_root: str | os.PathLike[str],
    *,
    git_identity: GitRepositoryIdentity,
    target_snapshot_path: Path = DEFAULT_TOTAL_COLORING_TARGET,
) -> CreatedTotalColoringCampaignArchive:
    """Materialize target metadata, run generic archive, and target replay drill."""

    index = materialize_total_coloring_archive_metadata(
        run_root,
        target_snapshot_path=target_snapshot_path,
    )
    manifest = create_campaign_archive(
        run_root,
        archive_root,
        git_identity=git_identity,
    )
    archive = Path(archive_root).resolve(strict=True)
    with tempfile.TemporaryDirectory(
        prefix=f".{archive.name}.target-drill-", dir=archive.parent
    ) as raw:
        restore_root = Path(raw) / "restored"
        generic = restore_campaign_archive(
            archive,
            restore_root,
            expected_manifest_digest=manifest.manifest_digest,
        )
        target = reopen_total_coloring_campaign_archive(
            restore_root,
            expected_manifest_digest=manifest.manifest_digest,
        )
    if target.archive_index_digest != index.payload_digest:
        _fail("target archive drill reopened another index")
    return CreatedTotalColoringCampaignArchive(
        manifest=manifest,
        index=index,
        generic_reopen=generic,
        target_replay=target,
    )


__all__ = [
    "TOTAL_COLORING_ARCHIVE_INDEX_PROFILE",
    "TOTAL_COLORING_ARCHIVE_INDEX_RECORD_KIND",
    "TOTAL_COLORING_ARCHIVE_REPLAY_PROFILE",
    "CreatedTotalColoringCampaignArchive",
    "TotalColoringArchiveCampaignReplay",
    "TotalColoringArchivePartialCampaignReplay",
    "TotalColoringArchiveError",
    "TotalColoringArchiveIndex",
    "TotalColoringArchiveReplayReport",
    "create_total_coloring_campaign_archive",
    "materialize_total_coloring_archive_metadata",
    "reopen_total_coloring_campaign_archive",
]
