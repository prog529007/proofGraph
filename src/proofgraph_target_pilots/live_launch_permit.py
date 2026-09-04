"""Fail-closed launch permit for a live Total Coloring campaign.

The concurrent live-readiness canary deliberately has no mathematical
authority.  Its report also intentionally contains no credential material and
no wall-clock field.  This module turns that create-once report into a narrow,
short-lived launch precondition without changing either property:

* the report must be canonical and match the fixed canary actions;
* an operator-retained report digest and the exact model must match;
* the report file's exact modification time is the freshness anchor;
* ``/root/proofgraph`` must be a clean checkout and its commit/tree are bound;
* the exact target snapshot and, in a second phase, bootstrap are bound; and
* verification rereads every external input immediately before worker start.

The file timestamp is not a cryptographic attestation.  It is sufficient for
the single-owner, single-host POC because the canary writer uses create-once,
owner-only files and verification rejects a changed timestamp or payload.  A
future multi-host enrollment protocol should put an authenticated completion
timestamp in its readiness attestation instead.

Permits are authority-inert evidence.  They cannot approve a mathematical
claim, authorize a route, or replace certificate checking.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat
import time
from typing import Any, ClassVar, Final
from urllib.parse import urlsplit

from proofgraph.canonical import (
    SCHEMA_VERSION,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph_research.distributed_archive import (
    DistributedArchiveError,
    GitRepositoryIdentity,
    capture_git_identity,
)
from proofgraph_research.live_readiness_canary import (
    LIVE_READINESS_MAX_REPORT_BYTES,
    ConcurrentLiveReadinessReport,
    LiveReadinessActionEvidence,
    LiveReadinessCanaryError,
    build_live_readiness_requests,
)


TOTAL_COLORING_LIVE_LAUNCH_PERMIT_PROFILE: Final[str] = (
    "proofgraph.target-pilot/total-coloring-live-launch-permit/1"
)
TOTAL_COLORING_LIVE_REPOSITORY_ROOT: Final[Path] = Path("/root/proofgraph")
TOTAL_COLORING_LIVE_READINESS_MAX_AGE_MS: Final[int] = 30 * 60 * 1000
TOTAL_COLORING_LIVE_CLOCK_SKEW_MS: Final[int] = 5 * 1000
TOTAL_COLORING_LIVE_LAUNCH_PERMIT_MAX_BYTES: Final[int] = 64 * 1024

_MAX_UNIX_MS: Final[int] = 2**63 - 1
_MAX_UNIX_NS: Final[int] = 2**63 - 1
_MODEL = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:+/\-]{0,127}\Z")
_OFFICIAL_CANARY_SOURCE = "https://arxiv.org/abs/2507.12737"


class TotalColoringLiveLaunchPermitError(RuntimeError):
    """A Total Coloring live launch precondition failed closed."""


def _fail(message: str) -> None:
    raise TotalColoringLiveLaunchPermitError(message)


def _exact_dict(value: object, fields: frozenset[str], label: str) -> dict[str, Any]:
    if (
        type(value) is not dict
        or frozenset(value) != fields
        or any(type(key) is not str for key in value)
    ):
        _fail(f"{label} has inexact fields")
    return value


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise TotalColoringLiveLaunchPermitError(
            f"{label} is not a canonical SHA-256 digest"
        ) from exc


def _model(value: object, label: str) -> str:
    if type(value) is not str or _MODEL.fullmatch(value) is None:
        _fail(f"{label} is malformed")
    return value


def _unix_ms(value: object, label: str) -> int:
    if type(value) is not int or not 0 <= value <= _MAX_UNIX_MS:
        _fail(f"{label} is not a bounded Unix millisecond timestamp")
    return value


def _unix_ns(value: object, label: str) -> int:
    if type(value) is not int or not 0 <= value <= _MAX_UNIX_NS:
        _fail(f"{label} is not a bounded Unix nanosecond timestamp")
    return value


def _now_unix_ms(value: int | None) -> int:
    return _unix_ms(time.time_ns() // 1_000_000 if value is None else value, "current time")


def _absolute_path(value: object, label: str) -> Path:
    if type(value) is not type(Path()) or not value.is_absolute():
        raise TypeError(f"{label} must be an absolute Path")
    return value


@dataclass(frozen=True, slots=True)
class _OwnerFile:
    payload: bytes
    modified_at_unix_ns: int


def _read_owner_file(path: Path, *, maximum_bytes: int, label: str) -> _OwnerFile:
    """Read one unchanged owner-only regular file without following a symlink."""

    _absolute_path(path, label)
    if type(maximum_bytes) is not int or maximum_bytes < 1:
        raise TypeError("maximum_bytes must be a positive integer")
    try:
        before_path = path.lstat()
    except OSError as exc:
        raise TotalColoringLiveLaunchPermitError(f"cannot inspect {label}") from exc
    if not stat.S_ISREG(before_path.st_mode):
        _fail(f"{label} is not a regular file")
    if before_path.st_mode & 0o077:
        _fail(f"{label} is not owner-only")
    if before_path.st_size < 1 or before_path.st_size > maximum_bytes:
        _fail(f"{label} exceeds its byte bound")
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise TotalColoringLiveLaunchPermitError(f"cannot open {label}") from exc
    try:
        before = os.fstat(descriptor)
        chunks: list[bytes] = []
        remaining = maximum_bytes + 1
        while remaining:
            chunk = os.read(descriptor, min(64 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        after = os.fstat(descriptor)
    except OSError as exc:
        raise TotalColoringLiveLaunchPermitError(f"cannot read {label}") from exc
    finally:
        os.close(descriptor)
    payload = b"".join(chunks)
    if not payload or len(payload) > maximum_bytes:
        _fail(f"{label} exceeds its byte bound")
    identity = (
        before.st_dev,
        before.st_ino,
        before.st_mode,
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
    )
    if identity != (
        after.st_dev,
        after.st_ino,
        after.st_mode,
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    ):
        _fail(f"{label} changed while it was read")
    try:
        after_path = path.lstat()
    except OSError as exc:
        raise TotalColoringLiveLaunchPermitError(f"cannot re-inspect {label}") from exc
    if (after_path.st_dev, after_path.st_ino) != (before.st_dev, before.st_ino):
        _fail(f"{label} path changed while it was read")
    return _OwnerFile(
        payload=payload,
        modified_at_unix_ns=_unix_ns(before.st_mtime_ns, f"{label} modification time"),
    )


_ACTION_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "envelope_digest",
        "event_count",
        "finished_offset_ms",
        "network_requests",
        "node_id",
        "output_digest",
        "source_url",
        "started_offset_ms",
        "target_digest",
        "tool_calls",
        "wall_time_ms",
    }
)
_REPORT_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "actions",
        "authority",
        "authority_effect",
        "model",
        "overlap_ms",
        "profile",
        "worker_profile",
    }
)


def _parse_live_readiness_report(payload: bytes) -> ConcurrentLiveReadinessReport:
    if type(payload) is not bytes or not 0 < len(payload) <= LIVE_READINESS_MAX_REPORT_BYTES:
        _fail("live readiness report exceeds its byte bound")
    try:
        value = json.loads(payload.decode("utf-8", errors="strict"))
    except (UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise TotalColoringLiveLaunchPermitError(
            "live readiness report is not canonical JSON"
        ) from exc
    raw = _exact_dict(value, _REPORT_FIELDS, "live readiness report")
    actions_raw = raw["actions"]
    if type(actions_raw) is not list or len(actions_raw) != 2:
        _fail("live readiness report does not have two actions")
    actions: list[LiveReadinessActionEvidence] = []
    try:
        for index, value in enumerate(actions_raw):
            item = _exact_dict(value, _ACTION_FIELDS, f"live readiness action {index}")
            actions.append(
                LiveReadinessActionEvidence(
                    node_id=item["node_id"],
                    envelope_digest=item["envelope_digest"],
                    target_digest=item["target_digest"],
                    output_digest=item["output_digest"],
                    started_offset_ms=item["started_offset_ms"],
                    finished_offset_ms=item["finished_offset_ms"],
                    wall_time_ms=item["wall_time_ms"],
                    event_count=item["event_count"],
                    tool_calls=item["tool_calls"],
                    network_requests=item["network_requests"],
                    source_url=item["source_url"],
                )
            )
        report = ConcurrentLiveReadinessReport(
            model=raw["model"],
            actions=tuple(actions),
            overlap_ms=raw["overlap_ms"],
            profile=raw["profile"],
            worker_profile=raw["worker_profile"],
            authority_effect=raw["authority_effect"],
            authority=raw["authority"],
        )
    except (TypeError, ValueError, LiveReadinessCanaryError) as exc:
        raise TotalColoringLiveLaunchPermitError(
            "live readiness report failed schema validation"
        ) from exc
    if report.to_bytes() != payload:
        _fail("live readiness report bytes are not canonical")

    expected = {
        envelope.node_id: (envelope.payload_digest, envelope.target_digest)
        for envelope, _inputs in build_live_readiness_requests()
    }
    for action in report.actions:
        expected_pair = expected.get(action.node_id)
        if expected_pair != (action.envelope_digest, action.target_digest):
            _fail("live readiness report does not bind the fixed canary action")
    source = report.actions[1]
    parsed = urlsplit(source.source_url or "")
    if (
        source.source_url != _OFFICIAL_CANARY_SOURCE
        or parsed.hostname != "arxiv.org"
        or parsed.port is not None
        or parsed.query
        or parsed.fragment
    ):
        _fail("live readiness report does not retain the fixed official source")
    return report


def parse_total_coloring_live_readiness_report(
    payload: bytes,
) -> ConcurrentLiveReadinessReport:
    """Parse the exact authority-inert readiness format for retained replay."""

    return _parse_live_readiness_report(payload)


def _check_freshness(
    *, report_modified_at_unix_ns: int, now_unix_ms: int
) -> tuple[int, int]:
    modified_ns = _unix_ns(report_modified_at_unix_ns, "readiness report modification time")
    now = _unix_ms(now_unix_ms, "current time")
    modified_ms = modified_ns // 1_000_000
    if modified_ms > now + TOTAL_COLORING_LIVE_CLOCK_SKEW_MS:
        _fail("live readiness report is from the future")
    expires = modified_ms + TOTAL_COLORING_LIVE_READINESS_MAX_AGE_MS
    if expires > _MAX_UNIX_MS or now > expires:
        _fail("live readiness report is too old")
    return modified_ms, expires


@dataclass(frozen=True, slots=True)
class PreparedTotalColoringLiveLaunchPermit:
    """Phase-one result: all preconditions except bootstrap identity are bound."""

    model: str
    live_readiness_report_digest: str
    live_readiness_report_modified_at_unix_ns: int
    git_identity: GitRepositoryIdentity
    target_snapshot_digest: str
    issued_at_unix_ms: int
    expires_at_unix_ms: int

    def __post_init__(self) -> None:
        _model(self.model, "prepared permit model")
        _digest(self.live_readiness_report_digest, "prepared readiness report")
        modified_ns = _unix_ns(
            self.live_readiness_report_modified_at_unix_ns,
            "prepared readiness report modification time",
        )
        if type(self.git_identity) is not GitRepositoryIdentity:
            _fail("prepared permit Git identity has another type")
        self.git_identity.__post_init__()
        _digest(self.target_snapshot_digest, "prepared target snapshot")
        issued = _unix_ms(self.issued_at_unix_ms, "prepared permit issue time")
        expires = _unix_ms(self.expires_at_unix_ms, "prepared permit expiry time")
        expected_expiry = (
            modified_ns // 1_000_000 + TOTAL_COLORING_LIVE_READINESS_MAX_AGE_MS
        )
        if expires != expected_expiry or issued > expires:
            _fail("prepared permit has another freshness window")


@dataclass(frozen=True, slots=True)
class TotalColoringLiveLaunchPermit:
    """Canonical, authority-inert permission to start one exact live bootstrap."""

    model: str
    live_readiness_report_digest: str
    live_readiness_report_modified_at_unix_ns: int
    git_identity: GitRepositoryIdentity
    target_snapshot_digest: str
    bootstrap_digest: str
    issued_at_unix_ms: int
    expires_at_unix_ms: int
    schema_version: int = SCHEMA_VERSION
    profile: str = TOTAL_COLORING_LIVE_LAUNCH_PERMIT_PROFILE
    authority_effect: str = "none"
    mathematical_authority: bool = False

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority_effect",
            "bootstrap_digest",
            "expires_at_unix_ms",
            "git_identity",
            "issued_at_unix_ms",
            "live_readiness_report_digest",
            "live_readiness_report_modified_at_unix_ns",
            "mathematical_authority",
            "model",
            "profile",
            "schema_version",
            "target_snapshot_digest",
        }
    )

    def __post_init__(self) -> None:
        if (
            type(self.schema_version) is not int
            or self.schema_version != SCHEMA_VERSION
            or self.profile != TOTAL_COLORING_LIVE_LAUNCH_PERMIT_PROFILE
        ):
            _fail("live launch permit schema/profile is unsupported")
        if self.authority_effect != "none" or self.mathematical_authority is not False:
            _fail("live launch permit cannot grant mathematical authority")
        prepared = PreparedTotalColoringLiveLaunchPermit(
            model=self.model,
            live_readiness_report_digest=self.live_readiness_report_digest,
            live_readiness_report_modified_at_unix_ns=(
                self.live_readiness_report_modified_at_unix_ns
            ),
            git_identity=self.git_identity,
            target_snapshot_digest=self.target_snapshot_digest,
            issued_at_unix_ms=self.issued_at_unix_ms,
            expires_at_unix_ms=self.expires_at_unix_ms,
        )
        prepared.__post_init__()
        _digest(self.bootstrap_digest, "permit bootstrap")

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "authority_effect": self.authority_effect,
            "bootstrap_digest": self.bootstrap_digest,
            "expires_at_unix_ms": self.expires_at_unix_ms,
            "git_identity": self.git_identity.to_dict(),
            "issued_at_unix_ms": self.issued_at_unix_ms,
            "live_readiness_report_digest": self.live_readiness_report_digest,
            "live_readiness_report_modified_at_unix_ns": (
                self.live_readiness_report_modified_at_unix_ns
            ),
            "mathematical_authority": self.mathematical_authority,
            "model": self.model,
            "profile": self.profile,
            "schema_version": self.schema_version,
            "target_snapshot_digest": self.target_snapshot_digest,
        }

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if not 0 < len(payload) <= TOTAL_COLORING_LIVE_LAUNCH_PERMIT_MAX_BYTES:
            _fail("live launch permit exceeds its byte bound")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TotalColoringLiveLaunchPermit":
        if (
            type(payload) is not bytes
            or not 0 < len(payload) <= TOTAL_COLORING_LIVE_LAUNCH_PERMIT_MAX_BYTES
        ):
            _fail("live launch permit exceeds its byte bound")
        try:
            value = json.loads(payload.decode("utf-8", errors="strict"))
        except (UnicodeError, json.JSONDecodeError, ValueError) as exc:
            raise TotalColoringLiveLaunchPermitError(
                "live launch permit is not canonical JSON"
            ) from exc
        raw = _exact_dict(value, cls._FIELDS, "live launch permit")
        try:
            result = cls(
                model=raw["model"],
                live_readiness_report_digest=raw["live_readiness_report_digest"],
                live_readiness_report_modified_at_unix_ns=raw[
                    "live_readiness_report_modified_at_unix_ns"
                ],
                git_identity=GitRepositoryIdentity.from_dict(raw["git_identity"]),
                target_snapshot_digest=raw["target_snapshot_digest"],
                bootstrap_digest=raw["bootstrap_digest"],
                issued_at_unix_ms=raw["issued_at_unix_ms"],
                expires_at_unix_ms=raw["expires_at_unix_ms"],
                schema_version=raw["schema_version"],
                profile=raw["profile"],
                authority_effect=raw["authority_effect"],
                mathematical_authority=raw["mathematical_authority"],
            )
        except (TypeError, ValueError, DistributedArchiveError) as exc:
            raise TotalColoringLiveLaunchPermitError(
                "live launch permit failed schema validation"
            ) from exc
        if result.to_bytes() != payload:
            _fail("live launch permit bytes are not canonical")
        return result


def prepare_total_coloring_live_launch_permit(
    live_readiness_report_path: Path,
    *,
    expected_live_readiness_report_digest: str,
    expected_model: str,
    target_snapshot_payload: bytes,
    now_unix_ms: int | None = None,
) -> PreparedTotalColoringLiveLaunchPermit:
    """Validate live prerequisites and return an unpublishable phase-one value.

    The production repository is deliberately not a parameter.  Tests may
    patch :data:`TOTAL_COLORING_LIVE_REPOSITORY_ROOT`; the target driver must
    use the default ``/root/proofgraph`` checkout.
    """

    report_path = _absolute_path(live_readiness_report_path, "live readiness report")
    expected_digest = _digest(
        expected_live_readiness_report_digest, "expected live readiness report"
    )
    model = _model(expected_model, "expected model")
    if type(target_snapshot_payload) is not bytes or not target_snapshot_payload:
        raise TypeError("target_snapshot_payload must be nonempty bytes")
    now = _now_unix_ms(now_unix_ms)
    retained = _read_owner_file(
        report_path,
        maximum_bytes=LIVE_READINESS_MAX_REPORT_BYTES,
        label="live readiness report",
    )
    report = _parse_live_readiness_report(retained.payload)
    observed_digest = sha256_digest(retained.payload)
    if observed_digest != expected_digest:
        _fail("live readiness report differs from its retained digest")
    if report.model != model:
        _fail("live readiness report model differs from the campaign model")
    _modified_ms, expires = _check_freshness(
        report_modified_at_unix_ns=retained.modified_at_unix_ns,
        now_unix_ms=now,
    )
    try:
        git_identity = capture_git_identity(TOTAL_COLORING_LIVE_REPOSITORY_ROOT)
    except (TypeError, ValueError, DistributedArchiveError) as exc:
        raise TotalColoringLiveLaunchPermitError(
            "Total Coloring live repository is not a clean Git checkout"
        ) from exc
    return PreparedTotalColoringLiveLaunchPermit(
        model=model,
        live_readiness_report_digest=observed_digest,
        live_readiness_report_modified_at_unix_ns=retained.modified_at_unix_ns,
        git_identity=git_identity,
        target_snapshot_digest=sha256_digest(target_snapshot_payload),
        issued_at_unix_ms=now,
        expires_at_unix_ms=expires,
    )


def bind_total_coloring_live_launch_permit(
    prepared: PreparedTotalColoringLiveLaunchPermit,
    *,
    bootstrap_digest: str,
    bootstrap_model: str,
    now_unix_ms: int | None = None,
) -> TotalColoringLiveLaunchPermit:
    """Bind the phase-one evidence to one result-free campaign bootstrap."""

    if type(prepared) is not PreparedTotalColoringLiveLaunchPermit:
        raise TypeError("prepared must have the exact prepared-permit type")
    prepared.__post_init__()
    digest = _digest(bootstrap_digest, "bootstrap")
    model = _model(bootstrap_model, "bootstrap model")
    if model != prepared.model:
        _fail("bootstrap model differs from the readiness model")
    now = _now_unix_ms(now_unix_ms)
    if now + TOTAL_COLORING_LIVE_CLOCK_SKEW_MS < prepared.issued_at_unix_ms:
        _fail("prepared permit was issued in the future")
    if now > prepared.expires_at_unix_ms:
        _fail("prepared permit expired before bootstrap binding")
    return TotalColoringLiveLaunchPermit(
        model=prepared.model,
        live_readiness_report_digest=prepared.live_readiness_report_digest,
        live_readiness_report_modified_at_unix_ns=(
            prepared.live_readiness_report_modified_at_unix_ns
        ),
        git_identity=prepared.git_identity,
        target_snapshot_digest=prepared.target_snapshot_digest,
        bootstrap_digest=digest,
        issued_at_unix_ms=prepared.issued_at_unix_ms,
        expires_at_unix_ms=prepared.expires_at_unix_ms,
    )


def write_total_coloring_live_launch_permit(
    permit: TotalColoringLiveLaunchPermit, destination: Path
) -> str:
    """Create (never replace) one owner-only canonical launch permit."""

    if type(permit) is not TotalColoringLiveLaunchPermit:
        raise TypeError("permit has another type")
    path = _absolute_path(destination, "live launch permit destination")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        payload = permit.to_bytes()
        with os.fdopen(descriptor, "wb", closefd=True) as output:
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        try:
            path.unlink()
        except OSError:
            pass
        raise
    return permit.payload_digest


def verify_total_coloring_live_launch_permit(
    permit_path: Path,
    live_readiness_report_path: Path,
    *,
    expected_permit_digest: str,
    expected_live_readiness_report_digest: str,
    expected_model: str,
    target_snapshot_payload: bytes,
    bootstrap_digest: str,
    bootstrap_model: str,
    now_unix_ms: int | None = None,
) -> TotalColoringLiveLaunchPermit:
    """Revalidate a retained permit and every bound external launch input."""

    permit_file = _read_owner_file(
        _absolute_path(permit_path, "live launch permit"),
        maximum_bytes=TOTAL_COLORING_LIVE_LAUNCH_PERMIT_MAX_BYTES,
        label="live launch permit",
    )
    permit_digest = sha256_digest(permit_file.payload)
    if permit_digest != _digest(expected_permit_digest, "expected live launch permit"):
        _fail("live launch permit differs from its retained digest")
    permit = TotalColoringLiveLaunchPermit.from_bytes(permit_file.payload)

    report_file = _read_owner_file(
        _absolute_path(live_readiness_report_path, "live readiness report"),
        maximum_bytes=LIVE_READINESS_MAX_REPORT_BYTES,
        label="live readiness report",
    )
    report = _parse_live_readiness_report(report_file.payload)
    report_digest = sha256_digest(report_file.payload)
    expected_report_digest = _digest(
        expected_live_readiness_report_digest, "expected live readiness report"
    )
    if (
        report_digest != expected_report_digest
        or report_digest != permit.live_readiness_report_digest
    ):
        _fail("live readiness report differs from the permit/retained digest")
    if (
        report_file.modified_at_unix_ns
        != permit.live_readiness_report_modified_at_unix_ns
    ):
        _fail("live readiness report timestamp changed after permit issuance")

    now = _now_unix_ms(now_unix_ms)
    _modified_ms, expires = _check_freshness(
        report_modified_at_unix_ns=report_file.modified_at_unix_ns,
        now_unix_ms=now,
    )
    if permit.expires_at_unix_ms != expires or now > permit.expires_at_unix_ms:
        _fail("live launch permit is stale")
    if now + TOTAL_COLORING_LIVE_CLOCK_SKEW_MS < permit.issued_at_unix_ms:
        _fail("live launch permit was issued in the future")

    model = _model(expected_model, "expected model")
    bound_bootstrap_model = _model(bootstrap_model, "bootstrap model")
    if report.model != model or permit.model != model or bound_bootstrap_model != model:
        _fail("live launch model bindings differ")
    if type(target_snapshot_payload) is not bytes or not target_snapshot_payload:
        raise TypeError("target_snapshot_payload must be nonempty bytes")
    if permit.target_snapshot_digest != sha256_digest(target_snapshot_payload):
        _fail("live launch target snapshot differs")
    if permit.bootstrap_digest != _digest(bootstrap_digest, "bootstrap"):
        _fail("live launch bootstrap differs")

    try:
        current_git = capture_git_identity(TOTAL_COLORING_LIVE_REPOSITORY_ROOT)
    except (TypeError, ValueError, DistributedArchiveError) as exc:
        raise TotalColoringLiveLaunchPermitError(
            "Total Coloring live repository is not a clean Git checkout"
        ) from exc
    if current_git != permit.git_identity:
        _fail("Total Coloring live repository commit/tree changed")
    return permit


TOTAL_COLORING_LIVE_LAUNCH_INTEGRATION_HOOK: Final[str] = (
    "After the result-free bootstrap is frozen and before the supervisor starts "
    "the coordinator or any worker, bind and create the permit; immediately call "
    "verify_total_coloring_live_launch_permit with the retained report/permit "
    "digests, deployment.bootstrap.payload_digest/model, and exact target bytes."
)


__all__ = [
    "PreparedTotalColoringLiveLaunchPermit",
    "TOTAL_COLORING_LIVE_CLOCK_SKEW_MS",
    "TOTAL_COLORING_LIVE_LAUNCH_INTEGRATION_HOOK",
    "TOTAL_COLORING_LIVE_LAUNCH_PERMIT_MAX_BYTES",
    "TOTAL_COLORING_LIVE_LAUNCH_PERMIT_PROFILE",
    "TOTAL_COLORING_LIVE_READINESS_MAX_AGE_MS",
    "TOTAL_COLORING_LIVE_REPOSITORY_ROOT",
    "TotalColoringLiveLaunchPermit",
    "TotalColoringLiveLaunchPermitError",
    "bind_total_coloring_live_launch_permit",
    "prepare_total_coloring_live_launch_permit",
    "parse_total_coloring_live_readiness_report",
    "verify_total_coloring_live_launch_permit",
    "write_total_coloring_live_launch_permit",
]
