"""Deterministic command-line entry points for the Phase-1 runtime.

The CLI is intentionally a thin, offline facade over the strict package,
storage, ledger, and sandbox APIs.  Successful commands write one canonical
JSON object to stdout.  Diagnostics go to stderr and use stable exit codes.
"""

from __future__ import annotations

import argparse
from collections.abc import Iterator, Mapping
from datetime import date, datetime
import hashlib
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import sqlite3
import subprocess
import sys
from typing import Any, Final

from . import __version__
from .canonical import SCHEMA_VERSION, canonical_json_bytes, validate_digest
from .errors import ProofGraphError
from .ledger import LEDGER_SCHEMA_VERSION, SQLiteLedger
from .manifest import load_problem_package
from .observation import (
    OBSERVATION_AUTHORITY,
    CampaignObserver,
    ObservationError,
)
from .onboarding import (
    CampaignBudget,
    CampaignStopPolicy,
    ProblemProfile,
    ProblemProfileRegistry,
    build_campaign_package,
    load_campaign_package,
    publish_campaign_package,
)
from .runtime import RuntimeWorkspace
from .sandbox import sandbox_capabilities
from .storage import BlobIntegrityError, BlobNotFound, FilesystemContentAddressedStore


EXIT_SUCCESS: Final = 0
EXIT_USAGE: Final = 2
EXIT_VALIDATION: Final = 3
EXIT_ENVIRONMENT: Final = 4

WORKSPACE_LAYOUT_VERSION: Final = 1
_WORKSPACE_VERSION_DIRECTORY: Final = "v1"
_WORKSPACE_STORE_DIRECTORY: Final = "store"
_WORKSPACE_LEDGER_FILENAME: Final = "ledger.sqlite3"

_BARE_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_PREFIXED_SHA256_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
_GIT_OBJECT_ID_RE = re.compile(r"\A[0-9a-f]{40}\Z")
_YEAR_RE = re.compile(r"\A[0-9]{4}\Z")
_MONTH_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}\Z")
_DAY_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")
_SECOND_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:Z|[+-][0-9]{2}:[0-9]{2})\Z"
)
_HISTORICAL_TRACE_SCHEMA: Final = "proofgraph.historical.trace.v0"
_HISTORICAL_WITHHOLDING_SCHEMA: Final = (
    "proofgraph.historical.withholding_manifest.v0"
)
_HISTORICAL_SCHEMAS: Final = frozenset(
    {_HISTORICAL_TRACE_SCHEMA, _HISTORICAL_WITHHOLDING_SCHEMA}
)
_HISTORICAL_EVIDENCE_CLASSES: Final = frozenset(
    {"contemporaneous", "reconstructed"}
)
_HISTORICAL_ORDERING_CONFIDENCE: Final = frozenset({"low", "medium", "high"})
_HISTORICAL_DATE_PRECISIONS: Final = frozenset(
    {"unknown", "year", "month", "day", "second"}
)
_HISTORICAL_RESOLUTION_STATUSES: Final = frozenset({"resolved", "unresolved"})
_HISTORICAL_TRUST_STATUSES: Final = frozenset(
    {
        "reconstructed_not_replayed",
        "reconstructed_with_current_workspace_checks_not_clean_replayed",
        "reconstructed_with_executable_replay_lean_not_replayed",
    }
)
_HISTORICAL_PROPOSED_ACTIONS: Final = frozenset(
    {
        "exclude_from_all_leakage_free_snapshots",
        "review",
        "withhold",
        "withhold_and_freeze_before_use",
        "withhold_for_rediscovery_review_for_failure_aware_process_replay",
        "withhold_for_rediscovery_review_for_process_replay",
    }
)
_RESERVED_HISTORICAL_TOP_LEVEL_KEYS: Final = frozenset(
    {
        "complete",
        "frozen",
        "phase0_complete",
        "status",
        "withholding_manifests_frozen",
    }
)


class CliValidationError(ValueError):
    """User-selected input failed a deterministic validation check."""


class CliEnvironmentError(RuntimeError):
    """The host cannot provide a capability required by the command."""


def _reject_json_constant(value: str) -> Any:
    raise ValueError(f"non-standard JSON constant {value!r} is forbidden")


def _strict_json_bytes(payload: bytes, *, label: str) -> Any:
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CliValidationError(f"{label}: expected UTF-8 JSON") from exc

    def object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON object key {key!r}")
            result[key] = value
        return result

    try:
        return json.loads(
            text,
            object_pairs_hook=object_pairs,
            parse_constant=_reject_json_constant,
        )
    except (json.JSONDecodeError, ValueError) as exc:
        raise CliValidationError(f"{label}: invalid strict JSON: {exc}") from exc


def _strict_json_file(path: Path, *, label: str | None = None) -> Any:
    try:
        payload = path.read_bytes()
    except OSError as exc:
        raise CliValidationError(f"{label or path}: cannot read file: {exc}") from exc
    return _strict_json_bytes(payload, label=label or str(path))


def _strict_json_object(path: Path, *, label: str | None = None) -> dict[str, Any]:
    value = _strict_json_file(path, label=label)
    if not isinstance(value, dict):
        raise CliValidationError(f"{label or path}: top-level value must be an object")
    return value


def _emit(value: Mapping[str, Any]) -> None:
    sys.stdout.write(canonical_json_bytes(value).decode("utf-8") + "\n")


def _workspace_paths(root_argument: str) -> tuple[Path, Path, Path, Path]:
    requested = Path(root_argument)
    if requested.is_symlink():
        raise CliValidationError("workspace root must not be a symbolic link")
    try:
        root = requested.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise CliValidationError("workspace path cannot be resolved safely") from exc
    if root == Path(root.anchor) or root == Path.home().resolve():
        raise CliValidationError("refusing a broad workspace root")
    version_root = root / _WORKSPACE_VERSION_DIRECTORY
    return (
        root,
        version_root,
        version_root / _WORKSPACE_STORE_DIRECTORY,
        version_root / _WORKSPACE_LEDGER_FILENAME,
    )


def _validate_init_target(root: Path, version_root: Path) -> None:
    if root.exists():
        if root.is_symlink() or not root.is_dir():
            raise CliValidationError("workspace root must be a directory, not a link")
        unexpected = sorted(entry.name for entry in root.iterdir() if entry.name != "v1")
        if unexpected:
            raise CliValidationError(
                "workspace root is nonempty and is not an initialized workspace"
            )
    if version_root.exists():
        if version_root.is_symlink() or not version_root.is_dir():
            raise CliValidationError("workspace version path must be a directory")
        allowed = {
            _WORKSPACE_STORE_DIRECTORY,
            _WORKSPACE_LEDGER_FILENAME,
            f"{_WORKSPACE_LEDGER_FILENAME}-shm",
            f"{_WORKSPACE_LEDGER_FILENAME}-wal",
            "runs",
        }
        unexpected = sorted(
            entry.name for entry in version_root.iterdir() if entry.name not in allowed
        )
        if unexpected:
            raise CliValidationError("workspace version directory has unknown entries")


def _workspace_summary(
    *, root: Path, store_root: Path, ledger_path: Path, ledger: SQLiteLedger
) -> dict[str, Any]:
    return {
        "ledger": {
            "foreign_keys": ledger.foreign_keys_enabled,
            "journal_mode": ledger.journal_mode,
            "path": str(ledger_path),
            "schema_version": LEDGER_SCHEMA_VERSION,
        },
        "schema_version": SCHEMA_VERSION,
        "store": {
            "interface_version": FilesystemContentAddressedStore.interface_version,
            "protocol_version": FilesystemContentAddressedStore.protocol_version,
            "root": str(store_root),
        },
        "workspace_layout_version": WORKSPACE_LAYOUT_VERSION,
        "workspace_root": str(root),
    }


def _command_version(_: argparse.Namespace) -> tuple[dict[str, Any], int]:
    return (
        {
            "command": "version",
            "proofgraph_version": __version__,
            "schema_version": SCHEMA_VERSION,
        },
        EXIT_SUCCESS,
    )


def _command_problem_check(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    approval: Mapping[str, Any] | None = None
    if args.approval is not None:
        approval = _strict_json_object(Path(args.approval), label="approval")
    loaded = load_problem_package(args.package, approval=approval)
    identities: dict[str, Any] = {
        "acceptance_policy_digest": loaded.acceptance_policy.digest,
        "problem_id": loaded.manifest.id,
        "problem_version": loaded.manifest.version,
        "semantic_fingerprint": loaded.semantic_fingerprint,
        "validator_registry_digest": loaded.validator_registry.digest,
    }
    if loaded.approval is not None:
        identities["approval_digest"] = loaded.approval.digest
    inventory = [
        {
            "byte_length": entry.byte_length,
            "digest": entry.digest,
            "path": entry.path,
            "roles": list(entry.roles),
        }
        for entry in loaded.inventory
    ]
    return (
        {
            "command": "problem.check",
            "eligible_for_search": loaded.eligible_for_search,
            "identities": identities,
            "inventory": inventory,
            "inventory_count": len(inventory),
            "package_root": str(loaded.package_root),
            "schema_version": SCHEMA_VERSION,
        },
        EXIT_SUCCESS,
    )


def _canonical_json_object_file(path: Path, *, label: str) -> dict[str, Any]:
    """Read one exact canonical JSON object selected at a trust boundary."""

    try:
        payload = path.read_bytes()
    except OSError as exc:
        raise CliValidationError(f"{label}: cannot read file: {exc}") from exc
    value = _strict_json_bytes(payload, label=label)
    if not isinstance(value, dict):
        raise CliValidationError(f"{label}: top-level value must be an object")
    if canonical_json_bytes(value) != payload:
        raise CliValidationError(f"{label}: bytes must be exact canonical JSON")
    return value


def _trusted_profile(path: str) -> tuple[ProblemProfile, ProblemProfileRegistry]:
    value = _canonical_json_object_file(Path(path), label="problem profile")
    try:
        profile = ProblemProfile.from_dict(value)
        assert isinstance(profile, ProblemProfile)
        profile.require_valid_digest()
        registry = ProblemProfileRegistry((profile,)).freeze()
    except (TypeError, ValueError, ProofGraphError) as exc:
        raise CliValidationError(f"problem profile is invalid: {exc}") from exc
    return profile, registry


def _command_problem_build_campaign(
    args: argparse.Namespace,
) -> tuple[dict[str, Any], int]:
    """Build and atomically publish a reviewable, never-approved campaign package."""

    profile, _registry = _trusted_profile(args.profile)
    configuration = _canonical_json_object_file(
        Path(args.configuration), label="campaign configuration"
    )
    expected = {
        "budget",
        "campaign_id",
        "campaign_version",
        "requested_at",
        "requested_by",
        "root_claim",
        "stop_policy",
    }
    if set(configuration) != expected:
        raise CliValidationError(
            "campaign configuration must contain exactly "
            + ", ".join(sorted(expected))
        )
    try:
        budget = CampaignBudget.from_dict(configuration["budget"])
        stop_policy = CampaignStopPolicy.from_dict(configuration["stop_policy"])
        assert isinstance(budget, CampaignBudget)
        assert isinstance(stop_policy, CampaignStopPolicy)
        build = build_campaign_package(
            args.source,
            profile=profile,
            campaign_id=configuration["campaign_id"],
            campaign_version=configuration["campaign_version"],
            root_claim=configuration["root_claim"],
            budget=budget,
            stop_policy=stop_policy,
            requested_by=configuration["requested_by"],
            requested_at=configuration["requested_at"],
        )
        target = publish_campaign_package(build, args.destination)
    except (TypeError, ValueError, ProofGraphError) as exc:
        raise CliValidationError(f"campaign package build failed: {exc}") from exc
    return (
        {
            "approved": False,
            "campaign_plan_digest": build.campaign_plan.digest,
            "command": "problem.build-campaign",
            "execution_ready": False,
            "package_lock_root_digest": build.package_lock_root.digest,
            "package_root": str(target),
            "problem_profile_digest": profile.digest,
            "schema_version": SCHEMA_VERSION,
            "semantic_review_request_digest": build.semantic_review_request.digest,
            "semantic_valid": True,
        },
        EXIT_SUCCESS,
    )


def _optional_canonical_object(path: str | None, *, label: str) -> dict[str, Any] | None:
    if path is None:
        return None
    return _canonical_json_object_file(Path(path), label=label)


def _command_problem_campaign_check(
    args: argparse.Namespace,
) -> tuple[dict[str, Any], int]:
    """Reverify a campaign package and externally supplied lifecycle gates."""

    profile, registry = _trusted_profile(args.profile)
    try:
        loaded = load_campaign_package(
            args.package,
            registry=registry,
            approval=_optional_canonical_object(args.approval, label="review approval"),
            preflight=_optional_canonical_object(args.preflight, label="preflight receipt"),
            activation=_optional_canonical_object(args.activation, label="activation"),
        )
    except (TypeError, ValueError, ProofGraphError) as exc:
        raise CliValidationError(f"campaign package validation failed: {exc}") from exc
    gates: dict[str, Any] = {
        "campaign_plan_digest": loaded.campaign_plan.digest,
        "package_lock_root_digest": loaded.package_lock_root.digest,
        "problem_profile_digest": profile.digest,
        "semantic_review_request_digest": loaded.semantic_review_request.digest,
    }
    if loaded.approval is not None:
        gates["semantic_review_approval_digest"] = loaded.approval.digest
    if loaded.preflight is not None:
        gates["preflight_receipt_digest"] = loaded.preflight.digest
    if loaded.activation is not None:
        gates["activation_digest"] = loaded.activation.digest
    return (
        {
            "approved": loaded.approved,
            "command": "problem.campaign-check",
            "execution_ready": loaded.execution_ready,
            "gates": gates,
            "package_root": str(loaded.package_root),
            "schema_version": SCHEMA_VERSION,
            "semantic_valid": loaded.semantic_valid,
        },
        EXIT_SUCCESS,
    )


def _command_workspace_init(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    root, version_root, store_root, ledger_path = _workspace_paths(args.path)
    _validate_init_target(root, version_root)
    try:
        FilesystemContentAddressedStore(store_root)
        with SQLiteLedger(ledger_path) as ledger:
            ledger.validate_integrity()
            summary = _workspace_summary(
                root=root,
                store_root=store_root,
                ledger_path=ledger_path,
                ledger=ledger,
            )
    except (PermissionError, NotADirectoryError, sqlite3.OperationalError) as exc:
        raise CliEnvironmentError(f"cannot initialize workspace: {exc}") from exc
    summary["command"] = "workspace.init"
    summary["initialized"] = True
    return summary, EXIT_SUCCESS


def _require_workspace_layout(
    root: Path, version_root: Path, store_root: Path, ledger_path: Path
) -> None:
    if not root.is_dir() or root.is_symlink():
        raise CliValidationError("workspace root is missing or unsafe")
    if not version_root.is_dir() or version_root.is_symlink():
        raise CliValidationError("workspace v1 directory is missing or unsafe")
    if not store_root.is_dir() or store_root.is_symlink():
        raise CliValidationError("workspace store is missing or unsafe")
    if not ledger_path.is_file() or ledger_path.is_symlink():
        raise CliValidationError("workspace ledger is missing or unsafe")
    for relative in (
        Path("v1/objects/sha256"),
        Path("v1/quarantine/sha256"),
    ):
        selected = store_root / relative
        if not selected.is_dir() or selected.is_symlink():
            raise CliValidationError(f"workspace store layout is incomplete: {relative}")


class _WorkspaceAuditStorage:
    """Record exact CAS reads made by the runtime integrity traversal.

    Digest-valued fields are not interchangeable: some name immutable ledger
    records, implementations, toolchains, or files embedded inside a bundle,
    while others name standalone ordinary or quarantined CAS bytes.  The
    runtime's typed validators know that distinction.  This wrapper observes
    their successful reads so the CLI can report counts without rediscovering
    reference semantics from field-name suffixes.
    """

    def __init__(self, delegate: FilesystemContentAddressedStore):
        self._delegate = delegate
        self.ordinary_reads: set[str] = set()
        self.quarantined_reads: set[str] = set()

    def get(self, digest: str) -> bytes:
        payload = self._delegate.get(digest)
        self.ordinary_reads.add(digest)
        return payload

    def get_quarantined(self, digest: str) -> bytes:
        payload = self._delegate.get_quarantined(digest)
        self.quarantined_reads.add(digest)
        return payload

    def __getattr__(self, name: str) -> Any:
        return getattr(self._delegate, name)


def _caused_by(
    error: BaseException, selected_type: type[BaseException]
) -> BaseException | None:
    """Return the first selected exception in a finite explicit cause chain."""

    current: BaseException | None = error
    seen: set[int] = set()
    while current is not None and id(current) not in seen:
        if isinstance(current, selected_type):
            return current
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return None


def _command_workspace_audit(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    root, version_root, store_root, ledger_path = _workspace_paths(args.path)
    _require_workspace_layout(root, version_root, store_root, ledger_path)
    try:
        with RuntimeWorkspace(root) as workspace:
            audited_storage = _WorkspaceAuditStorage(workspace.storage)
            workspace.storage = audited_storage  # type: ignore[assignment]
            ledger = workspace.ledger
            ledger.validate_integrity()
            records = ledger.records()
            envelope_mirrors = 0
            envelope_digests: set[str] = set()
            for record in records:
                try:
                    mirrored_envelope = audited_storage.get(record.envelope_digest)
                except ProofGraphError as exc:
                    raise CliValidationError(
                        "ledger record envelope mirror is missing or corrupt: "
                        f"{record.envelope_digest}"
                    ) from exc
                if mirrored_envelope != record.canonical_bytes:
                    # The digest check above should make this reachable only in
                    # the event of a hash collision or a storage implementation
                    # contract violation.  Retain the byte comparison as a
                    # separate fail-closed workspace invariant.
                    raise CliValidationError(
                        "ledger record envelope mirror differs from canonical bytes: "
                        f"{record.content_id}"
                    )
                envelope_digests.add(record.envelope_digest)
                envelope_mirrors += 1

            workspace.rebuild_derived_indexes()
            try:
                workspace.validate_integrity()
            except ProofGraphError as exc:
                missing = _caused_by(exc, BlobNotFound)
                if missing is not None:
                    raise CliValidationError(
                        f"workspace references missing store blob(s): {missing}"
                    ) from exc
                corrupt = _caused_by(exc, BlobIntegrityError)
                if corrupt is not None:
                    raise CliValidationError(
                        f"workspace references a corrupt store blob: {corrupt}"
                    ) from exc
                raise

            attempts = ledger.attempts()
            event_count = sum(len(ledger.events(item.attempt_id)) for item in attempts)

            # Envelope mirrors are reported separately.  Every remaining read
            # was selected by an exact runtime record/reference validator.
            ordinary_references = audited_storage.ordinary_reads - envelope_digests
            quarantined_references = audited_storage.quarantined_reads
            ordinary = len(ordinary_references)
            quarantined = len(quarantined_references)
            reference_count = ordinary + quarantined
            summary = _workspace_summary(
                root=root,
                store_root=store_root,
                ledger_path=ledger_path,
                ledger=ledger,
            )
    except sqlite3.Error as exc:
        raise CliValidationError(f"workspace ledger is invalid: {exc}") from exc
    summary.update(
        {
            "attempt_count": len(attempts),
            "blob_reference_count": reference_count,
            "command": "workspace.audit",
            "event_count": event_count,
            "envelope_mirrors_revalidated": envelope_mirrors,
            "integrity": "valid",
            "ordinary_blobs_revalidated": ordinary,
            "projections_rebuilt": True,
            "quarantined_blobs_revalidated": quarantined,
            "record_count": len(records),
            "unique_blobs_revalidated": ordinary + quarantined,
        }
    )
    return summary, EXIT_SUCCESS


def _observation_ledger(args: argparse.Namespace) -> tuple[Path, Path]:
    """Resolve and validate the immutable workspace paths used by read commands."""

    root, version_root, store_root, ledger_path = _workspace_paths(args.path)
    _require_workspace_layout(root, version_root, store_root, ledger_path)
    return root, ledger_path


def _campaign_observer(
    ledger: SQLiteLedger, args: argparse.Namespace
) -> CampaignObserver:
    selected = getattr(args, "campaign", None)
    if selected is not None:
        try:
            selected = validate_digest(selected)
        except (TypeError, ValueError) as exc:
            raise CliValidationError(
                "campaign must be a canonical sha256: digest"
            ) from exc
    return CampaignObserver(ledger, campaign_spec_digest=selected)


def _command_workspace_snapshot(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    """Export one deterministic, explicitly non-authoritative campaign view."""

    root, ledger_path = _observation_ledger(args)
    with SQLiteLedger(ledger_path) as ledger:
        ledger.validate_integrity()
        snapshot = _campaign_observer(ledger, args).snapshot()
    return (
        {
            "command": "workspace.snapshot",
            "schema_version": SCHEMA_VERSION,
            "snapshot": snapshot.to_dict(),
            "workspace_root": str(root),
        },
        EXIT_SUCCESS,
    )


def _command_workspace_events(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    """Read the durable global append feed after an exact cursor."""

    root, ledger_path = _observation_ledger(args)
    if type(args.after) is not int or args.after < 0:
        raise CliValidationError("after cursor must be a non-negative integer")
    if args.limit is not None and (type(args.limit) is not int or args.limit <= 0):
        raise CliValidationError("event limit must be a positive integer")
    with SQLiteLedger(ledger_path) as ledger:
        ledger.validate_integrity()
        observer = _campaign_observer(ledger, args)
        try:
            changes, ledger_tail = observer.change_page(
                after_cursor=args.after,
                limit=args.limit,
            )
        except (ValueError, ObservationError) as exc:
            raise CliValidationError(f"invalid observation cursor: {exc}") from exc
    through_cursor = changes[-1].cursor if changes else args.after
    return (
        {
            "after_cursor": args.after,
            "changes": [change.to_dict() for change in changes],
            "command": "workspace.events",
            "has_more": through_cursor < ledger_tail,
            "ledger_tail_cursor": ledger_tail,
            "schema_version": SCHEMA_VERSION,
            "through_cursor": through_cursor,
            "workspace_root": str(root),
        },
        EXIT_SUCCESS,
    )


def _command_workspace_get(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    """Resolve one immutable ledger record without interpreting opaque links."""

    root, ledger_path = _observation_ledger(args)
    try:
        record_id = validate_digest(args.record_id)
    except (TypeError, ValueError) as exc:
        raise CliValidationError(
            "record ID must be a canonical sha256: digest"
        ) from exc
    with SQLiteLedger(ledger_path) as ledger:
        ledger.validate_integrity()
        try:
            record = ledger.get_record(record_id)
        except KeyError as exc:
            raise CliValidationError(
                f"ledger record not found: {record_id}"
            ) from exc
    envelope = _strict_json_bytes(
        record.canonical_bytes,
        label=f"ledger record {record_id}",
    )
    if not isinstance(envelope, dict):
        raise CliValidationError("ledger record envelope must be an object")
    return (
        {
            "command": "workspace.get",
            "record": {
                "envelope": envelope,
                "envelope_digest": record.envelope_digest,
                "identity_field": record.identity_field,
                "kind": record.kind,
                "record_id": record.content_id,
            },
            "schema_version": SCHEMA_VERSION,
            "workspace_root": str(root),
        },
        EXIT_SUCCESS,
    )


def _command_workspace_dossier(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    """Resolve a dossier by its schema identity, not by a blob-label convention."""

    root, ledger_path = _observation_ledger(args)
    try:
        dossier_digest = validate_digest(args.dossier_digest)
    except (TypeError, ValueError) as exc:
        raise CliValidationError(
            "dossier digest must be a canonical sha256: digest"
        ) from exc
    with SQLiteLedger(ledger_path) as ledger:
        ledger.validate_integrity()
        try:
            dossier = _campaign_observer(ledger, args).dossier(dossier_digest)
        except KeyError as exc:
            raise CliValidationError(
                f"campaign dossier not found: {dossier_digest}"
            ) from exc
    return (
        {
            "authority": OBSERVATION_AUTHORITY,
            "command": "workspace.dossier",
            "dossier": dossier.to_dict(),
            "schema_version": SCHEMA_VERSION,
            "workspace_root": str(root),
        },
        EXIT_SUCCESS,
    )


def _command_sandbox_check(_: argparse.Namespace) -> tuple[dict[str, Any], int]:
    try:
        capabilities = sandbox_capabilities()
    except OSError as exc:
        raise CliEnvironmentError(f"cannot inspect sandbox capabilities: {exc}") from exc
    usable = (
        capabilities.filesystem_isolation
        and capabilities.network_isolation
        and capabilities.resource_limits
    )
    return (
        {
            "capabilities": {
                "filesystem_isolation": capabilities.filesystem_isolation,
                "landlock_abi": capabilities.landlock_abi,
                "network_isolation": capabilities.network_isolation,
                "resource_limits": capabilities.resource_limits,
                "seccomp": capabilities.seccomp,
            },
            "command": "sandbox.check",
            "schema_version": SCHEMA_VERSION,
            "usable": usable,
        },
        EXIT_SUCCESS if usable else EXIT_ENVIRONMENT,
    )


def _validate_explicit_sha_fields(value: Any, *, path: str) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            location = f"{path}.{key}"
            if key == "sha256" or key.endswith("_sha256"):
                if not isinstance(item, str) or _BARE_SHA256_RE.fullmatch(item) is None:
                    raise CliValidationError(
                        f"{location}: expected 64 lowercase hexadecimal SHA-256 digits"
                    )
            elif key == "digest" or key.endswith("_digest"):
                if (
                    not isinstance(item, str)
                    or _PREFIXED_SHA256_RE.fullmatch(item) is None
                ):
                    raise CliValidationError(
                        f"{location}: expected sha256: followed by 64 lowercase hex digits"
                    )
            elif key.endswith("_digests"):
                if not isinstance(item, list) or any(
                    not isinstance(digest, str)
                    or _PREFIXED_SHA256_RE.fullmatch(digest) is None
                    for digest in item
                ):
                    raise CliValidationError(
                        f"{location}: expected an array of prefixed SHA-256 digests"
                    )
            _validate_explicit_sha_fields(item, path=location)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _validate_explicit_sha_fields(item, path=f"{path}[{index}]")


def _require_nonempty_string(value: Any, *, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CliValidationError(f"{label} must be a nonempty string")
    return value


def _require_unique_string_array(
    value: Any, *, label: str, allow_empty: bool = False
) -> list[str]:
    if not isinstance(value, list) or (not allow_empty and not value):
        qualifier = "an array" if allow_empty else "a nonempty array"
        raise CliValidationError(f"{label} must be {qualifier} of strings")
    result: list[str] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        string = _require_nonempty_string(item, label=f"{label}[{index}]")
        if string in seen:
            raise CliValidationError(f"{label} contains duplicate value {string!r}")
        seen.add(string)
        result.append(string)
    return result


def _declared_source_path(entry: Mapping[str, Any], *, label: str) -> str:
    declaration = entry.get("path")
    if not isinstance(declaration, str) or not declaration or "\x00" in declaration:
        raise CliValidationError(f"{label}.path must be a nonempty path string")
    path_kind = entry.get("path_kind")
    if path_kind not in {None, "absolute_external"}:
        raise CliValidationError(
            f"{label}.path_kind must be omitted or equal 'absolute_external'"
        )
    posix = PurePosixPath(declaration)
    windows = PureWindowsPath(declaration)
    if path_kind == "absolute_external":
        if (
            not posix.is_absolute()
            or windows.drive not in {"", "/"}
            or ".." in posix.parts
            or posix.as_posix() != declaration
        ):
            raise CliValidationError(
                f"{label}.path must be a normalized absolute POSIX path"
            )
    elif (
        "\\" in declaration
        or posix.is_absolute()
        or windows.is_absolute()
        or bool(windows.drive)
        or ".." in posix.parts
        or not posix.parts
        or posix.as_posix() != declaration
    ):
        raise CliValidationError(f"{label}.path must be a safe normalized relative path")
    return declaration


def _validate_artifact_entry(
    entry: Mapping[str, Any], *, label: str, require_size: bool
) -> None:
    _require_nonempty_string(entry.get("id"), label=f"{label}.id")
    _declared_source_path(entry, label=label)
    digest = entry.get("sha256")
    if not isinstance(digest, str) or _BARE_SHA256_RE.fullmatch(digest) is None:
        raise CliValidationError(
            f"{label}.sha256 must be 64 lowercase hexadecimal SHA-256 digits"
        )
    if require_size or "bytes" in entry:
        byte_length = entry.get("bytes")
        if type(byte_length) is not int or byte_length < 0:
            raise CliValidationError(f"{label}.bytes must be a nonnegative integer")


def _artifact_declarations(document: Mapping[str, Any], *, label: str) -> list[dict[str, Any]]:
    declarations: list[dict[str, Any]] = []
    inventory = document.get("artifact_inventory")
    if inventory is not None:
        if not isinstance(inventory, Mapping):
            raise CliValidationError(f"{label}.artifact_inventory must be an object")
        expected_keys = {
            "decisive",
            "failed_or_inconclusive",
            "hash_algorithm",
            "intermediate",
            "selection_status",
        }
        if set(inventory) != expected_keys:
            raise CliValidationError(
                f"{label}.artifact_inventory must contain exactly "
                + ", ".join(sorted(expected_keys))
            )
        if inventory.get("hash_algorithm") != "sha256":
            raise CliValidationError(
                f"{label}.artifact_inventory.hash_algorithm must equal 'sha256'"
            )
        if inventory.get("selection_status") != "partial_manual_inventory":
            raise CliValidationError(
                f"{label}.artifact_inventory.selection_status must equal "
                "'partial_manual_inventory' for the provisional v0 schema"
            )
        for key in ("decisive", "intermediate", "failed_or_inconclusive"):
            entries = inventory[key]
            if not isinstance(entries, list):
                raise CliValidationError(
                    f"{label}.artifact_inventory.{key} must be an array"
                )
            for index, entry in enumerate(entries):
                if not isinstance(entry, dict):
                    raise CliValidationError(
                        f"{label}.artifact_inventory.{key}[{index}] must be an object"
                    )
                _validate_artifact_entry(
                    entry,
                    label=f"{label}.artifact_inventory.{key}[{index}]",
                    require_size=True,
                )
                declarations.append(entry)

    candidate_sets = document.get("candidate_sets")
    if candidate_sets is not None:
        if not isinstance(candidate_sets, list):
            raise CliValidationError(f"{label}.candidate_sets must be an array")
        for set_index, candidate in enumerate(candidate_sets):
            if not isinstance(candidate, Mapping):
                raise CliValidationError(
                    f"{label}.candidate_sets[{set_index}] must be an object"
                )
            artifacts = candidate.get("artifacts")
            if not isinstance(artifacts, list):
                raise CliValidationError(
                    f"{label}.candidate_sets[{set_index}].artifacts must be an array"
                )
            for artifact_index, entry in enumerate(artifacts):
                if not isinstance(entry, dict):
                    raise CliValidationError(
                        f"{label}.candidate_sets[{set_index}].artifacts"
                        f"[{artifact_index}] must be an object"
                    )
                _validate_artifact_entry(
                    entry,
                    label=(
                        f"{label}.candidate_sets[{set_index}].artifacts"
                        f"[{artifact_index}]"
                    ),
                    require_size=False,
                )
                declarations.append(entry)
    return declarations


def _artifact_references(value: Any) -> Iterator[str]:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if key == "artifact_id" or key.endswith("_artifact_id"):
                if not isinstance(item, str) or not item:
                    raise CliValidationError(f"{key} must be a nonempty string")
                yield item
            elif key == "artifact_ids" or key.endswith("_artifact_ids"):
                if not isinstance(item, list):
                    raise CliValidationError(f"{key} must be an array")
                for identifier in item:
                    if not isinstance(identifier, str) or not identifier:
                        raise CliValidationError(
                            f"{key} must contain nonempty strings"
                        )
                    yield identifier
            else:
                yield from _artifact_references(item)
    elif isinstance(value, list):
        for item in value:
            yield from _artifact_references(item)


def _declared_source_root(document: Mapping[str, Any], *, label: str) -> str:
    source_snapshot = document.get("source_snapshot")
    capture = document.get("capture")
    declared_roots: list[str] = []
    if isinstance(source_snapshot, Mapping):
        declared = source_snapshot.get("source_root")
        if declared is not None:
            declared_roots.append(
                _require_nonempty_string(
                    declared, label=f"{label}.source_snapshot.source_root"
                )
            )
    if isinstance(capture, Mapping):
        declared = capture.get("source_root")
        if declared is not None:
            declared_roots.append(
                _require_nonempty_string(declared, label=f"{label}.capture.source_root")
            )
    if not declared_roots:
        raise CliValidationError(f"{label}: source_root is required")
    if len(set(declared_roots)) != 1:
        raise CliValidationError(f"{label}: conflicting source_root declarations")
    return declared_roots[0]


def _source_root(document: Mapping[str, Any], *, label: str) -> Path:
    root = Path(_declared_source_root(document, label=label))
    if not root.is_absolute():
        raise CliValidationError(f"{label}: source_root must be absolute")
    try:
        resolved = root.resolve(strict=True)
    except OSError as exc:
        raise CliValidationError(f"{label}: source_root is unavailable: {root}") from exc
    if not resolved.is_dir():
        raise CliValidationError(f"{label}: source_root is not a directory")
    return resolved


def _resolve_source_path(entry: Mapping[str, Any], root: Path, *, label: str) -> Path:
    declaration = _declared_source_path(entry, label=label)
    if entry.get("path_kind") == "absolute_external":
        candidate = Path(declaration)
    else:
        posix = PurePosixPath(declaration)
        candidate = root.joinpath(*posix.parts)
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise CliValidationError(f"{label}: source file is unavailable") from exc
    if entry.get("path_kind") != "absolute_external":
        try:
            resolved.relative_to(root)
        except ValueError as exc:
            raise CliValidationError(f"{label}: source path escapes source_root") from exc
    if not resolved.is_file():
        raise CliValidationError(f"{label}: source path is not a regular file")
    return resolved


def _source_entries(value: Any) -> Iterator[Mapping[str, Any]]:
    if isinstance(value, Mapping):
        if isinstance(value.get("path"), str) and (
            isinstance(value.get("sha256"), str)
            or isinstance(value.get("observed_sha256"), str)
        ):
            yield value
        for item in value.values():
            yield from _source_entries(item)
    elif isinstance(value, list):
        for item in value:
            yield from _source_entries(item)


def _reported_unmaterialized_aggregate_count(value: Any, *, label: str) -> int:
    count = 0
    if isinstance(value, Mapping):
        if "manifest_materialized" in value:
            materialized = value["manifest_materialized"]
            if type(materialized) is not bool:
                raise CliValidationError(
                    f"{label}.manifest_materialized must be a boolean"
                )
            if materialized is False:
                count += 1
        for key, item in value.items():
            count += _reported_unmaterialized_aggregate_count(
                item, label=f"{label}.{key}"
            )
    elif isinstance(value, list):
        for index, item in enumerate(value):
            count += _reported_unmaterialized_aggregate_count(
                item, label=f"{label}[{index}]"
            )
    return count


def _source_entry_expected_sha(entry: Mapping[str, Any], *, label: str) -> str:
    direct = entry.get("sha256")
    observed = entry.get("observed_sha256")
    if direct is not None and observed is not None:
        raise CliValidationError(
            f"{label}: source entry cannot declare both sha256 and observed_sha256"
        )
    expected = direct if direct is not None else observed
    if not isinstance(expected, str) or _BARE_SHA256_RE.fullmatch(expected) is None:
        raise CliValidationError(f"{label}: source entry has no valid SHA-256")
    return expected


def _source_entry_expected_size(entry: Mapping[str, Any], *, label: str) -> int | None:
    size_field = "observed_bytes" if "observed_sha256" in entry else "bytes"
    declared_size = entry.get(size_field)
    if declared_size is None:
        return None
    if type(declared_size) is not int or declared_size < 0:
        raise CliValidationError(
            f"{label}.{size_field} must be a nonnegative integer"
        )
    return declared_size


def _recheck_document_sources(
    document: Mapping[str, Any], *, label: str
) -> tuple[int, int]:
    entries = list(_source_entries(document))
    if not entries:
        return 0, 0
    root = _source_root(document, label=label)
    checked: dict[tuple[str, str], int] = {}
    byte_count = 0
    for index, entry in enumerate(entries):
        entry_label = f"{label}.source[{index}]"
        expected = _source_entry_expected_sha(entry, label=entry_label)
        declared_size = _source_entry_expected_size(entry, label=entry_label)
        resolved = _resolve_source_path(entry, root, label=entry_label)
        key = (str(resolved), expected)
        if key in checked:
            if declared_size is not None and checked[key] != declared_size:
                raise CliValidationError(
                    f"{label}: source byte length mismatch for {resolved}"
                )
            continue
        digest = hashlib.sha256()
        actual_size = 0
        try:
            with resolved.open("rb") as source:
                while chunk := source.read(1024 * 1024):
                    digest.update(chunk)
                    actual_size += len(chunk)
        except OSError as exc:
            raise CliValidationError(
                f"{label}: cannot read source path {resolved}"
            ) from exc
        actual = digest.hexdigest()
        if actual != expected:
            raise CliValidationError(
                f"{label}: source digest mismatch for {resolved}"
            )
        if declared_size is not None:
            if actual_size != declared_size:
                raise CliValidationError(
                    f"{label}: source byte length mismatch for {resolved}"
                )
        checked[key] = actual_size
        byte_count += actual_size
    return len(checked), byte_count


def _run_git(root: Path, arguments: list[str], *, label: str) -> bytes:
    try:
        completed = subprocess.run(
            ["git", "-C", str(root), *arguments],
            check=False,
            capture_output=True,
        )
    except OSError as exc:
        raise CliValidationError(f"{label}: git executable is unavailable") from exc
    if completed.returncode != 0:
        diagnostic = completed.stderr.decode("utf-8", errors="replace").strip()
        suffix = f": {diagnostic}" if diagnostic else ""
        raise CliValidationError(f"{label}: git metadata is unavailable{suffix}")
    return completed.stdout


def _git_head_inventory(root: Path, *, label: str) -> dict[str, Any]:
    raw_ls_tree = _run_git(
        root,
        ["ls-tree", "-r", "-z", "--full-tree", "HEAD"],
        label=f"{label}.git_ls_tree",
    )
    entries: list[dict[str, Any]] = []
    for index, raw_entry in enumerate(raw_ls_tree.split(b"\x00")):
        if not raw_entry:
            continue
        try:
            metadata, raw_path = raw_entry.split(b"\t", 1)
            mode, object_type, object_id = metadata.split(b" ", 2)
            path = raw_path.decode("utf-8", errors="strict")
        except (UnicodeDecodeError, ValueError) as exc:
            raise CliValidationError(
                f"{label}: Git tree entry {index} is not a supported UTF-8 blob entry"
            ) from exc
        if object_type != b"blob":
            raise CliValidationError(
                f"{label}: Git tree entry {path!r} has unsupported type "
                f"{object_type.decode('ascii', errors='replace')!r}"
            )
        if mode not in {b"100644", b"100755", b"120000"}:
            raise CliValidationError(
                f"{label}: Git tree entry {path!r} has unsupported mode"
            )
        _declared_source_path({"path": path}, label=f"{label}.git_tree[{index}]")
        payload = _run_git(
            root,
            ["cat-file", "blob", object_id.decode("ascii", errors="strict")],
            label=f"{label}.git_tree[{index}]",
        )
        entries.append(
            {
                "bytes": len(payload),
                "path": path,
                "sha256": hashlib.sha256(payload).hexdigest(),
            }
        )
    paths = [entry["path"] for entry in entries]
    if paths != sorted(paths, key=lambda item: item.encode("utf-8")):
        raise CliValidationError(f"{label}: Git tree paths are not bytewise ordered")
    content_manifest = canonical_json_bytes(entries)
    sha256sum_manifest = b"".join(
        f"{entry['sha256']}  {entry['path']}\n".encode("utf-8") for entry in entries
    )
    tree_object = _run_git(
        root,
        ["rev-parse", "--verify", "HEAD^{tree}"],
        label=f"{label}.git_tree_object",
    ).decode("ascii", errors="strict").strip()
    return {
        "bytes": sum(entry["bytes"] for entry in entries),
        "canonical_content_manifest_sha256": hashlib.sha256(
            content_manifest
        ).hexdigest(),
        "entries": entries,
        "file_count": len(entries),
        "git_ls_tree_sha256": hashlib.sha256(raw_ls_tree).hexdigest(),
        "git_tree_object": tree_object,
        "sha256sum_manifest_digest": "sha256:"
        + hashlib.sha256(sha256sum_manifest).hexdigest(),
    }


def _historical_git_declarations(
    document: Mapping[str, Any], *, label: str
) -> tuple[Mapping[str, Any], Mapping[str, Any]]:
    source_snapshot = document.get("source_snapshot")
    if not isinstance(source_snapshot, Mapping):
        raise CliValidationError(f"{label}.source_snapshot must be an object")
    nested_git = source_snapshot.get("git", {})
    if not isinstance(nested_git, Mapping):
        raise CliValidationError(f"{label}.source_snapshot.git must be an object")
    working_tree = source_snapshot.get("working_tree", {})
    if not isinstance(working_tree, Mapping):
        raise CliValidationError(
            f"{label}.source_snapshot.working_tree must be an object"
        )
    return nested_git, working_tree


def _external_git_declaration(
    document: Mapping[str, Any], *, label: str
) -> Mapping[str, Any] | None:
    source_snapshot = document.get("source_snapshot")
    if not isinstance(source_snapshot, Mapping):
        raise CliValidationError(f"{label}.source_snapshot must be an object")
    external = source_snapshot.get("ignored_external_clone")
    if external is None:
        return None
    if not isinstance(external, Mapping):
        raise CliValidationError(
            f"{label}.source_snapshot.ignored_external_clone must be an object"
        )
    expected_external_keys = {
        "commit_count_observed",
        "commit_history",
        "content_manifest_algorithm",
        "content_manifest_sha256",
        "git_ls_tree_sha256",
        "git_tree_object",
        "head",
        "outer_git_state",
        "remote_fetch",
        "source_root",
        "tracked_bytes",
        "tracked_file_count",
        "working_tree_status",
    }
    if set(external) != expected_external_keys:
        raise CliValidationError(
            f"{label}.source_snapshot.ignored_external_clone must contain the exact "
            "v0 external snapshot fields"
        )
    for field in (
        "content_manifest_algorithm",
        "outer_git_state",
        "remote_fetch",
        "working_tree_status",
    ):
        _require_nonempty_string(
            external[field],
            label=f"{label}.source_snapshot.ignored_external_clone.{field}",
        )
    head = external.get("head")
    if not isinstance(head, str) or _GIT_OBJECT_ID_RE.fullmatch(head) is None:
        raise CliValidationError(
            f"{label}.source_snapshot.ignored_external_clone.head is invalid"
        )
    history = external.get("commit_history")
    if not isinstance(history, list) or not history:
        raise CliValidationError(
            f"{label}.source_snapshot.ignored_external_clone.commit_history "
            "must be a nonempty array"
        )
    commits: set[str] = set()
    for index, entry in enumerate(history):
        entry_label = (
            f"{label}.source_snapshot.ignored_external_clone.commit_history[{index}]"
        )
        if not isinstance(entry, Mapping) or set(entry) != {
            "commit",
            "committed_at",
            "subject",
        }:
            raise CliValidationError(f"{entry_label} must be an object")
        commit = entry.get("commit")
        if not isinstance(commit, str) or _GIT_OBJECT_ID_RE.fullmatch(commit) is None:
            raise CliValidationError(f"{entry_label}.commit is invalid")
        if commit in commits:
            raise CliValidationError(f"{entry_label}: duplicate external Git commit")
        commits.add(commit)
        _validate_historical_timestamp(
            entry.get("committed_at"),
            precision="second",
            label=f"{entry_label}.committed_at",
        )
        _require_nonempty_string(entry.get("subject"), label=f"{entry_label}.subject")
    if head not in commits or history[-1].get("commit") != head:
        raise CliValidationError(
            f"{label}.source_snapshot.ignored_external_clone.head must be the "
            "last declared history commit"
        )
    commit_count = external.get("commit_count_observed")
    if type(commit_count) is not int or commit_count <= 0:
        raise CliValidationError(
            f"{label}.source_snapshot.ignored_external_clone."
            "commit_count_observed must be a positive integer"
        )
    if commit_count != len(history):
        raise CliValidationError(
            f"{label}.source_snapshot.ignored_external_clone."
            "commit_count_observed must equal the declared history length"
        )
    for field in ("tracked_bytes", "tracked_file_count"):
        value = external.get(field)
        if type(value) is not int or value < 0:
            raise CliValidationError(
                f"{label}.source_snapshot.ignored_external_clone.{field} is invalid"
            )
    for field in ("content_manifest_sha256", "git_ls_tree_sha256"):
        value = external.get(field)
        if not isinstance(value, str) or _BARE_SHA256_RE.fullmatch(value) is None:
            raise CliValidationError(
                f"{label}.source_snapshot.ignored_external_clone.{field} is invalid"
            )
    tree = external.get("git_tree_object")
    if not isinstance(tree, str) or _GIT_OBJECT_ID_RE.fullmatch(tree) is None:
        raise CliValidationError(
            f"{label}.source_snapshot.ignored_external_clone.git_tree_object is invalid"
        )
    external_root = external.get("source_root")
    if external_root is not None:
        declared = _require_nonempty_string(
            external_root,
            label=f"{label}.source_snapshot.ignored_external_clone.source_root",
        )
        declared_path = PurePosixPath(declared)
        if (
            not declared_path.is_absolute()
            or ".." in declared_path.parts
            or declared_path.as_posix() != declared
            or Path(declared) == Path(Path(declared).anchor)
            or Path(declared) == Path.home()
        ):
            raise CliValidationError(
                f"{label}.source_snapshot.ignored_external_clone.source_root "
                "must be a normalized, non-broad absolute POSIX path"
            )
    return external


def _validate_structured_git_declarations(
    document: Mapping[str, Any], *, label: str
) -> None:
    source_snapshot = document["source_snapshot"]
    assert isinstance(source_snapshot, Mapping)
    nested_git, _ = _historical_git_declarations(document, label=label)

    for time_field in ("head_author_time", "head_commit_time"):
        if time_field in nested_git:
            _validate_historical_timestamp(
                nested_git[time_field],
                precision="second",
                label=f"{label}.source_snapshot.git.{time_field}",
            )
    if "head_subject" in nested_git:
        _require_nonempty_string(
            nested_git["head_subject"],
            label=f"{label}.source_snapshot.git.head_subject",
        )
    for owner, owner_label in (
        (nested_git, f"{label}.source_snapshot.git"),
        (source_snapshot, f"{label}.source_snapshot"),
    ):
        if "head_tree" in owner:
            tree = owner["head_tree"]
            if not isinstance(tree, str) or _GIT_OBJECT_ID_RE.fullmatch(tree) is None:
                raise CliValidationError(f"{owner_label}.head_tree is invalid")

    observed_commits = nested_git.get("observed_commits")
    if observed_commits is not None:
        if not isinstance(observed_commits, list) or not observed_commits:
            raise CliValidationError(
                f"{label}.source_snapshot.git.observed_commits must be a nonempty array"
            )
        observed_ids: list[str] = []
        for index, entry in enumerate(observed_commits):
            entry_label = f"{label}.source_snapshot.git.observed_commits[{index}]"
            if not isinstance(entry, Mapping) or set(entry) != {
                "author_and_commit_time",
                "commit",
                "subject",
                "tree",
            }:
                raise CliValidationError(
                    f"{entry_label} must contain exactly commit, "
                    "author_and_commit_time, subject, and tree"
                )
            commit = entry["commit"]
            tree = entry["tree"]
            if not isinstance(commit, str) or _GIT_OBJECT_ID_RE.fullmatch(commit) is None:
                raise CliValidationError(f"{entry_label}.commit is invalid")
            if not isinstance(tree, str) or _GIT_OBJECT_ID_RE.fullmatch(tree) is None:
                raise CliValidationError(f"{entry_label}.tree is invalid")
            if commit in observed_ids:
                raise CliValidationError(f"{entry_label}: duplicate commit")
            observed_ids.append(commit)
            _validate_historical_timestamp(
                entry["author_and_commit_time"],
                precision="second",
                label=f"{entry_label}.author_and_commit_time",
            )
            _require_nonempty_string(entry["subject"], label=f"{entry_label}.subject")
        if observed_ids[-1] != nested_git.get("head"):
            raise CliValidationError(
                f"{label}.source_snapshot.git.observed_commits must end at HEAD"
            )
        commit_count = nested_git.get("commit_count_observed")
        if commit_count != len(observed_commits):
            raise CliValidationError(
                f"{label}.source_snapshot.git.commit_count_observed must equal "
                "the observed commit history length"
            )
        final = observed_commits[-1]
        for field, observed_field in (
            ("head_subject", "subject"),
            ("head_tree", "tree"),
            ("head_author_time", "author_and_commit_time"),
            ("head_commit_time", "author_and_commit_time"),
        ):
            if field in nested_git and nested_git[field] != final[observed_field]:
                raise CliValidationError(
                    f"{label}.source_snapshot.git.{field} conflicts with the "
                    "final observed commit"
                )

    tracked_files = source_snapshot.get("tracked_head_files")
    tracked_inventory = source_snapshot.get("tracked_head_inventory")
    if (tracked_files is None) != (tracked_inventory is None):
        raise CliValidationError(
            f"{label}.source_snapshot tracked_head_files and "
            "tracked_head_inventory must be declared together"
        )
    if tracked_files is not None:
        if not isinstance(tracked_files, list) or not tracked_files:
            raise CliValidationError(
                f"{label}.source_snapshot.tracked_head_files must be a nonempty array"
            )
        if not isinstance(tracked_inventory, Mapping):
            raise CliValidationError(
                f"{label}.source_snapshot.tracked_head_inventory must be an object"
            )
        expected_inventory_keys = {
            "bytes",
            "content_manifest_algorithm",
            "content_manifest_sha256",
            "file_count",
            "git_ls_tree_algorithm",
            "git_ls_tree_sha256",
            "git_tree_object",
            "inventory_status",
            "path_classification",
        }
        if set(tracked_inventory) != expected_inventory_keys:
            raise CliValidationError(
                f"{label}.source_snapshot.tracked_head_inventory has unexpected fields"
            )
        for field in (
            "content_manifest_algorithm",
            "git_ls_tree_algorithm",
        ):
            _require_nonempty_string(
                tracked_inventory[field],
                label=f"{label}.source_snapshot.tracked_head_inventory.{field}",
            )
        if tracked_inventory.get("inventory_status") != "complete_for_outer_head":
            raise CliValidationError(
                f"{label}.source_snapshot.tracked_head_inventory.inventory_status "
                "must equal 'complete_for_outer_head'"
            )
        paths: list[str] = []
        canonical_entries: list[dict[str, Any]] = []
        for index, entry in enumerate(tracked_files):
            entry_label = f"{label}.source_snapshot.tracked_head_files[{index}]"
            if not isinstance(entry, Mapping) or set(entry) != {
                "bytes",
                "head_sha256",
                "path",
            }:
                raise CliValidationError(
                    f"{entry_label} must contain exactly bytes, head_sha256, and path"
                )
            path = _declared_source_path(entry, label=entry_label)
            if path in paths:
                raise CliValidationError(f"{entry_label}: duplicate path")
            paths.append(path)
            size = entry["bytes"]
            digest = entry["head_sha256"]
            if type(size) is not int or size < 0:
                raise CliValidationError(f"{entry_label}.bytes is invalid")
            if not isinstance(digest, str) or _BARE_SHA256_RE.fullmatch(digest) is None:
                raise CliValidationError(f"{entry_label}.head_sha256 is invalid")
            canonical_entries.append({"bytes": size, "path": path, "sha256": digest})
        if paths != sorted(paths, key=lambda item: item.encode("utf-8")):
            raise CliValidationError(
                f"{label}.source_snapshot.tracked_head_files must be bytewise path-sorted"
            )
        file_count = tracked_inventory.get("file_count")
        byte_count = tracked_inventory.get("bytes")
        if type(file_count) is not int or file_count != len(tracked_files):
            raise CliValidationError(
                f"{label}.source_snapshot.tracked_head_inventory.file_count mismatch"
            )
        if type(byte_count) is not int or byte_count != sum(
            entry["bytes"] for entry in canonical_entries
        ):
            raise CliValidationError(
                f"{label}.source_snapshot.tracked_head_inventory.bytes mismatch"
            )
        for field in (
            "content_manifest_sha256",
            "git_ls_tree_sha256",
        ):
            value = tracked_inventory.get(field)
            if not isinstance(value, str) or _BARE_SHA256_RE.fullmatch(value) is None:
                raise CliValidationError(
                    f"{label}.source_snapshot.tracked_head_inventory.{field} is invalid"
                )
        tree = tracked_inventory.get("git_tree_object")
        if not isinstance(tree, str) or _GIT_OBJECT_ID_RE.fullmatch(tree) is None:
            raise CliValidationError(
                f"{label}.source_snapshot.tracked_head_inventory.git_tree_object is invalid"
            )
        declared_manifest_digest = hashlib.sha256(
            canonical_json_bytes(canonical_entries)
        ).hexdigest()
        if tracked_inventory["content_manifest_sha256"] != declared_manifest_digest:
            raise CliValidationError(
                f"{label}.source_snapshot.tracked_head_inventory content manifest "
                "does not match tracked_head_files"
            )
        classification = tracked_inventory.get("path_classification")
        if classification is not None:
            if not isinstance(classification, Mapping) or any(
                type(count) is not int or count < 0 for count in classification.values()
            ):
                raise CliValidationError(
                    f"{label}.source_snapshot.tracked_head_inventory."
                    "path_classification is invalid"
                )
            if sum(classification.values()) != file_count:
                raise CliValidationError(
                    f"{label}.source_snapshot.tracked_head_inventory."
                    "path_classification does not cover every tracked path"
                )
        nested_count = nested_git.get("tracked_file_count")
        if nested_count is not None and nested_count != file_count:
            raise CliValidationError(
                f"{label}.source_snapshot.git.tracked_file_count conflicts with "
                "tracked_head_inventory"
            )

    for owner, owner_label in (
        (nested_git, f"{label}.source_snapshot.git"),
        (source_snapshot, f"{label}.source_snapshot"),
    ):
        for count_field in ("tracked_file_count", "tracked_file_bytes"):
            if count_field in owner and (
                type(owner[count_field]) is not int or owner[count_field] < 0
            ):
                raise CliValidationError(f"{owner_label}.{count_field} is invalid")
        if "tracked_sha256_manifest_digest" in owner:
            digest = owner["tracked_sha256_manifest_digest"]
            if (
                not isinstance(digest, str)
                or _PREFIXED_SHA256_RE.fullmatch(digest) is None
            ):
                raise CliValidationError(
                    f"{owner_label}.tracked_sha256_manifest_digest is invalid"
                )


def _validate_external_git_artifact_binding(
    document: Mapping[str, Any],
    *,
    artifacts: list[dict[str, Any]],
    label: str,
) -> None:
    external = _external_git_declaration(document, label=label)
    if external is None:
        return
    external_root_value = external.get("source_root")
    if external_root_value is None:
        raise CliValidationError(
            f"{label}.source_snapshot.ignored_external_clone.source_root is required"
        )
    outer_root = Path(_declared_source_root(document, label=label))
    external_root = Path(external_root_value)
    marker = f"tracked_at_ignored_external_clone_head_{external['head']}"
    canonical_entries: list[dict[str, Any]] = []
    for artifact in artifacts:
        if artifact.get("path_kind") == "absolute_external":
            continue
        artifact_path = outer_root.joinpath(*PurePosixPath(artifact["path"]).parts)
        try:
            relative = artifact_path.relative_to(external_root).as_posix()
        except ValueError:
            if str(artifact.get("git_state", "")).startswith(
                "tracked_at_ignored_external_clone_head_"
            ):
                raise CliValidationError(
                    f"{label}: external-clone artifact {artifact['id']!r} is outside "
                    "the declared nested source_root"
                )
            continue
        if artifact.get("git_state") != marker:
            raise CliValidationError(
                f"{label}: nested-clone artifact {artifact['id']!r} must bind the "
                "declared external HEAD"
            )
        canonical_entries.append(
            {
                "bytes": artifact["bytes"],
                "path": relative,
                "sha256": artifact["sha256"],
            }
        )
    canonical_entries.sort(key=lambda entry: entry["path"].encode("utf-8"))
    if len(canonical_entries) != external["tracked_file_count"]:
        raise CliValidationError(
            f"{label}: external-clone artifact count does not match aggregate metadata"
        )
    if sum(entry["bytes"] for entry in canonical_entries) != external["tracked_bytes"]:
        raise CliValidationError(
            f"{label}: external-clone artifact bytes do not match aggregate metadata"
        )
    digest = hashlib.sha256(canonical_json_bytes(canonical_entries)).hexdigest()
    if digest != external["content_manifest_sha256"]:
        raise CliValidationError(
            f"{label}: external-clone artifacts do not match aggregate content digest"
        )


def _declared_snapshot_value(
    source_snapshot: Mapping[str, Any],
    nested: Mapping[str, Any],
    *,
    top_level_key: str,
    nested_key: str,
    label: str,
) -> Any:
    top_level = source_snapshot.get(top_level_key)
    nested_value = nested.get(nested_key)
    if top_level is not None and nested_value is not None and top_level != nested_value:
        raise CliValidationError(f"{label}: conflicting snapshot declarations")
    return top_level if top_level is not None else nested_value


def _recheck_external_git_snapshot(
    document: Mapping[str, Any], *, label: str
) -> int:
    external = _external_git_declaration(document, label=label)
    if external is None or external.get("source_root") is None:
        return 0
    external_root = Path(external["source_root"])
    try:
        resolved_root = external_root.resolve(strict=True)
    except OSError as exc:
        raise CliValidationError(
            f"{label}.source_snapshot.ignored_external_clone: source_root is unavailable"
        ) from exc
    if not resolved_root.is_dir():
        raise CliValidationError(
            f"{label}.source_snapshot.ignored_external_clone: source_root is not a directory"
        )
    git_label = f"{label}.source_snapshot.ignored_external_clone"
    top_level = _run_git(
        resolved_root, ["rev-parse", "--show-toplevel"], label=git_label
    ).decode("utf-8", errors="strict").strip()
    try:
        resolved_top_level = Path(top_level).resolve(strict=True)
    except OSError as exc:
        raise CliValidationError(f"{git_label}: Git top-level path is unavailable") from exc
    if resolved_top_level != resolved_root:
        raise CliValidationError(
            f"{git_label}: source_root is not the nested Git top-level directory"
        )
    actual_head = _run_git(
        resolved_root,
        ["rev-parse", "--verify", "HEAD^{commit}"],
        label=f"{git_label}.head",
    ).decode("ascii", errors="strict").strip()
    if actual_head != external["head"]:
        raise CliValidationError(f"{git_label}: Git HEAD mismatch")
    checks = 1
    actual_count = int(
        _run_git(
            resolved_root,
            ["rev-list", "--count", "HEAD"],
            label=f"{git_label}.commit_count_observed",
        )
        .decode("ascii", errors="strict")
        .strip()
    )
    if actual_count != external["commit_count_observed"]:
        raise CliValidationError(f"{git_label}: commit count mismatch")
    checks += 1
    actual_history = (
        _run_git(
            resolved_root,
            ["rev-list", "--reverse", "HEAD"],
            label=f"{git_label}.commit_history",
        )
        .decode("ascii", errors="strict")
        .splitlines()
    )
    declared_history = [entry["commit"] for entry in external["commit_history"]]
    if actual_history != declared_history:
        raise CliValidationError(f"{git_label}: ordered commit history mismatch")
    for index, entry in enumerate(external["commit_history"]):
        metadata = (
            _run_git(
                resolved_root,
                ["show", "-s", "--format=%cI%x00%s", entry["commit"]],
                label=f"{git_label}.commit_history[{index}]",
            )
            .rstrip(b"\n")
            .split(b"\x00")
        )
        if len(metadata) != 2:
            raise CliValidationError(
                f"{git_label}.commit_history[{index}]: malformed Git metadata"
            )
        committed_at, subject = [
            item.decode("utf-8", errors="strict") for item in metadata
        ]
        if committed_at != entry["committed_at"] or subject != entry["subject"]:
            raise CliValidationError(
                f"{git_label}.commit_history[{index}]: timestamp or subject mismatch"
            )
    checks += 1
    inventory = _git_head_inventory(resolved_root, label=git_label)
    comparisons = {
        "content_manifest_sha256": inventory["canonical_content_manifest_sha256"],
        "git_ls_tree_sha256": inventory["git_ls_tree_sha256"],
        "git_tree_object": inventory["git_tree_object"],
        "tracked_bytes": inventory["bytes"],
        "tracked_file_count": inventory["file_count"],
    }
    for field, actual in comparisons.items():
        if external[field] != actual:
            raise CliValidationError(f"{git_label}.{field} mismatch")
    checks += 1
    return checks


def _recheck_outer_git_structure(
    document: Mapping[str, Any], *, root: Path, label: str
) -> int:
    source_snapshot = document["source_snapshot"]
    assert isinstance(source_snapshot, Mapping)
    nested_git, _ = _historical_git_declarations(document, label=label)
    checks = 0

    metadata_fields = {
        "head_author_time",
        "head_commit_time",
        "head_subject",
        "head_tree",
    }
    if metadata_fields.intersection(nested_git) or "head_tree" in source_snapshot:
        raw_metadata = _run_git(
            root,
            ["show", "-s", "--format=%s%x00%aI%x00%cI%x00%T", "HEAD"],
            label=f"{label}.source_snapshot.git.head_metadata",
        ).rstrip(b"\n")
        parts = raw_metadata.split(b"\x00")
        if len(parts) != 4:
            raise CliValidationError(
                f"{label}.source_snapshot.git: malformed HEAD metadata"
            )
        subject, author_time, commit_time, tree = [
            part.decode("utf-8", errors="strict") for part in parts
        ]
        actual_metadata = {
            "head_author_time": author_time,
            "head_commit_time": commit_time,
            "head_subject": subject,
            "head_tree": tree,
        }
        for field, actual in actual_metadata.items():
            if field in nested_git and nested_git[field] != actual:
                raise CliValidationError(
                    f"{label}.source_snapshot.git.{field} mismatch"
                )
        if "head_tree" in source_snapshot and source_snapshot["head_tree"] != tree:
            raise CliValidationError(f"{label}.source_snapshot.head_tree mismatch")
        checks += 1

    observed_commits = nested_git.get("observed_commits")
    if observed_commits is not None:
        actual_ids = (
            _run_git(
                root,
                ["rev-list", "--reverse", "HEAD"],
                label=f"{label}.source_snapshot.git.observed_commits",
            )
            .decode("ascii", errors="strict")
            .splitlines()
        )
        declared_ids = [entry["commit"] for entry in observed_commits]
        if actual_ids != declared_ids:
            raise CliValidationError(
                f"{label}.source_snapshot.git.observed_commits order mismatch"
            )
        for index, entry in enumerate(observed_commits):
            parts = (
                _run_git(
                    root,
                    [
                        "show",
                        "-s",
                        "--format=%aI%x00%cI%x00%s%x00%T",
                        entry["commit"],
                    ],
                    label=f"{label}.source_snapshot.git.observed_commits[{index}]",
                )
                .rstrip(b"\n")
                .split(b"\x00")
            )
            if len(parts) != 4:
                raise CliValidationError(
                    f"{label}.source_snapshot.git.observed_commits[{index}]: "
                    "malformed Git metadata"
                )
            author_time, commit_time, subject, tree = [
                part.decode("utf-8", errors="strict") for part in parts
            ]
            if (
                author_time != entry["author_and_commit_time"]
                or commit_time != entry["author_and_commit_time"]
                or subject != entry["subject"]
                or tree != entry["tree"]
            ):
                raise CliValidationError(
                    f"{label}.source_snapshot.git.observed_commits[{index}] "
                    "metadata mismatch"
                )
        checks += 1

    structured_fields = {
        "tracked_file_bytes",
        "tracked_file_count",
        "tracked_sha256_manifest_digest",
    }
    needs_inventory = (
        "tracked_head_files" in source_snapshot
        or bool(structured_fields.intersection(nested_git))
        or bool(structured_fields.intersection(source_snapshot))
    )
    if needs_inventory:
        inventory = _git_head_inventory(root, label=f"{label}.source_snapshot.git")
        tracked_files = source_snapshot.get("tracked_head_files")
        if tracked_files is not None:
            expected_entries = [
                {
                    "bytes": entry["bytes"],
                    "path": entry["path"],
                    "sha256": entry["head_sha256"],
                }
                for entry in tracked_files
            ]
            if expected_entries != inventory["entries"]:
                raise CliValidationError(
                    f"{label}.source_snapshot.tracked_head_files do not match HEAD"
                )
            tracked_inventory = source_snapshot["tracked_head_inventory"]
            comparisons = {
                "bytes": inventory["bytes"],
                "content_manifest_sha256": inventory[
                    "canonical_content_manifest_sha256"
                ],
                "file_count": inventory["file_count"],
                "git_ls_tree_sha256": inventory["git_ls_tree_sha256"],
                "git_tree_object": inventory["git_tree_object"],
            }
            for field, actual in comparisons.items():
                if tracked_inventory[field] != actual:
                    raise CliValidationError(
                        f"{label}.source_snapshot.tracked_head_inventory.{field} "
                        "mismatch"
                    )
        for owner, owner_label in (
            (nested_git, f"{label}.source_snapshot.git"),
            (source_snapshot, f"{label}.source_snapshot"),
        ):
            comparisons = {
                "tracked_file_bytes": inventory["bytes"],
                "tracked_file_count": inventory["file_count"],
                "tracked_sha256_manifest_digest": inventory[
                    "sha256sum_manifest_digest"
                ],
            }
            for field, actual in comparisons.items():
                if field in owner and owner[field] != actual:
                    raise CliValidationError(f"{owner_label}.{field} mismatch")
        checks += 1
    return checks


def _recheck_git_snapshot(document: Mapping[str, Any], *, label: str) -> int:
    source_snapshot = document.get("source_snapshot")
    assert isinstance(source_snapshot, Mapping)
    nested_git, working_tree = _historical_git_declarations(document, label=label)
    _external_git_declaration(document, label=label)
    _validate_structured_git_declarations(document, label=label)
    commit_count = nested_git.get("commit_count_observed")
    if commit_count is not None and (
        type(commit_count) is not int or commit_count <= 0
    ):
        raise CliValidationError(
            f"{label}.source_snapshot.git.commit_count_observed must be a "
            "positive integer"
        )
    head = _declared_snapshot_value(
        source_snapshot,
        nested_git,
        top_level_key="head",
        nested_key="head",
        label=f"{label}.source_snapshot.head",
    )
    status_digest = _declared_snapshot_value(
        source_snapshot,
        working_tree,
        top_level_key="status_porcelain_v1_sha256",
        nested_key="status_porcelain_v1_sha256",
        label=f"{label}.source_snapshot.status_porcelain_v1_sha256",
    )
    tracked_patch = working_tree.get("tracked_patch", {})
    if not isinstance(tracked_patch, Mapping):
        raise CliValidationError(
            f"{label}.source_snapshot.working_tree.tracked_patch must be an object"
        )
    patch_digest = _declared_snapshot_value(
        source_snapshot,
        tracked_patch,
        top_level_key="tracked_patch_sha256",
        nested_key="sha256",
        label=f"{label}.source_snapshot.tracked_patch_sha256",
    )
    if head is None and status_digest is None and patch_digest is None:
        return 0

    root = _source_root(document, label=label)
    top_level = _run_git(
        root, ["rev-parse", "--show-toplevel"], label=f"{label}.source_snapshot"
    ).decode("utf-8", errors="strict").strip()
    try:
        resolved_top_level = Path(top_level).resolve(strict=True)
    except OSError as exc:
        raise CliValidationError(
            f"{label}.source_snapshot: git top-level path is unavailable"
        ) from exc
    if resolved_top_level != root:
        raise CliValidationError(
            f"{label}.source_snapshot: source_root is not the Git top-level directory"
        )

    checks = 0
    if head is not None:
        if not isinstance(head, str) or _GIT_OBJECT_ID_RE.fullmatch(head) is None:
            raise CliValidationError(
                f"{label}.source_snapshot.head must be 40 lowercase hexadecimal digits"
            )
        actual_head = _run_git(
            root,
            ["rev-parse", "--verify", "HEAD^{commit}"],
            label=f"{label}.source_snapshot.head",
        ).decode("ascii", errors="strict").strip()
        if actual_head != head:
            raise CliValidationError(f"{label}: Git HEAD mismatch")
        checks += 1

    commit_count = nested_git.get("commit_count_observed")
    if commit_count is not None:
        if type(commit_count) is not int or commit_count <= 0:
            raise CliValidationError(
                f"{label}.source_snapshot.git.commit_count_observed must be a "
                "positive integer"
            )
        actual_count = int(
            _run_git(
                root,
                ["rev-list", "--count", "HEAD"],
                label=f"{label}.source_snapshot.git.commit_count_observed",
            )
            .decode("ascii", errors="strict")
            .strip()
        )
        if actual_count != commit_count:
            raise CliValidationError(f"{label}: Git commit count mismatch")
        checks += 1

    if status_digest is not None:
        if (
            not isinstance(status_digest, str)
            or _BARE_SHA256_RE.fullmatch(status_digest) is None
        ):
            raise CliValidationError(
                f"{label}.source_snapshot.status_porcelain_v1_sha256 is invalid"
            )
        status_bytes = _run_git(
            root,
            ["status", "--porcelain=v1", "--untracked-files=all"],
            label=f"{label}.source_snapshot.status_porcelain_v1_sha256",
        )
        if hashlib.sha256(status_bytes).hexdigest() != status_digest:
            raise CliValidationError(f"{label}: Git status digest mismatch")
        declared_lines = working_tree.get("status_porcelain_v1_lines")
        if declared_lines is not None:
            lines = _require_unique_string_array(
                declared_lines,
                label=(
                    f"{label}.source_snapshot.working_tree."
                    "status_porcelain_v1_lines"
                ),
                allow_empty=True,
            )
            actual_lines = status_bytes.decode("utf-8", errors="strict").splitlines()
            if actual_lines != lines:
                raise CliValidationError(f"{label}: Git status line inventory mismatch")
        checks += 1

    if patch_digest is not None:
        if (
            not isinstance(patch_digest, str)
            or _BARE_SHA256_RE.fullmatch(patch_digest) is None
        ):
            raise CliValidationError(
                f"{label}.source_snapshot.tracked_patch_sha256 is invalid"
            )
        patch_bytes = _run_git(
            root,
            ["diff", "--binary", "HEAD"],
            label=f"{label}.source_snapshot.tracked_patch_sha256",
        )
        if hashlib.sha256(patch_bytes).hexdigest() != patch_digest:
            raise CliValidationError(f"{label}: Git tracked-patch digest mismatch")
        checks += 1

    changed_paths = tracked_patch.get("changed_paths", [])
    if not isinstance(changed_paths, list):
        raise CliValidationError(
            f"{label}.source_snapshot.working_tree.tracked_patch.changed_paths "
            "must be an array"
        )
    for index, entry in enumerate(changed_paths):
        entry_label = (
            f"{label}.source_snapshot.working_tree.tracked_patch."
            f"changed_paths[{index}]"
        )
        if not isinstance(entry, Mapping):
            raise CliValidationError(f"{entry_label} must be an object")
        path = _declared_source_path(entry, label=entry_label)
        head_sha = entry.get("head_sha256")
        head_bytes = entry.get("head_bytes")
        if not isinstance(head_sha, str) or _BARE_SHA256_RE.fullmatch(head_sha) is None:
            raise CliValidationError(f"{entry_label}.head_sha256 is invalid")
        if type(head_bytes) is not int or head_bytes < 0:
            raise CliValidationError(
                f"{entry_label}.head_bytes must be a nonnegative integer"
            )
        payload = _run_git(
            root,
            ["cat-file", "blob", f"HEAD:{path}"],
            label=f"{entry_label}.head_sha256",
        )
        if hashlib.sha256(payload).hexdigest() != head_sha:
            raise CliValidationError(f"{entry_label}: Git HEAD blob digest mismatch")
        if len(payload) != head_bytes:
            raise CliValidationError(f"{entry_label}: Git HEAD blob byte length mismatch")
        checks += 1

    for event_index, event in enumerate(document.get("chronology", [])):
        if not isinstance(event, Mapping) or "git_commit" not in event:
            continue
        commit = event["git_commit"]
        if not isinstance(commit, str) or _GIT_OBJECT_ID_RE.fullmatch(commit) is None:
            raise CliValidationError(
                f"{label}.chronology[{event_index}].git_commit is invalid"
            )
        actual_commit_time = _run_git(
            root,
            ["show", "-s", "--format=%cI", commit],
            label=f"{label}.chronology[{event_index}].git_commit",
        ).decode("ascii", errors="strict").strip()
        if event.get("date_precision") != "second" or event.get(
            "occurred_at"
        ) != actual_commit_time:
            raise CliValidationError(
                f"{label}.chronology[{event_index}]: Git-bound event timestamp "
                "does not match commit metadata"
            )
        checks += 1
    checks += _recheck_outer_git_structure(
        document, root=root, label=label
    )
    checks += _recheck_external_git_snapshot(document, label=label)
    return checks


def _validate_resolution_block(
    document: Mapping[str, Any],
    *,
    field: str,
    collection: str,
    label: str,
    additional_keys: frozenset[str] = frozenset(),
) -> bool:
    block = document.get(field)
    if not isinstance(block, Mapping):
        raise CliValidationError(f"{label}.{field} must be an object")
    expected_keys = {"status", collection, "unresolved_reason", *additional_keys}
    if set(block) != expected_keys:
        raise CliValidationError(
            f"{label}.{field} must contain exactly "
            + ", ".join(sorted(expected_keys))
        )
    status = block.get("status")
    if status not in _HISTORICAL_RESOLUTION_STATUSES:
        raise CliValidationError(
            f"{label}.{field}.status must be 'resolved' or 'unresolved'"
        )
    entries = block.get(collection)
    if not isinstance(entries, list):
        raise CliValidationError(f"{label}.{field}.{collection} must be an array")
    identifiers: set[str] = set()
    for index, entry in enumerate(entries):
        if not isinstance(entry, Mapping):
            raise CliValidationError(
                f"{label}.{field}.{collection}[{index}] must be an object"
            )
        identifier = _require_nonempty_string(
            entry.get("id"), label=f"{label}.{field}.{collection}[{index}].id"
        )
        if identifier in identifiers:
            raise CliValidationError(
                f"{label}.{field}.{collection} contains duplicate id {identifier!r}"
            )
        identifiers.add(identifier)
    reason = block.get("unresolved_reason")
    if status == "unresolved":
        _require_nonempty_string(reason, label=f"{label}.{field}.unresolved_reason")
    elif not entries:
        raise CliValidationError(
            f"{label}.{field} cannot be resolved with an empty {collection}"
        )
    elif reason not in {None, ""}:
        raise CliValidationError(
            f"{label}.{field}.unresolved_reason must be absent when resolved"
        )
    return status == "resolved"


def _validate_trace_discovery_inventories(
    document: Mapping[str, Any], *, label: str
) -> bool:
    resolved = [
        _validate_resolution_block(
            document,
            field="known_later_refinements",
            collection="items",
            label=label,
        ),
        _validate_resolution_block(
            document,
            field="planted_false_refinements",
            collection="items",
            label=label,
        ),
        _validate_resolution_block(
            document,
            field="leakage_free_snapshots",
            collection="snapshots",
            label=label,
        ),
    ]
    known_later = document["known_later_refinements"]
    assert isinstance(known_later, Mapping)
    items = known_later["items"]
    assert isinstance(items, list)
    for index, item in enumerate(items):
        assert isinstance(item, Mapping)
        _require_unique_string_array(
            item.get("artifact_ids"),
            label=f"{label}.known_later_refinements.items[{index}].artifact_ids",
        )
    return all(resolved)


def _validate_manifest_replay_contract(
    document: Mapping[str, Any], *, label: str
) -> bool:
    parameter_sets_resolved = _validate_resolution_block(
        document, field="parameter_sets", collection="sets", label=label
    )
    knowledge_resolved = _validate_resolution_block(
        document,
        field="allowed_knowledge_snapshots",
        collection="snapshots",
        label=label,
        additional_keys=frozenset({"chronological_cutoff"}),
    )
    allowed_knowledge = document["allowed_knowledge_snapshots"]
    assert isinstance(allowed_knowledge, Mapping)
    cutoff = allowed_knowledge.get("chronological_cutoff")
    if cutoff is not None:
        _require_nonempty_string(
            cutoff,
            label=f"{label}.allowed_knowledge_snapshots.chronological_cutoff",
        )
    if knowledge_resolved and cutoff is None:
        raise CliValidationError(
            f"{label}.allowed_knowledge_snapshots requires a chronological_cutoff "
            "when resolved"
        )

    budgets = document.get("budgets")
    if not isinstance(budgets, Mapping):
        raise CliValidationError(f"{label}.budgets must be an object")
    expected_budget_keys = {
        "resource_limits",
        "status",
        "trial_count",
        "unresolved_reason",
    }
    if set(budgets) != expected_budget_keys:
        raise CliValidationError(
            f"{label}.budgets must contain exactly "
            + ", ".join(sorted(expected_budget_keys))
        )
    budget_status = budgets.get("status")
    if budget_status not in _HISTORICAL_RESOLUTION_STATUSES:
        raise CliValidationError(
            f"{label}.budgets.status must be 'resolved' or 'unresolved'"
        )
    resource_limits = budgets.get("resource_limits")
    if resource_limits is not None and not isinstance(resource_limits, Mapping):
        raise CliValidationError(f"{label}.budgets.resource_limits must be an object or null")
    trial_count = budgets.get("trial_count")
    if trial_count is not None and (type(trial_count) is not int or trial_count <= 0):
        raise CliValidationError(f"{label}.budgets.trial_count must be positive or null")
    if budget_status == "unresolved":
        _require_nonempty_string(
            budgets.get("unresolved_reason"),
            label=f"{label}.budgets.unresolved_reason",
        )
    elif resource_limits is None or trial_count is None:
        raise CliValidationError(
            f"{label}.budgets requires resource_limits and trial_count when resolved"
        )

    thresholds = document.get("success_thresholds")
    if not isinstance(thresholds, Mapping):
        raise CliValidationError(f"{label}.success_thresholds must be an object")
    expected_threshold_keys = {
        "primary_metric",
        "replication_rule",
        "status",
        "threshold",
        "unresolved_reason",
    }
    if set(thresholds) != expected_threshold_keys:
        raise CliValidationError(
            f"{label}.success_thresholds must contain exactly "
            + ", ".join(sorted(expected_threshold_keys))
        )
    threshold_status = thresholds.get("status")
    if threshold_status not in _HISTORICAL_RESOLUTION_STATUSES:
        raise CliValidationError(
            f"{label}.success_thresholds.status must be 'resolved' or 'unresolved'"
        )
    primary_metric = thresholds.get("primary_metric")
    if primary_metric is not None:
        _require_nonempty_string(
            primary_metric, label=f"{label}.success_thresholds.primary_metric"
        )
    threshold = thresholds.get("threshold")
    if isinstance(threshold, bool):
        raise CliValidationError(
            f"{label}.success_thresholds.threshold must not be a boolean"
        )
    replication_rule = thresholds.get("replication_rule")
    if replication_rule is not None and not isinstance(
        replication_rule, (str, Mapping)
    ):
        raise CliValidationError(
            f"{label}.success_thresholds.replication_rule must be a string, "
            "object, or null"
        )
    if isinstance(replication_rule, str):
        _require_nonempty_string(
            replication_rule,
            label=f"{label}.success_thresholds.replication_rule",
        )
    if threshold_status == "unresolved":
        _require_nonempty_string(
            thresholds.get("unresolved_reason"),
            label=f"{label}.success_thresholds.unresolved_reason",
        )
    elif primary_metric is None or threshold is None or replication_rule is None:
        raise CliValidationError(
            f"{label}.success_thresholds requires metric, threshold, and "
            "replication_rule when resolved"
        )
    return all(
        (
            parameter_sets_resolved,
            knowledge_resolved,
            budget_status == "resolved",
            threshold_status == "resolved",
        )
    )


def _validate_snapshot_declarations(
    document: Mapping[str, Any], *, label: str
) -> None:
    source_snapshot = document.get("source_snapshot")
    if not isinstance(source_snapshot, Mapping):
        raise CliValidationError(f"{label}.source_snapshot must be an object")
    capture = document.get("capture")
    if capture is not None and not isinstance(capture, Mapping):
        raise CliValidationError(f"{label}.capture must be an object")
    declared_root = _declared_source_root(document, label=label)
    declared_path = PurePosixPath(declared_root)
    if (
        not declared_path.is_absolute()
        or ".." in declared_path.parts
        or declared_path.as_posix() != declared_root
        or Path(declared_root) == Path(Path(declared_root).anchor)
        or Path(declared_root) == Path.home()
    ):
        raise CliValidationError(
            f"{label}: source_root must be a normalized, non-broad absolute POSIX path"
        )

    nested_git, working_tree = _historical_git_declarations(document, label=label)
    _external_git_declaration(document, label=label)
    _validate_structured_git_declarations(document, label=label)
    commit_count = nested_git.get("commit_count_observed")
    if commit_count is not None and (
        type(commit_count) is not int or commit_count <= 0
    ):
        raise CliValidationError(
            f"{label}.source_snapshot.git.commit_count_observed must be a "
            "positive integer"
        )
    head = _declared_snapshot_value(
        source_snapshot,
        nested_git,
        top_level_key="head",
        nested_key="head",
        label=f"{label}.source_snapshot.head",
    )
    if not isinstance(head, str) or _GIT_OBJECT_ID_RE.fullmatch(head) is None:
        raise CliValidationError(
            f"{label}.source_snapshot.head must be 40 lowercase hexadecimal digits"
        )
    for index, entry in enumerate(_source_entries(document)):
        entry_label = f"{label}.source[{index}]"
        _declared_source_path(entry, label=entry_label)
        _source_entry_expected_sha(entry, label=entry_label)
        _source_entry_expected_size(entry, label=entry_label)

    status_lines = working_tree.get("status_porcelain_v1_lines")
    if status_lines is not None:
        _require_unique_string_array(
            status_lines,
            label=f"{label}.source_snapshot.working_tree.status_porcelain_v1_lines",
            allow_empty=True,
        )
    tracked_patch = working_tree.get("tracked_patch")
    if tracked_patch is not None:
        if not isinstance(tracked_patch, Mapping):
            raise CliValidationError(
                f"{label}.source_snapshot.working_tree.tracked_patch must be an object"
            )
        changed_paths = tracked_patch.get("changed_paths")
        if not isinstance(changed_paths, list):
            raise CliValidationError(
                f"{label}.source_snapshot.working_tree.tracked_patch.changed_paths "
                "must be an array"
            )
        for index, entry in enumerate(changed_paths):
            entry_label = (
                f"{label}.source_snapshot.working_tree.tracked_patch."
                f"changed_paths[{index}]"
            )
            if not isinstance(entry, Mapping):
                raise CliValidationError(f"{entry_label} must be an object")
            if entry.get("path_kind") is not None:
                raise CliValidationError(
                    f"{entry_label}.path_kind must be omitted for a Git path"
                )
            _declared_source_path(entry, label=entry_label)
            for digest_field in ("head_sha256", "observed_sha256"):
                digest = entry.get(digest_field)
                if (
                    not isinstance(digest, str)
                    or _BARE_SHA256_RE.fullmatch(digest) is None
                ):
                    raise CliValidationError(f"{entry_label}.{digest_field} is invalid")
            for size_field in ("head_bytes", "observed_bytes"):
                size = entry.get(size_field)
                if type(size) is not int or size < 0:
                    raise CliValidationError(
                        f"{entry_label}.{size_field} must be a nonnegative integer"
                    )
    untracked_files = working_tree.get("untracked_files")
    if untracked_files is not None:
        if not isinstance(untracked_files, list):
            raise CliValidationError(
                f"{label}.source_snapshot.working_tree.untracked_files must be an array"
            )
        for index, entry in enumerate(untracked_files):
            entry_label = (
                f"{label}.source_snapshot.working_tree.untracked_files[{index}]"
            )
            if not isinstance(entry, Mapping):
                raise CliValidationError(f"{entry_label} must be an object")
            if entry.get("path_kind") is not None:
                raise CliValidationError(
                    f"{entry_label}.path_kind must be omitted for a working-tree path"
                )
            _declared_source_path(entry, label=entry_label)
            _source_entry_expected_sha(entry, label=entry_label)
            if _source_entry_expected_size(entry, label=entry_label) is None:
                raise CliValidationError(f"{entry_label}.bytes is required")


def _validate_historical_timestamp(
    value: Any, *, precision: str, label: str
) -> None:
    if precision == "unknown":
        if value is not None:
            raise CliValidationError(
                f"{label} must be null when date_precision is unknown"
            )
        return
    timestamp = _require_nonempty_string(value, label=label)
    try:
        if precision == "year":
            if _YEAR_RE.fullmatch(timestamp) is None:
                raise ValueError
            year = int(timestamp)
            if year == 0:
                raise ValueError
        elif precision == "month":
            if _MONTH_RE.fullmatch(timestamp) is None:
                raise ValueError
            datetime.strptime(timestamp, "%Y-%m")
        elif precision == "day":
            if _DAY_RE.fullmatch(timestamp) is None:
                raise ValueError
            date.fromisoformat(timestamp)
        elif precision == "second":
            if _SECOND_RE.fullmatch(timestamp) is None:
                raise ValueError
            parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError
        else:  # Guarded by the precision vocabulary check.
            raise ValueError
    except ValueError as exc:
        raise CliValidationError(
            f"{label} does not match date_precision {precision!r}"
        ) from exc


def _validate_chronology(
    document: Mapping[str, Any],
    *,
    artifacts: list[dict[str, Any]],
    label: str,
) -> tuple[int, set[str]]:
    chronology = document.get("chronology")
    if not isinstance(chronology, list) or not chronology:
        raise CliValidationError(f"{label}.chronology must be a nonempty array")
    known_paths = {
        entry["path"]
        for entry in _source_entries(document)
        if isinstance(entry.get("path"), str)
    }
    artifact_ids = {entry["id"] for entry in artifacts}
    event_ids: set[str] = set()
    external_git = _external_git_declaration(document, label=label)
    external_commits = (
        {entry["commit"] for entry in external_git["commit_history"]}
        if external_git is not None
        else set()
    )
    external_commit_times = (
        {
            entry["commit"]: entry["committed_at"]
            for entry in external_git["commit_history"]
        }
        if external_git is not None
        else {}
    )
    source_snapshot = document["source_snapshot"]
    assert isinstance(source_snapshot, Mapping)
    nested_git, _ = _historical_git_declarations(document, label=label)
    outer_commit_times = {
        entry["commit"]: entry["author_and_commit_time"]
        for entry in nested_git.get("observed_commits", [])
    }
    if "head" in nested_git and "head_commit_time" in nested_git:
        outer_commit_times[nested_git["head"]] = nested_git["head_commit_time"]
    for index, event in enumerate(chronology):
        event_label = f"{label}.chronology[{index}]"
        if not isinstance(event, Mapping):
            raise CliValidationError(f"{event_label} must be an object")
        identifier = _require_nonempty_string(
            event.get("id"), label=f"{event_label}.id"
        )
        if identifier in event_ids:
            raise CliValidationError(f"{label}: duplicate event id {identifier!r}")
        event_artifacts = _require_unique_string_array(
            event.get("artifact_ids"), label=f"{event_label}.artifact_ids"
        )
        unknown_artifacts = sorted(set(event_artifacts).difference(artifact_ids))
        if unknown_artifacts:
            raise CliValidationError(
                f"{event_label}: undeclared artifact id(s): "
                + ", ".join(unknown_artifacts)
            )
        predecessors = _require_unique_string_array(
            event.get("predecessor_event_ids"),
            label=f"{event_label}.predecessor_event_ids",
            allow_empty=True,
        )
        unavailable_predecessors = sorted(set(predecessors).difference(event_ids))
        if unavailable_predecessors:
            raise CliValidationError(
                f"{event_label}: predecessor_event_ids must name only earlier events; "
                "invalid id(s): "
                + ", ".join(unavailable_predecessors)
            )
        event_ids.add(identifier)
        _require_nonempty_string(
            event.get("description"), label=f"{event_label}.description"
        )
        evidence_class = event.get("evidence_class")
        if evidence_class not in _HISTORICAL_EVIDENCE_CLASSES:
            raise CliValidationError(
                f"{event_label}.evidence_class must be exactly 'contemporaneous' "
                "or 'reconstructed'"
            )
        confidence = event.get("ordering_confidence")
        if confidence not in _HISTORICAL_ORDERING_CONFIDENCE:
            raise CliValidationError(
                f"{event_label}.ordering_confidence must be low, medium, or high"
            )
        precision = event.get("date_precision")
        if precision not in _HISTORICAL_DATE_PRECISIONS:
            raise CliValidationError(f"{event_label}.date_precision is invalid")
        occurred_at = event.get("occurred_at")
        assert isinstance(precision, str)
        _validate_historical_timestamp(
            occurred_at, precision=precision, label=f"{event_label}.occurred_at"
        )
        evidence_paths = _require_unique_string_array(
            event.get("evidence_paths"), label=f"{event_label}.evidence_paths"
        )
        for evidence_path in evidence_paths:
            if evidence_path == ".git":
                if "git_commit" not in event:
                    raise CliValidationError(
                        f"{event_label}: .git evidence requires git_commit"
                    )
            elif evidence_path not in known_paths:
                raise CliValidationError(
                    f"{event_label}: evidence path {evidence_path!r} has no "
                    "hash-addressed source declaration"
                )
        commit = event.get("git_commit")
        if commit is not None:
            if not isinstance(commit, str) or _GIT_OBJECT_ID_RE.fullmatch(commit) is None:
                raise CliValidationError(f"{event_label}.git_commit is invalid")
            if ".git" not in evidence_paths:
                raise CliValidationError(
                    f"{event_label}: git_commit requires .git in evidence_paths"
                )
            if precision != "second" or outer_commit_times.get(commit) != occurred_at:
                raise CliValidationError(
                    f"{event_label}: git_commit must have a second-precision timestamp "
                    "matching declared Git metadata"
                )
        external_commit = event.get("external_git_commit")
        if external_commit is not None:
            if (
                not isinstance(external_commit, str)
                or _GIT_OBJECT_ID_RE.fullmatch(external_commit) is None
            ):
                raise CliValidationError(f"{event_label}.external_git_commit is invalid")
            if external_commit not in external_commits:
                raise CliValidationError(
                    f"{event_label}.external_git_commit is absent from the declared "
                    "external history"
                )
            if (
                precision != "second"
                or external_commit_times.get(external_commit) != occurred_at
            ):
                raise CliValidationError(
                    f"{event_label}: external_git_commit must have a second-precision "
                    "timestamp matching declared external Git metadata"
                )
    return len(chronology), event_ids


def _validate_trust_path(
    document: Mapping[str, Any],
    *,
    artifact_ids: set[str],
    failed_artifact_ids: set[str],
    decisive_artifact_ids: set[str],
    label: str,
) -> None:
    trust_path = document.get("trust_path")
    if not isinstance(trust_path, Mapping):
        raise CliValidationError(f"{label}.trust_path must be an object")
    if "complete" in trust_path or "frozen" in trust_path:
        raise CliValidationError(
            f"{label}.trust_path cannot independently claim completion or freezing"
        )
    if trust_path.get("status") not in _HISTORICAL_TRUST_STATUSES:
        raise CliValidationError(
            f"{label}.trust_path.status is not an allowed provisional v0 trust status"
        )
    if trust_path.get("status") != "reconstructed_not_replayed":
        rechecks = document.get("phase0_rechecks")
        if not isinstance(rechecks, (Mapping, list)) or not rechecks:
            raise CliValidationError(
                f"{label}.phase0_rechecks must be nonempty for the declared partial-"
                "replay trust status"
            )
    _require_unique_string_array(
        trust_path.get("boundaries"), label=f"{label}.trust_path.boundaries"
    )
    steps = trust_path.get("steps")
    if not isinstance(steps, list) or not steps:
        raise CliValidationError(f"{label}.trust_path.steps must be a nonempty array")
    referenced: set[str] = set()
    for index, step in enumerate(steps):
        step_label = f"{label}.trust_path.steps[{index}]"
        if not isinstance(step, Mapping):
            raise CliValidationError(f"{step_label} must be an object")
        _require_nonempty_string(step.get("claim"), label=f"{step_label}.claim")
        step_artifacts = _require_unique_string_array(
            step.get("artifact_ids"), label=f"{step_label}.artifact_ids"
        )
        unknown = sorted(set(step_artifacts).difference(artifact_ids))
        if unknown:
            raise CliValidationError(
                f"{step_label}: undeclared artifact id(s): " + ", ".join(unknown)
            )
        failed = sorted(set(step_artifacts).intersection(failed_artifact_ids))
        if failed:
            raise CliValidationError(
                f"{step_label}: failed or inconclusive artifacts cannot support the "
                "final trust path: "
                + ", ".join(failed)
            )
        referenced.update(step_artifacts)
    if not referenced.intersection(decisive_artifact_ids):
        raise CliValidationError(
            f"{label}.trust_path must reference at least one decisive artifact"
        )


def _validate_trace_document(
    document: Mapping[str, Any], *, label: str
) -> tuple[list[dict[str, Any]], int]:
    if document.get("schema_status") != "provisional":
        raise CliValidationError(
            f"{label}.schema_status must equal 'provisional' for v0"
        )
    phase0_status = document.get("phase0_status")
    if not isinstance(phase0_status, Mapping):
        raise CliValidationError(f"{label}.phase0_status must be an object")
    if set(phase0_status) != {"complete", "reason", "status"}:
        raise CliValidationError(
            f"{label}.phase0_status must contain exactly complete, reason, and status"
        )
    if phase0_status.get("complete") is not False or phase0_status.get("status") != "open":
        raise CliValidationError(
            f"{label}: provisional Phase 0 trace must remain complete=false and status=open"
        )
    _require_nonempty_string(
        phase0_status.get("reason"), label=f"{label}.phase0_status.reason"
    )
    _require_unique_string_array(document.get("known_gaps"), label=f"{label}.known_gaps")
    _validate_snapshot_declarations(document, label=label)
    artifacts = _artifact_declarations(document, label=label)
    _validate_external_git_artifact_binding(
        document, artifacts=artifacts, label=label
    )
    artifact_ids = {entry["id"] for entry in artifacts}
    inventory = document["artifact_inventory"]
    assert isinstance(inventory, Mapping)
    failed_ids = {entry["id"] for entry in inventory["failed_or_inconclusive"]}
    decisive_ids = {entry["id"] for entry in inventory["decisive"]}
    event_count, _ = _validate_chronology(
        document, artifacts=artifacts, label=label
    )
    _validate_trust_path(
        document,
        artifact_ids=artifact_ids,
        failed_artifact_ids=failed_ids,
        decisive_artifact_ids=decisive_ids,
        label=label,
    )
    _validate_trace_discovery_inventories(document, label=label)
    for field in (
        "known_later_refinements",
        "planted_false_refinements",
        "leakage_free_snapshots",
    ):
        block = document[field]
        assert isinstance(block, Mapping)
        if block.get("status") != "unresolved":
            raise CliValidationError(
                f"{label}.{field}.status must remain unresolved in the "
                "provisional v0 trace"
            )
    return artifacts, event_count


def _validate_provisional_scope_rules(value: Any, *, label: str) -> None:
    if not isinstance(value, list) or not value:
        raise CliValidationError(f"{label} must be a nonempty array")
    seen: set[tuple[str, str, str]] = set()
    for index, rule in enumerate(value):
        rule_label = f"{label}[{index}]"
        if not isinstance(rule, Mapping):
            raise CliValidationError(f"{rule_label} must be an object")
        selector_keys = {key for key in ("path", "path_glob") if key in rule}
        if len(selector_keys) != 1 or set(rule) != {"source_root", *selector_keys}:
            raise CliValidationError(
                f"{rule_label} must contain exactly source_root and one of path/path_glob"
            )
        source_root = _require_nonempty_string(
            rule.get("source_root"), label=f"{rule_label}.source_root"
        )
        root_path = PurePosixPath(source_root)
        if (
            not root_path.is_absolute()
            or ".." in root_path.parts
            or root_path.as_posix() != source_root
        ):
            raise CliValidationError(
                f"{rule_label}.source_root must be a normalized absolute POSIX path"
            )
        selector_key = next(iter(selector_keys))
        selector = _require_nonempty_string(
            rule.get(selector_key), label=f"{rule_label}.{selector_key}"
        )
        selector_path = PurePosixPath(selector)
        if (
            "\x00" in selector
            or "\\" in selector
            or selector_path.is_absolute()
            or ".." in selector_path.parts
            or not selector_path.parts
            or selector_path.as_posix() != selector
        ):
            raise CliValidationError(
                f"{rule_label}.{selector_key} must be a normalized relative POSIX "
                "path or glob"
            )
        identity = (source_root, selector_key, selector)
        if identity in seen:
            raise CliValidationError(f"{label} contains a duplicate scope rule")
        seen.add(identity)


def _validate_withholding_document(
    document: Mapping[str, Any], *, path: Path, label: str
) -> list[dict[str, Any]]:
    if document.get("schema_status") != "provisional":
        raise CliValidationError(
            f"{label}.schema_status must equal 'provisional' for v0"
        )
    draft_status = document.get("draft_status")
    if not isinstance(draft_status, Mapping):
        raise CliValidationError(f"{label}.draft_status must be an object")
    if set(draft_status) != {"complete", "frozen", "status"}:
        raise CliValidationError(
            f"{label}.draft_status must contain exactly complete, frozen, and status"
        )
    if (
        draft_status.get("complete") is not False
        or draft_status.get("frozen") is not False
        or draft_status.get("status") != "draft_not_frozen"
    ):
        raise CliValidationError(
            f"{label}: provisional withholding manifest must remain complete=false, "
            "frozen=false, and status=draft_not_frozen"
        )
    if not path.name.endswith(".draft.json"):
        raise CliValidationError(
            f"{label}: provisional withholding manifest filename must end in .draft.json"
        )
    _validate_snapshot_declarations(document, label=label)
    trace_reference = _require_nonempty_string(
        document.get("trace_reference"), label=f"{label}.trace_reference"
    )
    reference_path = PurePosixPath(trace_reference)
    if (
        reference_path.is_absolute()
        or ".." in reference_path.parts
        or not reference_path.parts
        or reference_path.as_posix() != trace_reference
    ):
        raise CliValidationError(f"{label}.trace_reference must be a safe relative path")
    _require_nonempty_string(document.get("policy_intent"), label=f"{label}.policy_intent")
    _require_unique_string_array(document.get("known_gaps"), label=f"{label}.known_gaps")
    checklist = _require_unique_string_array(
        document.get("freeze_checklist"), label=f"{label}.freeze_checklist"
    )
    if not checklist:
        raise CliValidationError(
            f"{label}: a provisional draft must retain unresolved freeze checklist items"
        )
    _validate_manifest_replay_contract(document, label=label)
    for field in (
        "parameter_sets",
        "allowed_knowledge_snapshots",
        "budgets",
        "success_thresholds",
    ):
        block = document[field]
        assert isinstance(block, Mapping)
        if block.get("status") != "unresolved":
            raise CliValidationError(
                f"{label}.{field}.status must remain unresolved in the "
                "provisional v0 manifest"
            )
    candidate_sets = document.get("candidate_sets")
    if not isinstance(candidate_sets, list) or not candidate_sets:
        raise CliValidationError(f"{label}.candidate_sets must be a nonempty array")
    set_ids: set[str] = set()
    for index, candidate in enumerate(candidate_sets):
        candidate_label = f"{label}.candidate_sets[{index}]"
        if not isinstance(candidate, Mapping):
            raise CliValidationError(f"{candidate_label} must be an object")
        identifier = _require_nonempty_string(
            candidate.get("id"), label=f"{candidate_label}.id"
        )
        if identifier in set_ids:
            raise CliValidationError(f"{label}: duplicate candidate set id {identifier!r}")
        set_ids.add(identifier)
        proposed_action = candidate.get("proposed_action")
        if proposed_action not in _HISTORICAL_PROPOSED_ACTIONS:
            raise CliValidationError(
                f"{candidate_label}.proposed_action is not an allowed provisional action"
            )
        _require_nonempty_string(
            candidate.get("rationale"), label=f"{candidate_label}.rationale"
        )
        if "provisional_scope_rules" in candidate:
            _validate_provisional_scope_rules(
                candidate["provisional_scope_rules"],
                label=f"{candidate_label}.provisional_scope_rules",
            )
        artifacts = candidate.get("artifacts")
        if not isinstance(artifacts, list) or not artifacts:
            raise CliValidationError(
                f"{candidate_label}.artifacts must be a nonempty array"
            )
    return _artifact_declarations(document, label=label)


def _validate_historical_document(
    document: Mapping[str, Any], *, path: Path, recheck_sources: bool
) -> dict[str, int]:
    label = str(path)
    reserved = sorted(set(document).intersection(_RESERVED_HISTORICAL_TOP_LEVEL_KEYS))
    if reserved:
        raise CliValidationError(
            f"{label}: reserved top-level status key(s) are forbidden outside "
            "canonical status blocks: "
            + ", ".join(reserved)
        )
    schema_version = document.get("schema_version")
    if type(schema_version) is not int or schema_version != SCHEMA_VERSION:
        raise CliValidationError(f"{label}.schema_version must be integer 1")
    schema = document.get("schema")
    if schema not in _HISTORICAL_SCHEMAS:
        raise CliValidationError(
            f"{label}.schema must identify an exact supported historical v0 schema"
        )
    _validate_explicit_sha_fields(document, path=label)
    if schema == _HISTORICAL_TRACE_SCHEMA:
        artifacts, event_count = _validate_trace_document(document, label=label)
    else:
        artifacts = _validate_withholding_document(document, path=path, label=label)
        event_count = 0

    artifact_ids: set[str] = set()
    artifact_paths: set[str] = set()
    for index, artifact in enumerate(artifacts):
        identifier = artifact.get("id")
        assert isinstance(identifier, str)
        if identifier in artifact_ids:
            raise CliValidationError(f"{label}: duplicate artifact id {identifier!r}")
        artifact_ids.add(identifier)
        declaration = artifact.get("path")
        assert isinstance(declaration, str)
        if declaration in artifact_paths:
            raise CliValidationError(f"{label}: duplicate artifact path {declaration!r}")
        artifact_paths.add(declaration)

    references = list(_artifact_references(document))
    missing = sorted(set(references).difference(artifact_ids))
    if missing:
        raise CliValidationError(
            f"{label}: referenced artifact id(s) are undeclared: " + ", ".join(missing)
        )
    source_count = 0
    source_bytes = 0
    git_check_count = 0
    if recheck_sources:
        source_count, source_bytes = _recheck_document_sources(document, label=label)
        git_check_count = _recheck_git_snapshot(document, label=label)
    return {
        "artifact_count": len(artifacts),
        "event_count": event_count,
        "git_check_count": git_check_count,
        "reference_count": len(references),
        "reported_unmaterialized_aggregate_count": (
            _reported_unmaterialized_aggregate_count(document, label=label)
        ),
        "source_byte_count": source_bytes,
        "source_count": source_count,
    }


def _snapshot_identity(document: Mapping[str, Any], *, label: str) -> dict[str, Any]:
    source_snapshot = document["source_snapshot"]
    assert isinstance(source_snapshot, Mapping)
    nested_git, working_tree = _historical_git_declarations(document, label=label)
    tracked_patch = working_tree.get("tracked_patch", {})
    if not isinstance(tracked_patch, Mapping):
        raise CliValidationError(
            f"{label}.source_snapshot.working_tree.tracked_patch must be an object"
        )
    return {
        "head": _declared_snapshot_value(
            source_snapshot,
            nested_git,
            top_level_key="head",
            nested_key="head",
            label=f"{label}.source_snapshot.head",
        ),
        "source_root": _declared_source_root(document, label=label),
        "status_porcelain_v1_sha256": _declared_snapshot_value(
            source_snapshot,
            working_tree,
            top_level_key="status_porcelain_v1_sha256",
            nested_key="status_porcelain_v1_sha256",
            label=f"{label}.source_snapshot.status_porcelain_v1_sha256",
        ),
        "tracked_patch_sha256": _declared_snapshot_value(
            source_snapshot,
            tracked_patch,
            top_level_key="tracked_patch_sha256",
            nested_key="sha256",
            label=f"{label}.source_snapshot.tracked_patch_sha256",
        ),
    }


def _validate_withholding_closure_bindings(
    trace: Mapping[str, Any],
    manifest: Mapping[str, Any],
    *,
    trace_label: str,
    manifest_label: str,
) -> None:
    closures = manifest.get("withholding_closures")
    if closures is None:
        return
    if not isinstance(closures, list) or not closures:
        raise CliValidationError(
            f"{manifest_label}.withholding_closures must be a nonempty array"
        )
    if any(not isinstance(entry, Mapping) for entry in closures):
        raise CliValidationError(
            f"{manifest_label}.withholding_closures must contain objects"
        )
    outer_closures = [entry for entry in closures if "git_commit" in entry]
    external_closures = [entry for entry in closures if "external_git_commit" in entry]

    source_snapshot = trace["source_snapshot"]
    assert isinstance(source_snapshot, Mapping)
    nested_git, _ = _historical_git_declarations(trace, label=trace_label)
    tracked_inventory = source_snapshot.get("tracked_head_inventory")
    if tracked_inventory is not None:
        if len(outer_closures) != 1:
            raise CliValidationError(
                f"{manifest_label}.withholding_closures must contain exactly one "
                "outer Git closure"
            )
        assert isinstance(tracked_inventory, Mapping)
        expected = {
            "bytes": tracked_inventory["bytes"],
            "content_manifest_sha256": tracked_inventory[
                "content_manifest_sha256"
            ],
            "file_count": tracked_inventory["file_count"],
            "git_commit": nested_git["head"],
        }
        for field, value in expected.items():
            if outer_closures[0].get(field) != value:
                raise CliValidationError(
                    f"{manifest_label}.withholding_closures outer {field} mismatch"
                )

    external = _external_git_declaration(trace, label=trace_label)
    if external is not None:
        if len(external_closures) != 1:
            raise CliValidationError(
                f"{manifest_label}.withholding_closures must contain exactly one "
                "external Git closure"
            )
        expected = {
            "bytes": external["tracked_bytes"],
            "content_manifest_sha256": external["content_manifest_sha256"],
            "external_git_commit": external["head"],
            "file_count": external["tracked_file_count"],
        }
        for field, value in expected.items():
            if external_closures[0].get(field) != value:
                raise CliValidationError(
                    f"{manifest_label}.withholding_closures external {field} mismatch"
                )


def _validate_historical_collection(
    documents: list[tuple[Path, Mapping[str, Any]]],
    *,
    root: Path,
    allow_fragments: bool,
) -> None:
    by_path = {path.resolve(): document for path, document in documents}
    by_benchmark: dict[str, dict[str, list[tuple[Path, Mapping[str, Any]]]]] = {}
    for path, document in documents:
        benchmark_id = document["benchmark_id"]
        assert isinstance(benchmark_id, str)
        schema = document["schema"]
        assert isinstance(schema, str)
        by_benchmark.setdefault(benchmark_id, {}).setdefault(schema, []).append(
            (path, document)
        )

    for benchmark_id, schemas in by_benchmark.items():
        traces = schemas.get(_HISTORICAL_TRACE_SCHEMA, [])
        manifests = schemas.get(_HISTORICAL_WITHHOLDING_SCHEMA, [])
        if len(traces) > 1:
            raise CliValidationError(
                f"benchmark {benchmark_id!r} has multiple historical trace documents"
            )
        if len(manifests) > 1:
            raise CliValidationError(
                f"benchmark {benchmark_id!r} has multiple withholding manifests"
            )
        if not allow_fragments and (len(traces) != 1 or len(manifests) != 1):
            raise CliValidationError(
                f"benchmark {benchmark_id!r} must have exactly one trace and one "
                "withholding manifest; use --allow-fragments only for focused "
                "structural checks"
            )
        for manifest_path, manifest in manifests:
            reference = manifest["trace_reference"]
            assert isinstance(reference, str)
            referenced_path = (manifest_path.parent / reference).resolve(strict=False)
            try:
                referenced_path.relative_to(root)
            except ValueError as exc:
                raise CliValidationError(
                    f"{manifest_path}.trace_reference escapes the historical root"
                ) from exc
            trace = by_path.get(referenced_path)
            if trace is None:
                raise CliValidationError(
                    f"{manifest_path}.trace_reference does not name a checked document"
                )
            if trace.get("schema") != _HISTORICAL_TRACE_SCHEMA:
                raise CliValidationError(
                    f"{manifest_path}.trace_reference must name a historical trace"
                )
            if trace.get("benchmark_id") != benchmark_id:
                raise CliValidationError(
                    f"{manifest_path}.trace_reference benchmark_id mismatch"
                )
            if traces and traces[0][1] is not trace:
                raise CliValidationError(
                    f"{manifest_path}.trace_reference is inconsistent with benchmark identity"
                )

            trace_artifacts = {
                entry["id"]: entry
                for entry in _artifact_declarations(trace, label=str(referenced_path))
            }
            manifest_artifacts = _artifact_declarations(
                manifest, label=str(manifest_path)
            )
            manifest_artifact_ids = {entry["id"] for entry in manifest_artifacts}
            for entry in manifest_artifacts:
                trace_entry = trace_artifacts.get(entry["id"])
                if trace_entry is None:
                    raise CliValidationError(
                        f"{manifest_path}: withholding artifact {entry['id']!r} is "
                        "absent from the referenced trace"
                    )
                for field in ("path", "path_kind", "sha256"):
                    if entry.get(field) != trace_entry.get(field):
                        raise CliValidationError(
                            f"{manifest_path}: withholding artifact {entry['id']!r} "
                            f"does not match trace field {field}"
                        )

            trace_inventory = trace["artifact_inventory"]
            assert isinstance(trace_inventory, Mapping)
            decisive_ids = {
                entry["id"] for entry in trace_inventory["decisive"]
            }
            known_later = trace["known_later_refinements"]
            assert isinstance(known_later, Mapping)
            known_later_ids = {
                artifact_id
                for item in known_later["items"]
                for artifact_id in item["artifact_ids"]
            }
            uncovered = sorted(
                (decisive_ids | known_later_ids).difference(manifest_artifact_ids)
            )
            if uncovered:
                raise CliValidationError(
                    f"{manifest_path}: decisive or known-later artifact id(s) "
                    "lack an explicit candidate-set entry: "
                    + ", ".join(uncovered)
                )

            trace_identity = _snapshot_identity(trace, label=str(referenced_path))
            manifest_identity = _snapshot_identity(manifest, label=str(manifest_path))
            for field, manifest_value in manifest_identity.items():
                trace_value = trace_identity.get(field)
                if manifest_value is not None and manifest_value != trace_value:
                    raise CliValidationError(
                        f"{manifest_path}: source snapshot {field} does not match "
                        "the referenced trace"
                    )
            _validate_withholding_closure_bindings(
                trace,
                manifest,
                trace_label=str(referenced_path),
                manifest_label=str(manifest_path),
            )


def _command_historical_check(args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    root = Path(args.path)
    try:
        resolved = root.resolve(strict=True)
    except OSError as exc:
        raise CliValidationError("historical benchmark path does not exist") from exc
    if not resolved.is_dir():
        raise CliValidationError("historical benchmark path is not a directory")
    files = sorted(resolved.rglob("*.json"), key=lambda item: item.relative_to(resolved).as_posix())
    if not files:
        raise CliValidationError("historical benchmark path has no JSON documents")
    for path in files:
        if path.is_symlink():
            raise CliValidationError(f"historical document must not be a symbolic link: {path}")
        try:
            checked_path = path.resolve(strict=True)
            checked_path.relative_to(resolved)
        except (OSError, ValueError) as exc:
            raise CliValidationError(
                f"historical document escapes the selected path: {path}"
            ) from exc
        if not checked_path.is_file():
            raise CliValidationError(f"historical document is not a regular file: {path}")

    totals = {
        "artifact_count": 0,
        "event_count": 0,
        "git_check_count": 0,
        "reference_count": 0,
        "reported_unmaterialized_aggregate_count": 0,
        "source_byte_count": 0,
        "source_count": 0,
    }
    benchmark_ids: set[str] = set()
    relative_files: list[str] = []
    documents: list[tuple[Path, Mapping[str, Any]]] = []
    for path in files:
        document = _strict_json_object(path)
        benchmark_id = document.get("benchmark_id")
        if not isinstance(benchmark_id, str) or not benchmark_id:
            raise CliValidationError(f"{path}.benchmark_id must be a nonempty string")
        benchmark_ids.add(benchmark_id)
        documents.append((path, document))
        counts = _validate_historical_document(
            document, path=path, recheck_sources=args.recheck_sources
        )
        for key, count in counts.items():
            totals[key] += count
        relative_files.append(path.relative_to(resolved).as_posix())
    _validate_historical_collection(
        documents, root=resolved, allow_fragments=bool(args.allow_fragments)
    )

    return (
        {
            **totals,
            "allow_fragments": bool(args.allow_fragments),
            "benchmark_count": len(benchmark_ids),
            "benchmarks": sorted(benchmark_ids),
            "command": "historical.check",
            "document_count": len(files),
            "files": relative_files,
            "path": str(resolved),
            "phase0_complete": False,
            "rechecked_sources": bool(args.recheck_sources),
            "rechecked_unmaterialized_aggregates": False,
            "schema_version": SCHEMA_VERSION,
            "unmaterialized_aggregate_status": "reported_provisional_not_rechecked",
            "validation_scope": "provisional_historical_drafts",
            "withholding_manifests_frozen": False,
        },
        EXIT_SUCCESS,
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="proofgraph", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)

    version = commands.add_parser("version", help="print the ProofGraph version")
    version.set_defaults(handler=_command_version)

    problem = commands.add_parser("problem", help="inspect problem packages")
    problem_commands = problem.add_subparsers(dest="problem_command", required=True)
    problem_check = problem_commands.add_parser("check", help="strictly check a package")
    problem_check.add_argument("package", metavar="PACKAGE")
    problem_check.add_argument("--approval", metavar="FILE")
    problem_check.set_defaults(handler=_command_problem_check)
    problem_build_campaign = problem_commands.add_parser(
        "build-campaign",
        help="publish a locked campaign package without approving it",
    )
    problem_build_campaign.add_argument("source", metavar="SOURCE_PACKAGE")
    problem_build_campaign.add_argument("destination", metavar="DESTINATION")
    problem_build_campaign.add_argument("--profile", metavar="FILE", required=True)
    problem_build_campaign.add_argument(
        "--configuration", metavar="FILE", required=True
    )
    problem_build_campaign.set_defaults(handler=_command_problem_build_campaign)
    problem_campaign_check = problem_commands.add_parser(
        "campaign-check",
        help="reverify campaign package gates without issuing approval",
    )
    problem_campaign_check.add_argument("package", metavar="PACKAGE")
    problem_campaign_check.add_argument("--profile", metavar="FILE", required=True)
    problem_campaign_check.add_argument("--approval", metavar="FILE")
    problem_campaign_check.add_argument("--preflight", metavar="FILE")
    problem_campaign_check.add_argument("--activation", metavar="FILE")
    problem_campaign_check.set_defaults(handler=_command_problem_campaign_check)

    workspace = commands.add_parser("workspace", help="manage explicit workspaces")
    workspace_commands = workspace.add_subparsers(
        dest="workspace_command", required=True
    )
    workspace_init = workspace_commands.add_parser("init", help="initialize a workspace")
    workspace_init.add_argument("path", metavar="PATH")
    workspace_init.set_defaults(handler=_command_workspace_init)
    workspace_audit = workspace_commands.add_parser("audit", help="audit a workspace")
    workspace_audit.add_argument("path", metavar="PATH")
    workspace_audit.set_defaults(handler=_command_workspace_audit)
    workspace_snapshot = workspace_commands.add_parser(
        "snapshot", help="export a deterministic campaign observation"
    )
    workspace_snapshot.add_argument("path", metavar="PATH")
    workspace_snapshot.add_argument(
        "--campaign", metavar="SHA256", help="select the sole expected campaign"
    )
    workspace_snapshot.set_defaults(handler=_command_workspace_snapshot)
    workspace_events = workspace_commands.add_parser(
        "events", help="read durable campaign changes after a cursor"
    )
    workspace_events.add_argument("path", metavar="PATH")
    workspace_events.add_argument("--after", metavar="CURSOR", type=int, default=0)
    workspace_events.add_argument("--limit", metavar="COUNT", type=int)
    workspace_events.add_argument(
        "--campaign", metavar="SHA256", help="select the sole expected campaign"
    )
    workspace_events.set_defaults(handler=_command_workspace_events)
    workspace_get = workspace_commands.add_parser(
        "get", help="resolve one immutable ledger record"
    )
    workspace_get.add_argument("path", metavar="PATH")
    workspace_get.add_argument("record_id", metavar="RECORD_ID")
    workspace_get.set_defaults(handler=_command_workspace_get)
    workspace_dossier = workspace_commands.add_parser(
        "dossier", help="resolve one typed campaign dossier"
    )
    workspace_dossier.add_argument("path", metavar="PATH")
    workspace_dossier.add_argument("dossier_digest", metavar="DOSSIER_DIGEST")
    workspace_dossier.add_argument(
        "--campaign", metavar="SHA256", help="select the sole expected campaign"
    )
    workspace_dossier.set_defaults(handler=_command_workspace_dossier)

    sandbox = commands.add_parser("sandbox", help="inspect sandbox support")
    sandbox_commands = sandbox.add_subparsers(dest="sandbox_command", required=True)
    sandbox_check = sandbox_commands.add_parser("check", help="check local isolation")
    sandbox_check.set_defaults(handler=_command_sandbox_check)

    historical = commands.add_parser("historical", help="inspect historical traces")
    historical_commands = historical.add_subparsers(
        dest="historical_command", required=True
    )
    historical_check = historical_commands.add_parser(
        "check", help="strictly check historical benchmark JSON"
    )
    historical_check.add_argument("path", metavar="PATH", nargs="?", default="benchmarks/historical")
    historical_check.add_argument("--recheck-sources", action="store_true")
    historical_check.add_argument(
        "--allow-fragments",
        action="store_true",
        help="allow trace-only inputs for focused structural checks",
    )
    historical_check.set_defaults(handler=_command_historical_check)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run the CLI and return a stable process exit code."""

    parser = _parser()
    args = parser.parse_args(argv)
    try:
        result, exit_code = args.handler(args)
        _emit(result)
        return int(exit_code)
    except CliEnvironmentError as exc:
        print(f"proofgraph: environment limitation: {exc}", file=sys.stderr)
        return EXIT_ENVIRONMENT
    except (CliValidationError, ProofGraphError) as exc:
        print(f"proofgraph: validation failed: {exc}", file=sys.stderr)
        return EXIT_VALIDATION
    except (OSError, sqlite3.Error) as exc:
        print(f"proofgraph: environment limitation: {exc}", file=sys.stderr)
        return EXIT_ENVIRONMENT


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "EXIT_ENVIRONMENT",
    "EXIT_SUCCESS",
    "EXIT_USAGE",
    "EXIT_VALIDATION",
    "WORKSPACE_LAYOUT_VERSION",
    "main",
]
