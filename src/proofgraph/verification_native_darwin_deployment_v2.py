"""Strict authority-inert deployment records for a native Darwin verifier.

This module is deliberately generation-separated from the existing V2
deployment union and V4 reviewed-deployment wire format.  The records below
retain exact identity and external-review evidence without treating
construction, parsing, qualification, or review as approval.  Authority
integration, where enabled, still requires a separately issued approval and
authenticated authority state.

The baseline represented here is intentionally honest about the current
Darwin executor.  It uses the private ``sandbox-exec``/SBPL interface, accepts
only runs whose parent-observed peak resident footprint remains in budget, and
does not claim aggregate kernel memory enforcement, denial of all socket
capability, or denial of same-process re-execution.  Consequently this schema
accepts only the portable baseline assurance tier and cannot encode a
high-assurance Darwin deployment.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
from typing import Any, ClassVar, Final, TypeVar

from ._verification_filesystem_safety_v2 import (
    require_no_extended_darwin_acl_v2,
)
from ._verification_mode_gated_publication_v2 import (
    ModeGatedPublicationV2Error,
    publish_mode_gated_file_v2,
)
from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    freeze_json,
    sha256_digest,
    validate_digest,
)
from .errors import IntegrityError
from .executor_darwin_v2 import (
    NativeDarwinCriticalFileV2,
    NativeDarwinExecutableBindingV2,
    NativeDarwinExecutorV2Arm64,
    NativeDarwinExecutorV2Policy,
    NativeDarwinExecutorV2X86_64,
)
from .models import (
    AcceptancePolicy,
    StrictModel,
    ValidatorRegistry,
)
from .verification_reproducer_binding_v2 import (
    ReproducerExecutableBindingV2,
    require_reproducer_executable_bindings_v2,
)
from .verification_authority import (
    BASELINE_VERIFIER_CAPABILITIES,
    VerifierAssuranceTier,
    VerifierOperatingSystem,
    VerifierProfileV2,
)
from .verification_native_darwin_environment_v2 import (
    NATIVE_DARWIN_COORDINATOR_EXECUTABLE_ROLE_V2,
    NATIVE_DARWIN_COORDINATOR_RUNTIME_ROLE_PREFIX_V2,
    NativeDarwinVerificationEnvironmentManifestV2,
    NativeDarwinVerificationEnvironmentV2Error,
    capture_native_darwin_coordinator_executable_v2,
    capture_native_darwin_verification_environment_v2,
    require_current_native_darwin_verification_environment_v2,
)
from .verification_native_darwin_qualification_v2 import (
    NativeDarwinQualificationReportV2,
)
from .verification_qualification_archive_v2 import (
    NATIVE_DARWIN_QUALIFICATION_BUNDLE_KIND_V2,
    QualificationBundleArchiveV2,
    import_native_darwin_qualification_bundle_archive_v2,
)


NATIVE_DARWIN_EXECUTOR_DEPLOYMENT_CONFIGURATION_V2_RECORD_TYPE: Final = (
    "proofgraph.native-darwin-executor-deployment-configuration/2"
)
NATIVE_DARWIN_VERIFIER_CANDIDATE_V2_RECORD_TYPE: Final = (
    "proofgraph.native-darwin-verifier-candidate/3"
)
NATIVE_DARWIN_RUNTIME_CLOSURE_REVIEW_V2_RECORD_TYPE: Final = (
    "proofgraph.native-darwin-runtime-closure-review/3"
)
REVIEWED_NATIVE_DARWIN_VERIFIER_DEPLOYMENT_V2_RECORD_TYPE: Final = (
    "proofgraph.reviewed-native-darwin-verifier-deployment/3"
)
NATIVE_DARWIN_EXECUTOR_INTERFACE_V2: Final = "core.darwin-executor/2"
NATIVE_DARWIN_SEATBELT_INTERFACE_V2: Final = "sandbox-exec/private-sbpl"
NATIVE_DARWIN_MEMORY_SEMANTICS_V2: Final = (
    "parent-monitored-and-wait4-final-peak-rss-acceptance-ceiling/1"
)
NATIVE_DARWIN_DESCRIPTOR_CLOSURE_V2: Final = (
    "darwin-closerange-fifo-sentinel-target-scan/1"
)
NATIVE_DARWIN_EXECUTOR_POLICY_V1: Final = (
    "proofgraph.native-darwin-executor-v2-policy/1"
)
NATIVE_DARWIN_FIXED_DEVICE_PATHS_V2: Final = (
    "/dev/null",
    "/dev/urandom",
    "/dev/zero",
)
NATIVE_DARWIN_FIXED_ENVIRONMENT_KEYS_V2: Final = (
    "HOME",
    "LANG",
    "LC_ALL",
    "PATH",
    "PROOFGRAPH_OUTPUT_DIR",
    "PROOFGRAPH_RUN_NONCE",
    "PYTHONHASHSEED",
    "TMPDIR",
    "TZ",
)
NATIVE_DARWIN_QUALIFICATION_ARCHIVE_KIND_V2: Final = "darwin-native-v2"
NATIVE_DARWIN_DEPLOYMENT_AUTHORITY_EFFECT: Final = "none"
MAX_NATIVE_DARWIN_DEPLOYMENT_RECORD_BYTES: Final = 8 * 1024 * 1024
MAX_NATIVE_DARWIN_EXTERNAL_EVIDENCE_ARTIFACT_V2_BYTES: Final = 64 * 1024 * 1024
MAX_NATIVE_DARWIN_EXTERNAL_EVIDENCE_TOTAL_V2_BYTES: Final = 256 * 1024 * 1024
MAX_NATIVE_DARWIN_RUNTIME_CLOSURE_EVIDENCE_ARTIFACTS_V2: Final = 64
NATIVE_DARWIN_RUNTIME_CLOSURE_V2_PROFILE: Final = (
    "proofgraph.native-darwin-runtime-closure/2"
)

_IDENTITY_TOKEN_RE = re.compile(
    r"\A[a-z0-9][a-z0-9._+-]{0,127}(?:/[1-9][0-9]*)?\Z"
)
_EXECUTABLE_ALIAS_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z")
_ENVIRONMENT_KEY_RE = re.compile(r"\A[A-Z_][A-Z0-9_]{0,63}\Z")
_TIMESTAMP_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?Z\Z"
)
_MAX_TEXT_BYTES: Final = 4096
_MAX_JSON_DEPTH: Final = 64
_MAX_JSON_ITEMS: Final = 250_000
_MAX_EXECUTOR_CONFIGURATION_BYTES: Final = 256 * 1024
_DEPLOYMENT_RECORD_READ_CHUNK_BYTES: Final = 1024 * 1024

_EXECUTOR_POLICY_FIELDS: Final = frozenset(
    {
        "max_stdout_bytes",
        "max_stderr_bytes",
        "max_output_file_bytes",
        "max_aggregate_output_bytes",
        "max_output_entries",
        "max_output_depth",
        "max_timeout_seconds",
        "min_memory_bytes",
        "max_memory_bytes",
        "open_files",
        "max_input_paths",
        "max_read_tree_entries",
        "max_read_tree_depth",
        "max_read_tree_path_bytes",
        "max_command_parts",
        "max_command_bytes",
        "max_environment_keys",
        "max_environment_bytes",
        "max_path_bytes",
        "memory_poll_interval_milliseconds",
        "kill_grace_milliseconds",
    }
)


class NativeDarwinDeploymentV2Error(IntegrityError):
    """A native Darwin deployment record is malformed, excessive, or misbound."""


class NativeDarwinDeploymentReviewConclusionV2(str, Enum):
    """Closed conclusion available to the baseline-only Darwin review record."""

    COMPLETE_FOR_BASELINE = "complete-for-baseline"


class NativeDarwinRuntimeClosureBasisV2(str, Enum):
    """Closed declarative bases accepted for native Darwin closure review."""

    EXACT_RUNTIME_FILE_INVENTORY = "exact-runtime-file-inventory"
    PACKAGE_DEPENDENCY_CLOSURE = "package-dependency-closure"
    REVIEWED_APPLE_OS_BUILD_CLOSURE = "reviewed-apple-os-build-closure"


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _require_digest(value: object, *, field: str, draft: bool = False) -> None:
    if draft and value == "":
        return
    try:
        validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field, "must be a canonical SHA-256 digest") from exc


def _require_digest_tuple(
    value: object,
    *,
    field: str,
    nonempty: bool = True,
) -> tuple[str, ...]:
    if type(value) is not tuple or (nonempty and not value):
        requirement = "nonempty " if nonempty else ""
        raise _schema_error(field, f"must be a {requirement}immutable digest array")
    if value != tuple(sorted(set(value))):
        raise _schema_error(field, "must be sorted and contain no duplicates")
    for item in value:
        _require_digest(item, field=field)
    return value


def _require_token(value: object, *, field: str) -> str:
    if type(value) is not str or _IDENTITY_TOKEN_RE.fullmatch(value) is None:
        raise _schema_error(field, "must be a canonical lowercase identity token")
    return value


def _require_text(value: object, *, field: str) -> None:
    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or len(value.encode("utf-8")) > _MAX_TEXT_BYTES
        or "\x00" in value
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise _schema_error(field, "must be bounded, nonempty, and trimmed")


def _require_timestamp(value: object, *, field: str) -> None:
    if type(value) is not str or _TIMESTAMP_RE.fullmatch(value) is None:
        raise _schema_error(field, "must be a canonical RFC 3339 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
    except ValueError as exc:
        raise _schema_error(field, "is not a valid timestamp") from exc
    if parsed.tzinfo != timezone.utc:
        raise _schema_error(field, "must use UTC")


def _require_inert_fields(value: object, *, field: str) -> None:
    expected: Mapping[str, object] = {
        "authority_effect": NATIVE_DARWIN_DEPLOYMENT_AUTHORITY_EFFECT,
        "qualification_created": False,
        "approval_created": False,
        "activation_created": False,
        "trust_allowlist_modified": False,
        "claim_status_modified": False,
        "research_journal_modified": False,
    }
    for name, wanted in expected.items():
        if getattr(value, name, None) != wanted:
            raise _schema_error(field, f"must keep {name} exactly {wanted!r}")


def _registry_implementation_digests(registry: ValidatorRegistry) -> set[str]:
    return {
        *(item.implementation_digest for item in registry.validator_entries),
        *(item.implementation_digest for item in registry.reproducer_entries),
    }


def _framework_issuer_digests(registry: ValidatorRegistry) -> set[str]:
    """Return issuers that can turn this registry's raw runs into evidence."""

    from .reproduction_v3 import reproduction_v3_issuer_implementation_digest
    from .verification_execution_v2 import (
        verification_execution_v2_implementation_digest,
    )

    result: set[str] = set()
    if registry.validator_entries:
        result.add(verification_execution_v2_implementation_digest())
    if registry.reproducer_entries:
        result.add(reproduction_v3_issuer_implementation_digest())
    return result


def _canonical_digest_leaves(*values: object) -> set[str]:
    """Collect canonical digest leaves from already-bounded strict records."""

    pending = list(values)
    digests: set[str] = set()
    while pending:
        value = pending.pop()
        if type(value) is str:
            try:
                validate_digest(value)
            except (TypeError, ValueError):
                continue
            digests.add(value)
        elif isinstance(value, Mapping):
            pending.extend(value.values())
        elif type(value) in (list, tuple):
            pending.extend(value)
    return digests


def _external_evidence_digest(payload: object, *, field: str) -> str:
    if (
        type(payload) is not bytes
        or not payload
        or len(payload) > MAX_NATIVE_DARWIN_EXTERNAL_EVIDENCE_ARTIFACT_V2_BYTES
    ):
        raise NativeDarwinDeploymentV2Error(
            f"{field} must be nonempty exact bytes within its evidence boundary"
        )
    return sha256_digest(payload)


def _require_exact_mapping(
    value: object,
    *,
    field: str,
    fields: set[str],
) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise _schema_error(field, "has an inexact object field set")
    return value


def _require_absolute_path(value: object, *, field: str) -> str:
    if (
        type(value) is not str
        or not value
        or "\x00" in value
        or len(value.encode("utf-8")) > 64 * 1024
    ):
        raise _schema_error(field, "must be one bounded canonical absolute path")
    path = PurePosixPath(value)
    if (
        not path.is_absolute()
        or value != path.as_posix()
        or value == "/"
        or any(part in {"", ".", ".."} for part in path.parts[1:])
    ):
        raise _schema_error(field, "must be one canonical absolute POSIX path")
    return value


def _require_nonnegative_int(
    value: object,
    *,
    field: str,
    nonzero: bool = False,
) -> int:
    if type(value) is not int or value < (1 if nonzero else 0):
        bound = "positive" if nonzero else "nonnegative"
        raise _schema_error(field, f"must be a {bound} integer")
    return value


def _require_file_identity(value: object, *, field: str) -> Mapping[str, Any]:
    identity = _require_exact_mapping(
        value,
        field=field,
        fields={"path", "digest", "size", "mode", "device", "inode"},
    )
    _require_absolute_path(identity["path"], field=f"{field}.path")
    _require_digest(identity["digest"], field=f"{field}.digest")
    _require_nonnegative_int(identity["size"], field=f"{field}.size")
    mode = _require_nonnegative_int(identity["mode"], field=f"{field}.mode")
    _require_nonnegative_int(identity["device"], field=f"{field}.device")
    _require_nonnegative_int(identity["inode"], field=f"{field}.inode", nonzero=True)
    if not stat.S_ISREG(mode):
        raise _schema_error(field, "must describe a regular file")
    return identity


def _require_runtime_identity(value: object, *, field: str) -> Mapping[str, Any]:
    identity = _require_exact_mapping(
        value,
        field=field,
        fields={
            "path",
            "kind",
            "digest",
            "entries",
            "regular_file_bytes",
            "mode",
            "device",
            "inode",
        },
    )
    _require_absolute_path(identity["path"], field=f"{field}.path")
    _require_digest(identity["digest"], field=f"{field}.digest")
    entries = _require_nonnegative_int(
        identity["entries"], field=f"{field}.entries"
    )
    _require_nonnegative_int(
        identity["regular_file_bytes"], field=f"{field}.regular_file_bytes"
    )
    mode = _require_nonnegative_int(identity["mode"], field=f"{field}.mode")
    _require_nonnegative_int(identity["device"], field=f"{field}.device")
    _require_nonnegative_int(identity["inode"], field=f"{field}.inode", nonzero=True)
    kind = identity["kind"]
    if kind == "regular-file":
        if entries != 1 or not stat.S_ISREG(mode):
            raise _schema_error(field, "has invalid regular-file identity semantics")
    elif kind == "directory-tree":
        if not stat.S_ISDIR(mode):
            raise _schema_error(field, "has invalid directory-tree identity semantics")
    else:
        raise _schema_error(f"{field}.kind", "must be regular-file or directory-tree")
    return identity


def _require_identity_sequence(
    value: object,
    *,
    field: str,
    validator,
    nonempty: bool = False,
) -> tuple[Mapping[str, Any], ...]:
    if type(value) is not tuple or (nonempty and not value):
        raise _schema_error(field, "must be an immutable identity array")
    result = tuple(
        validator(item, field=f"{field}[{index}]")
        for index, item in enumerate(value)
    )
    paths = tuple(item["path"] for item in result)
    if len(paths) != len(set(paths)):
        raise _schema_error(field, "must not contain duplicate paths")
    return result


def _require_executor_policy(value: object, *, field: str) -> Mapping[str, Any]:
    policy = _require_exact_mapping(
        value,
        field=field,
        fields=set(_EXECUTOR_POLICY_FIELDS),
    )
    for name, item in policy.items():
        _require_nonnegative_int(item, field=f"{field}.{name}", nonzero=True)
    if policy["min_memory_bytes"] > policy["max_memory_bytes"]:
        raise _schema_error(field, "has a minimum memory budget above its maximum")
    if policy["max_output_file_bytes"] > policy["max_aggregate_output_bytes"]:
        raise _schema_error(field, "has a file output cap above its aggregate cap")
    if policy["open_files"] < 16:
        raise _schema_error(f"{field}.open_files", "must be at least 16")
    if policy["memory_poll_interval_milliseconds"] > 1000:
        raise _schema_error(
            f"{field}.memory_poll_interval_milliseconds", "must be at most 1000"
        )
    if policy["kill_grace_milliseconds"] > 10_000:
        raise _schema_error(
            f"{field}.kill_grace_milliseconds", "must be at most 10000"
        )
    return policy


def _require_executor_configuration(
    value: object,
    *,
    field: str,
) -> Mapping[str, Any]:
    configuration = _require_exact_mapping(
        value,
        field=field,
        fields={
            "schema_version",
            "profile",
            "interface_version",
            "isolation_backend",
            "native_machine",
            "authority_eligible",
            "implementation_profile",
            "implementation_digest",
            "memory_semantics",
            "descriptor_closure",
            "process_identity",
            "policy",
            "policy_digest",
            "execution_roots",
            "sandbox_exec",
            "worker",
            "launcher_python",
            "launcher_runtime_read_paths",
            "launcher_runtime_execute_paths",
            "executable_bindings",
            "fixed_device_reads",
            "fixed_environment_keys",
        },
    )
    if configuration["schema_version"] != SCHEMA_VERSION:
        raise _schema_error(f"{field}.schema_version", "is not exact")
    for name in ("profile", "implementation_profile", "descriptor_closure"):
        _require_token(configuration[name], field=f"{field}.{name}")
    if configuration["authority_eligible"] is not False:
        raise _schema_error(f"{field}.authority_eligible", "must remain false")
    if configuration["descriptor_closure"] != NATIVE_DARWIN_DESCRIPTOR_CLOSURE_V2:
        raise _schema_error(
            f"{field}.descriptor_closure",
            "differs from the exact descriptor-closure contract",
        )
    process_identity = _require_exact_mapping(
        configuration["process_identity"],
        field=f"{field}.process_identity",
        fields={
            "real_uid",
            "effective_uid",
            "real_gid",
            "effective_gid",
            "credential_taint_absent",
        },
    )
    for name in ("real_uid", "effective_uid", "real_gid", "effective_gid"):
        _require_nonnegative_int(
            process_identity[name],
            field=f"{field}.process_identity.{name}",
        )
    if (
        process_identity["real_uid"] == 0
        or process_identity["real_gid"] == 0
        or process_identity["real_uid"] != process_identity["effective_uid"]
        or process_identity["real_gid"] != process_identity["effective_gid"]
    ):
        raise _schema_error(
            f"{field}.process_identity",
            "must retain equal nonzero real/effective UID and GID",
        )
    if process_identity["credential_taint_absent"] is not True:
        raise _schema_error(
            f"{field}.process_identity.credential_taint_absent",
            "must establish an untainted credential history",
        )
    policy = _require_executor_policy(
        configuration["policy"], field=f"{field}.policy"
    )
    _require_digest(configuration["policy_digest"], field=f"{field}.policy_digest")
    policy_digest = sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": NATIVE_DARWIN_EXECUTOR_POLICY_V1,
                **dict(policy),
            }
        )
    )
    if configuration["policy_digest"] != policy_digest:
        raise _schema_error(
            f"{field}.policy_digest", "differs from the exact retained policy"
        )
    _require_digest(
        configuration["implementation_digest"],
        field=f"{field}.implementation_digest",
    )
    sandbox_identity = _require_file_identity(
        configuration["sandbox_exec"], field=f"{field}.sandbox_exec"
    )
    if sandbox_identity["path"] != "/usr/bin/sandbox-exec":
        raise _schema_error(
            f"{field}.sandbox_exec.path", "is not the exact Darwin Seatbelt runner"
        )
    _require_file_identity(
        configuration["worker"], field=f"{field}.worker"
    )
    _require_file_identity(
        configuration["launcher_python"], field=f"{field}.launcher_python"
    )
    _require_identity_sequence(
        configuration["launcher_runtime_read_paths"],
        field=f"{field}.launcher_runtime_read_paths",
        validator=_require_runtime_identity,
        nonempty=True,
    )
    _require_identity_sequence(
        configuration["launcher_runtime_execute_paths"],
        field=f"{field}.launcher_runtime_execute_paths",
        validator=_require_file_identity,
    )
    roots = configuration["execution_roots"]
    if type(roots) is not tuple or not roots:
        raise _schema_error(f"{field}.execution_roots", "must be a nonempty array")
    checked_roots: list[str] = []
    for index, item in enumerate(roots):
        root_field = f"{field}.execution_roots[{index}]"
        root = _require_exact_mapping(
            item,
            field=root_field,
            fields={"path", "device", "inode", "mode", "uid"},
        )
        checked_roots.append(
            _require_absolute_path(root["path"], field=f"{root_field}.path")
        )
        for name in ("device", "inode", "mode", "uid"):
            _require_nonnegative_int(root[name], field=f"{root_field}.{name}")
        if not stat.S_ISDIR(root["mode"]):
            raise _schema_error(f"{root_field}.mode", "must identify a directory")
        if root["uid"] != process_identity["effective_uid"]:
            raise _schema_error(
                f"{root_field}.uid",
                "must equal the retained unprivileged process UID",
            )
    if len(checked_roots) != len(set(checked_roots)):
        raise _schema_error(
            f"{field}.execution_roots", "must not contain duplicate paths"
        )
    bindings = configuration["executable_bindings"]
    if type(bindings) is not tuple or not bindings:
        raise _schema_error(
            f"{field}.executable_bindings", "must be a nonempty immutable array"
        )
    aliases: list[str] = []
    for index, value in enumerate(bindings):
        binding_field = f"{field}.executable_bindings[{index}]"
        binding = _require_exact_mapping(
            value,
            field=binding_field,
            fields={
                "alias",
                "path",
                "digest",
                "runtime_read_paths",
                "runtime_execute_paths",
            },
        )
        alias = binding["alias"]
        if type(alias) is not str or _EXECUTABLE_ALIAS_RE.fullmatch(alias) is None:
            raise _schema_error(f"{binding_field}.alias", "is not canonical")
        aliases.append(alias)
        _require_absolute_path(binding["path"], field=f"{binding_field}.path")
        _require_digest(binding["digest"], field=f"{binding_field}.digest")
        _require_identity_sequence(
            binding["runtime_read_paths"],
            field=f"{binding_field}.runtime_read_paths",
            validator=_require_runtime_identity,
        )
        _require_identity_sequence(
            binding["runtime_execute_paths"],
            field=f"{binding_field}.runtime_execute_paths",
            validator=_require_file_identity,
        )
    if tuple(aliases) != tuple(sorted(set(aliases))):
        raise _schema_error(
            f"{field}.executable_bindings", "must be alias-sorted without duplicates"
        )
    devices = configuration["fixed_device_reads"]
    if type(devices) is not tuple:
        raise _schema_error(f"{field}.fixed_device_reads", "must be an array")
    device_paths: list[str] = []
    for index, value in enumerate(devices):
        device_field = f"{field}.fixed_device_reads[{index}]"
        device = _require_exact_mapping(
            value,
            field=device_field,
            fields={"path", "mode", "device", "inode", "rdev"},
        )
        device_paths.append(
            _require_absolute_path(device["path"], field=f"{device_field}.path")
        )
        mode = _require_nonnegative_int(device["mode"], field=f"{device_field}.mode")
        for name in ("device", "rdev"):
            _require_nonnegative_int(device[name], field=f"{device_field}.{name}")
        _require_nonnegative_int(
            device["inode"], field=f"{device_field}.inode", nonzero=True
        )
        if not stat.S_ISCHR(mode):
            raise _schema_error(device_field, "must describe a character device")
    if tuple(device_paths) != tuple(sorted(set(device_paths))):
        raise _schema_error(
            f"{field}.fixed_device_reads", "must be path-sorted without duplicates"
        )
    if tuple(device_paths) != NATIVE_DARWIN_FIXED_DEVICE_PATHS_V2:
        raise _schema_error(
            f"{field}.fixed_device_reads",
            "must bind the exact fixed Darwin device set",
        )
    environment_keys = configuration["fixed_environment_keys"]
    if type(environment_keys) is not tuple or any(
        type(key) is not str or _ENVIRONMENT_KEY_RE.fullmatch(key) is None
        for key in environment_keys
    ):
        raise _schema_error(
            f"{field}.fixed_environment_keys", "contains a noncanonical key"
        )
    if environment_keys != tuple(sorted(set(environment_keys))):
        raise _schema_error(
            f"{field}.fixed_environment_keys", "must be sorted without duplicates"
        )
    if environment_keys != NATIVE_DARWIN_FIXED_ENVIRONMENT_KEYS_V2:
        raise _schema_error(
            f"{field}.fixed_environment_keys",
            "must bind the exact fixed Darwin environment-key set",
        )
    return configuration


def _configured_regular_file_bindings(
    configuration: Mapping[str, Any],
    *,
    field: str,
) -> Mapping[str, str]:
    result: dict[str, str] = {}

    def retain(path: object, digest: object) -> None:
        checked_path = _require_absolute_path(path, field=field)
        _require_digest(digest, field=field)
        previous = result.get(checked_path)
        if previous is not None and previous != digest:
            raise _schema_error(field, "binds one path to conflicting content digests")
        result[checked_path] = digest  # type: ignore[assignment]

    for identity in (
        configuration["sandbox_exec"],
        configuration["worker"],
        configuration["launcher_python"],
        *configuration["launcher_runtime_execute_paths"],
    ):
        retain(identity["path"], identity["digest"])
    for identity in configuration["launcher_runtime_read_paths"]:
        if identity["kind"] == "regular-file":
            retain(identity["path"], identity["digest"])
    for binding in configuration["executable_bindings"]:
        retain(binding["path"], binding["digest"])
        for identity in binding["runtime_execute_paths"]:
            retain(identity["path"], identity["digest"])
        for identity in binding["runtime_read_paths"]:
            if identity["kind"] == "regular-file":
                retain(identity["path"], identity["digest"])
    return result


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeDarwinExecutorDeploymentConfigurationV2(StrictModel):
    """Exact retained configuration identity for one native Darwin executor."""

    IDENTITY_FIELD: ClassVar[str] = "configuration_record_digest"

    schema_version: int = SCHEMA_VERSION
    configuration_record_digest: str = ""
    record_type: str = (
        NATIVE_DARWIN_EXECUTOR_DEPLOYMENT_CONFIGURATION_V2_RECORD_TYPE
    )
    operating_system: VerifierOperatingSystem
    architecture: str
    executor_interface_version: str
    executor_interface_digest: str
    executor_implementation_digest: str
    executor_configuration_digest: str
    executor_configuration: Mapping[str, Any]
    executor_policy_digest: str
    launcher_executable_path: str
    launcher_executable_digest: str
    runner_profile: str
    runner_implementation_digest: str
    runner_executable_path: str
    runner_executable_digest: str
    isolation_backend: str
    memory_semantics: str
    seatbelt_interface: str
    seatbelt_policy_profile: str
    seatbelt_policy_digest: str
    isolation_policy_digest: str
    resource_policy_digest: str
    network_policy_digest: str
    supported_sandbox_interface: bool = False
    aggregate_kernel_memory_enforced: bool = False
    socket_capability_denied: bool = False
    same_process_reexecution_denied: bool = False
    authority_effect: str = NATIVE_DARWIN_DEPLOYMENT_AUTHORITY_EFFECT
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False
    trust_allowlist_modified: bool = False
    claim_status_modified: bool = False
    research_journal_modified: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if (
            self.record_type
            != NATIVE_DARWIN_EXECUTOR_DEPLOYMENT_CONFIGURATION_V2_RECORD_TYPE
        ):
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        _require_digest(
            self.configuration_record_digest,
            field=f"{name}.configuration_record_digest",
            draft=True,
        )
        for field in (
            "executor_interface_digest",
            "executor_implementation_digest",
            "executor_configuration_digest",
            "executor_policy_digest",
            "launcher_executable_digest",
            "runner_implementation_digest",
            "runner_executable_digest",
            "seatbelt_policy_digest",
            "isolation_policy_digest",
            "resource_policy_digest",
            "network_policy_digest",
        ):
            _require_digest(getattr(self, field), field=f"{name}.{field}")
        configuration = _require_executor_configuration(
            self.executor_configuration,
            field=f"{name}.executor_configuration",
        )
        _require_absolute_path(
            self.launcher_executable_path,
            field=f"{name}.launcher_executable_path",
        )
        _require_absolute_path(
            self.runner_executable_path,
            field=f"{name}.runner_executable_path",
        )
        configuration_bytes = canonical_json_bytes(dict(configuration))
        if (
            not configuration_bytes
            or len(configuration_bytes) > _MAX_EXECUTOR_CONFIGURATION_BYTES
        ):
            raise _schema_error(
                f"{name}.executor_configuration",
                "exceeds its canonical byte boundary",
            )
        if sha256_digest(configuration_bytes) != self.executor_configuration_digest:
            raise _schema_error(
                f"{name}.executor_configuration_digest",
                "differs from the retained canonical executor configuration",
            )
        if self.operating_system is not VerifierOperatingSystem.DARWIN:
            raise _schema_error(
                f"{name}.operating_system", "must be exactly Darwin"
            )
        if self.architecture not in {"arm64", "x86_64"}:
            raise _schema_error(
                f"{name}.architecture", "must be arm64 or x86_64"
            )
        if self.executor_interface_version != NATIVE_DARWIN_EXECUTOR_INTERFACE_V2:
            raise _schema_error(
                f"{name}.executor_interface_version",
                "differs from the native Darwin V2 interface",
            )
        configuration_expected = {
            "interface_version": self.executor_interface_version,
            "isolation_backend": self.isolation_backend,
            "native_machine": self.architecture,
            "implementation_digest": self.executor_implementation_digest,
            "memory_semantics": self.memory_semantics,
            "policy_digest": self.executor_policy_digest,
        }
        for field, wanted in configuration_expected.items():
            if configuration[field] != wanted:
                raise _schema_error(
                    f"{name}.executor_configuration.{field}",
                    "differs from the retained deployment binding",
                )
        if (
            configuration["launcher_python"]["path"]
            != self.launcher_executable_path
            or configuration["launcher_python"]["digest"]
            != self.launcher_executable_digest
        ):
            raise _schema_error(
                f"{name}.launcher_executable_path",
                "or digest differs from the exact sandbox launcher executable",
            )
        _require_token(self.runner_profile, field=f"{name}.runner_profile")
        _require_token(self.isolation_backend, field=f"{name}.isolation_backend")
        _require_token(
            self.seatbelt_policy_profile,
            field=f"{name}.seatbelt_policy_profile",
        )
        if self.memory_semantics != NATIVE_DARWIN_MEMORY_SEMANTICS_V2:
            raise _schema_error(
                f"{name}.memory_semantics",
                "must disclose the exact parent-monitored acceptance semantics",
            )
        if self.seatbelt_interface != NATIVE_DARWIN_SEATBELT_INTERFACE_V2:
            raise _schema_error(
                f"{name}.seatbelt_interface",
                "must disclose the exact private Seatbelt interface",
            )
        if (
            self.supported_sandbox_interface
            or self.aggregate_kernel_memory_enforced
            or self.socket_capability_denied
            or self.same_process_reexecution_denied
        ):
            raise _schema_error(
                name,
                "cannot claim unsupported-interface, aggregate-memory, all-socket, "
                "or same-process-reexecution guarantees",
            )
        _require_inert_fields(self, field=name)


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeDarwinVerifierCandidateV2(StrictModel):
    """Frozen baseline candidate for one exact native Darwin deployment."""

    IDENTITY_FIELD: ClassVar[str] = "candidate_digest"

    schema_version: int = SCHEMA_VERSION
    candidate_digest: str = ""
    record_type: str = NATIVE_DARWIN_VERIFIER_CANDIDATE_V2_RECORD_TYPE
    profile: VerifierProfileV2
    deployment_configuration: NativeDarwinExecutorDeploymentConfigurationV2
    environment_manifest: NativeDarwinVerificationEnvironmentManifestV2
    deployment_configuration_record_digest: str
    deployment_configuration_digest: str
    environment_manifest_digest: str
    toolchain_manifest_digest: str
    runtime_closure_digest: str
    validator_registry: ValidatorRegistry
    acceptance_policy: AcceptancePolicy
    operational_corpus_digest: str
    operational_validator_checker_identity_digests: tuple[str, ...]
    reproduction_only_checker_identity_digests: tuple[str, ...]
    reproducer_executable_bindings: (
        tuple[ReproducerExecutableBindingV2, ...] | None
    ) = None
    core_component_digests: tuple[str, ...]
    domain_component_digests: tuple[str, ...]
    authority_effect: str = NATIVE_DARWIN_DEPLOYMENT_AUTHORITY_EFFECT
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False
    trust_allowlist_modified: bool = False
    claim_status_modified: bool = False
    research_journal_modified: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != NATIVE_DARWIN_VERIFIER_CANDIDATE_V2_RECORD_TYPE:
            raise _schema_error(
                f"{name}.record_type",
                "does not match the current exact record type",
            )
        _require_digest(
            self.candidate_digest,
            field=f"{name}.candidate_digest",
            draft=True,
        )
        for field in (
            "deployment_configuration_record_digest",
            "deployment_configuration_digest",
            "environment_manifest_digest",
            "toolchain_manifest_digest",
            "runtime_closure_digest",
            "operational_corpus_digest",
        ):
            _require_digest(getattr(self, field), field=f"{name}.{field}")
        if type(self.profile) is not VerifierProfileV2:
            raise _schema_error(f"{name}.profile", "must have an exact V2 type")
        if (
            type(self.deployment_configuration)
            is not NativeDarwinExecutorDeploymentConfigurationV2
        ):
            raise _schema_error(
                f"{name}.deployment_configuration", "must have an exact V2 type"
            )
        if (
            type(self.environment_manifest)
            is not NativeDarwinVerificationEnvironmentManifestV2
        ):
            raise _schema_error(
                f"{name}.environment_manifest", "must have an exact Darwin V2 type"
            )
        if type(self.validator_registry) is not ValidatorRegistry:
            raise _schema_error(
                f"{name}.validator_registry", "must have an exact registry type"
            )
        if type(self.acceptance_policy) is not AcceptancePolicy:
            raise _schema_error(
                f"{name}.acceptance_policy", "must have an exact policy type"
            )
        for record, field in (
            (self.profile, "profile"),
            (self.deployment_configuration, "deployment_configuration"),
            (self.environment_manifest, "environment_manifest"),
            (self.validator_registry, "validator_registry"),
            (self.acceptance_policy, "acceptance_policy"),
        ):
            try:
                record.require_valid_digest()
            except Exception as exc:
                raise _schema_error(
                    f"{name}.{field}", "has an invalid exact content identity"
                ) from exc

        operational = _require_digest_tuple(
            self.operational_validator_checker_identity_digests,
            field=f"{name}.operational_validator_checker_identity_digests",
            nonempty=False,
        )
        reproduction = _require_digest_tuple(
            self.reproduction_only_checker_identity_digests,
            field=f"{name}.reproduction_only_checker_identity_digests",
            nonempty=False,
        )
        if set(operational).intersection(reproduction):
            raise _schema_error(name, "checker partitions must be disjoint")
        if tuple(sorted({*operational, *reproduction})) != (
            self.profile.checker_identity_digests
        ):
            raise _schema_error(
                name, "checker partitions differ from the exact profile"
            )
        core = _require_digest_tuple(
            self.core_component_digests,
            field=f"{name}.core_component_digests",
        )
        domain = _require_digest_tuple(
            self.domain_component_digests,
            field=f"{name}.domain_component_digests",
        )
        if set(core).intersection(domain):
            raise _schema_error(name, "component role sets must be disjoint")
        if tuple(sorted({*core, *domain})) != self.profile.critical_component_digests:
            raise _schema_error(
                name, "component role sets differ from the exact profile"
            )

        configuration = self.deployment_configuration
        environment = self.environment_manifest
        expected_profile = {
            "assurance_tier": VerifierAssuranceTier.BASELINE,
            "operating_system": VerifierOperatingSystem.DARWIN,
            "architecture": configuration.architecture,
            "isolation_backend": configuration.isolation_backend,
            "executor_interface_digest": configuration.executor_interface_digest,
            "executor_implementation_digest": (
                configuration.executor_implementation_digest
            ),
            "runner_implementation_digest": configuration.runner_implementation_digest,
            "toolchain_manifest_digest": self.toolchain_manifest_digest,
            "validator_registry_digest": self.validator_registry.digest,
            "verification_policy_digest": self.acceptance_policy.digest,
            "isolation_policy_digest": configuration.isolation_policy_digest,
            "resource_policy_digest": configuration.resource_policy_digest,
            "network_policy_digest": configuration.network_policy_digest,
            "required_capabilities": BASELINE_VERIFIER_CAPABILITIES,
        }
        for field, wanted in expected_profile.items():
            if getattr(self.profile, field) != wanted:
                raise _schema_error(
                    f"{name}.profile.{field}", "differs from the exact deployment"
                )
        if (
            self.acceptance_policy.validator_registry_digest
            != self.validator_registry.digest
        ):
            raise _schema_error(
                f"{name}.acceptance_policy",
                "does not bind the retained validator registry",
            )
        expected_environment = {
            "environment_manifest_digest": self.environment_manifest_digest,
            "operating_system": VerifierOperatingSystem.DARWIN.value,
            "architecture": configuration.architecture,
            "isolation_backend": configuration.isolation_backend,
            "executor_interface_digest": configuration.executor_interface_digest,
            "executor_implementation_digest": (
                configuration.executor_implementation_digest
            ),
            "executor_configuration_digest": (
                configuration.executor_configuration_digest
            ),
            "coordinator_runtime_implementation_digest": (
                configuration.runner_implementation_digest
            ),
            "toolchain_manifest_digest": self.toolchain_manifest_digest,
        }
        for field, wanted in expected_environment.items():
            if getattr(environment, field) != wanted:
                raise _schema_error(
                    f"{name}.environment_manifest.{field}",
                    "differs from the exact deployment",
                )
        expected_runtime_closure = _native_darwin_runtime_closure_digest_v2(
            configuration,
            environment,
        )
        if self.runtime_closure_digest != expected_runtime_closure:
            raise _schema_error(
                f"{name}.runtime_closure_digest",
                "differs from the retained configuration/environment closure",
            )
        configured_files = _configured_regular_file_bindings(
            configuration.executor_configuration,
            field=f"{name}.deployment_configuration.executor_configuration",
        )
        environment_files = {
            item.absolute_path: item.content_digest
            for item in environment.critical_files
        }
        environment_by_role = {
            item.role: item for item in environment.critical_files
        }
        for path, digest in configured_files.items():
            if environment_files.get(path) != digest:
                raise _schema_error(
                    f"{name}.environment_manifest.critical_files",
                    "does not cover an exact configured executable or runtime file",
                )
        runner = environment_by_role.get(
            NATIVE_DARWIN_COORDINATOR_EXECUTABLE_ROLE_V2
        )
        if (
            runner is None
            or runner.absolute_path != configuration.runner_executable_path
            or runner.content_digest != configuration.runner_executable_digest
        ):
            raise _schema_error(
                f"{name}.environment_manifest.critical_files",
                "does not cover the exact coordinator runner path and digest",
            )
        if not any(
            item.role.startswith(NATIVE_DARWIN_COORDINATOR_RUNTIME_ROLE_PREFIX_V2)
            for item in environment.critical_files
        ):
            raise _schema_error(
                f"{name}.environment_manifest.critical_files",
                "omits the declared coordinator runtime inventory",
            )
        configured_executable_digests = {
            item["digest"]
            for item in configuration.executor_configuration[
                "executable_bindings"
            ]
        }
        if not set(self.profile.checker_identity_digests).issubset(
            configured_executable_digests
        ):
            raise _schema_error(
                f"{name}.profile.checker_identity_digests",
                "is not covered by the exact executable bindings",
            )
        require_reproducer_executable_bindings_v2(
            registry=self.validator_registry,
            bindings=self.reproducer_executable_bindings,
            operational_executable_digests=operational,
            reproduction_only_executable_digests=reproduction,
            available_executable_aliases={
                item["alias"]: item["digest"]
                for item in configuration.executor_configuration[
                    "executable_bindings"
                ]
            },
            field=f"{name}.reproducer_executable_bindings",
        )
        if (
            self.deployment_configuration_record_digest
            != configuration.configuration_record_digest
            or self.deployment_configuration_digest
            != configuration.executor_configuration_digest
        ):
            raise _schema_error(
                f"{name}.deployment_configuration_digest",
                "differs from the retained exact deployment configuration",
            )
        required_core = {
            configuration.executor_implementation_digest,
            configuration.runner_implementation_digest,
            *_framework_issuer_digests(self.validator_registry),
        }
        if not required_core.issubset(core):
            raise _schema_error(
                f"{name}.core_component_digests",
                "omits an exact executor, coordinator, or framework issuer identity",
            )
        if not set(self.profile.checker_identity_digests).issubset(domain):
            raise _schema_error(
                f"{name}.domain_component_digests",
                "omits an exact checker identity",
            )
        if not _registry_implementation_digests(self.validator_registry).issubset(
            {*core, *domain}
        ):
            raise _schema_error(
                f"{name}.profile.critical_component_digests",
                "omits a registry-selected implementation",
            )
        _require_inert_fields(self, field=name)


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeDarwinRuntimeClosureBasisEvidenceV2(StrictModel):
    """One retained declarative native-Darwin runtime closure basis."""

    basis: NativeDarwinRuntimeClosureBasisV2
    closure_manifest_digest: str

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(
            self.closure_manifest_digest,
            field=f"{type(self).__name__}.closure_manifest_digest",
        )


def _native_darwin_environment_inventory_digest_v2(
    candidate: NativeDarwinVerifierCandidateV2,
) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.native-darwin-environment-inventory/2",
                "environment_manifest_digest": candidate.environment_manifest_digest,
                "critical_files": [
                    item.to_dict()
                    for item in candidate.environment_manifest.critical_files
                ],
            }
        )
    )


def _native_darwin_configured_runtime_inventory_digest_v2(
    candidate: NativeDarwinVerifierCandidateV2,
) -> str:
    configuration = candidate.deployment_configuration
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.native-darwin-configured-runtime-inventory/2",
                "deployment_configuration_record_digest": (
                    configuration.configuration_record_digest
                ),
                "launcher_python": configuration.executor_configuration[
                    "launcher_python"
                ],
                "launcher_runtime_read_paths": configuration.executor_configuration[
                    "launcher_runtime_read_paths"
                ],
                "launcher_runtime_execute_paths": configuration.executor_configuration[
                    "launcher_runtime_execute_paths"
                ],
                "executable_bindings": configuration.executor_configuration[
                    "executable_bindings"
                ],
                "sandbox_exec": configuration.executor_configuration["sandbox_exec"],
                "worker": configuration.executor_configuration["worker"],
            }
        )
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeDarwinRuntimeClosureReviewV2(StrictModel):
    """External completeness review of one exact Darwin runtime closure."""

    IDENTITY_FIELD: ClassVar[str] = "runtime_closure_review_digest"

    schema_version: int = SCHEMA_VERSION
    runtime_closure_review_digest: str = ""
    record_type: str = NATIVE_DARWIN_RUNTIME_CLOSURE_REVIEW_V2_RECORD_TYPE
    candidate: NativeDarwinVerifierCandidateV2
    candidate_digest: str
    profile_digest: str
    deployment_configuration_record_digest: str
    deployment_configuration_digest: str
    environment_manifest_digest: str
    runtime_closure_digest: str
    environment_inventory_digest: str
    configured_runtime_inventory_digest: str
    closure_basis_evidence: tuple[NativeDarwinRuntimeClosureBasisEvidenceV2, ...]
    external_closure_evidence_digests: tuple[str, ...]
    reviewer_conclusion: NativeDarwinDeploymentReviewConclusionV2
    reviewed_by: str
    reviewed_at: str
    reviewer_statement: str
    completeness_is_external_reviewer_judgment: bool = True
    trace_only_evidence_accepted: bool = False
    authority_effect: str = NATIVE_DARWIN_DEPLOYMENT_AUTHORITY_EFFECT
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False
    trust_allowlist_modified: bool = False
    claim_status_modified: bool = False
    research_journal_modified: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != NATIVE_DARWIN_RUNTIME_CLOSURE_REVIEW_V2_RECORD_TYPE:
            raise _schema_error(
                f"{name}.record_type",
                "does not match the current exact record type",
            )
        for field in (
            "runtime_closure_review_digest",
            "candidate_digest",
            "profile_digest",
            "deployment_configuration_record_digest",
            "deployment_configuration_digest",
            "environment_manifest_digest",
            "runtime_closure_digest",
            "environment_inventory_digest",
            "configured_runtime_inventory_digest",
        ):
            _require_digest(
                getattr(self, field),
                field=f"{name}.{field}",
                draft=field == "runtime_closure_review_digest",
            )
        if type(self.candidate) is not NativeDarwinVerifierCandidateV2:
            raise _schema_error(f"{name}.candidate", "must have an exact V2 type")
        self.candidate.require_valid_digest()
        expected = {
            "candidate_digest": self.candidate.candidate_digest,
            "profile_digest": self.candidate.profile.profile_digest,
            "deployment_configuration_record_digest": (
                self.candidate.deployment_configuration_record_digest
            ),
            "deployment_configuration_digest": (
                self.candidate.deployment_configuration_digest
            ),
            "environment_manifest_digest": self.candidate.environment_manifest_digest,
            "runtime_closure_digest": self.candidate.runtime_closure_digest,
            "environment_inventory_digest": (
                _native_darwin_environment_inventory_digest_v2(self.candidate)
            ),
            "configured_runtime_inventory_digest": (
                _native_darwin_configured_runtime_inventory_digest_v2(
                    self.candidate
                )
            ),
        }
        for field, wanted in expected.items():
            if getattr(self, field) != wanted:
                raise _schema_error(f"{name}.{field}", "differs from the candidate")
        if (
            type(self.closure_basis_evidence) is not tuple
            or not self.closure_basis_evidence
            or any(
                type(item) is not NativeDarwinRuntimeClosureBasisEvidenceV2
                for item in self.closure_basis_evidence
            )
        ):
            raise _schema_error(
                f"{name}.closure_basis_evidence",
                "must contain exact declarative closure basis records",
            )
        bases = tuple(item.basis.value for item in self.closure_basis_evidence)
        if bases != tuple(sorted(set(bases))):
            raise _schema_error(
                f"{name}.closure_basis_evidence",
                "must be basis-sorted without duplicates",
            )
        external = _require_digest_tuple(
            self.external_closure_evidence_digests,
            field=f"{name}.external_closure_evidence_digests",
        )
        basis_digests = tuple(
            item.closure_manifest_digest for item in self.closure_basis_evidence
        )
        if (
            len(set(basis_digests)) != len(basis_digests)
            or set(basis_digests).intersection(external)
        ):
            raise _schema_error(
                name, "closure basis and external evidence must be distinct artifacts"
            )
        if (
            self.reviewer_conclusion
            is not NativeDarwinDeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
        ):
            raise _schema_error(
                f"{name}.reviewer_conclusion",
                "must be an explicit complete baseline conclusion",
            )
        _require_text(self.reviewed_by, field=f"{name}.reviewed_by")
        _require_timestamp(self.reviewed_at, field=f"{name}.reviewed_at")
        _require_text(self.reviewer_statement, field=f"{name}.reviewer_statement")
        if (
            self.completeness_is_external_reviewer_judgment is not True
            or self.trace_only_evidence_accepted is not False
        ):
            raise _schema_error(
                name,
                "must retain external completeness judgment and reject trace-only evidence",
            )
        deployment_bound = _canonical_digest_leaves(self.candidate.to_dict())
        if set((*basis_digests, *external)).intersection(deployment_bound):
            raise _schema_error(
                name, "external closure evidence cannot reuse a candidate identity"
            )
        _require_inert_fields(self, field=name)


@dataclass(frozen=True, slots=True, kw_only=True)
class ReviewedNativeDarwinVerifierDeploymentV2(StrictModel):
    """Exact external baseline review of one native Darwin candidate.

    This record is review evidence only.  It cannot create an approval or an
    enabled authority-state entry; those remain separate owner-controlled
    records and authenticated state transitions.
    """

    IDENTITY_FIELD: ClassVar[str] = "deployment_review_digest"

    schema_version: int = SCHEMA_VERSION
    deployment_review_digest: str = ""
    record_type: str = REVIEWED_NATIVE_DARWIN_VERIFIER_DEPLOYMENT_V2_RECORD_TYPE
    candidate: NativeDarwinVerifierCandidateV2
    candidate_digest: str
    profile_digest: str
    assurance_tier: VerifierAssuranceTier
    operating_system: VerifierOperatingSystem
    architecture: str
    isolation_backend: str
    deployment_configuration_record_digest: str
    deployment_configuration_digest: str
    environment_manifest_digest: str
    toolchain_manifest_digest: str
    runtime_closure_digest: str
    runtime_closure_review: NativeDarwinRuntimeClosureReviewV2
    runtime_closure_review_digest: str
    qualification_output_manifest: Mapping[str, Any]
    qualification_output_manifest_digest: str
    operational_corpus_digest: str
    operational_validator_checker_identity_digests: tuple[str, ...]
    reproduction_only_checker_identity_digests: tuple[str, ...]
    qualification_archive_kind: str
    qualification_archive_digest: str
    qualification_archive_manifest_digest: str
    qualification_report: NativeDarwinQualificationReportV2
    qualification_report_digest: str
    operational_qualification_report_digest: str
    operational_qualification_archive_digest: str
    capability_report_digest: str
    qualification_suite_digest: str
    qualification_evidence_digests: tuple[str, ...]
    qualification_identity_blob_digests: tuple[str, ...]
    verified_capabilities: tuple[str, ...]
    environment_evidence_digest: str
    toolchain_closure_evidence_digest: str
    containment_evidence_digest: str
    runner_signing_evidence_digest: str
    seatbelt_policy_review_evidence_digest: str
    operator_installation_execution_evidence_digest: str
    evidence_storage_durability_custody_digest: str
    lifecycle_cleanup_recovery_evidence_digest: str
    operational_monitoring_plan_digest: str
    runtime_closure_evidence_digests: tuple[str, ...]
    retained_external_evidence_digests: tuple[str, ...]
    reviewer_conclusion: NativeDarwinDeploymentReviewConclusionV2
    reviewed_by: str
    reviewed_at: str
    reviewer_statement: str
    completeness_is_external_reviewer_judgment: bool = True
    authority_effect: str = NATIVE_DARWIN_DEPLOYMENT_AUTHORITY_EFFECT
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False
    trust_allowlist_modified: bool = False
    claim_status_modified: bool = False
    research_journal_modified: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if (
            self.record_type
            != REVIEWED_NATIVE_DARWIN_VERIFIER_DEPLOYMENT_V2_RECORD_TYPE
        ):
            raise _schema_error(
                f"{name}.record_type",
                "does not match the current exact record type",
            )
        _require_digest(
            self.deployment_review_digest,
            field=f"{name}.deployment_review_digest",
            draft=True,
        )
        for field in (
            "candidate_digest",
            "profile_digest",
            "deployment_configuration_record_digest",
            "deployment_configuration_digest",
            "environment_manifest_digest",
            "toolchain_manifest_digest",
            "runtime_closure_digest",
            "runtime_closure_review_digest",
            "qualification_output_manifest_digest",
            "operational_corpus_digest",
            "qualification_archive_digest",
            "qualification_archive_manifest_digest",
            "qualification_report_digest",
            "operational_qualification_report_digest",
            "operational_qualification_archive_digest",
            "capability_report_digest",
            "qualification_suite_digest",
            "environment_evidence_digest",
            "toolchain_closure_evidence_digest",
            "containment_evidence_digest",
            "runner_signing_evidence_digest",
            "seatbelt_policy_review_evidence_digest",
            "operator_installation_execution_evidence_digest",
            "evidence_storage_durability_custody_digest",
            "lifecycle_cleanup_recovery_evidence_digest",
            "operational_monitoring_plan_digest",
        ):
            _require_digest(getattr(self, field), field=f"{name}.{field}")
        _require_digest_tuple(
            self.qualification_evidence_digests,
            field=f"{name}.qualification_evidence_digests",
        )
        _require_digest_tuple(
            self.qualification_identity_blob_digests,
            field=f"{name}.qualification_identity_blob_digests",
        )
        closure_evidence = _require_digest_tuple(
            self.runtime_closure_evidence_digests,
            field=f"{name}.runtime_closure_evidence_digests",
        )
        retained = _require_digest_tuple(
            self.retained_external_evidence_digests,
            field=f"{name}.retained_external_evidence_digests",
        )
        operational = _require_digest_tuple(
            self.operational_validator_checker_identity_digests,
            field=f"{name}.operational_validator_checker_identity_digests",
            nonempty=False,
        )
        reproduction = _require_digest_tuple(
            self.reproduction_only_checker_identity_digests,
            field=f"{name}.reproduction_only_checker_identity_digests",
            nonempty=False,
        )
        if type(self.candidate) is not NativeDarwinVerifierCandidateV2:
            raise _schema_error(f"{name}.candidate", "must have an exact V2 type")
        try:
            self.candidate.require_valid_digest()
        except Exception as exc:
            raise _schema_error(
                f"{name}.candidate", "has an invalid exact content identity"
            ) from exc
        if type(self.qualification_report) is not NativeDarwinQualificationReportV2:
            raise _schema_error(
                f"{name}.qualification_report",
                "must have an exact native Darwin V2 type",
            )
        try:
            self.qualification_report.require_valid_digest()
            rebuilt_report = NativeDarwinQualificationReportV2.from_dict(
                self.qualification_report.to_dict()
            )
        except Exception as exc:
            raise _schema_error(
                f"{name}.qualification_report",
                "has an invalid exact content identity",
            ) from exc
        if rebuilt_report != self.qualification_report:
            raise _schema_error(
                f"{name}.qualification_report", "is not one canonical exact record"
            )
        candidate = self.candidate
        profile = candidate.profile
        if type(self.runtime_closure_review) is not NativeDarwinRuntimeClosureReviewV2:
            raise _schema_error(
                f"{name}.runtime_closure_review", "must have an exact V2 type"
            )
        self.runtime_closure_review.require_valid_digest()
        if (
            self.runtime_closure_review.candidate != candidate
            or self.runtime_closure_review_digest
            != self.runtime_closure_review.runtime_closure_review_digest
        ):
            raise _schema_error(
                f"{name}.runtime_closure_review",
                "differs from the exact reviewed candidate or digest",
            )
        raw_output_manifest = self.qualification_output_manifest
        if not isinstance(raw_output_manifest, Mapping):
            raise _schema_error(
                f"{name}.qualification_output_manifest",
                "must retain the exact completed native Darwin publication",
            )
        try:
            # The live operator imports this deployment module. Keep this
            # dependency local so both modules finish loading before review.
            from .verification_native_darwin_operator_v2 import (
                parse_native_darwin_qualification_output_manifest_v2,
            )

            output_manifest_payload = canonical_json_bytes(raw_output_manifest)
            output_manifest = (
                parse_native_darwin_qualification_output_manifest_v2(
                    output_manifest_payload
                )
            )
            if output_manifest.to_bytes() != output_manifest_payload:
                raise ValueError(
                    "native Darwin qualification manifest is noncanonical"
                )
        except Exception as exc:
            raise _schema_error(
                f"{name}.qualification_output_manifest",
                "is not an exact canonical completed-output manifest",
            ) from exc
        if (
            self.qualification_output_manifest_digest
            != output_manifest.output_manifest_digest
        ):
            raise _schema_error(
                f"{name}.qualification_output_manifest_digest",
                "differs from the retained completion manifest",
            )
        expected_candidate = {
            "candidate_digest": candidate.candidate_digest,
            "profile_digest": profile.profile_digest,
            "assurance_tier": VerifierAssuranceTier.BASELINE,
            "operating_system": VerifierOperatingSystem.DARWIN,
            "architecture": profile.architecture,
            "isolation_backend": profile.isolation_backend,
            "deployment_configuration_record_digest": (
                candidate.deployment_configuration_record_digest
            ),
            "deployment_configuration_digest": (
                candidate.deployment_configuration_digest
            ),
            "environment_manifest_digest": candidate.environment_manifest_digest,
            "toolchain_manifest_digest": candidate.toolchain_manifest_digest,
            "runtime_closure_digest": candidate.runtime_closure_digest,
            "operational_corpus_digest": candidate.operational_corpus_digest,
            "operational_validator_checker_identity_digests": (
                candidate.operational_validator_checker_identity_digests
            ),
            "reproduction_only_checker_identity_digests": (
                candidate.reproduction_only_checker_identity_digests
            ),
        }
        for field, wanted in expected_candidate.items():
            if getattr(self, field) != wanted:
                raise _schema_error(
                    f"{name}.{field}", "differs from the exact candidate"
                )
        report = self.qualification_report
        expected_report = {
            "qualification_report_digest": report.report_digest,
            "candidate_digest": report.candidate_digest,
            "profile_digest": report.profile_digest,
            "deployment_configuration_digest": (
                report.deployment_configuration_digest
            ),
            "environment_manifest_digest": report.environment_manifest_digest,
            "toolchain_manifest_digest": report.toolchain_manifest_digest,
            "runtime_closure_digest": report.runtime_closure_digest,
            "operational_corpus_digest": report.operational_corpus_digest,
            "operational_qualification_report_digest": (
                report.operational_qualification_report_digest
            ),
            "operational_qualification_archive_digest": (
                report.operational_qualification_archive_digest
            ),
            "operational_validator_checker_identity_digests": (
                report.operational_validator_checker_identity_digests
            ),
            "reproduction_only_checker_identity_digests": (
                report.reproduction_only_checker_identity_digests
            ),
            "capability_report_digest": report.capability_report_digest,
            "qualification_suite_digest": report.qualification_suite_digest,
            "qualification_evidence_digests": report.evidence_digests,
            "qualification_identity_blob_digests": report.identity_blob_digests,
            "verified_capabilities": report.verified_capabilities,
        }
        for field, wanted in expected_report.items():
            if getattr(self, field) != wanted:
                raise _schema_error(
                    f"{name}.{field}",
                    "differs from the exact native Darwin qualification report",
                )
        manifest_expected = {
            "candidate_digest": candidate.candidate_digest,
            "deployment_configuration_record_digest": (
                candidate.deployment_configuration_record_digest
            ),
            "environment_manifest_digest": candidate.environment_manifest_digest,
            "runtime_closure_digest": candidate.runtime_closure_digest,
            "runtime_closure_review_digest": (
                self.runtime_closure_review.runtime_closure_review_digest
            ),
            "operational_corpus_digest": self.operational_corpus_digest,
            "qualification_archive_digest": self.qualification_archive_digest,
            "qualification_archive_manifest_digest": (
                self.qualification_archive_manifest_digest
            ),
            "qualification_report_digest": self.qualification_report_digest,
        }
        for field, wanted in manifest_expected.items():
            if getattr(output_manifest, field) != wanted:
                raise _schema_error(
                    f"{name}.qualification_output_manifest.{field}",
                    "differs from the exact reviewed deployment",
                )
        configured_roots = tuple(
            sorted(
                item["path"]
                for item in candidate.deployment_configuration.executor_configuration[
                    "execution_roots"
                ]
            )
        )
        if output_manifest.execution_roots != configured_roots:
            raise _schema_error(
                f"{name}.qualification_output_manifest.execution_roots",
                "differs from the exact candidate configuration",
            )
        qualification_root = PurePosixPath(output_manifest.qualification_root)
        if not any(
            PurePosixPath(root) in qualification_root.parents
            for root in configured_roots
        ):
            raise _schema_error(
                f"{name}.qualification_output_manifest.qualification_root",
                "is not a strict descendant of a configured execution root",
            )
        artifacts_by_role = {
            item.role: item for item in output_manifest.artifacts
        }
        expected_role_paths = {
            "candidate": "candidate.json",
            "operational-corpus-input": "operational-corpus-input-v2.json",
            "qualification-archive": "qualification.tar",
            "request": "request.json",
            "runtime-closure-review": "runtime-closure-review.json",
        }
        if (
            set(artifacts_by_role) != set(expected_role_paths)
            or any(
                artifacts_by_role[role].relative_path != path
                for role, path in expected_role_paths.items()
            )
        ):
            raise _schema_error(
                f"{name}.qualification_output_manifest.artifacts",
                "has a role-to-path substitution",
            )
        artifact_expected = {
            "candidate": native_darwin_verifier_candidate_v2_bytes(candidate),
            "runtime-closure-review": (
                native_darwin_runtime_closure_review_v2_bytes(
                    self.runtime_closure_review
                )
            ),
        }
        for role, payload in artifact_expected.items():
            artifact = artifacts_by_role[role]
            if (
                artifact.payload_digest != sha256_digest(payload)
                or artifact.size_bytes != len(payload)
            ):
                raise _schema_error(
                    f"{name}.qualification_output_manifest.artifacts",
                    f"{role!r} payload differs from the exact reviewed evidence",
                )
        if (
            artifacts_by_role["qualification-archive"].payload_digest
            != self.qualification_archive_digest
            or artifacts_by_role["operational-corpus-input"].payload_digest
            != output_manifest.operational_corpus_input_archive_digest
        ):
            raise _schema_error(
                f"{name}.qualification_output_manifest.artifacts",
                "archive payload differs from its exact retained identity",
            )
        if set(operational).intersection(reproduction):
            raise _schema_error(name, "checker partitions must remain disjoint")
        if (
            self.qualification_archive_kind
            != NATIVE_DARWIN_QUALIFICATION_ARCHIVE_KIND_V2
        ):
            raise _schema_error(
                f"{name}.qualification_archive_kind",
                "is not the exact native Darwin V2 archive kind",
            )
        if self.verified_capabilities != BASELINE_VERIFIER_CAPABILITIES:
            raise _schema_error(
                f"{name}.verified_capabilities",
                "must be the exact complete baseline capability contract",
            )
        if (
            self.reviewer_conclusion
            is not NativeDarwinDeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
        ):
            raise _schema_error(
                f"{name}.reviewer_conclusion",
                "must be an explicit complete baseline conclusion",
            )
        _require_text(self.reviewed_by, field=f"{name}.reviewed_by")
        _require_timestamp(self.reviewed_at, field=f"{name}.reviewed_at")
        _require_text(self.reviewer_statement, field=f"{name}.reviewer_statement")
        if self.completeness_is_external_reviewer_judgment is not True:
            raise _schema_error(
                f"{name}.completeness_is_external_reviewer_judgment",
                "must remain explicit",
            )
        categorized = (
            self.environment_evidence_digest,
            self.toolchain_closure_evidence_digest,
            self.containment_evidence_digest,
            self.runner_signing_evidence_digest,
            self.seatbelt_policy_review_evidence_digest,
            self.operator_installation_execution_evidence_digest,
            self.evidence_storage_durability_custody_digest,
            self.lifecycle_cleanup_recovery_evidence_digest,
            self.operational_monitoring_plan_digest,
            *closure_evidence,
        )
        expected_closure_evidence = tuple(
            sorted(
                {
                    *(
                        item.closure_manifest_digest
                        for item in self.runtime_closure_review.closure_basis_evidence
                    ),
                    *self.runtime_closure_review.external_closure_evidence_digests,
                }
            )
        )
        if closure_evidence != expected_closure_evidence:
            raise _schema_error(
                f"{name}.runtime_closure_evidence_digests",
                "differs from the exact typed runtime-closure review",
            )
        if len(set(categorized)) != len(categorized):
            raise _schema_error(
                name, "must bind distinct categorized external evidence artifacts"
            )
        deployment_bound_digests = _canonical_digest_leaves(
            candidate.to_dict(),
            report.to_dict(),
            output_manifest.to_dict(),
        ) | {
            self.qualification_archive_digest,
            self.qualification_archive_manifest_digest,
            self.qualification_output_manifest_digest,
        }
        if set(categorized).intersection(deployment_bound_digests):
            raise _schema_error(
                name,
                "external reviewer evidence cannot reuse a candidate, report, "
                "archive, qualification, checker, or retained identity digest",
            )
        if retained != tuple(sorted(categorized)):
            raise _schema_error(
                f"{name}.retained_external_evidence_digests",
                "must be the exact categorized external-evidence closure",
            )
        _require_inert_fields(self, field=name)


NativeDarwinExecutorV2 = (
    NativeDarwinExecutorV2Arm64 | NativeDarwinExecutorV2X86_64
)


def _exact_native_darwin_executor(value: object) -> NativeDarwinExecutorV2:
    if type(value) not in (
        NativeDarwinExecutorV2Arm64,
        NativeDarwinExecutorV2X86_64,
    ):
        raise NativeDarwinDeploymentV2Error(
            "native Darwin deployment requires one exact architecture executor"
        )
    return value  # type: ignore[return-value]


def native_darwin_executor_deployment_configuration_v2(
    executor: NativeDarwinExecutorV2,
) -> NativeDarwinExecutorDeploymentConfigurationV2:
    """Freeze one live Darwin executor into its exact deployment record."""

    selected = _exact_native_darwin_executor(executor)
    try:
        payload = selected.configuration_bytes
        decoded = json.loads(
            payload.decode("utf-8"), object_pairs_hook=_unique_json_object
        )
        configuration = freeze_json(decoded)
    except (UnicodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise NativeDarwinDeploymentV2Error(
            "native Darwin executor configuration is not strict canonical JSON"
        ) from exc
    if (
        type(payload) is not bytes
        or not payload
        or len(payload) > _MAX_EXECUTOR_CONFIGURATION_BYTES
        or not isinstance(configuration, Mapping)
        or canonical_json_bytes(configuration) != payload
        or sha256_digest(payload) != selected.configuration_digest
    ):
        raise NativeDarwinDeploymentV2Error(
            "native Darwin executor configuration bytes are malformed or drifted"
        )
    from .verification_runtime_v2 import (
        NATIVE_DARWIN_V2_SEATBELT_POLICY_PROFILE,
        VERIFICATION_RUNTIME_V2_PROFILE,
        native_darwin_executor_v2_interface_digest,
        native_darwin_v2_isolation_policy_digest,
        native_darwin_v2_network_policy_digest,
        native_darwin_v2_resource_policy_digest,
        native_darwin_v2_seatbelt_policy_digest,
        verification_runtime_v2_implementation_digest,
    )

    launcher = configuration["launcher_python"]
    coordinator = capture_native_darwin_coordinator_executable_v2()
    record = NativeDarwinExecutorDeploymentConfigurationV2(
        operating_system=VerifierOperatingSystem.DARWIN,
        architecture=type(selected).native_machine,
        executor_interface_version=type(selected).interface_version,
        executor_interface_digest=native_darwin_executor_v2_interface_digest(),
        executor_implementation_digest=type(selected).implementation_digest(),
        executor_configuration_digest=selected.configuration_digest,
        executor_configuration=configuration,
        executor_policy_digest=selected.policy.digest,
        launcher_executable_path=launcher["path"],
        launcher_executable_digest=launcher["digest"],
        runner_profile=VERIFICATION_RUNTIME_V2_PROFILE,
        runner_implementation_digest=verification_runtime_v2_implementation_digest(),
        runner_executable_path=coordinator.absolute_path,
        runner_executable_digest=coordinator.content_digest,
        isolation_backend=type(selected).isolation_backend,
        memory_semantics=type(selected).memory_semantics,
        seatbelt_interface=NATIVE_DARWIN_SEATBELT_INTERFACE_V2,
        seatbelt_policy_profile=NATIVE_DARWIN_V2_SEATBELT_POLICY_PROFILE,
        seatbelt_policy_digest=native_darwin_v2_seatbelt_policy_digest(selected),
        isolation_policy_digest=native_darwin_v2_isolation_policy_digest(selected),
        resource_policy_digest=native_darwin_v2_resource_policy_digest(selected),
        network_policy_digest=native_darwin_v2_network_policy_digest(selected),
    ).with_digest()
    return record


def reconstruct_native_darwin_executor_v2(
    deployment_configuration: NativeDarwinExecutorDeploymentConfigurationV2,
) -> NativeDarwinExecutorV2:
    """Reconstruct only the exact retained Darwin executor configuration."""

    if type(deployment_configuration) is not (
        NativeDarwinExecutorDeploymentConfigurationV2
    ):
        raise NativeDarwinDeploymentV2Error(
            "native Darwin reconstruction requires an exact configuration record"
        )
    try:
        deployment_configuration.require_valid_digest()
        configuration = deployment_configuration.executor_configuration
        executor_type = {
            "arm64": NativeDarwinExecutorV2Arm64,
            "x86_64": NativeDarwinExecutorV2X86_64,
        }[deployment_configuration.architecture]
        policy = NativeDarwinExecutorV2Policy(**dict(configuration["policy"]))
        bindings = {
            item["alias"]: NativeDarwinExecutableBindingV2(
                path=Path(item["path"]),
                digest=item["digest"],
                runtime_read_paths=tuple(
                    Path(identity["path"])
                    for identity in item["runtime_read_paths"]
                ),
                runtime_execute_paths=tuple(
                    Path(identity["path"])
                    for identity in item["runtime_execute_paths"]
                ),
            )
            for item in configuration["executable_bindings"]
        }
        executor = executor_type(
            executable_bindings=bindings,
            execution_roots=tuple(
                Path(item["path"])
                for item in configuration["execution_roots"]
            ),
            launcher_python=Path(configuration["launcher_python"]["path"]),
            launcher_runtime_read_paths=tuple(
                Path(item["path"])
                for item in configuration["launcher_runtime_read_paths"]
            ),
            launcher_runtime_execute_paths=tuple(
                Path(item["path"])
                for item in configuration["launcher_runtime_execute_paths"]
            ),
            policy=policy,
        )
        observed = native_darwin_executor_deployment_configuration_v2(executor)
    except Exception as exc:
        raise NativeDarwinDeploymentV2Error(
            "native Darwin executor cannot be reconstructed from the retained record"
        ) from exc
    if observed != deployment_configuration:
        raise NativeDarwinDeploymentV2Error(
            "native Darwin executor cannot be reconstructed because the observed "
            "deployment differs from the retained record"
        )
    return executor


def _native_darwin_verification_critical_file_sources_v2(
    *,
    executor: NativeDarwinExecutorV2,
    configuration: NativeDarwinExecutorDeploymentConfigurationV2,
    coordinator_runtime_files: tuple[tuple[str, Path], ...],
    additional_critical_files: tuple[tuple[str, Path], ...],
) -> tuple[tuple[str, Path], ...]:
    """Compose one nonduplicative exact-file inventory for environment capture.

    A physical file can legitimately serve both the executor and coordinator;
    the GF(2) profile deliberately uses one exact Python for validation,
    reproduction, and coordination. Such a file is represented once under its
    required coordinator role. Candidate validation still checks configured
    executor coverage independently by exact path and digest. Duplicate
    coordinator or caller-added declarations fail closed.
    """

    selected = _exact_native_darwin_executor(executor)
    if type(configuration) is not NativeDarwinExecutorDeploymentConfigurationV2:
        raise NativeDarwinDeploymentV2Error(
            "native Darwin critical-file composition requires an exact configuration"
        )
    configured_aliases = tuple(
        item["alias"]
        for item in configuration.executor_configuration["executable_bindings"]
    )
    inventory_by_path: dict[str, NativeDarwinCriticalFileV2] = {}
    for alias in configured_aliases:
        for item in selected.deployment_critical_file_inventory(alias):
            previous = inventory_by_path.get(item.path)
            if previous is not None:
                if (
                    previous.digest != item.digest
                    or previous.size != item.size
                    or previous.mode != item.mode
                ):
                    raise NativeDarwinDeploymentV2Error(
                        "native Darwin executor critical-file identities conflict"
                    )
                if item.execute_permitted and not previous.execute_permitted:
                    inventory_by_path[item.path] = NativeDarwinCriticalFileV2(
                        path=previous.path,
                        digest=previous.digest,
                        size=previous.size,
                        mode=previous.mode,
                        execute_permitted=True,
                    )
                continue
            inventory_by_path[item.path] = item
    # Roles participate in the path-independent toolchain digest. Assign them
    # by content/behavior identity rather than absolute-path order, so moving
    # an otherwise identical installation cannot silently change that digest.
    # Equal keys are intentionally interchangeable: their emitted role/content
    # pairs are identical even if the deployment-specific paths trade places.
    ordered_inventory = tuple(
        sorted(
            inventory_by_path.values(),
            key=lambda item: (
                item.digest,
                item.size,
                bool(item.mode & 0o111),
                item.execute_permitted,
            ),
        )
    )
    executor_sources = tuple(
        (f"executor-closure-{index:06d}", Path(item.path))
        for index, item in enumerate(ordered_inventory, start=1)
    )

    if (
        type(coordinator_runtime_files) is not tuple
        or len(coordinator_runtime_files) < 2
        or any(
            type(item) is not tuple
            or len(item) != 2
            or type(item[0]) is not str
            or type(item[1]) is not type(Path())
            for item in coordinator_runtime_files
        )
    ):
        raise NativeDarwinDeploymentV2Error(
            "coordinator_runtime_files must be a nontrivial exact tuple"
        )
    coordinator_roles = tuple(item[0] for item in coordinator_runtime_files)
    if (
        coordinator_roles != tuple(sorted(coordinator_roles))
        or len(set(coordinator_roles)) != len(coordinator_roles)
        or coordinator_roles.count(NATIVE_DARWIN_COORDINATOR_EXECUTABLE_ROLE_V2) != 1
        or not any(
            role.startswith(NATIVE_DARWIN_COORDINATOR_RUNTIME_ROLE_PREFIX_V2)
            for role in coordinator_roles
        )
        or any(
            role != NATIVE_DARWIN_COORDINATOR_EXECUTABLE_ROLE_V2
            and not role.startswith(NATIVE_DARWIN_COORDINATOR_RUNTIME_ROLE_PREFIX_V2)
            for role in coordinator_roles
        )
    ):
        raise NativeDarwinDeploymentV2Error(
            "coordinator runtime roles must be sorted, unique, and exact"
        )
    coordinator_by_role = dict(coordinator_runtime_files)
    if coordinator_by_role[NATIVE_DARWIN_COORDINATOR_EXECUTABLE_ROLE_V2] != Path(
        configuration.runner_executable_path
    ):
        raise NativeDarwinDeploymentV2Error(
            "coordinator runtime names another runner executable"
        )
    if type(additional_critical_files) is not tuple or any(
        type(item) is not tuple
        or len(item) != 2
        or type(item[0]) is not str
        or type(item[1]) is not type(Path())
        for item in additional_critical_files
    ):
        raise NativeDarwinDeploymentV2Error(
            "additional critical files must contain exact (role, Path) tuples"
        )

    def exact_path(path: Path, *, label: str) -> Path:
        try:
            resolved = path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise NativeDarwinDeploymentV2Error(f"{label} does not resolve") from exc
        if path.is_symlink() or resolved != path:
            raise NativeDarwinDeploymentV2Error(
                f"{label} must use one canonical non-symlink path"
            )
        return resolved

    by_path: dict[Path, tuple[str, Path, str]] = {}
    for role, path in executor_sources:
        resolved = exact_path(path, label="executor critical file")
        by_path[resolved] = (role, resolved, "executor")
    for role, path in coordinator_runtime_files:
        resolved = exact_path(path, label="coordinator runtime file")
        previous = by_path.get(resolved)
        if previous is not None and previous[2] != "executor":
            raise NativeDarwinDeploymentV2Error(
                "native Darwin coordinator runtime contains a duplicate path"
            )
        # One shared physical file gets one inventory record. Preserve the
        # coordinator role required by the environment schema; configured-file
        # coverage is separately enforced by exact path and digest.
        by_path[resolved] = (role, resolved, "coordinator")
    for role, path in additional_critical_files:
        resolved = exact_path(path, label="additional critical file")
        if resolved in by_path:
            raise NativeDarwinDeploymentV2Error(
                "native Darwin additional critical files contain a duplicate path"
            )
        by_path[resolved] = (role, resolved, "additional")
    sources = tuple(
        sorted(
            ((role, path) for role, path, _kind in by_path.values()),
            key=lambda item: (item[0], item[1].as_posix()),
        )
    )
    roles = tuple(role for role, _path in sources)
    if len(roles) != len(set(roles)):
        raise NativeDarwinDeploymentV2Error(
            "native Darwin critical closure contains duplicate roles"
        )
    return sources


def native_darwin_verification_critical_file_sources_v2(
    *,
    executor: NativeDarwinExecutorV2,
    coordinator_runtime_files: tuple[tuple[str, Path], ...],
    additional_critical_files: tuple[tuple[str, Path], ...] = (),
) -> tuple[tuple[str, Path], ...]:
    """Return the exact authority-inert source inventory used by capture."""

    selected = _exact_native_darwin_executor(executor)
    configuration = native_darwin_executor_deployment_configuration_v2(selected)
    return _native_darwin_verification_critical_file_sources_v2(
        executor=selected,
        configuration=configuration,
        coordinator_runtime_files=coordinator_runtime_files,
        additional_critical_files=additional_critical_files,
    )


def _native_darwin_runtime_closure_digest_v2(
    configuration: NativeDarwinExecutorDeploymentConfigurationV2,
    environment: NativeDarwinVerificationEnvironmentManifestV2,
) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": NATIVE_DARWIN_RUNTIME_CLOSURE_V2_PROFILE,
                "deployment_configuration_record_digest": (
                    configuration.configuration_record_digest
                ),
                "environment_manifest_digest": environment.environment_manifest_digest,
                "critical_files": [
                    {
                        "role": item.role,
                        "absolute_path": item.absolute_path,
                        "content_digest": item.content_digest,
                        "executable": item.executable,
                    }
                    for item in environment.critical_files
                ],
            }
        )
    )


def capture_native_darwin_verifier_candidate_v2(
    *,
    profile_id: str,
    profile_version: int,
    executor: NativeDarwinExecutorV2,
    validator_registry: ValidatorRegistry,
    acceptance_policy: AcceptancePolicy,
    operational_corpus_bundle: object,
    coordinator_runtime_files: tuple[tuple[str, Path], ...],
    additional_critical_files: tuple[tuple[str, Path], ...] = (),
    additional_core_component_digests: tuple[str, ...] = (),
    additional_domain_component_digests: tuple[str, ...] = (),
) -> NativeDarwinVerifierCandidateV2:
    """Capture and compose one current authority-inert native Darwin candidate."""

    if type(profile_id) is not str or _IDENTITY_TOKEN_RE.fullmatch(profile_id) is None:
        raise NativeDarwinDeploymentV2Error("native Darwin profile_id is not canonical")
    if type(profile_version) is not int or profile_version < 1:
        raise NativeDarwinDeploymentV2Error(
            "native Darwin profile_version must be positive"
        )
    selected = _exact_native_darwin_executor(executor)
    for record, expected, label in (
        (validator_registry, ValidatorRegistry, "validator registry"),
        (acceptance_policy, AcceptancePolicy, "acceptance policy"),
    ):
        if type(record) is not expected:
            raise NativeDarwinDeploymentV2Error(f"{label} has an inexact type")
        try:
            record.require_valid_digest()
        except Exception as exc:
            raise NativeDarwinDeploymentV2Error(f"{label} is malformed") from exc
    if acceptance_policy.validator_registry_digest != validator_registry.digest:
        raise NativeDarwinDeploymentV2Error(
            "native Darwin acceptance policy names another validator registry"
        )
    from .verification_operational_qualification_v2 import (
        OperationalQualificationCorpusBundleV2,
        review_operational_qualification_corpus_v2,
    )
    from .verification_runtime_v2 import (
        native_darwin_executor_v2_interface_digest,
        native_darwin_v2_required_profile_component_digests,
        verification_runtime_v2_implementation_digest,
    )

    if type(operational_corpus_bundle) is not OperationalQualificationCorpusBundleV2:
        raise NativeDarwinDeploymentV2Error(
            "native Darwin operational corpus bundle has an inexact type"
        )
    try:
        corpus = review_operational_qualification_corpus_v2(
            operational_corpus_bundle
        )
    except Exception as exc:
        raise NativeDarwinDeploymentV2Error(
            "native Darwin operational corpus is malformed"
        ) from exc
    if (
        corpus.validator_registry != validator_registry
        or corpus.acceptance_policy != acceptance_policy
    ):
        raise NativeDarwinDeploymentV2Error(
            "native Darwin operational corpus names another policy or registry"
        )
    operational_checkers = tuple(
        sorted({item.executable_digest for item in corpus.command_specs})
    )
    reproduction_checkers = tuple(
        sorted(set(corpus.reproduction_only_checker_bindings.values()))
    )
    if set(operational_checkers).intersection(reproduction_checkers):
        raise NativeDarwinDeploymentV2Error(
            "native Darwin checker partitions overlap"
        )
    checkers = tuple(sorted({*operational_checkers, *reproduction_checkers}))
    configured_bindings = {
        item["alias"]: item["digest"]
        for item in json.loads(selected.configuration_bytes)["executable_bindings"]
    }
    for spec in corpus.command_specs:
        if configured_bindings.get(spec.executable_alias) != spec.executable_digest:
            raise NativeDarwinDeploymentV2Error(
                "operational checker differs from the exact Darwin binding"
            )
    for alias, digest in corpus.reproduction_only_checker_bindings.items():
        if configured_bindings.get(alias) != digest:
            raise NativeDarwinDeploymentV2Error(
                "reproduction checker differs from the exact Darwin binding"
            )
    if (
        configured_bindings.get(corpus.timeout_control_executable_alias)
        != corpus.timeout_control_executable_digest
    ):
        raise NativeDarwinDeploymentV2Error(
            "timeout checker differs from the exact Darwin binding"
        )

    configuration = native_darwin_executor_deployment_configuration_v2(selected)
    # Directory-backed closures stay represented by their exact tree identities
    # in the configuration. Direct files are flattened here, with legitimate
    # executor/coordinator sharing represented once under the required
    # coordinator role.
    critical = _native_darwin_verification_critical_file_sources_v2(
        executor=selected,
        configuration=configuration,
        coordinator_runtime_files=coordinator_runtime_files,
        additional_critical_files=additional_critical_files,
    )
    try:
        environment = capture_native_darwin_verification_environment_v2(
            critical_files=critical,
            isolation_backend=type(selected).isolation_backend,
            executor_interface_digest=native_darwin_executor_v2_interface_digest(),
            executor_implementation_digest=type(selected).implementation_digest(),
            executor_configuration_digest=selected.configuration_digest,
            coordinator_runtime_implementation_digest=(
                verification_runtime_v2_implementation_digest()
            ),
        )
    except NativeDarwinVerificationEnvironmentV2Error as exc:
        raise NativeDarwinDeploymentV2Error(
            "native Darwin critical environment capture failed"
        ) from exc
    runtime_closure_digest = _native_darwin_runtime_closure_digest_v2(
        configuration, environment
    )
    registry_implementations = _registry_implementation_digests(validator_registry)
    mandatory_core = {
        *native_darwin_v2_required_profile_component_digests(selected),
        *_framework_issuer_digests(validator_registry),
    }
    for collection, label in (
        (additional_core_component_digests, "additional core components"),
        (additional_domain_component_digests, "additional domain components"),
    ):
        _require_digest_tuple(collection, field=label, nonempty=False)
    core = tuple(sorted({*mandatory_core, *additional_core_component_digests}))
    domain = tuple(
        sorted(
            {
                *checkers,
                *registry_implementations,
                *additional_domain_component_digests,
            }.difference(core)
        )
    )
    profile = VerifierProfileV2(
        profile_id=profile_id,
        profile_version=profile_version,
        assurance_tier=VerifierAssuranceTier.BASELINE,
        operating_system=VerifierOperatingSystem.DARWIN,
        architecture=type(selected).native_machine,
        isolation_backend=type(selected).isolation_backend,
        executor_interface_digest=configuration.executor_interface_digest,
        executor_implementation_digest=type(selected).implementation_digest(),
        runner_implementation_digest=verification_runtime_v2_implementation_digest(),
        critical_component_digests=tuple(sorted({*core, *domain})),
        toolchain_manifest_digest=environment.toolchain_manifest_digest,
        checker_identity_digests=checkers,
        validator_registry_digest=validator_registry.digest,
        verification_policy_digest=acceptance_policy.digest,
        isolation_policy_digest=configuration.isolation_policy_digest,
        resource_policy_digest=configuration.resource_policy_digest,
        network_policy_digest=configuration.network_policy_digest,
        required_capabilities=BASELINE_VERIFIER_CAPABILITIES,
    ).with_digest()
    return NativeDarwinVerifierCandidateV2(
        profile=profile,
        deployment_configuration=configuration,
        environment_manifest=environment,
        deployment_configuration_record_digest=(
            configuration.configuration_record_digest
        ),
        deployment_configuration_digest=selected.configuration_digest,
        environment_manifest_digest=environment.environment_manifest_digest,
        toolchain_manifest_digest=environment.toolchain_manifest_digest,
        runtime_closure_digest=runtime_closure_digest,
        validator_registry=validator_registry,
        acceptance_policy=acceptance_policy,
        operational_corpus_digest=corpus.corpus_digest,
        operational_validator_checker_identity_digests=operational_checkers,
        reproduction_only_checker_identity_digests=reproduction_checkers,
        reproducer_executable_bindings=corpus.reproducer_executable_bindings,
        core_component_digests=core,
        domain_component_digests=domain,
    ).with_digest()


def review_native_darwin_runtime_closure_v2(
    *,
    candidate: NativeDarwinVerifierCandidateV2,
    closure_basis_artifacts: tuple[
        tuple[NativeDarwinRuntimeClosureBasisV2, bytes], ...
    ],
    external_closure_evidence: tuple[bytes, ...],
    reviewer_conclusion: NativeDarwinDeploymentReviewConclusionV2,
    reviewed_by: str,
    reviewed_at: str,
    reviewer_statement: str,
) -> NativeDarwinRuntimeClosureReviewV2:
    """Bind declarative and corroborating closure bytes to one candidate."""

    if type(candidate) is not NativeDarwinVerifierCandidateV2:
        raise NativeDarwinDeploymentV2Error(
            "native Darwin closure review requires an exact V2 candidate"
        )
    if (
        type(closure_basis_artifacts) is not tuple
        or not closure_basis_artifacts
        or any(
            type(item) is not tuple
            or len(item) != 2
            or type(item[0]) is not NativeDarwinRuntimeClosureBasisV2
            or type(item[1]) is not bytes
            for item in closure_basis_artifacts
        )
    ):
        raise NativeDarwinDeploymentV2Error(
            "native Darwin closure bases must be nonempty exact (basis, bytes) tuples"
        )
    bases = tuple(item[0].value for item in closure_basis_artifacts)
    if bases != tuple(sorted(set(bases))):
        raise NativeDarwinDeploymentV2Error(
            "native Darwin closure bases must be basis-sorted without duplicates"
        )
    if (
        type(external_closure_evidence) is not tuple
        or not external_closure_evidence
        or any(type(payload) is not bytes for payload in external_closure_evidence)
    ):
        raise NativeDarwinDeploymentV2Error(
            "native Darwin external closure evidence must be a nonempty bytes tuple"
        )
    payloads = tuple(item[1] for item in closure_basis_artifacts) + (
        external_closure_evidence
    )
    if (
        len(payloads)
        > MAX_NATIVE_DARWIN_RUNTIME_CLOSURE_EVIDENCE_ARTIFACTS_V2
        or sum(len(payload) for payload in payloads)
        > MAX_NATIVE_DARWIN_EXTERNAL_EVIDENCE_TOTAL_V2_BYTES
    ):
        raise NativeDarwinDeploymentV2Error(
            "native Darwin runtime closure evidence exceeds its bounded contract"
        )
    digests = tuple(
        _external_evidence_digest(payload, field=f"runtime closure artifact {index}")
        for index, payload in enumerate(payloads, start=1)
    )
    if len(set(digests)) != len(digests):
        raise NativeDarwinDeploymentV2Error(
            "native Darwin runtime closure evidence must use distinct artifacts"
        )
    try:
        candidate.require_valid_digest()
        exact_candidate = NativeDarwinVerifierCandidateV2.from_dict(
            candidate.to_dict()
        )
        basis_count = len(closure_basis_artifacts)
        review = NativeDarwinRuntimeClosureReviewV2(
            candidate=exact_candidate,
            candidate_digest=exact_candidate.candidate_digest,
            profile_digest=exact_candidate.profile.profile_digest,
            deployment_configuration_record_digest=(
                exact_candidate.deployment_configuration_record_digest
            ),
            deployment_configuration_digest=(
                exact_candidate.deployment_configuration_digest
            ),
            environment_manifest_digest=exact_candidate.environment_manifest_digest,
            runtime_closure_digest=exact_candidate.runtime_closure_digest,
            environment_inventory_digest=(
                _native_darwin_environment_inventory_digest_v2(exact_candidate)
            ),
            configured_runtime_inventory_digest=(
                _native_darwin_configured_runtime_inventory_digest_v2(
                    exact_candidate
                )
            ),
            closure_basis_evidence=tuple(
                NativeDarwinRuntimeClosureBasisEvidenceV2(
                    basis=basis,
                    closure_manifest_digest=digest,
                )
                for (basis, _payload), digest in zip(
                    closure_basis_artifacts,
                    digests[:basis_count],
                    strict=True,
                )
            ),
            external_closure_evidence_digests=tuple(
                sorted(digests[basis_count:])
            ),
            reviewer_conclusion=reviewer_conclusion,
            reviewed_by=reviewed_by,
            reviewed_at=reviewed_at,
            reviewer_statement=reviewer_statement,
        ).with_digest()
        review.require_valid_digest()
        if NativeDarwinRuntimeClosureReviewV2.from_dict(review.to_dict()) != review:
            raise NativeDarwinDeploymentV2Error(
                "native Darwin runtime closure review is not canonical"
            )
        return review
    except NativeDarwinDeploymentV2Error:
        raise
    except Exception as exc:
        raise NativeDarwinDeploymentV2Error(
            "native Darwin runtime closure review is incomplete or misbound"
        ) from exc


def review_native_darwin_verifier_deployment_v2(
    *,
    candidate: NativeDarwinVerifierCandidateV2,
    qualification_archive: QualificationBundleArchiveV2,
    qualification_output_manifest: object,
    environment_evidence: bytes,
    toolchain_closure_evidence: bytes,
    containment_evidence: bytes,
    runner_signing_evidence: bytes,
    seatbelt_policy_review_evidence: bytes,
    operator_installation_execution_evidence: bytes,
    evidence_storage_durability_custody: bytes,
    lifecycle_cleanup_recovery_evidence: bytes,
    operational_monitoring_plan: bytes,
    runtime_closure_review: NativeDarwinRuntimeClosureReviewV2,
    reviewer_conclusion: NativeDarwinDeploymentReviewConclusionV2,
    reviewed_by: str,
    reviewed_at: str,
    reviewer_statement: str,
) -> ReviewedNativeDarwinVerifierDeploymentV2:
    """Strictly review one exact qualified native-Darwin baseline candidate.

    All categorized external evidence enters this boundary as actual bytes; the
    record derives their identities instead of accepting caller-asserted
    digests.  The result remains review evidence only and creates no approval,
    activation, or authority-state mutation.
    """

    if type(candidate) is not NativeDarwinVerifierCandidateV2:
        raise NativeDarwinDeploymentV2Error(
            "native Darwin review requires an exact V2 candidate"
        )
    if type(qualification_archive) is not QualificationBundleArchiveV2:
        raise NativeDarwinDeploymentV2Error(
            "native Darwin review requires an exact qualification archive wrapper"
        )
    if type(runtime_closure_review) is not NativeDarwinRuntimeClosureReviewV2:
        raise NativeDarwinDeploymentV2Error(
            "runtime_closure_review must be an exact typed V2 review"
        )
    from .verification_native_darwin_operator_v2 import (
        NativeDarwinQualificationOutputManifestV2,
        native_darwin_qualification_operator_v2_implementation_digest,
    )

    if (
        type(qualification_output_manifest)
        is not NativeDarwinQualificationOutputManifestV2
    ):
        raise NativeDarwinDeploymentV2Error(
            "native Darwin review requires one exact completed-output manifest"
        )
    evidence_payloads = (
        environment_evidence,
        toolchain_closure_evidence,
        containment_evidence,
        runner_signing_evidence,
        seatbelt_policy_review_evidence,
        operator_installation_execution_evidence,
        evidence_storage_durability_custody,
        lifecycle_cleanup_recovery_evidence,
        operational_monitoring_plan,
    )
    if any(type(payload) is not bytes for payload in evidence_payloads):
        raise NativeDarwinDeploymentV2Error(
            "native Darwin external evidence artifacts must be exact bytes"
        )
    if sum(len(payload) for payload in evidence_payloads) > (
        MAX_NATIVE_DARWIN_EXTERNAL_EVIDENCE_TOTAL_V2_BYTES
    ):
        raise NativeDarwinDeploymentV2Error(
            "native Darwin external evidence exceeds its aggregate byte boundary"
        )
    evidence_digests = tuple(
        _external_evidence_digest(
            payload,
            field=f"external evidence artifact {index}",
        )
        for index, payload in enumerate(evidence_payloads, start=1)
    )
    if len(set(evidence_digests)) != len(evidence_digests):
        raise NativeDarwinDeploymentV2Error(
            "native Darwin categorized external evidence must use distinct artifacts"
        )
    if (
        reviewer_conclusion
        is not NativeDarwinDeploymentReviewConclusionV2.COMPLETE_FOR_BASELINE
    ):
        raise NativeDarwinDeploymentV2Error(
            "native Darwin review can issue only a complete baseline conclusion"
        )

    try:
        candidate.require_valid_digest()
        exact_candidate = NativeDarwinVerifierCandidateV2.from_dict(
            candidate.to_dict()
        )
        runtime_closure_review.require_valid_digest()
        exact_closure_review = NativeDarwinRuntimeClosureReviewV2.from_dict(
            runtime_closure_review.to_dict()
        )
        qualification_output_manifest.require_valid_digest()
        exact_output_manifest = (
            NativeDarwinQualificationOutputManifestV2.from_dict(
                qualification_output_manifest.to_dict()
            )
        )
        if (
            exact_closure_review != runtime_closure_review
            or exact_closure_review.candidate != exact_candidate
        ):
            raise NativeDarwinDeploymentV2Error(
                "native Darwin runtime closure review names another candidate"
            )
        if exact_output_manifest != qualification_output_manifest:
            raise NativeDarwinDeploymentV2Error(
                "native Darwin completion manifest is not one canonical exact record"
            )
        if (
            exact_output_manifest.operator_implementation_digest
            != native_darwin_qualification_operator_v2_implementation_digest()
        ):
            raise NativeDarwinDeploymentV2Error(
                "native Darwin completion manifest names a different operator "
                "implementation"
            )
        exact_candidate.require_valid_digest()
        if exact_candidate != candidate:
            raise NativeDarwinDeploymentV2Error(
                "native Darwin candidate is not one canonical exact record"
            )
        archive = QualificationBundleArchiveV2(
            archive_bytes=qualification_archive.archive_bytes,
            archive_digest=qualification_archive.archive_digest,
            manifest_digest=qualification_archive.manifest_digest,
            bundle_kind=qualification_archive.bundle_kind,
            size_bytes=qualification_archive.size_bytes,
        )
        if archive.bundle_kind != NATIVE_DARWIN_QUALIFICATION_BUNDLE_KIND_V2:
            raise NativeDarwinDeploymentV2Error(
                "native Darwin review cannot consume another qualification kind"
            )
        bundle = import_native_darwin_qualification_bundle_archive_v2(archive)
        report = bundle.report
        review = ReviewedNativeDarwinVerifierDeploymentV2(
            candidate=exact_candidate,
            candidate_digest=exact_candidate.candidate_digest,
            profile_digest=exact_candidate.profile.profile_digest,
            assurance_tier=VerifierAssuranceTier.BASELINE,
            operating_system=VerifierOperatingSystem.DARWIN,
            architecture=exact_candidate.profile.architecture,
            isolation_backend=exact_candidate.profile.isolation_backend,
            deployment_configuration_record_digest=(
                exact_candidate.deployment_configuration_record_digest
            ),
            deployment_configuration_digest=(
                exact_candidate.deployment_configuration_digest
            ),
            environment_manifest_digest=(
                exact_candidate.environment_manifest_digest
            ),
            toolchain_manifest_digest=exact_candidate.toolchain_manifest_digest,
            runtime_closure_digest=exact_candidate.runtime_closure_digest,
            runtime_closure_review=exact_closure_review,
            runtime_closure_review_digest=(
                exact_closure_review.runtime_closure_review_digest
            ),
            qualification_output_manifest=exact_output_manifest.to_dict(),
            qualification_output_manifest_digest=(
                exact_output_manifest.output_manifest_digest
            ),
            operational_corpus_digest=exact_candidate.operational_corpus_digest,
            operational_validator_checker_identity_digests=(
                exact_candidate.operational_validator_checker_identity_digests
            ),
            reproduction_only_checker_identity_digests=(
                exact_candidate.reproduction_only_checker_identity_digests
            ),
            qualification_archive_kind=archive.bundle_kind,
            qualification_archive_digest=archive.archive_digest,
            qualification_archive_manifest_digest=archive.manifest_digest,
            qualification_report=report,
            qualification_report_digest=report.report_digest,
            operational_qualification_report_digest=(
                report.operational_qualification_report_digest
            ),
            operational_qualification_archive_digest=(
                report.operational_qualification_archive_digest
            ),
            capability_report_digest=report.capability_report_digest,
            qualification_suite_digest=report.qualification_suite_digest,
            qualification_evidence_digests=report.evidence_digests,
            qualification_identity_blob_digests=report.identity_blob_digests,
            verified_capabilities=report.verified_capabilities,
            environment_evidence_digest=evidence_digests[0],
            toolchain_closure_evidence_digest=evidence_digests[1],
            containment_evidence_digest=evidence_digests[2],
            runner_signing_evidence_digest=evidence_digests[3],
            seatbelt_policy_review_evidence_digest=evidence_digests[4],
            operator_installation_execution_evidence_digest=evidence_digests[5],
            evidence_storage_durability_custody_digest=evidence_digests[6],
            lifecycle_cleanup_recovery_evidence_digest=evidence_digests[7],
            operational_monitoring_plan_digest=evidence_digests[8],
            runtime_closure_evidence_digests=tuple(
                sorted(
                    {
                        *(
                            item.closure_manifest_digest
                            for item in exact_closure_review.closure_basis_evidence
                        ),
                        *exact_closure_review.external_closure_evidence_digests,
                    }
                )
            ),
            retained_external_evidence_digests=tuple(
                sorted(
                    {
                        *evidence_digests,
                        *(
                            item.closure_manifest_digest
                            for item in exact_closure_review.closure_basis_evidence
                        ),
                        *exact_closure_review.external_closure_evidence_digests,
                    }
                )
            ),
            reviewer_conclusion=reviewer_conclusion,
            reviewed_by=reviewed_by,
            reviewed_at=reviewed_at,
            reviewer_statement=reviewer_statement,
        ).with_digest()
        review.require_valid_digest()
        return review
    except NativeDarwinDeploymentV2Error:
        raise
    except Exception as exc:
        raise NativeDarwinDeploymentV2Error(
            "native Darwin qualification archive is malformed, mutated, or "
            "bound to another candidate"
        ) from exc


NativeDarwinDeploymentRecord = (
    NativeDarwinExecutorDeploymentConfigurationV2
    | NativeDarwinVerifierCandidateV2
    | NativeDarwinRuntimeClosureReviewV2
    | ReviewedNativeDarwinVerifierDeploymentV2
)

_RecordT = TypeVar("_RecordT", bound=StrictModel)


def _record_bytes(record: object, expected: type[_RecordT]) -> bytes:
    if type(record) is not expected:
        raise NativeDarwinDeploymentV2Error(
            f"serialization requires an exact {expected.__name__}"
        )
    try:
        record.require_valid_digest()  # type: ignore[union-attr]
        payload = canonical_json_bytes(record.to_dict())  # type: ignore[union-attr]
    except Exception as exc:
        raise NativeDarwinDeploymentV2Error(
            f"{expected.__name__} cannot be serialized safely"
        ) from exc
    if not payload or len(payload) > MAX_NATIVE_DARWIN_DEPLOYMENT_RECORD_BYTES:
        raise NativeDarwinDeploymentV2Error(
            f"{expected.__name__} serialization exceeds its byte boundary"
        )
    return payload


def native_darwin_executor_deployment_configuration_v2_bytes(
    configuration: NativeDarwinExecutorDeploymentConfigurationV2,
) -> bytes:
    """Return exact canonical bytes for one valid retained configuration."""

    return _record_bytes(
        configuration, NativeDarwinExecutorDeploymentConfigurationV2
    )


def native_darwin_verifier_candidate_v2_bytes(
    candidate: NativeDarwinVerifierCandidateV2,
) -> bytes:
    """Return exact canonical bytes for one valid authority-inert candidate."""

    return _record_bytes(candidate, NativeDarwinVerifierCandidateV2)


def native_darwin_runtime_closure_review_v2_bytes(
    review: NativeDarwinRuntimeClosureReviewV2,
) -> bytes:
    """Return exact canonical bytes for one typed closure review."""

    return _record_bytes(review, NativeDarwinRuntimeClosureReviewV2)


def reviewed_native_darwin_verifier_deployment_v2_bytes(
    deployment: ReviewedNativeDarwinVerifierDeploymentV2,
) -> bytes:
    """Return exact canonical bytes for one authority-inert external review."""

    return _record_bytes(deployment, ReviewedNativeDarwinVerifierDeploymentV2)


def native_darwin_deployment_record_bytes(
    record: NativeDarwinDeploymentRecord,
) -> bytes:
    """Return canonical bytes for one exact record in the additive Darwin union."""

    for expected in (
        NativeDarwinExecutorDeploymentConfigurationV2,
        NativeDarwinVerifierCandidateV2,
        NativeDarwinRuntimeClosureReviewV2,
        ReviewedNativeDarwinVerifierDeploymentV2,
    ):
        if type(record) is expected:
            return _record_bytes(record, expected)
    raise NativeDarwinDeploymentV2Error(
        "serialization requires one exact native Darwin deployment record"
    )


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate native Darwin deployment JSON key")
        result[key] = value
    return result


def _bounded_int(value: str) -> int:
    if len(value) > 32:
        raise ValueError("native Darwin deployment integer exceeds its boundary")
    return int(value)


def _reject_json_value(value: str) -> float:
    raise ValueError(f"unsupported native Darwin deployment JSON value {value!r}")


def _require_raw_json_bounds(payload: bytes) -> None:
    depth = 0
    structural_tokens = 0
    in_string = False
    escaped = False
    for byte in payload:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):
            depth += 1
            structural_tokens += 1
            if depth > _MAX_JSON_DEPTH + 1:
                raise NativeDarwinDeploymentV2Error(
                    "native Darwin deployment JSON exceeds its depth boundary"
                )
        elif byte in (0x7D, 0x5D):
            depth -= 1
            if depth < 0:
                return
        elif byte in (0x3A, 0x2C):
            structural_tokens += 1
        if structural_tokens > 2 * _MAX_JSON_ITEMS:
            raise NativeDarwinDeploymentV2Error(
                "native Darwin deployment JSON exceeds its structural boundary"
            )


def _require_json_bounds(value: object) -> None:
    pending: list[tuple[object, int]] = [(value, 0)]
    items = 0
    while pending:
        current, depth = pending.pop()
        if depth > _MAX_JSON_DEPTH:
            raise NativeDarwinDeploymentV2Error(
                "native Darwin deployment JSON exceeds its depth boundary"
            )
        items += 1
        if items > _MAX_JSON_ITEMS:
            raise NativeDarwinDeploymentV2Error(
                "native Darwin deployment JSON exceeds its item boundary"
            )
        if type(current) is dict:
            for key, item in current.items():
                if type(key) is not str:
                    raise NativeDarwinDeploymentV2Error(
                        "native Darwin deployment JSON has a non-string key"
                    )
                pending.append((item, depth + 1))
        elif type(current) is list:
            pending.extend((item, depth + 1) for item in current)
        elif current is not None and type(current) not in (str, int, bool):
            raise NativeDarwinDeploymentV2Error(
                "native Darwin deployment JSON contains an unsupported scalar"
            )


_RECORD_CLASSES: Mapping[str, type[StrictModel]] = {
    NATIVE_DARWIN_EXECUTOR_DEPLOYMENT_CONFIGURATION_V2_RECORD_TYPE: (
        NativeDarwinExecutorDeploymentConfigurationV2
    ),
    NATIVE_DARWIN_VERIFIER_CANDIDATE_V2_RECORD_TYPE: (
        NativeDarwinVerifierCandidateV2
    ),
    NATIVE_DARWIN_RUNTIME_CLOSURE_REVIEW_V2_RECORD_TYPE: (
        NativeDarwinRuntimeClosureReviewV2
    ),
    REVIEWED_NATIVE_DARWIN_VERIFIER_DEPLOYMENT_V2_RECORD_TYPE: (
        ReviewedNativeDarwinVerifierDeploymentV2
    ),
}


def parse_native_darwin_deployment_record(
    payload: bytes,
) -> NativeDarwinDeploymentRecord:
    """Strictly parse one bounded canonical record from the additive union."""

    if (
        type(payload) is not bytes
        or not payload
        or len(payload) > MAX_NATIVE_DARWIN_DEPLOYMENT_RECORD_BYTES
    ):
        raise NativeDarwinDeploymentV2Error(
            "native Darwin deployment payload is absent or excessive"
        )
    _require_raw_json_bounds(payload)
    try:
        decoded = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_unique_json_object,
            parse_int=_bounded_int,
            parse_float=_reject_json_value,
            parse_constant=_reject_json_value,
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
        raise NativeDarwinDeploymentV2Error(
            "native Darwin deployment payload is not strict bounded UTF-8 JSON"
        ) from exc
    _require_json_bounds(decoded)
    if type(decoded) is not dict or canonical_json_bytes(decoded) != payload:
        raise NativeDarwinDeploymentV2Error(
            "native Darwin deployment payload is not one canonical JSON object"
        )
    record_class = _RECORD_CLASSES.get(decoded.get("record_type"))
    if record_class is None:
        raise NativeDarwinDeploymentV2Error(
            "native Darwin deployment record type is unsupported"
        )
    try:
        result = record_class.from_dict(decoded)
        result.require_valid_digest()
    except Exception as exc:
        raise NativeDarwinDeploymentV2Error(
            "native Darwin deployment record is malformed or misbound"
        ) from exc
    if type(result) is not record_class:
        raise NativeDarwinDeploymentV2Error(
            "native Darwin deployment parser returned an inexact type"
        )
    return result  # type: ignore[return-value]


def _parse_exact(payload: bytes, expected: type[_RecordT]) -> _RecordT:
    result = parse_native_darwin_deployment_record(payload)
    if type(result) is not expected:
        raise NativeDarwinDeploymentV2Error(
            f"native Darwin deployment record is not an exact {expected.__name__}"
        )
    return result  # type: ignore[return-value]


def parse_native_darwin_executor_deployment_configuration_v2(
    payload: bytes,
) -> NativeDarwinExecutorDeploymentConfigurationV2:
    """Strictly parse one exact native Darwin executor configuration."""

    return _parse_exact(payload, NativeDarwinExecutorDeploymentConfigurationV2)


def parse_native_darwin_verifier_candidate_v2(
    payload: bytes,
) -> NativeDarwinVerifierCandidateV2:
    """Strictly parse one exact native Darwin verifier candidate."""

    return _parse_exact(payload, NativeDarwinVerifierCandidateV2)


def parse_native_darwin_runtime_closure_review_v2(
    payload: bytes,
) -> NativeDarwinRuntimeClosureReviewV2:
    """Strictly parse one exact typed native Darwin closure review."""

    return _parse_exact(payload, NativeDarwinRuntimeClosureReviewV2)


def parse_reviewed_native_darwin_verifier_deployment_v2(
    payload: bytes,
) -> ReviewedNativeDarwinVerifierDeploymentV2:
    """Strictly parse one exact native Darwin external review."""

    return _parse_exact(payload, ReviewedNativeDarwinVerifierDeploymentV2)


def _darwin_review_parent_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
    )


def _require_safe_darwin_review_parent(
    metadata: os.stat_result,
    *,
    require_current_owner: bool,
) -> None:
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid not in {0, os.geteuid()}
        or metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        or (require_current_owner and metadata.st_uid != os.geteuid())
    ):
        owner = "current-user-owned and " if require_current_owner else "trusted and "
        raise NativeDarwinDeploymentV2Error(
            f"native Darwin review parent must be {owner}not shared-writable"
        )


def _open_darwin_review_parent(
    path: object,
    *,
    require_current_owner: bool,
) -> tuple[Path, str, int, tuple[int, ...]]:
    if (
        type(path) is not type(Path())
        or not path.is_absolute()
        or path.as_posix().startswith("//")
        or path.name in {"", ".", ".."}
    ):
        raise NativeDarwinDeploymentV2Error(
            "native Darwin review path must be one exact absolute pathlib.Path"
        )
    descriptor: int | None = None
    try:
        parent = path.parent.resolve(strict=True)
        expected = parent.stat(follow_symlinks=False)
        _require_safe_darwin_review_parent(
            expected,
            require_current_owner=require_current_owner,
        )
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(parent, flags)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="native Darwin review parent",
        )
        observed = os.fstat(descriptor)
        _require_safe_darwin_review_parent(
            observed,
            require_current_owner=require_current_owner,
        )
        expected_identity = _darwin_review_parent_identity(expected)
        if _darwin_review_parent_identity(observed) != expected_identity:
            raise NativeDarwinDeploymentV2Error(
                "native Darwin review parent identity changed while opening"
            )
        return parent, path.name, descriptor, expected_identity
    except NativeDarwinDeploymentV2Error:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        raise
    except (OSError, ValueError) as exc:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        raise NativeDarwinDeploymentV2Error(
            "native Darwin review parent directory cannot be opened safely"
        ) from exc


def _require_darwin_review_parent_stable(
    parent: Path,
    descriptor: int,
    expected_identity: tuple[int, ...],
    *,
    require_current_owner: bool,
) -> None:
    try:
        named = parent.stat(follow_symlinks=False)
        opened = os.fstat(descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="native Darwin review parent",
        )
        _require_safe_darwin_review_parent(
            named,
            require_current_owner=require_current_owner,
        )
        _require_safe_darwin_review_parent(
            opened,
            require_current_owner=require_current_owner,
        )
    except NativeDarwinDeploymentV2Error:
        raise
    except (OSError, ValueError) as exc:
        raise NativeDarwinDeploymentV2Error(
            "native Darwin review parent identity became unavailable"
        ) from exc
    if (
        _darwin_review_parent_identity(named) != expected_identity
        or _darwin_review_parent_identity(opened) != expected_identity
    ):
        raise NativeDarwinDeploymentV2Error(
            "native Darwin review parent path was substituted"
        )


def _darwin_review_file_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_nlink,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _require_committed_darwin_deployment_file(metadata: os.stat_result) -> None:
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or metadata.st_nlink != 1
        or stat.S_IMODE(metadata.st_mode) != 0o400
        or not 0 < metadata.st_size <= MAX_NATIVE_DARWIN_DEPLOYMENT_RECORD_BYTES
    ):
        raise NativeDarwinDeploymentV2Error(
            "native Darwin deployment file must be one current-user-owned mode-0400 "
            "single-link regular inode within bounds"
        )


def _write_native_darwin_deployment_file(
    path: Path,
    payload: bytes,
    *,
    label: str,
) -> Path:
    """Exclusively publish one canonical deployment record with mode 0400."""

    parent, name, parent_descriptor, parent_identity = (
        _open_darwin_review_parent(path, require_current_owner=True)
    )
    try:
        _write_native_darwin_deployment_file_at_v2(
            parent_descriptor=parent_descriptor,
            name=name,
            payload=payload,
            label=label,
            require_parent_stable=lambda: _require_darwin_review_parent_stable(
                parent,
                parent_descriptor,
                parent_identity,
                require_current_owner=True,
            ),
        )
    finally:
        try:
            os.close(parent_descriptor)
        except OSError:
            pass
    return parent / name


def _write_native_darwin_deployment_file_at_v2(
    *,
    parent_descriptor: int,
    name: str,
    payload: bytes,
    label: str,
    require_parent_stable: Callable[[], None],
) -> None:
    """Publish through one caller-held parent descriptor and stability gate."""

    try:
        publish_mode_gated_file_v2(
            parent_descriptor=parent_descriptor,
            name=name,
            payload=payload,
            maximum_bytes=MAX_NATIVE_DARWIN_DEPLOYMENT_RECORD_BYTES,
            label=f"native Darwin {label}",
            require_parent_stable=require_parent_stable,
        )
    except ModeGatedPublicationV2Error as exc:
        if isinstance(exc.__cause__, FileExistsError):
            raise NativeDarwinDeploymentV2Error(
                f"native Darwin {label} target already exists"
            ) from exc
        if exc.commit_may_be_visible:
            raise NativeDarwinDeploymentV2Error(
                f"native Darwin {label} commit outcome is ambiguous; the final "
                "target was preserved and requires independent verification"
            ) from exc
        if exc.target_created:
            raise NativeDarwinDeploymentV2Error(
                f"native Darwin {label} publication failed before commit; its "
                "mode-0600 incomplete target was preserved"
            ) from exc
        raise NativeDarwinDeploymentV2Error(
            f"native Darwin {label} target could not be published safely"
        ) from exc
    except (TypeError, ValueError) as exc:
        raise NativeDarwinDeploymentV2Error(
            f"native Darwin {label} publication arguments are invalid"
        ) from exc


def write_native_darwin_verifier_candidate_v2(
    path: Path,
    candidate: NativeDarwinVerifierCandidateV2,
) -> Path:
    """Exclusively publish one canonical authority-inert Darwin candidate."""

    return _write_native_darwin_deployment_file(
        path,
        native_darwin_verifier_candidate_v2_bytes(candidate),
        label="verifier candidate",
    )


def write_native_darwin_executor_deployment_configuration_v2(
    path: Path,
    configuration: NativeDarwinExecutorDeploymentConfigurationV2,
) -> Path:
    """Exclusively publish one authority-inert executor configuration."""

    return _write_native_darwin_deployment_file(
        path,
        native_darwin_executor_deployment_configuration_v2_bytes(configuration),
        label="executor deployment configuration",
    )


def write_native_darwin_runtime_closure_review_v2(
    path: Path,
    review: NativeDarwinRuntimeClosureReviewV2,
) -> Path:
    """Exclusively publish one typed authority-inert closure review."""

    return _write_native_darwin_deployment_file(
        path,
        native_darwin_runtime_closure_review_v2_bytes(review),
        label="runtime closure review",
    )


def write_reviewed_native_darwin_verifier_deployment_v2(
    path: Path,
    review: ReviewedNativeDarwinVerifierDeploymentV2,
) -> Path:
    """Exclusively publish one canonical review with mode 0400 as commit gate."""

    return _write_native_darwin_deployment_file(
        path,
        reviewed_native_darwin_verifier_deployment_v2_bytes(review),
        label="reviewed deployment",
    )


def write_reviewed_native_darwin_verifier_deployment_to_pinned_parent_v2(
    *,
    parent: Path,
    parent_descriptor: int,
    name: str,
    review: ReviewedNativeDarwinVerifierDeploymentV2,
) -> Path:
    """Publish one review through a caller-held, path-bound private parent FD."""

    if (
        type(parent) is not type(Path())
        or not parent.is_absolute()
        or parent.as_posix().startswith("//")
        or any(part in {"", ".", ".."} for part in parent.parts[1:])
        or type(parent_descriptor) is not int
        or parent_descriptor < 0
        or type(name) is not str
        or not name
        or name in {".", ".."}
        or "/" in name
        or "\x00" in name
    ):
        raise NativeDarwinDeploymentV2Error(
            "pinned native Darwin reviewed-deployment boundary is inexact"
        )
    payload = reviewed_native_darwin_verifier_deployment_v2_bytes(review)
    try:
        opened = os.fstat(parent_descriptor)
        require_no_extended_darwin_acl_v2(
            parent_descriptor,
            label="native Darwin reviewed-deployment output parent",
        )
        _require_safe_darwin_review_parent(
            opened,
            require_current_owner=True,
        )
        expected_identity = _darwin_review_parent_identity(opened)
    except NativeDarwinDeploymentV2Error:
        raise
    except (OSError, ValueError) as exc:
        raise NativeDarwinDeploymentV2Error(
            "pinned native Darwin reviewed-deployment parent is unavailable"
        ) from exc

    _write_native_darwin_deployment_file_at_v2(
        parent_descriptor=parent_descriptor,
        name=name,
        payload=payload,
        label="reviewed deployment",
        require_parent_stable=lambda: _require_darwin_review_parent_stable(
            parent,
            parent_descriptor,
            expected_identity,
            require_current_owner=True,
        ),
    )
    return parent / name


def _read_native_darwin_deployment_file(
    path: Path,
    *,
    parser: Callable[[bytes], _RecordT],
    label: str,
) -> _RecordT:
    """Boundedly read and stability-check one committed deployment record."""

    parent, name, parent_descriptor, parent_identity = (
        _open_darwin_review_parent(path, require_current_owner=False)
    )
    descriptor: int | None = None
    try:
        named = os.stat(name, dir_fd=parent_descriptor, follow_symlinks=False)
        _require_committed_darwin_deployment_file(named)
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(name, flags, dir_fd=parent_descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label=f"native Darwin {label}",
        )
        before = os.fstat(descriptor)
        _require_committed_darwin_deployment_file(before)
        if (before.st_dev, before.st_ino) != (named.st_dev, named.st_ino):
            raise NativeDarwinDeploymentV2Error(
                f"native Darwin {label} file was substituted while opening"
            )
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(
                descriptor,
                min(remaining, _DEPLOYMENT_RECORD_READ_CHUNK_BYTES),
            )
            if not chunk:
                raise NativeDarwinDeploymentV2Error(
                    f"native Darwin {label} file ended early"
                )
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise NativeDarwinDeploymentV2Error(
                f"native Darwin {label} file grew while being read"
            )
        after = os.fstat(descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label=f"native Darwin {label}",
        )
        if _darwin_review_file_identity(before) != _darwin_review_file_identity(
            after
        ):
            raise NativeDarwinDeploymentV2Error(
                f"native Darwin {label} file changed while being read"
            )
        record = parser(b"".join(chunks))
        final_named = os.stat(
            name,
            dir_fd=parent_descriptor,
            follow_symlinks=False,
        )
        _require_committed_darwin_deployment_file(final_named)
        if _darwin_review_file_identity(final_named) != (
            _darwin_review_file_identity(after)
        ):
            raise NativeDarwinDeploymentV2Error(
                f"native Darwin {label} path changed while being parsed"
            )
        _require_darwin_review_parent_stable(
            parent,
            parent_descriptor,
            parent_identity,
            require_current_owner=False,
        )
        return record
    except NativeDarwinDeploymentV2Error:
        raise
    except (OSError, ValueError) as exc:
        raise NativeDarwinDeploymentV2Error(
            f"native Darwin {label} file cannot be read safely"
        ) from exc
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        try:
            os.close(parent_descriptor)
        except OSError:
            pass


def read_native_darwin_verifier_candidate_v2(
    path: Path,
) -> NativeDarwinVerifierCandidateV2:
    """Read one committed canonical native Darwin candidate under custody."""

    return _read_native_darwin_deployment_file(
        path,
        parser=parse_native_darwin_verifier_candidate_v2,
        label="verifier candidate",
    )


def read_native_darwin_executor_deployment_configuration_v2(
    path: Path,
) -> NativeDarwinExecutorDeploymentConfigurationV2:
    """Read one committed executor configuration through the strict file gate."""

    return _read_native_darwin_deployment_file(
        path,
        parser=parse_native_darwin_executor_deployment_configuration_v2,
        label="executor deployment configuration",
    )


def read_native_darwin_runtime_closure_review_v2(
    path: Path,
) -> NativeDarwinRuntimeClosureReviewV2:
    """Read one committed typed native Darwin runtime-closure review."""

    return _read_native_darwin_deployment_file(
        path,
        parser=parse_native_darwin_runtime_closure_review_v2,
        label="runtime closure review",
    )


def read_reviewed_native_darwin_verifier_deployment_v2(
    path: Path,
) -> ReviewedNativeDarwinVerifierDeploymentV2:
    """Boundedly read and stability-check one committed native Darwin review."""

    return _read_native_darwin_deployment_file(
        path,
        parser=parse_reviewed_native_darwin_verifier_deployment_v2,
        label="reviewed deployment",
    )


__all__ = [
    "MAX_NATIVE_DARWIN_EXTERNAL_EVIDENCE_ARTIFACT_V2_BYTES",
    "MAX_NATIVE_DARWIN_EXTERNAL_EVIDENCE_TOTAL_V2_BYTES",
    "MAX_NATIVE_DARWIN_DEPLOYMENT_RECORD_BYTES",
    "MAX_NATIVE_DARWIN_RUNTIME_CLOSURE_EVIDENCE_ARTIFACTS_V2",
    "NATIVE_DARWIN_DEPLOYMENT_AUTHORITY_EFFECT",
    "NATIVE_DARWIN_DESCRIPTOR_CLOSURE_V2",
    "NATIVE_DARWIN_EXECUTOR_DEPLOYMENT_CONFIGURATION_V2_RECORD_TYPE",
    "NATIVE_DARWIN_EXECUTOR_INTERFACE_V2",
    "NATIVE_DARWIN_EXECUTOR_POLICY_V1",
    "NATIVE_DARWIN_FIXED_DEVICE_PATHS_V2",
    "NATIVE_DARWIN_FIXED_ENVIRONMENT_KEYS_V2",
    "NATIVE_DARWIN_MEMORY_SEMANTICS_V2",
    "NATIVE_DARWIN_QUALIFICATION_ARCHIVE_KIND_V2",
    "NATIVE_DARWIN_RUNTIME_CLOSURE_V2_PROFILE",
    "NATIVE_DARWIN_RUNTIME_CLOSURE_REVIEW_V2_RECORD_TYPE",
    "NATIVE_DARWIN_SEATBELT_INTERFACE_V2",
    "NATIVE_DARWIN_VERIFIER_CANDIDATE_V2_RECORD_TYPE",
    "REVIEWED_NATIVE_DARWIN_VERIFIER_DEPLOYMENT_V2_RECORD_TYPE",
    "NativeDarwinDeploymentRecord",
    "NativeDarwinDeploymentReviewConclusionV2",
    "NativeDarwinDeploymentV2Error",
    "NativeDarwinExecutorDeploymentConfigurationV2",
    "NativeDarwinRuntimeClosureBasisEvidenceV2",
    "NativeDarwinRuntimeClosureBasisV2",
    "NativeDarwinRuntimeClosureReviewV2",
    "NativeDarwinVerifierCandidateV2",
    "ReviewedNativeDarwinVerifierDeploymentV2",
    "capture_native_darwin_verifier_candidate_v2",
    "native_darwin_deployment_record_bytes",
    "native_darwin_executor_deployment_configuration_v2_bytes",
    "native_darwin_executor_deployment_configuration_v2",
    "native_darwin_verification_critical_file_sources_v2",
    "native_darwin_runtime_closure_review_v2_bytes",
    "native_darwin_verifier_candidate_v2_bytes",
    "parse_native_darwin_deployment_record",
    "parse_native_darwin_executor_deployment_configuration_v2",
    "parse_native_darwin_runtime_closure_review_v2",
    "parse_native_darwin_verifier_candidate_v2",
    "parse_reviewed_native_darwin_verifier_deployment_v2",
    "read_native_darwin_executor_deployment_configuration_v2",
    "read_native_darwin_verifier_candidate_v2",
    "read_native_darwin_runtime_closure_review_v2",
    "read_reviewed_native_darwin_verifier_deployment_v2",
    "reconstruct_native_darwin_executor_v2",
    "review_native_darwin_runtime_closure_v2",
    "review_native_darwin_verifier_deployment_v2",
    "reviewed_native_darwin_verifier_deployment_v2_bytes",
    "write_native_darwin_executor_deployment_configuration_v2",
    "write_native_darwin_verifier_candidate_v2",
    "write_native_darwin_runtime_closure_review_v2",
    "write_reviewed_native_darwin_verifier_deployment_v2",
    "write_reviewed_native_darwin_verifier_deployment_to_pinned_parent_v2",
]
