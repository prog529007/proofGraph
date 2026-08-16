"""Profile-driven, approval-gated construction of campaign packages.

This module is intentionally additive to the original problem-package loader.
It wraps a semantically valid :mod:`proofgraph.manifest` package in three new
canonical control records:

* a strict, executable ``CampaignPlan``;
* a complete byte inventory rooted by ``PackageLockRoot``; and
* a ``SemanticReviewRequest`` binding the exact review subject.

Neither building nor publishing a package creates an approval or activation.
Those records are external inputs to :func:`load_campaign_package`, where all
links are checked before ``execution_ready`` can become true.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import hmac
import json
import os
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import shutil
import stat
import tempfile
from typing import Any, ClassVar

from .canonical import (
    DigestValidationError,
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_artifact_kind,
    validate_digest,
)
from .manifest import LoadedProblemPackage, ProblemPackageError, load_problem_package
from .models import StrictModel


CAMPAIGN_PLAN_PATH = "campaign_plan.json"
PACKAGE_LOCK_ROOT_PATH = "package_lock_root.json"
SEMANTIC_REVIEW_REQUEST_PATH = "semantic_review_request.json"

PROBLEM_PROFILE_TYPE = "proofgraph.problem.profile/1"
CAMPAIGN_PLAN_TYPE = "proofgraph.campaign.plan/1"
PACKAGE_LOCK_ROOT_TYPE = "proofgraph.package.lock-root/1"
SEMANTIC_REVIEW_REQUEST_TYPE = "proofgraph.semantic-review.request/1"
SEMANTIC_REVIEW_APPROVAL_TYPE = "proofgraph.semantic-review.approval/1"
SEMANTIC_REVIEW_APPROVAL_DECISION = "approve_for_campaign_execution"
CAMPAIGN_PREFLIGHT_RECEIPT_TYPE = "proofgraph.campaign.preflight-receipt/1"
CAMPAIGN_ACTIVATION_TYPE_V2 = "proofgraph.campaign.activation/2"

# These bounds deliberately target source-sized onboarding packages.  Large
# proof streams belong in CAS/executor v2 and must not be smuggled through an
# in-memory package builder.
MAX_PROFILE_INPUTS = 128
MAX_PROFILE_ARTIFACT_KINDS = 128
MAX_PROFILE_CAPABILITIES = 256
MAX_PROFILE_STRATEGIES = 128
MAX_PACKAGE_FILES = 4096
MAX_PACKAGE_TREE_ENTRIES = 8192
MAX_PACKAGE_FILE_BYTES = 16 * 1024 * 1024
MAX_PACKAGE_BYTES = 64 * 1024 * 1024
MAX_JSON_NODES = 4096
MAX_JSON_DEPTH = 16
MAX_STRING_LENGTH = 4096
MAX_ATTEMPTS = 1_000_000
MAX_WALL_TIME_SECONDS = 31 * 24 * 60 * 60
MAX_RETRIES_PER_ACTION = 100
MAX_STDIO_BYTES = 64 * 1024 * 1024
MAX_OUTPUT_FILE_BYTES = 256 * 1024 * 1024
MAX_AGGREGATE_OUTPUT_BYTES = 1024 * 1024 * 1024
MAX_OUTPUT_ENTRIES = 4096

_TOKEN_RE = re.compile(r"\A[a-z][a-z0-9_.-]{0,127}\Z")
_UTC_TIMESTAMP_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?Z\Z"
)
_CONCRETE_PATH_TYPE = type(Path())


class CampaignPackageError(ProblemPackageError):
    """Base error for profile-driven campaign packages."""


class ProblemProfileError(CampaignPackageError):
    """Raised for an unknown, duplicate, or incompatible trusted profile."""


class PackagePublicationError(CampaignPackageError):
    """Raised when immutable publication cannot be completed safely."""


class CampaignApprovalError(DigestValidationError):
    """Raised when an external review approval is invalid or stale."""


class CampaignActivationError(DigestValidationError):
    """Raised when an external activation is invalid or stale."""


class CampaignPreflightError(DigestValidationError):
    """Raised when an external preflight receipt is invalid or stale."""


def _require_type(value: str, expected: str, *, label: str) -> None:
    if value != expected:
        raise SchemaValidationError(f"{label} must be {expected!r}")


def _require_trimmed(value: str, *, label: str, maximum: int = 512) -> None:
    if (
        not isinstance(value, str)
        or not value
        or value.strip() != value
        or len(value) > maximum
        or "\x00" in value
    ):
        raise SchemaValidationError(
            f"{label} must be a nonempty trimmed string of at most {maximum} characters"
        )


def _require_token(value: str, *, label: str) -> None:
    if not isinstance(value, str) or _TOKEN_RE.fullmatch(value) is None:
        raise SchemaValidationError(f"{label} must be a lowercase identifier token")


def _safe_relative_path(value: str, *, label: str) -> str:
    if (
        not isinstance(value, str)
        or not value
        or value.strip() != value
        or len(value) > 512
        or "\\" in value
        or "\x00" in value
    ):
        raise SchemaValidationError(f"{label} must be a safe relative POSIX path")
    path = PurePosixPath(value)
    windows = PureWindowsPath(value)
    if (
        path.is_absolute()
        or windows.is_absolute()
        or windows.drive
        or path.as_posix() != value
        or value == "."
        or any(part in {"", ".", ".."} for part in path.parts)
    ):
        raise SchemaValidationError(f"{label} must be a canonical relative POSIX path")
    return value


def _safe_path_segment(value: str, *, label: str) -> str:
    _require_trimmed(value, label=label, maximum=200)
    if value in {".", ".."} or "/" in value or "\\" in value:
        raise SchemaValidationError(f"{label} must be one safe path segment")
    return value


def _require_sorted_unique(
    values: tuple[str, ...], *, label: str, allow_empty: bool = False
) -> None:
    if not values and not allow_empty:
        raise SchemaValidationError(f"{label} must not be empty")
    if tuple(sorted(values)) != values:
        raise SchemaValidationError(f"{label} must be sorted canonically")
    if len(values) != len(set(values)):
        raise SchemaValidationError(f"{label} contains duplicates")


def _require_digest(value: str, *, label: str, draft: bool = False) -> None:
    if draft and value == "":
        return
    try:
        validate_digest(value)
    except (DigestValidationError, TypeError) as exc:
        raise SchemaValidationError(f"{label} must be an exact SHA-256 digest") from exc


def _parse_timestamp(value: str, *, label: str) -> datetime:
    if not isinstance(value, str) or _UTC_TIMESTAMP_RE.fullmatch(value) is None:
        raise SchemaValidationError(f"{label} must be an RFC 3339 UTC timestamp ending in Z")
    try:
        parsed = datetime.fromisoformat(value.removesuffix("Z") + "+00:00")
    except ValueError as exc:
        raise SchemaValidationError(f"{label} is not a valid UTC timestamp") from exc
    if parsed.tzinfo != timezone.utc:
        raise SchemaValidationError(f"{label} must use UTC")
    return parsed


def _require_bounded_json(value: Any, *, label: str) -> None:
    nodes = 0

    def visit(item: Any, depth: int) -> None:
        nonlocal nodes
        nodes += 1
        if nodes > MAX_JSON_NODES:
            raise SchemaValidationError(f"{label} exceeds {MAX_JSON_NODES} JSON nodes")
        if depth > MAX_JSON_DEPTH:
            raise SchemaValidationError(f"{label} exceeds nesting depth {MAX_JSON_DEPTH}")
        if isinstance(item, str):
            if len(item) > MAX_STRING_LENGTH:
                raise SchemaValidationError(
                    f"{label} contains a string longer than {MAX_STRING_LENGTH} characters"
                )
            return
        if item is None or type(item) in {bool, int, float}:
            return
        if isinstance(item, Mapping):
            for key, child in item.items():
                if len(key) > 256:
                    raise SchemaValidationError(f"{label} contains an overlong object key")
                visit(child, depth + 1)
            return
        if isinstance(item, tuple):
            for child in item:
                visit(child, depth + 1)
            return
        raise SchemaValidationError(f"{label} contains unsupported JSON data")

    visit(value, 0)


def _reparse_exact_record(
    value: StrictModel,
    model_type: type[StrictModel],
    *,
    label: str,
    error_type: type[Exception],
) -> Any:
    """Reconstruct a public typed input instead of trusting its constructor history.

    Frozen dataclasses can still be modified with ``object.__setattr__``.  Every
    authority-facing typed input is therefore serialized and parsed through its
    strict wire schema again; the returned value is the reconstructed record,
    not the caller-owned object.
    """

    if type(value) is not model_type:
        raise error_type(f"{label} must be an exact {model_type.__name__}")
    try:
        payload = canonical_json_bytes(value.to_dict())
        decoded = json.loads(payload.decode("utf-8"))
        if type(decoded) is not dict:
            raise SchemaValidationError(f"{label} must encode one object")
        parsed = model_type.from_dict(decoded)
        if canonical_json_bytes(parsed.to_dict()) != payload:
            raise SchemaValidationError(f"{label} is not canonically stable")
    except Exception as exc:
        if isinstance(exc, error_type):
            raise
        raise error_type(f"{label}: {exc}") from exc
    return parsed


@dataclass(frozen=True, slots=True, kw_only=True)
class ProfileInput(StrictModel):
    """One source-package file required by a trusted problem profile."""

    path: str
    role: str
    media_type: str

    def __post_init__(self) -> None:
        super().__post_init__()
        _safe_relative_path(self.path, label="ProfileInput.path")
        _require_token(self.role, label="ProfileInput.role")
        _require_trimmed(self.media_type, label="ProfileInput.media_type", maximum=127)


@dataclass(frozen=True, slots=True, kw_only=True)
class StrategyCommandBinding(StrictModel):
    """One reviewed strategy name bound to its exact executable command record."""

    strategy_id: str
    command_spec_digest: str
    expected_edge_kind: str

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_token(self.strategy_id, label="StrategyCommandBinding.strategy_id")
        _require_digest(
            self.command_spec_digest,
            label="StrategyCommandBinding.command_spec_digest",
        )
        if self.expected_edge_kind not in {"refutes", "verified_by"}:
            raise SchemaValidationError(
                "StrategyCommandBinding.expected_edge_kind must be "
                "'verified_by' or 'refutes'"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignExecutionPolicy(StrictModel):
    """Reviewed executor authority and raw process-output ceilings.

    ``production`` is deliberately a closed designation: its implementation
    identity is the current exact built-in bounded campaign executor.  A custom
    executor may be described only as ``unverified_test``; such a policy can
    never make a loaded package production ``execution_ready``.
    """

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    mode: str
    executor_authority_digest: str
    executor_interface_version: str
    isolation_backend: str
    max_stdout_bytes: int
    max_stderr_bytes: int
    max_output_file_bytes: int
    max_aggregate_output_bytes: int
    max_output_entries: int

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(
            self.executor_authority_digest,
            label="CampaignExecutionPolicy.executor_authority_digest",
        )
        _require_digest(
            self.digest,
            label="CampaignExecutionPolicy.digest",
            draft=True,
        )
        if self.mode not in {"production", "unverified_test"}:
            raise SchemaValidationError(
                "CampaignExecutionPolicy.mode must be 'production' or "
                "'unverified_test'"
            )
        _require_trimmed(
            self.executor_interface_version,
            label="CampaignExecutionPolicy.executor_interface_version",
            maximum=127,
        )
        _require_trimmed(
            self.isolation_backend,
            label="CampaignExecutionPolicy.isolation_backend",
            maximum=127,
        )
        bounds = (
            ("max_stdout_bytes", self.max_stdout_bytes, MAX_STDIO_BYTES),
            ("max_stderr_bytes", self.max_stderr_bytes, MAX_STDIO_BYTES),
            (
                "max_output_file_bytes",
                self.max_output_file_bytes,
                MAX_OUTPUT_FILE_BYTES,
            ),
            (
                "max_aggregate_output_bytes",
                self.max_aggregate_output_bytes,
                MAX_AGGREGATE_OUTPUT_BYTES,
            ),
            ("max_output_entries", self.max_output_entries, MAX_OUTPUT_ENTRIES),
        )
        for name, value, maximum in bounds:
            if type(value) is not int or not 0 <= value <= maximum:
                raise SchemaValidationError(
                    f"CampaignExecutionPolicy.{name} must be 0..{maximum}"
                )
        if self.max_output_file_bytes > self.max_aggregate_output_bytes:
            raise SchemaValidationError(
                "CampaignExecutionPolicy.max_output_file_bytes cannot exceed "
                "max_aggregate_output_bytes"
            )
        if self.mode == "production":
            if any(
                value <= 0
                for value in (
                    self.max_stdout_bytes,
                    self.max_stderr_bytes,
                    self.max_output_file_bytes,
                    self.max_aggregate_output_bytes,
                    self.max_output_entries,
                )
            ):
                raise SchemaValidationError(
                    "production CampaignExecutionPolicy byte/entry caps must be positive"
                )
            from .campaign import BoundedLocalCampaignExecutor

            if (
                self.executor_authority_digest
                != BoundedLocalCampaignExecutor.authority_digest()
                or self.executor_interface_version
                != BoundedLocalCampaignExecutor.interface_version
                or self.isolation_backend
                != BoundedLocalCampaignExecutor.isolation_backend
            ):
                raise SchemaValidationError(
                    "production CampaignExecutionPolicy must name the exact current "
                    "bounded built-in executor authority"
                )

    @classmethod
    def production_local(
        cls,
        *,
        max_stdout_bytes: int,
        max_stderr_bytes: int,
        max_output_file_bytes: int,
        max_aggregate_output_bytes: int,
        max_output_entries: int = MAX_OUTPUT_ENTRIES,
    ) -> "CampaignExecutionPolicy":
        # Imported lazily to keep onboarding records independent of the runner
        # module during strict wire decoding.
        from .campaign import BoundedLocalCampaignExecutor

        return cls(
            mode="production",
            executor_authority_digest=(
                BoundedLocalCampaignExecutor.authority_digest()
            ),
            executor_interface_version=(
                BoundedLocalCampaignExecutor.interface_version
            ),
            isolation_backend=BoundedLocalCampaignExecutor.isolation_backend,
            max_stdout_bytes=max_stdout_bytes,
            max_stderr_bytes=max_stderr_bytes,
            max_output_file_bytes=max_output_file_bytes,
            max_aggregate_output_bytes=max_aggregate_output_bytes,
            max_output_entries=max_output_entries,
        ).with_digest()

    @classmethod
    def unverified_test(
        cls,
        *,
        executor_authority_digest: str,
        executor_interface_version: str,
        isolation_backend: str,
        max_stdout_bytes: int,
        max_stderr_bytes: int,
        max_output_file_bytes: int,
        max_aggregate_output_bytes: int,
        max_output_entries: int,
    ) -> "CampaignExecutionPolicy":
        return cls(
            mode="unverified_test",
            executor_authority_digest=executor_authority_digest,
            executor_interface_version=executor_interface_version,
            isolation_backend=isolation_backend,
            max_stdout_bytes=max_stdout_bytes,
            max_stderr_bytes=max_stderr_bytes,
            max_output_file_bytes=max_output_file_bytes,
            max_aggregate_output_bytes=max_aggregate_output_bytes,
            max_output_entries=max_output_entries,
        ).with_digest()


@dataclass(frozen=True, slots=True, kw_only=True)
class ProblemProfile(StrictModel):
    """A trusted registration describing one supported onboarding shape."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    type: str = PROBLEM_PROFILE_TYPE
    profile_id: str
    profile_version: str
    domain_pack_and_version: str
    domain_pack_registration_digest: str
    required_inputs: tuple[ProfileInput, ...]
    accepted_artifact_kinds: tuple[str, ...]
    required_validation_capabilities: tuple[str, ...]
    strategy_ids: tuple[str, ...]
    strategy_command_bindings: tuple[StrategyCommandBinding, ...]
    execution_policy: CampaignExecutionPolicy
    root_claim_kind: str
    route_template: str
    implementation_lock_paths: tuple[str, ...]
    reproduction_lock_paths: tuple[str, ...]

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_type(self.type, PROBLEM_PROFILE_TYPE, label="ProblemProfile.type")
        _require_token(self.profile_id, label="ProblemProfile.profile_id")
        _require_trimmed(self.profile_version, label="ProblemProfile.profile_version")
        _require_trimmed(
            self.domain_pack_and_version,
            label="ProblemProfile.domain_pack_and_version",
        )
        _require_digest(
            self.domain_pack_registration_digest,
            label="ProblemProfile.domain_pack_registration_digest",
        )
        _require_token(self.root_claim_kind, label="ProblemProfile.root_claim_kind")
        if type(self.execution_policy) is not CampaignExecutionPolicy:
            raise SchemaValidationError(
                "ProblemProfile.execution_policy must be an exact "
                "CampaignExecutionPolicy"
            )
        self.execution_policy.require_valid_digest()
        if self.route_template != "leaf-evidence-route-v1":
            raise SchemaValidationError(
                "ProblemProfile.route_template must be 'leaf-evidence-route-v1'"
            )
        _require_digest(self.digest, label="ProblemProfile.digest", draft=True)
        if not 1 <= len(self.required_inputs) <= MAX_PROFILE_INPUTS:
            raise SchemaValidationError(
                f"ProblemProfile.required_inputs must contain 1..{MAX_PROFILE_INPUTS} entries"
            )
        if any(type(item) is not ProfileInput for item in self.required_inputs):
            raise SchemaValidationError(
                "ProblemProfile.required_inputs must contain exact ProfileInput records"
            )
        input_paths = tuple(item.path for item in self.required_inputs)
        if tuple(sorted(input_paths)) != input_paths or len(input_paths) != len(set(input_paths)):
            raise SchemaValidationError(
                "ProblemProfile.required_inputs must have unique path-sorted entries"
            )
        for name, values, maximum in (
            (
                "accepted_artifact_kinds",
                self.accepted_artifact_kinds,
                MAX_PROFILE_ARTIFACT_KINDS,
            ),
            (
                "required_validation_capabilities",
                self.required_validation_capabilities,
                MAX_PROFILE_CAPABILITIES,
            ),
            ("strategy_ids", self.strategy_ids, MAX_PROFILE_STRATEGIES),
            ("implementation_lock_paths", self.implementation_lock_paths, MAX_PROFILE_INPUTS),
            ("reproduction_lock_paths", self.reproduction_lock_paths, MAX_PROFILE_INPUTS),
        ):
            if len(values) > maximum:
                raise SchemaValidationError(f"ProblemProfile.{name} exceeds its entry cap")
            _require_sorted_unique(
                values,
                label=f"ProblemProfile.{name}",
                allow_empty=name
                in {
                    "required_validation_capabilities",
                    "implementation_lock_paths",
                    "reproduction_lock_paths",
                },
            )
        for kind in self.accepted_artifact_kinds:
            validate_artifact_kind(kind)
        for capability in self.required_validation_capabilities:
            _require_token(capability, label="ProblemProfile.required_validation_capabilities[]")
        for strategy_id in self.strategy_ids:
            _require_token(strategy_id, label="ProblemProfile.strategy_ids[]")
        if any(
            type(item) is not StrategyCommandBinding
            for item in self.strategy_command_bindings
        ):
            raise SchemaValidationError(
                "ProblemProfile.strategy_command_bindings must contain exact "
                "StrategyCommandBinding records"
            )
        bound_strategies = tuple(
            item.strategy_id for item in self.strategy_command_bindings
        )
        if (
            bound_strategies != tuple(sorted(bound_strategies))
            or len(bound_strategies) != len(set(bound_strategies))
        ):
            raise SchemaValidationError(
                "ProblemProfile.strategy_command_bindings must be unique and "
                "sorted by strategy_id"
            )
        if bound_strategies != self.strategy_ids:
            raise SchemaValidationError(
                "ProblemProfile.strategy_command_bindings must bind every "
                "strategy_id exactly once"
            )
        command_digests = tuple(
            item.command_spec_digest for item in self.strategy_command_bindings
        )
        if len(command_digests) != len(set(command_digests)):
            raise SchemaValidationError(
                "ProblemProfile strategy command digests must be unique"
            )
        for name in ("implementation_lock_paths", "reproduction_lock_paths"):
            for path in getattr(self, name):
                _safe_relative_path(path, label=f"ProblemProfile.{name}[]")
        required = set(input_paths)
        missing_locks = (
            set(self.implementation_lock_paths) | set(self.reproduction_lock_paths)
        ) - required
        if missing_locks:
            raise SchemaValidationError(
                "ProblemProfile lock paths must also appear in required_inputs: "
                + ", ".join(sorted(missing_locks))
            )


class ProblemProfileRegistry:
    """In-memory registry whose entries are trusted by application code."""

    def __init__(self, profiles: Iterable[ProblemProfile] = ()) -> None:
        self._profiles: dict[tuple[str, str], ProblemProfile] = {}
        self._frozen = False
        for profile in profiles:
            self.register(profile)

    @property
    def frozen(self) -> bool:
        return self._frozen

    def register(self, profile: ProblemProfile) -> None:
        if self._frozen:
            raise ProblemProfileError("ProblemProfileRegistry is frozen")
        if type(profile) is not ProblemProfile:
            raise ProblemProfileError("registry entries must be exact ProblemProfile records")
        profile = _reparse_exact_record(
            profile,
            ProblemProfile,
            label="problem profile",
            error_type=ProblemProfileError,
        )
        key = (profile.profile_id, profile.profile_version)
        if key in self._profiles:
            raise ProblemProfileError(
                f"duplicate problem profile {profile.profile_id}@{profile.profile_version}"
            )
        self._profiles[key] = profile

    def resolve(self, profile_id: str, profile_version: str) -> ProblemProfile:
        try:
            profile = self._profiles[(profile_id, profile_version)]
        except KeyError as exc:
            raise ProblemProfileError(
                f"unknown problem profile {profile_id}@{profile_version}"
            ) from exc
        return _reparse_exact_record(
            profile,
            ProblemProfile,
            label="registered problem profile",
            error_type=ProblemProfileError,
        )

    def profiles(self) -> tuple[ProblemProfile, ...]:
        return tuple(
            _reparse_exact_record(
                self._profiles[key],
                ProblemProfile,
                label="registered problem profile",
                error_type=ProblemProfileError,
            )
            for key in sorted(self._profiles)
        )

    def freeze(self) -> "ProblemProfileRegistry":
        self._frozen = True
        return self


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignBudget(StrictModel):
    max_attempts: int
    max_wall_time_seconds: int
    max_retries_per_action: int

    def __post_init__(self) -> None:
        super().__post_init__()
        if not 1 <= self.max_attempts <= MAX_ATTEMPTS:
            raise SchemaValidationError(f"CampaignBudget.max_attempts must be 1..{MAX_ATTEMPTS}")
        if not 1 <= self.max_wall_time_seconds <= MAX_WALL_TIME_SECONDS:
            raise SchemaValidationError(
                "CampaignBudget.max_wall_time_seconds must be "
                f"1..{MAX_WALL_TIME_SECONDS}"
            )
        if not 0 <= self.max_retries_per_action <= MAX_RETRIES_PER_ACTION:
            raise SchemaValidationError(
                "CampaignBudget.max_retries_per_action must be "
                f"0..{MAX_RETRIES_PER_ACTION}"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignStopPolicy(StrictModel):
    stop_on_first_eligible_route: bool
    budget_exhaustion_outcome: str = "unresolved"
    strategy_exhaustion_outcome: str = "unresolved"

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.budget_exhaustion_outcome != "unresolved":
            raise SchemaValidationError(
                "CampaignStopPolicy.budget_exhaustion_outcome must be 'unresolved'"
            )
        if self.strategy_exhaustion_outcome != "unresolved":
            raise SchemaValidationError(
                "CampaignStopPolicy.strategy_exhaustion_outcome must be 'unresolved'"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignPlan(StrictModel):
    """Strict v1 execution policy bound into a review request."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    type: str = CAMPAIGN_PLAN_TYPE
    campaign_id: str
    version: str
    problem_id: str
    problem_version: str
    profile_id: str
    profile_version: str
    problem_profile_digest: str
    semantic_fingerprint: str
    problem_manifest_digest: str
    root_claim: Mapping[str, Any]
    strategy_ids: tuple[str, ...]
    budget: CampaignBudget
    stop_policy: CampaignStopPolicy
    execution_policy: CampaignExecutionPolicy
    acceptance_policy_digest: str
    validator_registry_digest: str
    network_policy: str = "disabled"

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_type(self.type, CAMPAIGN_PLAN_TYPE, label="CampaignPlan.type")
        for name in (
            "campaign_id",
            "version",
            "problem_id",
            "problem_version",
            "profile_id",
            "profile_version",
        ):
            _require_trimmed(getattr(self, name), label=f"CampaignPlan.{name}")
        for name in (
            "problem_profile_digest",
            "semantic_fingerprint",
            "problem_manifest_digest",
            "acceptance_policy_digest",
            "validator_registry_digest",
        ):
            _require_digest(getattr(self, name), label=f"CampaignPlan.{name}")
        _require_digest(self.digest, label="CampaignPlan.digest", draft=True)
        if type(self.budget) is not CampaignBudget:
            raise SchemaValidationError("CampaignPlan.budget must be an exact CampaignBudget")
        if type(self.stop_policy) is not CampaignStopPolicy:
            raise SchemaValidationError(
                "CampaignPlan.stop_policy must be an exact CampaignStopPolicy"
            )
        if type(self.execution_policy) is not CampaignExecutionPolicy:
            raise SchemaValidationError(
                "CampaignPlan.execution_policy must be an exact "
                "CampaignExecutionPolicy"
            )
        self.execution_policy.require_valid_digest()
        if set(self.root_claim) != {"claim_digest"}:
            raise SchemaValidationError(
                "CampaignPlan.root_claim must contain exactly claim_digest"
            )
        _require_digest(
            self.root_claim["claim_digest"],
            label="CampaignPlan.root_claim.claim_digest",
        )
        _require_bounded_json(self.root_claim, label="CampaignPlan.root_claim")
        _require_sorted_unique(self.strategy_ids, label="CampaignPlan.strategy_ids")
        if len(self.strategy_ids) > MAX_PROFILE_STRATEGIES:
            raise SchemaValidationError("CampaignPlan.strategy_ids exceeds its entry cap")
        for strategy_id in self.strategy_ids:
            _require_token(strategy_id, label="CampaignPlan.strategy_ids[]")
        if self.network_policy != "disabled":
            raise SchemaValidationError("CampaignPlan.network_policy must be 'disabled'")


@dataclass(frozen=True, slots=True, kw_only=True)
class LockedPackageFile(StrictModel):
    path: str
    roles: tuple[str, ...]
    byte_length: int
    digest: str

    def __post_init__(self) -> None:
        super().__post_init__()
        _safe_relative_path(self.path, label="LockedPackageFile.path")
        _require_sorted_unique(self.roles, label="LockedPackageFile.roles")
        for role in self.roles:
            _require_token(role, label="LockedPackageFile.roles[]")
        if not 0 <= self.byte_length <= MAX_PACKAGE_FILE_BYTES:
            raise SchemaValidationError(
                f"LockedPackageFile.byte_length must be 0..{MAX_PACKAGE_FILE_BYTES}"
            )
        _require_digest(self.digest, label="LockedPackageFile.digest")


@dataclass(frozen=True, slots=True, kw_only=True)
class PackageLockRoot(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    type: str = PACKAGE_LOCK_ROOT_TYPE
    problem_id: str
    problem_version: str
    problem_profile_digest: str
    campaign_plan_digest: str
    semantic_fingerprint: str
    files: tuple[LockedPackageFile, ...]
    file_count: int
    total_byte_length: int
    closure_digest: str

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_type(self.type, PACKAGE_LOCK_ROOT_TYPE, label="PackageLockRoot.type")
        _require_trimmed(self.problem_id, label="PackageLockRoot.problem_id")
        _require_trimmed(self.problem_version, label="PackageLockRoot.problem_version")
        for name in (
            "problem_profile_digest",
            "campaign_plan_digest",
            "semantic_fingerprint",
            "closure_digest",
        ):
            _require_digest(getattr(self, name), label=f"PackageLockRoot.{name}")
        _require_digest(self.digest, label="PackageLockRoot.digest", draft=True)
        if not 1 <= len(self.files) <= MAX_PACKAGE_FILES:
            raise SchemaValidationError(
                f"PackageLockRoot.files must contain 1..{MAX_PACKAGE_FILES} entries"
            )
        if any(type(item) is not LockedPackageFile for item in self.files):
            raise SchemaValidationError(
                "PackageLockRoot.files must contain exact LockedPackageFile records"
            )
        paths = tuple(item.path for item in self.files)
        if tuple(sorted(paths)) != paths or len(paths) != len(set(paths)):
            raise SchemaValidationError(
                "PackageLockRoot.files must have unique path-sorted entries"
            )
        if self.file_count != len(self.files):
            raise SchemaValidationError("PackageLockRoot.file_count does not match files")
        observed_size = sum(item.byte_length for item in self.files)
        if self.total_byte_length != observed_size:
            raise SchemaValidationError(
                "PackageLockRoot.total_byte_length does not match files"
            )
        if self.total_byte_length > MAX_PACKAGE_BYTES:
            raise SchemaValidationError(
                f"PackageLockRoot exceeds the {MAX_PACKAGE_BYTES}-byte package cap"
            )
        if CAMPAIGN_PLAN_PATH not in paths:
            raise SchemaValidationError("PackageLockRoot must lock campaign_plan.json")
        forbidden = {PACKAGE_LOCK_ROOT_PATH, SEMANTIC_REVIEW_REQUEST_PATH} & set(paths)
        if forbidden:
            raise SchemaValidationError(
                "PackageLockRoot cannot recursively inventory its root/request records"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class SemanticReviewRequest(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    type: str = SEMANTIC_REVIEW_REQUEST_TYPE
    problem_id: str
    problem_version: str
    campaign_id: str
    campaign_plan_digest: str
    problem_profile_digest: str
    package_lock_root_digest: str
    domain_pack_and_version: str
    semantic_fingerprint: str
    problem_manifest_digest: str
    acceptance_policy_digest: str
    validator_registry_digest: str
    execution_policy_digest: str
    executor_authority_digest: str
    requested_by: str
    requested_at: str

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_type(
            self.type,
            SEMANTIC_REVIEW_REQUEST_TYPE,
            label="SemanticReviewRequest.type",
        )
        for name in (
            "problem_id",
            "problem_version",
            "campaign_id",
            "domain_pack_and_version",
            "requested_by",
        ):
            _require_trimmed(getattr(self, name), label=f"SemanticReviewRequest.{name}")
        for name in (
            "campaign_plan_digest",
            "problem_profile_digest",
            "package_lock_root_digest",
            "semantic_fingerprint",
            "problem_manifest_digest",
            "acceptance_policy_digest",
            "validator_registry_digest",
            "execution_policy_digest",
            "executor_authority_digest",
        ):
            _require_digest(getattr(self, name), label=f"SemanticReviewRequest.{name}")
        _require_digest(self.digest, label="SemanticReviewRequest.digest", draft=True)
        _parse_timestamp(self.requested_at, label="SemanticReviewRequest.requested_at")


@dataclass(frozen=True, slots=True, kw_only=True)
class SemanticReviewApproval(StrictModel):
    """External v1 approval of one exact semantic review request."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    type: str = SEMANTIC_REVIEW_APPROVAL_TYPE
    decision: str = SEMANTIC_REVIEW_APPROVAL_DECISION
    semantic_review_request_digest: str
    problem_id: str
    problem_version: str
    campaign_plan_digest: str
    problem_profile_digest: str
    package_lock_root_digest: str
    execution_policy_digest: str
    executor_authority_digest: str
    approved_by: str
    approved_at: str

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_type(
            self.type,
            SEMANTIC_REVIEW_APPROVAL_TYPE,
            label="SemanticReviewApproval.type",
        )
        if self.decision != SEMANTIC_REVIEW_APPROVAL_DECISION:
            raise SchemaValidationError(
                "SemanticReviewApproval.decision must be "
                f"{SEMANTIC_REVIEW_APPROVAL_DECISION!r}"
            )
        for name in ("problem_id", "problem_version", "approved_by"):
            _require_trimmed(getattr(self, name), label=f"SemanticReviewApproval.{name}")
        for name in (
            "semantic_review_request_digest",
            "campaign_plan_digest",
            "problem_profile_digest",
            "package_lock_root_digest",
            "execution_policy_digest",
            "executor_authority_digest",
        ):
            _require_digest(getattr(self, name), label=f"SemanticReviewApproval.{name}")
        _require_digest(self.digest, label="SemanticReviewApproval.digest", draft=True)
        _parse_timestamp(self.approved_at, label="SemanticReviewApproval.approved_at")


@dataclass(frozen=True, slots=True, kw_only=True)
class PreflightCheck(StrictModel):
    name: str
    subject_digest: str
    passed: bool

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_token(self.name, label="PreflightCheck.name")
        _require_digest(self.subject_digest, label="PreflightCheck.subject_digest")


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignPreflightReceipt(StrictModel):
    """Externally produced result of checking an approved execution closure."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    type: str = CAMPAIGN_PREFLIGHT_RECEIPT_TYPE
    campaign_id: str
    campaign_plan_digest: str
    problem_profile_digest: str
    package_lock_root_digest: str
    semantic_review_approval_digest: str
    execution_policy_digest: str
    executor_authority_digest: str
    checks: tuple[PreflightCheck, ...]
    passed: bool
    checked_at: str

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_type(
            self.type,
            CAMPAIGN_PREFLIGHT_RECEIPT_TYPE,
            label="CampaignPreflightReceipt.type",
        )
        _require_trimmed(self.campaign_id, label="CampaignPreflightReceipt.campaign_id")
        for name in (
            "campaign_plan_digest",
            "problem_profile_digest",
            "package_lock_root_digest",
            "semantic_review_approval_digest",
            "execution_policy_digest",
            "executor_authority_digest",
        ):
            _require_digest(getattr(self, name), label=f"CampaignPreflightReceipt.{name}")
        _require_digest(self.digest, label="CampaignPreflightReceipt.digest", draft=True)
        if not self.checks or len(self.checks) > MAX_PROFILE_CAPABILITIES:
            raise SchemaValidationError(
                "CampaignPreflightReceipt.checks must be nonempty and bounded"
            )
        if any(type(check) is not PreflightCheck for check in self.checks):
            raise SchemaValidationError(
                "CampaignPreflightReceipt.checks must contain exact PreflightCheck records"
            )
        names = tuple(check.name for check in self.checks)
        if tuple(sorted(names)) != names or len(names) != len(set(names)):
            raise SchemaValidationError(
                "CampaignPreflightReceipt.checks must have unique name-sorted entries"
            )
        if self.passed != all(check.passed for check in self.checks):
            raise SchemaValidationError(
                "CampaignPreflightReceipt.passed must equal the conjunction of checks"
            )
        _parse_timestamp(self.checked_at, label="CampaignPreflightReceipt.checked_at")


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignActivationRecordV2(StrictModel):
    """External activation binding review, plan, profile, and full package lock."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    type: str = CAMPAIGN_ACTIVATION_TYPE_V2
    campaign_id: str
    campaign_plan_digest: str
    problem_profile_digest: str
    package_lock_root_digest: str
    semantic_review_request_digest: str
    semantic_review_approval_digest: str
    semantic_fingerprint: str
    problem_manifest_digest: str
    acceptance_policy_digest: str
    validator_registry_digest: str
    preflight_receipt_digest: str
    execution_policy_digest: str
    executor_authority_digest: str
    activated_at: str

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_type(
            self.type,
            CAMPAIGN_ACTIVATION_TYPE_V2,
            label="CampaignActivationRecordV2.type",
        )
        _require_trimmed(self.campaign_id, label="CampaignActivationRecordV2.campaign_id")
        for name in (
            "campaign_plan_digest",
            "problem_profile_digest",
            "package_lock_root_digest",
            "semantic_review_request_digest",
            "semantic_review_approval_digest",
            "semantic_fingerprint",
            "problem_manifest_digest",
            "acceptance_policy_digest",
            "validator_registry_digest",
            "preflight_receipt_digest",
            "execution_policy_digest",
            "executor_authority_digest",
        ):
            _require_digest(getattr(self, name), label=f"CampaignActivationRecordV2.{name}")
        _require_digest(self.digest, label="CampaignActivationRecordV2.digest", draft=True)
        _parse_timestamp(self.activated_at, label="CampaignActivationRecordV2.activated_at")


@dataclass(frozen=True, slots=True)
class CampaignPackageBuildFile:
    path: str
    payload: bytes


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignPackageBuild:
    """Complete in-memory publication candidate returned by the pure builder."""

    source_root: Path
    problem_package: LoadedProblemPackage
    profile: ProblemProfile
    campaign_plan: CampaignPlan
    package_lock_root: PackageLockRoot
    semantic_review_request: SemanticReviewRequest
    files: tuple[CampaignPackageBuildFile, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class LoadedCampaignPackage:
    """Verified immutable campaign package plus external gate state."""

    package_root: Path
    problem_package: LoadedProblemPackage
    profile: ProblemProfile
    campaign_plan: CampaignPlan
    package_lock_root: PackageLockRoot
    semantic_review_request: SemanticReviewRequest
    approval: SemanticReviewApproval | None
    preflight: CampaignPreflightReceipt | None
    activation: CampaignActivationRecordV2 | None
    semantic_valid: bool
    approved: bool
    execution_ready: bool
    unverified_test_ready: bool

    def reverify(self, registry: ProblemProfileRegistry) -> "LoadedCampaignPackage":
        fresh = load_campaign_package(
            self.package_root,
            registry=registry,
            approval=self.approval,
            preflight=self.preflight,
            activation=self.activation,
        )
        if fresh != self:
            raise CampaignPackageError("campaign package or external gate records drifted")
        return self


def _framed_closure_digest(files: Mapping[str, bytes]) -> str:
    transcript = bytearray(b"ProofGraph campaign package closure\x00v1\x00")
    for path in sorted(files):
        encoded = path.encode("utf-8")
        payload = files[path]
        transcript.extend(len(encoded).to_bytes(8, "big"))
        transcript.extend(encoded)
        transcript.extend(len(payload).to_bytes(8, "big"))
        transcript.extend(payload)
    return sha256_digest(bytes(transcript))


def _walk_source_files(root: Path) -> dict[str, bytes]:
    return _read_tree_bounded(
        root,
        label="source package",
        file_limit=MAX_PACKAGE_FILES - 1,
        forbidden_paths=frozenset(
            {
                CAMPAIGN_PLAN_PATH,
                PACKAGE_LOCK_ROOT_PATH,
                SEMANTIC_REVIEW_REQUEST_PATH,
            }
        ),
    )


def _read_regular_descriptor_bounded(
    descriptor: int, *, label: str, relative: str
) -> bytes:
    """Read one already-open regular-file descriptor with a hard byte cap."""

    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise CampaignPackageError(f"{label} is not a regular file: {relative}")
        if before.st_size > MAX_PACKAGE_FILE_BYTES:
            raise CampaignPackageError(f"{label} exceeds cap: {relative}")
        chunks: list[bytes] = []
        observed = 0
        while True:
            remaining = MAX_PACKAGE_FILE_BYTES + 1 - observed
            chunk = os.read(descriptor, min(1024 * 1024, max(1, remaining)))
            if not chunk:
                break
            chunks.append(chunk)
            observed += len(chunk)
            if observed > MAX_PACKAGE_FILE_BYTES:
                raise CampaignPackageError(f"{label} exceeds cap: {relative}")
        after = os.fstat(descriptor)
        if (
            before.st_dev != after.st_dev
            or before.st_ino != after.st_ino
            or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
            or observed != after.st_size
        ):
            raise CampaignPackageError(f"{label} changed while read: {relative}")
        return b"".join(chunks)
    except OSError as exc:
        raise CampaignPackageError(f"could not read {label}: {relative}") from exc


def _read_tree_bounded(
    root: Path,
    *,
    label: str,
    file_limit: int,
    forbidden_paths: frozenset[str] = frozenset(),
) -> dict[str, bytes]:
    """Snapshot a tree through no-follow directory-relative descriptors."""

    directory_flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        directory_flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        directory_flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        directory_flags |= os.O_CLOEXEC
    child_flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        child_flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        child_flags |= os.O_CLOEXEC
    if hasattr(os, "O_NONBLOCK"):
        child_flags |= os.O_NONBLOCK
    try:
        root_descriptor = os.open(root, directory_flags)
    except OSError as exc:
        raise CampaignPackageError(f"{label} is not a safe real directory") from exc

    result: dict[str, bytes] = {}
    total = 0
    entries_seen = 0

    def visit(directory_descriptor: int, prefix: PurePosixPath | None) -> None:
        nonlocal entries_seen, total
        try:
            names = sorted(os.listdir(directory_descriptor))
        except OSError as exc:
            raise CampaignPackageError(f"could not list {label}") from exc
        for name in names:
            entries_seen += 1
            if entries_seen > MAX_PACKAGE_TREE_ENTRIES:
                raise CampaignPackageError(f"{label} exceeds tree-entry cap")
            if not name or "/" in name or "\x00" in name:
                raise CampaignPackageError(f"{label} contains an unsafe directory entry")
            relative_path = PurePosixPath(name) if prefix is None else prefix / name
            relative = relative_path.as_posix()
            _safe_relative_path(relative, label=f"{label} path")
            try:
                descriptor = os.open(name, child_flags, dir_fd=directory_descriptor)
            except OSError as exc:
                raise CampaignPackageError(
                    f"{label} contains a symlink or unreadable entry: {relative}"
                ) from exc
            try:
                metadata = os.fstat(descriptor)
                if stat.S_ISDIR(metadata.st_mode):
                    visit(descriptor, relative_path)
                    continue
                if not stat.S_ISREG(metadata.st_mode):
                    raise CampaignPackageError(
                        f"{label} contains a non-regular file: {relative}"
                    )
                if relative in forbidden_paths:
                    raise CampaignPackageError(
                        f"{label} contains reserved control path {relative}"
                    )
                payload = _read_regular_descriptor_bounded(
                    descriptor, label=f"{label} file", relative=relative
                )
            finally:
                os.close(descriptor)
            total += len(payload)
            if total > MAX_PACKAGE_BYTES:
                raise CampaignPackageError(f"{label} exceeds aggregate byte cap")
            result[relative] = payload
            if len(result) > file_limit:
                raise CampaignPackageError(f"{label} exceeds file-count cap")

    try:
        if not stat.S_ISDIR(os.fstat(root_descriptor).st_mode):
            raise CampaignPackageError(f"{label} root is not a directory")
        visit(root_descriptor, None)
    finally:
        os.close(root_descriptor)
    return result


def _profile_roles(profile: ProblemProfile, paths: Iterable[str]) -> dict[str, tuple[str, ...]]:
    declared = {item.path: item.role for item in profile.required_inputs}
    available = set(paths)
    missing = set(declared) - available
    if missing:
        raise ProblemProfileError(
            "source package is missing profile inputs: " + ", ".join(sorted(missing))
        )
    return {
        path: (declared[path],) if path in declared else ("package_payload",)
        for path in available
    }


def _validate_profile_against_problem(
    profile: ProblemProfile, loaded: LoadedProblemPackage
) -> None:
    known_capabilities = {
        entry.capability for entry in loaded.validator_registry.validator_entries
    }
    policy_capabilities = set(loaded.acceptance_policy.required_validation_capabilities)
    for requirement in loaded.acceptance_policy.artifact_validation_requirements:
        policy_capabilities.update(requirement.required_capabilities)
    profile_capabilities = set(profile.required_validation_capabilities)
    if not policy_capabilities <= profile_capabilities:
        raise ProblemProfileError(
            "profile validation capabilities omit an acceptance-policy requirement"
        )
    if not profile_capabilities <= known_capabilities:
        raise ProblemProfileError("profile references capabilities absent from the registry")
    policy_kinds = {
        requirement.artifact_kind
        for requirement in loaded.acceptance_policy.artifact_validation_requirements
    }
    if not policy_kinds <= set(profile.accepted_artifact_kinds):
        raise ProblemProfileError(
            "profile accepted artifact kinds omit an acceptance-policy requirement"
        )


def build_campaign_package(
    source_root: str | Path,
    *,
    profile: ProblemProfile,
    campaign_id: str,
    campaign_version: str,
    root_claim: Mapping[str, Any],
    budget: CampaignBudget,
    stop_policy: CampaignStopPolicy,
    requested_by: str,
    requested_at: str,
) -> CampaignPackageBuild:
    """Build canonical package records without writing or issuing approval."""

    profile = _reparse_exact_record(
        profile,
        ProblemProfile,
        label="problem profile",
        error_type=ProblemProfileError,
    )
    budget = _reparse_exact_record(
        budget,
        CampaignBudget,
        label="campaign budget",
        error_type=CampaignPackageError,
    )
    stop_policy = _reparse_exact_record(
        stop_policy,
        CampaignStopPolicy,
        label="campaign stop policy",
        error_type=CampaignPackageError,
    )
    if type(source_root) not in {str, _CONCRETE_PATH_TYPE}:
        raise CampaignPackageError("source_root must be an exact str or Path")
    source = Path(source_root)
    loaded = load_problem_package(source)
    _validate_profile_against_problem(profile, loaded)
    all_source_files = _walk_source_files(source)
    for entry in loaded.inventory:
        observed = all_source_files.get(entry.path)
        if (
            observed is None
            or len(observed) != entry.byte_length
            or not hmac.compare_digest(sha256_digest(observed), entry.digest)
        ):
            raise CampaignPackageError(
                f"source package changed across the guarded build: {entry.path}"
            )
    declared_paths = {item.path for item in profile.required_inputs}
    semantic_paths = {item.path for item in loaded.inventory}
    missing_semantic_inputs = semantic_paths - declared_paths
    if missing_semantic_inputs:
        raise ProblemProfileError(
            "profile omits semantic package inputs: "
            + ", ".join(sorted(missing_semantic_inputs))
        )
    roles = _profile_roles(profile, all_source_files)
    # A profile is an allow-list, not merely a minimum.  Generated residue or
    # unrelated files beside the source package must not silently enter the
    # immutable execution closure.
    source_files = {
        item.path: all_source_files[item.path] for item in profile.required_inputs
    }
    roles = {path: roles[path] for path in source_files}

    manifest_digest = sha256_digest(canonical_json_bytes(loaded.manifest.to_dict()))
    plan = CampaignPlan(
        campaign_id=campaign_id,
        version=campaign_version,
        problem_id=loaded.manifest.id,
        problem_version=loaded.manifest.version,
        profile_id=profile.profile_id,
        profile_version=profile.profile_version,
        problem_profile_digest=profile.digest,
        semantic_fingerprint=loaded.semantic_fingerprint,
        problem_manifest_digest=manifest_digest,
        root_claim=root_claim,
        strategy_ids=profile.strategy_ids,
        budget=budget,
        stop_policy=stop_policy,
        execution_policy=profile.execution_policy,
        acceptance_policy_digest=loaded.acceptance_policy.digest,
        validator_registry_digest=loaded.validator_registry.digest,
    ).with_digest()
    plan_payload = canonical_json_bytes(plan.to_dict())
    locked_payloads = {**source_files, CAMPAIGN_PLAN_PATH: plan_payload}
    roles[CAMPAIGN_PLAN_PATH] = ("campaign_plan",)
    files = tuple(
        LockedPackageFile(
            path=path,
            roles=tuple(sorted(roles[path])),
            byte_length=len(payload),
            digest=sha256_digest(payload),
        )
        for path, payload in sorted(locked_payloads.items())
    )
    lock_root = PackageLockRoot(
        problem_id=loaded.manifest.id,
        problem_version=loaded.manifest.version,
        problem_profile_digest=profile.digest,
        campaign_plan_digest=plan.digest,
        semantic_fingerprint=loaded.semantic_fingerprint,
        files=files,
        file_count=len(files),
        total_byte_length=sum(len(payload) for payload in locked_payloads.values()),
        closure_digest=_framed_closure_digest(locked_payloads),
    ).with_digest()
    request = SemanticReviewRequest(
        problem_id=loaded.manifest.id,
        problem_version=loaded.manifest.version,
        campaign_id=plan.campaign_id,
        campaign_plan_digest=plan.digest,
        problem_profile_digest=profile.digest,
        package_lock_root_digest=lock_root.digest,
        domain_pack_and_version=profile.domain_pack_and_version,
        semantic_fingerprint=loaded.semantic_fingerprint,
        problem_manifest_digest=manifest_digest,
        acceptance_policy_digest=loaded.acceptance_policy.digest,
        validator_registry_digest=loaded.validator_registry.digest,
        execution_policy_digest=profile.execution_policy.digest,
        executor_authority_digest=(
            profile.execution_policy.executor_authority_digest
        ),
        requested_by=requested_by,
        requested_at=requested_at,
    ).with_digest()
    published_payloads = {
        **locked_payloads,
        PACKAGE_LOCK_ROOT_PATH: canonical_json_bytes(lock_root.to_dict()),
        SEMANTIC_REVIEW_REQUEST_PATH: canonical_json_bytes(request.to_dict()),
    }
    return CampaignPackageBuild(
        source_root=source.resolve(strict=True),
        problem_package=loaded,
        profile=profile,
        campaign_plan=plan,
        package_lock_root=lock_root,
        semantic_review_request=request,
        files=tuple(
            CampaignPackageBuildFile(path=path, payload=payload)
            for path, payload in sorted(published_payloads.items())
        ),
    )


def _strict_canonical_model(
    payload: bytes | None, model_type: type[StrictModel], *, label: str
) -> StrictModel:
    if type(payload) is not bytes:
        raise CampaignPackageError(f"{label} bytes are missing")
    if len(payload) > MAX_PACKAGE_FILE_BYTES:
        raise CampaignPackageError(f"{label} exceeds the file cap")
    try:
        import json

        def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for key, item in items:
                if key in result:
                    raise ValueError(f"duplicate object key {key!r}")
                result[key] = item
            return result

        def reject_constant(value: str) -> Any:
            raise ValueError(f"non-standard JSON constant {value!r}")

        value = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=pairs,
            parse_constant=reject_constant,
        )
    except (UnicodeDecodeError, ValueError) as exc:
        raise CampaignPackageError(f"{label} is not strict canonical JSON") from exc
    if not isinstance(value, Mapping):
        raise CampaignPackageError(f"{label} must contain one object")
    try:
        parsed = model_type.from_dict(value)
    except (SchemaValidationError, DigestValidationError) as exc:
        raise CampaignPackageError(f"{label}: {exc}") from exc
    if canonical_json_bytes(parsed.to_dict()) != payload:
        raise CampaignPackageError(f"{label} bytes are not canonical JSON")
    return parsed


def _external_model(
    value: Mapping[str, Any] | StrictModel | None,
    model_type: type[StrictModel],
    *,
    label: str,
    error_type: type[Exception],
) -> StrictModel | None:
    if value is None:
        return None
    try:
        if type(value) is model_type:
            return _reparse_exact_record(
                value,
                model_type,
                label=label,
                error_type=error_type,
            )
        if not isinstance(value, Mapping):
            raise SchemaValidationError(f"{label} must be an object")
        parsed = model_type.from_dict(value)
        return _reparse_exact_record(
            parsed,
            model_type,
            label=label,
            error_type=error_type,
        )
    except (SchemaValidationError, DigestValidationError) as exc:
        raise error_type(f"{label}: {exc}") from exc


def _same(actual: str, expected: str, *, label: str, error: type[Exception]) -> None:
    if not hmac.compare_digest(actual, expected):
        raise error(f"{label} is not bound to the loaded campaign package")


def _validate_control_links(
    loaded: LoadedProblemPackage,
    profile: ProblemProfile,
    plan: CampaignPlan,
    lock_root: PackageLockRoot,
    request: SemanticReviewRequest,
) -> None:
    manifest_digest = sha256_digest(canonical_json_bytes(loaded.manifest.to_dict()))
    plan_expected = {
        "problem_id": loaded.manifest.id,
        "problem_version": loaded.manifest.version,
        "profile_id": profile.profile_id,
        "profile_version": profile.profile_version,
        "problem_profile_digest": profile.digest,
        "semantic_fingerprint": loaded.semantic_fingerprint,
        "problem_manifest_digest": manifest_digest,
        "acceptance_policy_digest": loaded.acceptance_policy.digest,
        "validator_registry_digest": loaded.validator_registry.digest,
    }
    for name, expected in plan_expected.items():
        _same(getattr(plan, name), expected, label=f"CampaignPlan.{name}", error=CampaignPackageError)
    if plan.strategy_ids != profile.strategy_ids:
        raise CampaignPackageError("CampaignPlan.strategy_ids differ from the profile")
    if plan.execution_policy != profile.execution_policy:
        raise CampaignPackageError(
            "CampaignPlan.execution_policy differs from the profile"
        )

    lock_expected = {
        "problem_id": loaded.manifest.id,
        "problem_version": loaded.manifest.version,
        "problem_profile_digest": profile.digest,
        "campaign_plan_digest": plan.digest,
        "semantic_fingerprint": loaded.semantic_fingerprint,
    }
    for name, expected in lock_expected.items():
        _same(
            getattr(lock_root, name),
            expected,
            label=f"PackageLockRoot.{name}",
            error=CampaignPackageError,
        )

    request_expected = {
        "problem_id": loaded.manifest.id,
        "problem_version": loaded.manifest.version,
        "campaign_id": plan.campaign_id,
        "campaign_plan_digest": plan.digest,
        "problem_profile_digest": profile.digest,
        "package_lock_root_digest": lock_root.digest,
        "execution_policy_digest": profile.execution_policy.digest,
        "executor_authority_digest": (
            profile.execution_policy.executor_authority_digest
        ),
        "domain_pack_and_version": profile.domain_pack_and_version,
        "semantic_fingerprint": loaded.semantic_fingerprint,
        "problem_manifest_digest": manifest_digest,
        "acceptance_policy_digest": loaded.acceptance_policy.digest,
        "validator_registry_digest": loaded.validator_registry.digest,
    }
    for name, expected in request_expected.items():
        _same(
            getattr(request, name),
            expected,
            label=f"SemanticReviewRequest.{name}",
            error=CampaignPackageError,
        )


def _validate_locked_tree(
    observed: Mapping[str, bytes], lock_root: PackageLockRoot
) -> None:
    locked = {entry.path: entry for entry in lock_root.files}
    expected_paths = set(locked) | {PACKAGE_LOCK_ROOT_PATH, SEMANTIC_REVIEW_REQUEST_PATH}
    if set(observed) != expected_paths:
        missing = expected_paths - set(observed)
        extra = set(observed) - expected_paths
        details = []
        if missing:
            details.append("missing=" + ",".join(sorted(missing)))
        if extra:
            details.append("extra=" + ",".join(sorted(extra)))
        raise CampaignPackageError("package file inventory differs: " + "; ".join(details))
    payloads: dict[str, bytes] = {}
    for path, entry in locked.items():
        payload = observed[path]
        if len(payload) != entry.byte_length or not hmac.compare_digest(
            sha256_digest(payload), entry.digest
        ):
            raise CampaignPackageError(f"locked package file drifted: {path}")
        payloads[path] = payload
    if not hmac.compare_digest(_framed_closure_digest(payloads), lock_root.closure_digest):
        raise CampaignPackageError("PackageLockRoot.closure_digest does not match bytes")


def _walk_source_files_allow_controls(root: Path) -> dict[str, bytes]:
    return _read_tree_bounded(
        root,
        label="campaign package",
        file_limit=MAX_PACKAGE_FILES + 2,
    )


def _validate_approval(
    approval: SemanticReviewApproval,
    *,
    plan: CampaignPlan,
    profile: ProblemProfile,
    lock_root: PackageLockRoot,
    request: SemanticReviewRequest,
) -> None:
    expected = {
        "semantic_review_request_digest": request.digest,
        "problem_id": plan.problem_id,
        "problem_version": plan.problem_version,
        "campaign_plan_digest": plan.digest,
        "problem_profile_digest": profile.digest,
        "package_lock_root_digest": lock_root.digest,
        "execution_policy_digest": profile.execution_policy.digest,
        "executor_authority_digest": (
            profile.execution_policy.executor_authority_digest
        ),
    }
    for name, value in expected.items():
        _same(
            getattr(approval, name),
            value,
            label=f"SemanticReviewApproval.{name}",
            error=CampaignApprovalError,
        )
    if _parse_timestamp(
        approval.approved_at, label="SemanticReviewApproval.approved_at"
    ) < _parse_timestamp(request.requested_at, label="SemanticReviewRequest.requested_at"):
        raise CampaignApprovalError("approval predates the semantic review request")


def _validate_activation(
    activation: CampaignActivationRecordV2,
    *,
    loaded: LoadedProblemPackage,
    plan: CampaignPlan,
    profile: ProblemProfile,
    lock_root: PackageLockRoot,
    request: SemanticReviewRequest,
    approval: SemanticReviewApproval,
    preflight: CampaignPreflightReceipt,
) -> None:
    expected = {
        "campaign_id": plan.campaign_id,
        "campaign_plan_digest": plan.digest,
        "problem_profile_digest": profile.digest,
        "package_lock_root_digest": lock_root.digest,
        "semantic_review_request_digest": request.digest,
        "semantic_review_approval_digest": approval.digest,
        "semantic_fingerprint": loaded.semantic_fingerprint,
        "problem_manifest_digest": plan.problem_manifest_digest,
        "acceptance_policy_digest": loaded.acceptance_policy.digest,
        "validator_registry_digest": loaded.validator_registry.digest,
        "preflight_receipt_digest": preflight.digest,
        "execution_policy_digest": profile.execution_policy.digest,
        "executor_authority_digest": (
            profile.execution_policy.executor_authority_digest
        ),
    }
    for name, value in expected.items():
        _same(
            getattr(activation, name),
            value,
            label=f"CampaignActivationRecordV2.{name}",
            error=CampaignActivationError,
        )
    if _parse_timestamp(
        activation.activated_at, label="CampaignActivationRecordV2.activated_at"
    ) < _parse_timestamp(preflight.checked_at, label="CampaignPreflightReceipt.checked_at"):
        raise CampaignActivationError("activation predates successful preflight")


def _validate_preflight(
    preflight: CampaignPreflightReceipt,
    *,
    problem: LoadedProblemPackage,
    plan: CampaignPlan,
    profile: ProblemProfile,
    lock_root: PackageLockRoot,
    approval: SemanticReviewApproval,
) -> None:
    expected = {
        "campaign_id": plan.campaign_id,
        "campaign_plan_digest": plan.digest,
        "problem_profile_digest": profile.digest,
        "package_lock_root_digest": lock_root.digest,
        "semantic_review_approval_digest": approval.digest,
        "execution_policy_digest": profile.execution_policy.digest,
        "executor_authority_digest": (
            profile.execution_policy.executor_authority_digest
        ),
    }
    for name, value in expected.items():
        _same(
            getattr(preflight, name),
            value,
            label=f"CampaignPreflightReceipt.{name}",
            error=CampaignPreflightError,
        )
    if not preflight.passed:
        raise CampaignPreflightError("campaign preflight did not pass")
    expected_checks = {
        "acceptance_policy": problem.acceptance_policy.digest,
        "campaign_plan": plan.digest,
        "execution_policy": profile.execution_policy.digest,
        "executor_authority": profile.execution_policy.executor_authority_digest,
        "package_lock_root": lock_root.digest,
        "problem_profile": profile.digest,
        "semantic_fingerprint": problem.semantic_fingerprint,
        "validator_registry": problem.validator_registry.digest,
    }
    observed_checks = {
        check.name: check.subject_digest for check in preflight.checks
    }
    if observed_checks != expected_checks:
        raise CampaignPreflightError(
            "campaign preflight checks do not bind the complete required subject set"
        )
    if _parse_timestamp(
        preflight.checked_at, label="CampaignPreflightReceipt.checked_at"
    ) < _parse_timestamp(approval.approved_at, label="SemanticReviewApproval.approved_at"):
        raise CampaignPreflightError("preflight predates semantic approval")


def load_campaign_package(
    package_root: str | Path,
    *,
    registry: ProblemProfileRegistry,
    approval: Mapping[str, Any] | SemanticReviewApproval | None = None,
    preflight: Mapping[str, Any] | CampaignPreflightReceipt | None = None,
    activation: Mapping[str, Any] | CampaignActivationRecordV2 | None = None,
) -> LoadedCampaignPackage:
    """Load an immutable campaign package and derive its gated lifecycle state."""

    if type(package_root) not in {str, _CONCRETE_PATH_TYPE}:
        raise CampaignPackageError("package_root must be an exact str or Path")
    if type(registry) is not ProblemProfileRegistry:
        raise ProblemProfileError("registry must be an exact ProblemProfileRegistry")
    root = Path(package_root)
    try:
        root = root.resolve(strict=True)
    except OSError as exc:
        raise CampaignPackageError("campaign package root does not exist") from exc
    if not root.is_dir():
        raise CampaignPackageError("campaign package root is not a directory")

    observed_tree = _walk_source_files_allow_controls(root)
    try:
        problem = load_problem_package(root)
    except (SchemaValidationError, DigestValidationError) as exc:
        raise CampaignPackageError(f"problem package validation failed: {exc}") from exc
    for entry in problem.inventory:
        payload = observed_tree.get(entry.path)
        if (
            payload is None
            or len(payload) != entry.byte_length
            or not hmac.compare_digest(sha256_digest(payload), entry.digest)
        ):
            raise CampaignPackageError(
                f"problem package changed across the guarded load: {entry.path}"
            )
    plan_model = _strict_canonical_model(
        observed_tree.get(CAMPAIGN_PLAN_PATH),
        CampaignPlan,
        label=CAMPAIGN_PLAN_PATH,
    )
    lock_model = _strict_canonical_model(
        observed_tree.get(PACKAGE_LOCK_ROOT_PATH),
        PackageLockRoot,
        label=PACKAGE_LOCK_ROOT_PATH,
    )
    request_model = _strict_canonical_model(
        observed_tree.get(SEMANTIC_REVIEW_REQUEST_PATH),
        SemanticReviewRequest,
        label=SEMANTIC_REVIEW_REQUEST_PATH,
    )
    assert isinstance(plan_model, CampaignPlan)
    assert isinstance(lock_model, PackageLockRoot)
    assert isinstance(request_model, SemanticReviewRequest)
    profile = registry.resolve(plan_model.profile_id, plan_model.profile_version)
    _validate_profile_against_problem(profile, problem)
    _validate_control_links(problem, profile, plan_model, lock_model, request_model)
    _validate_locked_tree(observed_tree, lock_model)

    approval_model = _external_model(
        approval,
        SemanticReviewApproval,
        label="semantic review approval",
        error_type=CampaignApprovalError,
    )
    assert approval_model is None or isinstance(approval_model, SemanticReviewApproval)
    if approval_model is not None:
        _validate_approval(
            approval_model,
            plan=plan_model,
            profile=profile,
            lock_root=lock_model,
            request=request_model,
        )

    preflight_model = _external_model(
        preflight,
        CampaignPreflightReceipt,
        label="campaign preflight receipt",
        error_type=CampaignPreflightError,
    )
    assert preflight_model is None or isinstance(preflight_model, CampaignPreflightReceipt)
    if preflight_model is not None:
        if approval_model is None:
            raise CampaignPreflightError("campaign preflight requires explicit review approval")
        _validate_preflight(
            preflight_model,
            problem=problem,
            plan=plan_model,
            profile=profile,
            lock_root=lock_model,
            approval=approval_model,
        )

    activation_model = _external_model(
        activation,
        CampaignActivationRecordV2,
        label="campaign activation",
        error_type=CampaignActivationError,
    )
    assert activation_model is None or isinstance(activation_model, CampaignActivationRecordV2)
    if activation_model is not None:
        if approval_model is None or preflight_model is None:
            raise CampaignActivationError(
                "campaign activation requires explicit approval and successful preflight"
            )
        _validate_activation(
            activation_model,
            loaded=problem,
            plan=plan_model,
            profile=profile,
            lock_root=lock_model,
            request=request_model,
            approval=approval_model,
            preflight=preflight_model,
        )

    return LoadedCampaignPackage(
        package_root=root,
        problem_package=problem,
        profile=profile,
        campaign_plan=plan_model,
        package_lock_root=lock_model,
        semantic_review_request=request_model,
        approval=approval_model,
        preflight=preflight_model,
        activation=activation_model,
        semantic_valid=True,
        approved=approval_model is not None,
        execution_ready=(
            activation_model is not None
            and profile.execution_policy.mode == "production"
        ),
        unverified_test_ready=(
            activation_model is not None
            and profile.execution_policy.mode == "unverified_test"
        ),
    )


def _remove_stage(path: Path) -> None:
    if not path.exists():
        return
    for directory, names, filenames in os.walk(path, topdown=False):
        current = Path(directory)
        for filename in filenames:
            try:
                (current / filename).chmod(0o600)
            except OSError:
                pass
        for name in names:
            try:
                (current / name).chmod(0o700)
            except OSError:
                pass
    try:
        path.chmod(0o700)
    except OSError:
        pass
    shutil.rmtree(path, ignore_errors=True)


def publish_campaign_package(
    build: CampaignPackageBuild,
    destination_root: str | Path,
) -> Path:
    """Atomically publish *build* at ``root/problem_id/problem_version``.

    Existing version directories are never modified or replaced.  A staged
    package is fully reloaded before the one-directory rename that publishes
    it.  The function creates no approval or activation material.
    """

    if type(build) is not CampaignPackageBuild:
        raise PackagePublicationError("build must be an exact CampaignPackageBuild")
    if type(destination_root) not in {str, _CONCRETE_PATH_TYPE}:
        raise PackagePublicationError("destination_root must be an exact str or Path")
    for record, expected_type, label in (
        (build.profile, ProblemProfile, "profile"),
        (build.campaign_plan, CampaignPlan, "campaign plan"),
        (build.package_lock_root, PackageLockRoot, "package lock root"),
        (
            build.semantic_review_request,
            SemanticReviewRequest,
            "semantic review request",
        ),
    ):
        _reparse_exact_record(
            record,
            expected_type,
            label=f"build {label}",
            error_type=PackagePublicationError,
        )
    supplied_payloads: dict[str, bytes] = {}
    for entry in build.files:
        if type(entry) is not CampaignPackageBuildFile or type(entry.path) is not str:
            raise PackagePublicationError("build files must be exact CampaignPackageBuildFile values")
        if type(entry.payload) is not bytes:
            raise PackagePublicationError("build file payloads must be exact bytes")
        if entry.path in supplied_payloads:
            raise PackagePublicationError("build files contain duplicate paths")
        supplied_payloads[entry.path] = entry.payload
    expected_control_payloads = {
        CAMPAIGN_PLAN_PATH: canonical_json_bytes(build.campaign_plan.to_dict()),
        PACKAGE_LOCK_ROOT_PATH: canonical_json_bytes(build.package_lock_root.to_dict()),
        SEMANTIC_REVIEW_REQUEST_PATH: canonical_json_bytes(
            build.semantic_review_request.to_dict()
        ),
    }
    if any(
        supplied_payloads.get(path) != payload
        for path, payload in expected_control_payloads.items()
    ):
        raise PackagePublicationError(
            "build control files differ from the typed campaign build records"
        )
    locked_entries = {entry.path: entry for entry in build.package_lock_root.files}
    expected_paths = set(locked_entries) | set(expected_control_payloads)
    if set(supplied_payloads) != expected_paths:
        raise PackagePublicationError("build file paths differ from PackageLockRoot")
    locked_payloads: dict[str, bytes] = {}
    for path, locked in locked_entries.items():
        payload = supplied_payloads[path]
        if len(payload) != locked.byte_length or not hmac.compare_digest(
            sha256_digest(payload), locked.digest
        ):
            raise PackagePublicationError(f"build payload differs from lock: {path}")
        locked_payloads[path] = payload
    if not hmac.compare_digest(
        _framed_closure_digest(locked_payloads), build.package_lock_root.closure_digest
    ):
        raise PackagePublicationError("build payload closure differs from PackageLockRoot")
    destination = Path(destination_root)
    try:
        destination.mkdir(parents=True, exist_ok=True)
        if destination.is_symlink():
            raise PackagePublicationError("destination_root must not be a symlink")
        destination = destination.resolve(strict=True)
    except PackagePublicationError:
        raise
    except OSError as exc:
        raise PackagePublicationError("could not create destination_root") from exc
    if not destination.is_dir():
        raise PackagePublicationError("destination_root is not a directory")

    problem_id = _safe_path_segment(build.campaign_plan.problem_id, label="problem_id")
    version = _safe_path_segment(build.campaign_plan.problem_version, label="problem_version")
    problem_root = destination / problem_id
    try:
        problem_root.mkdir(mode=0o755, exist_ok=True)
        if problem_root.is_symlink() or not problem_root.is_dir():
            raise PackagePublicationError("problem publication directory is unsafe")
        problem_root = problem_root.resolve(strict=True)
        problem_root.relative_to(destination)
    except (OSError, ValueError) as exc:
        if isinstance(exc, PackagePublicationError):
            raise
        raise PackagePublicationError("could not prepare problem publication directory") from exc
    target = problem_root / version
    if target.exists() or target.is_symlink():
        raise PackagePublicationError(f"immutable package target already exists: {target}")

    try:
        stage = Path(tempfile.mkdtemp(prefix=f".{version}.stage-", dir=problem_root))
    except OSError as exc:
        raise PackagePublicationError("could not create package staging directory") from exc
    published = False

    def roll_back() -> bool:
        nonlocal published
        if published:
            try:
                os.rename(target, stage)
                published = False
            except OSError:
                return False
        _remove_stage(stage)
        return True

    try:
        for entry in build.files:
            relative = _safe_relative_path(entry.path, label="build file path")
            target_file = stage.joinpath(*PurePosixPath(relative).parts)
            target_file.parent.mkdir(parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            descriptor = os.open(target_file, flags, 0o600)
            try:
                with os.fdopen(descriptor, "wb", closefd=True) as stream:
                    stream.write(entry.payload)
                    stream.flush()
                    os.fsync(stream.fileno())
            except Exception:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
                raise

        registry = ProblemProfileRegistry((build.profile,)).freeze()
        loaded = load_campaign_package(stage, registry=registry)
        if (
            loaded.campaign_plan != build.campaign_plan
            or loaded.package_lock_root != build.package_lock_root
            or loaded.semantic_review_request != build.semantic_review_request
        ):
            raise PackagePublicationError("staged package differs from the build")

        for directory, names, filenames in os.walk(stage, topdown=False):
            current = Path(directory)
            for filename in filenames:
                (current / filename).chmod(0o444)
            for name in names:
                (current / name).chmod(0o555)
        stage.chmod(0o555)
        if target.exists() or target.is_symlink():
            raise PackagePublicationError(f"immutable package target already exists: {target}")
        os.rename(stage, target)
        published = True
        parent_fd = os.open(problem_root, os.O_RDONLY)
        try:
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
        return target
    except BaseException as exc:
        cleaned = roll_back()
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise
        if not cleaned:
            raise PackagePublicationError(
                "campaign package publication failed after rename and rollback failed; "
                f"inspect exact target {target}: {exc}"
            ) from exc
        if isinstance(exc, PackagePublicationError):
            raise
        raise PackagePublicationError(f"campaign package publication failed: {exc}") from exc


__all__ = [
    "CAMPAIGN_ACTIVATION_TYPE_V2",
    "CAMPAIGN_PREFLIGHT_RECEIPT_TYPE",
    "CAMPAIGN_PLAN_PATH",
    "CAMPAIGN_PLAN_TYPE",
    "PACKAGE_LOCK_ROOT_PATH",
    "PACKAGE_LOCK_ROOT_TYPE",
    "PROBLEM_PROFILE_TYPE",
    "SEMANTIC_REVIEW_APPROVAL_DECISION",
    "SEMANTIC_REVIEW_APPROVAL_TYPE",
    "SEMANTIC_REVIEW_REQUEST_PATH",
    "SEMANTIC_REVIEW_REQUEST_TYPE",
    "CampaignActivationError",
    "CampaignActivationRecordV2",
    "CampaignApprovalError",
    "CampaignBudget",
    "CampaignExecutionPolicy",
    "CampaignPackageBuild",
    "CampaignPackageBuildFile",
    "CampaignPackageError",
    "CampaignPreflightError",
    "CampaignPreflightReceipt",
    "CampaignPlan",
    "CampaignStopPolicy",
    "LoadedCampaignPackage",
    "LockedPackageFile",
    "PackageLockRoot",
    "PackagePublicationError",
    "ProblemProfile",
    "ProblemProfileError",
    "ProblemProfileRegistry",
    "ProfileInput",
    "PreflightCheck",
    "SemanticReviewApproval",
    "SemanticReviewRequest",
    "StrategyCommandBinding",
    "build_campaign_package",
    "load_campaign_package",
    "publish_campaign_package",
]
