"""Strict loading and semantic locking for ProofGraph problem packages.

The Phase-1 bootstrap deliberately accepts the JSON subset of YAML 1.2 for
``*.yaml`` records.  This keeps package loading dependency-free and offline
while retaining exact duplicate-key, digest, and byte-level checks.

Loading a package never constitutes human approval and never freezes it.  A
package is eligible for search only when the caller supplies a separately
content-addressed :class:`SemanticLockApproval` mapping bound to the loaded
semantic fingerprint and policy chain.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import date, datetime, timezone
import hmac
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
from typing import Any, ClassVar

from .canonical import (
    DigestValidationError,
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .models import (
    AcceptancePolicy,
    ProblemManifest,
    StrictModel,
    ValidatorRegistry,
)


PROBLEM_MANIFEST_PATH = "problem.yaml"
ACCEPTANCE_POLICY_PATH = "acceptance_policy.yaml"
VALIDATOR_REGISTRY_PATH = "validator_registry.yaml"
SANITY_SUITE_PATH = "sanity/examples.json"
COUNTEREXAMPLE_SCHEMA_PATH = "counterexample.schema.json"
LITERATURE_SNAPSHOT_PATH = "literature.md"

SEMANTIC_APPROVAL_TYPE = "proofgraph.semantic_lock.approval.v1"
SEMANTIC_APPROVAL_DECISION = "approve_for_search"

_DATE_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}\Z")
_UTC_TIMESTAMP_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?Z\Z"
)


class ProblemPackageError(SchemaValidationError):
    """Base error for malformed or unsafe problem packages."""


class PackagePathError(ProblemPackageError):
    """Raised when a package path is unsafe, escapes, or is not a file."""


class SpecificationMismatchError(DigestValidationError):
    """Raised when ``formal_target.specification_hash`` does not verify."""


class ApprovalValidationError(DigestValidationError):
    """Raised when an explicitly supplied approval is invalid or stale."""


class PackageDriftError(DigestValidationError):
    """Raised when a loaded package no longer matches its byte inventory."""


@dataclass(frozen=True, slots=True, kw_only=True)
class PackageFileInventoryEntry:
    """One exact package input captured at load time."""

    path: str
    resolved_path: str
    roles: tuple[str, ...]
    byte_length: int
    digest: str

    def __post_init__(self) -> None:
        if not self.path or not self.resolved_path or not self.roles:
            raise SchemaValidationError("package inventory entries must be nonempty")
        if self.byte_length < 0:
            raise SchemaValidationError("package inventory byte_length is negative")
        validate_digest(self.digest)


@dataclass(frozen=True, slots=True, kw_only=True)
class SemanticLockApproval(StrictModel):
    """Structurally typed approval supplied by an external human workflow.

    This record proves only that a caller supplied a digest-valid mapping with
    exact bindings.  It does not authenticate ``approved_by`` or itself prove
    that a human reviewed the package; authentication and authorization live
    outside this bootstrap loader.
    """

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    type: str
    decision: str
    problem_id: str
    problem_version: str
    semantic_fingerprint: str
    acceptance_policy_digest: str
    validator_registry_digest: str
    approved_by: str
    approved_at: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.type != SEMANTIC_APPROVAL_TYPE:
            raise SchemaValidationError(
                f"SemanticLockApproval.type must be {SEMANTIC_APPROVAL_TYPE!r}"
            )
        if self.decision != SEMANTIC_APPROVAL_DECISION:
            raise SchemaValidationError(
                "SemanticLockApproval.decision must be "
                f"{SEMANTIC_APPROVAL_DECISION!r}"
            )
        for name in (
            "problem_id",
            "problem_version",
            "approved_by",
            "approved_at",
        ):
            value = getattr(self, name)
            if not value or value.strip() != value:
                raise SchemaValidationError(
                    f"SemanticLockApproval.{name} must be a nonempty trimmed string"
                )
        if _UTC_TIMESTAMP_RE.fullmatch(self.approved_at) is None:
            raise SchemaValidationError(
                "SemanticLockApproval.approved_at must be an RFC 3339 UTC timestamp"
            )
        try:
            approved_at = datetime.fromisoformat(
                self.approved_at.removesuffix("Z") + "+00:00"
            )
        except ValueError as exc:
            raise SchemaValidationError(
                "SemanticLockApproval.approved_at must be an RFC 3339 UTC timestamp"
            ) from exc
        if not self.approved_at.endswith("Z") or approved_at.tzinfo != timezone.utc:
            raise SchemaValidationError(
                "SemanticLockApproval.approved_at must be an RFC 3339 UTC timestamp"
            )
        for name in (
            "semantic_fingerprint",
            "acceptance_policy_digest",
            "validator_registry_digest",
        ):
            validate_digest(getattr(self, name))
        if self.digest:
            validate_digest(self.digest)


@dataclass(frozen=True, slots=True, kw_only=True)
class LoadedProblemPackage:
    """Immutable, byte-inventoried view of a verified problem package."""

    package_root: Path
    manifest: ProblemManifest
    acceptance_policy: AcceptancePolicy
    validator_registry: ValidatorRegistry
    semantic_fingerprint: str
    inventory: tuple[PackageFileInventoryEntry, ...]
    approval: SemanticLockApproval | None
    eligible_for_search: bool

    @classmethod
    def load(
        cls,
        package_root: str | Path,
        *,
        approval: Mapping[str, Any] | SemanticLockApproval | None = None,
    ) -> "LoadedProblemPackage":
        return load_problem_package(package_root, approval=approval)

    def reverify(self) -> "LoadedProblemPackage":
        """Reload the package and raise :class:`PackageDriftError` on drift.

        Reverification covers all recorded bytes, safe path resolution,
        record digests and links, the specification hash, and the supplied
        approval binding.  It does not mutate or silently refresh this frozen
        snapshot.
        """

        approval: Mapping[str, Any] | None = None
        if self.approval is not None:
            approval = self.approval.to_dict()
        try:
            fresh = load_problem_package(self.package_root, approval=approval)
        except Exception as exc:
            if isinstance(exc, (KeyboardInterrupt, SystemExit)):
                raise
            raise PackageDriftError(f"problem package failed reverification: {exc}") from exc
        if fresh != self:
            raise PackageDriftError("problem package bytes or parsed records have drifted")
        return self


@dataclass(frozen=True, slots=True)
class _ReadFile:
    declaration: str
    resolved: Path
    payload: bytes


def _reject_json_constant(value: str) -> Any:
    raise ValueError(f"non-standard JSON constant {value!r} is forbidden")


def _strict_json(payload: bytes, *, label: str) -> Any:
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ProblemPackageError(f"{label}: expected UTF-8") from exc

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
        raise ProblemPackageError(
            f"{label}: expected strict JSON (the offline YAML 1.2 subset): {exc}"
        ) from exc


def _strict_json_object(payload: bytes, *, label: str) -> Mapping[str, Any]:
    value = _strict_json(payload, label=label)
    if not isinstance(value, Mapping):
        raise ProblemPackageError(f"{label}: top-level value must be an object")
    return value


def _validate_relative_declaration(value: str, *, label: str) -> PurePosixPath:
    if not isinstance(value, str) or not value or "\x00" in value:
        raise PackagePathError(f"{label}: expected a nonempty relative path")
    if "\\" in value:
        raise PackagePathError(f"{label}: package paths must use '/' separators")
    posix = PurePosixPath(value)
    windows = PureWindowsPath(value)
    if posix.is_absolute() or windows.is_absolute() or windows.drive:
        raise PackagePathError(f"{label}: absolute paths are forbidden")
    if ".." in posix.parts:
        raise PackagePathError(f"{label}: parent traversal is forbidden")
    return posix


def _read_package_file(root: Path, declaration: str, *, label: str) -> _ReadFile:
    relative = _validate_relative_declaration(declaration, label=label)
    candidate = root.joinpath(*relative.parts)
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise PackagePathError(f"{label}: path does not resolve to a file") from exc
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise PackagePathError(f"{label}: symlink or path escapes the package") from exc
    if not resolved.is_file():
        raise PackagePathError(f"{label}: path is not a regular file")
    try:
        payload = resolved.read_bytes()
        after = candidate.resolve(strict=True)
    except OSError as exc:
        raise PackagePathError(f"{label}: could not read file") from exc
    if after != resolved:
        raise PackagePathError(f"{label}: path changed while it was being read")
    try:
        after.relative_to(root)
    except ValueError as exc:
        raise PackagePathError(f"{label}: path escaped while it was being read") from exc
    if not after.is_file():
        raise PackagePathError(f"{label}: path stopped being a regular file")
    return _ReadFile(declaration=declaration, resolved=resolved, payload=payload)


def _required(mapping: Mapping[str, Any], key: str, *, label: str) -> Any:
    if key not in mapping:
        raise ProblemPackageError(f"{label}.{key} is required")
    value = mapping[key]
    if value is None:
        raise ProblemPackageError(f"{label}.{key} must not be null")
    return value


def _trimmed_string(mapping: Mapping[str, Any], key: str, *, label: str) -> str:
    value = _required(mapping, key, label=label)
    if not isinstance(value, str) or not value or value.strip() != value:
        raise ProblemPackageError(
            f"{label}.{key} must be a nonempty trimmed string"
        )
    return value


def _exact_keys(mapping: Mapping[str, Any], allowed: set[str], *, label: str) -> None:
    unknown = set(mapping) - allowed
    if unknown:
        raise ProblemPackageError(
            f"{label} has unknown fields: {', '.join(sorted(unknown))}"
        )


def _validate_manifest_sections(
    manifest: ProblemManifest,
) -> tuple[str, str, str, str, str, str]:
    source = manifest.source
    parameters = manifest.parameters
    formal = manifest.formal_target
    models = manifest.models

    _exact_keys(
        source,
        {"citation", "statement_snapshot", "open_status_checked_at"},
        label="ProblemManifest.source",
    )
    _exact_keys(
        formal,
        {"module", "theorem", "specification_hash"},
        label="ProblemManifest.formal_target",
    )
    _exact_keys(
        models,
        {"executable", "lean"},
        label="ProblemManifest.models",
    )

    citation = _required(source, "citation", label="ProblemManifest.source")
    if isinstance(citation, str):
        if not citation or citation.strip() != citation:
            raise ProblemPackageError(
                "ProblemManifest.source.citation must be nonempty and trimmed"
            )
    elif isinstance(citation, Mapping):
        if not citation:
            raise ProblemPackageError(
                "ProblemManifest.source.citation object must not be empty"
            )
    else:
        raise ProblemPackageError(
            "ProblemManifest.source.citation must be a string or object"
        )

    statement_path = _trimmed_string(
        source, "statement_snapshot", label="ProblemManifest.source"
    )
    checked_at = _trimmed_string(
        source, "open_status_checked_at", label="ProblemManifest.source"
    )
    if _DATE_RE.fullmatch(checked_at) is None:
        raise ProblemPackageError(
            "ProblemManifest.source.open_status_checked_at must be YYYY-MM-DD"
        )
    try:
        if date.fromisoformat(checked_at).isoformat() != checked_at:
            raise ValueError
    except ValueError as exc:
        raise ProblemPackageError(
            "ProblemManifest.source.open_status_checked_at is not a valid date"
        ) from exc

    variables = _required(
        parameters, "variables", label="ProblemManifest.parameters"
    )
    if not isinstance(variables, tuple) or not variables:
        raise ProblemPackageError(
            "ProblemManifest.parameters.variables must be a nonempty array"
        )
    _required(parameters, "target_region", label="ProblemManifest.parameters")

    formal_module = _trimmed_string(
        formal, "module", label="ProblemManifest.formal_target"
    )
    formal_theorem = _trimmed_string(
        formal, "theorem", label="ProblemManifest.formal_target"
    )
    specification_hash = _trimmed_string(
        formal, "specification_hash", label="ProblemManifest.formal_target"
    )
    validate_digest(specification_hash)

    executable_path = _trimmed_string(
        models, "executable", label="ProblemManifest.models"
    )
    lean_path = _trimmed_string(models, "lean", label="ProblemManifest.models")
    return (
        statement_path,
        executable_path,
        lean_path,
        formal_module,
        formal_theorem,
        specification_hash,
    )


def _framed_component(buffer: bytearray, label: str, payload: bytes) -> None:
    label_bytes = label.encode("utf-8")
    buffer.extend(len(label_bytes).to_bytes(8, "big"))
    buffer.extend(label_bytes)
    buffer.extend(len(payload).to_bytes(8, "big"))
    buffer.extend(payload)


def compute_semantic_fingerprint(
    *,
    source_snapshot_bytes: bytes,
    executable_model_bytes: bytes,
    lean_spec_bytes: bytes,
    parameters: Mapping[str, Any],
    formal_module: str,
    formal_theorem: str,
    executable_model_path: str,
    lean_model_path: str,
    symmetries: Sequence[Any],
    counterexample_schema_bytes: bytes,
    sanity_suite_bytes: bytes,
) -> str:
    """Hash the complete Phase-1 semantic lock using length-delimited bytes.

    JSON-shaped components use ProofGraph canonical JSON; source/model/spec,
    counterexample-schema, and sanity-suite inputs are included as their exact
    raw bytes.  Length-delimited labels make the transcript unambiguous.
    """

    raw_components = {
        "source_snapshot_bytes": source_snapshot_bytes,
        "executable_model_bytes": executable_model_bytes,
        "lean_spec_bytes": lean_spec_bytes,
        "counterexample_schema_bytes": counterexample_schema_bytes,
        "sanity_suite_bytes": sanity_suite_bytes,
    }
    for name, value in raw_components.items():
        if not isinstance(value, bytes):
            raise TypeError(f"{name} must be bytes")
    for name, value in (
        ("formal_module", formal_module),
        ("formal_theorem", formal_theorem),
        ("executable_model_path", executable_model_path),
        ("lean_model_path", lean_model_path),
    ):
        if not isinstance(value, str) or not value:
            raise SchemaValidationError(f"{name} must be a nonempty string")

    transcript = bytearray(b"ProofGraph semantic fingerprint\x00v1\x00")
    components = (
        ("parameters.canonical.json", canonical_json_bytes(parameters)),
        (
            "formal_target.canonical.json",
            canonical_json_bytes(
                {"module": formal_module, "theorem": formal_theorem}
            ),
        ),
        (
            "models.paths.canonical.json",
            canonical_json_bytes(
                {"executable": executable_model_path, "lean": lean_model_path}
            ),
        ),
        ("symmetries.canonical.json", canonical_json_bytes(tuple(symmetries))),
        ("source.statement_snapshot.raw", source_snapshot_bytes),
        ("models.executable.raw", executable_model_bytes),
        ("models.lean_spec.raw", lean_spec_bytes),
        ("counterexample.schema.raw", counterexample_schema_bytes),
        ("sanity.examples.raw", sanity_suite_bytes),
    )
    for label, payload in components:
        _framed_component(transcript, label, payload)
    return sha256_digest(bytes(transcript))


def compute_specification_hash(**kwargs: Any) -> str:
    """Alias with the manifest field's terminology."""

    return compute_semantic_fingerprint(**kwargs)


def _validate_policy_capabilities(
    policy: AcceptancePolicy, registry: ValidatorRegistry
) -> None:
    known = {entry.capability for entry in registry.validator_entries}
    required = policy.required_validation_capabilities
    if len(required) != len(set(required)):
        raise ProblemPackageError(
            "AcceptancePolicy.required_validation_capabilities contains duplicates"
        )
    missing = set(required) - known
    for requirement in policy.artifact_validation_requirements:
        capabilities = requirement.required_capabilities
        if len(capabilities) != len(set(capabilities)):
            raise ProblemPackageError(
                "AcceptancePolicy artifact requirement contains duplicate capabilities"
            )
        missing.update(set(capabilities) - known)
    if missing:
        raise ProblemPackageError(
            "AcceptancePolicy references capabilities absent from the locked "
            f"ValidatorRegistry: {', '.join(sorted(missing))}"
        )


def _parse_model(
    model_type: type[StrictModel], file: _ReadFile, *, label: str
) -> StrictModel:
    data = _strict_json_object(file.payload, label=label)
    try:
        return model_type.from_dict(data)
    except (SchemaValidationError, DigestValidationError) as exc:
        raise ProblemPackageError(f"{label}: {exc}") from exc


def _approval_for_package(
    approval: Mapping[str, Any] | SemanticLockApproval | None,
    *,
    manifest: ProblemManifest,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    semantic_fingerprint: str,
) -> SemanticLockApproval | None:
    if approval is None:
        return None
    if isinstance(approval, SemanticLockApproval):
        parsed = approval
        try:
            parsed.require_valid_digest()
        except DigestValidationError as exc:
            raise ApprovalValidationError(str(exc)) from exc
    else:
        if not isinstance(approval, Mapping):
            raise ApprovalValidationError("approval must be an object mapping")
        try:
            parsed = SemanticLockApproval.from_dict(approval)
        except (SchemaValidationError, DigestValidationError) as exc:
            raise ApprovalValidationError(str(exc)) from exc

    expected = {
        "problem_id": manifest.id,
        "problem_version": manifest.version,
        "semantic_fingerprint": semantic_fingerprint,
        "acceptance_policy_digest": policy.digest,
        "validator_registry_digest": registry.digest,
    }
    for name, value in expected.items():
        if not hmac.compare_digest(getattr(parsed, name), value):
            raise ApprovalValidationError(
                f"approval {name} is not bound to the loaded problem package"
            )
    return parsed


def load_problem_package(
    package_root: str | Path,
    *,
    approval: Mapping[str, Any] | SemanticLockApproval | None = None,
) -> LoadedProblemPackage:
    """Load, lock, and byte-inventory one problem package fail-closed."""

    root_input = Path(package_root)
    try:
        root = root_input.resolve(strict=True)
    except OSError as exc:
        raise PackagePathError("problem package root does not exist") from exc
    if not root.is_dir():
        raise PackagePathError("problem package root is not a directory")

    files: dict[str, _ReadFile] = {}
    roles: dict[str, set[str]] = {}

    def read(declaration: str, role: str) -> _ReadFile:
        existing = files.get(declaration)
        if existing is None:
            existing = _read_package_file(root, declaration, label=role)
            files[declaration] = existing
        roles.setdefault(declaration, set()).add(role)
        return existing

    manifest_file = read(PROBLEM_MANIFEST_PATH, "problem manifest")
    policy_file = read(ACCEPTANCE_POLICY_PATH, "acceptance policy")
    registry_file = read(VALIDATOR_REGISTRY_PATH, "validator registry")

    manifest_model = _parse_model(
        ProblemManifest, manifest_file, label=PROBLEM_MANIFEST_PATH
    )
    policy_model = _parse_model(
        AcceptancePolicy, policy_file, label=ACCEPTANCE_POLICY_PATH
    )
    registry_model = _parse_model(
        ValidatorRegistry, registry_file, label=VALIDATOR_REGISTRY_PATH
    )
    assert isinstance(manifest_model, ProblemManifest)
    assert isinstance(policy_model, AcceptancePolicy)
    assert isinstance(registry_model, ValidatorRegistry)

    if not hmac.compare_digest(
        manifest_model.acceptance_policy_digest, policy_model.digest
    ):
        raise DigestValidationError(
            "ProblemManifest.acceptance_policy_digest does not match "
            "acceptance_policy.yaml"
        )
    if not hmac.compare_digest(
        policy_model.validator_registry_digest, registry_model.digest
    ):
        raise DigestValidationError(
            "AcceptancePolicy.validator_registry_digest does not match "
            "validator_registry.yaml"
        )
    _validate_policy_capabilities(policy_model, registry_model)

    (
        statement_path,
        executable_path,
        lean_path,
        formal_module,
        formal_theorem,
        declared_specification_hash,
    ) = _validate_manifest_sections(manifest_model)

    statement_file = read(statement_path, "source.statement_snapshot")
    executable_file = read(executable_path, "models.executable")
    lean_file = read(lean_path, "models.lean")
    sanity_file = read(SANITY_SUITE_PATH, "sanity suite")
    counterexample_file = read(
        COUNTEREXAMPLE_SCHEMA_PATH, "counterexample schema"
    )
    literature_file = read(LITERATURE_SNAPSHOT_PATH, "literature snapshot")

    for label, file in (
        ("source.statement_snapshot", statement_file),
        ("models.executable", executable_file),
        ("models.lean", lean_file),
        ("literature.md", literature_file),
    ):
        if not file.payload:
            raise ProblemPackageError(f"{label} must not be empty")

    sanity_value = _strict_json_object(
        sanity_file.payload, label=SANITY_SUITE_PATH
    )
    if sanity_value.get("schema_version") != SCHEMA_VERSION or type(
        sanity_value.get("schema_version")
    ) is not int:
        raise ProblemPackageError(
            f"{SANITY_SUITE_PATH}.schema_version must be integer {SCHEMA_VERSION}"
        )
    for polarity in ("positive", "negative"):
        examples = sanity_value.get(polarity)
        if not isinstance(examples, list) or not examples:
            raise ProblemPackageError(
                f"{SANITY_SUITE_PATH}.{polarity} must be a nonempty array"
            )
    counterexample_value = _strict_json_object(
        counterexample_file.payload, label=COUNTEREXAMPLE_SCHEMA_PATH
    )
    if counterexample_value.get("schema_version") != SCHEMA_VERSION or type(
        counterexample_value.get("schema_version")
    ) is not int:
        raise ProblemPackageError(
            f"{COUNTEREXAMPLE_SCHEMA_PATH}.schema_version must be integer "
            f"{SCHEMA_VERSION}"
        )
    exact_negation = counterexample_value.get("exact_negation")
    if (
        not isinstance(exact_negation, str)
        or not exact_negation
        or exact_negation.strip() != exact_negation
    ):
        raise ProblemPackageError(
            f"{COUNTEREXAMPLE_SCHEMA_PATH}.exact_negation must be a nonempty "
            "trimmed string"
        )

    fingerprint = compute_semantic_fingerprint(
        source_snapshot_bytes=statement_file.payload,
        executable_model_bytes=executable_file.payload,
        lean_spec_bytes=lean_file.payload,
        parameters=manifest_model.parameters,
        formal_module=formal_module,
        formal_theorem=formal_theorem,
        executable_model_path=executable_path,
        lean_model_path=lean_path,
        symmetries=manifest_model.symmetries,
        counterexample_schema_bytes=counterexample_file.payload,
        sanity_suite_bytes=sanity_file.payload,
    )
    if not hmac.compare_digest(declared_specification_hash, fingerprint):
        raise SpecificationMismatchError(
            "ProblemManifest.formal_target.specification_hash does not match "
            "the loaded semantic inputs"
        )

    parsed_approval = _approval_for_package(
        approval,
        manifest=manifest_model,
        policy=policy_model,
        registry=registry_model,
        semantic_fingerprint=fingerprint,
    )

    inventory = tuple(
        PackageFileInventoryEntry(
            path=declaration,
            resolved_path=file.resolved.relative_to(root).as_posix(),
            roles=tuple(sorted(roles[declaration])),
            byte_length=len(file.payload),
            digest=sha256_digest(file.payload),
        )
        for declaration, file in sorted(files.items())
    )
    return LoadedProblemPackage(
        package_root=root,
        manifest=manifest_model,
        acceptance_policy=policy_model,
        validator_registry=registry_model,
        semantic_fingerprint=fingerprint,
        inventory=inventory,
        approval=parsed_approval,
        eligible_for_search=parsed_approval is not None,
    )


__all__ = [
    "ACCEPTANCE_POLICY_PATH",
    "ApprovalValidationError",
    "COUNTEREXAMPLE_SCHEMA_PATH",
    "LITERATURE_SNAPSHOT_PATH",
    "LoadedProblemPackage",
    "PROBLEM_MANIFEST_PATH",
    "PackageDriftError",
    "PackageFileInventoryEntry",
    "PackagePathError",
    "ProblemPackageError",
    "SANITY_SUITE_PATH",
    "SEMANTIC_APPROVAL_DECISION",
    "SEMANTIC_APPROVAL_TYPE",
    "SemanticLockApproval",
    "SpecificationMismatchError",
    "VALIDATOR_REGISTRY_PATH",
    "compute_semantic_fingerprint",
    "compute_specification_hash",
    "load_problem_package",
]
