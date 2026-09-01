"""Authority-inert native Darwin V2 qualification records and review.

The records in this module deliberately do not import the Darwin deployment
candidate at module load time.  This lets the candidate embed the exact typed
qualification report in a subsequent external review without creating a
deployment/qualification import cycle.  Live harness functions are added
below the record layer and use local imports for their exact candidate checks.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, fields
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import tempfile
from typing import Any, ClassVar, Final, Mapping

from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .errors import IntegrityError
from .interfaces import ExecutionRequest, ExecutionResult
from .models import StrictModel
from .verification_authority import BASELINE_VERIFIER_CAPABILITIES
from .verification_qualification_v2 import QualificationEvidenceBlobV2


NATIVE_DARWIN_QUALIFICATION_PROBE_EVIDENCE_V2_RECORD_TYPE: Final = (
    "proofgraph.native-darwin-qualification-probe-evidence/2"
)
NATIVE_DARWIN_QUALIFICATION_STRUCTURAL_EVIDENCE_V2_RECORD_TYPE: Final = (
    "proofgraph.native-darwin-qualification-structural-evidence/2"
)
NATIVE_DARWIN_QUALIFICATION_REPORT_V2_RECORD_TYPE: Final = (
    "proofgraph.native-darwin-qualification-report/2"
)
NATIVE_DARWIN_QUALIFICATION_SUITE_V2_PROFILE: Final = (
    "proofgraph.native-darwin-qualification-suite/2"
)
NATIVE_DARWIN_QUALIFICATION_RUN_V2_PROFILE: Final = (
    "proofgraph.native-darwin-qualification-run/2"
)
NATIVE_DARWIN_QUALIFICATION_IDENTITY_V2_PROFILE: Final = (
    "proofgraph.native-darwin-qualification-identity/2"
)
_AUTHORITY_EFFECT: Final = "none"
_MAX_EVIDENCE: Final = 4096
_MAX_BLOBS: Final = 16_384
_PROBE_CONTRACT: Final = (
    ("capability.before", "enforceable"),
    ("operational.corpus", "qualified"),
    ("resource.memory-excess", "resource-limited"),
    ("capability.after", "enforceable"),
)
_STRUCTURAL_CHECK_NAMES: Final = (
    "candidate.exact",
    "configuration.reconstructed",
    "environment.current",
    "runtime.closure",
    "operational.corpus",
    "operational.report",
    "capability.stable",
)
_IDENTITY_ROLES: Final = (
    "candidate",
    "capability-stable",
    "deployment-configuration",
    "environment-manifest",
    "operational-archive",
    "qualification-suite",
)
_MEMORY_EXCESS_REQUESTED_BYTES: Final = 64 * 1024 * 1024
_MEMORY_EXCESS_TOUCHED_BYTES: Final = 128 * 1024 * 1024
_MEMORY_EXCESS_TIMEOUT_SECONDS: Final = 10
_MEMORY_EXCESS_DRIVER: Final = b"""\
import time

value = bytearray(128 * 1024 * 1024)
for offset in range(0, len(value), 4096):
    value[offset] = 1
time.sleep(60)
"""
_NATIVE_DARWIN_QUALIFICATION_SOURCE_CLOSURE_V2: Final = (
    "__init__.py",
    "_executor_darwin_v2_worker.py",
    "_executor_v2_worker.py",
    "_verification_filesystem_safety_v2.py",
    "_verification_mode_gated_publication_v2.py",
    "audit.py",
    "bundle.py",
    "campaign.py",
    "canonical.py",
    "closure.py",
    "domain_registry.py",
    "errors.py",
    "executor.py",
    "executor_darwin_v2.py",
    "executor_v2.py",
    "graph.py",
    "interfaces.py",
    "ledger.py",
    "manifest.py",
    "models.py",
    "onboarding.py",
    "policy.py",
    "reproduction.py",
    "reproduction_v2.py",
    "reproduction_v3.py",
    "runtime.py",
    "sandbox.py",
    "sandbox_worker.py",
    "scheduler.py",
    "storage.py",
    "verification_authority.py",
    "verification_authority_state_v2.py",
    "verification_deployment_review_v2.py",
    "verification_deployment_v2.py",
    "verification_environment_v2.py",
    "verification_execution_v2.py",
    "verification_macos_vm_operator_v2.py",
    "verification_native_darwin_deployment_v2.py",
    "verification_native_darwin_environment_v2.py",
    "verification_native_darwin_operator_cli_v2.py",
    "verification_native_darwin_operator_v2.py",
    "verification_native_darwin_qualification_v2.py",
    "verification_native_linux_operator_v2.py",
    "verification_operational_qualification_v2.py",
    "verification_qualification_archive_v2.py",
    "verification_qualification_v2.py",
    "verification_reproducer_binding_v2.py",
    "verification_runtime_v2.py",
    "verification_vm_lifecycle_v2.py",
    "verification_vm_qualification_v2.py",
    "verification_vm_runtime_v2.py",
    "verifier_vm.py",
    "verifier_vm_enrollment_v2.py",
    "verifier_vm_image_build_v2.py",
    "verifier_vm_protocol.py",
    "verifier_vm_runner.py",
)


class NativeDarwinQualificationV2Error(IntegrityError):
    """Native Darwin qualification evidence is malformed or misbound."""


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _digest(value: object, *, field: str, draft: bool = False) -> str:
    if draft and value == "":
        return ""
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field, "must be a canonical SHA-256 digest") from exc


def _digests(
    value: object,
    *,
    field: str,
    nonempty: bool = True,
) -> tuple[str, ...]:
    if type(value) is not tuple or (nonempty and not value):
        raise _schema_error(field, "must be an immutable digest array")
    if value != tuple(sorted(set(value))):
        raise _schema_error(field, "must be sorted without duplicates")
    for item in value:
        _digest(item, field=field)
    return value


def _token(value: object, *, field: str) -> str:
    if (
        type(value) is not str
        or not value
        or len(value.encode("utf-8")) > 128
        or value[0] < "a"
        or value[0] > "z"
        or any(character not in "abcdefghijklmnopqrstuvwxyz0123456789.-" for character in value)
    ):
        raise _schema_error(field, "must be a bounded canonical lowercase token")
    return value


def _require_inert(value: object, *, field: str) -> None:
    expected = {
        "authority_effect": _AUTHORITY_EFFECT,
        "qualification_created": False,
        "approval_created": False,
        "activation_created": False,
        "claim_status_modified": False,
        "research_journal_modified": False,
    }
    for name, wanted in expected.items():
        if getattr(value, name, None) != wanted:
            raise _schema_error(field, f"must keep {name} exactly {wanted!r}")


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeDarwinQualificationProbeEvidenceV2(StrictModel):
    """Retained request/result identity for one live Darwin qualification probe."""

    IDENTITY_FIELD: ClassVar[str] = "evidence_digest"

    schema_version: int = SCHEMA_VERSION
    evidence_digest: str = ""
    record_type: str = NATIVE_DARWIN_QUALIFICATION_PROBE_EVIDENCE_V2_RECORD_TYPE
    probe_name: str
    request_blob_digest: str
    result_blob_digest: str
    evidence_blob_digests: tuple[str, ...]
    expected_status: str
    observed_status: str
    passed: bool
    authority_effect: str = _AUTHORITY_EFFECT
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False
    claim_status_modified: bool = False
    research_journal_modified: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != NATIVE_DARWIN_QUALIFICATION_PROBE_EVIDENCE_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        _digest(self.evidence_digest, field=f"{name}.evidence_digest", draft=True)
        _token(self.probe_name, field=f"{name}.probe_name")
        _digest(self.request_blob_digest, field=f"{name}.request_blob_digest")
        _digest(self.result_blob_digest, field=f"{name}.result_blob_digest")
        retained = _digests(
            self.evidence_blob_digests,
            field=f"{name}.evidence_blob_digests",
        )
        if retained != tuple(
            sorted({self.request_blob_digest, self.result_blob_digest})
        ):
            raise _schema_error(
                f"{name}.evidence_blob_digests",
                "must be the exact request/result blob closure",
            )
        _token(self.expected_status, field=f"{name}.expected_status")
        _token(self.observed_status, field=f"{name}.observed_status")
        if self.passed is not True or self.observed_status != self.expected_status:
            raise _schema_error(name, "must retain the exact passing outcome")
        _require_inert(self, field=name)


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeDarwinQualificationStructuralEvidenceV2(StrictModel):
    """One exact structural identity comparison made by the live harness."""

    IDENTITY_FIELD: ClassVar[str] = "evidence_digest"

    schema_version: int = SCHEMA_VERSION
    evidence_digest: str = ""
    record_type: str = NATIVE_DARWIN_QUALIFICATION_STRUCTURAL_EVIDENCE_V2_RECORD_TYPE
    check_name: str
    expected_digest: str
    observed_digest: str
    passed: bool
    authority_effect: str = _AUTHORITY_EFFECT
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False
    claim_status_modified: bool = False
    research_journal_modified: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if (
            self.record_type
            != NATIVE_DARWIN_QUALIFICATION_STRUCTURAL_EVIDENCE_V2_RECORD_TYPE
        ):
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        _digest(self.evidence_digest, field=f"{name}.evidence_digest", draft=True)
        _token(self.check_name, field=f"{name}.check_name")
        _digest(self.expected_digest, field=f"{name}.expected_digest")
        _digest(self.observed_digest, field=f"{name}.observed_digest")
        if self.passed is not True or self.observed_digest != self.expected_digest:
            raise _schema_error(name, "must retain an exact passing identity comparison")
        _require_inert(self, field=name)


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeDarwinQualificationReportV2(StrictModel):
    """Complete authority-inert baseline qualification result for one candidate."""

    IDENTITY_FIELD: ClassVar[str] = "report_digest"

    schema_version: int = SCHEMA_VERSION
    report_digest: str = ""
    record_type: str = NATIVE_DARWIN_QUALIFICATION_REPORT_V2_RECORD_TYPE
    candidate_digest: str
    profile_digest: str
    deployment_configuration_digest: str
    environment_manifest_digest: str
    toolchain_manifest_digest: str
    runtime_closure_digest: str
    operational_corpus_digest: str
    operational_qualification_report_digest: str
    operational_qualification_archive_digest: str
    operational_validator_checker_identity_digests: tuple[str, ...]
    reproduction_only_checker_identity_digests: tuple[str, ...]
    capability_report_digest: str
    qualification_suite_digest: str
    evidence_digests: tuple[str, ...]
    identity_blob_digests: tuple[str, ...]
    verified_capabilities: tuple[str, ...]
    authority_effect: str = _AUTHORITY_EFFECT
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False
    claim_status_modified: bool = False
    research_journal_modified: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != NATIVE_DARWIN_QUALIFICATION_REPORT_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        for field in (
            "report_digest",
            "candidate_digest",
            "profile_digest",
            "deployment_configuration_digest",
            "environment_manifest_digest",
            "toolchain_manifest_digest",
            "runtime_closure_digest",
            "operational_corpus_digest",
            "operational_qualification_report_digest",
            "operational_qualification_archive_digest",
            "capability_report_digest",
            "qualification_suite_digest",
        ):
            _digest(
                getattr(self, field),
                field=f"{name}.{field}",
                draft=field == "report_digest",
            )
        for field, nonempty in (
            ("operational_validator_checker_identity_digests", False),
            ("reproduction_only_checker_identity_digests", False),
            ("evidence_digests", True),
            ("identity_blob_digests", True),
        ):
            _digests(getattr(self, field), field=f"{name}.{field}", nonempty=nonempty)
        if set(self.operational_validator_checker_identity_digests).intersection(
            self.reproduction_only_checker_identity_digests
        ):
            raise _schema_error(name, "checker partitions must be disjoint")
        if self.verified_capabilities != BASELINE_VERIFIER_CAPABILITIES:
            raise _schema_error(
                f"{name}.verified_capabilities",
                "must be the exact complete baseline capability contract",
            )
        _require_inert(self, field=name)


@dataclass(frozen=True, slots=True, eq=False)
class NativeDarwinQualificationBundleV2:
    """Exact in-memory qualification package; possession grants no authority."""

    report: NativeDarwinQualificationReportV2
    probe_evidence: tuple[NativeDarwinQualificationProbeEvidenceV2, ...]
    structural_evidence: tuple[NativeDarwinQualificationStructuralEvidenceV2, ...]
    blobs: tuple[QualificationEvidenceBlobV2, ...]


def _internal_source_dependencies_v2(
    payload: bytes,
    *,
    source_name: str,
    module_root: Path,
) -> frozenset[str]:
    """Return direct same-package module imports from one exact source file."""

    try:
        tree = ast.parse(payload, filename=source_name)
    except (MemoryError, RecursionError, SyntaxError, ValueError) as exc:
        raise NativeDarwinQualificationV2Error(
            f"native Darwin qualification source is not parseable: {source_name}"
        ) from exc
    dependencies: set[str] = set()

    def add_module(module_name: str) -> None:
        if module_name == "proofgraph":
            dependencies.add("__init__.py")
            return
        if module_name.startswith("proofgraph."):
            local_name = module_name.split(".", 2)[1]
        elif module_name.startswith("."):
            local_name = module_name.lstrip(".").split(".", 1)[0]
        else:
            return
        candidate = module_root / f"{local_name}.py"
        if candidate.is_file():
            dependencies.add(candidate.name)

    def add_source_name(value: str) -> None:
        if Path(value).name != value or not value.endswith(".py"):
            return
        candidate = module_root / value
        if candidate.is_file():
            dependencies.add(candidate.name)

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.level == 1 and node.module is not None:
                add_module(f"proofgraph.{node.module}")
            elif node.level == 1:
                for alias in node.names:
                    add_module(f"proofgraph.{alias.name}")
            elif node.level == 0 and node.module == "proofgraph":
                add_module("proofgraph")
                for alias in node.names:
                    add_module(f"proofgraph.{alias.name}")
            elif node.level == 0 and node.module is not None:
                add_module(node.module)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                add_module(alias.name)
        elif isinstance(node, ast.Call):
            dynamic_import = (
                isinstance(node.func, ast.Name)
                and node.func.id in {"__import__", "import_module"}
            ) or (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "import_module"
            )
            if dynamic_import:
                if (
                    not node.args
                    or not isinstance(node.args[0], ast.Constant)
                    or type(node.args[0].value) is not str
                ):
                    raise NativeDarwinQualificationV2Error(
                        "native Darwin qualification source has an unresolved "
                        f"dynamic import: {source_name}"
                    )
                add_module(node.args[0].value)
        if isinstance(node, ast.Constant) and type(node.value) is str:
            add_module(node.value)
            add_source_name(node.value)
    return frozenset(dependencies)


def native_darwin_qualification_suite_digest_v2() -> str:
    """Identify the closed native Darwin qualification source dependency graph."""

    module_root = Path(__file__).resolve().parent
    try:
        source_payloads = {
            name: (module_root / name).read_bytes()
            for name in _NATIVE_DARWIN_QUALIFICATION_SOURCE_CLOSURE_V2
        }
    except OSError as exc:
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification source closure is unavailable"
        ) from exc
    declared = frozenset(source_payloads)
    dependencies = frozenset(
        dependency
        for name, payload in source_payloads.items()
        for dependency in _internal_source_dependencies_v2(
            payload,
            source_name=name,
            module_root=module_root,
        )
    )
    omitted = tuple(sorted(dependencies - declared))
    if omitted:
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification source closure omits internal "
            f"dependencies: {', '.join(omitted)}"
        )
    sources = {
        name: sha256_digest(payload) for name, payload in source_payloads.items()
    }
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": NATIVE_DARWIN_QUALIFICATION_SUITE_V2_PROFILE,
                "source_digests": sources,
            }
        )
    )


def native_darwin_qualification_source_closure_v2() -> tuple[str, ...]:
    """Return the fixed, scanner-validated native Darwin authority source set."""

    return _NATIVE_DARWIN_QUALIFICATION_SOURCE_CLOSURE_V2


def _exact_record(value: object, expected: type[StrictModel], label: str) -> StrictModel:
    if type(value) is not expected:
        raise NativeDarwinQualificationV2Error(
            f"{label} must be an exact {expected.__name__}"
        )
    try:
        value.require_valid_digest()  # type: ignore[union-attr]
        rebuilt = expected.from_dict(value.to_dict())  # type: ignore[union-attr]
    except Exception as exc:
        raise NativeDarwinQualificationV2Error(
            f"{label} is malformed, mutated, or misbound"
        ) from exc
    if type(rebuilt) is not expected or rebuilt != value:
        raise NativeDarwinQualificationV2Error(f"{label} is not canonical")
    return value  # type: ignore[return-value]


def _capture_blob(
    payload: bytes,
    blobs: dict[str, QualificationEvidenceBlobV2],
) -> str:
    if type(payload) is not bytes:
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification can retain exact bytes only"
        )
    item = QualificationEvidenceBlobV2.capture(payload)
    prior = blobs.get(item.payload_digest)
    if prior is not None and prior.payload != payload:
        raise NativeDarwinQualificationV2Error(
            "SHA-256 collision in native Darwin qualification evidence"
        )
    blobs[item.payload_digest] = item
    if len(blobs) > _MAX_BLOBS:
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification evidence has too many blobs"
        )
    return item.payload_digest


def _strict_json_object(payload: bytes, *, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not payload or len(payload) > 64 * 1024 * 1024:
        raise NativeDarwinQualificationV2Error(
            f"{label} is absent or exceeds its metadata boundary"
        )

    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def bounded_int(value: str) -> int:
        if len(value) > 128:
            raise ValueError("JSON integer exceeds its digit boundary")
        return int(value)

    try:
        decoded = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=unique,
            parse_int=bounded_int,
            parse_float=lambda value: (_ for _ in ()).throw(
                ValueError(f"floating-point JSON is forbidden: {value}")
            ),
            parse_constant=lambda value: (_ for _ in ()).throw(
                ValueError(f"non-finite JSON is forbidden: {value}")
            ),
        )
    except (
        UnicodeError,
        json.JSONDecodeError,
        MemoryError,
        OverflowError,
        ValueError,
        RecursionError,
    ) as exc:
        raise NativeDarwinQualificationV2Error(
            f"{label} is not strict canonical JSON"
        ) from exc
    if type(decoded) is not dict or canonical_json_bytes(decoded) != payload:
        raise NativeDarwinQualificationV2Error(
            f"{label} is not one canonical JSON object"
        )
    return decoded


def _capability_report_from_bytes(payload: bytes):
    from .executor_darwin_v2 import NativeDarwinCapabilityReportV2

    decoded = _strict_json_object(payload, label="native Darwin capability report")
    constructor_fields = tuple(item.name for item in fields(NativeDarwinCapabilityReportV2))
    try:
        report = NativeDarwinCapabilityReportV2(
            **{name: decoded[name] for name in constructor_fields}
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise NativeDarwinQualificationV2Error(
            "native Darwin capability report fields are malformed"
        ) from exc
    if report.to_dict() != decoded or not report.enforceable:
        raise NativeDarwinQualificationV2Error(
            "native Darwin capability report does not retain the exact passing contract"
        )
    return report


def _qualification_run_identity(
    *,
    candidate_digest: str,
    deployment_configuration_record_digest: str,
    environment_manifest_digest: str,
    runtime_closure_digest: str,
    operational_corpus_digest: str,
    capability_report_digest: str,
    operational_qualification_report_digest: str,
    operational_qualification_archive_digest: str,
    capability_report_before_digest: str,
    memory_excess_request_digest: str,
    memory_excess_result_digest: str,
    capability_report_after_digest: str,
    qualification_suite_digest: str,
) -> dict[str, object]:
    return {
        "schema_version": SCHEMA_VERSION,
        "profile": NATIVE_DARWIN_QUALIFICATION_RUN_V2_PROFILE,
        "candidate_digest": candidate_digest,
        "deployment_configuration_record_digest": (
            deployment_configuration_record_digest
        ),
        "environment_manifest_digest": environment_manifest_digest,
        "runtime_closure_digest": runtime_closure_digest,
        "operational_corpus_digest": operational_corpus_digest,
        "capability_report_digest": capability_report_digest,
        "operational_qualification_report_digest": (
            operational_qualification_report_digest
        ),
        "operational_qualification_archive_digest": (
            operational_qualification_archive_digest
        ),
        "capability_report_before_digest": capability_report_before_digest,
        "memory_excess_request_digest": memory_excess_request_digest,
        "memory_excess_result_digest": memory_excess_result_digest,
        "capability_report_after_digest": capability_report_after_digest,
        "qualification_suite_digest": qualification_suite_digest,
        "authority_effect": _AUTHORITY_EFFECT,
    }


def _probe_evidence(
    *,
    probe_name: str,
    status: str,
    request_blob_digest: str,
    result_blob_digest: str,
) -> NativeDarwinQualificationProbeEvidenceV2:
    return NativeDarwinQualificationProbeEvidenceV2(
        probe_name=probe_name,
        request_blob_digest=request_blob_digest,
        result_blob_digest=result_blob_digest,
        evidence_blob_digests=tuple(
            sorted({request_blob_digest, result_blob_digest})
        ),
        expected_status=status,
        observed_status=status,
        passed=True,
    ).with_digest()


def _memory_excess_command(corpus: object) -> tuple[str, ...]:
    template = getattr(corpus, "timeout_control_argv_template", None)
    if (
        type(template) is not tuple
        or template.count("{timeout_driver}") != 1
        or any(type(item) is not str or not item for item in template)
    ):
        raise NativeDarwinQualificationV2Error(
            "native Darwin memory control command template is invalid"
        )
    return tuple(
        "memory_excess_control.py" if item == "{timeout_driver}" else item
        for item in template
    )


def _require_memory_excess_policy_eligibility(policy: object) -> None:
    if not isinstance(policy, Mapping):
        raise NativeDarwinQualificationV2Error(
            "native Darwin memory-excess policy identity is unavailable"
        )
    min_memory = policy.get("min_memory_bytes")
    max_memory = policy.get("max_memory_bytes")
    max_timeout = policy.get("max_timeout_seconds")
    if (
        type(min_memory) is not int
        or type(max_memory) is not int
        or type(max_timeout) is not int
        or min_memory > _MEMORY_EXCESS_REQUESTED_BYTES
        or max_memory < _MEMORY_EXCESS_REQUESTED_BYTES
        or max_timeout < _MEMORY_EXCESS_TIMEOUT_SECONDS
    ):
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification requires a deployment policy accepting "
            "the exact 64 MiB and 10-second memory-excess control"
        )


def _memory_excess_request_object(
    *,
    nonce: str,
    candidate_digest: str,
    corpus: object,
) -> dict[str, object]:
    return {
        "schema_version": SCHEMA_VERSION,
        "profile": "proofgraph.native-darwin-memory-excess-control/2",
        "attempt_id": nonce,
        "candidate_digest": candidate_digest,
        "operational_corpus_digest": getattr(corpus, "corpus_digest", None),
        "executable_alias": getattr(
            corpus,
            "timeout_control_executable_alias",
            None,
        ),
        "executable_digest": getattr(
            corpus,
            "timeout_control_executable_digest",
            None,
        ),
        "command": list(_memory_excess_command(corpus)),
        "driver_name": "memory_excess_control.py",
        "driver_payload": _MEMORY_EXCESS_DRIVER.decode("ascii"),
        "driver_digest": sha256_digest(_MEMORY_EXCESS_DRIVER),
        "requested_memory_bytes": _MEMORY_EXCESS_REQUESTED_BYTES,
        "touched_memory_bytes": _MEMORY_EXCESS_TOUCHED_BYTES,
        "timeout_seconds": _MEMORY_EXCESS_TIMEOUT_SECONDS,
        "process_limit": 1,
        "network_policy": "disabled",
        "reserved_executor_environment": {"PROOFGRAPH_RUN_NONCE": nonce},
    }


def _require_memory_excess_evidence(
    *,
    request_payload: bytes,
    result_payload: bytes,
    candidate_digest: str,
    corpus: object,
    isolation_backend: str,
) -> None:
    request = _strict_json_object(
        request_payload,
        label="native Darwin memory-excess request",
    )
    nonce = request.get("attempt_id")
    if (
        type(nonce) is not str
        or len(nonce) != 64
        or nonce == "0" * 64
        or any(character not in "0123456789abcdef" for character in nonce)
    ):
        raise NativeDarwinQualificationV2Error(
            "native Darwin memory-excess nonce is invalid"
        )
    if request != _memory_excess_request_object(
        nonce=nonce,
        candidate_digest=candidate_digest,
        corpus=corpus,
    ):
        raise NativeDarwinQualificationV2Error(
            "native Darwin memory-excess request was substituted"
        )
    request_digest = sha256_digest(request_payload)
    result = _strict_json_object(
        result_payload,
        label="native Darwin memory-excess result",
    )
    expected_fields = {
        "schema_version",
        "profile",
        "request_blob_digest",
        "attempt_id",
        "exit_code",
        "exit_status",
        "timed_out",
        "peak_memory_bytes",
        "stdout_digest",
        "stderr_digest",
        "isolation_backend",
        "output_paths",
    }
    exit_code = result.get("exit_code")
    peak_memory = result.get("peak_memory_bytes")
    if (
        set(result) != expected_fields
        or result.get("schema_version") != SCHEMA_VERSION
        or result.get("profile")
        != "proofgraph.native-darwin-memory-excess-result/2"
        or result.get("request_blob_digest") != request_digest
        or result.get("attempt_id") != nonce
        or exit_code != -signal.SIGKILL
        or result.get("exit_status") != "resource_limit"
        or result.get("timed_out") is not False
        or type(peak_memory) is not int
        or peak_memory <= _MEMORY_EXCESS_REQUESTED_BYTES
        or result.get("stdout_digest") != sha256_digest(b"")
        or result.get("stderr_digest") != sha256_digest(b"")
        or result.get("isolation_backend") != isolation_backend
        or result.get("output_paths") != []
    ):
        raise NativeDarwinQualificationV2Error(
            "native Darwin memory-excess workload was not resource-limited exactly"
        )


def _cleanup_memory_excess_job(job: Path) -> None:
    if not job.exists():
        raise NativeDarwinQualificationV2Error(
            "native Darwin memory-excess private root disappeared"
        )
    for directory, child_dirs, _files in os.walk(
        job,
        topdown=False,
        followlinks=False,
    ):
        for child in child_dirs:
            candidate = Path(directory) / child
            if not candidate.is_symlink():
                try:
                    candidate.chmod(0o700)
                except OSError:
                    pass
        try:
            Path(directory).chmod(0o700)
        except OSError:
            pass
    try:
        shutil.rmtree(job)
    except OSError as exc:
        raise NativeDarwinQualificationV2Error(
            "native Darwin memory-excess private root could not be removed"
        ) from exc


def _run_memory_excess_control(
    *,
    candidate_digest: str,
    corpus: object,
    executor: object,
    root: Path,
) -> tuple[bytes, bytes]:
    nonce = secrets.token_hex(32)
    request_object = _memory_excess_request_object(
        nonce=nonce,
        candidate_digest=candidate_digest,
        corpus=corpus,
    )
    request_payload = canonical_json_bytes(request_object)
    request_digest = sha256_digest(request_payload)
    job = Path(tempfile.mkdtemp(prefix=".native-darwin-memory-v2-", dir=root))
    job.chmod(0o700)
    try:
        input_root = job / "input"
        output_root = job / "output"
        input_root.mkdir(mode=0o700)
        output_root.mkdir(mode=0o700)
        driver = input_root / "memory_excess_control.py"
        driver.write_bytes(_MEMORY_EXCESS_DRIVER)
        driver.chmod(0o400)
        input_root.chmod(0o500)
        result = executor.execute(
            ExecutionRequest(
                attempt_id=nonce,
                node_spec_digest=candidate_digest,
                command=_memory_excess_command(corpus),
                input_paths=(driver,),
                output_directory=output_root,
                working_directory=input_root,
                environment={},
                timeout_seconds=_MEMORY_EXCESS_TIMEOUT_SECONDS,
                memory_bytes=_MEMORY_EXCESS_REQUESTED_BYTES,
                process_limit=1,
                network_policy="disabled",
            )
        )
        if type(result) is not ExecutionResult:
            raise NativeDarwinQualificationV2Error(
                "native Darwin memory-excess executor result is inexact"
            )
        with os.scandir(output_root) as entries:
            output_is_empty = next(entries, None) is None
        if (
            result.stdout != b""
            or result.stderr != b""
            or result.output_paths != ()
            or not output_is_empty
        ):
            raise NativeDarwinQualificationV2Error(
                "native Darwin memory-excess control produced unexpected output"
            )
        result_payload = canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.native-darwin-memory-excess-result/2",
                "request_blob_digest": request_digest,
                "attempt_id": nonce,
                "exit_code": result.exit_code,
                "exit_status": result.exit_status,
                "timed_out": result.timed_out,
                "peak_memory_bytes": result.peak_memory_bytes,
                "stdout_digest": sha256_digest(result.stdout),
                "stderr_digest": sha256_digest(result.stderr),
                "isolation_backend": result.isolation_backend,
                "output_paths": [],
            }
        )
        _require_memory_excess_evidence(
            request_payload=request_payload,
            result_payload=result_payload,
            candidate_digest=candidate_digest,
            corpus=corpus,
            isolation_backend=getattr(executor, "isolation_backend", ""),
        )
        return request_payload, result_payload
    finally:
        _cleanup_memory_excess_job(job)


def _structural_evidence(
    check_name: str,
    expected_digest: str,
    observed_digest: str,
) -> NativeDarwinQualificationStructuralEvidenceV2:
    if expected_digest != observed_digest:
        raise NativeDarwinQualificationV2Error(
            f"native Darwin qualification structural check failed: {check_name}"
        )
    return NativeDarwinQualificationStructuralEvidenceV2(
        check_name=check_name,
        expected_digest=expected_digest,
        observed_digest=observed_digest,
        passed=True,
    ).with_digest()


def _identity_index(
    *,
    report: NativeDarwinQualificationReportV2,
    blobs: Mapping[str, QualificationEvidenceBlobV2],
) -> tuple[str, Mapping[str, str]]:
    matches: list[tuple[str, Mapping[str, str]]] = []
    for digest in report.identity_blob_digests:
        item = blobs[digest]
        if item.size_bytes > 64 * 1024:
            continue
        try:
            decoded = _strict_json_object(
                item.payload,
                label="native Darwin qualification identity index candidate",
            )
        except NativeDarwinQualificationV2Error:
            continue
        if decoded.get("profile") != NATIVE_DARWIN_QUALIFICATION_IDENTITY_V2_PROFILE:
            continue
        if set(decoded) != {
            "schema_version",
            "profile",
            "candidate_digest",
            "identity_blobs",
        }:
            raise NativeDarwinQualificationV2Error(
                "native Darwin qualification identity index has extra or missing fields"
            )
        identities = decoded["identity_blobs"]
        if type(identities) is not dict or set(identities) != set(_IDENTITY_ROLES):
            raise NativeDarwinQualificationV2Error(
                "native Darwin qualification identity index has an inexact role set"
            )
        if decoded["schema_version"] != SCHEMA_VERSION or (
            decoded["candidate_digest"] != report.candidate_digest
        ):
            raise NativeDarwinQualificationV2Error(
                "native Darwin qualification identity index names another run"
            )
        checked = {
            role: _digest(value, field=f"identity_blobs.{role}")
            for role, value in identities.items()
        }
        matches.append((digest, checked))
    if len(matches) != 1:
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification must retain one exact identity index"
        )
    index_digest, identities = matches[0]
    if report.identity_blob_digests != tuple(
        sorted({index_digest, *identities.values()})
    ):
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification identity blob set differs from its index"
        )
    return index_digest, identities


def review_native_darwin_qualification_bundle_v2(
    bundle: object,
) -> NativeDarwinQualificationReportV2:
    """Recheck a complete retained bundle without manufacturing authority."""

    if type(bundle) is not NativeDarwinQualificationBundleV2:
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification bundle has an inexact type"
        )
    report = _exact_record(
        bundle.report,
        NativeDarwinQualificationReportV2,
        "native Darwin qualification report",
    )
    if (
        type(bundle.probe_evidence) is not tuple
        or not bundle.probe_evidence
        or len(bundle.probe_evidence) > _MAX_EVIDENCE
        or type(bundle.structural_evidence) is not tuple
        or not bundle.structural_evidence
        or len(bundle.structural_evidence) > _MAX_EVIDENCE
    ):
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification evidence set is absent or excessive"
        )
    probes = tuple(
        _exact_record(item, NativeDarwinQualificationProbeEvidenceV2, "probe evidence")
        for item in bundle.probe_evidence
    )
    structural = tuple(
        _exact_record(
            item,
            NativeDarwinQualificationStructuralEvidenceV2,
            "structural evidence",
        )
        for item in bundle.structural_evidence
    )
    evidence_digests = tuple(
        sorted(item.evidence_digest for item in (*probes, *structural))
    )
    if (
        len(set(evidence_digests)) != len(evidence_digests)
        or report.evidence_digests != evidence_digests
    ):
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification evidence index is incomplete or duplicated"
        )
    if (
        type(bundle.blobs) is not tuple
        or not bundle.blobs
        or len(bundle.blobs) > _MAX_BLOBS
        or any(type(item) is not QualificationEvidenceBlobV2 for item in bundle.blobs)
    ):
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification blob set is absent, inexact, or excessive"
        )
    blobs = {item.payload_digest: item for item in bundle.blobs}
    if len(blobs) != len(bundle.blobs):
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification blob identities are duplicated"
        )
    for blob in bundle.blobs:
        if sha256_digest(blob.payload) != blob.payload_digest or len(blob.payload) != blob.size_bytes:
            raise NativeDarwinQualificationV2Error(
                "native Darwin qualification blob bytes differ from their identity"
            )
    required_blobs = {
        *report.identity_blob_digests,
        *(digest for item in probes for digest in item.evidence_blob_digests),
    }
    if set(blobs) != required_blobs:
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification retained-blob closure differs"
        )
    if report.qualification_suite_digest != native_darwin_qualification_suite_digest_v2():
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification suite identity differs from this implementation"
        )
    if tuple((item.probe_name, item.expected_status) for item in probes) != (
        _PROBE_CONTRACT
    ):
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification probe contract is incomplete or reordered"
        )
    if tuple(item.check_name for item in structural) != _STRUCTURAL_CHECK_NAMES:
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification structural contract is incomplete or reordered"
        )

    _index_digest, identities = _identity_index(report=report, blobs=blobs)
    from .verification_native_darwin_deployment_v2 import (
        NativeDarwinExecutorDeploymentConfigurationV2,
        NativeDarwinVerifierCandidateV2,
    )
    from .verification_native_darwin_environment_v2 import (
        NativeDarwinVerificationEnvironmentManifestV2,
    )
    from .verification_operational_qualification_v2 import (
        OperationalQualificationArchiveV2,
        import_operational_qualification_archive_v2,
    )

    try:
        candidate = NativeDarwinVerifierCandidateV2.from_dict(
            _strict_json_object(
                blobs[identities["candidate"]].payload,
                label="native Darwin qualification candidate",
            )
        )
        configuration = NativeDarwinExecutorDeploymentConfigurationV2.from_dict(
            _strict_json_object(
                blobs[identities["deployment-configuration"]].payload,
                label="native Darwin qualification deployment configuration",
            )
        )
        environment = NativeDarwinVerificationEnvironmentManifestV2.from_dict(
            _strict_json_object(
                blobs[identities["environment-manifest"]].payload,
                label="native Darwin qualification environment manifest",
            )
        )
        candidate.require_valid_digest()
        configuration.require_valid_digest()
        environment.require_valid_digest()
    except Exception as exc:
        if isinstance(exc, NativeDarwinQualificationV2Error):
            raise
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification retained deployment identities are malformed"
        ) from exc
    if (
        candidate.deployment_configuration != configuration
        or candidate.environment_manifest != environment
    ):
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification retained deployment identities disagree"
        )
    _require_memory_excess_policy_eligibility(
        configuration.executor_configuration["policy"]
    )
    expected_candidate = {
        "candidate_digest": candidate.candidate_digest,
        "profile_digest": candidate.profile.profile_digest,
        "deployment_configuration_digest": candidate.deployment_configuration_digest,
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
    if any(getattr(report, name) != value for name, value in expected_candidate.items()):
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification report names another candidate contract"
        )

    stable_identity = _strict_json_object(
        blobs[identities["capability-stable"]].payload,
        label="native Darwin stable capability identity",
    )
    before = _capability_report_from_bytes(
        blobs[probes[0].result_blob_digest].payload
    )
    after = _capability_report_from_bytes(blobs[probes[3].result_blob_digest].payload)
    executor_configuration = configuration.executor_configuration
    sandbox_identity = executor_configuration["sandbox_exec"]
    launcher_identity = executor_configuration["launcher_python"]
    worker_identity = executor_configuration["worker"]
    process_identity = executor_configuration["process_identity"]
    expected_stable_capability = {
        "machine": configuration.architecture,
        "kernel_release": environment.kernel_release,
        "macos_version": environment.macos_product_version,
        "translated_process": False,
        "real_uid": process_identity["real_uid"],
        "effective_uid": process_identity["effective_uid"],
        "real_gid": process_identity["real_gid"],
        "effective_gid": process_identity["effective_gid"],
        "credential_taint_absent": process_identity[
            "credential_taint_absent"
        ],
        "sandbox_exec_path": sandbox_identity["path"],
        "sandbox_exec_digest": sandbox_identity["digest"],
        "launcher_executable_path": launcher_identity["path"],
        "launcher_executable_digest": launcher_identity["digest"],
        "worker_digest": worker_identity["digest"],
        "executor_implementation_digest": (
            configuration.executor_implementation_digest
        ),
        "executor_configuration_digest": (
            configuration.executor_configuration_digest
        ),
    }
    if (
        probes[0].request_blob_digest != identities["capability-stable"]
        or probes[3].request_blob_digest != identities["capability-stable"]
        or before.probe_run_nonce == after.probe_run_nonce
        or before.stable_identity_object() != stable_identity
        or after.stable_identity_object() != stable_identity
        or before.stable_digest != report.capability_report_digest
        or after.stable_digest != report.capability_report_digest
        or before.executor_configuration_digest
        != candidate.deployment_configuration_digest
        or after.executor_configuration_digest
        != candidate.deployment_configuration_digest
        or any(
            getattr(before, field) != wanted
            or getattr(after, field) != wanted
            for field, wanted in expected_stable_capability.items()
        )
    ):
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification capability probes are stale or misbound"
        )

    operational_payload = blobs[identities["operational-archive"]].payload
    try:
        operational_bundle = import_operational_qualification_archive_v2(
            OperationalQualificationArchiveV2(
                archive_bytes=operational_payload,
                archive_digest=identities["operational-archive"],
                report_digest=report.operational_qualification_report_digest,
                corpus_digest=report.operational_corpus_digest,
                size_bytes=len(operational_payload),
            )
        )
    except Exception as exc:
        raise NativeDarwinQualificationV2Error(
            "native Darwin operational qualification archive is malformed"
        ) from exc
    operational_report = operational_bundle.report
    if (
        report.operational_qualification_archive_digest
        != identities["operational-archive"]
        or probes[1].request_blob_digest != identities["candidate"]
        or probes[1].result_blob_digest != identities["operational-archive"]
        or operational_report.profile_digest != report.profile_digest
        or operational_report.environment_manifest_digest
        != report.environment_manifest_digest
        or operational_report.deployment_configuration_digest
        != report.deployment_configuration_digest
        or operational_report.capability_report_digest
        != report.capability_report_digest
        or operational_report.corpus_digest != report.operational_corpus_digest
        or candidate.reproducer_executable_bindings
        != operational_bundle.corpus.reproducer_executable_bindings
        or operational_report.report_digest
        != report.operational_qualification_report_digest
        or operational_report.operational_validator_checker_identity_digests
        != report.operational_validator_checker_identity_digests
        or operational_report.reproduction_only_checker_identity_digests
        != report.reproduction_only_checker_identity_digests
    ):
        raise NativeDarwinQualificationV2Error(
            "native Darwin operational qualification names another deployment"
        )

    memory_probe = probes[2]
    _require_memory_excess_evidence(
        request_payload=blobs[memory_probe.request_blob_digest].payload,
        result_payload=blobs[memory_probe.result_blob_digest].payload,
        candidate_digest=candidate.candidate_digest,
        corpus=operational_bundle.corpus,
        isolation_backend=configuration.isolation_backend,
    )

    suite_identity = _qualification_run_identity(
        candidate_digest=report.candidate_digest,
        deployment_configuration_record_digest=(
            candidate.deployment_configuration_record_digest
        ),
        environment_manifest_digest=report.environment_manifest_digest,
        runtime_closure_digest=report.runtime_closure_digest,
        operational_corpus_digest=report.operational_corpus_digest,
        capability_report_digest=report.capability_report_digest,
        operational_qualification_report_digest=(
            report.operational_qualification_report_digest
        ),
        operational_qualification_archive_digest=(
            report.operational_qualification_archive_digest
        ),
        capability_report_before_digest=before.digest,
        memory_excess_request_digest=memory_probe.request_blob_digest,
        memory_excess_result_digest=memory_probe.result_blob_digest,
        capability_report_after_digest=after.digest,
        qualification_suite_digest=report.qualification_suite_digest,
    )
    if _strict_json_object(
        blobs[identities["qualification-suite"]].payload,
        label="native Darwin qualification run identity",
    ) != suite_identity:
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification run identity differs from its report"
        )
    expected_structural = (
        report.candidate_digest,
        candidate.deployment_configuration_record_digest,
        report.environment_manifest_digest,
        report.runtime_closure_digest,
        report.operational_corpus_digest,
        report.operational_qualification_report_digest,
        report.capability_report_digest,
    )
    if any(
        item.expected_digest != expected or item.observed_digest != expected
        for item, expected in zip(structural, expected_structural, strict=True)
    ):
        raise NativeDarwinQualificationV2Error(
            "native Darwin structural evidence differs from the retained run"
        )
    return report  # type: ignore[return-value]


def run_native_darwin_qualification_v2(
    *,
    candidate: object,
    corpus_bundle: object,
    executor: object,
    qualification_root: Path,
) -> NativeDarwinQualificationBundleV2:
    """Run the complete authority-inert baseline qualification on native Darwin."""

    from .executor_darwin_v2 import (
        NativeDarwinExecutorV2Arm64,
        NativeDarwinExecutorV2X86_64,
    )
    from .verification_native_darwin_deployment_v2 import (
        NativeDarwinVerifierCandidateV2,
        _native_darwin_runtime_closure_digest_v2,
        native_darwin_executor_deployment_configuration_v2,
        reconstruct_native_darwin_executor_v2,
    )
    from .verification_native_darwin_environment_v2 import (
        require_current_native_darwin_verification_environment_v2,
    )
    from .verification_operational_qualification_v2 import (
        OperationalQualificationCorpusBundleV2,
        export_operational_qualification_archive_v2,
        review_operational_qualification_corpus_v2,
        run_native_darwin_operational_qualification_v2,
    )
    from .verification_runtime_v2 import (
        native_darwin_executor_v2_capability_report_digest,
    )

    selected_candidate = _exact_record(
        candidate,
        NativeDarwinVerifierCandidateV2,
        "native Darwin verifier candidate",
    )
    if type(executor) not in (
        NativeDarwinExecutorV2Arm64,
        NativeDarwinExecutorV2X86_64,
    ):
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification requires one exact architecture executor"
        )
    selected_executor = executor
    if type(qualification_root) is not type(Path()):
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification root must be an exact Path"
        )
    try:
        root = qualification_root.resolve(strict=True)
    except OSError as exc:
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification root is unavailable"
        ) from exc
    if root != qualification_root or not root.is_dir():
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification root must be a canonical directory"
        )
    if type(corpus_bundle) is not OperationalQualificationCorpusBundleV2:
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification corpus has an inexact type"
        )
    corpus = review_operational_qualification_corpus_v2(corpus_bundle)
    if (
        corpus.corpus_digest != selected_candidate.operational_corpus_digest
        or corpus.validator_registry != selected_candidate.validator_registry
        or corpus.acceptance_policy != selected_candidate.acceptance_policy
        or selected_candidate.reproducer_executable_bindings
        != corpus.reproducer_executable_bindings
    ):
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification corpus names another candidate"
        )
    try:
        observed_configuration = native_darwin_executor_deployment_configuration_v2(
            selected_executor
        )
        if observed_configuration != selected_candidate.deployment_configuration:
            raise NativeDarwinQualificationV2Error(
                "native Darwin executor differs from the candidate configuration"
            )
        reconstructed = reconstruct_native_darwin_executor_v2(
            selected_candidate.deployment_configuration
        )
        reconstructed_configuration = (
            native_darwin_executor_deployment_configuration_v2(reconstructed)
        )
        if reconstructed_configuration != observed_configuration:
            raise NativeDarwinQualificationV2Error(
                "native Darwin deployment reconstruction is not exact"
            )
        current_environment = (
            require_current_native_darwin_verification_environment_v2(
                selected_candidate.environment_manifest
            )
        )
    except NativeDarwinQualificationV2Error:
        raise
    except Exception as exc:
        raise NativeDarwinQualificationV2Error(
            "native Darwin candidate cannot be reconstructed on this host"
        ) from exc
    observed_runtime_closure = _native_darwin_runtime_closure_digest_v2(
        observed_configuration,
        current_environment,
    )
    if observed_runtime_closure != selected_candidate.runtime_closure_digest:
        raise NativeDarwinQualificationV2Error(
            "native Darwin runtime closure differs from the candidate"
        )
    _require_memory_excess_policy_eligibility(
        observed_configuration.executor_configuration["policy"]
    )

    suite_digest = native_darwin_qualification_suite_digest_v2()
    before = selected_executor.capability_report()
    capability_digest = native_darwin_executor_v2_capability_report_digest(
        selected_executor,
        before,
    )
    try:
        operational_bundle = run_native_darwin_operational_qualification_v2(
            corpus_bundle=corpus_bundle,
            profile=selected_candidate.profile,
            environment_manifest=current_environment,
            executor=selected_executor,
            qualification_root=root,
        )
        operational_archive = export_operational_qualification_archive_v2(
            operational_bundle
        )
    except Exception as exc:
        raise NativeDarwinQualificationV2Error(
            "native Darwin operational qualification failed"
        ) from exc
    try:
        memory_request_payload, memory_result_payload = _run_memory_excess_control(
            candidate_digest=selected_candidate.candidate_digest,
            corpus=corpus,
            executor=selected_executor,
            root=root,
        )
    except Exception as exc:
        if isinstance(exc, NativeDarwinQualificationV2Error):
            raise
        raise NativeDarwinQualificationV2Error(
            "native Darwin memory-excess qualification failed"
        ) from exc
    after = selected_executor.capability_report()
    capability_digest_after = native_darwin_executor_v2_capability_report_digest(
        selected_executor,
        after,
    )
    if (
        before.probe_run_nonce == after.probe_run_nonce
        or before.stable_identity_object() != after.stable_identity_object()
        or capability_digest_after != capability_digest
        or native_darwin_qualification_suite_digest_v2() != suite_digest
        or native_darwin_executor_deployment_configuration_v2(selected_executor)
        != observed_configuration
        or require_current_native_darwin_verification_environment_v2(
            current_environment
        )
        is not current_environment
    ):
        raise NativeDarwinQualificationV2Error(
            "native Darwin deployment identity changed across qualification"
        )
    operational_report = operational_bundle.report
    expected_operational = (
        selected_candidate.profile.profile_digest,
        selected_candidate.environment_manifest_digest,
        selected_candidate.deployment_configuration_digest,
        capability_digest,
        selected_candidate.operational_corpus_digest,
        selected_candidate.operational_validator_checker_identity_digests,
        selected_candidate.reproduction_only_checker_identity_digests,
    )
    observed_operational = (
        operational_report.profile_digest,
        operational_report.environment_manifest_digest,
        operational_report.deployment_configuration_digest,
        operational_report.capability_report_digest,
        operational_report.corpus_digest,
        operational_report.operational_validator_checker_identity_digests,
        operational_report.reproduction_only_checker_identity_digests,
    )
    if observed_operational != expected_operational:
        raise NativeDarwinQualificationV2Error(
            "native Darwin operational evidence differs from the candidate"
        )

    blobs: dict[str, QualificationEvidenceBlobV2] = {}
    candidate_blob = _capture_blob(
        canonical_json_bytes(selected_candidate.to_dict()), blobs
    )
    configuration_blob = _capture_blob(
        canonical_json_bytes(observed_configuration.to_dict()), blobs
    )
    environment_blob = _capture_blob(
        canonical_json_bytes(current_environment.to_dict()), blobs
    )
    stable_blob = _capture_blob(
        canonical_json_bytes(before.stable_identity_object()), blobs
    )
    operational_archive_blob = _capture_blob(
        operational_archive.archive_bytes, blobs
    )
    if operational_archive_blob != operational_archive.archive_digest:
        raise NativeDarwinQualificationV2Error(
            "native Darwin operational archive identity changed while retained"
        )
    before_blob = _capture_blob(canonical_json_bytes(before.to_dict()), blobs)
    memory_request_blob = _capture_blob(memory_request_payload, blobs)
    memory_result_blob = _capture_blob(memory_result_payload, blobs)
    after_blob = _capture_blob(canonical_json_bytes(after.to_dict()), blobs)
    suite_identity = _qualification_run_identity(
        candidate_digest=selected_candidate.candidate_digest,
        deployment_configuration_record_digest=(
            selected_candidate.deployment_configuration_record_digest
        ),
        environment_manifest_digest=selected_candidate.environment_manifest_digest,
        runtime_closure_digest=selected_candidate.runtime_closure_digest,
        operational_corpus_digest=selected_candidate.operational_corpus_digest,
        capability_report_digest=capability_digest,
        operational_qualification_report_digest=operational_report.report_digest,
        operational_qualification_archive_digest=operational_archive.archive_digest,
        capability_report_before_digest=before.digest,
        memory_excess_request_digest=memory_request_blob,
        memory_excess_result_digest=memory_result_blob,
        capability_report_after_digest=after.digest,
        qualification_suite_digest=suite_digest,
    )
    suite_blob = _capture_blob(canonical_json_bytes(suite_identity), blobs)
    identity_blobs = {
        "candidate": candidate_blob,
        "capability-stable": stable_blob,
        "deployment-configuration": configuration_blob,
        "environment-manifest": environment_blob,
        "operational-archive": operational_archive_blob,
        "qualification-suite": suite_blob,
    }
    identity_index_blob = _capture_blob(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": NATIVE_DARWIN_QUALIFICATION_IDENTITY_V2_PROFILE,
                "candidate_digest": selected_candidate.candidate_digest,
                "identity_blobs": identity_blobs,
            }
        ),
        blobs,
    )
    identity_blob_digests = tuple(
        sorted({identity_index_blob, *identity_blobs.values()})
    )
    if len(identity_blob_digests) != len(_IDENTITY_ROLES) + 1:
        raise NativeDarwinQualificationV2Error(
            "native Darwin qualification identity blobs unexpectedly collide"
        )

    probes = (
        _probe_evidence(
            probe_name="capability.before",
            status="enforceable",
            request_blob_digest=stable_blob,
            result_blob_digest=before_blob,
        ),
        _probe_evidence(
            probe_name="operational.corpus",
            status="qualified",
            request_blob_digest=candidate_blob,
            result_blob_digest=operational_archive_blob,
        ),
        _probe_evidence(
            probe_name="resource.memory-excess",
            status="resource-limited",
            request_blob_digest=memory_request_blob,
            result_blob_digest=memory_result_blob,
        ),
        _probe_evidence(
            probe_name="capability.after",
            status="enforceable",
            request_blob_digest=stable_blob,
            result_blob_digest=after_blob,
        ),
    )
    structural = tuple(
        _structural_evidence(name, expected, observed)
        for name, expected, observed in (
            (
                "candidate.exact",
                selected_candidate.candidate_digest,
                selected_candidate.candidate_digest,
            ),
            (
                "configuration.reconstructed",
                selected_candidate.deployment_configuration_record_digest,
                reconstructed_configuration.configuration_record_digest,
            ),
            (
                "environment.current",
                selected_candidate.environment_manifest_digest,
                current_environment.environment_manifest_digest,
            ),
            (
                "runtime.closure",
                selected_candidate.runtime_closure_digest,
                observed_runtime_closure,
            ),
            (
                "operational.corpus",
                selected_candidate.operational_corpus_digest,
                operational_report.corpus_digest,
            ),
            (
                "operational.report",
                operational_report.report_digest,
                operational_archive.report_digest,
            ),
            (
                "capability.stable",
                capability_digest,
                capability_digest_after,
            ),
        )
    )
    evidence_digests = tuple(
        sorted(item.evidence_digest for item in (*probes, *structural))
    )
    report = NativeDarwinQualificationReportV2(
        candidate_digest=selected_candidate.candidate_digest,
        profile_digest=selected_candidate.profile.profile_digest,
        deployment_configuration_digest=(
            selected_candidate.deployment_configuration_digest
        ),
        environment_manifest_digest=selected_candidate.environment_manifest_digest,
        toolchain_manifest_digest=selected_candidate.toolchain_manifest_digest,
        runtime_closure_digest=selected_candidate.runtime_closure_digest,
        operational_corpus_digest=selected_candidate.operational_corpus_digest,
        operational_qualification_report_digest=operational_report.report_digest,
        operational_qualification_archive_digest=operational_archive.archive_digest,
        operational_validator_checker_identity_digests=(
            selected_candidate.operational_validator_checker_identity_digests
        ),
        reproduction_only_checker_identity_digests=(
            selected_candidate.reproduction_only_checker_identity_digests
        ),
        capability_report_digest=capability_digest,
        qualification_suite_digest=suite_digest,
        evidence_digests=evidence_digests,
        identity_blob_digests=identity_blob_digests,
        verified_capabilities=BASELINE_VERIFIER_CAPABILITIES,
    ).with_digest()
    bundle = NativeDarwinQualificationBundleV2(
        report=report,
        probe_evidence=probes,
        structural_evidence=structural,
        blobs=tuple(blobs[digest] for digest in sorted(blobs)),
    )
    review_native_darwin_qualification_bundle_v2(bundle)
    return bundle


__all__ = [
    "NATIVE_DARWIN_QUALIFICATION_PROBE_EVIDENCE_V2_RECORD_TYPE",
    "NATIVE_DARWIN_QUALIFICATION_IDENTITY_V2_PROFILE",
    "NATIVE_DARWIN_QUALIFICATION_REPORT_V2_RECORD_TYPE",
    "NATIVE_DARWIN_QUALIFICATION_RUN_V2_PROFILE",
    "NATIVE_DARWIN_QUALIFICATION_STRUCTURAL_EVIDENCE_V2_RECORD_TYPE",
    "NATIVE_DARWIN_QUALIFICATION_SUITE_V2_PROFILE",
    "NativeDarwinQualificationBundleV2",
    "NativeDarwinQualificationProbeEvidenceV2",
    "NativeDarwinQualificationReportV2",
    "NativeDarwinQualificationStructuralEvidenceV2",
    "NativeDarwinQualificationV2Error",
    "native_darwin_qualification_source_closure_v2",
    "native_darwin_qualification_suite_digest_v2",
    "review_native_darwin_qualification_bundle_v2",
    "run_native_darwin_qualification_v2",
]
