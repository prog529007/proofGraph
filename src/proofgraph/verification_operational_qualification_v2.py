"""Authority-inert semantic qualification for operational V2 validators.

The isolation qualification suites answer whether an executor enforces its
declared boundary.  This module answers a separate deployment question: did
every exact validator command contract actually run its accepted, ordinary
rejection, and malformed-input behavior inside that boundary?

The corpus, cases, process transcripts, and report are content addressed.  A
run uses the exact ``LocalExecutorV2`` path and the same fail-closed validator
result decoder used by V2 validation issuance.  Nothing in this module can
create a deployment review, approval, authority-state transition, validation,
closure, or claim status.  Persisted bytes remain review inputs, not proof that
a process ran.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from enum import Enum
from functools import partial
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import stat
import tempfile
import threading
from typing import ClassVar, Final, Mapping
import weakref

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
    sha256_digest,
    validate_digest,
)
from .errors import IntegrityError, IsolationError
from .executor_v2 import (
    ExecutableBindingV2,
    LocalExecutorV2,
    LocalExecutorV2Arm64,
    LocalExecutorV2Policy,
)
from .executor_darwin_v2 import (
    NativeDarwinExecutableBindingV2,
    NativeDarwinExecutorV2Arm64,
    NativeDarwinExecutorV2X86_64,
)
from .interfaces import ExecutionRequest, ExecutionResult
from .models import (
    AcceptancePolicy,
    StrictModel,
    ValidatorCommandSpec,
    ValidatorRegistry,
    ValidatorResultChannel,
    ValidatorResultProtocol,
    ValidatorWorkflowSpec,
)
from .verification_reproducer_binding_v2 import ReproducerExecutableBindingV2
from .verification_authority import VerifierProfileV2
from .verification_environment_v2 import (
    VerificationEnvironmentManifestV2,
    require_current_verification_environment_v2,
)
from .verification_native_darwin_environment_v2 import (
    NativeDarwinVerificationEnvironmentManifestV2,
    require_current_native_darwin_verification_environment_v2,
)
from .verification_execution_v2 import (
    VerificationExecutionV2Error,
    review_audit_result_bytes_v2,
    review_validator_result_bytes_v2,
)
from .verification_qualification_v2 import QualificationEvidenceBlobV2
from .verification_runtime_v2 import (
    local_executor_v2_capability_report_digest,
    native_darwin_executor_v2_capability_report_digest,
)
from .verification_vm_runtime_v2 import (
    MAC_HOSTED_LINUX_VERIFIER_ISOLATION_BACKEND,
    _require_topology,
    mac_hosted_linux_vm_capability_report_digest,
)
from .verifier_vm import (
    MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES,
    LinuxVerifierVMImageManifest,
    LinuxVerifierVMRunRequest,
    VerifierVMExitStatus,
    VerifierVMRunStage,
)
from .verifier_vm_protocol import (
    LinuxVerifierVMCommandSpec,
    LinuxVerifierVMGuestBootstrap,
    LinuxVerifierVMGuestResponse,
    LinuxVerifierVMInputFile,
    LinuxVerifierVMRequestEnvelope,
    linux_verifier_vm_input_blob_digests,
    linux_verifier_vm_input_tree_digest,
)
from .verifier_vm_runner import MacOSLinuxVerifierVMHostAdapter


OPERATIONAL_QUALIFICATION_CASE_V2_RECORD_TYPE: Final = (
    "proofgraph.operational-qualification-case/2"
)
OPERATIONAL_QUALIFICATION_CORPUS_V2_RECORD_TYPE: Final = (
    "proofgraph.operational-qualification-corpus/2"
)
OPERATIONAL_QUALIFICATION_EVIDENCE_V2_RECORD_TYPE: Final = (
    "proofgraph.operational-qualification-evidence/2"
)
OPERATIONAL_QUALIFICATION_TIMEOUT_EVIDENCE_V2_RECORD_TYPE: Final = (
    "proofgraph.operational-qualification-timeout-evidence/2"
)
OPERATIONAL_QUALIFICATION_REPORT_V2_RECORD_TYPE: Final = (
    "proofgraph.operational-qualification-report/2"
)
OPERATIONAL_QUALIFICATION_ARCHIVE_V2_RECORD_TYPE: Final = (
    "proofgraph.operational-qualification-archive/2"
)
OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_RECORD_TYPE: Final = (
    "proofgraph.operational-qualification-corpus-input-archive/2"
)

_TOKEN = re.compile(r"\A[a-z][a-z0-9_.-]{0,127}\Z")
_ALIAS = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z")
_NONCE = re.compile(r"\A[0-9a-f]{64}\Z")
_MAX_BLOBS: Final = 16_384
_MAX_CASES: Final = 8_192
_MAX_SINGLE_BLOB_BYTES: Final = 256 * 1024 * 1024
# The complete archive is itself retained as one qualification-evidence blob.
# Keep it within that layer's single-record boundary and reject pathological
# JSON before the recursive decoder sees it.
_MAX_ARCHIVE_BYTES: Final = 256 * 1024 * 1024
MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES: Final = (
    _MAX_ARCHIVE_BYTES
)
_MAX_DECODED_BLOB_BYTES: Final = _MAX_ARCHIVE_BYTES
_MAX_JSON_DEPTH: Final = 64
_MAX_JSON_NODES: Final = 500_000
_MAX_JSON_INTEGER_ABS: Final = (1 << 63) - 1
_MAX_HOST_CONFIGURATION_INTEGER: Final = (1 << 64) - 1
_TIMEOUT_DRIVER = (
    b"from __future__ import annotations\n"
    b"import time\n"
    b"time.sleep(86400)\n"
)
_EXACT_MAC_HOST_RUN_ENVELOPE = MacOSLinuxVerifierVMHostAdapter.run_envelope
_EXACT_MAC_HOST_RUN_PAYLOAD = MacOSLinuxVerifierVMHostAdapter._run_payload


class OperationalQualificationV2Error(IntegrityError):
    """An operational corpus, run, transcript, or archive is invalid."""


class OperationalQualificationCaseKindV2(str, Enum):
    ACCEPTED = "accepted"
    ORDINARY_REJECTED = "ordinary-rejected"
    MALFORMED_FAIL_CLOSED = "malformed-fail-closed"


class OperationalSemanticOutcomeV2(str, Enum):
    ACCEPTED_TRUE = "accepted-true"
    ACCEPTED_INLINE = "accepted-inline"
    REJECTED_FALSE = "rejected-false"
    OPAQUE_SUCCESS = "opaque-success"
    PROCESS_REJECTED = "process-rejected"
    DECODER_REJECTED = "decoder-rejected"


class OperationalInputSourceV2(str, Enum):
    FIXED = "fixed"
    DYNAMIC = "dynamic"
    UPSTREAM = "upstream"


class OperationalExecutionTransportV2(str, Enum):
    NATIVE_LOCAL_EXECUTOR = "native-local-executor-v2"
    MAC_HOSTED_LINUX_VM = "mac-hosted-linux-vm-v2"


def _strict_json_object(
    pairs: list[tuple[str, object]],
) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate operational JSON object key")
        result[key] = value
    return result


def _bounded_json_integer(
    value: str, *, maximum: int = _MAX_JSON_INTEGER_ABS
) -> int:
    if len(value) > 20:
        raise ValueError("operational JSON integer exceeds its lexical boundary")
    parsed = int(value)
    if not -_MAX_JSON_INTEGER_ABS <= parsed <= maximum:
        raise ValueError("operational JSON integer exceeds its value boundary")
    return parsed


def _bounded_json_float(value: str) -> float:
    if len(value) > 64:
        raise ValueError("operational JSON float exceeds its lexical boundary")
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError("operational JSON float must be finite")
    return parsed


def _reject_json_constant(value: str) -> object:
    raise ValueError(f"forbidden operational JSON constant {value!r}")


def _require_raw_json_depth(payload: bytes, *, label: str) -> None:
    depth = 0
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
            if depth > _MAX_JSON_DEPTH:
                raise OperationalQualificationV2Error(
                    f"{label} exceeds its JSON nesting boundary"
                )
        elif byte in (0x7D, 0x5D):
            depth -= 1
            if depth < 0:
                raise OperationalQualificationV2Error(
                    f"{label} is not strict UTF-8 JSON"
                )
    if in_string or depth != 0:
        raise OperationalQualificationV2Error(
            f"{label} is not strict UTF-8 JSON"
        )


def _require_json_shape(value: object, *, label: str) -> None:
    stack: list[tuple[object, int]] = [(value, 0)]
    nodes = 0
    while stack:
        current, depth = stack.pop()
        nodes += 1
        if nodes > _MAX_JSON_NODES or depth > _MAX_JSON_DEPTH:
            raise OperationalQualificationV2Error(
                f"{label} exceeds its structural boundary"
            )
        if type(current) is dict:
            stack.extend((item, depth + 1) for item in current.values())
        elif type(current) is list:
            stack.extend((item, depth + 1) for item in current)


def _decode_strict_json(
    payload: bytes, *, label: str, maximum_integer: int = _MAX_JSON_INTEGER_ABS
) -> object:
    if type(payload) is not bytes or not payload or len(payload) > _MAX_ARCHIVE_BYTES:
        raise OperationalQualificationV2Error(
            f"{label} is absent or exceeds its byte boundary"
        )
    _require_raw_json_depth(payload, label=label)
    try:
        decoded = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_strict_json_object,
            parse_int=partial(_bounded_json_integer, maximum=maximum_integer),
            parse_float=_bounded_json_float,
            parse_constant=_reject_json_constant,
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
        raise OperationalQualificationV2Error(
            f"{label} is not strict UTF-8 JSON"
        ) from exc
    _require_json_shape(decoded, label=label)
    return decoded


def _canonical_base64_length(size_bytes: int) -> int:
    """Return the one valid RFC 4648 encoded length for an exact byte count."""

    return 4 * ((size_bytes + 2) // 3)


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _require_digest(value: object, *, field: str, draft: bool = False) -> str:
    if draft and value == "":
        return ""
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field, "must be a canonical SHA-256 digest") from exc


def _require_token(value: object, *, field: str) -> str:
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        raise _schema_error(field, "must be a canonical token")
    return value


def _require_path(value: object, *, field: str) -> str:
    if type(value) is not str or not value or "\\" in value or "\x00" in value:
        raise _schema_error(field, "must be a nonempty relative POSIX path")
    path = PurePosixPath(value)
    if (
        path.is_absolute()
        or path.as_posix() != value
        or any(part in {"", ".", ".."} for part in path.parts)
    ):
        raise _schema_error(field, "must be a normalized relative POSIX path")
    return value


def _require_exact_record(value: object, expected: type[StrictModel], label: str):
    if type(value) is not expected:
        raise OperationalQualificationV2Error(
            f"{label} must be an exact {expected.__name__}"
        )
    try:
        value.require_valid_digest()  # type: ignore[union-attr]
    except (AttributeError, TypeError, ValueError) as exc:
        raise OperationalQualificationV2Error(
            f"{label} has an invalid content identity"
        ) from exc
    return value


def _require_exact_executor(
    value: object,
) -> LocalExecutorV2 | LocalExecutorV2Arm64:
    if type(value) not in (LocalExecutorV2, LocalExecutorV2Arm64):
        raise OperationalQualificationV2Error(
            "operational qualification requires an exact LocalExecutorV2 generation"
        )
    if type(value.policy) is not LocalExecutorV2Policy:
        raise OperationalQualificationV2Error(
            "operational qualification executor policy is inexact"
        )
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class OperationalQualificationInputV2(StrictModel):
    """One retained case input at its exact command-spec role and path."""

    role: str
    relative_path: str
    source: OperationalInputSourceV2
    payload_digest: str
    size_bytes: int

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        _require_token(self.role, field=f"{name}.role")
        _require_path(self.relative_path, field=f"{name}.relative_path")
        if type(self.source) is not OperationalInputSourceV2:
            raise _schema_error(f"{name}.source", "must be an exact source class")
        _require_digest(self.payload_digest, field=f"{name}.payload_digest")
        if (
            type(self.size_bytes) is not int
            or self.size_bytes < 0
            or self.size_bytes > _MAX_SINGLE_BLOB_BYTES
        ):
            raise _schema_error(f"{name}.size_bytes", "is outside its hard bound")


@dataclass(frozen=True, slots=True, kw_only=True)
class OperationalQualificationCaseV2(StrictModel):
    """One exact semantic/process expectation for one command contract."""

    IDENTITY_FIELD: ClassVar[str] = "case_digest"

    schema_version: int = SCHEMA_VERSION
    case_digest: str = ""
    record_type: str = OPERATIONAL_QUALIFICATION_CASE_V2_RECORD_TYPE
    case_id: str
    case_kind: OperationalQualificationCaseKindV2
    workflow_spec_digest: str
    command_spec_digest: str
    subject_digest: str
    inputs: tuple[OperationalQualificationInputV2, ...]
    result_relative_path: str | None = None
    expected_exit_code: int
    expected_exit_status: str
    expected_timed_out: bool
    expected_semantic_outcome: OperationalSemanticOutcomeV2
    expected_semantic_result_blob_digest: str | None = None

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != OPERATIONAL_QUALIFICATION_CASE_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        _require_digest(self.case_digest, field=f"{name}.case_digest", draft=True)
        _require_token(self.case_id, field=f"{name}.case_id")
        if type(self.case_kind) is not OperationalQualificationCaseKindV2:
            raise _schema_error(f"{name}.case_kind", "must be an exact case kind")
        for field in ("workflow_spec_digest", "command_spec_digest", "subject_digest"):
            _require_digest(getattr(self, field), field=f"{name}.{field}")
        if (
            type(self.inputs) is not tuple
            or not self.inputs
            or any(type(item) is not OperationalQualificationInputV2 for item in self.inputs)
        ):
            raise _schema_error(f"{name}.inputs", "must be nonempty exact inputs")
        if tuple(item.role for item in self.inputs) != tuple(
            sorted({item.role for item in self.inputs})
        ):
            raise _schema_error(
                f"{name}.inputs", "must be role-sorted without duplicates"
            )
        paths = tuple(item.relative_path for item in self.inputs)
        if len(paths) != len(set(paths)):
            raise _schema_error(f"{name}.inputs", "contains duplicate paths")
        if self.result_relative_path is not None:
            _require_path(
                self.result_relative_path, field=f"{name}.result_relative_path"
            )
        if type(self.expected_exit_code) is not int:
            raise _schema_error(f"{name}.expected_exit_code", "must be exact")
        _require_token(self.expected_exit_status, field=f"{name}.expected_exit_status")
        if type(self.expected_timed_out) is not bool:
            raise _schema_error(f"{name}.expected_timed_out", "must be exact")
        if type(self.expected_semantic_outcome) is not OperationalSemanticOutcomeV2:
            raise _schema_error(
                f"{name}.expected_semantic_outcome", "must be an exact outcome"
            )
        if self.expected_semantic_result_blob_digest is not None:
            _require_digest(
                self.expected_semantic_result_blob_digest,
                field=f"{name}.expected_semantic_result_blob_digest",
            )


def _expected_input_source(spec: ValidatorCommandSpec, role: str) -> OperationalInputSourceV2:
    if role in spec.fixed_input_digests:
        return OperationalInputSourceV2.FIXED
    if role in spec.dynamic_input_roles:
        return OperationalInputSourceV2.DYNAMIC
    if role in spec.required_upstream_bindings:
        return OperationalInputSourceV2.UPSTREAM
    raise OperationalQualificationV2Error("command spec input role is unclassified")


def _require_case_for_spec(
    case: OperationalQualificationCaseV2,
    *,
    workflow: ValidatorWorkflowSpec,
    spec: ValidatorCommandSpec,
    final_stage: bool,
    audit_result: bool,
) -> None:
    if (
        case.workflow_spec_digest != workflow.digest
        or case.command_spec_digest != spec.digest
    ):
        raise OperationalQualificationV2Error(
            "operational case differs from its workflow/command contract"
        )
    by_role = {item.role: item for item in case.inputs}
    if set(by_role) != set(spec.input_layout):
        raise OperationalQualificationV2Error(
            "operational case inputs do not exactly cover the command layout"
        )
    for role, path in spec.input_layout.items():
        item = by_role[role]
        if (
            item.relative_path != path
            or item.source is not _expected_input_source(spec, role)
            or (
                role in spec.fixed_input_digests
                and item.payload_digest != spec.fixed_input_digests[role]
            )
        ):
            raise OperationalQualificationV2Error(
                f"operational case input {role!r} differs from its command contract"
            )
    if spec.result_channel is ValidatorResultChannel.OUTPUT:
        if case.result_relative_path is None:
            raise OperationalQualificationV2Error(
                "output-channel operational case omits its exact result path"
            )
    elif case.result_relative_path is not None:
        raise OperationalQualificationV2Error(
            "stdout/stderr operational case names an output result path"
        )
    outcome = case.expected_semantic_outcome
    has_expected_result = case.expected_semantic_result_blob_digest is not None
    if type(audit_result) is not bool:
        raise OperationalQualificationV2Error(
            "operational audit-result discriminator must be exact"
        )
    if case.expected_timed_out:
        raise OperationalQualificationV2Error(
            "semantic cases cannot substitute for the mandatory timeout control"
        )
    if case.case_kind is OperationalQualificationCaseKindV2.ACCEPTED:
        required = {
            ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED: (
                OperationalSemanticOutcomeV2.ACCEPTED_TRUE
            ),
            ValidatorResultProtocol.CANONICAL_JSON_INLINE: (
                OperationalSemanticOutcomeV2.ACCEPTED_INLINE
            ),
            ValidatorResultProtocol.OPAQUE_SUCCESS: (
                OperationalSemanticOutcomeV2.OPAQUE_SUCCESS
            ),
        }[spec.result_protocol]
        accepted_outcome = (
            outcome is OperationalSemanticOutcomeV2.ACCEPTED_TRUE
            if audit_result
            else outcome is required
        )
        if (
            case.expected_exit_code != spec.expected_exit_code
            or case.expected_exit_status != "succeeded"
            or not accepted_outcome
            or has_expected_result
            != (required is not OperationalSemanticOutcomeV2.OPAQUE_SUCCESS)
        ):
            raise OperationalQualificationV2Error(
                "accepted operational case has an inexact process/semantic expectation"
            )
    elif case.case_kind is OperationalQualificationCaseKindV2.ORDINARY_REJECTED:
        semantic_rejection = (
            final_stage
            and (
                spec.result_protocol
                is ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED
                or audit_result
            )
            and outcome is OperationalSemanticOutcomeV2.REJECTED_FALSE
            and case.expected_exit_code == spec.expected_exit_code
            and case.expected_exit_status == "succeeded"
            and has_expected_result
        )
        process_rejection = (
            outcome is OperationalSemanticOutcomeV2.PROCESS_REJECTED
            and case.expected_exit_code != spec.expected_exit_code
            and case.expected_exit_status != "succeeded"
            and not has_expected_result
        )
        if not (semantic_rejection or process_rejection):
            raise OperationalQualificationV2Error(
                "ordinary-rejected case must be exact semantic false or process rejection"
            )
    else:
        decoder_rejection = (
            spec.result_protocol is not ValidatorResultProtocol.OPAQUE_SUCCESS
            and outcome is OperationalSemanticOutcomeV2.DECODER_REJECTED
            and case.expected_exit_code == spec.expected_exit_code
            and case.expected_exit_status == "succeeded"
            and not has_expected_result
        )
        process_rejection = (
            outcome is OperationalSemanticOutcomeV2.PROCESS_REJECTED
            and case.expected_exit_code != spec.expected_exit_code
            and case.expected_exit_status != "succeeded"
            and not has_expected_result
        )
        if not (decoder_rejection or process_rejection):
            raise OperationalQualificationV2Error(
                "malformed case must fail at the shared decoder or exact process boundary"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class OperationalQualificationCorpusV2(StrictModel):
    """Complete exact semantic corpus for one frozen ValidatorRegistry."""

    IDENTITY_FIELD: ClassVar[str] = "corpus_digest"

    schema_version: int = SCHEMA_VERSION
    corpus_digest: str = ""
    record_type: str = OPERATIONAL_QUALIFICATION_CORPUS_V2_RECORD_TYPE
    validator_registry: ValidatorRegistry
    acceptance_policy: AcceptancePolicy
    workflow_specs: tuple[ValidatorWorkflowSpec, ...]
    command_specs: tuple[ValidatorCommandSpec, ...]
    reproduction_only_checker_bindings: Mapping[str, str]
    reproducer_executable_bindings: (
        tuple[ReproducerExecutableBindingV2, ...] | None
    ) = None
    cases: tuple[OperationalQualificationCaseV2, ...]
    timeout_control_executable_alias: str
    timeout_control_executable_digest: str
    timeout_control_argv_template: tuple[str, ...]
    timeout_control_seconds: int
    timeout_control_memory_bytes: int
    authority_internal_validator_implementation_digests: tuple[str, ...] = ()
    authority_effect: str = "none"
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != OPERATIONAL_QUALIFICATION_CORPUS_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        _require_digest(self.corpus_digest, field=f"{name}.corpus_digest", draft=True)
        registry = _require_exact_record(
            self.validator_registry, ValidatorRegistry, "operational registry"
        )
        policy = _require_exact_record(
            self.acceptance_policy, AcceptancePolicy, "operational policy"
        )
        if policy.validator_registry_digest != registry.digest:
            raise OperationalQualificationV2Error(
                "operational policy does not bind its retained registry"
            )
        if (
            type(self.workflow_specs) is not tuple
            or any(type(item) is not ValidatorWorkflowSpec for item in self.workflow_specs)
        ):
            raise _schema_error(f"{name}.workflow_specs", "must be exact specs")
        if (
            type(self.command_specs) is not tuple
            or any(type(item) is not ValidatorCommandSpec for item in self.command_specs)
        ):
            raise _schema_error(f"{name}.command_specs", "must be exact specs")
        if (
            type(self.cases) is not tuple
            or len(self.cases) > _MAX_CASES
            or any(type(item) is not OperationalQualificationCaseV2 for item in self.cases)
        ):
            raise _schema_error(f"{name}.cases", "is not a bounded exact case array")
        for item in (*self.workflow_specs, *self.command_specs, *self.cases):
            item.require_valid_digest()
        if tuple(item.digest for item in self.workflow_specs) != tuple(
            sorted({item.digest for item in self.workflow_specs})
        ):
            raise _schema_error(f"{name}.workflow_specs", "must be digest-sorted unique")
        if tuple(item.digest for item in self.command_specs) != tuple(
            sorted({item.digest for item in self.command_specs})
        ):
            raise _schema_error(f"{name}.command_specs", "must be digest-sorted unique")
        case_order = tuple(
            (item.workflow_spec_digest, item.command_spec_digest, item.case_kind.value)
            for item in self.cases
        )
        if case_order != tuple(sorted(set(case_order))):
            raise _schema_error(
                f"{name}.cases", "must be contract/kind-sorted without duplicates"
            )
        if len({item.case_id for item in self.cases}) != len(self.cases):
            raise _schema_error(f"{name}.cases", "contains duplicate case IDs")
        workflows = {item.digest: item for item in self.workflow_specs}
        commands = {item.digest: item for item in self.command_specs}
        internal_validators = self.authority_internal_validator_implementation_digests
        if (
            type(internal_validators) is not tuple
            or internal_validators != tuple(sorted(set(internal_validators)))
        ):
            raise _schema_error(
                f"{name}.authority_internal_validator_implementation_digests",
                "must be sorted unique",
            )
        for digest in internal_validators:
            _require_digest(
                digest,
                field=(
                    f"{name}.authority_internal_validator_implementation_digests"
                ),
            )
        registry_implementations = {
            item.implementation_digest for item in registry.validator_entries
        }
        if (
            set(internal_validators) - registry_implementations
            or set(workflows) & set(internal_validators)
            or set(workflows) | set(internal_validators)
            != registry_implementations
        ):
            raise OperationalQualificationV2Error(
                "operational and authority-internal validator partitions are inexact"
            )
        expected_workflows = registry_implementations - set(internal_validators)
        if set(workflows) != expected_workflows:
            raise OperationalQualificationV2Error(
                "operational corpus does not cover every exact validator workflow"
            )
        if bool(self.command_specs) is not bool(self.workflow_specs) or (
            bool(self.cases) is not bool(self.command_specs)
        ):
            raise OperationalQualificationV2Error(
                "operational corpus emptiness differs from its validator registry"
            )
        referenced_commands: set[str] = set()
        for entry in registry.validator_entries:
            if entry.implementation_digest in set(internal_validators):
                continue
            workflow = workflows[entry.implementation_digest]
            if (
                workflow.validator_digest != entry.validator_digest
                or workflow.toolchain_digest != entry.toolchain_digest
            ):
                raise OperationalQualificationV2Error(
                    "operational workflow differs from its registry entry"
                )
            if any(digest not in commands for digest in workflow.command_spec_digests):
                raise OperationalQualificationV2Error(
                    "operational workflow references a missing command spec"
                )
            referenced_commands.update(workflow.command_spec_digests)
        if set(commands) != referenced_commands:
            raise OperationalQualificationV2Error(
                "operational corpus contains an unreferenced command spec"
            )
        validator_alias_bindings: dict[str, str] = {}
        for item in self.command_specs:
            prior = validator_alias_bindings.setdefault(
                item.executable_alias, item.executable_digest
            )
            if prior != item.executable_digest:
                raise OperationalQualificationV2Error(
                    "one operational executable alias names multiple identities"
                )
        validator_checker_digests = set(validator_alias_bindings.values())
        reproduction_runner_digests = {
            item.runner_digest for item in registry.reproducer_entries
        }
        bindings = self.reproduction_only_checker_bindings
        if (
            not isinstance(bindings, Mapping)
            or tuple(bindings) != tuple(sorted(bindings))
            or any(
                type(alias) is not str
                or _ALIAS.fullmatch(alias) is None
                or type(digest) is not str
                for alias, digest in bindings.items()
            )
            or len(set(bindings.values())) != len(bindings)
        ):
            raise _schema_error(
                f"{name}.reproduction_only_checker_bindings",
                "must be an alias-sorted exact one-to-one identity mapping",
            )
        for digest in bindings.values():
            _require_digest(
                digest,
                field=f"{name}.reproduction_only_checker_bindings",
            )
        overlap = set(validator_alias_bindings).intersection(bindings)
        if overlap:
            raise OperationalQualificationV2Error(
                "operational and reproduction-only executable aliases overlap"
            )
        available_aliases = {**validator_alias_bindings, **dict(bindings)}
        explicit_reproducers = self.reproducer_executable_bindings
        if explicit_reproducers is None:
            # Compatibility for already-authored V2 fixture/archive bytes.  In
            # that legacy representation runner_digest was required to equal
            # executable bytes.  New corpora with reproducers must use the
            # explicit logical-to-physical binding below.
            reproduction_only_digests = (
                reproduction_runner_digests - validator_checker_digests
            )
            if set(bindings.values()) != reproduction_only_digests:
                raise OperationalQualificationV2Error(
                    "legacy operational corpus cannot resolve every reproducer "
                    "runner as executable bytes"
                )
            for runner_digest in reproduction_runner_digests:
                if runner_digest not in set(available_aliases.values()):
                    raise OperationalQualificationV2Error(
                        "legacy operational corpus omits a reproducer executable alias"
                    )
        else:
            if (
                type(explicit_reproducers) is not tuple
                or not explicit_reproducers
                or any(
                    type(item) is not ReproducerExecutableBindingV2
                    for item in explicit_reproducers
                )
            ):
                raise _schema_error(
                    f"{name}.reproducer_executable_bindings",
                    "must be a nonempty exact binding array",
                )
            runner_order = tuple(
                item.runner_digest for item in explicit_reproducers
            )
            if runner_order != tuple(sorted(set(runner_order))):
                raise _schema_error(
                    f"{name}.reproducer_executable_bindings",
                    "must be runner-digest-sorted without duplicates",
                )
            if set(runner_order) != reproduction_runner_digests:
                raise OperationalQualificationV2Error(
                    "operational corpus does not bind every logical reproducer runner"
                )
            for item in explicit_reproducers:
                if available_aliases.get(item.executable_alias) != (
                    item.executable_digest
                ):
                    raise OperationalQualificationV2Error(
                        "reproducer executable binding differs from the exact "
                        "operational alias identity"
                    )
            expected_reproduction_only = {
                item.executable_alias: item.executable_digest
                for item in explicit_reproducers
                if item.executable_digest not in validator_checker_digests
            }
            if (
                len(set(expected_reproduction_only.values()))
                != len(expected_reproduction_only)
                or dict(bindings) != dict(sorted(expected_reproduction_only.items()))
            ):
                raise OperationalQualificationV2Error(
                    "operational corpus does not exactly classify physical "
                    "reproduction-only checkers"
                )
        expected_kinds = set(OperationalQualificationCaseKindV2)
        for workflow in self.workflow_specs:
            ordered = tuple(commands[digest] for digest in workflow.command_spec_digests)
            if len({item.stage for item in ordered}) != len(ordered):
                raise OperationalQualificationV2Error(
                    "operational workflow stage names are not unique"
                )
            positions = {item.stage: index for index, item in enumerate(ordered)}
            result_paths: dict[str, str | None] = {}
            for index, spec in enumerate(ordered):
                for binding in spec.required_upstream_bindings.values():
                    if binding.stage not in positions or positions[binding.stage] >= index:
                        raise OperationalQualificationV2Error(
                            "operational workflow order is not dependency-topological"
                        )
                selected = tuple(
                    item for item in self.cases
                    if item.workflow_spec_digest == workflow.digest
                    and item.command_spec_digest == spec.digest
                )
                if {item.case_kind for item in selected} != expected_kinds:
                    raise OperationalQualificationV2Error(
                        "every operational command requires accepted, ordinary-rejected, "
                        "and malformed-fail-closed cases"
                    )
                for case in selected:
                    _require_case_for_spec(
                        case,
                        workflow=workflow,
                        spec=spec,
                        final_stage=index == len(ordered) - 1,
                        audit_result=_uses_audit_result_envelope(
                            self, workflow, spec
                        ),
                    )
                paths = {item.result_relative_path for item in selected}
                if len(paths) != 1:
                    raise OperationalQualificationV2Error(
                        "one command contract must use one exact result channel path"
                    )
                result_paths[spec.digest] = next(iter(paths))
        if type(self.timeout_control_executable_alias) is not str or (
            _ALIAS.fullmatch(self.timeout_control_executable_alias) is None
        ):
            raise _schema_error(
                f"{name}.timeout_control_executable_alias", "is invalid"
            )
        _require_digest(
            self.timeout_control_executable_digest,
            field=f"{name}.timeout_control_executable_digest",
        )
        if (
            type(self.timeout_control_argv_template) is not tuple
            or not self.timeout_control_argv_template
            or self.timeout_control_argv_template[0]
            != self.timeout_control_executable_alias
            or self.timeout_control_argv_template.count("{timeout_driver}") != 1
            or any(type(item) is not str or not item or "\x00" in item for item in self.timeout_control_argv_template)
        ):
            raise _schema_error(
                f"{name}.timeout_control_argv_template", "is not exact and bounded"
            )
        if (
            type(self.timeout_control_seconds) is not int
            or self.timeout_control_seconds <= 0
            or type(self.timeout_control_memory_bytes) is not int
            or self.timeout_control_memory_bytes <= 0
        ):
            raise _schema_error(f"{name}.timeout_control", "limits must be positive")
        if (
            self.authority_effect != "none"
            or self.qualification_created
            or self.approval_created
            or self.activation_created
        ):
            raise _schema_error(f"{name}", "must remain authority-inert")


@dataclass(frozen=True, slots=True, eq=False)
class OperationalQualificationCorpusBundleV2:
    corpus: OperationalQualificationCorpusV2
    blobs: tuple[QualificationEvidenceBlobV2, ...]


@dataclass(frozen=True, slots=True, eq=False)
class OperationalQualificationCorpusInputArchiveV2:
    """Exact, authority-inert input envelope for one unexecuted corpus bundle."""

    archive_bytes: bytes
    archive_digest: str
    corpus_digest: str
    size_bytes: int

    def __post_init__(self) -> None:
        if (
            type(self.archive_bytes) is not bytes
            or type(self.size_bytes) is not int
            or self.size_bytes != len(self.archive_bytes)
            or self.size_bytes <= 0
            or self.size_bytes
            > MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES
            or sha256_digest(self.archive_bytes) != self.archive_digest
        ):
            raise OperationalQualificationV2Error(
                "operational corpus archive bytes are invalid"
            )
        for value in (self.archive_digest, self.corpus_digest):
            try:
                validate_digest(value)
            except (TypeError, ValueError) as exc:
                raise OperationalQualificationV2Error(
                    "operational corpus archive identity is invalid"
                ) from exc


def review_operational_qualification_corpus_v2(
    bundle: object,
) -> OperationalQualificationCorpusV2:
    if type(bundle) is not OperationalQualificationCorpusBundleV2:
        raise OperationalQualificationV2Error("operational corpus bundle type is inexact")
    corpus = _require_exact_record(
        bundle.corpus, OperationalQualificationCorpusV2, "operational corpus"
    )
    if (
        type(bundle.blobs) is not tuple
        or len(bundle.blobs) > _MAX_BLOBS
        or any(type(item) is not QualificationEvidenceBlobV2 for item in bundle.blobs)
    ):
        raise OperationalQualificationV2Error("operational corpus blobs are inexact")
    for item in bundle.blobs:
        if (
            type(item.payload) is not bytes
            or type(item.size_bytes) is not int
            or item.size_bytes != len(item.payload)
            or item.size_bytes > _MAX_SINGLE_BLOB_BYTES
            or sha256_digest(item.payload) != item.payload_digest
        ):
            raise OperationalQualificationV2Error(
                "operational corpus blob bytes are invalid"
            )
        try:
            validate_digest(item.payload_digest)
        except (TypeError, ValueError) as exc:
            raise OperationalQualificationV2Error(
                "operational corpus blob identity is invalid"
            ) from exc
    by_digest = {item.payload_digest: item for item in bundle.blobs}
    if len(by_digest) != len(bundle.blobs):
        raise OperationalQualificationV2Error("operational corpus blobs are duplicated")
    required: set[str] = set()
    for case in corpus.cases:
        for item in case.inputs:
            blob = by_digest.get(item.payload_digest)
            if blob is None or blob.size_bytes != item.size_bytes:
                raise OperationalQualificationV2Error(
                    "operational case input bytes are missing or misbound"
                )
            required.add(item.payload_digest)
        if case.expected_semantic_result_blob_digest is not None:
            required.add(case.expected_semantic_result_blob_digest)
            expected = by_digest.get(case.expected_semantic_result_blob_digest)
            if expected is None:
                raise OperationalQualificationV2Error(
                    "operational expected semantic bytes are missing"
                )
            if (
                case.expected_semantic_outcome
                is OperationalSemanticOutcomeV2.ACCEPTED_TRUE
                and expected.payload != canonical_json_bytes(True)
            ) or (
                case.expected_semantic_outcome
                is OperationalSemanticOutcomeV2.REJECTED_FALSE
                and expected.payload != canonical_json_bytes(False)
            ):
                raise OperationalQualificationV2Error(
                    "operational boolean expectation bytes are not exact"
                )
            if (
                case.expected_semantic_outcome
                is OperationalSemanticOutcomeV2.ACCEPTED_INLINE
            ):
                try:
                    inline = json.loads(expected.payload.decode("utf-8"))
                except (UnicodeError, json.JSONDecodeError) as exc:
                    raise OperationalQualificationV2Error(
                        "operational inline expectation is not canonical JSON"
                    ) from exc
                if type(inline) is not dict or canonical_json_bytes(inline) != expected.payload:
                    raise OperationalQualificationV2Error(
                        "operational inline expectation is not an exact object"
                    )
    if required != set(by_digest):
        raise OperationalQualificationV2Error(
            "operational corpus contains missing or unreferenced blobs"
        )
    return corpus


@dataclass(frozen=True, slots=True, kw_only=True)
class OperationalQualificationEvidenceV2(StrictModel):
    """Complete retained process and decoder facts for one corpus case."""

    IDENTITY_FIELD: ClassVar[str] = "evidence_digest"

    schema_version: int = SCHEMA_VERSION
    evidence_digest: str = ""
    record_type: str = OPERATIONAL_QUALIFICATION_EVIDENCE_V2_RECORD_TYPE
    corpus_digest: str
    execution_transport: OperationalExecutionTransportV2
    case_digest: str
    workflow_spec_digest: str
    command_spec_digest: str
    executable_alias: str
    executable_digest: str
    command_digest: str
    declared_environment_digest: str
    effective_environment_digest: str
    timeout_seconds: int
    memory_bytes: int
    process_limit: int
    network_policy: str
    result_channel: ValidatorResultChannel
    result_protocol: ValidatorResultProtocol
    request_blob_digest: str
    transport_response_blob_digest: str | None = None
    run_nonce_digest: str
    input_tree_digest: str
    exit_code: int
    exit_status: str
    timed_out: bool
    wall_time_seconds: float
    peak_memory_bytes: int | None = None
    stdout_digest: str
    stderr_digest: str
    output_tree_digest: str
    output_manifest_blob_digest: str
    result_payload_digest: str | None = None
    semantic_outcome: OperationalSemanticOutcomeV2
    semantic_result_blob_digest: str | None = None
    decoder_rejection_blob_digest: str | None = None
    retained_blob_digests: tuple[str, ...]
    passed: bool

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != OPERATIONAL_QUALIFICATION_EVIDENCE_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        for field in (
            "evidence_digest", "corpus_digest", "case_digest",
            "workflow_spec_digest", "command_spec_digest", "executable_digest",
            "command_digest", "declared_environment_digest",
            "effective_environment_digest",
            "request_blob_digest", "run_nonce_digest", "input_tree_digest",
            "stdout_digest", "stderr_digest", "output_tree_digest",
            "output_manifest_blob_digest",
        ):
            _require_digest(
                getattr(self, field), field=f"{name}.{field}",
                draft=field == "evidence_digest",
            )
        if type(self.execution_transport) is not OperationalExecutionTransportV2:
            raise _schema_error(f"{name}.execution_transport", "is inexact")
        if self.transport_response_blob_digest is not None:
            _require_digest(
                self.transport_response_blob_digest,
                field=f"{name}.transport_response_blob_digest",
            )
        if (
            self.execution_transport
            is OperationalExecutionTransportV2.NATIVE_LOCAL_EXECUTOR
        ) != (self.transport_response_blob_digest is None):
            raise _schema_error(
                f"{name}.transport_response_blob_digest",
                "does not match the selected execution transport",
            )
        if type(self.executable_alias) is not str or _ALIAS.fullmatch(self.executable_alias) is None:
            raise _schema_error(f"{name}.executable_alias", "is invalid")
        if (
            type(self.timeout_seconds) is not int
            or self.timeout_seconds <= 0
            or type(self.memory_bytes) is not int
            or self.memory_bytes <= 0
            or type(self.process_limit) is not int
            or self.process_limit != 1
            or self.network_policy != "disabled"
        ):
            raise _schema_error(f"{name}.resource_policy", "is not exact")
        if type(self.result_channel) is not ValidatorResultChannel or type(self.result_protocol) is not ValidatorResultProtocol:
            raise _schema_error(f"{name}.result", "channel/protocol types are inexact")
        if type(self.exit_code) is not int or type(self.exit_status) is not str:
            raise _schema_error(f"{name}.process", "exit facts are inexact")
        if type(self.timed_out) is not bool:
            raise _schema_error(f"{name}.timed_out", "must be exact")
        if (
            isinstance(self.wall_time_seconds, bool)
            or not isinstance(self.wall_time_seconds, (int, float))
            or not math.isfinite(float(self.wall_time_seconds))
            or self.wall_time_seconds < 0
        ):
            raise _schema_error(f"{name}.wall_time_seconds", "is invalid")
        if self.peak_memory_bytes is not None and (
            type(self.peak_memory_bytes) is not int or self.peak_memory_bytes < 0
        ):
            raise _schema_error(f"{name}.peak_memory_bytes", "is invalid")
        for field in (
            "result_payload_digest", "semantic_result_blob_digest",
            "decoder_rejection_blob_digest",
        ):
            value = getattr(self, field)
            if value is not None:
                _require_digest(value, field=f"{name}.{field}")
        if type(self.semantic_outcome) is not OperationalSemanticOutcomeV2:
            raise _schema_error(f"{name}.semantic_outcome", "is inexact")
        if (
            type(self.retained_blob_digests) is not tuple
            or self.retained_blob_digests
            != tuple(sorted(set(self.retained_blob_digests)))
        ):
            raise _schema_error(f"{name}.retained_blob_digests", "must be sorted unique")
        for digest in self.retained_blob_digests:
            _require_digest(digest, field=f"{name}.retained_blob_digests")
        if self.passed is not True:
            raise _schema_error(f"{name}.passed", "must be exactly true")


@dataclass(frozen=True, slots=True, kw_only=True)
class OperationalQualificationTimeoutEvidenceV2(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "evidence_digest"

    schema_version: int = SCHEMA_VERSION
    evidence_digest: str = ""
    record_type: str = OPERATIONAL_QUALIFICATION_TIMEOUT_EVIDENCE_V2_RECORD_TYPE
    corpus_digest: str
    execution_transport: OperationalExecutionTransportV2
    executable_alias: str
    executable_digest: str
    command_digest: str
    declared_environment_digest: str
    effective_environment_digest: str
    timeout_seconds: int
    memory_bytes: int
    process_limit: int
    network_policy: str
    request_blob_digest: str
    transport_response_blob_digest: str | None = None
    run_nonce_digest: str
    exit_code: int
    exit_status: str
    timed_out: bool
    wall_time_seconds: float
    stdout_digest: str
    stderr_digest: str
    output_tree_digest: str
    output_manifest_blob_digest: str
    retained_blob_digests: tuple[str, ...]
    passed: bool

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != OPERATIONAL_QUALIFICATION_TIMEOUT_EVIDENCE_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not exact")
        for field in (
            "evidence_digest", "corpus_digest", "executable_digest",
            "command_digest", "declared_environment_digest",
            "effective_environment_digest",
            "request_blob_digest", "run_nonce_digest", "stdout_digest",
            "stderr_digest", "output_tree_digest", "output_manifest_blob_digest",
        ):
            _require_digest(
                getattr(self, field), field=f"{name}.{field}",
                draft=field == "evidence_digest",
            )
        if type(self.execution_transport) is not OperationalExecutionTransportV2:
            raise _schema_error(f"{name}.execution_transport", "is inexact")
        if self.transport_response_blob_digest is not None:
            _require_digest(
                self.transport_response_blob_digest,
                field=f"{name}.transport_response_blob_digest",
            )
        if (
            self.execution_transport
            is OperationalExecutionTransportV2.NATIVE_LOCAL_EXECUTOR
        ) != (self.transport_response_blob_digest is None):
            raise _schema_error(
                f"{name}.transport_response_blob_digest",
                "does not match the selected execution transport",
            )
        if type(self.executable_alias) is not str or _ALIAS.fullmatch(self.executable_alias) is None:
            raise _schema_error(f"{name}.executable_alias", "is invalid")
        if (
            type(self.timeout_seconds) is not int
            or self.timeout_seconds <= 0
            or type(self.memory_bytes) is not int
            or self.memory_bytes <= 0
            or type(self.process_limit) is not int
            or self.process_limit != 1
            or self.network_policy != "disabled"
            or
            type(self.exit_code) is not int
            or self.exit_code >= 0
            or self.exit_status != "timed_out"
            or self.timed_out is not True
            or isinstance(self.wall_time_seconds, bool)
            or not isinstance(self.wall_time_seconds, (int, float))
            or not math.isfinite(float(self.wall_time_seconds))
            or self.wall_time_seconds < 0
        ):
            raise _schema_error(f"{name}", "does not retain an exact timeout outcome")
        if (
            type(self.retained_blob_digests) is not tuple
            or self.retained_blob_digests
            != tuple(sorted(set(self.retained_blob_digests)))
        ):
            raise _schema_error(f"{name}.retained_blob_digests", "must be sorted unique")
        for digest in self.retained_blob_digests:
            _require_digest(digest, field=f"{name}.retained_blob_digests")
        if self.passed is not True:
            raise _schema_error(f"{name}.passed", "must be exactly true")


@dataclass(frozen=True, slots=True, kw_only=True)
class OperationalQualificationReportV2(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "report_digest"

    schema_version: int = SCHEMA_VERSION
    report_digest: str = ""
    record_type: str = OPERATIONAL_QUALIFICATION_REPORT_V2_RECORD_TYPE
    execution_transport: OperationalExecutionTransportV2
    profile_digest: str
    environment_manifest_digest: str
    deployment_configuration_digest: str
    capability_report_digest: str
    validator_registry_digest: str
    acceptance_policy_digest: str
    corpus_digest: str
    workflow_spec_digests: tuple[str, ...]
    command_spec_digests: tuple[str, ...]
    operational_validator_checker_identity_digests: tuple[str, ...]
    reproduction_only_checker_identity_digests: tuple[str, ...]
    checker_identity_digests: tuple[str, ...]
    transport_identity_blob_digests: tuple[str, ...]
    case_evidence_digests: tuple[str, ...]
    timeout_evidence_digest: str
    evidence_digests: tuple[str, ...]
    authority_effect: str = "none"
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != OPERATIONAL_QUALIFICATION_REPORT_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not exact")
        if type(self.execution_transport) is not OperationalExecutionTransportV2:
            raise _schema_error(f"{name}.execution_transport", "is inexact")
        for field in (
            "report_digest", "profile_digest", "environment_manifest_digest",
            "deployment_configuration_digest", "capability_report_digest",
            "validator_registry_digest", "acceptance_policy_digest", "corpus_digest",
            "timeout_evidence_digest",
        ):
            _require_digest(
                getattr(self, field), field=f"{name}.{field}",
                draft=field == "report_digest",
            )
        for field in ("checker_identity_digests", "evidence_digests"):
            values = getattr(self, field)
            if type(values) is not tuple or not values or values != tuple(sorted(set(values))):
                raise _schema_error(f"{name}.{field}", "must be nonempty sorted unique")
            for digest in values:
                _require_digest(digest, field=f"{name}.{field}")
        for field in (
            "workflow_spec_digests",
            "command_spec_digests",
            "operational_validator_checker_identity_digests",
            "case_evidence_digests",
        ):
            values = getattr(self, field)
            if type(values) is not tuple or values != tuple(sorted(set(values))):
                raise _schema_error(f"{name}.{field}", "must be sorted unique")
            for digest in values:
                _require_digest(digest, field=f"{name}.{field}")
        if (
            bool(self.workflow_spec_digests)
            is not bool(self.command_spec_digests)
            or bool(self.command_spec_digests)
            is not bool(self.operational_validator_checker_identity_digests)
            or bool(self.case_evidence_digests)
            is not bool(self.command_spec_digests)
        ):
            raise _schema_error(
                name,
                "operational workflow, command, checker, and case coverage emptiness differs",
            )
        if (
            type(self.transport_identity_blob_digests) is not tuple
            or self.transport_identity_blob_digests
            != tuple(sorted(set(self.transport_identity_blob_digests)))
        ):
            raise _schema_error(
                f"{name}.transport_identity_blob_digests",
                "must be a sorted unique digest array",
            )
        for digest in self.transport_identity_blob_digests:
            _require_digest(
                digest,
                field=f"{name}.transport_identity_blob_digests",
            )
        if (
            self.execution_transport
            is OperationalExecutionTransportV2.NATIVE_LOCAL_EXECUTOR
        ) != (not self.transport_identity_blob_digests):
            raise _schema_error(
                f"{name}.transport_identity_blob_digests",
                "does not match the selected execution transport",
            )
        _require_sorted_reproduction_checker_digests = (
            self.reproduction_only_checker_identity_digests
        )
        if (
            type(_require_sorted_reproduction_checker_digests) is not tuple
            or _require_sorted_reproduction_checker_digests
            != tuple(sorted(set(_require_sorted_reproduction_checker_digests)))
        ):
            raise _schema_error(
                f"{name}.reproduction_only_checker_identity_digests",
                "must be a sorted unique digest array",
            )
        for digest in _require_sorted_reproduction_checker_digests:
            _require_digest(
                digest,
                field=f"{name}.reproduction_only_checker_identity_digests",
            )
        if (
            set(self.operational_validator_checker_identity_digests)
            & set(self.reproduction_only_checker_identity_digests)
            or self.checker_identity_digests
            != tuple(
                sorted(
                    {
                        *self.operational_validator_checker_identity_digests,
                        *self.reproduction_only_checker_identity_digests,
                    }
                )
            )
        ):
            raise _schema_error(
                f"{name}.checker_identity_digests",
                "must be the exact disjoint checker partition union",
            )
        if self.evidence_digests != tuple(
            sorted({*self.case_evidence_digests, self.timeout_evidence_digest})
        ):
            raise _schema_error(f"{name}.evidence_digests", "is not the exact evidence set")
        if (
            self.authority_effect != "none"
            or self.qualification_created
            or self.approval_created
            or self.activation_created
        ):
            raise _schema_error(f"{name}", "must remain authority-inert")


@dataclass(frozen=True, slots=True, eq=False, weakref_slot=True)
class OperationalQualificationBundleV2:
    report: OperationalQualificationReportV2
    corpus: OperationalQualificationCorpusV2
    case_evidence: tuple[OperationalQualificationEvidenceV2, ...]
    timeout_evidence: OperationalQualificationTimeoutEvidenceV2
    blobs: tuple[QualificationEvidenceBlobV2, ...]


@dataclass(frozen=True, slots=True)
class _IssuedOperationalBundleSealV2:
    reference: weakref.ReferenceType[OperationalQualificationBundleV2]
    report_identity: int
    report_digest: str
    corpus_identity: int
    corpus_digest: str
    case_identities: tuple[int, ...]
    case_digests: tuple[str, ...]
    timeout_identity: int
    timeout_digest: str
    blob_identities: tuple[int, ...]
    blob_digests: tuple[str, ...]


_ISSUED_OPERATIONAL_BUNDLES: dict[int, _IssuedOperationalBundleSealV2] = {}
_ISSUED_OPERATIONAL_BUNDLES_LOCK = threading.RLock()


def _register_operational_bundle_v2(
    bundle: OperationalQualificationBundleV2,
) -> OperationalQualificationBundleV2:
    key = id(bundle)

    def discard(
        reference: weakref.ReferenceType[OperationalQualificationBundleV2],
    ) -> None:
        with _ISSUED_OPERATIONAL_BUNDLES_LOCK:
            current = _ISSUED_OPERATIONAL_BUNDLES.get(key)
            if current is not None and current.reference is reference:
                _ISSUED_OPERATIONAL_BUNDLES.pop(key, None)

    reference = weakref.ref(bundle, discard)
    seal = _IssuedOperationalBundleSealV2(
        reference=reference,
        report_identity=id(bundle.report),
        report_digest=bundle.report.report_digest,
        corpus_identity=id(bundle.corpus),
        corpus_digest=bundle.corpus.corpus_digest,
        case_identities=tuple(id(item) for item in bundle.case_evidence),
        case_digests=tuple(item.evidence_digest for item in bundle.case_evidence),
        timeout_identity=id(bundle.timeout_evidence),
        timeout_digest=bundle.timeout_evidence.evidence_digest,
        blob_identities=tuple(id(item) for item in bundle.blobs),
        blob_digests=tuple(item.payload_digest for item in bundle.blobs),
    )
    with _ISSUED_OPERATIONAL_BUNDLES_LOCK:
        _ISSUED_OPERATIONAL_BUNDLES[key] = seal
    return bundle


def require_harness_issued_operational_qualification_bundle_v2(
    bundle: object,
) -> OperationalQualificationBundleV2:
    if type(bundle) is not OperationalQualificationBundleV2:
        raise OperationalQualificationV2Error(
            "operational qualification requires an exact harness-issued bundle"
        )
    with _ISSUED_OPERATIONAL_BUNDLES_LOCK:
        seal = _ISSUED_OPERATIONAL_BUNDLES.get(id(bundle))
    if seal is None or seal.reference() is not bundle:
        raise OperationalQualificationV2Error(
            "operational bundle was not issued by this live harness"
        )
    try:
        exact = (
            id(bundle.report) == seal.report_identity
            and bundle.report.report_digest == seal.report_digest
            and id(bundle.corpus) == seal.corpus_identity
            and bundle.corpus.corpus_digest == seal.corpus_digest
            and tuple(id(item) for item in bundle.case_evidence)
            == seal.case_identities
            and tuple(item.evidence_digest for item in bundle.case_evidence)
            == seal.case_digests
            and id(bundle.timeout_evidence) == seal.timeout_identity
            and bundle.timeout_evidence.evidence_digest == seal.timeout_digest
            and tuple(id(item) for item in bundle.blobs) == seal.blob_identities
            and tuple(item.payload_digest for item in bundle.blobs)
            == seal.blob_digests
        )
    except (AttributeError, TypeError):
        exact = False
    if not exact:
        raise OperationalQualificationV2Error(
            "operational harness-issued bundle was forged or mutated"
        )
    review_operational_qualification_bundle_v2(bundle)
    return bundle


@dataclass(frozen=True, slots=True, eq=False)
class OperationalQualificationArchiveV2:
    archive_bytes: bytes
    archive_digest: str
    report_digest: str
    corpus_digest: str
    size_bytes: int

    def __post_init__(self) -> None:
        if (
            type(self.archive_bytes) is not bytes
            or type(self.size_bytes) is not int
            or self.size_bytes != len(self.archive_bytes)
            or self.size_bytes > _MAX_ARCHIVE_BYTES
            or sha256_digest(self.archive_bytes) != self.archive_digest
        ):
            raise OperationalQualificationV2Error("operational archive bytes are invalid")
        for value in (self.archive_digest, self.report_digest, self.corpus_digest):
            try:
                validate_digest(value)
            except (TypeError, ValueError) as exc:
                raise OperationalQualificationV2Error(
                    "operational archive identity is invalid"
                ) from exc


def _blob(payload: bytes, blobs: dict[str, QualificationEvidenceBlobV2]) -> str:
    if type(payload) is not bytes or len(payload) > _MAX_SINGLE_BLOB_BYTES:
        raise OperationalQualificationV2Error("operational evidence blob is invalid")
    item = QualificationEvidenceBlobV2.capture(payload)
    existing = blobs.get(item.payload_digest)
    if existing is not None and existing.payload != payload:
        raise OperationalQualificationV2Error("SHA-256 collision in operational blobs")
    blobs[item.payload_digest] = item
    if len(blobs) > _MAX_BLOBS:
        raise OperationalQualificationV2Error("operational evidence has too many blobs")
    return item.payload_digest


def _tree_manifest(root: Path) -> tuple[tuple[dict[str, object], ...], str]:
    records: list[dict[str, object]] = []
    for directory, child_dirs, files in os.walk(root, topdown=True, followlinks=False):
        child_dirs.sort()
        files.sort()
        for child in child_dirs:
            path = Path(directory) / child
            metadata = path.lstat()
            if not stat.S_ISDIR(metadata.st_mode) or metadata.st_nlink < 1:
                raise OperationalQualificationV2Error("operational output directory is unsafe")
        for child in files:
            path = Path(directory) / child
            metadata = path.lstat()
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise OperationalQualificationV2Error("operational output is not a private regular file")
            relative = path.relative_to(root).as_posix()
            _require_path(relative, field="operational output path")
            payload = path.read_bytes()
            if len(payload) > _MAX_SINGLE_BLOB_BYTES:
                raise OperationalQualificationV2Error("operational output exceeds its hard cap")
            records.append(
                {
                    "relative_path": relative,
                    "payload_digest": sha256_digest(payload),
                    "size_bytes": len(payload),
                    "payload": payload,
                }
            )
    records.sort(key=lambda item: item["relative_path"])
    identity = [
        {key: value for key, value in item.items() if key != "payload"}
        for item in records
    ]
    return tuple(records), sha256_digest(canonical_json_bytes(identity))


def _output_manifest_bytes(records: tuple[dict[str, object], ...]) -> bytes:
    return canonical_json_bytes(
        [
            {key: value for key, value in item.items() if key != "payload"}
            for item in records
        ]
    )


def _require_exact_output_paths(
    result: ExecutionResult,
    *,
    output_root: Path,
    outputs: tuple[dict[str, object], ...],
) -> None:
    expected = tuple(item["relative_path"] for item in outputs)
    observed: list[str] = []
    for path in result.output_paths:
        if type(path) is not type(Path()):
            raise OperationalQualificationV2Error(
                "executor result contains a non-Path output identity"
            )
        try:
            relative = path.resolve(strict=True).relative_to(output_root).as_posix()
        except (OSError, RuntimeError, ValueError) as exc:
            raise OperationalQualificationV2Error(
                "executor result output path escapes its retained output root"
            ) from exc
        _require_path(relative, field="executor result output path")
        observed.append(relative)
    if tuple(sorted(observed)) != expected or len(observed) != len(set(observed)):
        raise OperationalQualificationV2Error(
            "executor result output paths differ from the retained output tree"
        )


def _safe_cleanup(path: Path) -> None:
    if not path.exists():
        raise OperationalQualificationV2Error("operational private root disappeared")
    for directory, child_dirs, _files in os.walk(path, topdown=False, followlinks=False):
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
        shutil.rmtree(path)
    except OSError as exc:
        raise OperationalQualificationV2Error(
            "operational private root could not be removed"
        ) from exc


def _stage_case_inputs(
    root: Path,
    case: OperationalQualificationCaseV2,
    blobs: Mapping[str, QualificationEvidenceBlobV2],
) -> tuple[Path, ...]:
    paths: list[Path] = []
    for item in case.inputs:
        path = root.joinpath(*PurePosixPath(item.relative_path).parts)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        payload = blobs[item.payload_digest].payload
        path.write_bytes(payload)
        path.chmod(0o400)
        paths.append(path)
    for directory, child_dirs, _files in os.walk(root, topdown=False):
        del child_dirs
        Path(directory).chmod(0o500)
    return tuple(sorted(paths))


def _command(spec: ValidatorCommandSpec) -> tuple[str, ...]:
    return tuple(
        spec.input_layout[part[1:-1]]
        if part.startswith("{") and part.endswith("}")
        else part
        for part in spec.argv_template
    )


def _result_payload(
    spec: ValidatorCommandSpec,
    case: OperationalQualificationCaseV2,
    result: ExecutionResult,
    outputs: tuple[dict[str, object], ...],
) -> bytes:
    if spec.result_channel is ValidatorResultChannel.STDOUT:
        if outputs:
            raise OperationalQualificationV2Error(
                "stdout result contract emitted undeclared output files"
            )
        return result.stdout
    if spec.result_channel is ValidatorResultChannel.STDERR:
        if outputs:
            raise OperationalQualificationV2Error(
                "stderr result contract emitted undeclared output files"
            )
        return result.stderr
    matches = tuple(
        item for item in outputs if item["relative_path"] == case.result_relative_path
    )
    if len(outputs) != 1 or len(matches) != 1:
        raise OperationalQualificationV2Error(
            "output result contract did not emit exactly its selected result file"
        )
    return matches[0]["payload"]  # type: ignore[return-value]


def _semantic_bytes(value: bool | str | None) -> bytes:
    if type(value) is bool or value is None:
        return canonical_json_bytes(value)
    if type(value) is str:
        return value.encode("utf-8")
    raise OperationalQualificationV2Error("shared decoder returned an unsupported type")


def _uses_audit_result_envelope(
    corpus: OperationalQualificationCorpusV2,
    workflow: ValidatorWorkflowSpec,
    spec: ValidatorCommandSpec,
) -> bool:
    """Select audit semantics from the exact registry capability binding.

    Stage names are intentionally not authority-bearing.  A command is an
    audit only when the registry's unique ``core.audit.dependency`` entry binds
    this exact workflow, and that workflow has the single-stage envelope shape
    required by audit issuance.
    """

    if type(corpus) is not OperationalQualificationCorpusV2:
        raise OperationalQualificationV2Error(
            "audit-result selection requires an exact operational corpus"
        )
    matches = tuple(
        item
        for item in corpus.validator_registry.validator_entries
        if item.capability == "core.audit.dependency"
    )
    if not matches:
        return False
    if len(matches) != 1:
        raise OperationalQualificationV2Error(
            "operational registry has an ambiguous dependency-audit capability"
        )
    entry = matches[0]
    if workflow.digest != entry.implementation_digest:
        return False
    bound = tuple(
        item
        for item in corpus.validator_registry.validator_entries
        if item.implementation_digest == workflow.digest
    )
    if bound != (entry,):
        raise OperationalQualificationV2Error(
            "dependency-audit workflow identity is shared by another capability"
        )
    if (
        workflow.validator_digest != entry.validator_digest
        or workflow.toolchain_digest != entry.toolchain_digest
        or workflow.command_spec_digests != (spec.digest,)
        or spec.result_protocol
        is not ValidatorResultProtocol.CANONICAL_JSON_INLINE
        or "audit_subject_envelope" not in spec.dynamic_input_roles
        or "audit_subject_envelope" not in spec.input_layout
    ):
        raise OperationalQualificationV2Error(
            "dependency-audit capability has an inexact operational contract"
        )
    return True


def _review_operational_result_bytes_v2(
    payload: bytes,
    *,
    subject_digest: str,
    workflow: ValidatorWorkflowSpec,
    spec: ValidatorCommandSpec,
    run_nonce: str,
    final_stage: bool,
    audit_result: bool,
) -> bool | str | None:
    if type(audit_result) is not bool:
        raise VerificationExecutionV2Error(
            "operational audit-result discriminator is not exact"
        )
    if audit_result:
        if final_stage is not True:
            raise VerificationExecutionV2Error(
                "single-stage dependency audit must be the final stage"
            )
        return review_audit_result_bytes_v2(
            payload,
            subject_digest=subject_digest,
            stage=spec.stage,
            run_nonce=run_nonce,
        )
    return review_validator_result_bytes_v2(
        payload,
        subject_digest=subject_digest,
        stage=spec.stage,
        run_nonce=run_nonce,
        final_stage=final_stage,
        protocol=spec.result_protocol,
    )


def _retained_json_object(
    payload: bytes,
    *,
    label: str,
    maximum_integer: int = _MAX_JSON_INTEGER_ABS,
) -> dict[str, object]:
    decoded = _decode_strict_json(payload, label=label, maximum_integer=maximum_integer)
    if type(decoded) is not dict or canonical_json_bytes(decoded) != payload:
        raise OperationalQualificationV2Error(f"{label} is not an exact object")
    return decoded


def _retained_output_manifest(
    evidence: OperationalQualificationEvidenceV2
    | OperationalQualificationTimeoutEvidenceV2,
    blobs: Mapping[str, QualificationEvidenceBlobV2],
) -> tuple[dict[str, object], ...]:
    blob = blobs.get(evidence.output_manifest_blob_digest)
    if blob is None:
        raise OperationalQualificationV2Error("operational output manifest is missing")
    decoded = _decode_strict_json(
        blob.payload,
        label="operational output manifest",
    )
    if type(decoded) is not list or canonical_json_bytes(decoded) != blob.payload:
        raise OperationalQualificationV2Error(
            "operational output manifest is not an exact array"
        )
    records: list[dict[str, object]] = []
    for item in decoded:
        if (
            type(item) is not dict
            or set(item) != {"relative_path", "payload_digest", "size_bytes"}
        ):
            raise OperationalQualificationV2Error(
                "operational output manifest entry is malformed"
            )
        path = _require_path(item["relative_path"], field="operational output path")
        digest = _require_digest(
            item["payload_digest"], field="operational output payload_digest"
        )
        size = item["size_bytes"]
        retained = blobs.get(digest)
        if (
            type(size) is not int
            or size < 0
            or retained is None
            or retained.size_bytes != size
        ):
            raise OperationalQualificationV2Error(
                "operational output bytes are missing or misbound"
            )
        records.append(
            {
                "relative_path": path,
                "payload_digest": digest,
                "size_bytes": size,
            }
        )
    if tuple(item["relative_path"] for item in records) != tuple(
        sorted({item["relative_path"] for item in records})
    ):
        raise OperationalQualificationV2Error(
            "operational output manifest is not path-sorted and unique"
        )
    if evidence.output_tree_digest != sha256_digest(blob.payload):
        raise OperationalQualificationV2Error(
            "operational output tree identity differs from its manifest"
        )
    return tuple(records)


def _validate_result_shape(
    result: object,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
) -> ExecutionResult:
    if type(result) is not ExecutionResult:
        raise OperationalQualificationV2Error("executor returned an inexact result")
    if (
        type(result.exit_code) is not int
        or type(result.exit_status) is not str
        or type(result.timed_out) is not bool
        or type(result.stdout) is not bytes
        or type(result.stderr) is not bytes
        or isinstance(result.wall_time_seconds, bool)
        or not isinstance(result.wall_time_seconds, (int, float))
        or not math.isfinite(float(result.wall_time_seconds))
        or result.wall_time_seconds < 0
        or result.isolation_backend != type(executor).isolation_backend
        or type(result.output_paths) is not tuple
    ):
        raise OperationalQualificationV2Error("executor result facts are malformed")
    return result


def _operational_input_tree_digest(
    case: OperationalQualificationCaseV2,
) -> str:
    return sha256_digest(
        canonical_json_bytes(
            [
                {
                    "role": item.role,
                    "relative_path": item.relative_path,
                    "source": item.source.value,
                    "payload_digest": item.payload_digest,
                    "size_bytes": item.size_bytes,
                }
                for item in case.inputs
            ]
        )
    )


def _run_case(
    *,
    corpus: OperationalQualificationCorpusV2,
    case: OperationalQualificationCaseV2,
    workflow: ValidatorWorkflowSpec,
    spec: ValidatorCommandSpec,
    final_stage: bool,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
    root: Path,
    corpus_blobs: Mapping[str, QualificationEvidenceBlobV2],
    evidence_blobs: dict[str, QualificationEvidenceBlobV2],
) -> OperationalQualificationEvidenceV2:
    nonce = secrets.token_hex(32)
    if _NONCE.fullmatch(nonce) is None or nonce == "0" * 64:
        raise OperationalQualificationV2Error("operational run nonce is invalid")
    job = Path(tempfile.mkdtemp(prefix=".operational-case-v2-", dir=root))
    job.chmod(0o700)
    try:
        input_root = job / "input"
        output_root = job / "output"
        input_root.mkdir(mode=0o700)
        output_root.mkdir(mode=0o700)
        staged = _stage_case_inputs(input_root, case, corpus_blobs)
        input_identity = [
            {
                "role": item.role,
                "relative_path": item.relative_path,
                "source": item.source.value,
                "payload_digest": item.payload_digest,
                "size_bytes": item.size_bytes,
            }
            for item in case.inputs
        ]
        input_tree_digest = _operational_input_tree_digest(case)
        command = _command(spec)
        limits = spec.resource_limits
        timeout = limits["timeout_seconds"]
        if type(timeout) is not int:
            raise OperationalQualificationV2Error(
                "production V2 cannot instantiate a non-integer validator timeout"
            )
        request_object = {
            "schema_version": SCHEMA_VERSION,
            "profile": "proofgraph.operational-qualification-request/2",
            "attempt_id": nonce,
            "node_spec_digest": spec.digest,
            "command": list(command),
            "inputs": input_identity,
            "environment": dict(spec.environment),
            "reserved_executor_environment": {
                "PROOFGRAPH_RUN_NONCE": nonce
            },
            "timeout_seconds": timeout,
            "memory_bytes": limits["memory_bytes"],
            "process_limit": limits["process_limit"],
            "network_policy": spec.network_policy["mode"],
        }
        request_blob = _blob(canonical_json_bytes(request_object), evidence_blobs)
        request = ExecutionRequest(
            attempt_id=nonce,
            node_spec_digest=spec.digest,
            command=command,
            input_paths=staged,
            output_directory=output_root,
            working_directory=input_root,
            environment=spec.environment,
            timeout_seconds=timeout,
            memory_bytes=limits["memory_bytes"],
            process_limit=limits["process_limit"],
            network_policy=spec.network_policy["mode"],
        )
        result = _validate_result_shape(executor.execute(request), executor)
        if (
            result.exit_code != case.expected_exit_code
            or result.exit_status != case.expected_exit_status
            or result.timed_out is not case.expected_timed_out
        ):
            raise OperationalQualificationV2Error(
                f"operational case {case.case_id} process outcome differs"
            )
        outputs, output_tree_digest = _tree_manifest(output_root)
        _require_exact_output_paths(
            result,
            output_root=output_root,
            outputs=outputs,
        )
        output_manifest_blob = _blob(
            _output_manifest_bytes(outputs), evidence_blobs
        )
        result_payload: bytes | None = None
        semantic: bool | str | None = None
        rejection: bytes | None = None
        outcome = case.expected_semantic_outcome
        if outcome not in {OperationalSemanticOutcomeV2.PROCESS_REJECTED}:
            result_payload = _result_payload(spec, case, result, outputs)
            try:
                semantic = _review_operational_result_bytes_v2(
                    result_payload,
                    subject_digest=case.subject_digest,
                    workflow=workflow,
                    spec=spec,
                    run_nonce=nonce,
                    final_stage=final_stage,
                    audit_result=_uses_audit_result_envelope(
                        corpus, workflow, spec
                    ),
                )
            except VerificationExecutionV2Error as exc:
                if outcome is not OperationalSemanticOutcomeV2.DECODER_REJECTED:
                    raise OperationalQualificationV2Error(
                        f"operational case {case.case_id} failed its shared decoder"
                    ) from exc
                rejection = canonical_json_bytes(
                    {"error_type": type(exc).__name__, "message": str(exc)}
                )
            else:
                if outcome is OperationalSemanticOutcomeV2.DECODER_REJECTED:
                    raise OperationalQualificationV2Error(
                        f"malformed operational case {case.case_id} was accepted"
                    )
                observed = _semantic_bytes(semantic)
                expected_digest = case.expected_semantic_result_blob_digest
                if outcome is OperationalSemanticOutcomeV2.OPAQUE_SUCCESS:
                    if semantic is not None or expected_digest is not None:
                        raise OperationalQualificationV2Error(
                            "opaque operational success returned semantic data"
                        )
                elif expected_digest is None or sha256_digest(observed) != expected_digest:
                    raise OperationalQualificationV2Error(
                        f"operational case {case.case_id} semantic result differs"
                    )
        retained: set[str] = {request_blob}
        retained.add(_blob(nonce.encode("ascii"), evidence_blobs))
        retained.add(output_manifest_blob)
        stdout_digest = _blob(result.stdout, evidence_blobs)
        stderr_digest = _blob(result.stderr, evidence_blobs)
        retained.update((stdout_digest, stderr_digest))
        for output in outputs:
            retained.add(_blob(output["payload"], evidence_blobs))  # type: ignore[arg-type]
        result_digest = None
        if result_payload is not None:
            result_digest = _blob(result_payload, evidence_blobs)
            retained.add(result_digest)
        semantic_digest = None
        if semantic is not None:
            semantic_digest = _blob(_semantic_bytes(semantic), evidence_blobs)
            retained.add(semantic_digest)
        rejection_digest = None
        if rejection is not None:
            rejection_digest = _blob(rejection, evidence_blobs)
            retained.add(rejection_digest)
        return OperationalQualificationEvidenceV2(
            corpus_digest=corpus.corpus_digest,
            execution_transport=(
                OperationalExecutionTransportV2.NATIVE_LOCAL_EXECUTOR
            ),
            case_digest=case.case_digest,
            workflow_spec_digest=workflow.digest,
            command_spec_digest=spec.digest,
            executable_alias=spec.executable_alias,
            executable_digest=spec.executable_digest,
            command_digest=sha256_digest(canonical_json_bytes(list(command))),
            declared_environment_digest=sha256_digest(
                canonical_json_bytes(dict(spec.environment))
            ),
            effective_environment_digest=sha256_digest(
                canonical_json_bytes(
                    {**dict(spec.environment), "PROOFGRAPH_RUN_NONCE": nonce}
                )
            ),
            timeout_seconds=timeout,
            memory_bytes=limits["memory_bytes"],
            process_limit=limits["process_limit"],
            network_policy=spec.network_policy["mode"],
            result_channel=spec.result_channel,
            result_protocol=spec.result_protocol,
            request_blob_digest=request_blob,
            run_nonce_digest=sha256_digest(nonce.encode("ascii")),
            input_tree_digest=input_tree_digest,
            exit_code=result.exit_code,
            exit_status=result.exit_status,
            timed_out=result.timed_out,
            wall_time_seconds=float(result.wall_time_seconds),
            peak_memory_bytes=result.peak_memory_bytes,
            stdout_digest=sha256_digest(result.stdout),
            stderr_digest=sha256_digest(result.stderr),
            output_tree_digest=output_tree_digest,
            output_manifest_blob_digest=output_manifest_blob,
            result_payload_digest=result_digest,
            semantic_outcome=outcome,
            semantic_result_blob_digest=semantic_digest,
            decoder_rejection_blob_digest=rejection_digest,
            retained_blob_digests=tuple(sorted(retained)),
            passed=True,
        ).with_digest()
    finally:
        _safe_cleanup(job)


def _run_timeout_control(
    *,
    corpus: OperationalQualificationCorpusV2,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
    root: Path,
    evidence_blobs: dict[str, QualificationEvidenceBlobV2],
) -> OperationalQualificationTimeoutEvidenceV2:
    nonce = secrets.token_hex(32)
    if _NONCE.fullmatch(nonce) is None or nonce == "0" * 64:
        raise OperationalQualificationV2Error("timeout-control nonce is invalid")
    job = Path(tempfile.mkdtemp(prefix=".operational-timeout-v2-", dir=root))
    job.chmod(0o700)
    try:
        input_root = job / "input"
        output_root = job / "output"
        input_root.mkdir(mode=0o700)
        output_root.mkdir(mode=0o700)
        driver = input_root / "timeout_control.py"
        driver.write_bytes(_TIMEOUT_DRIVER)
        driver.chmod(0o400)
        input_root.chmod(0o500)
        command = tuple(
            "timeout_control.py" if item == "{timeout_driver}" else item
            for item in corpus.timeout_control_argv_template
        )
        request_object = {
            "schema_version": SCHEMA_VERSION,
            "profile": "proofgraph.operational-timeout-control/2",
            "attempt_id": nonce,
            "command": list(command),
            "driver_digest": sha256_digest(_TIMEOUT_DRIVER),
            "reserved_executor_environment": {"PROOFGRAPH_RUN_NONCE": nonce},
            "timeout_seconds": corpus.timeout_control_seconds,
            "memory_bytes": corpus.timeout_control_memory_bytes,
            "process_limit": 1,
            "network_policy": "disabled",
        }
        request_blob = _blob(canonical_json_bytes(request_object), evidence_blobs)
        result = _validate_result_shape(
            executor.execute(
                ExecutionRequest(
                    attempt_id=nonce,
                    node_spec_digest=corpus.corpus_digest,
                    command=command,
                    input_paths=(driver,),
                    output_directory=output_root,
                    working_directory=input_root,
                    environment={},
                    timeout_seconds=corpus.timeout_control_seconds,
                    memory_bytes=corpus.timeout_control_memory_bytes,
                    process_limit=1,
                    network_policy="disabled",
                )
            ),
            executor,
        )
        outputs, output_tree_digest = _tree_manifest(output_root)
        _require_exact_output_paths(
            result,
            output_root=output_root,
            outputs=outputs,
        )
        output_manifest_blob = _blob(
            _output_manifest_bytes(outputs), evidence_blobs
        )
        if (
            result.exit_code >= 0
            or result.exit_status != "timed_out"
            or result.timed_out is not True
            or result.stdout != b""
            or result.stderr != b""
            or outputs
        ):
            raise OperationalQualificationV2Error(
                "mandatory generic timeout control was not forcibly bounded"
            )
        retained = {
            request_blob,
            _blob(nonce.encode("ascii"), evidence_blobs),
            _blob(_TIMEOUT_DRIVER, evidence_blobs),
            _blob(result.stdout, evidence_blobs),
            _blob(result.stderr, evidence_blobs),
            output_manifest_blob,
        }
        return OperationalQualificationTimeoutEvidenceV2(
            corpus_digest=corpus.corpus_digest,
            execution_transport=(
                OperationalExecutionTransportV2.NATIVE_LOCAL_EXECUTOR
            ),
            executable_alias=corpus.timeout_control_executable_alias,
            executable_digest=corpus.timeout_control_executable_digest,
            command_digest=sha256_digest(canonical_json_bytes(list(command))),
            declared_environment_digest=sha256_digest(canonical_json_bytes({})),
            effective_environment_digest=sha256_digest(
                canonical_json_bytes({"PROOFGRAPH_RUN_NONCE": nonce})
            ),
            timeout_seconds=corpus.timeout_control_seconds,
            memory_bytes=corpus.timeout_control_memory_bytes,
            process_limit=1,
            network_policy="disabled",
            request_blob_digest=request_blob,
            run_nonce_digest=sha256_digest(nonce.encode("ascii")),
            exit_code=result.exit_code,
            exit_status=result.exit_status,
            timed_out=result.timed_out,
            wall_time_seconds=float(result.wall_time_seconds),
            stdout_digest=sha256_digest(result.stdout),
            stderr_digest=sha256_digest(result.stderr),
            output_tree_digest=output_tree_digest,
            output_manifest_blob_digest=output_manifest_blob,
            retained_blob_digests=tuple(sorted(retained)),
            passed=True,
        ).with_digest()
    finally:
        _safe_cleanup(job)


def _require_root(
    root: Path, executor: LocalExecutorV2 | LocalExecutorV2Arm64
) -> Path:
    if type(root) is not type(Path()):
        raise OperationalQualificationV2Error("qualification root must be an exact Path")
    selected = root.resolve(strict=True)
    metadata = selected.stat(follow_symlinks=False)
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or metadata.st_mode & 0o077
    ):
        raise OperationalQualificationV2Error(
            "qualification root must be private and current-user-owned"
        )
    if type(executor) in (
        NativeDarwinExecutorV2Arm64,
        NativeDarwinExecutorV2X86_64,
    ):
        _native_darwin_qualification_root_identity(selected, metadata)
    raw_roots = executor._execution_roots  # noqa: SLF001
    if type(executor) in (
        NativeDarwinExecutorV2Arm64,
        NativeDarwinExecutorV2X86_64,
    ):
        if any(type(item) is not type(Path()) for item in raw_roots):
            raise OperationalQualificationV2Error(
                "native Darwin executor roots have an inexact shape"
            )
        roots = tuple(raw_roots)
    else:
        roots = tuple(item.path for item in raw_roots)
    if not any(item == selected or item in selected.parents for item in roots):
        raise OperationalQualificationV2Error(
            "qualification root is outside the executor execution roots"
        )
    return selected


def _native_darwin_qualification_root_identity(
    root: Path,
    metadata: os.stat_result | None = None,
) -> tuple[int, ...]:
    """Require descriptor-bound, ACL-free custody for a Darwin run root."""

    try:
        named = root.stat(follow_symlinks=False) if metadata is None else metadata
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(root, flags)
    except OSError as exc:
        raise OperationalQualificationV2Error(
            "native Darwin qualification root cannot be opened for ACL custody"
        ) from exc
    try:
        try:
            require_no_extended_darwin_acl_v2(
                descriptor,
                label="native Darwin qualification root",
            )
            observed = os.fstat(descriptor)
        except OSError as exc:
            raise OperationalQualificationV2Error(
                "native Darwin qualification root has unsafe or unprovable "
                "extended-ACL custody"
            ) from exc
        identity = (
            observed.st_dev,
            observed.st_ino,
            observed.st_mode,
            observed.st_uid,
            observed.st_gid,
        )
        named_identity = (
            named.st_dev,
            named.st_ino,
            named.st_mode,
            named.st_uid,
            named.st_gid,
        )
        if not stat.S_ISDIR(observed.st_mode) or identity != named_identity:
            raise OperationalQualificationV2Error(
                "native Darwin qualification root changed during ACL custody check"
            )
        return identity
    finally:
        os.close(descriptor)


def run_operational_qualification_v2(
    *,
    corpus_bundle: OperationalQualificationCorpusBundleV2,
    profile: VerifierProfileV2,
    environment_manifest: VerificationEnvironmentManifestV2,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
    qualification_root: Path,
) -> OperationalQualificationBundleV2:
    """Run every operational case and one generic timeout control without authority."""

    corpus = review_operational_qualification_corpus_v2(corpus_bundle)
    selected_profile = _require_exact_record(profile, VerifierProfileV2, "verifier profile")
    selected_manifest = _require_exact_record(
        environment_manifest, VerificationEnvironmentManifestV2, "environment manifest"
    )
    try:
        if require_current_verification_environment_v2(selected_manifest) is not selected_manifest:
            raise OperationalQualificationV2Error("environment manifest was substituted")
    except Exception as exc:
        if isinstance(exc, OperationalQualificationV2Error):
            raise
        raise OperationalQualificationV2Error(
            "operational environment is unavailable or drifted"
        ) from exc
    selected_executor = _require_exact_executor(executor)
    root = _require_root(qualification_root, selected_executor)
    if (
        selected_profile.validator_registry_digest != corpus.validator_registry.digest
        or selected_profile.verification_policy_digest != corpus.acceptance_policy.digest
        or selected_manifest.executor_configuration_digest
        != selected_executor.configuration_digest
        or selected_profile.executor_implementation_digest
        != type(selected_executor).implementation_digest()
    ):
        raise OperationalQualificationV2Error(
            "operational corpus/profile/environment/executor identities differ"
        )
    validator_checker_digests = {
        item.executable_digest for item in corpus.command_specs
    }
    reproduction_only_checker_digests = set(
        corpus.reproduction_only_checker_bindings.values()
    )
    if (
        validator_checker_digests & reproduction_only_checker_digests
        or tuple(
            sorted(
                {
                    *validator_checker_digests,
                    *reproduction_only_checker_digests,
                }
            )
        )
        != selected_profile.checker_identity_digests
    ):
        raise OperationalQualificationV2Error(
            "operational validator and reproduction-only checker partition does not "
            "cover the exact profile checker identity set"
        )
    for spec in corpus.command_specs:
        try:
            binding = selected_executor.executable_binding(spec.executable_alias)
        except (AttributeError, IsolationError, TypeError, ValueError) as exc:
            raise OperationalQualificationV2Error(
                "operational checker alias cannot be resolved exactly"
            ) from exc
        if type(binding) is not ExecutableBindingV2 or binding.digest != spec.executable_digest:
            raise OperationalQualificationV2Error(
                "operational checker binding differs from its command spec"
            )
    for alias, digest in corpus.reproduction_only_checker_bindings.items():
        try:
            binding = selected_executor.executable_binding(alias)
        except (AttributeError, IsolationError, TypeError, ValueError) as exc:
            raise OperationalQualificationV2Error(
                "reproduction-only checker alias cannot be resolved exactly"
            ) from exc
        if type(binding) is not ExecutableBindingV2 or binding.digest != digest:
            raise OperationalQualificationV2Error(
                "reproduction-only checker binding differs from its corpus"
            )
    timeout_binding = selected_executor.executable_binding(
        corpus.timeout_control_executable_alias
    )
    if (
        type(timeout_binding) is not ExecutableBindingV2
        or timeout_binding.digest != corpus.timeout_control_executable_digest
    ):
        raise OperationalQualificationV2Error(
            "timeout-control executable binding differs from its corpus"
        )
    report_before = type(selected_executor).capability_report()
    if not getattr(report_before, "enforceable", False):
        raise OperationalQualificationV2Error(
            "operational executor capability report is not enforceable"
        )
    capability_digest = local_executor_v2_capability_report_digest(
        selected_executor, report_before
    )
    corpus_blobs = {item.payload_digest: item for item in corpus_bundle.blobs}
    evidence_blobs: dict[str, QualificationEvidenceBlobV2] = dict(corpus_blobs)
    workflows = {item.digest: item for item in corpus.workflow_specs}
    commands = {item.digest: item for item in corpus.command_specs}
    evidence: list[OperationalQualificationEvidenceV2] = []
    for case in corpus.cases:
        workflow = workflows[case.workflow_spec_digest]
        spec = commands[case.command_spec_digest]
        evidence.append(
            _run_case(
                corpus=corpus,
                case=case,
                workflow=workflow,
                spec=spec,
                final_stage=(workflow.command_spec_digests[-1] == spec.digest),
                executor=selected_executor,
                root=root,
                corpus_blobs=corpus_blobs,
                evidence_blobs=evidence_blobs,
            )
        )
    timeout_evidence = _run_timeout_control(
        corpus=corpus,
        executor=selected_executor,
        root=root,
        evidence_blobs=evidence_blobs,
    )
    report_after = type(selected_executor).capability_report()
    if (
        report_after != report_before
        or local_executor_v2_capability_report_digest(selected_executor, report_after)
        != capability_digest
        or require_current_verification_environment_v2(selected_manifest)
        is not selected_manifest
    ):
        raise OperationalQualificationV2Error(
            "operational deployment identity changed across the corpus"
        )
    case_evidence = tuple(evidence)
    case_digests = tuple(sorted(item.evidence_digest for item in case_evidence))
    report = OperationalQualificationReportV2(
        execution_transport=OperationalExecutionTransportV2.NATIVE_LOCAL_EXECUTOR,
        profile_digest=selected_profile.profile_digest,
        environment_manifest_digest=selected_manifest.environment_manifest_digest,
        deployment_configuration_digest=selected_executor.configuration_digest,
        capability_report_digest=capability_digest,
        validator_registry_digest=corpus.validator_registry.digest,
        acceptance_policy_digest=corpus.acceptance_policy.digest,
        corpus_digest=corpus.corpus_digest,
        workflow_spec_digests=tuple(item.digest for item in corpus.workflow_specs),
        command_spec_digests=tuple(item.digest for item in corpus.command_specs),
        operational_validator_checker_identity_digests=tuple(
            sorted(validator_checker_digests)
        ),
        reproduction_only_checker_identity_digests=tuple(
            sorted(reproduction_only_checker_digests)
        ),
        checker_identity_digests=selected_profile.checker_identity_digests,
        transport_identity_blob_digests=(),
        case_evidence_digests=case_digests,
        timeout_evidence_digest=timeout_evidence.evidence_digest,
        evidence_digests=tuple(sorted({*case_digests, timeout_evidence.evidence_digest})),
    ).with_digest()
    required = {
        *(item.payload_digest for item in corpus_bundle.blobs),
        *(digest for item in case_evidence for digest in item.retained_blob_digests),
        *timeout_evidence.retained_blob_digests,
    }
    bundle = OperationalQualificationBundleV2(
        report=report,
        corpus=corpus,
        case_evidence=case_evidence,
        timeout_evidence=timeout_evidence,
        blobs=tuple(evidence_blobs[digest] for digest in sorted(required)),
    )
    review_operational_qualification_bundle_v2(bundle)
    return _register_operational_bundle_v2(bundle)


def run_native_darwin_operational_qualification_v2(
    *,
    corpus_bundle: OperationalQualificationCorpusBundleV2,
    profile: VerifierProfileV2,
    environment_manifest: NativeDarwinVerificationEnvironmentManifestV2,
    executor: NativeDarwinExecutorV2Arm64 | NativeDarwinExecutorV2X86_64,
    qualification_root: Path,
) -> OperationalQualificationBundleV2:
    """Run the shared semantic corpus through the exact native Darwin boundary."""

    corpus = review_operational_qualification_corpus_v2(corpus_bundle)
    selected_profile = _require_exact_record(
        profile, VerifierProfileV2, "verifier profile"
    )
    selected_manifest = _require_exact_record(
        environment_manifest,
        NativeDarwinVerificationEnvironmentManifestV2,
        "native Darwin environment manifest",
    )
    try:
        if (
            require_current_native_darwin_verification_environment_v2(
                selected_manifest
            )
            is not selected_manifest
        ):
            raise OperationalQualificationV2Error(
                "native Darwin environment manifest was substituted"
            )
    except Exception as exc:
        if isinstance(exc, OperationalQualificationV2Error):
            raise
        raise OperationalQualificationV2Error(
            "native Darwin operational environment is unavailable or drifted"
        ) from exc
    if type(executor) not in (
        NativeDarwinExecutorV2Arm64,
        NativeDarwinExecutorV2X86_64,
    ):
        raise OperationalQualificationV2Error(
            "native Darwin operational qualification requires one exact executor"
        )
    selected_executor = executor
    root = _require_root(qualification_root, selected_executor)  # type: ignore[arg-type]
    root_identity = _native_darwin_qualification_root_identity(root)
    if (
        selected_profile.validator_registry_digest != corpus.validator_registry.digest
        or selected_profile.verification_policy_digest != corpus.acceptance_policy.digest
        or selected_manifest.executor_configuration_digest
        != selected_executor.configuration_digest
        or selected_profile.executor_implementation_digest
        != type(selected_executor).implementation_digest()
    ):
        raise OperationalQualificationV2Error(
            "native Darwin corpus/profile/environment/executor identities differ"
        )
    validator_checker_digests = {
        item.executable_digest for item in corpus.command_specs
    }
    reproduction_only_checker_digests = set(
        corpus.reproduction_only_checker_bindings.values()
    )
    if (
        validator_checker_digests & reproduction_only_checker_digests
        or tuple(
            sorted(
                {
                    *validator_checker_digests,
                    *reproduction_only_checker_digests,
                }
            )
        )
        != selected_profile.checker_identity_digests
    ):
        raise OperationalQualificationV2Error(
            "native Darwin checker partition differs from the exact profile"
        )
    for spec in corpus.command_specs:
        try:
            binding = selected_executor.executable_binding(spec.executable_alias)
        except (AttributeError, IsolationError, TypeError, ValueError) as exc:
            raise OperationalQualificationV2Error(
                "native Darwin checker alias cannot be resolved exactly"
            ) from exc
        if (
            type(binding) is not NativeDarwinExecutableBindingV2
            or binding.digest != spec.executable_digest
        ):
            raise OperationalQualificationV2Error(
                "native Darwin checker binding differs from its command spec"
            )
    for alias, digest in corpus.reproduction_only_checker_bindings.items():
        binding = selected_executor.executable_binding(alias)
        if (
            type(binding) is not NativeDarwinExecutableBindingV2
            or binding.digest != digest
        ):
            raise OperationalQualificationV2Error(
                "native Darwin reproduction binding differs from its corpus"
            )
    timeout_binding = selected_executor.executable_binding(
        corpus.timeout_control_executable_alias
    )
    if (
        type(timeout_binding) is not NativeDarwinExecutableBindingV2
        or timeout_binding.digest != corpus.timeout_control_executable_digest
    ):
        raise OperationalQualificationV2Error(
            "native Darwin timeout binding differs from its corpus"
        )
    report_before = selected_executor.capability_report()
    capability_digest = native_darwin_executor_v2_capability_report_digest(
        selected_executor, report_before
    )
    corpus_blobs = {item.payload_digest: item for item in corpus_bundle.blobs}
    evidence_blobs: dict[str, QualificationEvidenceBlobV2] = dict(corpus_blobs)
    workflows = {item.digest: item for item in corpus.workflow_specs}
    commands = {item.digest: item for item in corpus.command_specs}
    evidence: list[OperationalQualificationEvidenceV2] = []
    for case in corpus.cases:
        workflow = workflows[case.workflow_spec_digest]
        spec = commands[case.command_spec_digest]
        evidence.append(
            _run_case(
                corpus=corpus,
                case=case,
                workflow=workflow,
                spec=spec,
                final_stage=(workflow.command_spec_digests[-1] == spec.digest),
                executor=selected_executor,  # type: ignore[arg-type]
                root=root,
                corpus_blobs=corpus_blobs,
                evidence_blobs=evidence_blobs,
            )
        )
    timeout_evidence = _run_timeout_control(
        corpus=corpus,
        executor=selected_executor,  # type: ignore[arg-type]
        root=root,
        evidence_blobs=evidence_blobs,
    )
    report_after = selected_executor.capability_report()
    if (
        report_before.probe_run_nonce == report_after.probe_run_nonce
        or report_before.stable_identity_object()
        != report_after.stable_identity_object()
        or native_darwin_executor_v2_capability_report_digest(
            selected_executor, report_after
        )
        != capability_digest
        or require_current_native_darwin_verification_environment_v2(
            selected_manifest
        )
        is not selected_manifest
    ):
        raise OperationalQualificationV2Error(
            "native Darwin operational deployment changed across the corpus"
        )
    case_evidence = tuple(evidence)
    case_digests = tuple(sorted(item.evidence_digest for item in case_evidence))
    report = OperationalQualificationReportV2(
        execution_transport=OperationalExecutionTransportV2.NATIVE_LOCAL_EXECUTOR,
        profile_digest=selected_profile.profile_digest,
        environment_manifest_digest=selected_manifest.environment_manifest_digest,
        deployment_configuration_digest=selected_executor.configuration_digest,
        capability_report_digest=capability_digest,
        validator_registry_digest=corpus.validator_registry.digest,
        acceptance_policy_digest=corpus.acceptance_policy.digest,
        corpus_digest=corpus.corpus_digest,
        workflow_spec_digests=tuple(item.digest for item in corpus.workflow_specs),
        command_spec_digests=tuple(item.digest for item in corpus.command_specs),
        operational_validator_checker_identity_digests=tuple(
            sorted(validator_checker_digests)
        ),
        reproduction_only_checker_identity_digests=tuple(
            sorted(reproduction_only_checker_digests)
        ),
        checker_identity_digests=selected_profile.checker_identity_digests,
        transport_identity_blob_digests=(),
        case_evidence_digests=case_digests,
        timeout_evidence_digest=timeout_evidence.evidence_digest,
        evidence_digests=tuple(
            sorted({*case_digests, timeout_evidence.evidence_digest})
        ),
    ).with_digest()
    required = {
        *(item.payload_digest for item in corpus_bundle.blobs),
        *(digest for item in case_evidence for digest in item.retained_blob_digests),
        *timeout_evidence.retained_blob_digests,
    }
    bundle = OperationalQualificationBundleV2(
        report=report,
        corpus=corpus,
        case_evidence=case_evidence,
        timeout_evidence=timeout_evidence,
        blobs=tuple(evidence_blobs[digest] for digest in sorted(required)),
    )
    review_operational_qualification_bundle_v2(bundle)
    if _native_darwin_qualification_root_identity(root) != root_identity:
        raise OperationalQualificationV2Error(
            "native Darwin qualification-root identity changed across the corpus"
        )
    return _register_operational_bundle_v2(bundle)


def _require_exact_mac_operational_adapter(
    adapter: object,
) -> MacOSLinuxVerifierVMHostAdapter:
    if (
        type(adapter) is not MacOSLinuxVerifierVMHostAdapter
        or MacOSLinuxVerifierVMHostAdapter.run_envelope
        is not _EXACT_MAC_HOST_RUN_ENVELOPE
        or MacOSLinuxVerifierVMHostAdapter._run_payload
        is not _EXACT_MAC_HOST_RUN_PAYLOAD
        or "run_envelope" in vars(adapter)
        or "_run_payload" in vars(adapter)
    ):
        raise OperationalQualificationV2Error(
            "Mac operational qualification requires the exact live VM host adapter"
        )
    return adapter


def _vm_validator_commands(
    *,
    corpus: OperationalQualificationCorpusV2,
    bootstrap: LinuxVerifierVMGuestBootstrap,
) -> Mapping[str, LinuxVerifierVMCommandSpec]:
    linked = {
        item.validator_command_spec_digest: item
        for item in bootstrap.command_registry.commands
        if item.validator_command_spec_digest is not None
    }
    if len(linked) != sum(
        item.validator_command_spec_digest is not None
        for item in bootstrap.command_registry.commands
    ) or set(linked) != {item.digest for item in corpus.command_specs}:
        raise OperationalQualificationV2Error(
            "VM registry does not uniquely link every operational validator contract"
        )
    bindings = {item.alias: item.digest for item in bootstrap.executable_bindings}
    for spec in corpus.command_specs:
        selected = linked[spec.digest]
        if (
            selected.stage
            not in {VerifierVMRunStage.VALIDATION, VerifierVMRunStage.AUDIT}
            or selected.command != _command(spec)
            or dict(selected.declared_environment) != dict(spec.environment)
            or bindings.get(spec.executable_alias) != spec.executable_digest
        ):
            raise OperationalQualificationV2Error(
                "VM operational command differs from its exact validator contract"
            )
    return linked  # type: ignore[return-value]


def _vm_timeout_command(
    *,
    corpus: OperationalQualificationCorpusV2,
    bootstrap: LinuxVerifierVMGuestBootstrap,
) -> LinuxVerifierVMCommandSpec:
    concrete = tuple(
        "timeout_control.py" if item == "{timeout_driver}" else item
        for item in corpus.timeout_control_argv_template
    )
    matches = tuple(
        item
        for item in bootstrap.command_registry.commands
        if item.stage is VerifierVMRunStage.QUALIFICATION_PROBE
        and item.validator_command_spec_digest is None
        and item.command == concrete
        and dict(item.declared_environment) == {}
    )
    bindings = {item.alias: item.digest for item in bootstrap.executable_bindings}
    if (
        len(matches) != 1
        or bindings.get(corpus.timeout_control_executable_alias)
        != corpus.timeout_control_executable_digest
    ):
        raise OperationalQualificationV2Error(
            "VM registry omits the exact operational timeout control"
        )
    return matches[0]


def _vm_inputs_for_case(
    case: OperationalQualificationCaseV2,
    blobs: Mapping[str, QualificationEvidenceBlobV2],
) -> tuple[LinuxVerifierVMInputFile, ...]:
    return tuple(
        sorted(
            (
                LinuxVerifierVMInputFile.from_payload(
                    item.relative_path,
                    blobs[item.payload_digest].payload,
                )
                for item in case.inputs
            ),
            key=lambda item: item.relative_path,
        )
    )


def _normalized_vm_outputs(
    response: LinuxVerifierVMGuestResponse,
) -> tuple[tuple[dict[str, object], ...], str]:
    records: list[dict[str, object]] = []
    for item in response.outputs:
        if item.executable:
            raise OperationalQualificationV2Error(
                "operational checker returned an executable output"
            )
        records.append(
            {
                "relative_path": item.relative_path,
                "payload_digest": item.payload_digest,
                "size_bytes": item.size_bytes,
                "payload": item.payload,
            }
        )
    records.sort(key=lambda item: item["relative_path"])
    manifest = _output_manifest_bytes(tuple(records))
    return tuple(records), sha256_digest(manifest)


def _decode_operational_semantics(
    *,
    case: OperationalQualificationCaseV2,
    workflow: ValidatorWorkflowSpec,
    spec: ValidatorCommandSpec,
    nonce: str,
    result_payload: bytes,
    audit_result: bool,
) -> tuple[bool | str | None, bytes | None]:
    try:
        semantic = _review_operational_result_bytes_v2(
            result_payload,
            subject_digest=case.subject_digest,
            workflow=workflow,
            spec=spec,
            run_nonce=nonce,
            final_stage=(workflow.command_spec_digests[-1] == spec.digest),
            audit_result=audit_result,
        )
    except VerificationExecutionV2Error as exc:
        if (
            case.expected_semantic_outcome
            is not OperationalSemanticOutcomeV2.DECODER_REJECTED
        ):
            raise OperationalQualificationV2Error(
                f"operational case {case.case_id} failed its shared decoder"
            ) from exc
        return None, canonical_json_bytes(
            {"error_type": type(exc).__name__, "message": str(exc)}
        )
    if (
        case.expected_semantic_outcome
        is OperationalSemanticOutcomeV2.DECODER_REJECTED
    ):
        raise OperationalQualificationV2Error(
            f"malformed operational case {case.case_id} was accepted"
        )
    expected = {
        OperationalSemanticOutcomeV2.ACCEPTED_TRUE: True,
        OperationalSemanticOutcomeV2.REJECTED_FALSE: False,
        OperationalSemanticOutcomeV2.OPAQUE_SUCCESS: None,
    }.get(case.expected_semantic_outcome, semantic)
    if semantic != expected:
        raise OperationalQualificationV2Error(
            f"operational case {case.case_id} semantic result differs"
        )
    if semantic is None:
        if case.expected_semantic_result_blob_digest is not None:
            raise OperationalQualificationV2Error(
                "opaque operational success unexpectedly requires semantic bytes"
            )
    elif (
        case.expected_semantic_result_blob_digest is None
        or sha256_digest(_semantic_bytes(semantic))
        != case.expected_semantic_result_blob_digest
    ):
        raise OperationalQualificationV2Error(
            f"operational case {case.case_id} semantic result differs"
        )
    return semantic, None


def _run_vm_operational_case(
    *,
    corpus: OperationalQualificationCorpusV2,
    case: OperationalQualificationCaseV2,
    workflow: ValidatorWorkflowSpec,
    spec: ValidatorCommandSpec,
    vm_command: LinuxVerifierVMCommandSpec,
    image: LinuxVerifierVMImageManifest,
    adapter: MacOSLinuxVerifierVMHostAdapter,
    bootstrap: LinuxVerifierVMGuestBootstrap,
    corpus_blobs: Mapping[str, QualificationEvidenceBlobV2],
    evidence_blobs: dict[str, QualificationEvidenceBlobV2],
) -> tuple[OperationalQualificationEvidenceV2, LinuxVerifierVMGuestResponse]:
    nonce = secrets.token_hex(32)
    if _NONCE.fullmatch(nonce) is None or nonce == "0" * 64:
        raise OperationalQualificationV2Error("operational VM nonce is invalid")
    limits = spec.resource_limits
    timeout = limits["timeout_seconds"]
    memory = limits["memory_bytes"]
    process_limit = limits["process_limit"]
    policy = LocalExecutorV2Policy(**dict(bootstrap.executor_policy))
    if (
        type(timeout) is not int
        or type(memory) is not int
        or memory % (1024 * 1024)
        or process_limit != 1
        or spec.network_policy.get("mode") != "disabled"
        or not 1 <= timeout <= policy.max_timeout_seconds
        or not policy.min_memory_bytes <= memory <= policy.max_memory_bytes
        or memory > image.memory_bytes - MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES
    ):
        raise OperationalQualificationV2Error(
            "operational validator limits are unsupported by the exact VM deployment"
        )
    inputs = _vm_inputs_for_case(case, corpus_blobs)
    request = LinuxVerifierVMRunRequest.bind(
        image,
        nonce=nonce,
        subject_digest=case.subject_digest,
        stage=vm_command.stage,
        command_spec_digest=vm_command.command_spec_digest,
        input_tree_digest=linux_verifier_vm_input_tree_digest(inputs),
        input_blob_digests=linux_verifier_vm_input_blob_digests(inputs),
        timeout_seconds=timeout,
        memory_bytes=memory,
        process_limit=1,
        max_stdout_bytes=policy.max_stdout_bytes,
        max_stderr_bytes=policy.max_stderr_bytes,
        max_output_file_bytes=policy.max_output_file_bytes,
        max_aggregate_output_bytes=policy.max_aggregate_output_bytes,
        max_output_files=policy.max_output_entries,
    )
    envelope = LinuxVerifierVMRequestEnvelope.bind(image, request, inputs)
    envelope_bytes = envelope.to_bytes()
    try:
        response_bytes = adapter.run_envelope(envelope)
        response = LinuxVerifierVMGuestResponse.from_bytes(response_bytes)
        response.require_for(envelope)
    except Exception as exc:
        raise OperationalQualificationV2Error(
            f"operational VM case {case.case_id} returned a malformed response"
        ) from exc
    if (
        response.exit_code != case.expected_exit_code
        or response.exit_status.value != case.expected_exit_status
        or response.timed_out is not case.expected_timed_out
        or response.isolation_backend
        != bootstrap.environment_manifest.isolation_backend
    ):
        raise OperationalQualificationV2Error(
            f"operational VM case {case.case_id} process outcome differs"
        )
    outputs, output_tree_digest = _normalized_vm_outputs(response)
    output_manifest_blob = _blob(_output_manifest_bytes(outputs), evidence_blobs)
    result_payload: bytes | None = None
    semantic: bool | str | None = None
    rejection: bytes | None = None
    if case.expected_semantic_outcome is not OperationalSemanticOutcomeV2.PROCESS_REJECTED:
        if spec.result_channel is ValidatorResultChannel.STDOUT:
            if outputs:
                raise OperationalQualificationV2Error(
                    "stdout VM result retained unexpected outputs"
                )
            result_payload = response.stdout
        elif spec.result_channel is ValidatorResultChannel.STDERR:
            if outputs:
                raise OperationalQualificationV2Error(
                    "stderr VM result retained unexpected outputs"
                )
            result_payload = response.stderr
        else:
            matches = tuple(
                item
                for item in outputs
                if item["relative_path"] == case.result_relative_path
            )
            if len(outputs) != 1 or len(matches) != 1:
                raise OperationalQualificationV2Error(
                    "output VM result did not retain its exact selected file"
                )
            result_payload = matches[0]["payload"]  # type: ignore[assignment]
        semantic, rejection = _decode_operational_semantics(
            case=case,
            workflow=workflow,
            spec=spec,
            nonce=nonce,
            result_payload=result_payload,
            audit_result=_uses_audit_result_envelope(
                corpus, workflow, spec
            ),
        )
    request_blob = _blob(envelope_bytes, evidence_blobs)
    response_blob = _blob(response_bytes, evidence_blobs)
    nonce_blob = _blob(nonce.encode("ascii"), evidence_blobs)
    stdout_digest = _blob(response.stdout, evidence_blobs)
    stderr_digest = _blob(response.stderr, evidence_blobs)
    retained = {
        request_blob,
        response_blob,
        nonce_blob,
        stdout_digest,
        stderr_digest,
        output_manifest_blob,
    }
    for output in outputs:
        retained.add(_blob(output["payload"], evidence_blobs))  # type: ignore[arg-type]
    result_digest = None
    if result_payload is not None:
        result_digest = _blob(result_payload, evidence_blobs)
        retained.add(result_digest)
    semantic_digest = None
    if semantic is not None:
        semantic_digest = _blob(_semantic_bytes(semantic), evidence_blobs)
        retained.add(semantic_digest)
    rejection_digest = None
    if rejection is not None:
        rejection_digest = _blob(rejection, evidence_blobs)
        retained.add(rejection_digest)
    return (
        OperationalQualificationEvidenceV2(
            corpus_digest=corpus.corpus_digest,
            execution_transport=OperationalExecutionTransportV2.MAC_HOSTED_LINUX_VM,
            case_digest=case.case_digest,
            workflow_spec_digest=workflow.digest,
            command_spec_digest=spec.digest,
            executable_alias=spec.executable_alias,
            executable_digest=spec.executable_digest,
            command_digest=sha256_digest(canonical_json_bytes(list(_command(spec)))),
            declared_environment_digest=sha256_digest(
                canonical_json_bytes(dict(spec.environment))
            ),
            effective_environment_digest=sha256_digest(
                canonical_json_bytes(
                    {**dict(spec.environment), "PROOFGRAPH_RUN_NONCE": nonce}
                )
            ),
            timeout_seconds=timeout,
            memory_bytes=memory,
            process_limit=1,
            network_policy="disabled",
            result_channel=spec.result_channel,
            result_protocol=spec.result_protocol,
            request_blob_digest=request_blob,
            transport_response_blob_digest=response_blob,
            run_nonce_digest=sha256_digest(nonce.encode("ascii")),
            input_tree_digest=_operational_input_tree_digest(case),
            exit_code=case.expected_exit_code,
            exit_status=case.expected_exit_status,
            timed_out=case.expected_timed_out,
            wall_time_seconds=float(response.wall_time_seconds),
            peak_memory_bytes=response.peak_memory_bytes,
            stdout_digest=stdout_digest,
            stderr_digest=stderr_digest,
            output_tree_digest=output_tree_digest,
            output_manifest_blob_digest=output_manifest_blob,
            result_payload_digest=result_digest,
            semantic_outcome=case.expected_semantic_outcome,
            semantic_result_blob_digest=semantic_digest,
            decoder_rejection_blob_digest=rejection_digest,
            retained_blob_digests=tuple(sorted(retained)),
            passed=True,
        ).with_digest(),
        response,
    )


def _run_vm_timeout_control(
    *,
    corpus: OperationalQualificationCorpusV2,
    vm_command: LinuxVerifierVMCommandSpec,
    image: LinuxVerifierVMImageManifest,
    adapter: MacOSLinuxVerifierVMHostAdapter,
    bootstrap: LinuxVerifierVMGuestBootstrap,
    evidence_blobs: dict[str, QualificationEvidenceBlobV2],
) -> tuple[OperationalQualificationTimeoutEvidenceV2, LinuxVerifierVMGuestResponse]:
    nonce = secrets.token_hex(32)
    if _NONCE.fullmatch(nonce) is None or nonce == "0" * 64:
        raise OperationalQualificationV2Error("operational timeout VM nonce is invalid")
    policy = LocalExecutorV2Policy(**dict(bootstrap.executor_policy))
    memory = corpus.timeout_control_memory_bytes
    timeout = corpus.timeout_control_seconds
    if (
        memory % (1024 * 1024)
        or not policy.min_memory_bytes <= memory <= policy.max_memory_bytes
        or not 1 <= timeout <= policy.max_timeout_seconds
        or memory > image.memory_bytes - MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES
    ):
        raise OperationalQualificationV2Error(
            "operational VM timeout control exceeds the exact guest policy"
        )
    inputs = (LinuxVerifierVMInputFile.from_payload("timeout_control.py", _TIMEOUT_DRIVER),)
    request = LinuxVerifierVMRunRequest.bind(
        image,
        nonce=nonce,
        subject_digest=corpus.corpus_digest,
        stage=VerifierVMRunStage.QUALIFICATION_PROBE,
        command_spec_digest=vm_command.command_spec_digest,
        input_tree_digest=linux_verifier_vm_input_tree_digest(inputs),
        input_blob_digests=linux_verifier_vm_input_blob_digests(inputs),
        timeout_seconds=timeout,
        memory_bytes=memory,
        process_limit=1,
        max_stdout_bytes=policy.max_stdout_bytes,
        max_stderr_bytes=policy.max_stderr_bytes,
        max_output_file_bytes=policy.max_output_file_bytes,
        max_aggregate_output_bytes=policy.max_aggregate_output_bytes,
        max_output_files=policy.max_output_entries,
    )
    envelope = LinuxVerifierVMRequestEnvelope.bind(image, request, inputs)
    envelope_bytes = envelope.to_bytes()
    try:
        response_bytes = adapter.run_envelope(envelope)
        response = LinuxVerifierVMGuestResponse.from_bytes(response_bytes)
        response.require_for(envelope)
    except Exception as exc:
        raise OperationalQualificationV2Error(
            "operational VM timeout control returned a malformed response"
        ) from exc
    if (
        response.exit_code is None
        or response.exit_code >= 0
        or response.exit_status is not VerifierVMExitStatus.TIMED_OUT
        or response.timed_out is not True
        or response.stdout != b""
        or response.stderr != b""
        or response.outputs
    ):
        raise OperationalQualificationV2Error(
            "mandatory VM timeout control was not forcibly bounded"
        )
    output_manifest = canonical_json_bytes([])
    request_blob = _blob(envelope_bytes, evidence_blobs)
    response_blob = _blob(response_bytes, evidence_blobs)
    retained = {
        request_blob,
        response_blob,
        _blob(nonce.encode("ascii"), evidence_blobs),
        _blob(_TIMEOUT_DRIVER, evidence_blobs),
        _blob(response.stdout, evidence_blobs),
        _blob(response.stderr, evidence_blobs),
        _blob(output_manifest, evidence_blobs),
    }
    return (
        OperationalQualificationTimeoutEvidenceV2(
            corpus_digest=corpus.corpus_digest,
            execution_transport=OperationalExecutionTransportV2.MAC_HOSTED_LINUX_VM,
            executable_alias=corpus.timeout_control_executable_alias,
            executable_digest=corpus.timeout_control_executable_digest,
            command_digest=sha256_digest(
                canonical_json_bytes(list(vm_command.command))
            ),
            declared_environment_digest=sha256_digest(canonical_json_bytes({})),
            effective_environment_digest=sha256_digest(
                canonical_json_bytes({"PROOFGRAPH_RUN_NONCE": nonce})
            ),
            timeout_seconds=timeout,
            memory_bytes=memory,
            process_limit=1,
            network_policy="disabled",
            request_blob_digest=request_blob,
            transport_response_blob_digest=response_blob,
            run_nonce_digest=sha256_digest(nonce.encode("ascii")),
            exit_code=response.exit_code,
            exit_status=response.exit_status.value,
            timed_out=True,
            wall_time_seconds=float(response.wall_time_seconds),
            stdout_digest=response.stdout_digest,
            stderr_digest=response.stderr_digest,
            output_tree_digest=sha256_digest(output_manifest),
            output_manifest_blob_digest=sha256_digest(output_manifest),
            retained_blob_digests=tuple(sorted(retained)),
            passed=True,
        ).with_digest(),
        response,
    )


def run_mac_hosted_linux_vm_operational_qualification_v2(
    *,
    corpus_bundle: OperationalQualificationCorpusBundleV2,
    profile: VerifierProfileV2,
    host_adapter: MacOSLinuxVerifierVMHostAdapter,
    guest_bootstrap: LinuxVerifierVMGuestBootstrap,
) -> OperationalQualificationBundleV2:
    """Execute the exact semantic corpus through fresh Mac-hosted Linux VMs."""

    adapter = _require_exact_mac_operational_adapter(host_adapter)
    corpus = review_operational_qualification_corpus_v2(corpus_bundle)
    if type(profile) is not VerifierProfileV2:
        raise OperationalQualificationV2Error("operational VM profile is inexact")
    profile.require_valid_digest()
    if type(guest_bootstrap) is not LinuxVerifierVMGuestBootstrap:
        raise OperationalQualificationV2Error("operational VM bootstrap is inexact")
    guest_bootstrap.require_valid_digest()
    try:
        image, host_configuration = _require_topology(adapter, guest_bootstrap)
    except Exception as exc:
        raise OperationalQualificationV2Error(
            "operational Mac/VM topology is unavailable or drifted"
        ) from exc
    operational = tuple(sorted({item.executable_digest for item in corpus.command_specs}))
    reproduction_only = tuple(
        sorted(set(corpus.reproduction_only_checker_bindings.values()))
    )
    if (
        corpus.validator_registry.digest != profile.validator_registry_digest
        or corpus.acceptance_policy.digest != profile.verification_policy_digest
        or profile.operating_system.value != "darwin"
        or profile.isolation_backend != MAC_HOSTED_LINUX_VERIFIER_ISOLATION_BACKEND
    ):
        raise OperationalQualificationV2Error(
            "operational corpus differs from the exact Mac verifier profile"
        )
    if (
        tuple(sorted({*operational, *reproduction_only}))
        != profile.checker_identity_digests
        or set(operational).intersection(reproduction_only)
        or profile.executor_implementation_digest
        != image.executor_implementation_digest
        or profile.toolchain_manifest_digest != image.toolchain_manifest_digest
    ):
        raise OperationalQualificationV2Error(
            "operational checker partition differs from the Mac verifier profile"
        )
    commands = _vm_validator_commands(corpus=corpus, bootstrap=guest_bootstrap)
    timeout_command = _vm_timeout_command(corpus=corpus, bootstrap=guest_bootstrap)
    corpus_blobs = {item.payload_digest: item for item in corpus_bundle.blobs}
    evidence_blobs: dict[str, QualificationEvidenceBlobV2] = dict(corpus_blobs)
    transport_identity_blobs = tuple(
        sorted(
            {
                _blob(host_configuration, evidence_blobs),
                _blob(image.to_bytes(), evidence_blobs),
                _blob(guest_bootstrap.to_bytes(), evidence_blobs),
            }
        )
    )
    workflows = {item.digest: item for item in corpus.workflow_specs}
    specs = {item.digest: item for item in corpus.command_specs}
    cases: list[OperationalQualificationEvidenceV2] = []
    responses: list[LinuxVerifierVMGuestResponse] = []
    used_nonces: set[str] = set()
    used_boot_ids: set[str] = set()
    for case in corpus.cases:
        workflow = workflows[case.workflow_spec_digest]
        spec = specs[case.command_spec_digest]
        evidence, response = _run_vm_operational_case(
            corpus=corpus,
            case=case,
            workflow=workflow,
            spec=spec,
            vm_command=commands[spec.digest],
            image=image,
            adapter=adapter,
            bootstrap=guest_bootstrap,
            corpus_blobs=corpus_blobs,
            evidence_blobs=evidence_blobs,
        )
        if response.nonce in used_nonces or response.boot_evidence.boot_id in used_boot_ids:
            raise OperationalQualificationV2Error(
                "operational VM corpus reused a nonce or guest boot identity"
            )
        used_nonces.add(response.nonce)
        used_boot_ids.add(response.boot_evidence.boot_id)
        cases.append(evidence)
        responses.append(response)
        current_image, current_host = _require_topology(adapter, guest_bootstrap)
        if current_image is not image or current_host != host_configuration:
            raise OperationalQualificationV2Error(
                "Mac/VM deployment identity changed across the operational corpus"
            )
    timeout_evidence, timeout_response = _run_vm_timeout_control(
        corpus=corpus,
        vm_command=timeout_command,
        image=image,
        adapter=adapter,
        bootstrap=guest_bootstrap,
        evidence_blobs=evidence_blobs,
    )
    if (
        timeout_response.nonce in used_nonces
        or timeout_response.boot_evidence.boot_id in used_boot_ids
    ):
        raise OperationalQualificationV2Error(
            "operational VM timeout control reused a nonce or guest boot identity"
        )
    responses.append(timeout_response)
    capability = responses[0].capability_before
    if any(
        item.capability_before != capability
        or item.capability_after != capability
        or not capability.enforceable
        for item in responses
    ):
        raise OperationalQualificationV2Error(
            "operational VM capability facts changed across fresh guests"
        )
    capability_digest = mac_hosted_linux_vm_capability_report_digest(
        host_configuration_digest=adapter.configuration_digest,
        image_manifest_digest=image.manifest_digest,
        bootstrap_digest=guest_bootstrap.bootstrap_digest,
        capability=capability,
    )
    case_evidence = tuple(cases)
    case_digests = tuple(sorted(item.evidence_digest for item in case_evidence))
    report = OperationalQualificationReportV2(
        execution_transport=OperationalExecutionTransportV2.MAC_HOSTED_LINUX_VM,
        profile_digest=profile.profile_digest,
        environment_manifest_digest=image.environment_manifest_digest,
        deployment_configuration_digest=adapter.configuration_digest,
        capability_report_digest=capability_digest,
        validator_registry_digest=corpus.validator_registry.digest,
        acceptance_policy_digest=corpus.acceptance_policy.digest,
        corpus_digest=corpus.corpus_digest,
        workflow_spec_digests=tuple(item.digest for item in corpus.workflow_specs),
        command_spec_digests=tuple(item.digest for item in corpus.command_specs),
        operational_validator_checker_identity_digests=operational,
        reproduction_only_checker_identity_digests=reproduction_only,
        checker_identity_digests=profile.checker_identity_digests,
        transport_identity_blob_digests=transport_identity_blobs,
        case_evidence_digests=case_digests,
        timeout_evidence_digest=timeout_evidence.evidence_digest,
        evidence_digests=tuple(
            sorted({*case_digests, timeout_evidence.evidence_digest})
        ),
    ).with_digest()
    required = {
        *(item.payload_digest for item in corpus_bundle.blobs),
        *transport_identity_blobs,
        *(digest for item in case_evidence for digest in item.retained_blob_digests),
        *timeout_evidence.retained_blob_digests,
    }
    bundle = OperationalQualificationBundleV2(
        report=report,
        corpus=corpus,
        case_evidence=case_evidence,
        timeout_evidence=timeout_evidence,
        blobs=tuple(evidence_blobs[digest] for digest in sorted(required)),
    )
    review_operational_qualification_bundle_v2(bundle)
    return _register_operational_bundle_v2(bundle)


def _review_vm_transport_records(
    *,
    report: OperationalQualificationReportV2,
    blobs: Mapping[str, QualificationEvidenceBlobV2],
) -> tuple[
    LinuxVerifierVMImageManifest,
    LinuxVerifierVMGuestBootstrap,
    bytes,
]:
    retained = tuple(
        blobs.get(digest) for digest in report.transport_identity_blob_digests
    )
    if any(item is None for item in retained):
        raise OperationalQualificationV2Error(
            "operational VM transport identity bytes are missing"
        )
    image_matches: list[tuple[LinuxVerifierVMImageManifest, bytes]] = []
    bootstrap_matches: list[tuple[LinuxVerifierVMGuestBootstrap, bytes]] = []
    for item in retained:
        assert item is not None
        try:
            image_matches.append(
                (LinuxVerifierVMImageManifest.from_bytes(item.payload), item.payload)
            )
        except Exception:
            pass
        try:
            bootstrap_matches.append(
                (LinuxVerifierVMGuestBootstrap.from_bytes(item.payload), item.payload)
            )
        except Exception:
            pass
    if len(image_matches) != 1 or len(bootstrap_matches) != 1:
        raise OperationalQualificationV2Error(
            "operational VM identity set omits an exact image or bootstrap"
        )
    image, image_bytes = image_matches[0]
    bootstrap, bootstrap_bytes = bootstrap_matches[0]
    remaining = tuple(
        item
        for item in retained
        if item is not None
        and item.payload not in {image_bytes, bootstrap_bytes}
    )
    if len(remaining) != 1:
        raise OperationalQualificationV2Error(
            "operational VM identity set does not contain one host configuration"
        )
    host_configuration = remaining[0].payload
    host_object = _retained_json_object(
        host_configuration,
        label="operational VM host configuration",
        # f_fsid is an unsigned 64-bit value on some filesystems.
        maximum_integer=_MAX_HOST_CONFIGURATION_INTEGER,
    )
    if (
        sha256_digest(host_configuration) != report.deployment_configuration_digest
        or host_object.get("image_manifest_digest") != image.manifest_digest
        or image.environment_manifest_digest != report.environment_manifest_digest
        or bootstrap.environment_manifest.environment_manifest_digest
        != report.environment_manifest_digest
        or bootstrap.expected_executor_configuration_digest
        != image.executor_configuration_digest
        or bootstrap.command_registry.command_registry_digest
        != image.command_registry_digest
        or bootstrap.bootstrap_digest != image.runtime_manifest_digest
    ):
        raise OperationalQualificationV2Error(
            "operational VM transport identities differ from the report"
        )
    return image, bootstrap, host_configuration


def _review_vm_semantic_payload(
    *,
    corpus: OperationalQualificationCorpusV2,
    case: OperationalQualificationCaseV2,
    workflow: ValidatorWorkflowSpec,
    spec: ValidatorCommandSpec,
    evidence: OperationalQualificationEvidenceV2,
    nonce: str,
    result_payload: bytes,
    blobs: Mapping[str, QualificationEvidenceBlobV2],
) -> tuple[str | None, str | None]:
    if evidence.result_payload_digest != sha256_digest(result_payload):
        raise OperationalQualificationV2Error(
            "operational VM result payload digest differs from its channel"
        )
    semantic_digest: str | None = None
    rejection_digest: str | None = None
    try:
        semantic = _review_operational_result_bytes_v2(
            result_payload,
            subject_digest=case.subject_digest,
            workflow=workflow,
            spec=spec,
            run_nonce=nonce,
            final_stage=(workflow.command_spec_digests[-1] == spec.digest),
            audit_result=_uses_audit_result_envelope(
                corpus, workflow, spec
            ),
        )
    except VerificationExecutionV2Error as exc:
        if (
            case.expected_semantic_outcome
            is not OperationalSemanticOutcomeV2.DECODER_REJECTED
        ):
            raise OperationalQualificationV2Error(
                "operational VM result unexpectedly fails the production decoder"
            ) from exc
        rejection = canonical_json_bytes(
            {"error_type": type(exc).__name__, "message": str(exc)}
        )
        rejection_digest = sha256_digest(rejection)
        retained = blobs.get(rejection_digest)
        if retained is None or retained.payload != rejection:
            raise OperationalQualificationV2Error(
                "operational VM decoder rejection bytes are missing"
            )
    else:
        if (
            case.expected_semantic_outcome
            is OperationalSemanticOutcomeV2.DECODER_REJECTED
        ):
            raise OperationalQualificationV2Error(
                "malformed operational VM result was accepted"
            )
        expected = {
            OperationalSemanticOutcomeV2.ACCEPTED_TRUE: True,
            OperationalSemanticOutcomeV2.REJECTED_FALSE: False,
            OperationalSemanticOutcomeV2.OPAQUE_SUCCESS: None,
        }.get(case.expected_semantic_outcome, semantic)
        if semantic != expected:
            raise OperationalQualificationV2Error(
                "operational VM semantic outcome differs"
            )
        if semantic is not None:
            payload = _semantic_bytes(semantic)
            semantic_digest = sha256_digest(payload)
            retained = blobs.get(semantic_digest)
            if (
                retained is None
                or retained.payload != payload
                or semantic_digest != case.expected_semantic_result_blob_digest
            ):
                raise OperationalQualificationV2Error(
                    "operational VM semantic bytes differ from the corpus"
                )
        elif case.expected_semantic_result_blob_digest is not None:
            raise OperationalQualificationV2Error(
                "opaque operational VM result unexpectedly requires semantic bytes"
            )
    return semantic_digest, rejection_digest


def _review_vm_case_transcript(
    *,
    report: OperationalQualificationReportV2,
    corpus: OperationalQualificationCorpusV2,
    case: OperationalQualificationCaseV2,
    workflow: ValidatorWorkflowSpec,
    spec: ValidatorCommandSpec,
    evidence: OperationalQualificationEvidenceV2,
    blobs: Mapping[str, QualificationEvidenceBlobV2],
) -> None:
    image, bootstrap, _host = _review_vm_transport_records(
        report=report,
        blobs=blobs,
    )
    linked = _vm_validator_commands(corpus=corpus, bootstrap=bootstrap)
    vm_command = linked[spec.digest]
    envelope_blob = blobs.get(evidence.request_blob_digest)
    response_blob = (
        blobs.get(evidence.transport_response_blob_digest)
        if evidence.transport_response_blob_digest is not None
        else None
    )
    if envelope_blob is None or response_blob is None:
        raise OperationalQualificationV2Error(
            "operational VM request/response bytes are missing"
        )
    try:
        envelope = LinuxVerifierVMRequestEnvelope.from_bytes(envelope_blob.payload)
        response = LinuxVerifierVMGuestResponse.from_bytes(response_blob.payload)
        response.require_for(envelope)
    except Exception as exc:
        raise OperationalQualificationV2Error(
            "operational VM transcript is malformed or misbound"
        ) from exc
    if envelope.image_manifest != image:
        raise OperationalQualificationV2Error(
            "operational VM envelope names another image"
        )
    request = envelope.run_request
    expected_inputs = _vm_inputs_for_case(case, blobs)
    limits = spec.resource_limits
    nonce = request.nonce
    nonce_digest = sha256_digest(nonce.encode("ascii"))
    nonce_blob = blobs.get(nonce_digest)
    direct = (
        evidence.corpus_digest == corpus.corpus_digest
        and evidence.case_digest == case.case_digest
        and evidence.workflow_spec_digest == workflow.digest
        and evidence.command_spec_digest == spec.digest
        and evidence.executable_alias == spec.executable_alias
        and evidence.executable_digest == spec.executable_digest
        and evidence.command_digest
        == sha256_digest(canonical_json_bytes(list(_command(spec))))
        and evidence.declared_environment_digest
        == sha256_digest(canonical_json_bytes(dict(spec.environment)))
        and evidence.effective_environment_digest
        == sha256_digest(
            canonical_json_bytes(
                {**dict(spec.environment), "PROOFGRAPH_RUN_NONCE": nonce}
            )
        )
        and evidence.timeout_seconds == limits["timeout_seconds"]
        and evidence.memory_bytes == limits["memory_bytes"]
        and evidence.process_limit == limits["process_limit"] == 1
        and evidence.network_policy == spec.network_policy["mode"] == "disabled"
        and evidence.result_channel is spec.result_channel
        and evidence.result_protocol is spec.result_protocol
        and evidence.input_tree_digest == _operational_input_tree_digest(case)
        and evidence.run_nonce_digest == nonce_digest
        and nonce_blob is not None
        and nonce_blob.payload == nonce.encode("ascii")
        and envelope.inputs == expected_inputs
        and request.subject_digest == case.subject_digest
        and request.stage is vm_command.stage
        and request.command_spec_digest == vm_command.command_spec_digest
        and request.timeout_seconds == limits["timeout_seconds"]
        and request.memory_bytes == limits["memory_bytes"]
        and request.process_limit == 1
        and response.exit_code == case.expected_exit_code == evidence.exit_code
        and response.exit_status.value == case.expected_exit_status == evidence.exit_status
        and response.timed_out is case.expected_timed_out is evidence.timed_out
        and response.wall_time_seconds == evidence.wall_time_seconds
        and response.peak_memory_bytes == evidence.peak_memory_bytes
        and evidence.semantic_outcome is case.expected_semantic_outcome
        and response.isolation_backend
        == bootstrap.environment_manifest.isolation_backend
    )
    if not direct:
        raise OperationalQualificationV2Error(
            "operational VM case differs from its exact contract"
        )
    capability_digest = mac_hosted_linux_vm_capability_report_digest(
        host_configuration_digest=report.deployment_configuration_digest,
        image_manifest_digest=image.manifest_digest,
        bootstrap_digest=bootstrap.bootstrap_digest,
        capability=response.capability_before,
    )
    if (
        response.capability_before != response.capability_after
        or not response.capability_before.enforceable
        or capability_digest != report.capability_report_digest
    ):
        raise OperationalQualificationV2Error(
            "operational VM capability evidence differs from the report"
        )
    outputs = _retained_output_manifest(evidence, blobs)
    normalized, normalized_digest = _normalized_vm_outputs(response)
    normalized_identity = tuple(
        {key: value for key, value in item.items() if key != "payload"}
        for item in normalized
    )
    if outputs != normalized_identity or evidence.output_tree_digest != normalized_digest:
        raise OperationalQualificationV2Error(
            "operational VM retained output tree differs from its response"
        )
    stdout = blobs.get(evidence.stdout_digest)
    stderr = blobs.get(evidence.stderr_digest)
    if (
        stdout is None
        or stdout.payload != response.stdout
        or stderr is None
        or stderr.payload != response.stderr
    ):
        raise OperationalQualificationV2Error(
            "operational VM retained streams differ from its response"
        )
    semantic_digest: str | None = None
    rejection_digest: str | None = None
    if case.expected_semantic_outcome is OperationalSemanticOutcomeV2.PROCESS_REJECTED:
        if any(
            item is not None
            for item in (
                evidence.result_payload_digest,
                evidence.semantic_result_blob_digest,
                evidence.decoder_rejection_blob_digest,
            )
        ):
            raise OperationalQualificationV2Error(
                "process-rejected VM evidence retained semantic success"
            )
    else:
        if spec.result_channel is ValidatorResultChannel.STDOUT:
            if outputs:
                raise OperationalQualificationV2Error(
                    "stdout VM result retained outputs"
                )
            payload = response.stdout
        elif spec.result_channel is ValidatorResultChannel.STDERR:
            if outputs:
                raise OperationalQualificationV2Error(
                    "stderr VM result retained outputs"
                )
            payload = response.stderr
        else:
            matches = tuple(
                item for item in normalized if item["relative_path"] == case.result_relative_path
            )
            if len(normalized) != 1 or len(matches) != 1:
                raise OperationalQualificationV2Error(
                    "output VM result does not retain its selected file"
                )
            payload = matches[0]["payload"]  # type: ignore[assignment]
        semantic_digest, rejection_digest = _review_vm_semantic_payload(
            corpus=corpus,
            case=case,
            workflow=workflow,
            spec=spec,
            evidence=evidence,
            nonce=nonce,
            result_payload=payload,
            blobs=blobs,
        )
    if (
        evidence.semantic_result_blob_digest != semantic_digest
        or evidence.decoder_rejection_blob_digest != rejection_digest
    ):
        raise OperationalQualificationV2Error(
            "operational VM semantic evidence identities differ"
        )
    expected_retained = {
        evidence.request_blob_digest,
        evidence.transport_response_blob_digest,
        evidence.run_nonce_digest,
        evidence.stdout_digest,
        evidence.stderr_digest,
        evidence.output_manifest_blob_digest,
        *(item["payload_digest"] for item in outputs),
        *((evidence.result_payload_digest,) if evidence.result_payload_digest else ()),
        *((semantic_digest,) if semantic_digest else ()),
        *((rejection_digest,) if rejection_digest else ()),
    }
    if evidence.retained_blob_digests != tuple(sorted(expected_retained)):
        raise OperationalQualificationV2Error(
            "operational VM retained-blob closure differs"
        )


def _review_vm_timeout_transcript(
    *,
    report: OperationalQualificationReportV2,
    corpus: OperationalQualificationCorpusV2,
    evidence: OperationalQualificationTimeoutEvidenceV2,
    blobs: Mapping[str, QualificationEvidenceBlobV2],
) -> None:
    image, bootstrap, _host = _review_vm_transport_records(
        report=report,
        blobs=blobs,
    )
    command = _vm_timeout_command(corpus=corpus, bootstrap=bootstrap)
    envelope_blob = blobs.get(evidence.request_blob_digest)
    response_blob = (
        blobs.get(evidence.transport_response_blob_digest)
        if evidence.transport_response_blob_digest is not None
        else None
    )
    if envelope_blob is None or response_blob is None:
        raise OperationalQualificationV2Error(
            "operational VM timeout transcript bytes are missing"
        )
    try:
        envelope = LinuxVerifierVMRequestEnvelope.from_bytes(envelope_blob.payload)
        response = LinuxVerifierVMGuestResponse.from_bytes(response_blob.payload)
        response.require_for(envelope)
    except Exception as exc:
        raise OperationalQualificationV2Error(
            "operational VM timeout transcript is malformed"
        ) from exc
    request = envelope.run_request
    nonce = request.nonce
    nonce_digest = sha256_digest(nonce.encode("ascii"))
    nonce_blob = blobs.get(nonce_digest)
    inputs = (
        LinuxVerifierVMInputFile.from_payload("timeout_control.py", _TIMEOUT_DRIVER),
    )
    output_manifest = canonical_json_bytes([])
    outputs = _retained_output_manifest(evidence, blobs)
    if (
        envelope.image_manifest != image
        or envelope.inputs != inputs
        or request.subject_digest != corpus.corpus_digest
        or request.stage is not VerifierVMRunStage.QUALIFICATION_PROBE
        or request.command_spec_digest != command.command_spec_digest
        or request.timeout_seconds != corpus.timeout_control_seconds
        or request.memory_bytes != corpus.timeout_control_memory_bytes
        or request.process_limit != 1
        or evidence.corpus_digest != corpus.corpus_digest
        or evidence.executable_alias != corpus.timeout_control_executable_alias
        or evidence.executable_digest != corpus.timeout_control_executable_digest
        or evidence.command_digest
        != sha256_digest(canonical_json_bytes(list(command.command)))
        or evidence.declared_environment_digest
        != sha256_digest(canonical_json_bytes({}))
        or evidence.effective_environment_digest
        != sha256_digest(canonical_json_bytes({"PROOFGRAPH_RUN_NONCE": nonce}))
        or evidence.run_nonce_digest != nonce_digest
        or nonce_blob is None
        or nonce_blob.payload != nonce.encode("ascii")
        or response.exit_code != evidence.exit_code
        or response.exit_code is None
        or response.exit_code >= 0
        or response.exit_status is not VerifierVMExitStatus.TIMED_OUT
        or evidence.exit_status != "timed_out"
        or response.timed_out is not True
        or evidence.timed_out is not True
        or response.wall_time_seconds != evidence.wall_time_seconds
        or response.stdout != b""
        or response.stderr != b""
        or response.outputs
        or outputs
        or evidence.output_tree_digest != sha256_digest(output_manifest)
        or evidence.output_manifest_blob_digest != sha256_digest(output_manifest)
    ):
        raise OperationalQualificationV2Error(
            "operational VM timeout evidence differs from its exact control"
        )
    capability_digest = mac_hosted_linux_vm_capability_report_digest(
        host_configuration_digest=report.deployment_configuration_digest,
        image_manifest_digest=image.manifest_digest,
        bootstrap_digest=bootstrap.bootstrap_digest,
        capability=response.capability_before,
    )
    if (
        response.capability_before != response.capability_after
        or not response.capability_before.enforceable
        or capability_digest != report.capability_report_digest
    ):
        raise OperationalQualificationV2Error(
            "operational VM timeout capability evidence differs"
        )
    expected_retained = {
        evidence.request_blob_digest,
        evidence.transport_response_blob_digest,
        evidence.run_nonce_digest,
        sha256_digest(_TIMEOUT_DRIVER),
        evidence.stdout_digest,
        evidence.stderr_digest,
        evidence.output_manifest_blob_digest,
    }
    if evidence.retained_blob_digests != tuple(sorted(expected_retained)):
        raise OperationalQualificationV2Error(
            "operational VM timeout retained-blob closure differs"
        )


def _review_operational_case_transcript(
    *,
    report: OperationalQualificationReportV2,
    corpus: OperationalQualificationCorpusV2,
    case: OperationalQualificationCaseV2,
    workflow: ValidatorWorkflowSpec,
    spec: ValidatorCommandSpec,
    evidence: OperationalQualificationEvidenceV2,
    blobs: Mapping[str, QualificationEvidenceBlobV2],
) -> None:
    if (
        evidence.execution_transport
        is OperationalExecutionTransportV2.MAC_HOSTED_LINUX_VM
    ):
        _review_vm_case_transcript(
            report=report,
            corpus=corpus,
            case=case,
            workflow=workflow,
            spec=spec,
            evidence=evidence,
            blobs=blobs,
        )
        return
    if (
        evidence.execution_transport
        is not OperationalExecutionTransportV2.NATIVE_LOCAL_EXECUTOR
    ):
        raise OperationalQualificationV2Error(
            "operational case uses an unsupported execution transport"
        )
    command = _command(spec)
    limits = spec.resource_limits
    timeout = limits["timeout_seconds"]
    if type(timeout) is not int:
        raise OperationalQualificationV2Error(
            "operational archive contains a non-integer V2 timeout"
        )
    direct_expected = (
        evidence.corpus_digest == corpus.corpus_digest
        and evidence.case_digest == case.case_digest
        and evidence.workflow_spec_digest == workflow.digest
        and evidence.command_spec_digest == spec.digest
        and evidence.executable_alias == spec.executable_alias
        and evidence.executable_digest == spec.executable_digest
        and evidence.command_digest
        == sha256_digest(canonical_json_bytes(list(command)))
        and evidence.declared_environment_digest
        == sha256_digest(canonical_json_bytes(dict(spec.environment)))
        and evidence.timeout_seconds == timeout
        and evidence.memory_bytes == limits["memory_bytes"]
        and evidence.process_limit == limits["process_limit"]
        and evidence.network_policy == spec.network_policy["mode"]
        and evidence.result_channel is spec.result_channel
        and evidence.result_protocol is spec.result_protocol
        and evidence.exit_code == case.expected_exit_code
        and evidence.exit_status == case.expected_exit_status
        and evidence.timed_out is case.expected_timed_out
        and evidence.semantic_outcome is case.expected_semantic_outcome
    )
    if not direct_expected:
        raise OperationalQualificationV2Error(
            "operational case evidence differs from its exact contract"
        )
    request_blob = blobs.get(evidence.request_blob_digest)
    if request_blob is None:
        raise OperationalQualificationV2Error("operational request bytes are missing")
    request = _retained_json_object(
        request_blob.payload, label="operational request"
    )
    nonce = request.get("attempt_id")
    if (
        type(nonce) is not str
        or _NONCE.fullmatch(nonce) is None
        or nonce == "0" * 64
    ):
        raise OperationalQualificationV2Error(
            "operational request nonce is not canonical"
        )
    nonce_digest = sha256_digest(nonce.encode("ascii"))
    nonce_blob = blobs.get(nonce_digest)
    if (
        evidence.run_nonce_digest != nonce_digest
        or nonce_blob is None
        or nonce_blob.payload != nonce.encode("ascii")
    ):
        raise OperationalQualificationV2Error(
            "operational request nonce bytes are missing or misbound"
        )
    effective_environment = {
        **dict(spec.environment),
        "PROOFGRAPH_RUN_NONCE": nonce,
    }
    if evidence.effective_environment_digest != sha256_digest(
        canonical_json_bytes(effective_environment)
    ):
        raise OperationalQualificationV2Error(
            "operational effective environment differs from the declared environment and nonce"
        )
    input_identity = [
        {
            "role": item.role,
            "relative_path": item.relative_path,
            "source": item.source.value,
            "payload_digest": item.payload_digest,
            "size_bytes": item.size_bytes,
        }
        for item in case.inputs
    ]
    if evidence.input_tree_digest != sha256_digest(
        canonical_json_bytes(input_identity)
    ):
        raise OperationalQualificationV2Error(
            "operational input tree differs from its exact case"
        )
    expected_request = {
        "schema_version": SCHEMA_VERSION,
        "profile": "proofgraph.operational-qualification-request/2",
        "attempt_id": nonce,
        "node_spec_digest": spec.digest,
        "command": list(command),
        "inputs": input_identity,
        "environment": dict(spec.environment),
        "reserved_executor_environment": {"PROOFGRAPH_RUN_NONCE": nonce},
        "timeout_seconds": timeout,
        "memory_bytes": limits["memory_bytes"],
        "process_limit": limits["process_limit"],
        "network_policy": spec.network_policy["mode"],
    }
    if request != expected_request:
        raise OperationalQualificationV2Error(
            "operational request bytes differ from the exact command contract"
        )
    stdout = blobs.get(evidence.stdout_digest)
    stderr = blobs.get(evidence.stderr_digest)
    if stdout is None or stderr is None:
        raise OperationalQualificationV2Error(
            "operational stdout/stderr bytes are missing"
        )
    outputs = _retained_output_manifest(evidence, blobs)
    outcome = case.expected_semantic_outcome
    if outcome is OperationalSemanticOutcomeV2.PROCESS_REJECTED:
        if outputs:
            raise OperationalQualificationV2Error(
                "process-rejected operational result retained output files"
            )
        result_payload = b""
    elif spec.result_channel is ValidatorResultChannel.STDOUT:
        if outputs:
            raise OperationalQualificationV2Error(
                "stdout operational result retained unexpected outputs"
            )
        result_payload = stdout.payload
    elif spec.result_channel is ValidatorResultChannel.STDERR:
        if outputs:
            raise OperationalQualificationV2Error(
                "stderr operational result retained unexpected outputs"
            )
        result_payload = stderr.payload
    else:
        matches = tuple(
            item for item in outputs
            if item["relative_path"] == case.result_relative_path
        )
        if len(outputs) != 1 or len(matches) != 1:
            raise OperationalQualificationV2Error(
                "output operational result does not retain its selected file"
            )
        selected_output = blobs.get(matches[0]["payload_digest"])
        if selected_output is None:
            raise OperationalQualificationV2Error(
                "output operational result bytes are missing"
            )
        result_payload = selected_output.payload

    semantic_blob_digest: str | None = None
    rejection_blob_digest: str | None = None
    if outcome is OperationalSemanticOutcomeV2.PROCESS_REJECTED:
        if (
            evidence.result_payload_digest is not None
            or evidence.semantic_result_blob_digest is not None
            or evidence.decoder_rejection_blob_digest is not None
        ):
            raise OperationalQualificationV2Error(
                "process-rejected operational evidence retained semantic success"
            )
    else:
        if evidence.result_payload_digest != sha256_digest(result_payload):
            raise OperationalQualificationV2Error(
                "operational result payload digest differs from its selected channel"
            )
        try:
            semantic = _review_operational_result_bytes_v2(
                result_payload,
                subject_digest=case.subject_digest,
                workflow=workflow,
                spec=spec,
                run_nonce=nonce,
                final_stage=(workflow.command_spec_digests[-1] == spec.digest),
                audit_result=_uses_audit_result_envelope(
                    corpus, workflow, spec
                ),
            )
        except VerificationExecutionV2Error as exc:
            if outcome is not OperationalSemanticOutcomeV2.DECODER_REJECTED:
                raise OperationalQualificationV2Error(
                    "operational retained result unexpectedly fails the production decoder"
                ) from exc
            rejection = canonical_json_bytes(
                {"error_type": type(exc).__name__, "message": str(exc)}
            )
            rejection_blob_digest = sha256_digest(rejection)
            retained_rejection = blobs.get(rejection_blob_digest)
            if retained_rejection is None or retained_rejection.payload != rejection:
                raise OperationalQualificationV2Error(
                    "operational decoder-rejection bytes are missing"
                )
        else:
            if outcome is OperationalSemanticOutcomeV2.DECODER_REJECTED:
                raise OperationalQualificationV2Error(
                    "malformed operational evidence is accepted by the production decoder"
                )
            expected_value = {
                OperationalSemanticOutcomeV2.ACCEPTED_TRUE: True,
                OperationalSemanticOutcomeV2.REJECTED_FALSE: False,
                OperationalSemanticOutcomeV2.OPAQUE_SUCCESS: None,
            }.get(outcome, semantic)
            if semantic != expected_value:
                raise OperationalQualificationV2Error(
                    "operational semantic value differs from its expected outcome"
                )
            if semantic is not None:
                semantic_bytes = _semantic_bytes(semantic)
                semantic_blob_digest = sha256_digest(semantic_bytes)
                retained_semantic = blobs.get(semantic_blob_digest)
                if (
                    retained_semantic is None
                    or retained_semantic.payload != semantic_bytes
                    or semantic_blob_digest
                    != case.expected_semantic_result_blob_digest
                ):
                    raise OperationalQualificationV2Error(
                        "operational semantic result bytes differ from the corpus"
                    )
            elif case.expected_semantic_result_blob_digest is not None:
                raise OperationalQualificationV2Error(
                    "operational corpus expected semantic bytes from opaque success"
                )
    if (
        evidence.semantic_result_blob_digest != semantic_blob_digest
        or evidence.decoder_rejection_blob_digest != rejection_blob_digest
    ):
        raise OperationalQualificationV2Error(
            "operational semantic/rejection evidence identity differs"
        )
    expected_retained = {
        evidence.request_blob_digest,
        evidence.run_nonce_digest,
        evidence.stdout_digest,
        evidence.stderr_digest,
        evidence.output_manifest_blob_digest,
        *(item["payload_digest"] for item in outputs),
        *(
            (evidence.result_payload_digest,)
            if evidence.result_payload_digest is not None
            else ()
        ),
        *(
            (semantic_blob_digest,)
            if semantic_blob_digest is not None
            else ()
        ),
        *(
            (rejection_blob_digest,)
            if rejection_blob_digest is not None
            else ()
        ),
    }
    if evidence.retained_blob_digests != tuple(sorted(expected_retained)):
        raise OperationalQualificationV2Error(
            "operational case retained-blob closure differs"
        )


def _review_operational_timeout_transcript(
    *,
    report: OperationalQualificationReportV2,
    corpus: OperationalQualificationCorpusV2,
    evidence: OperationalQualificationTimeoutEvidenceV2,
    blobs: Mapping[str, QualificationEvidenceBlobV2],
) -> None:
    if (
        evidence.execution_transport
        is OperationalExecutionTransportV2.MAC_HOSTED_LINUX_VM
    ):
        _review_vm_timeout_transcript(
            report=report,
            corpus=corpus,
            evidence=evidence,
            blobs=blobs,
        )
        return
    if (
        evidence.execution_transport
        is not OperationalExecutionTransportV2.NATIVE_LOCAL_EXECUTOR
    ):
        raise OperationalQualificationV2Error(
            "operational timeout uses an unsupported execution transport"
        )
    request_blob = blobs.get(evidence.request_blob_digest)
    if request_blob is None:
        raise OperationalQualificationV2Error(
            "operational timeout request bytes are missing"
        )
    request = _retained_json_object(
        request_blob.payload, label="operational timeout request"
    )
    nonce = request.get("attempt_id")
    if (
        type(nonce) is not str
        or _NONCE.fullmatch(nonce) is None
        or nonce == "0" * 64
    ):
        raise OperationalQualificationV2Error(
            "operational timeout nonce is not canonical"
        )
    nonce_digest = sha256_digest(nonce.encode("ascii"))
    nonce_blob = blobs.get(nonce_digest)
    command = tuple(
        "timeout_control.py" if item == "{timeout_driver}" else item
        for item in corpus.timeout_control_argv_template
    )
    expected_request = {
        "schema_version": SCHEMA_VERSION,
        "profile": "proofgraph.operational-timeout-control/2",
        "attempt_id": nonce,
        "command": list(command),
        "driver_digest": sha256_digest(_TIMEOUT_DRIVER),
        "reserved_executor_environment": {"PROOFGRAPH_RUN_NONCE": nonce},
        "timeout_seconds": corpus.timeout_control_seconds,
        "memory_bytes": corpus.timeout_control_memory_bytes,
        "process_limit": 1,
        "network_policy": "disabled",
    }
    if request != expected_request:
        raise OperationalQualificationV2Error(
            "operational timeout request differs from its exact control"
        )
    direct_expected = (
        evidence.corpus_digest == corpus.corpus_digest
        and evidence.executable_alias == corpus.timeout_control_executable_alias
        and evidence.executable_digest == corpus.timeout_control_executable_digest
        and evidence.command_digest
        == sha256_digest(canonical_json_bytes(list(command)))
        and evidence.declared_environment_digest
        == sha256_digest(canonical_json_bytes({}))
        and evidence.effective_environment_digest
        == sha256_digest(
            canonical_json_bytes({"PROOFGRAPH_RUN_NONCE": nonce})
        )
        and evidence.timeout_seconds == corpus.timeout_control_seconds
        and evidence.memory_bytes == corpus.timeout_control_memory_bytes
        and evidence.process_limit == 1
        and evidence.network_policy == "disabled"
        and evidence.run_nonce_digest == nonce_digest
        and nonce_blob is not None
        and nonce_blob.payload == nonce.encode("ascii")
    )
    if not direct_expected:
        raise OperationalQualificationV2Error(
            "operational timeout evidence differs from its exact control"
        )
    stdout = blobs.get(evidence.stdout_digest)
    stderr = blobs.get(evidence.stderr_digest)
    driver = blobs.get(sha256_digest(_TIMEOUT_DRIVER))
    outputs = _retained_output_manifest(evidence, blobs)
    if (
        stdout is None
        or stdout.payload != b""
        or stderr is None
        or stderr.payload != b""
        or driver is None
        or driver.payload != _TIMEOUT_DRIVER
        or outputs
    ):
        raise OperationalQualificationV2Error(
            "operational timeout retained channels are not exact"
        )
    expected_retained = tuple(
        sorted(
            {
                evidence.request_blob_digest,
                evidence.run_nonce_digest,
                sha256_digest(_TIMEOUT_DRIVER),
                evidence.stdout_digest,
                evidence.stderr_digest,
                evidence.output_manifest_blob_digest,
            }
        )
    )
    if evidence.retained_blob_digests != expected_retained:
        raise OperationalQualificationV2Error(
            "operational timeout retained-blob closure differs"
        )


def review_operational_qualification_bundle_v2(
    bundle: object,
) -> OperationalQualificationReportV2:
    if type(bundle) is not OperationalQualificationBundleV2:
        raise OperationalQualificationV2Error("operational qualification bundle is inexact")
    report = _require_exact_record(
        bundle.report, OperationalQualificationReportV2, "operational report"
    )
    corpus = _require_exact_record(
        bundle.corpus, OperationalQualificationCorpusV2, "operational corpus"
    )
    if report.corpus_digest != corpus.corpus_digest:
        raise OperationalQualificationV2Error("operational report names another corpus")
    if (
        type(bundle.case_evidence) is not tuple
        or len(bundle.case_evidence) != len(corpus.cases)
        or any(type(item) is not OperationalQualificationEvidenceV2 for item in bundle.case_evidence)
        or type(bundle.timeout_evidence) is not OperationalQualificationTimeoutEvidenceV2
    ):
        raise OperationalQualificationV2Error("operational evidence set is inexact")
    for item in (*bundle.case_evidence, bundle.timeout_evidence):
        item.require_valid_digest()
        if (
            item.corpus_digest != corpus.corpus_digest
            or item.execution_transport is not report.execution_transport
        ):
            raise OperationalQualificationV2Error("operational evidence names another corpus")
    by_case = {item.case_digest: item for item in bundle.case_evidence}
    if len(by_case) != len(bundle.case_evidence) or set(by_case) != {
        item.case_digest for item in corpus.cases
    }:
        raise OperationalQualificationV2Error("operational case evidence coverage is incomplete")
    if tuple(sorted(item.evidence_digest for item in bundle.case_evidence)) != report.case_evidence_digests:
        raise OperationalQualificationV2Error("operational report case index differs")
    if bundle.timeout_evidence.evidence_digest != report.timeout_evidence_digest:
        raise OperationalQualificationV2Error("operational timeout evidence differs")
    if (
        report.validator_registry_digest != corpus.validator_registry.digest
        or report.acceptance_policy_digest != corpus.acceptance_policy.digest
        or report.workflow_spec_digests != tuple(item.digest for item in corpus.workflow_specs)
        or report.command_spec_digests != tuple(item.digest for item in corpus.command_specs)
        or report.operational_validator_checker_identity_digests
        != tuple(
            sorted({item.executable_digest for item in corpus.command_specs})
        )
        or report.reproduction_only_checker_identity_digests
        != tuple(sorted(set(corpus.reproduction_only_checker_bindings.values())))
    ):
        raise OperationalQualificationV2Error("operational report contract identity differs")
    if (
        type(bundle.blobs) is not tuple
        or len(bundle.blobs) > _MAX_BLOBS
        or any(type(item) is not QualificationEvidenceBlobV2 for item in bundle.blobs)
    ):
        raise OperationalQualificationV2Error("operational retained blobs are inexact")
    by_digest = {item.payload_digest: item for item in bundle.blobs}
    if len(by_digest) != len(bundle.blobs):
        raise OperationalQualificationV2Error("operational retained blobs are duplicated")
    if (
        report.execution_transport
        is OperationalExecutionTransportV2.MAC_HOSTED_LINUX_VM
    ):
        _review_vm_transport_records(report=report, blobs=by_digest)
        vm_responses: list[LinuxVerifierVMGuestResponse] = []
        for item in (*bundle.case_evidence, bundle.timeout_evidence):
            if item.transport_response_blob_digest is None:
                raise OperationalQualificationV2Error(
                    "operational VM evidence omits its response bytes"
                )
            retained_response = by_digest.get(item.transport_response_blob_digest)
            if retained_response is None:
                raise OperationalQualificationV2Error(
                    "operational VM response bytes are missing"
                )
            try:
                vm_responses.append(
                    LinuxVerifierVMGuestResponse.from_bytes(
                        retained_response.payload
                    )
                )
            except Exception as exc:
                raise OperationalQualificationV2Error(
                    "operational VM response is malformed"
                ) from exc
        if (
            len({item.nonce for item in vm_responses}) != len(vm_responses)
            or len({item.boot_evidence.boot_id for item in vm_responses})
            != len(vm_responses)
        ):
            raise OperationalQualificationV2Error(
                "operational VM archive reuses a nonce or boot identity"
            )
    workflows = {item.digest: item for item in corpus.workflow_specs}
    commands = {item.digest: item for item in corpus.command_specs}
    for case in corpus.cases:
        _review_operational_case_transcript(
            report=report,
            corpus=corpus,
            case=case,
            workflow=workflows[case.workflow_spec_digest],
            spec=commands[case.command_spec_digest],
            evidence=by_case[case.case_digest],
            blobs=by_digest,
        )
    _review_operational_timeout_transcript(
        report=report,
        corpus=corpus,
        evidence=bundle.timeout_evidence,
        blobs=by_digest,
    )
    required = {
        *(input_.payload_digest for case in corpus.cases for input_ in case.inputs),
        *(
            case.expected_semantic_result_blob_digest
            for case in corpus.cases
            if case.expected_semantic_result_blob_digest is not None
        ),
        *(digest for item in bundle.case_evidence for digest in item.retained_blob_digests),
        *bundle.timeout_evidence.retained_blob_digests,
        *report.transport_identity_blob_digests,
    }
    if required != set(by_digest):
        raise OperationalQualificationV2Error("operational retained blob closure differs")
    return report


def export_operational_qualification_corpus_input_archive_v2(
    bundle: OperationalQualificationCorpusBundleV2,
) -> OperationalQualificationCorpusInputArchiveV2:
    """Canonicalize one reviewed, unexecuted corpus into authority-inert bytes."""

    corpus = review_operational_qualification_corpus_v2(bundle)
    ordered_blobs = tuple(
        sorted(bundle.blobs, key=lambda item: item.payload_digest)
    )
    cumulative_decoded_bytes = 0
    cumulative_encoded_bytes = 0
    for item in ordered_blobs:
        if item.size_bytes > _MAX_SINGLE_BLOB_BYTES:
            raise OperationalQualificationV2Error(
                "operational corpus blob exceeds its hard cap"
            )
        cumulative_decoded_bytes += item.size_bytes
        cumulative_encoded_bytes += _canonical_base64_length(item.size_bytes)
        if cumulative_decoded_bytes > _MAX_DECODED_BLOB_BYTES:
            raise OperationalQualificationV2Error(
                "operational corpus blob closure exceeds its hard cap"
            )
    corpus_payload = canonical_json_bytes(corpus.to_dict())
    if (
        len(corpus_payload) > _MAX_ARCHIVE_BYTES
        or len(corpus_payload) + cumulative_encoded_bytes > _MAX_ARCHIVE_BYTES
    ):
        raise OperationalQualificationV2Error(
            "operational corpus archive exceeds its hard cap"
        )
    payload = canonical_json_bytes(
        {
            "schema_version": SCHEMA_VERSION,
            "record_type": (
                OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_RECORD_TYPE
            ),
            "corpus": corpus.to_dict(),
            "blobs": [
                {
                    "payload_digest": item.payload_digest,
                    "size_bytes": item.size_bytes,
                    "payload_base64": base64.b64encode(item.payload).decode("ascii"),
                }
                for item in ordered_blobs
            ],
            "authority_effect": "none",
            "qualification_created": False,
            "approval_created": False,
            "activation_created": False,
        }
    )
    if len(payload) > MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES:
        raise OperationalQualificationV2Error(
            "operational corpus archive exceeds its hard cap"
        )
    return OperationalQualificationCorpusInputArchiveV2(
        archive_bytes=payload,
        archive_digest=sha256_digest(payload),
        corpus_digest=corpus.corpus_digest,
        size_bytes=len(payload),
    )


def _decode_operational_qualification_corpus_input_archive_v2(
    payload: bytes,
    *,
    expected_corpus_digest: str | None,
) -> OperationalQualificationCorpusBundleV2:
    decoded = _decode_strict_json(
        payload,
        label="operational corpus archive",
    )
    expected = {
        "schema_version",
        "record_type",
        "corpus",
        "blobs",
        "authority_effect",
        "qualification_created",
        "approval_created",
        "activation_created",
    }
    if (
        type(decoded) is not dict
        or canonical_json_bytes(decoded) != payload
        or set(decoded) != expected
        or type(decoded["schema_version"]) is not int
        or decoded["schema_version"] != SCHEMA_VERSION
        or decoded["record_type"]
        != OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_RECORD_TYPE
        or decoded["authority_effect"] != "none"
        or decoded["qualification_created"] is not False
        or decoded["approval_created"] is not False
        or decoded["activation_created"] is not False
        or type(decoded["blobs"]) is not list
    ):
        raise OperationalQualificationV2Error(
            "operational corpus archive shape is invalid"
        )
    raw_corpus = decoded["corpus"]
    raw_corpus_cases = (
        raw_corpus.get("cases") if type(raw_corpus) is dict else None
    )
    raw_blobs = decoded["blobs"]
    if (
        type(raw_corpus_cases) is not list
        or len(raw_corpus_cases) > _MAX_CASES
        or len(raw_blobs) > _MAX_BLOBS
    ):
        raise OperationalQualificationV2Error(
            "operational corpus archive record counts exceed their hard bounds"
        )
    try:
        blobs: list[QualificationEvidenceBlobV2] = []
        cumulative_decoded_bytes = 0
        previous_digest: str | None = None
        for raw in raw_blobs:
            if type(raw) is not dict or set(raw) != {
                "payload_digest",
                "size_bytes",
                "payload_base64",
            }:
                raise ValueError("blob shape")
            payload_digest = raw["payload_digest"]
            declared_size = raw["size_bytes"]
            encoded = raw["payload_base64"]
            validate_digest(payload_digest)
            if previous_digest is not None and payload_digest <= previous_digest:
                raise ValueError("blob identities are not digest-sorted unique")
            previous_digest = payload_digest
            if (
                type(declared_size) is not int
                or declared_size < 0
                or declared_size > _MAX_SINGLE_BLOB_BYTES
                or type(encoded) is not str
            ):
                raise ValueError("blob size or encoding type")
            expected_encoded_length = _canonical_base64_length(declared_size)
            if (
                len(encoded) != expected_encoded_length
                or len(encoded)
                > _canonical_base64_length(_MAX_SINGLE_BLOB_BYTES)
                or cumulative_decoded_bytes + declared_size
                > _MAX_DECODED_BLOB_BYTES
            ):
                raise ValueError("blob encoding exceeds its declared boundary")
            decoded_payload = base64.b64decode(encoded, validate=True)
            if (
                len(decoded_payload) != declared_size
                or base64.b64encode(decoded_payload).decode("ascii") != encoded
            ):
                raise ValueError("noncanonical base64")
            cumulative_decoded_bytes += len(decoded_payload)
            blobs.append(
                QualificationEvidenceBlobV2(
                    payload=decoded_payload,
                    payload_digest=payload_digest,
                    size_bytes=declared_size,
                )
            )
        bundle = OperationalQualificationCorpusBundleV2(
            corpus=OperationalQualificationCorpusV2.from_dict(raw_corpus),
            blobs=tuple(blobs),
        )
        corpus = review_operational_qualification_corpus_v2(bundle)
    except Exception as exc:
        if isinstance(exc, OperationalQualificationV2Error):
            raise
        raise OperationalQualificationV2Error(
            "operational corpus archive records are invalid"
        ) from exc
    if (
        expected_corpus_digest is not None
        and corpus.corpus_digest != expected_corpus_digest
    ):
        raise OperationalQualificationV2Error(
            "operational corpus archive root identity differs"
        )
    return bundle


def import_operational_qualification_corpus_input_archive_v2(
    archive: OperationalQualificationCorpusInputArchiveV2,
) -> OperationalQualificationCorpusBundleV2:
    """Reconstruct and fully review one authority-inert corpus input archive."""

    if type(archive) is not OperationalQualificationCorpusInputArchiveV2:
        raise OperationalQualificationV2Error(
            "operational corpus archive type is inexact"
        )
    if (
        len(archive.archive_bytes) != archive.size_bytes
        or sha256_digest(archive.archive_bytes) != archive.archive_digest
    ):
        raise OperationalQualificationV2Error(
            "operational corpus archive wrapper differs from its exact bytes"
        )
    return _decode_operational_qualification_corpus_input_archive_v2(
        archive.archive_bytes,
        expected_corpus_digest=archive.corpus_digest,
    )


def load_operational_qualification_corpus_input_archive_v2(
    payload: bytes,
) -> tuple[
    OperationalQualificationCorpusInputArchiveV2,
    OperationalQualificationCorpusBundleV2,
]:
    """Parse exact bytes once and return their wrapper and reviewed corpus."""

    if (
        type(payload) is not bytes
        or not payload
        or len(payload)
        > MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES
    ):
        raise OperationalQualificationV2Error(
            "operational corpus archive payload is absent or excessive"
        )
    bundle = _decode_operational_qualification_corpus_input_archive_v2(
        payload,
        expected_corpus_digest=None,
    )
    archive = OperationalQualificationCorpusInputArchiveV2(
        archive_bytes=payload,
        archive_digest=sha256_digest(payload),
        corpus_digest=bundle.corpus.corpus_digest,
        size_bytes=len(payload),
    )
    return archive, bundle


def parse_operational_qualification_corpus_input_archive_v2(
    payload: bytes,
) -> OperationalQualificationCorpusInputArchiveV2:
    """Parse exact canonical bytes and fully review their corpus closure."""

    archive, _bundle = load_operational_qualification_corpus_input_archive_v2(
        payload
    )
    return archive


def export_operational_qualification_archive_v2(
    bundle: OperationalQualificationBundleV2,
) -> OperationalQualificationArchiveV2:
    report = review_operational_qualification_bundle_v2(bundle)
    payload = canonical_json_bytes(
        {
            "schema_version": SCHEMA_VERSION,
            "record_type": OPERATIONAL_QUALIFICATION_ARCHIVE_V2_RECORD_TYPE,
            "report": report.to_dict(),
            "corpus": bundle.corpus.to_dict(),
            "case_evidence": [item.to_dict() for item in bundle.case_evidence],
            "timeout_evidence": bundle.timeout_evidence.to_dict(),
            "blobs": [
                {
                    "payload_digest": item.payload_digest,
                    "size_bytes": item.size_bytes,
                    "payload_base64": base64.b64encode(item.payload).decode("ascii"),
                }
                for item in bundle.blobs
            ],
            "authority_effect": "none",
            "qualification_created": False,
            "approval_created": False,
            "activation_created": False,
        }
    )
    if len(payload) > _MAX_ARCHIVE_BYTES:
        raise OperationalQualificationV2Error("operational archive exceeds its hard cap")
    return OperationalQualificationArchiveV2(
        archive_bytes=payload,
        archive_digest=sha256_digest(payload),
        report_digest=report.report_digest,
        corpus_digest=bundle.corpus.corpus_digest,
        size_bytes=len(payload),
    )


def import_operational_qualification_archive_v2(
    archive: OperationalQualificationArchiveV2,
) -> OperationalQualificationBundleV2:
    if type(archive) is not OperationalQualificationArchiveV2:
        raise OperationalQualificationV2Error("operational archive type is inexact")
    if (
        len(archive.archive_bytes) != archive.size_bytes
        or sha256_digest(archive.archive_bytes) != archive.archive_digest
    ):
        raise OperationalQualificationV2Error(
            "operational archive wrapper differs from its exact bytes"
        )
    decoded = _decode_strict_json(
        archive.archive_bytes,
        label="operational archive",
    )
    expected = {
        "schema_version", "record_type", "report", "corpus", "case_evidence",
        "timeout_evidence", "blobs", "authority_effect", "qualification_created",
        "approval_created", "activation_created",
    }
    if (
        type(decoded) is not dict
        or canonical_json_bytes(decoded) != archive.archive_bytes
        or set(decoded) != expected
        or type(decoded["schema_version"]) is not int
        or decoded["schema_version"] != SCHEMA_VERSION
        or decoded["record_type"] != OPERATIONAL_QUALIFICATION_ARCHIVE_V2_RECORD_TYPE
        or decoded["authority_effect"] != "none"
        or decoded["qualification_created"] is not False
        or decoded["approval_created"] is not False
        or decoded["activation_created"] is not False
        or type(decoded["case_evidence"]) is not list
        or type(decoded["blobs"]) is not list
    ):
        raise OperationalQualificationV2Error("operational archive shape is invalid")
    raw_corpus = decoded["corpus"]
    raw_corpus_cases = (
        raw_corpus.get("cases") if type(raw_corpus) is dict else None
    )
    if (
        type(raw_corpus_cases) is not list
        or len(raw_corpus_cases) > _MAX_CASES
        or len(decoded["case_evidence"]) > _MAX_CASES
        or len(decoded["blobs"]) > _MAX_BLOBS
    ):
        raise OperationalQualificationV2Error(
            "operational archive record counts exceed their hard bounds"
        )
    try:
        blobs: list[QualificationEvidenceBlobV2] = []
        cumulative_decoded_bytes = 0
        for raw in decoded["blobs"]:
            if type(raw) is not dict or set(raw) != {
                "payload_digest", "size_bytes", "payload_base64"
            }:
                raise ValueError("blob shape")
            declared_size = raw["size_bytes"]
            encoded = raw["payload_base64"]
            if (
                type(declared_size) is not int
                or declared_size < 0
                or declared_size > _MAX_SINGLE_BLOB_BYTES
                or type(encoded) is not str
            ):
                raise ValueError("blob size or encoding type")
            expected_encoded_length = _canonical_base64_length(declared_size)
            if (
                len(encoded) != expected_encoded_length
                or len(encoded)
                > _canonical_base64_length(_MAX_SINGLE_BLOB_BYTES)
                or cumulative_decoded_bytes + declared_size
                > _MAX_DECODED_BLOB_BYTES
            ):
                raise ValueError("blob encoding exceeds its declared boundary")
            payload = base64.b64decode(encoded, validate=True)
            if (
                len(payload) != declared_size
                or base64.b64encode(payload).decode("ascii") != encoded
            ):
                raise ValueError("noncanonical base64")
            cumulative_decoded_bytes += len(payload)
            blobs.append(
                QualificationEvidenceBlobV2(
                    payload=payload,
                    payload_digest=raw["payload_digest"],
                    size_bytes=raw["size_bytes"],
                )
            )
        bundle = OperationalQualificationBundleV2(
            report=OperationalQualificationReportV2.from_dict(decoded["report"]),
            corpus=OperationalQualificationCorpusV2.from_dict(decoded["corpus"]),
            case_evidence=tuple(
                OperationalQualificationEvidenceV2.from_dict(item)
                for item in decoded["case_evidence"]
            ),
            timeout_evidence=OperationalQualificationTimeoutEvidenceV2.from_dict(
                decoded["timeout_evidence"]
            ),
            blobs=tuple(blobs),
        )
    except Exception as exc:
        if isinstance(exc, OperationalQualificationV2Error):
            raise
        raise OperationalQualificationV2Error("operational archive records are invalid") from exc
    report = review_operational_qualification_bundle_v2(bundle)
    if (
        report.report_digest != archive.report_digest
        or bundle.corpus.corpus_digest != archive.corpus_digest
    ):
        raise OperationalQualificationV2Error("operational archive root identities differ")
    return bundle


def _operational_corpus_archive_parent_identity(
    observed: os.stat_result,
) -> tuple[int, ...]:
    return (
        observed.st_dev,
        observed.st_ino,
        observed.st_mode,
        observed.st_uid,
        observed.st_gid,
    )


def _require_safe_operational_corpus_archive_parent(
    observed: os.stat_result,
    *,
    require_current_owner: bool,
) -> None:
    if (
        not stat.S_ISDIR(observed.st_mode)
        or observed.st_uid not in {0, os.geteuid()}
        or observed.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        or (require_current_owner and observed.st_uid != os.geteuid())
    ):
        owner = "current-user-owned and " if require_current_owner else "trusted and "
        raise OperationalQualificationV2Error(
            f"operational corpus archive parent must be {owner}not shared-writable"
        )


def _operational_corpus_archive_path(
    path: object,
) -> tuple[Path, str, os.stat_result]:
    if (
        type(path) is not type(Path())
        or not path.is_absolute()
        or path.as_posix().startswith("//")
        or ".." in path.parts
    ):
        raise OperationalQualificationV2Error(
            "operational corpus archive path must be one exact absolute Path"
        )
    if path.name in {"", ".", ".."}:
        raise OperationalQualificationV2Error(
            "operational corpus archive path must name one file"
        )
    parent = path.parent
    cursor = Path(parent.anchor)
    try:
        parent_stat = os.lstat(cursor)
        for component in parent.parts[1:]:
            cursor = cursor / component
            parent_stat = os.lstat(cursor)
            if stat.S_ISLNK(parent_stat.st_mode):
                raise OperationalQualificationV2Error(
                    f"operational corpus archive path contains a symbolic link: {cursor}"
                )
    except OperationalQualificationV2Error:
        raise
    except OSError as exc:
        raise OperationalQualificationV2Error(
            "operational corpus archive parent directory is unavailable"
        ) from exc
    if not stat.S_ISDIR(parent_stat.st_mode):
        raise OperationalQualificationV2Error(
            "operational corpus archive parent is not a directory"
        )
    return parent, path.name, parent_stat


def _open_operational_corpus_archive_parent(
    path: object,
    *,
    require_current_owner: bool,
) -> tuple[Path, str, int, tuple[int, ...]]:
    parent, name, expected = _operational_corpus_archive_path(path)
    _require_safe_operational_corpus_archive_parent(
        expected,
        require_current_owner=require_current_owner,
    )
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(parent, flags)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="operational corpus archive parent",
        )
        observed = os.fstat(descriptor)
        _require_safe_operational_corpus_archive_parent(
            observed,
            require_current_owner=require_current_owner,
        )
    except OperationalQualificationV2Error:
        if descriptor is not None:
            os.close(descriptor)
        raise
    except OSError as exc:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        raise OperationalQualificationV2Error(
            "operational corpus archive parent cannot be opened safely"
        ) from exc
    if (
        _operational_corpus_archive_parent_identity(observed)
        != _operational_corpus_archive_parent_identity(expected)
    ):
        os.close(descriptor)
        raise OperationalQualificationV2Error(
            "operational corpus archive parent identity changed while opening"
        )
    return (
        parent,
        name,
        descriptor,
        _operational_corpus_archive_parent_identity(observed),
    )


def _require_operational_corpus_archive_parent_stable(
    parent: Path,
    descriptor: int,
    expected_identity: tuple[int, ...],
) -> None:
    _parent, _name, by_path = _operational_corpus_archive_path(parent / "check")
    try:
        by_descriptor = os.fstat(descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="operational corpus archive parent",
        )
    except OSError as exc:
        raise OperationalQualificationV2Error(
            "operational corpus archive parent became unavailable"
        ) from exc
    _require_safe_operational_corpus_archive_parent(
        by_path,
        require_current_owner=False,
    )
    _require_safe_operational_corpus_archive_parent(
        by_descriptor,
        require_current_owner=False,
    )
    if (
        _operational_corpus_archive_parent_identity(by_path) != expected_identity
        or _operational_corpus_archive_parent_identity(by_descriptor)
        != expected_identity
    ):
        raise OperationalQualificationV2Error(
            "operational corpus archive parent path was substituted"
        )


def _operational_corpus_archive_file_identity(
    observed: os.stat_result,
) -> tuple[int, ...]:
    return (
        observed.st_dev,
        observed.st_ino,
        observed.st_mode,
        observed.st_nlink,
        observed.st_uid,
        observed.st_gid,
        observed.st_size,
        observed.st_mtime_ns,
        observed.st_ctime_ns,
    )


def _require_safe_operational_corpus_archive_file(
    observed: os.stat_result,
    *,
    expected_size: int | None = None,
) -> None:
    if (
        not stat.S_ISREG(observed.st_mode)
        or observed.st_uid not in {0, os.geteuid()}
        or observed.st_nlink != 1
        or stat.S_IMODE(observed.st_mode) != 0o400
        or not (
            0
            < observed.st_size
            <= MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES
        )
        or (expected_size is not None and observed.st_size != expected_size)
    ):
        raise OperationalQualificationV2Error(
            "operational corpus archive file must be one trusted-owner 0400 "
            "regular inode within bounds"
        )


def write_operational_qualification_corpus_input_archive_v2(
    path: Path,
    archive: OperationalQualificationCorpusInputArchiveV2,
) -> Path:
    """Exclusively and durably publish one reviewed corpus input archive.

    Mode ``0400`` is the commit gate.  A failure never retracts the reserved
    final pathname: pre-commit mode-``0600`` residue is intentionally invalid
    to readers, while a post-commit failure is reported as ambiguous.
    Persistence remains authority-inert and cannot create authority records.
    """

    if type(archive) is not OperationalQualificationCorpusInputArchiveV2:
        raise OperationalQualificationV2Error(
            "operational corpus archive writer requires an exact archive"
        )
    import_operational_qualification_corpus_input_archive_v2(archive)
    parent, name, parent_descriptor, parent_identity = (
        _open_operational_corpus_archive_parent(
            path,
            require_current_owner=True,
        )
    )
    try:
        publish_mode_gated_file_v2(
            parent_descriptor=parent_descriptor,
            name=name,
            payload=archive.archive_bytes,
            maximum_bytes=(
                MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES
            ),
            label="operational corpus archive",
            require_parent_stable=lambda: (
                _require_operational_corpus_archive_parent_stable(
                    parent,
                    parent_descriptor,
                    parent_identity,
                )
            ),
        )
    except ModeGatedPublicationV2Error as exc:
        if isinstance(exc.__cause__, FileExistsError):
            raise OperationalQualificationV2Error(
                "operational corpus archive target already exists"
            ) from exc
        if exc.commit_may_be_visible:
            raise OperationalQualificationV2Error(
                "operational corpus archive commit outcome is ambiguous; the "
                "final target was preserved and requires independent review"
            ) from exc
        if exc.target_created:
            raise OperationalQualificationV2Error(
                "operational corpus archive publication failed before commit; "
                "its mode-0600 incomplete target was preserved"
            ) from exc
        raise OperationalQualificationV2Error(
            "operational corpus archive target could not be published safely"
        ) from exc
    except (TypeError, ValueError) as exc:
        raise OperationalQualificationV2Error(
            "operational corpus archive publication arguments are invalid"
        ) from exc
    finally:
        try:
            os.close(parent_descriptor)
        except OSError:
            # The pinned read-only parent descriptor cannot retract or alter a
            # completed (or explicitly preserved incomplete) publication.
            pass
    return parent / name


def read_operational_qualification_corpus_input_archive_v2(
    path: Path,
) -> OperationalQualificationCorpusInputArchiveV2:
    """Boundedly read, stability-check, and review one corpus input archive."""

    parent, name, parent_descriptor, parent_identity = (
        _open_operational_corpus_archive_parent(
            path,
            require_current_owner=False,
        )
    )
    descriptor: int | None = None
    try:
        try:
            path_identity = os.stat(
                name,
                dir_fd=parent_descriptor,
                follow_symlinks=False,
            )
        except OSError as exc:
            raise OperationalQualificationV2Error(
                "operational corpus archive file is unavailable"
            ) from exc
        _require_safe_operational_corpus_archive_file(path_identity)
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(name, flags, dir_fd=parent_descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="operational corpus archive",
        )
        before = os.fstat(descriptor)
        _require_safe_operational_corpus_archive_file(before)
        if (
            (before.st_dev, before.st_ino)
            != (path_identity.st_dev, path_identity.st_ino)
        ):
            raise OperationalQualificationV2Error(
                "operational corpus archive file identity or size is unsafe"
            )
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 1024 * 1024))
            if not chunk:
                raise OperationalQualificationV2Error(
                    "operational corpus archive file ended early"
                )
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise OperationalQualificationV2Error(
                "operational corpus archive file grew while being read"
            )
        after = os.fstat(descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="operational corpus archive",
        )
        if (
            _operational_corpus_archive_file_identity(before)
            != _operational_corpus_archive_file_identity(after)
        ):
            raise OperationalQualificationV2Error(
                "operational corpus archive file changed while being read"
            )
        archive_bytes = b"".join(chunks)
        archive = parse_operational_qualification_corpus_input_archive_v2(
            archive_bytes
        )
        final_named = os.stat(
            name,
            dir_fd=parent_descriptor,
            follow_symlinks=False,
        )
        if (
            _operational_corpus_archive_file_identity(final_named)
            != _operational_corpus_archive_file_identity(after)
        ):
            raise OperationalQualificationV2Error(
                "operational corpus archive path changed while being parsed"
            )
        _require_operational_corpus_archive_parent_stable(
            parent,
            parent_descriptor,
            parent_identity,
        )
        return archive
    except OperationalQualificationV2Error:
        raise
    except OSError as exc:
        raise OperationalQualificationV2Error(
            "operational corpus archive file could not be read safely"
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


__all__ = [
    "OPERATIONAL_QUALIFICATION_ARCHIVE_V2_RECORD_TYPE",
    "OPERATIONAL_QUALIFICATION_CASE_V2_RECORD_TYPE",
    "OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_RECORD_TYPE",
    "OPERATIONAL_QUALIFICATION_CORPUS_V2_RECORD_TYPE",
    "OPERATIONAL_QUALIFICATION_EVIDENCE_V2_RECORD_TYPE",
    "OPERATIONAL_QUALIFICATION_REPORT_V2_RECORD_TYPE",
    "MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES",
    "OperationalInputSourceV2",
    "OperationalExecutionTransportV2",
    "OperationalQualificationArchiveV2",
    "OperationalQualificationBundleV2",
    "OperationalQualificationCaseKindV2",
    "OperationalQualificationCaseV2",
    "OperationalQualificationCorpusInputArchiveV2",
    "OperationalQualificationCorpusBundleV2",
    "OperationalQualificationCorpusV2",
    "OperationalQualificationEvidenceV2",
    "OperationalQualificationInputV2",
    "OperationalQualificationReportV2",
    "OperationalQualificationTimeoutEvidenceV2",
    "OperationalQualificationV2Error",
    "OperationalSemanticOutcomeV2",
    "export_operational_qualification_archive_v2",
    "export_operational_qualification_corpus_input_archive_v2",
    "import_operational_qualification_archive_v2",
    "import_operational_qualification_corpus_input_archive_v2",
    "load_operational_qualification_corpus_input_archive_v2",
    "parse_operational_qualification_corpus_input_archive_v2",
    "read_operational_qualification_corpus_input_archive_v2",
    "require_harness_issued_operational_qualification_bundle_v2",
    "review_operational_qualification_bundle_v2",
    "review_operational_qualification_corpus_v2",
    "run_mac_hosted_linux_vm_operational_qualification_v2",
    "run_native_darwin_operational_qualification_v2",
    "run_operational_qualification_v2",
    "write_operational_qualification_corpus_input_archive_v2",
]
