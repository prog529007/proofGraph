"""Authority-inert review inputs for the generated-GF(2) Darwin canary.

This module seals the exact records and executable bytes that a later native
Darwin candidate and qualification run may consume.  It deliberately creates
no semantic approval, deployment review, owner approval, activation, or claim
authority.  The operational corpus input archive remains a separate,
digest-bound companion so it can retain its existing independently reviewed
publication format.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, Final

from ._verification_filesystem_safety_v2 import (
    require_no_extended_darwin_acl_v2,
)
from ._verification_mode_gated_publication_v2 import (
    ModeGatedPublicationV2Error,
    publish_mode_gated_file_v2,
)
from .bundle import BundleCommand
from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    record_digest,
    sha256_digest,
    validate_digest,
)
from .closure_v2 import closure_v2_implementation_digest
from .errors import IntegrityError
from .graph import ClaimGraph, DependencyClosure
from .models import (
    AcceptancePolicy,
    Artifact,
    Claim,
    EvidenceEdge,
    ProblemManifest,
    ReproducerEntry,
    ReproductionLevel,
    StrictModel,
    ValidatorRegistry,
    ValidatorResultChannel,
    ValidatorResultProtocol,
)
from .reproduction_v2 import BundleCommandV2
from .reproduction_v3 import reproduction_v3_issuer_implementation_digest
from .verification_operational_qualification_v2 import (
    MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES,
    OperationalQualificationCaseKindV2,
    OperationalQualificationCaseV2,
    OperationalQualificationCorpusBundleV2,
    OperationalQualificationCorpusInputArchiveV2,
    OperationalQualificationCorpusV2,
    OperationalInputSourceV2,
    OperationalSemanticOutcomeV2,
    import_operational_qualification_corpus_input_archive_v2,
)


GENERATED_GF2_SUCCESSOR_REVIEW_INPUT_V2_RECORD_TYPE: Final = (
    "proofgraph.generated-gf2-successor-review-input/2"
)
GENERATED_GF2_SUCCESSOR_REVIEW_INPUT_V2_STATUS: Final = "review-input-only"
GENERATED_GF2_NATIVE_DARWIN_PROFILE_ID: Final = (
    "proofgraph.native-darwin-arm64.gf2-positive-canary"
)
GENERATED_GF2_STATEMENT_KIND: Final = "core/FormalStatement@1"
GENERATED_GF2_DOMAIN_PACK_AND_VERSION: Final = "proofgraph.gf2@1"
GENERATED_GF2_REPRODUCTION_RUNNER_DESCRIPTOR_TYPE: Final = (
    "proofgraph.generated-gf2-reproduction-v3-runner/1"
)
GENERATED_GF2_REPRODUCTION_TOOLCHAIN_ENVIRONMENT_KEY: Final = (
    "PROOFGRAPH_GF2_TOOLCHAIN_DIGEST"
)
GENERATED_GF2_DEPENDENCY_AUDIT_CAPABILITY: Final = "core.audit.dependency"
MAX_GENERATED_GF2_SUCCESSOR_REVIEW_INPUT_V2_BYTES: Final = 4 * 1024 * 1024
_MAX_LAUNCHER_BYTES: Final = 1024 * 1024
_MAX_TEXT_BYTES: Final = 4096
_READ_CHUNK_BYTES: Final = 1024 * 1024
_PROFILE_RE = re.compile(r"\A[a-z0-9][A-Za-z0-9._-]{0,255}\Z")
_TOKEN_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,255}\Z")
_ALIAS_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z")


class GeneratedGF2SuccessorReviewInputV2Error(IntegrityError):
    """The successor input is malformed, misbound, or unsafe to publish."""


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _require_digest(value: object, *, field: str, draft: bool = False) -> None:
    if draft and value == "":
        return
    try:
        validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field, "must be a canonical SHA-256 digest") from exc


def _require_exact_model(value: object, expected_type: type[Any], *, field: str) -> Any:
    if type(value) is not expected_type:
        raise _schema_error(field, f"must be one exact {expected_type.__name__}")
    try:
        identity_field = getattr(expected_type, "IDENTITY_FIELD", None)
        if identity_field is not None:
            value.require_valid_digest()
        reparsed = expected_type.from_dict(value.to_dict())
    except Exception as exc:
        raise _schema_error(field, "must survive an exact canonical round-trip") from exc
    if reparsed != value:
        raise _schema_error(field, "changed during its canonical round-trip")
    return value


def _require_text(value: object, *, field: str, pattern: re.Pattern[str]) -> None:
    if (
        type(value) is not str
        or not value
        or value != value.strip()
        or len(value.encode("utf-8")) > _MAX_TEXT_BYTES
        or pattern.fullmatch(value) is None
    ):
        raise _schema_error(field, "has invalid bounded canonical syntax")


def _decode_launcher_payload(encoded: str, declared_size: int) -> bytes:
    if (
        type(encoded) is not str
        or type(declared_size) is not int
        or not 0 < declared_size <= _MAX_LAUNCHER_BYTES
        or len(encoded) != 4 * ((declared_size + 2) // 3)
    ):
        raise _schema_error(
            "GeneratedGF2SuccessorReviewInputV2.reproduction_runner_payload",
            "has an invalid size or base64 boundary",
        )
    try:
        payload = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError) as exc:
        raise _schema_error(
            "GeneratedGF2SuccessorReviewInputV2.reproduction_runner_payload_base64",
            "is not strict base64",
        ) from exc
    if (
        len(payload) != declared_size
        or base64.b64encode(payload).decode("ascii") != encoded
    ):
        raise _schema_error(
            "GeneratedGF2SuccessorReviewInputV2.reproduction_runner_payload_base64",
            "is not the canonical encoding of its declared bytes",
        )
    return payload


def _require_reproduction_projection(
    carriers: tuple[BundleCommand, ...],
    commands: tuple[BundleCommandV2, ...],
) -> None:
    if (
        type(carriers) is not tuple
        or not carriers
        or any(type(item) is not BundleCommand for item in carriers)
        or type(commands) is not tuple
        or len(commands) != len(carriers)
        or any(type(item) is not BundleCommandV2 for item in commands)
    ):
        raise _schema_error(
            "GeneratedGF2SuccessorReviewInputV2.reproduction_commands",
            "must be nonempty exact paired carrier/V2 arrays",
        )
    for index, carrier in enumerate(carriers):
        _require_exact_model(
            carrier,
            BundleCommand,
            field=(
                "GeneratedGF2SuccessorReviewInputV2."
                f"reproduction_carrier_commands[{index}]"
            ),
        )
    for index, command in enumerate(commands):
        _require_exact_model(
            command,
            BundleCommandV2,
            field=(
                "GeneratedGF2SuccessorReviewInputV2."
                f"reproduction_commands_v2[{index}]"
            ),
        )
    if len({item.command_digest for item in carriers}) != len(carriers) or len(
        {item.command_digest for item in commands}
    ) != len(commands):
        raise _schema_error(
            "GeneratedGF2SuccessorReviewInputV2.reproduction_commands",
            "must not contain duplicate command identities",
        )
    by_carrier = {item.command_digest: item for item in carriers}
    if set(by_carrier) != {item.carrier_command_digest for item in commands}:
        raise _schema_error(
            "GeneratedGF2SuccessorReviewInputV2.reproduction_commands",
            "has an inexact carrier/V2 identity projection",
        )
    if len({item.level for item in commands}) != len(commands):
        raise _schema_error(
            "GeneratedGF2SuccessorReviewInputV2.reproduction_commands_v2",
            "must have one command per reproduction level",
        )
    for command in commands:
        carrier = by_carrier[command.carrier_command_digest]
        for field, expected in (
            ("level", command.level),
            ("argv", command.argv_template),
            ("executable_digest", command.executable_digest),
            ("cwd", command.cwd),
            ("expected_exit_code", command.expected_exit_code),
            ("timeout_seconds", command.timeout_seconds),
            ("memory_bytes", command.memory_bytes),
            ("process_limit", command.process_limit),
        ):
            if getattr(carrier, field) != expected:
                raise _schema_error(
                    "GeneratedGF2SuccessorReviewInputV2.reproduction_commands",
                    f"differs at carrier projection field {field}",
                )


def generated_gf2_reproduction_runner_logical_digest_v2(
    *,
    source_digest: str,
    executable_digest: str,
    python_executable_digest: str,
) -> str:
    """Derive the exact generated-GF(2) logical runner identity."""

    for field, value in (
        ("source_digest", source_digest),
        ("executable_digest", executable_digest),
        ("python_executable_digest", python_executable_digest),
    ):
        _require_digest(value, field=field)
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "descriptor_type": (
                    GENERATED_GF2_REPRODUCTION_RUNNER_DESCRIPTOR_TYPE
                ),
                "source_digest": source_digest,
                "executable_digest": executable_digest,
                "python_executable_digest": python_executable_digest,
            }
        )
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class GeneratedGF2SuccessorReviewInputV2(StrictModel):
    """Canonical, digest-bearing, authority-inert successor review input."""

    IDENTITY_FIELD = "manifest_digest"

    schema_version: int = SCHEMA_VERSION
    manifest_digest: str = ""
    record_type: str = GENERATED_GF2_SUCCESSOR_REVIEW_INPUT_V2_RECORD_TYPE
    target_profile_id: str
    target_profile_version: int
    problem_manifest: ProblemManifest
    problem_manifest_digest: str
    validator_registry: ValidatorRegistry
    acceptance_policy: AcceptancePolicy
    statement_artifact: Artifact
    operational_corpus_digest: str
    operational_corpus_input_archive_digest: str
    operational_corpus_input_archive_size_bytes: int
    closure_v2_implementation_digest: str
    dependency_audit_workflow_implementation_digest: str
    dependency_audit_adapter_digest: str
    reproduction_v3_issuer_implementation_digest: str
    reproduction_v3_runner_source_digest: str
    reproduction_runner_digest: str
    reproduction_runner_python_executable_digest: str
    reproduction_runner_executable_alias: str
    reproduction_runner_executable_digest: str
    reproduction_runner_payload_size_bytes: int
    reproduction_runner_payload_base64: str
    reproduction_carrier_commands: tuple[BundleCommand, ...]
    reproduction_commands_v2: tuple[BundleCommandV2, ...]
    runtime_toolchain_manifest_digest: str
    authority_effect: str = "none"
    status: str = GENERATED_GF2_SUCCESSOR_REVIEW_INPUT_V2_STATUS
    blocking_issues: tuple[str, ...]
    qualification_created: bool = False
    semantic_approval_created: bool = False
    deployment_review_created: bool = False
    owner_approval_created: bool = False
    activation_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != GENERATED_GF2_SUCCESSOR_REVIEW_INPUT_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact V2 type")
        _require_digest(self.manifest_digest, field=f"{name}.manifest_digest", draft=True)
        if self.target_profile_id != GENERATED_GF2_NATIVE_DARWIN_PROFILE_ID:
            raise _schema_error(
                f"{name}.target_profile_id",
                "is not the generated-GF(2) native-Darwin profile",
            )
        _require_text(
            self.target_profile_id,
            field=f"{name}.target_profile_id",
            pattern=_PROFILE_RE,
        )
        if type(self.target_profile_version) is not int or self.target_profile_version <= 0:
            raise _schema_error(
                f"{name}.target_profile_version", "must be a positive integer"
            )

        problem = _require_exact_model(
            self.problem_manifest, ProblemManifest, field=f"{name}.problem_manifest"
        )
        registry = _require_exact_model(
            self.validator_registry, ValidatorRegistry, field=f"{name}.validator_registry"
        )
        policy = _require_exact_model(
            self.acceptance_policy, AcceptancePolicy, field=f"{name}.acceptance_policy"
        )
        statement = _require_exact_model(
            self.statement_artifact, Artifact, field=f"{name}.statement_artifact"
        )
        _require_digest(self.problem_manifest_digest, field=f"{name}.problem_manifest_digest")
        if self.problem_manifest_digest != sha256_digest(
            canonical_json_bytes(problem.to_dict())
        ):
            raise _schema_error(
                f"{name}.problem_manifest_digest", "does not bind the retained manifest"
            )
        if (
            policy.validator_registry_digest != registry.digest
            or problem.acceptance_policy_digest != policy.digest
        ):
            raise _schema_error(name, "has an inexact manifest/policy/registry chain")
        if (
            statement.kind != GENERATED_GF2_STATEMENT_KIND
            or statement.problem_version != problem.version
            or statement.domain_pack_and_version
            != GENERATED_GF2_DOMAIN_PACK_AND_VERSION
            or statement.declared_trust_requirements.get(
                "acceptance_policy_digest"
            )
            != policy.digest
        ):
            raise _schema_error(
                f"{name}.statement_artifact",
                "does not bind the retained problem and acceptance policy",
            )
        scope = statement.logical_scope
        target_region = problem.parameters.get("target_region")
        scope_payload = scope.scope_payload if scope is not None else None
        if (
            scope is None
            or scope.domain_pack_and_version != statement.domain_pack_and_version
            or scope.normalized_scope_digest != statement.payload_digest
            or sha256_digest(canonical_json_bytes(scope.scope_payload))
            != statement.payload_digest
            or not isinstance(target_region, Mapping)
            or target_region.get("instance_payload_digest")
            != statement.payload_digest
            or target_region.get("scope_type")
            != "exact-gf2-linear-system-v1"
            or not isinstance(scope_payload, Mapping)
            or target_region.get("row_count") != scope_payload.get("row_count")
            or target_region.get("column_count")
            != scope_payload.get("column_count")
        ):
            raise _schema_error(
                f"{name}.statement_artifact",
                "does not bind the exact GF(2) payload, scope, domain, and target region",
            )
        specification_hash = problem.formal_target.get("specification_hash")
        if (
            problem.source.get("statement_snapshot") != "instance.json"
            or statement.provenance.get("package_id") != problem.id
            or specification_hash
            != statement.declared_trust_requirements.get("semantic_fingerprint")
            or specification_hash
            != statement.provenance.get("semantic_fingerprint")
        ):
            raise _schema_error(
                f"{name}.statement_artifact",
                "does not bind the problem's exact semantic target",
            )

        for field in (
            "operational_corpus_digest",
            "operational_corpus_input_archive_digest",
            "closure_v2_implementation_digest",
            "dependency_audit_workflow_implementation_digest",
            "dependency_audit_adapter_digest",
            "reproduction_v3_issuer_implementation_digest",
            "reproduction_v3_runner_source_digest",
            "reproduction_runner_digest",
            "reproduction_runner_python_executable_digest",
            "reproduction_runner_executable_digest",
            "runtime_toolchain_manifest_digest",
        ):
            _require_digest(getattr(self, field), field=f"{name}.{field}")
        registry_implementations = tuple(
            item.implementation_digest for item in registry.validator_entries
        )
        if registry_implementations.count(self.closure_v2_implementation_digest) != 1:
            raise _schema_error(
                f"{name}.closure_v2_implementation_digest",
                "must identify exactly one retained validator entry",
            )
        if (
            registry_implementations.count(
                self.dependency_audit_workflow_implementation_digest
            )
            != 1
        ):
            raise _schema_error(
                f"{name}.dependency_audit_workflow_implementation_digest",
                "must identify exactly one retained validator entry",
            )
        if (
            type(self.operational_corpus_input_archive_size_bytes) is not int
            or not 0 < self.operational_corpus_input_archive_size_bytes
            <= MAX_OPERATIONAL_QUALIFICATION_CORPUS_INPUT_ARCHIVE_V2_BYTES
        ):
            raise _schema_error(
                f"{name}.operational_corpus_input_archive_size_bytes",
                "is outside the corpus archive byte boundary",
            )
        _require_text(
            self.reproduction_runner_executable_alias,
            field=f"{name}.reproduction_runner_executable_alias",
            pattern=_ALIAS_RE,
        )
        launcher = _decode_launcher_payload(
            self.reproduction_runner_payload_base64,
            self.reproduction_runner_payload_size_bytes,
        )
        if sha256_digest(launcher) != self.reproduction_runner_executable_digest:
            raise _schema_error(
                f"{name}.reproduction_runner_executable_digest",
                "does not bind the retained launcher payload",
            )
        if self.reproduction_runner_digest != (
            generated_gf2_reproduction_runner_logical_digest_v2(
                source_digest=self.reproduction_v3_runner_source_digest,
                executable_digest=self.reproduction_runner_executable_digest,
                python_executable_digest=(
                    self.reproduction_runner_python_executable_digest
                ),
            )
        ):
            raise _schema_error(
                f"{name}.reproduction_runner_digest",
                "does not derive from the retained source, launcher, and Python executable",
            )

        _require_reproduction_projection(
            self.reproduction_carrier_commands, self.reproduction_commands_v2
        )
        if any(
            dict(command.environment)
            != {
                GENERATED_GF2_REPRODUCTION_TOOLCHAIN_ENVIRONMENT_KEY: (
                    self.runtime_toolchain_manifest_digest
                )
            }
            for command in self.reproduction_commands_v2
        ):
            raise _schema_error(
                f"{name}.reproduction_commands_v2",
                "must bind only the exact runtime toolchain environment",
            )
        if any(
            command.executable_alias != self.reproduction_runner_executable_alias
            or command.executable_digest != self.reproduction_runner_executable_digest
            for command in self.reproduction_commands_v2
        ) or any(
            command.executable_digest != self.reproduction_runner_executable_digest
            for command in self.reproduction_carrier_commands
        ):
            raise _schema_error(
                f"{name}.reproduction_commands",
                "do not bind the retained physical runner executable",
            )
        command_by_level = {
            item.level: item.command_digest for item in self.reproduction_commands_v2
        }
        reproducer_by_level: dict[ReproductionLevel, ReproducerEntry] = {}
        for entry in registry.reproducer_entries:
            if entry.level in reproducer_by_level:
                raise _schema_error(
                    f"{name}.validator_registry.reproducer_entries",
                    "contains duplicate reproduction levels",
                )
            reproducer_by_level[entry.level] = entry
        if set(reproducer_by_level) != set(command_by_level):
            raise _schema_error(
                f"{name}.validator_registry.reproducer_entries",
                "does not exactly cover the retained reproduction commands",
            )
        for level, command_digest in command_by_level.items():
            entry = reproducer_by_level[level]
            if (
                entry.runner_digest != self.reproduction_runner_digest
                or entry.allowed_command_digests != (command_digest,)
                or entry.implementation_digest
                != self.reproduction_v3_issuer_implementation_digest
                or entry.toolchain_digest != self.runtime_toolchain_manifest_digest
            ):
                raise _schema_error(
                    f"{name}.validator_registry.reproducer_entries",
                    "differs from the retained runner, command, issuer, or toolchain",
                )

        if self.authority_effect != "none":
            raise _schema_error(f"{name}.authority_effect", "must be exactly 'none'")
        if self.status != GENERATED_GF2_SUCCESSOR_REVIEW_INPUT_V2_STATUS:
            raise _schema_error(f"{name}.status", "must remain review-input-only")
        if (
            type(self.blocking_issues) is not tuple
            or not self.blocking_issues
            or self.blocking_issues != tuple(sorted(set(self.blocking_issues)))
        ):
            raise _schema_error(
                f"{name}.blocking_issues",
                "must be a nonempty sorted unique token array",
            )
        for issue in self.blocking_issues:
            _require_text(issue, field=f"{name}.blocking_issues", pattern=_TOKEN_RE)
        if any(
            (
                self.qualification_created,
                self.semantic_approval_created,
                self.deployment_review_created,
                self.owner_approval_created,
                self.activation_created,
            )
        ):
            raise _schema_error(name, "must not create any authority-stage record")

    @property
    def reproduction_runner_payload(self) -> bytes:
        return _decode_launcher_payload(
            self.reproduction_runner_payload_base64,
            self.reproduction_runner_payload_size_bytes,
        )


def _audit_identity_from_corpus(
    corpus: OperationalQualificationCorpusV2,
    *,
    audit_adapter_digest: str,
) -> str:
    audit_entries = tuple(
        item
        for item in corpus.validator_registry.validator_entries
        if item.capability == GENERATED_GF2_DEPENDENCY_AUDIT_CAPABILITY
    )
    if len(audit_entries) != 1:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "operational registry must contain exactly one dependency-audit capability"
        )
    entry = audit_entries[0]
    workflows = tuple(
        item
        for item in corpus.workflow_specs
        if item.digest == entry.implementation_digest
    )
    if (
        len(workflows) != 1
        or workflows[0].validator_digest != entry.validator_digest
        or workflows[0].toolchain_digest != entry.toolchain_digest
        or len(workflows[0].command_spec_digests) != 1
    ):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "dependency-audit capability does not bind one exact workflow"
        )
    workflow = workflows[0]
    commands = {
        item.digest: item for item in corpus.command_specs
    }
    command = commands.get(workflow.command_spec_digests[0])
    if (
        command is None
        or command.stage != "dependency_audit"
        or command.stage_implementation_digest != audit_adapter_digest
        or command.argv_template
        != (
            "python3",
            "-I",
            "-S",
            "-B",
            "{audit_program}",
            "{audit_subject_envelope}",
            "{audit_root_claim_envelope}",
            "{audit_supporting_edge_envelope}",
        )
        or dict(command.input_layout)
        != {
            "audit_program": "dependency-audit-v2.py",
            "audit_root_claim_envelope": "root-claim.json",
            "audit_subject_envelope": "dependency-closure.json",
            "audit_supporting_edge_envelope": "supporting-edge.json",
        }
        or dict(command.fixed_input_digests)
        != {"audit_program": audit_adapter_digest}
        or command.dynamic_input_roles
        != (
            "audit_root_claim_envelope",
            "audit_subject_envelope",
            "audit_supporting_edge_envelope",
        )
        or command.required_upstream_bindings
        or command.passive_input_roles
        or command.result_channel is not ValidatorResultChannel.STDOUT
        or command.result_protocol
        is not ValidatorResultProtocol.CANONICAL_JSON_INLINE
    ):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "dependency-audit command does not bind the exact three-record adapter route"
        )
    stage_named_commands = tuple(
        item
        for item in corpus.command_specs
        if item.stage == "dependency_audit"
    )
    if stage_named_commands != (command,):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "dependency-audit stage label is duplicated or capability-unbound"
        )
    workflow_entries = tuple(
        item
        for item in corpus.validator_registry.validator_entries
        if item.implementation_digest == workflow.digest
    )
    if workflow_entries != (entry,):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "dependency-audit workflow is shared with another registry capability"
        )
    return workflow.digest


def _single_case_input(
    case: OperationalQualificationCaseV2,
    *,
    role: str,
) -> Any:
    selected = tuple(item for item in case.inputs if item.role == role)
    if len(selected) != 1:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            f"operational artifact case must contain exactly one {role!r} input"
        )
    return selected[0]


def _single_case_input_digest(
    case: OperationalQualificationCaseV2,
    *,
    role: str,
) -> str:
    return _single_case_input(case, role=role).payload_digest


def _parse_exact_corpus_record(
    payload: bytes,
    expected_type: type[Any],
    *,
    label: str,
) -> Any:
    try:
        decoded = json.loads(payload.decode("utf-8", errors="strict"))
        record = expected_type.from_dict(decoded)
        record.require_valid_digest()
        canonical = canonical_json_bytes(record.to_dict())
    except Exception as exc:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            f"operational corpus {label} is not one exact digest-valid record"
        ) from exc
    if canonical != payload:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            f"operational corpus {label} is not canonical"
        )
    return record


def _review_audit_corpus_binding(
    manifest: GeneratedGF2SuccessorReviewInputV2,
    bundle: OperationalQualificationCorpusBundleV2,
) -> None:
    corpus = bundle.corpus
    audit_entries = tuple(
        item
        for item in corpus.validator_registry.validator_entries
        if item.capability == GENERATED_GF2_DEPENDENCY_AUDIT_CAPABILITY
    )
    if len(audit_entries) != 1:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "operational corpus lacks one exact dependency-audit capability"
        )
    workflow_digest = audit_entries[0].implementation_digest
    workflows = tuple(
        item for item in corpus.workflow_specs if item.digest == workflow_digest
    )
    if len(workflows) != 1 or len(workflows[0].command_spec_digests) != 1:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "operational dependency audit does not use one exact command"
        )
    command_digest = workflows[0].command_spec_digests[0]
    cases = tuple(
        item for item in corpus.cases if item.workflow_spec_digest == workflow_digest
    )
    by_kind = {item.case_kind: item for item in cases}
    if (
        len(cases) != len(OperationalQualificationCaseKindV2)
        or len(by_kind) != len(OperationalQualificationCaseKindV2)
        or any(item.command_spec_digest != command_digest for item in cases)
        or {item.case_id for item in cases}
        != {
            f"gf2-positive.dependency-audit.{kind.value}"
            for kind in OperationalQualificationCaseKindV2
        }
    ):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "operational corpus has an inexact dependency-audit case matrix"
        )

    expected_inputs = {
        "audit_program": (
            "dependency-audit-v2.py",
            OperationalInputSourceV2.FIXED,
        ),
        "audit_root_claim_envelope": (
            "root-claim.json",
            OperationalInputSourceV2.DYNAMIC,
        ),
        "audit_subject_envelope": (
            "dependency-closure.json",
            OperationalInputSourceV2.DYNAMIC,
        ),
        "audit_supporting_edge_envelope": (
            "supporting-edge.json",
            OperationalInputSourceV2.DYNAMIC,
        ),
    }
    for case in cases:
        inputs = {item.role: item for item in case.inputs}
        if set(inputs) != set(expected_inputs):
            raise GeneratedGF2SuccessorReviewInputV2Error(
                "dependency-audit case has an inexact input role set"
            )
        for role, (relative_path, source) in expected_inputs.items():
            item = inputs[role]
            if item.relative_path != relative_path or item.source is not source:
                raise GeneratedGF2SuccessorReviewInputV2Error(
                    "dependency-audit case substitutes an input path or source class"
                )
        if (
            inputs["audit_program"].payload_digest
            != manifest.dependency_audit_adapter_digest
        ):
            raise GeneratedGF2SuccessorReviewInputV2Error(
                "dependency-audit case substitutes its adapter bytes"
            )

    accepted = by_kind[OperationalQualificationCaseKindV2.ACCEPTED]
    rejected = by_kind[OperationalQualificationCaseKindV2.ORDINARY_REJECTED]
    malformed = by_kind[
        OperationalQualificationCaseKindV2.MALFORMED_FAIL_CLOSED
    ]
    for role in (
        "audit_root_claim_envelope",
        "audit_supporting_edge_envelope",
    ):
        observed = {_single_case_input_digest(item, role=role) for item in cases}
        if len(observed) != 1:
            raise GeneratedGF2SuccessorReviewInputV2Error(
                "dependency-audit cases do not share one exact Claim/edge pair"
            )

    blobs = {item.payload_digest: item.payload for item in bundle.blobs}
    try:
        claim_payload = blobs[
            _single_case_input_digest(
                accepted, role="audit_root_claim_envelope"
            )
        ]
        edge_payload = blobs[
            _single_case_input_digest(
                accepted, role="audit_supporting_edge_envelope"
            )
        ]
        accepted_subject_payload = blobs[
            _single_case_input_digest(accepted, role="audit_subject_envelope")
        ]
        rejected_subject_payload = blobs[
            _single_case_input_digest(rejected, role="audit_subject_envelope")
        ]
        malformed_subject_payload = blobs[
            _single_case_input_digest(malformed, role="audit_subject_envelope")
        ]
    except KeyError as exc:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "dependency-audit case input is absent from the retained archive"
        ) from exc

    claim = _parse_exact_corpus_record(claim_payload, Claim, label="audit Claim")
    expected_claim = Claim(
        problem_version=manifest.problem_manifest.version,
        kind="existence",
        statement_artifact_digest=manifest.statement_artifact.artifact_digest,
        logical_scope=manifest.statement_artifact.logical_scope,
    ).with_digest()
    if claim != expected_claim:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "dependency-audit Claim differs from the retained GF(2) root statement"
        )
    edge = _parse_exact_corpus_record(
        edge_payload,
        EvidenceEdge,
        label="audit EvidenceEdge",
    )

    artifact_commands = {
        item.digest for item in corpus.command_specs if item.stage == "artifact_binding"
    }
    accepted_evidence_subjects = {
        item.subject_digest
        for item in corpus.cases
        if item.command_spec_digest in artifact_commands
        and item.case_kind is OperationalQualificationCaseKindV2.ACCEPTED
        and item.subject_digest != manifest.statement_artifact.artifact_digest
    }
    if (
        len(accepted_evidence_subjects) != 1
        or edge.kind != "verified_by"
        or edge.parent_claim_digest != claim.claim_digest
        or edge.child_claim_digests
        or edge.evidence_artifact_digests
        != (next(iter(accepted_evidence_subjects)),)
        or edge.assembly_artifact_digest is not None
        or edge.coverage_obligation_digest is not None
    ):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "dependency-audit edge differs from the accepted GF(2) solution leaf"
        )

    accepted_subject = _parse_exact_corpus_record(
        accepted_subject_payload,
        DependencyClosure,
        label="accepted audit DependencyClosure",
    )
    expected_subject = ClaimGraph((claim,), (edge,)).dependency_closure(
        root_claim_digest=claim.claim_digest,
        selected_edges={claim.claim_digest: edge.edge_digest},
    )
    rejected_subject = _parse_exact_corpus_record(
        rejected_subject_payload,
        DependencyClosure,
        label="rejected audit DependencyClosure",
    )
    expected_rejected_subject = DependencyClosure(
        root_claim_digest=claim.claim_digest,
        claim_digests=(claim.claim_digest,),
        edge_digests=(edge.edge_digest,),
        artifact_digests=(claim.statement_artifact_digest,),
        child_closure_digests=(),
    ).with_digest()
    if (
        accepted_subject != expected_subject
        or rejected_subject != expected_rejected_subject
        or accepted.subject_digest != expected_subject.digest
        or rejected.subject_digest != expected_rejected_subject.digest
        or malformed.subject_digest != expected_subject.digest
        or malformed_subject_payload != b"{"
    ):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "dependency-audit subjects differ from the exact positive/negative/malformed routes"
        )

    expected_outcomes = {
        OperationalQualificationCaseKindV2.ACCEPTED: (
            0,
            "succeeded",
            OperationalSemanticOutcomeV2.ACCEPTED_TRUE,
        ),
        OperationalQualificationCaseKindV2.ORDINARY_REJECTED: (
            0,
            "succeeded",
            OperationalSemanticOutcomeV2.REJECTED_FALSE,
        ),
        OperationalQualificationCaseKindV2.MALFORMED_FAIL_CLOSED: (
            2,
            "failed",
            OperationalSemanticOutcomeV2.PROCESS_REJECTED,
        ),
    }
    if any(
        (
            case.expected_exit_code,
            case.expected_exit_status,
            case.expected_semantic_outcome,
        )
        != expected_outcomes[case.case_kind]
        or case.expected_timed_out
        or case.result_relative_path is not None
        for case in cases
    ):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "dependency-audit cases have inexact process or semantic expectations"
        )


def _review_statement_corpus_binding(
    manifest: GeneratedGF2SuccessorReviewInputV2,
    bundle: OperationalQualificationCorpusBundleV2,
) -> None:
    statement = manifest.statement_artifact
    scope = statement.logical_scope
    if scope is None:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "retained GF(2) statement has no exact logical scope"
        )
    envelope_payload = canonical_json_bytes(statement.to_dict())
    envelope_digest = sha256_digest(envelope_payload)
    statement_payload = canonical_json_bytes(scope.scope_payload)
    if sha256_digest(statement_payload) != statement.payload_digest:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "retained GF(2) statement scope bytes differ from its payload identity"
        )
    blobs = {item.payload_digest: item.payload for item in bundle.blobs}
    if (
        blobs.get(envelope_digest) != envelope_payload
        or blobs.get(statement.payload_digest) != statement_payload
    ):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "operational corpus does not retain the exact statement envelope and payload"
        )

    corpus = bundle.corpus
    artifact_commands = {
        item.digest for item in corpus.command_specs if item.stage == "artifact_binding"
    }
    artifact_cases = tuple(
        item for item in corpus.cases if item.command_spec_digest in artifact_commands
    )
    if not artifact_commands or not artifact_cases:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "operational corpus has no artifact-binding statement exercise"
        )
    for case in artifact_cases:
        if (
            _single_case_input_digest(case, role="statement_envelope")
            != envelope_digest
            or _single_case_input_digest(case, role="problem_input")
            != statement.payload_digest
        ):
            raise GeneratedGF2SuccessorReviewInputV2Error(
                "an operational artifact case substitutes the retained statement"
            )

    requirements = tuple(
        item
        for item in manifest.acceptance_policy.artifact_validation_requirements
        if item.artifact_kind == GENERATED_GF2_STATEMENT_KIND
    )
    if len(requirements) != 1 or not requirements[0].required_capabilities:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "acceptance policy lacks one exact statement validation requirement"
        )
    entries = {
        item.capability: item for item in manifest.validator_registry.validator_entries
    }
    try:
        statement_workflows = {
            entries[capability].implementation_digest
            for capability in requirements[0].required_capabilities
        }
    except KeyError as exc:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "statement policy names a missing validator capability"
        ) from exc
    accepted_statement_cases = tuple(
        item
        for item in artifact_cases
        if item.case_kind is OperationalQualificationCaseKindV2.ACCEPTED
        and item.workflow_spec_digest in statement_workflows
    )
    if {
        item.workflow_spec_digest for item in accepted_statement_cases
    } != statement_workflows:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "operational corpus does not accept the retained statement on every required route"
        )
    for case in accepted_statement_cases:
        if (
            _single_case_input_digest(case, role="artifact_envelope")
            != envelope_digest
            or _single_case_input_digest(case, role="artifact_payload")
            != statement.payload_digest
        ):
            raise GeneratedGF2SuccessorReviewInputV2Error(
                "an accepted statement case exercises a substituted artifact"
            )


def _review_reproduction_corpus_binding(
    manifest: GeneratedGF2SuccessorReviewInputV2,
    corpus: OperationalQualificationCorpusV2,
) -> None:
    explicit = corpus.reproducer_executable_bindings
    if type(explicit) is not tuple or len(explicit) != 1:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "operational corpus must retain one explicit GF(2) reproducer binding"
        )
    binding = explicit[0]
    if (
        binding.runner_digest != manifest.reproduction_runner_digest
        or binding.executable_alias
        != manifest.reproduction_runner_executable_alias
        or binding.executable_digest
        != manifest.reproduction_runner_executable_digest
        or dict(corpus.reproduction_only_checker_bindings)
        != {
            manifest.reproduction_runner_executable_alias: (
                manifest.reproduction_runner_executable_digest
            )
        }
    ):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "operational corpus substitutes the logical or physical reproduction runner"
        )


def review_generated_gf2_successor_review_input_v2(
    manifest: GeneratedGF2SuccessorReviewInputV2,
    *,
    corpus_archive: OperationalQualificationCorpusInputArchiveV2,
    expected_dependency_audit_adapter_digest: str,
    expected_reproduction_v3_runner_source_digest: str,
) -> OperationalQualificationCorpusBundleV2:
    """Recheck one manifest against its archive and the current code identities.

    A successful review only establishes exact input consistency.  It is not a
    semantic judgment and has no authority effect.
    """

    if type(manifest) is not GeneratedGF2SuccessorReviewInputV2:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor review requires one exact manifest"
        )
    try:
        manifest.require_valid_digest()
        reparsed = GeneratedGF2SuccessorReviewInputV2.from_dict(manifest.to_dict())
        validate_digest(expected_dependency_audit_adapter_digest)
        validate_digest(expected_reproduction_v3_runner_source_digest)
    except Exception as exc:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor review manifest or expected implementation identity is invalid"
        ) from exc
    if reparsed != manifest:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor review manifest changed during canonical reparse"
        )
    if type(corpus_archive) is not OperationalQualificationCorpusInputArchiveV2:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor review requires one exact corpus archive"
        )
    try:
        bundle = import_operational_qualification_corpus_input_archive_v2(
            corpus_archive
        )
    except Exception as exc:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor corpus archive did not survive exact import review"
        ) from exc
    if (
        manifest.operational_corpus_input_archive_digest
        != corpus_archive.archive_digest
        or manifest.operational_corpus_input_archive_size_bytes
        != corpus_archive.size_bytes
        or manifest.operational_corpus_digest != corpus_archive.corpus_digest
        or manifest.operational_corpus_digest != bundle.corpus.corpus_digest
        or manifest.validator_registry != bundle.corpus.validator_registry
        or manifest.acceptance_policy != bundle.corpus.acceptance_policy
    ):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest differs from its operational corpus companion"
        )
    _review_statement_corpus_binding(manifest, bundle)
    _review_audit_corpus_binding(manifest, bundle)
    _review_reproduction_corpus_binding(manifest, bundle.corpus)
    current_closure = closure_v2_implementation_digest()
    current_issuer = reproduction_v3_issuer_implementation_digest()
    if (
        manifest.closure_v2_implementation_digest != current_closure
        or manifest.reproduction_v3_issuer_implementation_digest != current_issuer
        or manifest.dependency_audit_adapter_digest
        != expected_dependency_audit_adapter_digest
        or manifest.reproduction_v3_runner_source_digest
        != expected_reproduction_v3_runner_source_digest
    ):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest does not bind the current implementation identities"
        )
    audit_workflow = _audit_identity_from_corpus(
        bundle.corpus,
        audit_adapter_digest=expected_dependency_audit_adapter_digest,
    )
    if (
        audit_workflow
        != manifest.dependency_audit_workflow_implementation_digest
    ):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest binds a different dependency-audit workflow"
        )
    if bundle.corpus.authority_internal_validator_implementation_digests != (
        current_closure,
    ):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor corpus does not exactly partition the current closure validator"
        )
    return bundle


def compose_generated_gf2_successor_review_input_v2(
    *,
    target_profile_id: str,
    target_profile_version: int,
    problem_manifest: ProblemManifest,
    problem_manifest_digest: str,
    validator_registry: ValidatorRegistry,
    acceptance_policy: AcceptancePolicy,
    statement_artifact: Artifact,
    corpus_archive: OperationalQualificationCorpusInputArchiveV2,
    dependency_audit_adapter_payload: bytes,
    reproduction_v3_runner_source_digest: str,
    reproduction_runner_digest: str,
    reproduction_runner_python_executable_digest: str,
    reproduction_runner_executable_alias: str,
    reproduction_runner_executable_payload: bytes,
    reproduction_carrier_commands: tuple[BundleCommand, ...],
    reproduction_commands_v2: tuple[BundleCommandV2, ...],
    runtime_toolchain_manifest_digest: str,
    blocking_issues: tuple[str, ...],
) -> GeneratedGF2SuccessorReviewInputV2:
    """Compose and fully cross-review one current, authority-inert input."""

    if type(dependency_audit_adapter_payload) is not bytes or not dependency_audit_adapter_payload:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "dependency-audit adapter payload must be exact nonempty bytes"
        )
    if (
        type(reproduction_runner_executable_payload) is not bytes
        or not reproduction_runner_executable_payload
        or len(reproduction_runner_executable_payload) > _MAX_LAUNCHER_BYTES
    ):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "reproduction launcher payload is absent or excessive"
        )
    audit_adapter_digest = sha256_digest(dependency_audit_adapter_payload)
    try:
        bundle = import_operational_qualification_corpus_input_archive_v2(
            corpus_archive
        )
        audit_workflow_digest = _audit_identity_from_corpus(
            bundle.corpus,
            audit_adapter_digest=audit_adapter_digest,
        )
    except Exception as exc:
        if isinstance(exc, GeneratedGF2SuccessorReviewInputV2Error):
            raise
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "operational corpus companion is malformed"
        ) from exc
    manifest = GeneratedGF2SuccessorReviewInputV2(
        target_profile_id=target_profile_id,
        target_profile_version=target_profile_version,
        problem_manifest=problem_manifest,
        problem_manifest_digest=problem_manifest_digest,
        validator_registry=validator_registry,
        acceptance_policy=acceptance_policy,
        statement_artifact=statement_artifact,
        operational_corpus_digest=corpus_archive.corpus_digest,
        operational_corpus_input_archive_digest=corpus_archive.archive_digest,
        operational_corpus_input_archive_size_bytes=corpus_archive.size_bytes,
        closure_v2_implementation_digest=closure_v2_implementation_digest(),
        dependency_audit_workflow_implementation_digest=audit_workflow_digest,
        dependency_audit_adapter_digest=audit_adapter_digest,
        reproduction_v3_issuer_implementation_digest=(
            reproduction_v3_issuer_implementation_digest()
        ),
        reproduction_v3_runner_source_digest=reproduction_v3_runner_source_digest,
        reproduction_runner_digest=reproduction_runner_digest,
        reproduction_runner_python_executable_digest=(
            reproduction_runner_python_executable_digest
        ),
        reproduction_runner_executable_alias=reproduction_runner_executable_alias,
        reproduction_runner_executable_digest=sha256_digest(
            reproduction_runner_executable_payload
        ),
        reproduction_runner_payload_size_bytes=len(
            reproduction_runner_executable_payload
        ),
        reproduction_runner_payload_base64=base64.b64encode(
            reproduction_runner_executable_payload
        ).decode("ascii"),
        reproduction_carrier_commands=reproduction_carrier_commands,
        reproduction_commands_v2=reproduction_commands_v2,
        runtime_toolchain_manifest_digest=runtime_toolchain_manifest_digest,
        blocking_issues=blocking_issues,
    ).with_digest()
    review_generated_gf2_successor_review_input_v2(
        manifest,
        corpus_archive=corpus_archive,
        expected_dependency_audit_adapter_digest=audit_adapter_digest,
        expected_reproduction_v3_runner_source_digest=(
            reproduction_v3_runner_source_digest
        ),
    )
    return manifest


def generated_gf2_successor_review_input_v2_bytes(
    manifest: GeneratedGF2SuccessorReviewInputV2,
) -> bytes:
    if type(manifest) is not GeneratedGF2SuccessorReviewInputV2:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor serializer requires one exact manifest"
        )
    try:
        manifest.require_valid_digest()
        payload = canonical_json_bytes(manifest.to_dict())
        reparsed = parse_generated_gf2_successor_review_input_v2(payload)
    except Exception as exc:
        if isinstance(exc, GeneratedGF2SuccessorReviewInputV2Error):
            raise
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest cannot be serialized canonically"
        ) from exc
    if reparsed != manifest or len(payload) > MAX_GENERATED_GF2_SUCCESSOR_REVIEW_INPUT_V2_BYTES:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest differs after serialization or exceeds its byte cap"
        )
    return payload


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if type(key) is not str or key in result:
            raise GeneratedGF2SuccessorReviewInputV2Error(
                "successor manifest contains duplicate or non-string object keys"
            )
        result[key] = value
    return result


def parse_generated_gf2_successor_review_input_v2(
    payload: bytes,
) -> GeneratedGF2SuccessorReviewInputV2:
    """Parse one bounded exact canonical successor manifest."""

    if (
        type(payload) is not bytes
        or not payload
        or len(payload) > MAX_GENERATED_GF2_SUCCESSOR_REVIEW_INPUT_V2_BYTES
    ):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest payload is absent or excessive"
        )
    try:
        decoded = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_unique_object,
            parse_float=lambda _value: (_ for _ in ()).throw(
                ValueError("floats are forbidden")
            ),
            parse_constant=lambda _value: (_ for _ in ()).throw(
                ValueError("non-finite values are forbidden")
            ),
        )
    except GeneratedGF2SuccessorReviewInputV2Error:
        raise
    except (UnicodeError, ValueError, RecursionError, MemoryError) as exc:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest is not strict UTF-8 JSON"
        ) from exc
    try:
        canonical = canonical_json_bytes(decoded)
    except Exception as exc:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest cannot be represented as bounded canonical JSON"
        ) from exc
    if type(decoded) is not dict or canonical != payload:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest is not one canonical JSON object"
        )
    try:
        manifest = GeneratedGF2SuccessorReviewInputV2.from_dict(decoded)
    except Exception as exc:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest schema or record digest is invalid"
        ) from exc
    if canonical_json_bytes(manifest.to_dict()) != payload:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest changed during exact schema parsing"
        )
    return manifest


def _parent_identity(value: os.stat_result) -> tuple[int, ...]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_uid,
        value.st_gid,
    )


def _file_identity(value: os.stat_result) -> tuple[int, ...]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_uid,
        value.st_gid,
        value.st_nlink,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def _require_safe_parent(value: os.stat_result, *, current_owner: bool) -> None:
    if (
        not stat.S_ISDIR(value.st_mode)
        or value.st_uid not in {0, os.geteuid()}
        or value.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        or (current_owner and value.st_uid != os.geteuid())
    ):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest parent must be trusted and not shared-writable"
        )


def _path_parent(path: object) -> tuple[Path, str, os.stat_result]:
    if (
        type(path) is not type(Path())
        or not path.is_absolute()
        or path.as_posix().startswith("//")
        or ".." in path.parts
        or path.name in {"", ".", ".."}
    ):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest path must be one exact absolute Path"
        )
    parent = path.parent
    cursor = Path(parent.anchor)
    try:
        observed = os.lstat(cursor)
        for component in parent.parts[1:]:
            cursor = cursor / component
            observed = os.lstat(cursor)
            if stat.S_ISLNK(observed.st_mode):
                raise GeneratedGF2SuccessorReviewInputV2Error(
                    "successor manifest path contains a symbolic-link parent"
                )
    except GeneratedGF2SuccessorReviewInputV2Error:
        raise
    except OSError as exc:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest parent is unavailable"
        ) from exc
    if not stat.S_ISDIR(observed.st_mode):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest parent is not a directory"
        )
    return parent, path.name, observed


def _open_parent(path: object, *, current_owner: bool) -> tuple[Path, str, int, tuple[int, ...]]:
    parent, name, by_path = _path_parent(path)
    _require_safe_parent(by_path, current_owner=current_owner)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(parent, flags)
        require_no_extended_darwin_acl_v2(
            descriptor, label="successor manifest parent"
        )
        by_descriptor = os.fstat(descriptor)
        _require_safe_parent(by_descriptor, current_owner=current_owner)
    except GeneratedGF2SuccessorReviewInputV2Error:
        if descriptor is not None:
            os.close(descriptor)
        raise
    except Exception as exc:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest parent could not be opened safely"
        ) from exc
    if _parent_identity(by_descriptor) != _parent_identity(by_path):
        os.close(descriptor)
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest parent changed while opening"
        )
    return parent, name, descriptor, _parent_identity(by_descriptor)


def _require_parent_stable(parent: Path, descriptor: int, identity: tuple[int, ...]) -> None:
    _parent, _name, by_path = _path_parent(parent / "stability-check")
    by_descriptor = os.fstat(descriptor)
    require_no_extended_darwin_acl_v2(
        descriptor, label="successor manifest parent"
    )
    _require_safe_parent(by_path, current_owner=False)
    _require_safe_parent(by_descriptor, current_owner=False)
    if (
        _parent_identity(by_path) != identity
        or _parent_identity(by_descriptor) != identity
    ):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest parent changed during publication or read"
        )


def write_generated_gf2_successor_review_input_v2(
    path: Path,
    manifest: GeneratedGF2SuccessorReviewInputV2,
) -> Path:
    """Exclusively commit one successor manifest at mode ``0400``."""

    payload = generated_gf2_successor_review_input_v2_bytes(manifest)
    parent, name, descriptor, identity = _open_parent(path, current_owner=True)
    try:
        publish_mode_gated_file_v2(
            parent_descriptor=descriptor,
            name=name,
            payload=payload,
            maximum_bytes=MAX_GENERATED_GF2_SUCCESSOR_REVIEW_INPUT_V2_BYTES,
            label="generated-GF(2) successor review input",
            require_parent_stable=lambda: _require_parent_stable(
                parent, descriptor, identity
            ),
        )
    except ModeGatedPublicationV2Error as exc:
        if isinstance(exc.__cause__, FileExistsError):
            raise GeneratedGF2SuccessorReviewInputV2Error(
                "successor manifest target already exists"
            ) from exc
        if exc.commit_may_be_visible:
            raise GeneratedGF2SuccessorReviewInputV2Error(
                "successor manifest commit is ambiguous; the target was preserved"
            ) from exc
        if exc.target_created:
            raise GeneratedGF2SuccessorReviewInputV2Error(
                "successor manifest publication failed before commit; "
                "mode-0600 residue was preserved"
            ) from exc
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest could not be published safely"
        ) from exc
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass
    published = parent / name
    try:
        if read_generated_gf2_successor_review_input_v2(published) != manifest:
            raise GeneratedGF2SuccessorReviewInputV2Error(
                "successor manifest differs after committed reparse"
            )
    except Exception as exc:
        if isinstance(exc, GeneratedGF2SuccessorReviewInputV2Error) and (
            str(exc) == "successor manifest differs after committed reparse"
        ):
            raise
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest committed but post-publication review failed; target was preserved"
        ) from exc
    return published


def read_generated_gf2_successor_review_input_v2(
    path: Path,
) -> GeneratedGF2SuccessorReviewInputV2:
    """Boundedly read, stability-check, and canonically reparse one manifest."""

    parent, name, parent_descriptor, parent_identity = _open_parent(
        path, current_owner=False
    )
    descriptor: int | None = None
    try:
        named_before = os.stat(
            name, dir_fd=parent_descriptor, follow_symlinks=False
        )
        if (
            not stat.S_ISREG(named_before.st_mode)
            or named_before.st_uid not in {0, os.geteuid()}
            or named_before.st_nlink != 1
            or stat.S_IMODE(named_before.st_mode) != 0o400
            or not 0 < named_before.st_size
            <= MAX_GENERATED_GF2_SUCCESSOR_REVIEW_INPUT_V2_BYTES
        ):
            raise GeneratedGF2SuccessorReviewInputV2Error(
                "successor manifest must be one trusted-owner mode-0400 regular inode"
            )
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(name, flags, dir_fd=parent_descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor, label="generated-GF(2) successor review input"
        )
        before = os.fstat(descriptor)
        if _file_identity(before) != _file_identity(named_before):
            raise GeneratedGF2SuccessorReviewInputV2Error(
                "successor manifest identity changed while opening"
            )
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
            if not chunk:
                raise GeneratedGF2SuccessorReviewInputV2Error(
                    "successor manifest ended before its declared size"
                )
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise GeneratedGF2SuccessorReviewInputV2Error(
                "successor manifest grew while being read"
            )
        after = os.fstat(descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor, label="generated-GF(2) successor review input"
        )
        named_after = os.stat(
            name, dir_fd=parent_descriptor, follow_symlinks=False
        )
        if (
            _file_identity(before) != _file_identity(after)
            or _file_identity(after) != _file_identity(named_after)
        ):
            raise GeneratedGF2SuccessorReviewInputV2Error(
                "successor manifest changed during its read"
            )
        manifest = parse_generated_gf2_successor_review_input_v2(b"".join(chunks))
        _require_parent_stable(parent, parent_descriptor, parent_identity)
        return manifest
    except GeneratedGF2SuccessorReviewInputV2Error:
        raise
    except OSError as exc:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "successor manifest could not be read safely"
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
    "GENERATED_GF2_NATIVE_DARWIN_PROFILE_ID",
    "GENERATED_GF2_SUCCESSOR_REVIEW_INPUT_V2_RECORD_TYPE",
    "GENERATED_GF2_SUCCESSOR_REVIEW_INPUT_V2_STATUS",
    "GeneratedGF2SuccessorReviewInputV2",
    "GeneratedGF2SuccessorReviewInputV2Error",
    "MAX_GENERATED_GF2_SUCCESSOR_REVIEW_INPUT_V2_BYTES",
    "compose_generated_gf2_successor_review_input_v2",
    "generated_gf2_successor_review_input_v2_bytes",
    "parse_generated_gf2_successor_review_input_v2",
    "read_generated_gf2_successor_review_input_v2",
    "review_generated_gf2_successor_review_input_v2",
    "write_generated_gf2_successor_review_input_v2",
]
