#!/usr/bin/env python3
"""Author authority-inert V2 inputs for the GF(2)-positive Darwin canary.

The historical generated-GF(2) package remains untouched.  This composer
creates a fresh platform-executable validator registry, policy, and six-case
operational corpus around the standalone V2 result adapter.  The result is
qualification input only: it creates no semantic approval, deployment review,
owner approval, activation, or claim authority.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, replace
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Final


DEFAULT_ROOT = Path(__file__).resolve().parents[1]
for _path in (DEFAULT_ROOT, DEFAULT_ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph.bundle import BundleCommand  # noqa: E402
from proofgraph.canonical import (  # noqa: E402
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph.closure_v2 import closure_v2_implementation_digest  # noqa: E402
from proofgraph.graph import ClaimGraph, DependencyClosure  # noqa: E402
from proofgraph.manifest import load_problem_package  # noqa: E402
from proofgraph.models import (  # noqa: E402
    AcceptancePolicy,
    Artifact,
    ArtifactValidationRequirement,
    Claim,
    EvidenceEdge,
    ProblemManifest,
    ReproducerEntry,
    ScopeRef,
    ValidatorCommandSpec,
    ValidatorEntry,
    ValidatorRegistry,
    ValidatorResultChannel,
    ValidatorResultProtocol,
    ValidatorWorkflowSpec,
)
from proofgraph.reproduction_v2 import BundleCommandV2  # noqa: E402
from proofgraph.reproduction_v3 import (  # noqa: E402
    reproduction_v3_issuer_implementation_digest,
)
from proofgraph.verification_reproducer_binding_v2 import (  # noqa: E402
    ReproducerExecutableBindingV2,
)
from proofgraph.verification_operational_qualification_v2 import (  # noqa: E402
    OperationalInputSourceV2,
    OperationalQualificationCaseKindV2,
    OperationalQualificationCaseV2,
    OperationalQualificationCorpusBundleV2,
    OperationalQualificationCorpusV2,
    OperationalQualificationInputV2,
    OperationalSemanticOutcomeV2,
    export_operational_qualification_corpus_input_archive_v2,
    review_operational_qualification_corpus_v2,
    write_operational_qualification_corpus_input_archive_v2,
)
from proofgraph.verification_qualification_v2 import (  # noqa: E402
    QualificationEvidenceBlobV2,
)
from proofgraph_gf2.domain_pack import (  # noqa: E402
    DOMAIN_PACK_AND_VERSION,
    SOLUTION_ARTIFACT_KIND,
    canonical_instance_scope,
)
from proofgraph_gf2.models import (  # noqa: E402
    GF2LinearSystem,
    GF2SolutionCertificate,
)
from tools.lock_generated_gf2_package import (  # noqa: E402
    AUDIT_CAPABILITY,
    CLOSURE_CAPABILITY,
    INDEPENDENT_CAPABILITY,
    PACKAGE_RELATIVE,
    PRIMARY_CAPABILITY,
    STATEMENT_KIND,
)
from tools.run_generated_gf2_reproduction_v3 import (  # noqa: E402
    RUNNER_EXECUTABLE_ALIAS,
    compose_generated_gf2_reproduction_carriers_v3,
    compose_generated_gf2_reproduction_commands_v3,
    generated_gf2_reproduction_v3_launcher_bytes,
    generated_gf2_reproduction_v3_runner_digest,
)


NATIVE_DARWIN_ARM64_PROFILE_ID: Final = (
    "proofgraph.native-darwin-arm64.gf2-positive-canary"
)
PROFILE_VERSION: Final = 1
CASE: Final = "positive"
ADAPTER_RELATIVE_PATH: Final = "tools/validate_generated_gf2_artifact_v2.py"
AUDIT_ADAPTER_RELATIVE_PATH: Final = (
    "tools/audit_generated_gf2_dependency_v2.py"
)
ACCEPTED_SOLUTION_BITS: Final = "0100001101010111"
REJECTED_SOLUTION_BITS: Final = "1100001101010111"
_MEMORY_BYTES: Final = 256 * 1024 * 1024
_TIMEOUT_SECONDS: Final = 10
QUALIFICATION_INPUT_STATUS: Final = "qualification-input-only"
APPROVAL_BLOCKERS: Final = (
    "successor-review-input-publication",
    "external-semantic-review",
    "non-writable-darwin-runtime-closure",
    "native-darwin-arm64-candidate-capture",
    "external-runtime-closure-review",
    "live-qualification-publication",
    "deployment-review",
    "owner-approval",
    "authenticated-authority-state-enablement",
)
STATEMENT_PRIMARY_CAPABILITY: Final = (
    "proofgraph.gf2.generated.statement.primary"
)
STATEMENT_INDEPENDENT_CAPABILITY: Final = (
    "proofgraph.gf2.generated.statement.independent"
)


class GeneratedGF2OperationalCorpusV2Error(RuntimeError):
    """The authority-inert canary inputs cannot be composed exactly."""


@dataclass(frozen=True, slots=True)
class GeneratedGF2PositiveCanaryInputsV2:
    python_executable_path: Path
    python_executable_digest: str
    python_implementation: str
    python_version: str
    python_system: str
    python_machine: str
    toolchain_digest: str
    source_problem_manifest_digest: str
    source_validator_registry_digest: str
    source_acceptance_policy_digest: str
    problem_manifest: ProblemManifest
    problem_manifest_digest: str
    validator_registry: ValidatorRegistry
    acceptance_policy: AcceptancePolicy
    statement_artifact: Artifact
    reproduction_runner_digest: str
    reproduction_runner_executable_alias: str
    reproduction_runner_executable_digest: str
    reproduction_runner_executable_payload: bytes
    reproduction_toolchain_digest: str
    reproduction_carriers: tuple[BundleCommand, ...]
    reproduction_commands: tuple[BundleCommandV2, ...]
    corpus_bundle: OperationalQualificationCorpusBundleV2
    target_profile_id: str | None = None
    target_profile_version: int | None = None
    authority_effect: str = "none"
    status: str = QUALIFICATION_INPUT_STATUS
    approval_blockers: tuple[str, ...] = APPROVAL_BLOCKERS


def _root(value: Path) -> Path:
    try:
        selected = value.resolve(strict=True)
    except OSError as exc:
        raise GeneratedGF2OperationalCorpusV2Error(
            "repository root does not exist"
        ) from exc
    if not selected.is_dir():
        raise GeneratedGF2OperationalCorpusV2Error(
            "repository root is not a directory"
        )
    return selected


def _read(root: Path, relative: str) -> bytes:
    candidate = root.joinpath(*relative.split("/"))
    try:
        selected = candidate.resolve(strict=True)
        selected.relative_to(root)
    except (OSError, ValueError) as exc:
        raise GeneratedGF2OperationalCorpusV2Error(
            f"required source is unavailable: {relative}"
        ) from exc
    if candidate.is_symlink() or not selected.is_file():
        raise GeneratedGF2OperationalCorpusV2Error(
            f"required source is not one regular file: {relative}"
        )
    return selected.read_bytes()


def _python(value: Path) -> tuple[Path, bytes, str, str, str, str, str]:
    try:
        selected = value.resolve(strict=True)
        before = selected.stat(follow_symlinks=False)
    except OSError as exc:
        raise GeneratedGF2OperationalCorpusV2Error(
            "Python executable is unavailable"
        ) from exc
    if not selected.is_file() or not os.access(selected, os.X_OK):
        raise GeneratedGF2OperationalCorpusV2Error(
            "Python executable is not one executable regular file"
        )
    payload = selected.read_bytes()
    try:
        completed = subprocess.run(
            (
                selected.as_posix(),
                "-I",
                "-S",
                "-B",
                "-c",
                "import json,platform,sys;print(json.dumps({"
                "'implementation':sys.implementation.name,"
                "'machine':platform.machine(),'system':platform.system(),"
                "'version':[sys.version_info.major,sys.version_info.minor,"
                "sys.version_info.micro]},sort_keys=True,separators=(',',':')))",
            ),
            env={
                "HOME": "/",
                "LANG": "C",
                "LC_ALL": "C",
                "PATH": "",
                "PYTHONHASHSEED": "0",
                "TZ": "UTC",
            },
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5,
            check=False,
        )
        after = selected.stat(follow_symlinks=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise GeneratedGF2OperationalCorpusV2Error(
            "Python executable identity cannot be queried"
        ) from exc
    stable_identity = (
        before.st_dev,
        before.st_ino,
        before.st_mode,
        before.st_size,
        before.st_mtime_ns,
        before.st_ctime_ns,
    ) == (
        after.st_dev,
        after.st_ino,
        after.st_mode,
        after.st_size,
        after.st_mtime_ns,
        after.st_ctime_ns,
    )
    if len(payload) != before.st_size or not payload or not stable_identity:
        raise GeneratedGF2OperationalCorpusV2Error(
            "Python executable changed while being read"
        )
    try:
        identity = json.loads(completed.stdout)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise GeneratedGF2OperationalCorpusV2Error(
            "Python executable returned an invalid identity"
        ) from exc
    if (
        completed.returncode != 0
        or completed.stderr != b""
        or type(identity) is not dict
        or set(identity) != {"implementation", "machine", "system", "version"}
        or type(identity["implementation"]) is not str
        or not identity["implementation"]
        or type(identity["machine"]) is not str
        or not identity["machine"]
        or type(identity["system"]) is not str
        or not identity["system"]
        or type(identity["version"]) is not list
        or len(identity["version"]) != 3
        or any(type(item) is not int or item < 0 for item in identity["version"])
    ):
        raise GeneratedGF2OperationalCorpusV2Error(
            "Python executable returned an inexact identity"
        )
    version = tuple(identity["version"])
    if version < (3, 14, 0):
        raise GeneratedGF2OperationalCorpusV2Error(
            "Python executable is older than the project Python 3.14 floor"
        )
    return (
        selected,
        payload,
        sha256_digest(payload),
        identity["implementation"],
        ".".join(str(item) for item in version),
        identity["system"],
        identity["machine"],
    )


def _logical_digest(kind: str, **values: object) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1,
                "descriptor_type": kind,
                **values,
            }
        )
    )


def _statement(
    *,
    manifest: ProblemManifest,
    semantic_fingerprint: str,
    policy: AcceptancePolicy,
    instance: GF2LinearSystem,
    instance_payload: bytes,
) -> Artifact:
    scope = ScopeRef(
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        normalized_scope_digest=sha256_digest(instance_payload),
        scope_payload=canonical_instance_scope(instance),
    )
    return Artifact(
        payload_digest=sha256_digest(instance_payload),
        kind=STATEMENT_KIND,
        problem_version=manifest.version,
        domain_pack_and_version=DOMAIN_PACK_AND_VERSION,
        logical_scope=scope,
        producer_attempt="gf2-positive-v2-profile-authoring",
        parent_artifact_digests=(),
        declared_trust_requirements={
            "acceptance_policy_digest": policy.digest,
            "semantic_fingerprint": semantic_fingerprint,
        },
        provenance={
            "package_id": manifest.id,
            "semantic_fingerprint": semantic_fingerprint,
            "semantic_role": "root_statement",
            "source_profile": "generated-gf2-positive-preapproval",
        },
        media_type="application/json",
    ).with_digest()


def _candidate(
    *,
    statement: Artifact,
    payload: bytes,
    case_kind: OperationalQualificationCaseKindV2,
) -> Artifact:
    if statement.logical_scope is None:
        raise GeneratedGF2OperationalCorpusV2Error(
            "statement has no exact logical scope"
        )
    return Artifact(
        payload_digest=sha256_digest(payload),
        kind=SOLUTION_ARTIFACT_KIND,
        problem_version=statement.problem_version,
        domain_pack_and_version=statement.domain_pack_and_version,
        logical_scope=statement.logical_scope,
        producer_attempt=f"gf2-positive-v2-{case_kind.value}",
        parent_artifact_digests=(statement.artifact_digest,),
        declared_trust_requirements={
            "acceptance_policy_digest": statement.declared_trust_requirements[
                "acceptance_policy_digest"
            ]
        },
        provenance={
            "semantic_role": "operational-qualification-candidate",
            "case_kind": case_kind.value,
        },
        media_type="application/json",
    ).with_digest()


def compose_generated_gf2_positive_operational_inputs_v2(
    *,
    repository_root: Path = DEFAULT_ROOT,
    python_executable: Path = Path(sys.executable),
    reproduction_toolchain_digest: str | None = None,
) -> GeneratedGF2PositiveCanaryInputsV2:
    root = _root(repository_root)
    package_root = root / PACKAGE_RELATIVE / CASE
    source = load_problem_package(package_root)
    source.validator_registry.require_valid_digest()
    source.acceptance_policy.require_valid_digest()
    (
        python_path,
        _python_payload,
        python_digest,
        python_implementation,
        python_version,
        python_system,
        python_machine,
    ) = _python(python_executable)
    adapter_payload = _read(root, ADAPTER_RELATIVE_PATH)
    audit_adapter_payload = _read(root, AUDIT_ADAPTER_RELATIVE_PATH)
    instance_payload = _read(
        root, f"{PACKAGE_RELATIVE.as_posix()}/{CASE}/instance.json"
    )
    instance = GF2LinearSystem.from_bytes(instance_payload)
    checker_paths = {
        PRIMARY_CAPABILITY: (
            f"{PACKAGE_RELATIVE.as_posix()}/{CASE}/verify_certificate.py"
        ),
        INDEPENDENT_CAPABILITY: (
            f"{PACKAGE_RELATIVE.as_posix()}/{CASE}/"
            "verify_certificate_independent.py"
        ),
    }
    checker_payloads = {
        capability: _read(root, path) for capability, path in checker_paths.items()
    }
    capability_contracts = (
        (
            STATEMENT_PRIMARY_CAPABILITY,
            PRIMARY_CAPABILITY,
            STATEMENT_KIND,
        ),
        (
            STATEMENT_INDEPENDENT_CAPABILITY,
            INDEPENDENT_CAPABILITY,
            STATEMENT_KIND,
        ),
        (
            PRIMARY_CAPABILITY,
            PRIMARY_CAPABILITY,
            SOLUTION_ARTIFACT_KIND,
        ),
        (
            INDEPENDENT_CAPABILITY,
            INDEPENDENT_CAPABILITY,
            SOLUTION_ARTIFACT_KIND,
        ),
    )
    toolchain_digest = _logical_digest(
        "proofgraph.generated-gf2-v2-python-toolchain/1",
        python_executable_digest=python_digest,
        python_implementation=python_implementation,
        python_version=python_version,
        python_system=python_system,
        python_machine=python_machine,
        python_minimum="3.14",
        result_protocol="canonical-json-accepted/1",
    )
    selected_reproduction_toolchain_digest = (
        toolchain_digest
        if reproduction_toolchain_digest is None
        else validate_digest(reproduction_toolchain_digest)
    )
    reproduction_runner_payload = (
        generated_gf2_reproduction_v3_launcher_bytes(python_path)
    )
    reproduction_runner_executable_digest = sha256_digest(
        reproduction_runner_payload
    )
    reproduction_runner_digest = _logical_digest(
        "proofgraph.generated-gf2-reproduction-v3-runner/1",
        source_digest=generated_gf2_reproduction_v3_runner_digest(),
        executable_digest=reproduction_runner_executable_digest,
        python_executable_digest=python_digest,
    )
    reproduction_carriers = (
        compose_generated_gf2_reproduction_carriers_v3(
            executable_digest=reproduction_runner_executable_digest,
            toolchain_digest=selected_reproduction_toolchain_digest,
        )
    )
    reproduction_commands = compose_generated_gf2_reproduction_commands_v3(
        executable_digest=reproduction_runner_executable_digest,
        toolchain_digest=selected_reproduction_toolchain_digest,
    )
    commands: dict[str, ValidatorCommandSpec] = {}
    workflows: dict[str, ValidatorWorkflowSpec] = {}
    entries: dict[str, ValidatorEntry] = {}
    source_entries = {
        item.capability: item for item in source.validator_registry.validator_entries
    }
    for capability, checker_capability, expected_kind in capability_contracts:
        checker_payload = checker_payloads[checker_capability]
        command = ValidatorCommandSpec(
            stage="artifact_binding",
            stage_implementation_digest=sha256_digest(adapter_payload),
            stage_toolchain_digest=toolchain_digest,
            executable_alias="python3",
            executable_digest=python_digest,
            argv_template=(
                "python3",
                "-I",
                "-S",
                "-B",
                "{validator_program}",
                "{certificate_checker}",
                "{problem_input}",
                "{statement_envelope}",
                "{artifact_envelope}",
                "{artifact_payload}",
                expected_kind,
            ),
            input_layout={
                "artifact_envelope": "candidate-artifact.json",
                "artifact_payload": "candidate.json",
                "certificate_checker": Path(
                    checker_paths[checker_capability]
                ).name,
                "problem_input": "instance.json",
                "statement_envelope": "statement-artifact.json",
                "validator_program": "validator-v2.py",
            },
            fixed_input_digests={
                "certificate_checker": sha256_digest(checker_payload),
                "validator_program": sha256_digest(adapter_payload),
            },
            dynamic_input_roles=(
                "artifact_envelope",
                "artifact_payload",
                "problem_input",
                "statement_envelope",
            ),
            required_upstream_bindings={},
            passive_input_roles=(),
            result_channel=ValidatorResultChannel.STDOUT,
            result_protocol=ValidatorResultProtocol.CANONICAL_JSON_ACCEPTED,
            expected_exit_code=0,
            environment={},
            resource_limits={
                "timeout_seconds": _TIMEOUT_SECONDS,
                "memory_bytes": _MEMORY_BYTES,
                "process_limit": 1,
            },
            network_policy={"mode": "disabled"},
        ).with_digest()
        source_entry = source_entries[checker_capability]
        validator_digest = _logical_digest(
            "proofgraph.generated-gf2-v2-validator/1",
            capability=capability,
            source_capability=checker_capability,
            artifact_kind=expected_kind,
            source_validator_digest=source_entry.validator_digest,
            adapter_digest=sha256_digest(adapter_payload),
            checker_digest=sha256_digest(checker_payload),
            toolchain_digest=toolchain_digest,
        )
        workflow = ValidatorWorkflowSpec(
            validator_digest=validator_digest,
            toolchain_digest=toolchain_digest,
            command_spec_digests=(command.digest,),
        ).with_digest()
        commands[capability] = command
        workflows[capability] = workflow
        entries[capability] = ValidatorEntry(
            capability=capability,
            validator_digest=validator_digest,
            implementation_digest=workflow.digest,
            toolchain_digest=toolchain_digest,
            supported_trust_classification=(
                source_entry.supported_trust_classification
            ),
        )
    audit_command = ValidatorCommandSpec(
        stage="dependency_audit",
        stage_implementation_digest=sha256_digest(audit_adapter_payload),
        stage_toolchain_digest=toolchain_digest,
        executable_alias="python3",
        executable_digest=python_digest,
        argv_template=(
            "python3",
            "-I",
            "-S",
            "-B",
            "{audit_program}",
            "{audit_subject_envelope}",
            "{audit_root_claim_envelope}",
            "{audit_supporting_edge_envelope}",
        ),
        input_layout={
            "audit_program": "dependency-audit-v2.py",
            "audit_root_claim_envelope": "root-claim.json",
            "audit_subject_envelope": "dependency-closure.json",
            "audit_supporting_edge_envelope": "supporting-edge.json",
        },
        fixed_input_digests={
            "audit_program": sha256_digest(audit_adapter_payload),
        },
        dynamic_input_roles=(
            "audit_root_claim_envelope",
            "audit_subject_envelope",
            "audit_supporting_edge_envelope",
        ),
        required_upstream_bindings={},
        passive_input_roles=(),
        result_channel=ValidatorResultChannel.STDOUT,
        result_protocol=ValidatorResultProtocol.CANONICAL_JSON_INLINE,
        expected_exit_code=0,
        environment={},
        resource_limits={
            "timeout_seconds": _TIMEOUT_SECONDS,
            "memory_bytes": _MEMORY_BYTES,
            "process_limit": 1,
        },
        network_policy={"mode": "disabled"},
    ).with_digest()
    source_audit = source_entries[AUDIT_CAPABILITY]
    audit_validator_digest = _logical_digest(
        "proofgraph.generated-gf2-v2-dependency-auditor/1",
        source_validator_digest=source_audit.validator_digest,
        adapter_digest=sha256_digest(audit_adapter_payload),
        toolchain_digest=toolchain_digest,
    )
    audit_workflow = ValidatorWorkflowSpec(
        validator_digest=audit_validator_digest,
        toolchain_digest=toolchain_digest,
        command_spec_digests=(audit_command.digest,),
    ).with_digest()
    commands[AUDIT_CAPABILITY] = audit_command
    workflows[AUDIT_CAPABILITY] = audit_workflow
    entries[AUDIT_CAPABILITY] = ValidatorEntry(
        capability=AUDIT_CAPABILITY,
        validator_digest=audit_validator_digest,
        implementation_digest=audit_workflow.digest,
        toolchain_digest=toolchain_digest,
        supported_trust_classification=(
            source_audit.supported_trust_classification
        ),
    )
    source_closure = source_entries[CLOSURE_CAPABILITY]
    closure_implementation_digest = closure_v2_implementation_digest()
    entries[CLOSURE_CAPABILITY] = ValidatorEntry(
        capability=CLOSURE_CAPABILITY,
        validator_digest=_logical_digest(
            "proofgraph.generated-gf2-v2-closure-validator/1",
            source_validator_digest=source_closure.validator_digest,
            implementation_digest=closure_implementation_digest,
            toolchain_digest=toolchain_digest,
        ),
        implementation_digest=closure_implementation_digest,
        toolchain_digest=toolchain_digest,
        supported_trust_classification=(
            source_closure.supported_trust_classification
        ),
    )
    reproduction_issuer_digest = reproduction_v3_issuer_implementation_digest()
    reproducer_entries = tuple(
        ReproducerEntry(
            level=command.level,
            runner_digest=reproduction_runner_digest,
            allowed_command_digests=(command.command_digest,),
            implementation_digest=reproduction_issuer_digest,
            toolchain_digest=selected_reproduction_toolchain_digest,
        )
        for command in reproduction_commands
    )
    registry = ValidatorRegistry(
        validator_entries=tuple(entries[capability] for capability in sorted(entries)),
        reproducer_entries=reproducer_entries,
    ).with_digest()
    policy = replace(
        source.acceptance_policy,
        digest="",
        version="generated-gf2-positive-v2-canary-policy-v1",
        validator_registry_digest=registry.digest,
        artifact_validation_requirements=(
            ArtifactValidationRequirement(
                artifact_kind=STATEMENT_KIND,
                required_capabilities=tuple(
                    sorted(
                        (
                            STATEMENT_PRIMARY_CAPABILITY,
                            STATEMENT_INDEPENDENT_CAPABILITY,
                        )
                    )
                ),
            ),
            ArtifactValidationRequirement(
                artifact_kind=SOLUTION_ARTIFACT_KIND,
                required_capabilities=tuple(
                    sorted((PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY))
                ),
            ),
        ),
    ).with_digest()
    problem_manifest = replace(
        source.manifest,
        id=f"{source.manifest.id}.v2-canary",
        version="2.0.0-canary.1",
        acceptance_policy_digest=policy.digest,
    )
    problem_manifest_digest = sha256_digest(
        canonical_json_bytes(problem_manifest.to_dict())
    )
    statement = _statement(
        manifest=problem_manifest,
        semantic_fingerprint=source.semantic_fingerprint,
        policy=policy,
        instance=instance,
        instance_payload=instance_payload,
    )
    alternate_instance = replace(
        instance,
        rhs=("0" if instance.rhs[0] == "1" else "1") + instance.rhs[1:],
    )
    alternate_instance_payload = alternate_instance.to_bytes()
    alternate_statement = _statement(
        manifest=problem_manifest,
        semantic_fingerprint=source.semantic_fingerprint,
        policy=policy,
        instance=alternate_instance,
        instance_payload=alternate_instance_payload,
    )

    accepted_payload = GF2SolutionCertificate(
        instance_payload_digest=sha256_digest(instance_payload),
        solution_bits=ACCEPTED_SOLUTION_BITS,
    ).to_bytes()
    rejected_payload = GF2SolutionCertificate(
        instance_payload_digest=sha256_digest(instance_payload),
        solution_bits=REJECTED_SOLUTION_BITS,
    ).to_bytes()
    solution_payloads = {
        OperationalQualificationCaseKindV2.ACCEPTED: accepted_payload,
        OperationalQualificationCaseKindV2.ORDINARY_REJECTED: rejected_payload,
        OperationalQualificationCaseKindV2.MALFORMED_FAIL_CLOSED: b"{",
    }
    retained: dict[str, QualificationEvidenceBlobV2] = {}

    def capture(payload: bytes) -> str:
        blob = QualificationEvidenceBlobV2.capture(payload)
        retained[blob.payload_digest] = blob
        return blob.payload_digest

    adapter_digest = capture(adapter_payload)
    instance_digest = capture(instance_payload)
    statement_bytes = canonical_json_bytes(statement.to_dict())
    statement_digest = capture(statement_bytes)
    alternate_statement_bytes = canonical_json_bytes(alternate_statement.to_dict())
    semantic_true = capture(canonical_json_bytes(True))
    semantic_false = capture(canonical_json_bytes(False))
    cases: list[OperationalQualificationCaseV2] = []
    for capability, checker_capability, expected_kind in capability_contracts:
        command = commands[capability]
        workflow = workflows[capability]
        checker_payload = checker_payloads[checker_capability]
        checker_digest = capture(checker_payload)
        if (
            command.fixed_input_digests["validator_program"] != adapter_digest
            or command.fixed_input_digests["certificate_checker"] != checker_digest
        ):
            raise GeneratedGF2OperationalCorpusV2Error(
                "fixed validator bytes changed during corpus composition"
            )
        checker_label = (
            "primary"
            if checker_capability == PRIMARY_CAPABILITY
            else "independent"
        )
        route_label = (
            "statement" if expected_kind == STATEMENT_KIND else "solution"
        )
        for kind in OperationalQualificationCaseKindV2:
            if expected_kind == STATEMENT_KIND:
                if kind is OperationalQualificationCaseKindV2.ACCEPTED:
                    payload = instance_payload
                    candidate = statement
                    candidate_envelope = statement_bytes
                elif (
                    kind
                    is OperationalQualificationCaseKindV2.ORDINARY_REJECTED
                ):
                    payload = alternate_instance_payload
                    candidate = alternate_statement
                    candidate_envelope = alternate_statement_bytes
                else:
                    payload = b"{"
                    candidate = statement
                    candidate_envelope = statement_bytes
            else:
                payload = solution_payloads[kind]
                candidate = _candidate(
                    statement=statement,
                    payload=payload,
                    case_kind=kind,
                )
                candidate_envelope = canonical_json_bytes(candidate.to_dict())
            inputs = tuple(
                sorted(
                    (
                        OperationalQualificationInputV2(
                            role="artifact_envelope",
                            relative_path="candidate-artifact.json",
                            source=OperationalInputSourceV2.DYNAMIC,
                            payload_digest=capture(candidate_envelope),
                            size_bytes=len(candidate_envelope),
                        ),
                        OperationalQualificationInputV2(
                            role="artifact_payload",
                            relative_path="candidate.json",
                            source=OperationalInputSourceV2.DYNAMIC,
                            payload_digest=capture(payload),
                            size_bytes=len(payload),
                        ),
                        OperationalQualificationInputV2(
                            role="certificate_checker",
                            relative_path=Path(
                                checker_paths[checker_capability]
                            ).name,
                            source=OperationalInputSourceV2.FIXED,
                            payload_digest=checker_digest,
                            size_bytes=len(checker_payload),
                        ),
                        OperationalQualificationInputV2(
                            role="problem_input",
                            relative_path="instance.json",
                            source=OperationalInputSourceV2.DYNAMIC,
                            payload_digest=instance_digest,
                            size_bytes=len(instance_payload),
                        ),
                        OperationalQualificationInputV2(
                            role="statement_envelope",
                            relative_path="statement-artifact.json",
                            source=OperationalInputSourceV2.DYNAMIC,
                            payload_digest=statement_digest,
                            size_bytes=len(statement_bytes),
                        ),
                        OperationalQualificationInputV2(
                            role="validator_program",
                            relative_path="validator-v2.py",
                            source=OperationalInputSourceV2.FIXED,
                            payload_digest=adapter_digest,
                            size_bytes=len(adapter_payload),
                        ),
                    ),
                    key=lambda item: item.role,
                )
            )
            malformed = (
                kind is OperationalQualificationCaseKindV2.MALFORMED_FAIL_CLOSED
            )
            rejected = (
                kind is OperationalQualificationCaseKindV2.ORDINARY_REJECTED
            )
            cases.append(
                OperationalQualificationCaseV2(
                    case_id=(
                        f"gf2-positive.{route_label}.{checker_label}.{kind.value}"
                    ),
                    case_kind=kind,
                    workflow_spec_digest=workflow.digest,
                    command_spec_digest=command.digest,
                    subject_digest=candidate.artifact_digest,
                    inputs=inputs,
                    result_relative_path=None,
                    expected_exit_code=2 if malformed else 0,
                    expected_exit_status="failed" if malformed else "succeeded",
                    expected_timed_out=False,
                    expected_semantic_outcome=(
                        OperationalSemanticOutcomeV2.PROCESS_REJECTED
                        if malformed
                        else OperationalSemanticOutcomeV2.REJECTED_FALSE
                        if rejected
                        else OperationalSemanticOutcomeV2.ACCEPTED_TRUE
                    ),
                    expected_semantic_result_blob_digest=(
                        None
                        if malformed
                        else semantic_false
                        if rejected
                        else semantic_true
                    ),
                ).with_digest()
            )
    audit_adapter_digest = capture(audit_adapter_payload)
    if audit_command.fixed_input_digests["audit_program"] != audit_adapter_digest:
        raise GeneratedGF2OperationalCorpusV2Error(
            "fixed audit adapter bytes changed during corpus composition"
        )
    if statement.logical_scope is None:
        raise GeneratedGF2OperationalCorpusV2Error(
            "statement has no logical scope for its audit Claim"
        )
    audit_root_claim = Claim(
        problem_version=problem_manifest.version,
        kind="existence",
        statement_artifact_digest=statement.artifact_digest,
        logical_scope=statement.logical_scope,
    ).with_digest()
    audit_evidence_artifact = _candidate(
        statement=statement,
        payload=accepted_payload,
        case_kind=OperationalQualificationCaseKindV2.ACCEPTED,
    )
    audit_supporting_edge = EvidenceEdge(
        kind="verified_by",
        parent_claim_digest=audit_root_claim.claim_digest,
        child_claim_digests=(),
        evidence_artifact_digests=(
            audit_evidence_artifact.artifact_digest,
        ),
    ).with_digest()
    accepted_audit_subject = ClaimGraph(
        (audit_root_claim,),
        (audit_supporting_edge,),
    ).dependency_closure(
        root_claim_digest=audit_root_claim.claim_digest,
        selected_edges={
            audit_root_claim.claim_digest: audit_supporting_edge.edge_digest,
        },
    )
    rejected_audit_subject = DependencyClosure(
        root_claim_digest=audit_root_claim.claim_digest,
        claim_digests=(audit_root_claim.claim_digest,),
        edge_digests=(audit_supporting_edge.edge_digest,),
        artifact_digests=(statement.artifact_digest,),
        child_closure_digests=(),
    ).with_digest()
    audit_root_claim_payload = canonical_json_bytes(audit_root_claim.to_dict())
    audit_supporting_edge_payload = canonical_json_bytes(
        audit_supporting_edge.to_dict()
    )
    for kind in OperationalQualificationCaseKindV2:
        if kind is OperationalQualificationCaseKindV2.ACCEPTED:
            audit_subject = accepted_audit_subject
            audit_subject_payload = canonical_json_bytes(audit_subject.to_dict())
        elif kind is OperationalQualificationCaseKindV2.ORDINARY_REJECTED:
            audit_subject = rejected_audit_subject
            audit_subject_payload = canonical_json_bytes(audit_subject.to_dict())
        else:
            audit_subject = accepted_audit_subject
            audit_subject_payload = b"{"
        malformed = kind is OperationalQualificationCaseKindV2.MALFORMED_FAIL_CLOSED
        rejected = kind is OperationalQualificationCaseKindV2.ORDINARY_REJECTED
        audit_inputs = tuple(
            sorted(
                (
                    OperationalQualificationInputV2(
                        role="audit_program",
                        relative_path="dependency-audit-v2.py",
                        source=OperationalInputSourceV2.FIXED,
                        payload_digest=audit_adapter_digest,
                        size_bytes=len(audit_adapter_payload),
                    ),
                    OperationalQualificationInputV2(
                        role="audit_root_claim_envelope",
                        relative_path="root-claim.json",
                        source=OperationalInputSourceV2.DYNAMIC,
                        payload_digest=capture(audit_root_claim_payload),
                        size_bytes=len(audit_root_claim_payload),
                    ),
                    OperationalQualificationInputV2(
                        role="audit_subject_envelope",
                        relative_path="dependency-closure.json",
                        source=OperationalInputSourceV2.DYNAMIC,
                        payload_digest=capture(audit_subject_payload),
                        size_bytes=len(audit_subject_payload),
                    ),
                    OperationalQualificationInputV2(
                        role="audit_supporting_edge_envelope",
                        relative_path="supporting-edge.json",
                        source=OperationalInputSourceV2.DYNAMIC,
                        payload_digest=capture(audit_supporting_edge_payload),
                        size_bytes=len(audit_supporting_edge_payload),
                    ),
                ),
                key=lambda item: item.role,
            )
        )
        cases.append(
            OperationalQualificationCaseV2(
                case_id=f"gf2-positive.dependency-audit.{kind.value}",
                case_kind=kind,
                workflow_spec_digest=audit_workflow.digest,
                command_spec_digest=audit_command.digest,
                subject_digest=audit_subject.digest,
                inputs=audit_inputs,
                result_relative_path=None,
                expected_exit_code=2 if malformed else 0,
                expected_exit_status="failed" if malformed else "succeeded",
                expected_timed_out=False,
                expected_semantic_outcome=(
                    OperationalSemanticOutcomeV2.PROCESS_REJECTED
                    if malformed
                    else OperationalSemanticOutcomeV2.REJECTED_FALSE
                    if rejected
                    else OperationalSemanticOutcomeV2.ACCEPTED_TRUE
                ),
                expected_semantic_result_blob_digest=(
                    None
                    if malformed
                    else semantic_false
                    if rejected
                    else semantic_true
                ),
            ).with_digest()
        )
    runner_bindings = (
        ReproducerExecutableBindingV2(
            runner_digest=reproduction_runner_digest,
            executable_alias=RUNNER_EXECUTABLE_ALIAS,
            executable_digest=reproduction_runner_executable_digest,
        ),
    )
    corpus = OperationalQualificationCorpusV2(
        validator_registry=registry,
        acceptance_policy=policy,
        workflow_specs=tuple(
            sorted(workflows.values(), key=lambda item: item.digest)
        ),
        command_specs=tuple(sorted(commands.values(), key=lambda item: item.digest)),
        reproduction_only_checker_bindings={
            RUNNER_EXECUTABLE_ALIAS: reproduction_runner_executable_digest,
        },
        reproducer_executable_bindings=runner_bindings,
        cases=tuple(
            sorted(
                cases,
                key=lambda item: (
                    item.workflow_spec_digest,
                    item.command_spec_digest,
                    item.case_kind.value,
                ),
            )
        ),
        timeout_control_executable_alias="python3",
        timeout_control_executable_digest=python_digest,
        timeout_control_argv_template=(
            "python3",
            "-I",
            "-S",
            "-B",
            "{timeout_driver}",
        ),
        timeout_control_seconds=1,
        timeout_control_memory_bytes=64 * 1024 * 1024,
        authority_internal_validator_implementation_digests=tuple(
            (entries[CLOSURE_CAPABILITY].implementation_digest,)
        ),
    ).with_digest()
    bundle = OperationalQualificationCorpusBundleV2(
        corpus=corpus,
        blobs=tuple(retained[digest] for digest in sorted(retained)),
    )
    review_operational_qualification_corpus_v2(bundle)
    return GeneratedGF2PositiveCanaryInputsV2(
        python_executable_path=python_path,
        python_executable_digest=python_digest,
        python_implementation=python_implementation,
        python_version=python_version,
        python_system=python_system,
        python_machine=python_machine,
        toolchain_digest=toolchain_digest,
        source_problem_manifest_digest=sha256_digest(
            canonical_json_bytes(source.manifest.to_dict())
        ),
        source_validator_registry_digest=source.validator_registry.digest,
        source_acceptance_policy_digest=source.acceptance_policy.digest,
        problem_manifest=problem_manifest,
        problem_manifest_digest=problem_manifest_digest,
        validator_registry=registry,
        acceptance_policy=policy,
        statement_artifact=statement,
        reproduction_runner_digest=reproduction_runner_digest,
        reproduction_runner_executable_alias=RUNNER_EXECUTABLE_ALIAS,
        reproduction_runner_executable_digest=(
            reproduction_runner_executable_digest
        ),
        reproduction_runner_executable_payload=reproduction_runner_payload,
        reproduction_toolchain_digest=selected_reproduction_toolchain_digest,
        reproduction_carriers=reproduction_carriers,
        reproduction_commands=reproduction_commands,
        corpus_bundle=bundle,
    )


def build_native_darwin_arm64_generated_gf2_positive_canary_inputs_v2(
    *,
    repository_root: Path = DEFAULT_ROOT,
    python_executable: Path = Path(sys.executable),
    reproduction_toolchain_digest: str,
) -> GeneratedGF2PositiveCanaryInputsV2:
    """Bind portable GF(2) qualification inputs to the chosen Darwin target.

    This still creates no ``VerifierProfileV2`` or deployment candidate.  It
    merely refuses to attach the target name to bytes captured from another
    operating system or architecture.
    """

    result = compose_generated_gf2_positive_operational_inputs_v2(
        repository_root=repository_root,
        python_executable=python_executable,
        reproduction_toolchain_digest=reproduction_toolchain_digest,
    )
    if result.python_system != "Darwin" or result.python_machine != "arm64":
        raise GeneratedGF2OperationalCorpusV2Error(
            "native Darwin ARM64 target authoring requires a Darwin arm64 Python"
        )
    return replace(
        result,
        target_profile_id=NATIVE_DARWIN_ARM64_PROFILE_ID,
        target_profile_version=PROFILE_VERSION,
    )


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "author native-Darwin ARM64 GF(2) canary qualification inputs"
        )
    )
    parser.add_argument(
        "--output",
        type=Path,
        help=(
            "exclusively publish the authority-inert operational corpus input "
            "archive at this absent path"
        ),
    )
    parser.add_argument(
        "--runtime-toolchain-manifest-digest",
        required=True,
        help=(
            "exact pre-captured native-Darwin environment toolchain manifest "
            "digest to bind into reproduction V3"
        ),
    )
    options = parser.parse_args(arguments)
    result = build_native_darwin_arm64_generated_gf2_positive_canary_inputs_v2(
        reproduction_toolchain_digest=(
            options.runtime_toolchain_manifest_digest
        )
    )
    archive = export_operational_qualification_corpus_input_archive_v2(
        result.corpus_bundle
    )
    if options.output is not None:
        write_operational_qualification_corpus_input_archive_v2(
            options.output,
            archive,
        )
    summary = {
        "schema_version": 1,
        "record_type": "proofgraph.generated-gf2-positive-canary-inputs/1",
        "target_profile_id": result.target_profile_id,
        "target_profile_version": result.target_profile_version,
        "python_executable_path": result.python_executable_path.as_posix(),
        "python_executable_digest": result.python_executable_digest,
        "python_implementation": result.python_implementation,
        "python_version": result.python_version,
        "python_system": result.python_system,
        "python_machine": result.python_machine,
        "toolchain_digest": result.toolchain_digest,
        "reproduction_toolchain_digest": result.reproduction_toolchain_digest,
        "reproduction_runner_digest": result.reproduction_runner_digest,
        "reproduction_runner_executable_alias": (
            result.reproduction_runner_executable_alias
        ),
        "reproduction_runner_executable_digest": (
            result.reproduction_runner_executable_digest
        ),
        "reproduction_command_digests": [
            item.command_digest for item in result.reproduction_commands
        ],
        "source_problem_manifest_digest": result.source_problem_manifest_digest,
        "source_validator_registry_digest": result.source_validator_registry_digest,
        "source_acceptance_policy_digest": result.source_acceptance_policy_digest,
        "problem_manifest_digest": result.problem_manifest_digest,
        "validator_registry_digest": result.validator_registry.digest,
        "acceptance_policy_digest": result.acceptance_policy.digest,
        "operational_corpus_digest": result.corpus_bundle.corpus.corpus_digest,
        "operational_corpus_input_archive_digest": archive.archive_digest,
        "operational_corpus_input_archive_path": (
            options.output.as_posix() if options.output is not None else None
        ),
        "authority_effect": result.authority_effect,
        "status": result.status,
        "approval_blockers": result.approval_blockers,
    }
    sys.stdout.buffer.write(canonical_json_bytes(summary) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
