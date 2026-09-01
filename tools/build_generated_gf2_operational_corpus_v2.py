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

from proofgraph.canonical import canonical_json_bytes, sha256_digest  # noqa: E402
from proofgraph.manifest import load_problem_package  # noqa: E402
from proofgraph.models import (  # noqa: E402
    AcceptancePolicy,
    Artifact,
    ProblemManifest,
    ScopeRef,
    ValidatorCommandSpec,
    ValidatorEntry,
    ValidatorRegistry,
    ValidatorResultChannel,
    ValidatorResultProtocol,
    ValidatorWorkflowSpec,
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


NATIVE_DARWIN_ARM64_PROFILE_ID: Final = (
    "proofgraph.native-darwin-arm64.gf2-positive-canary"
)
PROFILE_VERSION: Final = 1
CASE: Final = "positive"
ADAPTER_RELATIVE_PATH: Final = "tools/validate_generated_gf2_artifact_v2.py"
ACCEPTED_SOLUTION_BITS: Final = "0100001101010111"
REJECTED_SOLUTION_BITS: Final = "1100001101010111"
_MEMORY_BYTES: Final = 256 * 1024 * 1024
_TIMEOUT_SECONDS: Final = 10
QUALIFICATION_INPUT_STATUS: Final = "qualification-input-only"
APPROVAL_BLOCKERS: Final = (
    "successor-package-publication-and-semantic-review",
    "v3-closure-audit-reproduction-contracts",
    "statement-route-operational-qualification",
    "non-writable-darwin-runtime-closure",
    "native-darwin-arm64-candidate-capture",
    "external-runtime-closure-review",
    "live-qualification-publication",
    "deployment-review",
    "owner-approval",
    "authenticated-authority-state-enablement",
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
    commands: dict[str, ValidatorCommandSpec] = {}
    workflows: dict[str, ValidatorWorkflowSpec] = {}
    entries: dict[str, ValidatorEntry] = {}
    source_entries = {
        item.capability: item for item in source.validator_registry.validator_entries
    }
    for capability in (PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY):
        checker_payload = checker_payloads[capability]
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
                SOLUTION_ARTIFACT_KIND,
            ),
            input_layout={
                "artifact_envelope": "candidate-artifact.json",
                "artifact_payload": "candidate.json",
                "certificate_checker": Path(checker_paths[capability]).name,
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
        source_entry = source_entries[capability]
        validator_digest = _logical_digest(
            "proofgraph.generated-gf2-v2-validator/1",
            capability=capability,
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
    for capability in (CLOSURE_CAPABILITY, AUDIT_CAPABILITY):
        entries[capability] = source_entries[capability]
    registry = ValidatorRegistry(
        validator_entries=tuple(
            entries[item.capability]
            for item in source.validator_registry.validator_entries
        ),
        reproducer_entries=source.validator_registry.reproducer_entries,
    ).with_digest()
    policy = replace(
        source.acceptance_policy,
        digest="",
        version="generated-gf2-positive-v2-canary-policy-v1",
        validator_registry_digest=registry.digest,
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

    accepted_payload = GF2SolutionCertificate(
        instance_payload_digest=sha256_digest(instance_payload),
        solution_bits=ACCEPTED_SOLUTION_BITS,
    ).to_bytes()
    rejected_payload = GF2SolutionCertificate(
        instance_payload_digest=sha256_digest(instance_payload),
        solution_bits=REJECTED_SOLUTION_BITS,
    ).to_bytes()
    payloads = {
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
    semantic_true = capture(canonical_json_bytes(True))
    semantic_false = capture(canonical_json_bytes(False))
    cases: list[OperationalQualificationCaseV2] = []
    for capability in (PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY):
        command = commands[capability]
        workflow = workflows[capability]
        checker_payload = checker_payloads[capability]
        checker_digest = capture(checker_payload)
        if (
            command.fixed_input_digests["validator_program"] != adapter_digest
            or command.fixed_input_digests["certificate_checker"] != checker_digest
        ):
            raise GeneratedGF2OperationalCorpusV2Error(
                "fixed validator bytes changed during corpus composition"
            )
        label = "primary" if capability == PRIMARY_CAPABILITY else "independent"
        for kind in OperationalQualificationCaseKindV2:
            payload = payloads[kind]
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
                            relative_path=Path(checker_paths[capability]).name,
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
                    case_id=f"gf2-positive.{label}.{kind.value}",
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
    runner_bindings = tuple(
        sorted(
            (
                ReproducerExecutableBindingV2(
                    runner_digest=entry.runner_digest,
                    executable_alias="python3",
                    executable_digest=python_digest,
                )
                for entry in registry.reproducer_entries
            ),
            key=lambda item: item.runner_digest,
        )
    )
    corpus = OperationalQualificationCorpusV2(
        validator_registry=registry,
        acceptance_policy=policy,
        workflow_specs=tuple(
            sorted(workflows.values(), key=lambda item: item.digest)
        ),
        command_specs=tuple(sorted(commands.values(), key=lambda item: item.digest)),
        reproduction_only_checker_bindings={},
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
            sorted(
                {
                    entries[CLOSURE_CAPABILITY].implementation_digest,
                    entries[AUDIT_CAPABILITY].implementation_digest,
                }
            )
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
        corpus_bundle=bundle,
    )


def build_native_darwin_arm64_generated_gf2_positive_canary_inputs_v2(
    *,
    repository_root: Path = DEFAULT_ROOT,
    python_executable: Path = Path(sys.executable),
) -> GeneratedGF2PositiveCanaryInputsV2:
    """Bind portable GF(2) qualification inputs to the chosen Darwin target.

    This still creates no ``VerifierProfileV2`` or deployment candidate.  It
    merely refuses to attach the target name to bytes captured from another
    operating system or architecture.
    """

    result = compose_generated_gf2_positive_operational_inputs_v2(
        repository_root=repository_root,
        python_executable=python_executable,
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
    options = parser.parse_args(arguments)
    result = build_native_darwin_arm64_generated_gf2_positive_canary_inputs_v2()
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
