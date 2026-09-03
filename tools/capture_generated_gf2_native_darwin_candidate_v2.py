#!/usr/bin/env python3
"""Capture an authority-inert native-Darwin candidate for the GF(2) canary.

This bridge deliberately stops at candidate construction.  It neither reviews
the runtime closure nor runs qualification, approves a deployment, activates a
profile, modifies authority state, or writes to the research journal.

The bridge requires the committed successor-review manifest and its committed
corpus companion, then re-authors the GF(2) inputs from the current source tree
as a freshness check.  It cannot silently attach a current native-Darwin
profile to stale, transient, or substituted canary bytes.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import stat
import sys
from typing import Final


DEFAULT_ROOT = Path(__file__).resolve().parents[1]
for _path in (DEFAULT_ROOT, DEFAULT_ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph.canonical import (  # noqa: E402
    canonical_json_bytes,
    sha256_digest,
)
from proofgraph.closure_v2 import closure_v2_implementation_digest  # noqa: E402
from proofgraph.generated_gf2_successor_review_input_v2 import (  # noqa: E402
    GeneratedGF2SuccessorReviewInputV2,
    GeneratedGF2SuccessorReviewInputV2Error,
    read_generated_gf2_successor_review_input_v2,
    review_generated_gf2_successor_review_input_v2,
)
from proofgraph.reproduction_v3 import (  # noqa: E402
    reproduction_v3_issuer_implementation_digest,
)
from proofgraph.verification_native_darwin_deployment_v2 import (  # noqa: E402
    NativeDarwinDeploymentV2Error,
    NativeDarwinExecutorDeploymentConfigurationV2,
    NativeDarwinVerifierCandidateV2,
    capture_native_darwin_verifier_candidate_v2,
    read_native_darwin_executor_deployment_configuration_v2,
    read_native_darwin_verifier_candidate_v2,
    reconstruct_native_darwin_executor_v2,
    write_native_darwin_verifier_candidate_v2,
)
from proofgraph.verification_native_darwin_environment_v2 import (  # noqa: E402
    NATIVE_DARWIN_COORDINATOR_EXECUTABLE_ROLE_V2,
    NATIVE_DARWIN_COORDINATOR_RUNTIME_ROLE_PREFIX_V2,
)
from proofgraph.verification_operational_qualification_v2 import (  # noqa: E402
    OperationalQualificationCorpusBundleV2,
    OperationalQualificationCorpusInputArchiveV2,
    OperationalQualificationV2Error,
    export_operational_qualification_corpus_input_archive_v2,
    read_operational_qualification_corpus_input_archive_v2,
)
from tools.build_generated_gf2_operational_corpus_v2 import (  # noqa: E402
    AUDIT_ADAPTER_RELATIVE_PATH,
    NATIVE_DARWIN_ARM64_PROFILE_ID,
    PROFILE_VERSION,
    GeneratedGF2PositiveCanaryInputsV2,
    build_native_darwin_arm64_generated_gf2_positive_canary_inputs_v2,
)
from tools.run_generated_gf2_reproduction_v3 import (  # noqa: E402
    generated_gf2_reproduction_v3_runner_digest,
)


CAPTURE_STATUS: Final = "candidate-captured-authority-inert"
_MAX_BOUND_EXECUTABLE_BYTES: Final = 8 * 1024 * 1024
_READ_CHUNK_BYTES: Final = 64 * 1024


class GeneratedGF2NativeDarwinCandidateV2Error(RuntimeError):
    """The exact GF(2)-to-native-Darwin candidate bridge failed closed."""


@dataclass(frozen=True, slots=True)
class PreparedGeneratedGF2NativeDarwinCandidateV2:
    """Validated inputs ready for the framework's generic candidate capture."""

    authored_inputs: GeneratedGF2PositiveCanaryInputsV2
    successor_review_input: GeneratedGF2SuccessorReviewInputV2
    corpus_archive: OperationalQualificationCorpusInputArchiveV2
    corpus_bundle: OperationalQualificationCorpusBundleV2
    deployment_configuration: NativeDarwinExecutorDeploymentConfigurationV2
    executor: object
    coordinator_runtime_files: tuple[tuple[str, Path], ...]
    additional_critical_files: tuple[tuple[str, Path], ...]
    successor_review_input_manifest_digest: str
    authority_effect: str = "none"
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False


@dataclass(frozen=True, slots=True)
class CapturedGeneratedGF2NativeDarwinCandidateV2:
    """One exact authority-inert candidate and its GF(2) bridge identity."""

    candidate: NativeDarwinVerifierCandidateV2
    successor_review_input_manifest_digest: str
    published_path: Path | None = None
    authority_effect: str = "none"
    status: str = CAPTURE_STATUS
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False
    trust_allowlist_modified: bool = False
    claim_status_modified: bool = False
    research_journal_modified: bool = False


def _fail(message: str) -> GeneratedGF2NativeDarwinCandidateV2Error:
    return GeneratedGF2NativeDarwinCandidateV2Error(message)


def _require_record(record: object, expected: type[object], label: str) -> None:
    if type(record) is not expected:
        raise _fail(f"{label} has an inexact type")
    try:
        record.require_valid_digest()  # type: ignore[union-attr]
    except Exception as exc:
        raise _fail(f"{label} has an invalid exact identity") from exc


def _python_executable_from_successor_review_input(
    manifest: GeneratedGF2SuccessorReviewInputV2,
) -> Path:
    """Recover the exact Python path already sealed into the launcher bytes."""

    first_line, separator, _remainder = manifest.reproduction_runner_payload.partition(
        b"\n"
    )
    try:
        decoded = first_line.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise _fail("successor reproduction launcher shebang is not UTF-8") from exc
    if (
        separator != b"\n"
        or not decoded.startswith("#!")
        or not decoded.endswith(" -I")
    ):
        raise _fail("successor reproduction launcher shebang is inexact")
    raw_path = decoded[2:-3]
    path = Path(raw_path)
    if (
        not raw_path
        or any(character.isspace() for character in raw_path)
        or not path.is_absolute()
        or path.as_posix() != raw_path
        or any(part in {"", ".", ".."} for part in path.parts[1:])
    ):
        raise _fail("successor reproduction launcher names a noncanonical Python")
    return path


def _read_bound_executable(path: Path) -> bytes:
    if type(path) is not type(Path()) or not path.is_absolute():
        raise _fail("configured executable path is not one exact absolute Path")
    descriptor: int | None = None
    try:
        named = path.stat(follow_symlinks=False)
        if path.is_symlink() or not stat.S_ISREG(named.st_mode):
            raise _fail("configured executable is not one non-symlink regular file")
        if not named.st_mode & 0o111 or not 0 < named.st_size <= _MAX_BOUND_EXECUTABLE_BYTES:
            raise _fail("configured executable mode or size is unsafe")
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(path, flags)
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or (before.st_dev, before.st_ino) != (named.st_dev, named.st_ino)
            or before.st_size != named.st_size
        ):
            raise _fail("configured executable changed while being opened")
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
            if not chunk:
                raise _fail("configured executable ended early")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise _fail("configured executable grew while being read")
        after = os.fstat(descriptor)
        identity = lambda item: (
            item.st_dev,
            item.st_ino,
            item.st_mode,
            item.st_size,
            item.st_mtime_ns,
            item.st_ctime_ns,
        )
        if identity(before) != identity(after):
            raise _fail("configured executable changed while being read")
        return b"".join(chunks)
    except GeneratedGF2NativeDarwinCandidateV2Error:
        raise
    except OSError as exc:
        raise _fail("configured executable cannot be read safely") from exc
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass


def _require_deployment_bindings(
    inputs: GeneratedGF2PositiveCanaryInputsV2,
    configuration: NativeDarwinExecutorDeploymentConfigurationV2,
) -> None:
    configured = {
        item["alias"]: item
        for item in configuration.executor_configuration["executable_bindings"]
    }
    required = {
        item.executable_alias: item.executable_digest
        for item in inputs.corpus_bundle.corpus.command_specs
    }
    required[inputs.corpus_bundle.corpus.timeout_control_executable_alias] = (
        inputs.corpus_bundle.corpus.timeout_control_executable_digest
    )
    required[inputs.reproduction_runner_executable_alias] = (
        inputs.reproduction_runner_executable_digest
    )
    if any(
        alias not in configured or configured[alias]["digest"] != digest
        for alias, digest in required.items()
    ):
        raise _fail("native-Darwin executable bindings differ from the GF(2) corpus")
    python_binding = configured.get("python3")
    if python_binding is None or (
        python_binding["path"] != inputs.python_executable_path.as_posix()
        or python_binding["digest"] != inputs.python_executable_digest
    ):
        raise _fail("native-Darwin python3 binding differs from authored Python")
    runner_binding = configured[inputs.reproduction_runner_executable_alias]
    runner_path = Path(runner_binding["path"])
    if sha256_digest(_read_bound_executable(runner_path)) != runner_binding["digest"]:
        raise _fail("installed GF(2) reproduction launcher digest differs")
    if runner_binding["digest"] != inputs.reproduction_runner_executable_digest:
        raise _fail("installed GF(2) reproduction launcher is not the authored one")
    runner_execute_paths = tuple(
        (item["path"], item["digest"])
        for item in runner_binding["runtime_execute_paths"]
    )
    if runner_execute_paths != (
        (
            inputs.python_executable_path.as_posix(),
            inputs.python_executable_digest,
        ),
    ):
        raise _fail(
            "installed GF(2) reproduction launcher does not execute only its "
            "exact authored Python"
        )


def _read_exact_repository_payload(root: Path, relative_path: str) -> bytes:
    candidate = root.joinpath(*relative_path.split("/"))
    try:
        selected = candidate.resolve(strict=True)
        selected.relative_to(root)
        before = selected.stat(follow_symlinks=False)
        payload = selected.read_bytes()
        after = selected.stat(follow_symlinks=False)
    except (OSError, ValueError) as exc:
        raise _fail("required GF(2) implementation source is unavailable") from exc
    identity = lambda item: (
        item.st_dev,
        item.st_ino,
        item.st_mode,
        item.st_size,
        item.st_mtime_ns,
        item.st_ctime_ns,
    )
    if (
        candidate.is_symlink()
        or not stat.S_ISREG(before.st_mode)
        or not 0 < before.st_size <= _MAX_BOUND_EXECUTABLE_BYTES
        or len(payload) != before.st_size
        or identity(before) != identity(after)
    ):
        raise _fail("required GF(2) implementation source changed or is unsafe")
    return payload


def _review_successor_input(
    *,
    manifest: GeneratedGF2SuccessorReviewInputV2,
    inputs: GeneratedGF2PositiveCanaryInputsV2,
    corpus_archive: OperationalQualificationCorpusInputArchiveV2,
    repository_root: Path,
) -> OperationalQualificationCorpusBundleV2:
    _require_record(
        manifest,
        GeneratedGF2SuccessorReviewInputV2,
        "generated GF(2) successor review input",
    )
    audit_payload = _read_exact_repository_payload(
        repository_root, AUDIT_ADAPTER_RELATIVE_PATH
    )
    runner_source_digest = generated_gf2_reproduction_v3_runner_digest()
    try:
        bundle = review_generated_gf2_successor_review_input_v2(
            manifest,
            corpus_archive=corpus_archive,
            expected_dependency_audit_adapter_digest=sha256_digest(audit_payload),
            expected_reproduction_v3_runner_source_digest=runner_source_digest,
        )
    except Exception as exc:
        raise _fail(
            "generated GF(2) successor review input failed exact companion review"
        ) from exc
    if (
        manifest.target_profile_id != inputs.target_profile_id
        or manifest.target_profile_version != inputs.target_profile_version
        or manifest.problem_manifest != inputs.problem_manifest
        or manifest.problem_manifest_digest != inputs.problem_manifest_digest
        or manifest.validator_registry != inputs.validator_registry
        or manifest.acceptance_policy != inputs.acceptance_policy
        or manifest.statement_artifact != inputs.statement_artifact
        or manifest.operational_corpus_digest
        != inputs.corpus_bundle.corpus.corpus_digest
        or manifest.operational_corpus_input_archive_digest
        != corpus_archive.archive_digest
        or manifest.operational_corpus_input_archive_size_bytes
        != corpus_archive.size_bytes
        or manifest.closure_v2_implementation_digest
        != closure_v2_implementation_digest()
        or manifest.reproduction_v3_issuer_implementation_digest
        != reproduction_v3_issuer_implementation_digest()
        or manifest.reproduction_v3_runner_source_digest != runner_source_digest
        or manifest.reproduction_runner_digest
        != inputs.reproduction_runner_digest
        or manifest.reproduction_runner_python_executable_digest
        != inputs.python_executable_digest
        or manifest.reproduction_runner_executable_alias
        != inputs.reproduction_runner_executable_alias
        or manifest.reproduction_runner_executable_digest
        != inputs.reproduction_runner_executable_digest
        or manifest.reproduction_runner_payload
        != inputs.reproduction_runner_executable_payload
        or manifest.reproduction_carrier_commands
        != inputs.reproduction_carriers
        or manifest.reproduction_commands_v2 != inputs.reproduction_commands
        or manifest.runtime_toolchain_manifest_digest
        != inputs.reproduction_toolchain_digest
        or manifest.authority_effect != "none"
        or manifest.qualification_created
        or manifest.semantic_approval_created
        or manifest.deployment_review_created
        or manifest.owner_approval_created
        or manifest.activation_created
    ):
        raise _fail(
            "generated GF(2) successor review input differs from exact authored bytes"
        )
    return bundle


def _validated_authored_inputs(
    *,
    successor_review_input: GeneratedGF2SuccessorReviewInputV2,
    corpus_archive: OperationalQualificationCorpusInputArchiveV2,
    repository_root: Path,
) -> tuple[
    OperationalQualificationCorpusBundleV2,
    GeneratedGF2PositiveCanaryInputsV2,
]:
    _require_record(
        successor_review_input,
        GeneratedGF2SuccessorReviewInputV2,
        "generated GF(2) successor review input",
    )
    python_executable = _python_executable_from_successor_review_input(
        successor_review_input
    )
    try:
        inputs = build_native_darwin_arm64_generated_gf2_positive_canary_inputs_v2(
            repository_root=repository_root,
            python_executable=python_executable,
            reproduction_toolchain_digest=(
                successor_review_input.runtime_toolchain_manifest_digest
            ),
        )
    except Exception as exc:
        raise _fail("current generated GF(2) inputs cannot be re-authored") from exc
    bundle = _review_successor_input(
        manifest=successor_review_input,
        inputs=inputs,
        corpus_archive=corpus_archive,
        repository_root=repository_root,
    )
    try:
        retained_archive = export_operational_qualification_corpus_input_archive_v2(
            bundle
        )
        authored_archive = export_operational_qualification_corpus_input_archive_v2(
            inputs.corpus_bundle
        )
    except Exception as exc:
        raise _fail("generated GF(2) corpus archive is malformed") from exc
    if (
        retained_archive.archive_bytes != corpus_archive.archive_bytes
        or authored_archive.archive_bytes != corpus_archive.archive_bytes
        or retained_archive.archive_digest != corpus_archive.archive_digest
        or authored_archive.archive_digest != corpus_archive.archive_digest
        or retained_archive.corpus_digest != corpus_archive.corpus_digest
        or authored_archive.corpus_digest != corpus_archive.corpus_digest
    ):
        raise _fail(
            "persisted successor corpus differs from current source authoring"
        )
    return bundle, inputs


def prepare_generated_gf2_native_darwin_candidate_v2(
    *,
    successor_review_input: GeneratedGF2SuccessorReviewInputV2,
    corpus_archive: OperationalQualificationCorpusInputArchiveV2,
    deployment_configuration: NativeDarwinExecutorDeploymentConfigurationV2,
    coordinator_runtime_files: tuple[tuple[str, Path], ...],
    repository_root: Path = DEFAULT_ROOT,
    additional_critical_files: tuple[tuple[str, Path], ...] = (),
) -> PreparedGeneratedGF2NativeDarwinCandidateV2:
    """Validate exact current GF(2) inputs and reconstruct one Darwin executor."""

    _require_record(
        deployment_configuration,
        NativeDarwinExecutorDeploymentConfigurationV2,
        "native-Darwin deployment configuration",
    )
    if (
        deployment_configuration.architecture != "arm64"
        or deployment_configuration.operating_system.value != "darwin"
    ):
        raise _fail("deployment configuration names another native target")
    if type(repository_root) is not type(Path()):
        raise _fail("repository root has an inexact type")
    try:
        selected_root = repository_root.resolve(strict=True)
    except OSError as exc:
        raise _fail("repository root is unavailable") from exc
    if not selected_root.is_dir():
        raise _fail("repository root is not a directory")
    bundle, authored_inputs = _validated_authored_inputs(
        successor_review_input=successor_review_input,
        corpus_archive=corpus_archive,
        repository_root=selected_root,
    )
    _require_deployment_bindings(authored_inputs, deployment_configuration)
    try:
        executor = reconstruct_native_darwin_executor_v2(deployment_configuration)
    except Exception as exc:
        raise _fail("native-Darwin executor cannot be reconstructed exactly") from exc
    return PreparedGeneratedGF2NativeDarwinCandidateV2(
        authored_inputs=authored_inputs,
        successor_review_input=successor_review_input,
        corpus_archive=corpus_archive,
        corpus_bundle=bundle,
        deployment_configuration=deployment_configuration,
        executor=executor,
        coordinator_runtime_files=coordinator_runtime_files,
        additional_critical_files=additional_critical_files,
        successor_review_input_manifest_digest=(
            successor_review_input.manifest_digest
        ),
    )


def _require_captured_candidate(
    prepared: PreparedGeneratedGF2NativeDarwinCandidateV2,
    candidate: NativeDarwinVerifierCandidateV2,
) -> None:
    _require_record(candidate, NativeDarwinVerifierCandidateV2, "captured candidate")
    inputs = prepared.authored_inputs
    if (
        candidate.profile.profile_id != inputs.target_profile_id
        or candidate.profile.profile_version != inputs.target_profile_version
        or candidate.profile.architecture != "arm64"
        or candidate.deployment_configuration != prepared.deployment_configuration
        or candidate.validator_registry != inputs.validator_registry
        or candidate.acceptance_policy != inputs.acceptance_policy
        or candidate.operational_corpus_digest != prepared.corpus_archive.corpus_digest
        or candidate.toolchain_manifest_digest
        != inputs.reproduction_toolchain_digest
        or prepared.successor_review_input_manifest_digest
        not in candidate.domain_component_digests
        or candidate.authority_effect != "none"
        or candidate.qualification_created
        or candidate.approval_created
        or candidate.activation_created
        or candidate.trust_allowlist_modified
        or candidate.claim_status_modified
        or candidate.research_journal_modified
    ):
        raise _fail(
            "captured candidate differs from the exact authority-inert GF(2) target"
        )


def _capture_prepared(
    prepared: PreparedGeneratedGF2NativeDarwinCandidateV2,
) -> NativeDarwinVerifierCandidateV2:
    inputs = prepared.authored_inputs
    try:
        candidate = capture_native_darwin_verifier_candidate_v2(
            profile_id=NATIVE_DARWIN_ARM64_PROFILE_ID,
            profile_version=PROFILE_VERSION,
            executor=prepared.executor,  # type: ignore[arg-type]
            validator_registry=inputs.validator_registry,
            acceptance_policy=inputs.acceptance_policy,
            operational_corpus_bundle=prepared.corpus_bundle,
            coordinator_runtime_files=prepared.coordinator_runtime_files,
            additional_critical_files=prepared.additional_critical_files,
            additional_domain_component_digests=(
                prepared.successor_review_input_manifest_digest,
            ),
        )
    except Exception as exc:
        raise _fail("native-Darwin GF(2) candidate capture failed") from exc
    _require_captured_candidate(prepared, candidate)
    return candidate


def capture_generated_gf2_native_darwin_candidate_v2(
    *,
    successor_review_input: GeneratedGF2SuccessorReviewInputV2,
    corpus_archive: OperationalQualificationCorpusInputArchiveV2,
    deployment_configuration: NativeDarwinExecutorDeploymentConfigurationV2,
    coordinator_runtime_files: tuple[tuple[str, Path], ...],
    repository_root: Path = DEFAULT_ROOT,
    additional_critical_files: tuple[tuple[str, Path], ...] = (),
) -> CapturedGeneratedGF2NativeDarwinCandidateV2:
    """Capture one candidate without publishing or creating authority."""

    prepared = prepare_generated_gf2_native_darwin_candidate_v2(
        successor_review_input=successor_review_input,
        corpus_archive=corpus_archive,
        deployment_configuration=deployment_configuration,
        coordinator_runtime_files=coordinator_runtime_files,
        repository_root=repository_root,
        additional_critical_files=additional_critical_files,
    )
    candidate = _capture_prepared(prepared)
    return CapturedGeneratedGF2NativeDarwinCandidateV2(
        candidate=candidate,
        successor_review_input_manifest_digest=(
            prepared.successor_review_input_manifest_digest
        ),
    )


def capture_and_publish_generated_gf2_native_darwin_candidate_v2(
    *,
    output_path: Path,
    successor_review_input: GeneratedGF2SuccessorReviewInputV2,
    corpus_archive: OperationalQualificationCorpusInputArchiveV2,
    deployment_configuration: NativeDarwinExecutorDeploymentConfigurationV2,
    coordinator_runtime_files: tuple[tuple[str, Path], ...],
    repository_root: Path = DEFAULT_ROOT,
    additional_critical_files: tuple[tuple[str, Path], ...] = (),
) -> CapturedGeneratedGF2NativeDarwinCandidateV2:
    """Publish, reopen, and recapture one exact authority-inert candidate."""

    prepared = prepare_generated_gf2_native_darwin_candidate_v2(
        successor_review_input=successor_review_input,
        corpus_archive=corpus_archive,
        deployment_configuration=deployment_configuration,
        coordinator_runtime_files=coordinator_runtime_files,
        repository_root=repository_root,
        additional_critical_files=additional_critical_files,
    )
    candidate = _capture_prepared(prepared)
    try:
        published = write_native_darwin_verifier_candidate_v2(
            output_path, candidate
        )
        retained = read_native_darwin_verifier_candidate_v2(published)
    except Exception as exc:
        raise _fail("native-Darwin GF(2) candidate publication failed closed") from exc
    if retained != candidate:
        raise _fail("published native-Darwin GF(2) candidate did not reopen exactly")
    recaptured = _capture_prepared(prepared)
    if recaptured != candidate:
        raise _fail(
            "native-Darwin environment drifted after candidate publication; "
            "the authority-inert published candidate was preserved"
        )
    return CapturedGeneratedGF2NativeDarwinCandidateV2(
        candidate=candidate,
        successor_review_input_manifest_digest=(
            prepared.successor_review_input_manifest_digest
        ),
        published_path=published,
    )


def _explicit_coordinator_runtime_files(
    runtime_paths: list[Path],
) -> tuple[tuple[str, Path], ...]:
    """Bind the CLI process to one explicit, reusable coordinator inventory."""

    if type(runtime_paths) is not list or not runtime_paths:
        raise _fail("at least one explicit coordinator runtime file is required")
    try:
        executable = Path(sys.executable).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise _fail("current coordinator executable is unavailable") from exc
    selected: list[Path] = []
    for path in runtime_paths:
        if type(path) is not type(Path()) or not path.is_absolute():
            raise _fail("coordinator runtime files must be absolute Paths")
        try:
            resolved = path.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            raise _fail("coordinator runtime file does not resolve") from exc
        if path.is_symlink() or resolved != path or not path.is_file():
            raise _fail(
                "coordinator runtime files must be canonical non-symlink regular files"
            )
        if resolved == executable:
            raise _fail(
                "coordinator runtime files must omit the separately bound executable"
            )
        metadata = path.stat(follow_symlinks=False)
        if (
            metadata.st_mode & 0o022
            or (metadata.st_uid == os.geteuid() and metadata.st_mode & 0o200)
            or os.access(path, os.W_OK)
        ):
            raise _fail(
                "coordinator runtime files must not be writable by the "
                "capture identity or group/world"
            )
        selected.append(resolved)
    ordered = tuple(sorted(set(selected), key=lambda item: item.as_posix()))
    if len(ordered) != len(selected):
        raise _fail("coordinator runtime files must not contain duplicates")
    return (
        (NATIVE_DARWIN_COORDINATOR_EXECUTABLE_ROLE_V2, executable),
        *tuple(
            (
                f"{NATIVE_DARWIN_COORDINATOR_RUNTIME_ROLE_PREFIX_V2}{index:04d}",
                path,
            )
            for index, path in enumerate(ordered, start=1)
        ),
    )


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "capture one authority-inert native-Darwin GF(2) verifier candidate"
        )
    )
    parser.add_argument("--deployment-configuration", type=Path, required=True)
    parser.add_argument("--corpus-input-archive", type=Path, required=True)
    parser.add_argument("--successor-review-input", type=Path, required=True)
    parser.add_argument("--candidate-output", type=Path, required=True)
    parser.add_argument(
        "--coordinator-runtime-file",
        action="append",
        type=Path,
        required=True,
        help=(
            "canonical runtime file below the exact current coordinator Python; "
            "repeat for the complete reviewed declaration"
        ),
    )
    parser.add_argument("--repository-root", type=Path, default=DEFAULT_ROOT)
    options = parser.parse_args(arguments)
    try:
        configuration = read_native_darwin_executor_deployment_configuration_v2(
            options.deployment_configuration
        )
        archive = read_operational_qualification_corpus_input_archive_v2(
            options.corpus_input_archive
        )
        successor_review_input = read_generated_gf2_successor_review_input_v2(
            options.successor_review_input
        )
        result = capture_and_publish_generated_gf2_native_darwin_candidate_v2(
            output_path=options.candidate_output,
            successor_review_input=successor_review_input,
            corpus_archive=archive,
            deployment_configuration=configuration,
            coordinator_runtime_files=_explicit_coordinator_runtime_files(
                options.coordinator_runtime_file
            ),
            repository_root=options.repository_root,
        )
    except (
        GeneratedGF2NativeDarwinCandidateV2Error,
        GeneratedGF2SuccessorReviewInputV2Error,
        NativeDarwinDeploymentV2Error,
        OperationalQualificationV2Error,
        OSError,
        ValueError,
    ) as exc:
        sys.stderr.write(f"native-Darwin GF(2) candidate capture failed: {exc}\n")
        return 2
    summary = {
        "schema_version": 1,
        "record_type": "proofgraph.generated-gf2-native-darwin-candidate-result/2",
        "candidate_digest": result.candidate.candidate_digest,
        "profile_digest": result.candidate.profile.profile_digest,
        "profile_id": result.candidate.profile.profile_id,
        "profile_version": result.candidate.profile.profile_version,
        "toolchain_manifest_digest": result.candidate.toolchain_manifest_digest,
        "operational_corpus_digest": result.candidate.operational_corpus_digest,
        "successor_review_input_manifest_digest": (
            result.successor_review_input_manifest_digest
        ),
        "candidate_output": (
            result.published_path.as_posix()
            if result.published_path is not None
            else None
        ),
        "authority_effect": result.authority_effect,
        "status": result.status,
        "qualification_created": result.qualification_created,
        "approval_created": result.approval_created,
        "activation_created": result.activation_created,
        "trust_allowlist_modified": result.trust_allowlist_modified,
        "claim_status_modified": result.claim_status_modified,
        "research_journal_modified": result.research_journal_modified,
    }
    sys.stdout.buffer.write(canonical_json_bytes(summary) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
