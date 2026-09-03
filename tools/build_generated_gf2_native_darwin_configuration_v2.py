#!/usr/bin/env python3
"""Build one exact, authority-inert Darwin executor configuration.

This is the pre-corpus deployment step for the generated-GF(2) ARM64 canary.
It binds already-installed, non-writable executables and explicit runtime
closures, computes the prospective path-independent toolchain identity, and
exclusively publishes the retained executor configuration.  It does not infer
closure completeness or create a candidate, review, qualification, approval,
activation, claim transition, or research-journal write.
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

from proofgraph.canonical import canonical_json_bytes, sha256_digest  # noqa: E402
from proofgraph.executor_darwin_v2 import (  # noqa: E402
    NativeDarwinExecutableBindingV2,
    NativeDarwinExecutorV2Arm64,
    NativeDarwinExecutorV2Policy,
)
from proofgraph.verification_native_darwin_deployment_v2 import (  # noqa: E402
    NativeDarwinExecutorDeploymentConfigurationV2,
    native_darwin_executor_deployment_configuration_v2,
    native_darwin_verification_critical_file_sources_v2,
    read_native_darwin_executor_deployment_configuration_v2,
    reconstruct_native_darwin_executor_v2,
    write_native_darwin_executor_deployment_configuration_v2,
)
from proofgraph.verification_native_darwin_environment_v2 import (  # noqa: E402
    NATIVE_DARWIN_COORDINATOR_EXECUTABLE_ROLE_V2,
    NATIVE_DARWIN_COORDINATOR_RUNTIME_ROLE_PREFIX_V2,
    NativeDarwinVerificationEnvironmentManifestV2,
    capture_native_darwin_verification_environment_v2,
)
from proofgraph.verification_runtime_v2 import (  # noqa: E402
    native_darwin_executor_v2_interface_digest,
    verification_runtime_v2_implementation_digest,
)
from tools.run_generated_gf2_reproduction_v3 import (  # noqa: E402
    RUNNER_EXECUTABLE_ALIAS,
    generated_gf2_reproduction_v3_launcher_bytes,
)


PYTHON_EXECUTABLE_ALIAS: Final = "python3"
_MAX_LAUNCHER_BYTES: Final = 4 * 1024 * 1024


class GeneratedGF2NativeDarwinConfigurationV2Error(RuntimeError):
    """The exact authority-inert deployment input cannot be authored."""


@dataclass(frozen=True, slots=True)
class PreparedGeneratedGF2NativeDarwinConfigurationV2:
    configuration: NativeDarwinExecutorDeploymentConfigurationV2
    prospective_environment: NativeDarwinVerificationEnvironmentManifestV2
    coordinator_runtime_files: tuple[tuple[str, Path], ...]
    authority_effect: str = "none"
    closure_completeness_asserted: bool = False
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False
    trust_allowlist_modified: bool = False
    claim_status_modified: bool = False
    research_journal_modified: bool = False


@dataclass(frozen=True, slots=True)
class PublishedGeneratedGF2NativeDarwinConfigurationV2:
    prepared: PreparedGeneratedGF2NativeDarwinConfigurationV2
    published_path: Path


def _fail(message: str) -> GeneratedGF2NativeDarwinConfigurationV2Error:
    return GeneratedGF2NativeDarwinConfigurationV2Error(message)


def _canonical_path(
    value: Path,
    *,
    label: str,
    directory: bool | None,
) -> Path:
    if type(value) is not type(Path()) or not value.is_absolute():
        raise _fail(f"{label} must be one exact absolute pathlib.Path")
    try:
        resolved = value.resolve(strict=True)
        metadata = value.stat(follow_symlinks=False)
    except (OSError, RuntimeError) as exc:
        raise _fail(f"{label} is unavailable") from exc
    if resolved != value or value.is_symlink():
        raise _fail(f"{label} must be canonical and not a symbolic link")
    if directory is True and not stat.S_ISDIR(metadata.st_mode):
        raise _fail(f"{label} must be a directory")
    if directory is False and not stat.S_ISREG(metadata.st_mode):
        raise _fail(f"{label} must be a regular file")
    return value


def _canonical_paths(
    values: tuple[Path, ...],
    *,
    label: str,
    directory: bool | None,
    nonempty: bool,
) -> tuple[Path, ...]:
    if type(values) is not tuple or (nonempty and not values):
        requirement = "nonempty " if nonempty else ""
        raise _fail(f"{label} must be a {requirement}exact tuple")
    checked = tuple(
        _canonical_path(value, label=f"{label}[{index}]", directory=directory)
        for index, value in enumerate(values)
    )
    if len(set(checked)) != len(checked):
        raise _fail(f"{label} contains a duplicate path")
    return tuple(sorted(checked, key=lambda item: item.as_posix()))


def _stable_file_payload(path: Path, *, label: str, maximum_bytes: int) -> bytes:
    descriptor: int | None = None
    try:
        named = path.stat(follow_symlinks=False)
        if (
            not stat.S_ISREG(named.st_mode)
            or named.st_size <= 0
            or named.st_size > maximum_bytes
        ):
            raise _fail(f"{label} is not one bounded regular file")
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(path, flags)
        opened = os.fstat(descriptor)
        identity = lambda value: (
            value.st_dev,
            value.st_ino,
            value.st_mode,
            value.st_nlink,
            value.st_uid,
            value.st_gid,
            value.st_size,
            value.st_mtime_ns,
            value.st_ctime_ns,
        )
        if identity(opened) != identity(named):
            raise _fail(f"{label} changed while being opened")
        chunks: list[bytes] = []
        remaining = opened.st_size
        while remaining:
            chunk = os.read(descriptor, min(1024 * 1024, remaining))
            if not chunk:
                raise _fail(f"{label} ended early")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1) or identity(os.fstat(descriptor)) != identity(opened):
            raise _fail(f"{label} changed while being read")
        return b"".join(chunks)
    except GeneratedGF2NativeDarwinConfigurationV2Error:
        raise
    except OSError as exc:
        raise _fail(f"{label} cannot be read safely") from exc
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass


def _declared_coordinator_runtime_files(
    *,
    python_executable: Path,
    runtime_files: tuple[Path, ...],
) -> tuple[tuple[str, Path], ...]:
    checked = _canonical_paths(
        runtime_files,
        label="coordinator runtime files",
        directory=False,
        nonempty=True,
    )
    if python_executable in checked:
        raise _fail(
            "coordinator runtime files must omit the separately bound "
            "coordinator executable"
        )
    for path in checked:
        metadata = path.stat(follow_symlinks=False)
        if (
            metadata.st_mode & 0o022
            or (metadata.st_uid == os.geteuid() and metadata.st_mode & 0o200)
            or os.access(path, os.W_OK)
        ):
            raise _fail(
                "coordinator runtime files must not be writable by the "
                "authoring identity or group/world"
            )
    return (
        (NATIVE_DARWIN_COORDINATOR_EXECUTABLE_ROLE_V2, python_executable),
        *tuple(
            (
                f"{NATIVE_DARWIN_COORDINATOR_RUNTIME_ROLE_PREFIX_V2}{index:04d}",
                path,
            )
            for index, path in enumerate(checked, start=1)
        ),
    )


def _prospective_environment(
    *,
    executor: NativeDarwinExecutorV2Arm64,
    coordinator_runtime_files: tuple[tuple[str, Path], ...],
) -> NativeDarwinVerificationEnvironmentManifestV2:
    critical_files = native_darwin_verification_critical_file_sources_v2(
        executor=executor,
        coordinator_runtime_files=coordinator_runtime_files,
        additional_critical_files=(),
    )
    return capture_native_darwin_verification_environment_v2(
        critical_files=critical_files,
        isolation_backend=type(executor).isolation_backend,
        executor_interface_digest=native_darwin_executor_v2_interface_digest(),
        executor_implementation_digest=type(executor).implementation_digest(),
        executor_configuration_digest=executor.configuration_digest,
        coordinator_runtime_implementation_digest=(
            verification_runtime_v2_implementation_digest()
        ),
    )


def prepare_generated_gf2_native_darwin_configuration_v2(
    *,
    python_executable: Path,
    reproduction_launcher: Path,
    launcher_python: Path,
    execution_roots: tuple[Path, ...],
    python_runtime_read_paths: tuple[Path, ...],
    launcher_runtime_read_paths: tuple[Path, ...],
    launcher_runtime_execute_paths: tuple[Path, ...] = (),
    coordinator_runtime_files: tuple[Path, ...],
    policy: NativeDarwinExecutorV2Policy | None = None,
) -> PreparedGeneratedGF2NativeDarwinConfigurationV2:
    """Construct and recapture one exact pre-corpus Darwin configuration."""

    python_path = _canonical_path(
        python_executable,
        label="GF(2) Python executable",
        directory=False,
    )
    runner_path = _canonical_path(
        reproduction_launcher,
        label="GF(2) reproduction launcher",
        directory=False,
    )
    launcher_path = _canonical_path(
        launcher_python,
        label="executor launcher Python",
        directory=False,
    )
    roots = _canonical_paths(
        execution_roots,
        label="execution roots",
        directory=True,
        nonempty=True,
    )
    python_reads = _canonical_paths(
        python_runtime_read_paths,
        label="Python runtime read paths",
        directory=None,
        nonempty=True,
    )
    launcher_reads = _canonical_paths(
        launcher_runtime_read_paths,
        label="launcher runtime read paths",
        directory=None,
        nonempty=True,
    )
    launcher_executes = _canonical_paths(
        launcher_runtime_execute_paths,
        label="launcher runtime execute paths",
        directory=False,
        nonempty=False,
    )
    try:
        current_python = Path(sys.executable).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise _fail("current coordinator Python is unavailable") from exc
    if current_python != python_path:
        raise _fail(
            "the authoring process must run under the exact GF(2) Python "
            "executable it binds"
        )
    if sys.version_info < (3, 14):
        raise _fail("generated-GF(2) target authoring requires Python 3.14+")

    installed_launcher = _stable_file_payload(
        runner_path,
        label="GF(2) reproduction launcher",
        maximum_bytes=_MAX_LAUNCHER_BYTES,
    )
    try:
        expected_launcher = generated_gf2_reproduction_v3_launcher_bytes(
            python_path
        )
    except Exception as exc:
        raise _fail("current GF(2) reproduction launcher cannot be materialized") from exc
    if installed_launcher != expected_launcher:
        raise _fail(
            "installed GF(2) reproduction launcher differs from the exact "
            "current source and Python path"
        )
    python_digest = sha256_digest(
        _stable_file_payload(
            python_path,
            label="GF(2) Python executable",
            maximum_bytes=512 * 1024 * 1024,
        )
    )
    bindings = {
        PYTHON_EXECUTABLE_ALIAS: NativeDarwinExecutableBindingV2(
            path=python_path,
            digest=python_digest,
            runtime_read_paths=python_reads,
        ),
        RUNNER_EXECUTABLE_ALIAS: NativeDarwinExecutableBindingV2(
            path=runner_path,
            digest=sha256_digest(installed_launcher),
            runtime_read_paths=python_reads,
            runtime_execute_paths=(python_path,),
        ),
    }
    selected_policy = (
        NativeDarwinExecutorV2Policy() if policy is None else policy
    )
    if type(selected_policy) is not NativeDarwinExecutorV2Policy:
        raise _fail("policy must be the exact native-Darwin V2 policy type")
    try:
        executor = NativeDarwinExecutorV2Arm64(
            executable_bindings=bindings,
            execution_roots=roots,
            launcher_python=launcher_path,
            launcher_runtime_read_paths=launcher_reads,
            launcher_runtime_execute_paths=launcher_executes,
            policy=selected_policy,
        )
        configuration = native_darwin_executor_deployment_configuration_v2(
            executor
        )
        reconstructed = reconstruct_native_darwin_executor_v2(configuration)
        if reconstructed.configuration_digest != executor.configuration_digest:
            raise _fail("reconstructed executor configuration identity differs")
        declared_coordinator = _declared_coordinator_runtime_files(
            python_executable=python_path,
            runtime_files=coordinator_runtime_files,
        )
        environment = _prospective_environment(
            executor=reconstructed,
            coordinator_runtime_files=declared_coordinator,
        )
    except GeneratedGF2NativeDarwinConfigurationV2Error:
        raise
    except Exception as exc:
        raise _fail(
            "native-Darwin executor configuration or prospective toolchain "
            "capture failed closed"
        ) from exc
    return PreparedGeneratedGF2NativeDarwinConfigurationV2(
        configuration=configuration,
        prospective_environment=environment,
        coordinator_runtime_files=declared_coordinator,
    )


def build_and_publish_generated_gf2_native_darwin_configuration_v2(
    *,
    output_path: Path,
    python_executable: Path,
    reproduction_launcher: Path,
    launcher_python: Path,
    execution_roots: tuple[Path, ...],
    python_runtime_read_paths: tuple[Path, ...],
    launcher_runtime_read_paths: tuple[Path, ...],
    launcher_runtime_execute_paths: tuple[Path, ...] = (),
    coordinator_runtime_files: tuple[Path, ...],
    policy: NativeDarwinExecutorV2Policy | None = None,
) -> PublishedGeneratedGF2NativeDarwinConfigurationV2:
    """Prepare, exclusively publish, reopen, and recapture the exact boundary."""

    prepared = prepare_generated_gf2_native_darwin_configuration_v2(
        python_executable=python_executable,
        reproduction_launcher=reproduction_launcher,
        launcher_python=launcher_python,
        execution_roots=execution_roots,
        python_runtime_read_paths=python_runtime_read_paths,
        launcher_runtime_read_paths=launcher_runtime_read_paths,
        launcher_runtime_execute_paths=launcher_runtime_execute_paths,
        coordinator_runtime_files=coordinator_runtime_files,
        policy=policy,
    )
    try:
        published = write_native_darwin_executor_deployment_configuration_v2(
            output_path,
            prepared.configuration,
        )
        retained = read_native_darwin_executor_deployment_configuration_v2(
            published
        )
        if retained != prepared.configuration:
            raise _fail("published executor configuration differs after reopen")
        reconstructed = reconstruct_native_darwin_executor_v2(retained)
        recaptured = _prospective_environment(
            executor=reconstructed,
            coordinator_runtime_files=prepared.coordinator_runtime_files,
        )
        if recaptured != prepared.prospective_environment:
            raise _fail(
                "native-Darwin runtime drifted after configuration publication; "
                "the authority-inert output was preserved"
            )
    except GeneratedGF2NativeDarwinConfigurationV2Error:
        raise
    except Exception as exc:
        raise _fail(
            "native-Darwin configuration publication failed closed"
        ) from exc
    return PublishedGeneratedGF2NativeDarwinConfigurationV2(
        prepared=prepared,
        published_path=published,
    )


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "build an exact authority-inert native-Darwin GF(2) executor "
            "configuration and prospective toolchain identity"
        )
    )
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--python-executable", type=Path, required=True)
    parser.add_argument("--reproduction-launcher", type=Path, required=True)
    parser.add_argument("--launcher-python", type=Path, required=True)
    parser.add_argument("--execution-root", type=Path, action="append", required=True)
    parser.add_argument(
        "--python-runtime-read-path",
        type=Path,
        action="append",
        required=True,
    )
    parser.add_argument(
        "--launcher-runtime-read-path",
        type=Path,
        action="append",
        required=True,
    )
    parser.add_argument(
        "--launcher-runtime-execute-path",
        type=Path,
        action="append",
        default=[],
    )
    parser.add_argument(
        "--coordinator-runtime-file",
        type=Path,
        action="append",
        required=True,
        help=(
            "one explicitly declared coordinator runtime regular file; repeat "
            "for the complete reviewed declaration"
        ),
    )
    options = parser.parse_args(arguments)
    try:
        result = build_and_publish_generated_gf2_native_darwin_configuration_v2(
            output_path=options.output,
            python_executable=options.python_executable,
            reproduction_launcher=options.reproduction_launcher,
            launcher_python=options.launcher_python,
            execution_roots=tuple(options.execution_root),
            python_runtime_read_paths=tuple(options.python_runtime_read_path),
            launcher_runtime_read_paths=tuple(
                options.launcher_runtime_read_path
            ),
            launcher_runtime_execute_paths=tuple(
                options.launcher_runtime_execute_path
            ),
            coordinator_runtime_files=tuple(options.coordinator_runtime_file),
        )
    except (GeneratedGF2NativeDarwinConfigurationV2Error, OSError, ValueError) as exc:
        sys.stderr.write(f"native-Darwin GF(2) configuration authoring failed: {exc}\n")
        return 2
    prepared = result.prepared
    summary = {
        "schema_version": 1,
        "record_type": (
            "proofgraph.generated-gf2-native-darwin-configuration-result/2"
        ),
        "configuration_record_digest": (
            prepared.configuration.configuration_record_digest
        ),
        "executor_configuration_digest": (
            prepared.configuration.executor_configuration_digest
        ),
        "prospective_environment_manifest_digest": (
            prepared.prospective_environment.environment_manifest_digest
        ),
        "runtime_toolchain_manifest_digest": (
            prepared.prospective_environment.toolchain_manifest_digest
        ),
        "coordinator_runtime_files": [
            {"role": role, "path": path.as_posix()}
            for role, path in prepared.coordinator_runtime_files
        ],
        "published_path": result.published_path.as_posix(),
        "authority_effect": prepared.authority_effect,
        "closure_completeness_asserted": (
            prepared.closure_completeness_asserted
        ),
        "qualification_created": prepared.qualification_created,
        "approval_created": prepared.approval_created,
        "activation_created": prepared.activation_created,
        "trust_allowlist_modified": prepared.trust_allowlist_modified,
        "claim_status_modified": prepared.claim_status_modified,
        "research_journal_modified": prepared.research_journal_modified,
    }
    sys.stdout.buffer.write(canonical_json_bytes(summary) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
