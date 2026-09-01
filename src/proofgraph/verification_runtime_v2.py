"""Coordinator-owned local execution for an active V2 verifier.

This module is additive and does not alter the historical V1 execution or
authority paths.  It closes the caller-selected-read-path gap in the low-level
Linux V2 executors by accepting bytes, validating their declared identities,
and materializing them in a fresh private job tree owned by the coordinator.

The returned snapshot is raw execution evidence.  It is deliberately not a
mathematical validation decision and cannot by itself change claim status.
Only a resolver-issued :class:`~proofgraph.verification_authority.ActiveVerifierV2`
may enter this runtime, and only a completely successful, bounded execution
produces a snapshot.
"""

from __future__ import annotations

from dataclasses import InitVar, dataclass, fields
import math
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import stat
import tempfile
import threading
from collections.abc import Mapping
from typing import Any, Final
import weakref

from ._verification_filesystem_safety_v2 import (
    require_no_extended_darwin_acl_v2,
)
from .canonical import canonical_json_bytes, sha256_digest, validate_digest
from .errors import IntegrityError, IsolationError
from .executor_v2 import (
    LocalExecutorV2,
    LocalExecutorV2Arm64,
    LocalExecutorV2Arm64CapabilityReport,
    LocalExecutorV2CapabilityReport,
    LocalExecutorV2Policy,
)
from .executor_darwin_v2 import (
    NativeDarwinCapabilityReportV2,
    NativeDarwinExecutorV2Arm64,
    NativeDarwinExecutorV2Policy,
    NativeDarwinExecutorV2X86_64,
)
from .interfaces import ExecutionRequest, ExecutionResult
from .verification_authority import (
    ActiveVerifierV2,
    VerifierAuthorityError,
    VerifierOperatingSystem,
    claim_resolver_issued_live_active_verifier,
    finalize_claimed_live_active_verifier,
    spend_claimed_live_active_verifier,
)
from .verification_environment_v2 import (
    CRITICAL_CLOSURE_EXACT_CAPABILITY,
    VerificationEnvironmentManifestV2,
    VerificationEnvironmentV2Error,
    require_current_verification_environment_v2,
)
from .verification_native_darwin_environment_v2 import (
    NativeDarwinVerificationEnvironmentManifestV2,
    NativeDarwinVerificationEnvironmentV2Error,
    require_current_native_darwin_verification_environment_v2,
)


VERIFICATION_RUNTIME_V2_PROFILE = "proofgraph.verification-runtime-v2/1"
VERIFICATION_RUN_CONFIGURATION_V2_PROFILE = (
    "proofgraph.verification-run-configuration-v2/1"
)
LOCAL_EXECUTOR_V2_INTERFACE_PROFILE = "proofgraph.local-executor-interface/2"
LOCAL_EXECUTOR_V2_CAPABILITY_REPORT_PROFILE = (
    "proofgraph.local-executor-v2-capability-report/1"
)
LOCAL_LINUX_V2_ISOLATION_POLICY_PROFILE = (
    "proofgraph.local-linux-v2-isolation-policy/1"
)
LOCAL_LINUX_V2_NETWORK_POLICY_PROFILE = (
    "proofgraph.local-linux-v2-network-policy/1"
)
NATIVE_DARWIN_EXECUTOR_V2_INTERFACE_PROFILE = (
    "proofgraph.native-darwin-executor-interface/2"
)
NATIVE_DARWIN_EXECUTOR_V2_CAPABILITY_REPORT_PROFILE = (
    "proofgraph.native-darwin-executor-capability-report/3"
)
NATIVE_DARWIN_V2_ISOLATION_POLICY_PROFILE = (
    "proofgraph.native-darwin-v2-isolation-policy/1"
)
NATIVE_DARWIN_V2_NETWORK_POLICY_PROFILE = (
    "proofgraph.native-darwin-v2-network-policy/2"
)
NATIVE_DARWIN_V2_SEATBELT_POLICY_PROFILE = (
    "proofgraph.native-darwin-v2-seatbelt-policy/1"
)
RAW_VERIFIER_EXECUTION_V2_PROFILE = "proofgraph.raw-verifier-execution-v2/3"
LOCAL_LINUX_EXECUTION_ORIGIN_V2 = "linux-local"
MAC_HOSTED_LINUX_VM_EXECUTION_ORIGIN_V2 = "darwin-hosted-linux-vm"
NATIVE_DARWIN_EXECUTION_ORIGIN_V2 = "darwin-native"

_SAFE_STAGE = re.compile(r"\A[a-z][a-z0-9_.-]{0,63}\Z")
_NONCE = re.compile(r"\A[0-9a-f]{64}\Z")
_MAX_RELATIVE_PATH_BYTES: Final = 4096
_MAX_AGGREGATE_INPUT_BYTES: Final = 1024 * 1024 * 1024
_RAW_EXECUTION_FACTORY_TOKEN = object()


NativeLinuxExecutorV2 = LocalExecutorV2 | LocalExecutorV2Arm64
NativeDarwinExecutorV2 = (
    NativeDarwinExecutorV2Arm64 | NativeDarwinExecutorV2X86_64
)
ProductionNativeExecutorV2 = NativeLinuxExecutorV2 | NativeDarwinExecutorV2
ProductionExecutorPolicyV2 = LocalExecutorV2Policy | NativeDarwinExecutorV2Policy
VerificationEnvironmentManifest = (
    VerificationEnvironmentManifestV2 | NativeDarwinVerificationEnvironmentManifestV2
)


class VerifierRuntimeV2Error(IntegrityError):
    """A V2 verifier run cannot safely produce raw execution evidence."""


def local_executor_v2_interface_digest() -> str:
    """Return the stable identity of the exact executor interface used here."""

    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1,
                "profile": LOCAL_EXECUTOR_V2_INTERFACE_PROFILE,
                "interface_version": LocalExecutorV2.interface_version,
                "request_type": "proofgraph.interfaces.ExecutionRequest",
                "result_type": "proofgraph.interfaces.ExecutionResult",
            }
        )
    )


_VERIFICATION_RUNTIME_V2_IMPLEMENTATION_SOURCES: Final = (
    "verification_runtime_v2.py",
    "_verification_filesystem_safety_v2.py",
    "verification_environment_v2.py",
    "verification_native_darwin_environment_v2.py",
    "verification_native_darwin_deployment_v2.py",
    "executor_v2.py",
    "_executor_v2_worker.py",
    "executor_darwin_v2.py",
    "_executor_darwin_v2_worker.py",
    "verification_authority.py",
    "verification_authority_state_v2.py",
    "verification_deployment_review_v2.py",
    "verification_reproducer_binding_v2.py",
    "canonical.py",
    "errors.py",
    "interfaces.py",
    "models.py",
)


def _verification_runtime_v2_implementation_source_names() -> tuple[str, ...]:
    """Close the runtime identity over native authority-record validation."""

    from .verification_native_darwin_qualification_v2 import (
        native_darwin_qualification_source_closure_v2,
    )

    return tuple(
        sorted(
            {
                *_VERIFICATION_RUNTIME_V2_IMPLEMENTATION_SOURCES,
                *native_darwin_qualification_source_closure_v2(),
            }
        )
    )


def verification_runtime_v2_implementation_digest() -> str:
    """Identify the exact coordinator-runtime source closure.

    This is intentionally evaluated afresh.  A source edit after profile
    resolution must not be hidden by a process-local digest cache.
    """

    module_root = Path(__file__).resolve().parent
    source_digests = {
        name: sha256_digest((module_root / name).read_bytes())
        for name in _verification_runtime_v2_implementation_source_names()
    }
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1,
                "profile": VERIFICATION_RUNTIME_V2_PROFILE,
                "source_digests": source_digests,
            }
        )
    )


def _require_digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise VerifierRuntimeV2Error(
            f"{label} must be a canonical SHA-256 digest"
        ) from exc


def _require_exact_executor(executor: object) -> ProductionNativeExecutorV2:
    if type(executor) not in (
        LocalExecutorV2,
        LocalExecutorV2Arm64,
        NativeDarwinExecutorV2Arm64,
        NativeDarwinExecutorV2X86_64,
    ):
        raise VerifierRuntimeV2Error(
            "production V2 runtime requires one exact native Linux or native "
            "Darwin V2 executor instance"
        )
    return executor  # type: ignore[return-value]


def _is_native_darwin_executor(executor: object) -> bool:
    return type(executor) in (
        NativeDarwinExecutorV2Arm64,
        NativeDarwinExecutorV2X86_64,
    )


def _native_darwin_acl_free_directory_identity(
    path: Path,
    *,
    label: str,
) -> tuple[int, ...]:
    """Return one descriptor-bound ACL-free Darwin directory identity."""

    try:
        named = path.stat(follow_symlinks=False)
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise VerifierRuntimeV2Error(
            f"{label} cannot be opened for native Darwin ACL custody"
        ) from exc
    try:
        try:
            require_no_extended_darwin_acl_v2(descriptor, label=label)
            observed = os.fstat(descriptor)
        except OSError as exc:
            raise VerifierRuntimeV2Error(
                f"{label} has unsafe or unprovable extended-ACL custody"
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
            raise VerifierRuntimeV2Error(
                f"{label} changed while checking native Darwin ACL custody"
            )
        return identity
    finally:
        os.close(descriptor)


def _require_exact_linux_executor(
    executor: object,
) -> LocalExecutorV2 | LocalExecutorV2Arm64:
    selected = _require_exact_executor(executor)
    if type(selected) not in (LocalExecutorV2, LocalExecutorV2Arm64):
        raise VerifierRuntimeV2Error(
            "native Linux policy identity requires a Linux executor"
        )
    return selected  # type: ignore[return-value]


def native_darwin_executor_v2_interface_digest() -> str:
    """Return the stable identity of the native Darwin V2 executor interface."""

    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1,
                "profile": NATIVE_DARWIN_EXECUTOR_V2_INTERFACE_PROFILE,
                "interface_version": NativeDarwinExecutorV2Arm64.interface_version,
                "request_type": "proofgraph.interfaces.ExecutionRequest",
                "result_type": "proofgraph.interfaces.ExecutionResult",
            }
        )
    )


def native_darwin_v2_seatbelt_policy_digest(executor: object) -> str:
    """Bind the exact fail-closed Seatbelt contract used by the successor."""

    selected = _require_exact_executor(executor)
    if not _is_native_darwin_executor(selected):
        raise VerifierRuntimeV2Error("native Darwin Seatbelt policy requires Darwin")
    executor_type = type(selected)
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1,
                "profile": NATIVE_DARWIN_V2_SEATBELT_POLICY_PROFILE,
                "architecture": executor_type.native_machine,
                "executor_implementation_digest": executor_type.implementation_digest(),
                "sandbox_interface": "sandbox-exec/private-sbpl",
                "default_operation": "allow",
                "declared_read_paths_only": True,
                "declared_execute_paths_only": True,
                "output_subpath_write_only": True,
                "network_operations_denied": True,
                "process_fork_denied": True,
                "unapproved_process_exec_denied": True,
                "external_signal_denied": True,
                "mach_ipc_denied": True,
                "posix_ipc_denied": True,
                "iokit_denied": True,
                "hard_link_and_clone_denied": True,
            }
        )
    )


def native_darwin_v2_isolation_policy_digest(executor: object) -> str:
    selected = _require_exact_executor(executor)
    if not _is_native_darwin_executor(selected):
        raise VerifierRuntimeV2Error("native Darwin isolation policy requires Darwin")
    executor_type = type(selected)
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1,
                "profile": NATIVE_DARWIN_V2_ISOLATION_POLICY_PROFILE,
                "architecture": executor_type.native_machine,
                "executor_interface_digest": native_darwin_executor_v2_interface_digest(),
                "executor_implementation_digest": executor_type.implementation_digest(),
                "isolation_backend": executor_type.isolation_backend,
                "memory_semantics": executor_type.memory_semantics,
                "descriptor_closure": executor_type.descriptor_closure,
                "seatbelt_policy_digest": native_darwin_v2_seatbelt_policy_digest(
                    selected
                ),
                "fresh_seatbelt_probe_before_and_after": True,
                "request_process_limit": 1,
                "child_process_creation_limit": 0,
            }
        )
    )


def native_darwin_v2_resource_policy_digest(executor: object) -> str:
    selected = _require_exact_executor(executor)
    if not _is_native_darwin_executor(selected):
        raise VerifierRuntimeV2Error("native Darwin resource policy requires Darwin")
    return selected.policy.digest


def native_darwin_v2_network_policy_digest(executor: object) -> str:
    selected = _require_exact_executor(executor)
    if not _is_native_darwin_executor(selected):
        raise VerifierRuntimeV2Error("native Darwin network policy requires Darwin")
    executor_type = type(selected)
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1,
                "profile": NATIVE_DARWIN_V2_NETWORK_POLICY_PROFILE,
                "architecture": executor_type.native_machine,
                "executor_implementation_digest": executor_type.implementation_digest(),
                "request_network_policy": "disabled",
                "seatbelt_network_operations": "denied",
                "qualification_probes": [
                    "inet-bind",
                    "inet-connect",
                    "unix-bind",
                    "unix-connect",
                ],
                "all_socket_capability_denied": False,
            }
        )
    )


def native_darwin_v2_required_profile_component_digests(
    executor: object,
) -> tuple[str, ...]:
    selected = _require_exact_executor(executor)
    if not _is_native_darwin_executor(selected):
        raise VerifierRuntimeV2Error("native Darwin components require Darwin")
    return tuple(
        sorted(
            {
                type(selected).implementation_digest(),
                verification_runtime_v2_implementation_digest(),
            }
        )
    )


def local_linux_v2_isolation_policy_digest(
    executor: object,
) -> str:
    """Bind the stable isolation contract implemented by one native backend.

    Deployment paths and inode observations remain in the executor
    configuration and environment manifests.  This identity covers the
    portable behavior contract plus the exact implementation that enforces it.
    """

    selected = _require_exact_linux_executor(executor)
    executor_type = type(selected)
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1,
                "profile": LOCAL_LINUX_V2_ISOLATION_POLICY_PROFILE,
                "architecture": executor_type.native_machine,
                "executor_interface_digest": local_executor_v2_interface_digest(),
                "executor_implementation_digest": (
                    executor_type.implementation_digest()
                ),
                "isolation_backend": executor_type.isolation_backend,
                "memory_semantics": executor_type.memory_semantics,
                "landlock_minimum_abi": 6,
                "descriptor_bound_initial_exec": True,
                "no_new_privileges_before_exec": True,
                "request_process_limit": 1,
            }
        )
    )


def local_linux_v2_resource_policy_digest(executor: object) -> str:
    """Return the exact constructor-bound resource/harvest policy identity."""

    return _require_exact_linux_executor(executor).policy.digest


def local_linux_v2_network_policy_digest(executor: object) -> str:
    """Bind the exact native backend's disabled-network execution contract."""

    selected = _require_exact_linux_executor(executor)
    executor_type = type(selected)
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1,
                "profile": LOCAL_LINUX_V2_NETWORK_POLICY_PROFILE,
                "architecture": executor_type.native_machine,
                "executor_implementation_digest": (
                    executor_type.implementation_digest()
                ),
                "request_network_policy": "disabled",
                "landlock_tcp_bind_connect": "denied",
                "seccomp_network_and_local_socket_ipc": "denied",
            }
        )
    )


def local_linux_v2_required_profile_component_digests(
    executor: object,
) -> tuple[str, ...]:
    """Return the minimum trusted implementation set for native V2 runs.

    Domain issuers and validator implementations remain additional profile
    components and are checked by their own evidence layers.
    """

    selected = _require_exact_linux_executor(executor)
    return tuple(
        sorted(
            {
                type(selected).implementation_digest(),
                verification_runtime_v2_implementation_digest(),
            }
        )
    )


def _require_command(command: object) -> tuple[str, ...]:
    if (
        type(command) is not tuple
        or not command
        or any(
            type(part) is not str
            or not part
            or "\x00" in part
            or "\n" in part
            or "\r" in part
            for part in command
        )
    ):
        raise VerifierRuntimeV2Error(
            "command must be an exact nonempty tuple of bounded plain strings"
        )
    try:
        total = sum(len(part.encode("utf-8")) for part in command)
    except UnicodeEncodeError as exc:
        raise VerifierRuntimeV2Error("command is not valid UTF-8") from exc
    if total > 1024 * 1024:
        raise VerifierRuntimeV2Error("command exceeds the V2 command byte cap")
    return command


def _safe_relative_path(value: object, *, label: str) -> str:
    if type(value) is not str or not value or "\\" in value or "\x00" in value:
        raise VerifierRuntimeV2Error(
            f"{label} must be a nonempty canonical POSIX relative path"
        )
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise VerifierRuntimeV2Error(f"{label} is not valid UTF-8") from exc
    path = PurePosixPath(value)
    if (
        len(encoded) > _MAX_RELATIVE_PATH_BYTES
        or path.is_absolute()
        or path.as_posix() != value
        or any(part in ("", ".", "..") for part in path.parts)
    ):
        raise VerifierRuntimeV2Error(
            f"{label} must be a safe normalized POSIX relative path"
        )
    return value


@dataclass(frozen=True, slots=True)
class CapturedVerifierFileV2:
    """Exact retained bytes and identity of one staged input or output."""

    relative_path: str
    payload: bytes
    payload_digest: str
    size_bytes: int

    def __post_init__(self) -> None:
        _safe_relative_path(self.relative_path, label="captured relative_path")
        if type(self.payload) is not bytes:
            raise VerifierRuntimeV2Error("captured payload must be exact bytes")
        _require_digest(self.payload_digest, "captured payload_digest")
        if type(self.size_bytes) is not int or self.size_bytes < 0:
            raise VerifierRuntimeV2Error(
                "captured size_bytes must be a nonnegative integer"
            )
        if self.size_bytes != len(self.payload):
            raise VerifierRuntimeV2Error("captured byte count does not match payload")
        if sha256_digest(self.payload) != self.payload_digest:
            raise VerifierRuntimeV2Error("captured payload digest does not match bytes")

    def identity_object(self) -> dict[str, object]:
        return {
            "relative_path": self.relative_path,
            "payload_digest": self.payload_digest,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True, slots=True)
class ExecutorCapabilitySnapshotV2:
    """Canonical exact facts returned by one fresh V2 capability probe.

    These are run-local kernel/launcher facts.  They do not purport to rerun or
    replace the broader retained qualification suite represented by the
    bound ``ReviewedVerifierDeploymentV4.verified_capabilities``.
    """

    report_type: str
    machine: str
    kernel_release: str
    landlock_abi: int
    libseccomp_argument_filtering: bool
    seccomp_filter_probe_passed: bool
    descriptor_execve: bool
    known_qemu_user_indicators_absent: bool
    stable_unprivileged_identity: bool
    capability_sets_empty: bool
    enforceable: bool

    @classmethod
    def from_report(
        cls,
        report: LocalExecutorV2CapabilityReport
        | LocalExecutorV2Arm64CapabilityReport,
    ) -> "ExecutorCapabilitySnapshotV2":
        if type(report) not in (
            LocalExecutorV2CapabilityReport,
            LocalExecutorV2Arm64CapabilityReport,
        ):
            raise VerifierRuntimeV2Error(
                "capability probe returned an inexact V2 report"
            )
        return cls(
            report_type=type(report).__name__,
            machine=report.machine,
            kernel_release=report.kernel_release,
            landlock_abi=report.landlock_abi,
            libseccomp_argument_filtering=report.libseccomp_argument_filtering,
            seccomp_filter_probe_passed=report.seccomp_filter_probe_passed,
            descriptor_execve=report.descriptor_execve,
            known_qemu_user_indicators_absent=(
                report.known_qemu_user_indicators_absent
            ),
            stable_unprivileged_identity=report.stable_unprivileged_identity,
            capability_sets_empty=report.capability_sets_empty,
            enforceable=report.enforceable,
        )

    def __post_init__(self) -> None:
        expected_report_types = {
            "LocalExecutorV2CapabilityReport",
            "LocalExecutorV2Arm64CapabilityReport",
        }
        if self.report_type not in expected_report_types:
            raise VerifierRuntimeV2Error("capability report type is unsupported")
        if type(self.machine) is not str or not self.machine:
            raise VerifierRuntimeV2Error("capability machine is invalid")
        if type(self.kernel_release) is not str or not self.kernel_release:
            raise VerifierRuntimeV2Error("capability kernel release is invalid")
        if type(self.landlock_abi) is not int or self.landlock_abi < 0:
            raise VerifierRuntimeV2Error("capability Landlock ABI is invalid")
        for name in (
            "libseccomp_argument_filtering",
            "seccomp_filter_probe_passed",
            "descriptor_execve",
            "known_qemu_user_indicators_absent",
            "stable_unprivileged_identity",
            "capability_sets_empty",
            "enforceable",
        ):
            if type(getattr(self, name)) is not bool:
                raise VerifierRuntimeV2Error(
                    f"capability {name} must be an exact boolean"
                )

    def identity_object(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "profile": LOCAL_EXECUTOR_V2_CAPABILITY_REPORT_PROFILE,
            "report_type": self.report_type,
            "machine": self.machine,
            "kernel_release": self.kernel_release,
            "landlock_abi": self.landlock_abi,
            "libseccomp_argument_filtering": self.libseccomp_argument_filtering,
            "seccomp_filter_probe_passed": self.seccomp_filter_probe_passed,
            "descriptor_execve": self.descriptor_execve,
            "known_qemu_user_indicators_absent": (
                self.known_qemu_user_indicators_absent
            ),
            "stable_unprivileged_identity": self.stable_unprivileged_identity,
            "capability_sets_empty": self.capability_sets_empty,
            "enforceable": self.enforceable,
        }

    @property
    def digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.identity_object()))


_NATIVE_DARWIN_REQUIRED_OBSERVATIONS: Final = (
    "allowed_output_write",
    "allowed_thread",
    "cpu_limit_exact",
    "denied_external_signal",
    "denied_hard_link",
    "denied_inet_bind",
    "denied_inet_connect",
    "denied_posix_spawn",
    "denied_process_fork",
    "denied_symlink_follow_write",
    "denied_unapproved_exec",
    "denied_undeclared_read",
    "denied_undeclared_write",
    "denied_unix_bind",
    "denied_unix_connect",
    "file_size_limit_exact",
    "final_peak_rss_available",
    "memory_monitor_available",
    "open_file_limit_exact",
    "process_limit_zero",
    "probe_completed",
    "stable_unprivileged_identity",
    "credential_taint_absent",
    "exact_descriptor_table",
)
_NATIVE_DARWIN_STABLE_OBSERVATION_CONTRACT: Final = (
    "probe_exit_code_zero",
    "stable_unprivileged_identity",
    "credential_taint_absent",
    "allowed_output_write",
    "denied_undeclared_read",
    "denied_undeclared_write",
    "denied_hard_link",
    "denied_symlink_follow_write",
    "denied_inet_bind",
    "denied_inet_connect",
    "denied_unix_bind",
    "denied_unix_connect",
    "denied_process_fork",
    "denied_posix_spawn",
    "denied_unapproved_exec",
    "denied_external_signal",
    "allowed_thread",
    "exact_descriptor_table",
    "cpu_limit_exact",
    "open_file_limit_exact",
    "file_size_limit_exact",
    "process_limit_zero",
    "memory_monitor_available",
    "final_peak_rss_available",
)


def _native_darwin_report_observations(
    report: NativeDarwinCapabilityReportV2,
) -> tuple[tuple[str, bool], ...]:
    return tuple(
        (name, getattr(report, name))
        for name in _NATIVE_DARWIN_REQUIRED_OBSERVATIONS
    )


def _native_darwin_capability_contract_digest(
    stable_identity: Mapping[str, object],
) -> str:
    return sha256_digest(canonical_json_bytes(dict(stable_identity)))


@dataclass(frozen=True, slots=True)
class NativeDarwinExecutorCapabilitySnapshotV2:
    """Two fresh Darwin probes plus their one stable deployment contract."""

    report_type: str
    machine: str
    kernel_release: str
    macos_version: str
    translated_process: bool
    real_uid: int
    effective_uid: int
    real_gid: int
    effective_gid: int
    credential_taint_absent: bool
    sandbox_exec_path: str
    sandbox_exec_digest: str
    launcher_executable_path: str
    launcher_executable_digest: str
    worker_digest: str
    executor_implementation_digest: str
    executor_configuration_digest: str
    required_observation_contract: tuple[str, ...]
    probe_run_nonce_before: str
    probe_run_nonce_after: str
    probe_report_digest_before: str
    probe_report_digest_after: str
    probe_exit_code_before: int
    probe_exit_code_after: int
    observations: tuple[tuple[str, bool], ...]

    @classmethod
    def from_reports(
        cls,
        before: NativeDarwinCapabilityReportV2,
        after: NativeDarwinCapabilityReportV2,
    ) -> "NativeDarwinExecutorCapabilitySnapshotV2":
        if type(before) is not NativeDarwinCapabilityReportV2 or type(after) is not (
            NativeDarwinCapabilityReportV2
        ):
            raise VerifierRuntimeV2Error(
                "native Darwin capability probes returned an inexact report"
            )
        if before.stable_identity_object() != after.stable_identity_object():
            raise VerifierRuntimeV2Error(
                "native Darwin stable capability identity changed across the run"
            )
        if _native_darwin_report_observations(before) != (
            _native_darwin_report_observations(after)
        ):
            raise VerifierRuntimeV2Error(
                "native Darwin capability observations changed across the run"
            )
        return cls(
            report_type=type(before).__name__,
            machine=before.machine,
            kernel_release=before.kernel_release,
            macos_version=before.macos_version,
            translated_process=before.translated_process,
            real_uid=before.real_uid,
            effective_uid=before.effective_uid,
            real_gid=before.real_gid,
            effective_gid=before.effective_gid,
            credential_taint_absent=before.credential_taint_absent,
            sandbox_exec_path=before.sandbox_exec_path,
            sandbox_exec_digest=before.sandbox_exec_digest,
            launcher_executable_path=before.launcher_executable_path,
            launcher_executable_digest=before.launcher_executable_digest,
            worker_digest=before.worker_digest,
            executor_implementation_digest=before.executor_implementation_digest,
            executor_configuration_digest=before.executor_configuration_digest,
            required_observation_contract=tuple(
                before.stable_identity_object()["required_observation_contract"]
            ),
            probe_run_nonce_before=before.probe_run_nonce,
            probe_run_nonce_after=after.probe_run_nonce,
            probe_report_digest_before=before.digest,
            probe_report_digest_after=after.digest,
            probe_exit_code_before=before.probe_exit_code,  # type: ignore[arg-type]
            probe_exit_code_after=after.probe_exit_code,  # type: ignore[arg-type]
            observations=_native_darwin_report_observations(before),
        )

    def __post_init__(self) -> None:
        if self.report_type != NativeDarwinCapabilityReportV2.__name__:
            raise VerifierRuntimeV2Error(
                "native Darwin capability report type is unsupported"
            )
        for name in (
            "machine",
            "kernel_release",
            "macos_version",
            "sandbox_exec_path",
            "launcher_executable_path",
        ):
            value = getattr(self, name)
            if type(value) is not str or not value or value.strip() != value:
                raise VerifierRuntimeV2Error(
                    f"native Darwin capability {name} is invalid"
                )
        if self.machine not in {"arm64", "x86_64"}:
            raise VerifierRuntimeV2Error(
                "native Darwin capability architecture is unsupported"
            )
        if type(self.translated_process) is not bool or self.translated_process:
            raise VerifierRuntimeV2Error(
                "native Darwin capability must describe a native process"
            )
        for name in ("real_uid", "effective_uid", "real_gid", "effective_gid"):
            value = getattr(self, name)
            if type(value) is not int or value < 0:
                raise VerifierRuntimeV2Error(
                    f"native Darwin capability {name} is invalid"
                )
        if (
            self.real_uid == 0
            or self.real_gid == 0
            or self.real_uid != self.effective_uid
            or self.real_gid != self.effective_gid
        ):
            raise VerifierRuntimeV2Error(
                "native Darwin capability requires equal nonzero real/effective "
                "UID and GID"
            )
        if self.credential_taint_absent is not True:
            raise VerifierRuntimeV2Error(
                "native Darwin capability requires an untainted credential history"
            )
        for name in (
            "sandbox_exec_digest",
            "launcher_executable_digest",
            "worker_digest",
            "executor_implementation_digest",
            "executor_configuration_digest",
            "probe_report_digest_before",
            "probe_report_digest_after",
        ):
            _require_digest(getattr(self, name), f"native Darwin capability {name}")
        for name in ("probe_run_nonce_before", "probe_run_nonce_after"):
            value = getattr(self, name)
            if type(value) is not str or _NONCE.fullmatch(value) is None:
                raise VerifierRuntimeV2Error(
                    f"native Darwin capability {name} is invalid"
                )
        if self.probe_run_nonce_before == self.probe_run_nonce_after:
            raise VerifierRuntimeV2Error(
                "native Darwin capability probes must use distinct fresh nonces"
            )
        if self.probe_report_digest_before == self.probe_report_digest_after:
            raise VerifierRuntimeV2Error(
                "native Darwin fresh capability report identities must differ"
            )
        if (
            type(self.probe_exit_code_before) is not int
            or type(self.probe_exit_code_after) is not int
            or self.probe_exit_code_before != 0
            or self.probe_exit_code_after != 0
        ):
            raise VerifierRuntimeV2Error(
                "native Darwin capability probes must exit successfully"
            )
        if (
            self.required_observation_contract
            != _NATIVE_DARWIN_STABLE_OBSERVATION_CONTRACT
        ):
            raise VerifierRuntimeV2Error(
                "native Darwin stable capability contract is unsupported"
            )
        if type(self.observations) is not tuple or any(
            type(item) is not tuple
            or len(item) != 2
            or type(item[0]) is not str
            or type(item[1]) is not bool
            for item in self.observations
        ):
            raise VerifierRuntimeV2Error(
                "native Darwin capability observations have inexact types"
            )
        expected_observations = tuple(
            (name, True) for name in _NATIVE_DARWIN_REQUIRED_OBSERVATIONS
        )
        if self.observations != expected_observations:
            raise VerifierRuntimeV2Error(
                "native Darwin capability observations do not satisfy the baseline"
            )
        if self.probe_report_digest_before != sha256_digest(
            canonical_json_bytes(self._report_object(self.probe_run_nonce_before))
        ) or self.probe_report_digest_after != sha256_digest(
            canonical_json_bytes(self._report_object(self.probe_run_nonce_after))
        ):
            raise VerifierRuntimeV2Error(
                "native Darwin capability report bytes differ from their retained facts"
            )

    @property
    def enforceable(self) -> bool:
        return True

    def stable_identity_object(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "interface_version": NativeDarwinCapabilityReportV2.interface_version,
            "authority_eligible": NativeDarwinCapabilityReportV2.authority_eligible,
            "machine": self.machine,
            "kernel_release": self.kernel_release,
            "macos_version": self.macos_version,
            "translated_process": self.translated_process,
            "real_uid": self.real_uid,
            "effective_uid": self.effective_uid,
            "real_gid": self.real_gid,
            "effective_gid": self.effective_gid,
            "credential_taint_absent": self.credential_taint_absent,
            "sandbox_exec_path": self.sandbox_exec_path,
            "sandbox_exec_digest": self.sandbox_exec_digest,
            "launcher_executable_path": self.launcher_executable_path,
            "launcher_executable_digest": self.launcher_executable_digest,
            "worker_digest": self.worker_digest,
            "executor_implementation_digest": self.executor_implementation_digest,
            "executor_configuration_digest": self.executor_configuration_digest,
            "required_observation_contract": list(
                self.required_observation_contract
            ),
        }

    def _report_object(self, nonce: str) -> dict[str, object]:
        return {
            **self.stable_identity_object(),
            "probe_run_nonce": nonce,
            "probe_exit_code": 0,
            **dict(self.observations),
            "enforceable": True,
        }

    def identity_object(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "profile": NATIVE_DARWIN_EXECUTOR_V2_CAPABILITY_REPORT_PROFILE,
            "report_type": self.report_type,
            "stable_report_identity": self.stable_identity_object(),
            "probe_run_nonce_before": self.probe_run_nonce_before,
            "probe_run_nonce_after": self.probe_run_nonce_after,
            "probe_report_digest_before": self.probe_report_digest_before,
            "probe_report_digest_after": self.probe_report_digest_after,
            "probe_exit_code_before": self.probe_exit_code_before,
            "probe_exit_code_after": self.probe_exit_code_after,
            "observations": dict(self.observations),
            "enforceable": True,
        }

    @property
    def digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.identity_object()))


ProductionExecutorCapabilitySnapshotV2 = (
    ExecutorCapabilitySnapshotV2 | NativeDarwinExecutorCapabilitySnapshotV2
)


def _require_archived_capability_snapshot_v2(
    snapshot: ExecutorCapabilitySnapshotV2,
) -> None:
    """Re-evaluate the closed V2 capability predicate from retained facts.

    ``enforceable`` is derived by the native report classes.  An archived
    structural snapshot must not be able to assert that boolean independently
    of the facts from which the live runtime obtained it.
    """

    expected_report = {
        LocalExecutorV2.native_machine: LocalExecutorV2CapabilityReport.__name__,
        LocalExecutorV2Arm64.native_machine: (
            LocalExecutorV2Arm64CapabilityReport.__name__
        ),
    }.get(snapshot.machine)
    derived_enforceable = (
        expected_report is not None
        and snapshot.report_type == expected_report
        and snapshot.landlock_abi >= 6
        and snapshot.libseccomp_argument_filtering
        and snapshot.seccomp_filter_probe_passed
        and snapshot.descriptor_execve
        and snapshot.known_qemu_user_indicators_absent
        and snapshot.stable_unprivileged_identity
        and snapshot.capability_sets_empty
    )
    if snapshot.enforceable is not True or not derived_enforceable:
        raise VerifierRuntimeV2Error(
            "archived capability facts do not describe an enforceable native V2 boundary"
        )


def _local_archived_capability_report_digest_v2(
    snapshot: ExecutorCapabilitySnapshotV2,
    *,
    executor_implementation_digest: str,
    executor_configuration_digest: str,
) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                **snapshot.identity_object(),
                "executor_implementation_digest": executor_implementation_digest,
                "executor_configuration_digest": executor_configuration_digest,
            }
        )
    )


def _mac_archived_capability_report_digest_v2(
    snapshot: ExecutorCapabilitySnapshotV2,
    *,
    host_configuration_digest: str,
    image_manifest_digest: str,
    bootstrap_digest: str,
) -> str:
    # Lazy imports preserve the runtime/VM-runtime dependency direction while
    # reusing the exact qualified-deployment identity function.
    from .verification_vm_runtime_v2 import (
        mac_hosted_linux_vm_capability_report_digest,
    )
    from .verifier_vm_protocol import LinuxVerifierVMCapabilitySnapshot

    capability = LinuxVerifierVMCapabilitySnapshot(
        report_type=snapshot.report_type,
        machine=snapshot.machine,
        kernel_release=snapshot.kernel_release,
        landlock_abi=snapshot.landlock_abi,
        libseccomp_argument_filtering=snapshot.libseccomp_argument_filtering,
        seccomp_filter_probe_passed=snapshot.seccomp_filter_probe_passed,
        descriptor_execve=snapshot.descriptor_execve,
        known_qemu_user_indicators_absent=(
            snapshot.known_qemu_user_indicators_absent
        ),
        stable_unprivileged_identity=snapshot.stable_unprivileged_identity,
        capability_sets_empty=snapshot.capability_sets_empty,
        enforceable=snapshot.enforceable,
    )
    return mac_hosted_linux_vm_capability_report_digest(
        host_configuration_digest=host_configuration_digest,
        image_manifest_digest=image_manifest_digest,
        bootstrap_digest=bootstrap_digest,
        capability=capability,
    )


def _local_archived_input_tree_digest_v2(
    inputs: tuple[CapturedVerifierFileV2, ...],
) -> str:
    """Rebuild the deterministic local staging-tree projection.

    Local inputs are created mode 0400 and every derived subdirectory is
    normalized to mode 0500 before either live capture.  Unlike output modes,
    those facts are therefore recoverable from the retained file paths.
    """

    directories: set[str] = set()
    identities: list[dict[str, object]] = []
    for item in inputs:
        parts = PurePosixPath(item.relative_path).parts
        for length in range(1, len(parts)):
            directories.add(PurePosixPath(*parts[:length]).as_posix())
        identities.append(
            {
                **item.identity_object(),
                "kind": "file",
                "mode": 0o400,
            }
        )
    identities.extend(
        {"relative_path": path, "kind": "directory", "mode": 0o500}
        for path in directories
    )
    identities.sort(key=lambda item: str(item["relative_path"]))
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1,
                "profile": "proofgraph.verifier-staged-tree/1",
                "entries": identities,
            }
        )
    )


def _local_archived_output_tree_digest_v2(
    outputs: tuple[CapturedVerifierFileV2, ...],
) -> str:
    """Rebuild the canonical native output-tree projection.

    Accepted native outputs are normalized after the checker has exited: every
    regular file is mode ``0400`` and every represented parent directory is
    mode ``0500``. Empty directory-only output is rejected. Consequently the
    retained paths and bytes are sufficient to reconstruct the complete tree
    identity after a coordinator restart.
    """

    directories: set[str] = set()
    identities: list[dict[str, object]] = []
    for item in outputs:
        parts = PurePosixPath(item.relative_path).parts
        for length in range(1, len(parts)):
            directories.add(PurePosixPath(*parts[:length]).as_posix())
        identities.append(
            {
                **item.identity_object(),
                "kind": "file",
                "mode": 0o400,
            }
        )
    identities.extend(
        {"relative_path": path, "kind": "directory", "mode": 0o500}
        for path in directories
    )
    identities.sort(key=lambda item: str(item["relative_path"]))
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1,
                "profile": "proofgraph.verifier-staged-tree/1",
                "entries": identities,
            }
        )
    )


def _mac_archived_tree_digests_v2(
    inputs: tuple[CapturedVerifierFileV2, ...],
    outputs: tuple[CapturedVerifierFileV2, ...],
) -> tuple[str, str]:
    from .verifier_vm_protocol import (
        LinuxVerifierVMInputFile,
        LinuxVerifierVMRetainedFile,
        linux_verifier_vm_input_tree_digest,
        linux_verifier_vm_output_tree_digest,
    )

    wire_inputs = tuple(
        LinuxVerifierVMInputFile.from_payload(item.relative_path, item.payload)
        for item in inputs
    )
    # The Mac authority runtime rejects executable response artifacts before
    # bridging them, so the lost transport flag has one exact retained value.
    wire_outputs = tuple(
        LinuxVerifierVMRetainedFile.from_payload(
            item.relative_path,
            item.payload,
            executable=False,
        )
        for item in outputs
    )
    return (
        linux_verifier_vm_input_tree_digest(wire_inputs),
        linux_verifier_vm_output_tree_digest(wire_outputs),
    )


def local_executor_v2_capability_report_digest(
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
    report: LocalExecutorV2CapabilityReport
    | LocalExecutorV2Arm64CapabilityReport,
) -> str:
    """Bind a capability report to the exact executor profile it describes."""

    selected = _require_exact_linux_executor(executor)
    expected_report_type = type(selected).capability_report_type
    if type(report) is not expected_report_type:
        raise VerifierRuntimeV2Error(
            "capability report does not match the exact executor architecture"
        )
    snapshot = ExecutorCapabilitySnapshotV2.from_report(report)
    return sha256_digest(
        canonical_json_bytes(
            {
                **snapshot.identity_object(),
                "executor_implementation_digest": (
                    type(selected).implementation_digest()
                ),
                "executor_configuration_digest": selected.configuration_digest,
            }
        )
    )


def native_darwin_executor_v2_capability_report_digest(
    executor: NativeDarwinExecutorV2,
    report: NativeDarwinCapabilityReportV2,
) -> str:
    """Bind a passing fresh probe to one exact Darwin deployment contract."""

    selected = _require_exact_executor(executor)
    if not _is_native_darwin_executor(selected):
        raise VerifierRuntimeV2Error(
            "native Darwin capability identity requires a Darwin executor"
        )
    if type(report) is not NativeDarwinCapabilityReportV2:
        raise VerifierRuntimeV2Error(
            "native Darwin capability report has an inexact type"
        )
    if (
        report.machine != type(selected).native_machine
        or report.executor_implementation_digest
        != type(selected).implementation_digest()
        or report.executor_configuration_digest != selected.configuration_digest
        or report.probe_exit_code != 0
        or report.probe_run_nonce == "0" * 64
        or _NONCE.fullmatch(report.probe_run_nonce) is None
        or _native_darwin_report_observations(report)
        != tuple((name, True) for name in _NATIVE_DARWIN_REQUIRED_OBSERVATIONS)
        or not report.enforceable
    ):
        raise VerifierRuntimeV2Error(
            "native Darwin capability report does not satisfy its exact baseline contract"
        )
    return _native_darwin_capability_contract_digest(
        report.stable_identity_object()
    )


def _native_darwin_archived_capability_report_digest_v2(
    snapshot: NativeDarwinExecutorCapabilitySnapshotV2,
) -> str:
    return _native_darwin_capability_contract_digest(
        snapshot.stable_identity_object()
    )


@dataclass(frozen=True, slots=True)
class VerifierRunConfigurationV2:
    """The exact request policy bound by one V3 verifier approval."""

    command: tuple[str, ...]
    timeout_seconds: int
    memory_bytes: int
    process_limit: int
    network_policy: str
    max_stdout_bytes: int
    max_stderr_bytes: int
    max_output_file_bytes: int
    max_aggregate_output_bytes: int
    max_output_entries: int
    request_environment: tuple[tuple[str, str], ...]
    cache_policy: str
    fresh_nonce_required: bool

    @classmethod
    def for_executor(
        cls,
        executor: ProductionNativeExecutorV2,
        *,
        command: tuple[str, ...],
        timeout_seconds: int,
        memory_bytes: int,
        request_environment: Mapping[str, str] | None = None,
    ) -> "VerifierRunConfigurationV2":
        selected = _require_exact_executor(executor)
        policy = selected.policy
        if type(policy) not in (LocalExecutorV2Policy, NativeDarwinExecutorV2Policy):
            raise VerifierRuntimeV2Error(
                "executor does not carry an exact production V2 policy"
            )
        try:
            declared_environment = selected._validate_environment(  # noqa: SLF001
                {} if request_environment is None else request_environment
            )
        except Exception as exc:
            raise VerifierRuntimeV2Error(
                "declared checker environment is invalid or reserved"
            ) from exc
        return cls(
            command=_require_command(command),
            timeout_seconds=timeout_seconds,
            memory_bytes=memory_bytes,
            process_limit=1,
            network_policy="disabled",
            max_stdout_bytes=policy.max_stdout_bytes,
            max_stderr_bytes=policy.max_stderr_bytes,
            max_output_file_bytes=policy.max_output_file_bytes,
            max_aggregate_output_bytes=policy.max_aggregate_output_bytes,
            max_output_entries=policy.max_output_entries,
            request_environment=tuple(sorted(declared_environment.items())),
            cache_policy="disabled",
            fresh_nonce_required=True,
        )

    def __post_init__(self) -> None:
        _require_command(self.command)
        if type(self.timeout_seconds) is not int or self.timeout_seconds <= 0:
            raise VerifierRuntimeV2Error(
                "run timeout_seconds must be a positive integer"
            )
        if type(self.memory_bytes) is not int or self.memory_bytes <= 0:
            raise VerifierRuntimeV2Error(
                "run memory_bytes must be a positive integer"
            )
        if type(self.process_limit) is not int or self.process_limit != 1:
            raise VerifierRuntimeV2Error("run process_limit must be exactly one")
        if self.network_policy != "disabled":
            raise VerifierRuntimeV2Error("run network policy must be disabled")
        for name in (
            "max_stdout_bytes",
            "max_stderr_bytes",
            "max_output_file_bytes",
            "max_aggregate_output_bytes",
            "max_output_entries",
        ):
            if type(getattr(self, name)) is not int or getattr(self, name) <= 0:
                raise VerifierRuntimeV2Error(f"run {name} must be positive")
        if (
            type(self.request_environment) is not tuple
            or self.request_environment
            != tuple(sorted(set(self.request_environment)))
            or any(
                type(item) is not tuple
                or len(item) != 2
                or type(item[0]) is not str
                or type(item[1]) is not str
                or not item[0]
                or "\x00" in item[0]
                or "\x00" in item[1]
                or item[0] == "PROOFGRAPH_RUN_NONCE"
                for item in self.request_environment
            )
        ):
            raise VerifierRuntimeV2Error(
                "declared checker environment must be canonical and may not override "
                "the executor-owned nonce"
            )
        if self.cache_policy != "disabled":
            raise VerifierRuntimeV2Error("production verifier cache must be disabled")
        if type(self.fresh_nonce_required) is not bool or not self.fresh_nonce_required:
            raise VerifierRuntimeV2Error(
                "production verifier must require a fresh nonce"
            )

    def identity_object(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "profile": VERIFICATION_RUN_CONFIGURATION_V2_PROFILE,
            "command": list(self.command),
            "timeout_seconds": self.timeout_seconds,
            "memory_bytes": self.memory_bytes,
            "process_limit": self.process_limit,
            "network_policy": self.network_policy,
            "max_stdout_bytes": self.max_stdout_bytes,
            "max_stderr_bytes": self.max_stderr_bytes,
            "max_output_file_bytes": self.max_output_file_bytes,
            "max_aggregate_output_bytes": self.max_aggregate_output_bytes,
            "max_output_entries": self.max_output_entries,
            "request_environment": dict(self.request_environment),
            "reserved_executor_environment": {
                "PROOFGRAPH_RUN_NONCE": "execution-request.attempt_id"
            },
            "cache_policy": self.cache_policy,
            "fresh_nonce_required": self.fresh_nonce_required,
        }

    @property
    def digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.identity_object()))


@dataclass(frozen=True, slots=True, weakref_slot=True, kw_only=True, eq=False)
class RawVerifierExecutionV2:
    """Factory-sealed immutable capture of one accepted raw verifier run."""

    _factory_token: InitVar[object]
    snapshot_digest: str
    nonce: str
    profile_digest: str
    deployment_review_digest: str
    approval_digest: str
    certification_scope_digest: str
    authority_timestamp: str
    subject_digest: str
    stage: str
    run_configuration: VerifierRunConfigurationV2
    command_digest: str
    executable_alias: str
    executable_digest: str
    checker_identity_digests: tuple[str, ...]
    toolchain_manifest_digest: str
    executor_interface_digest: str
    executor_implementation_digest: str
    runtime_implementation_digest: str
    executor_configuration_digest: str
    deployment_configuration_digest: str
    run_configuration_digest: str
    environment_manifest_digest: str
    declared_environment_digest: str
    effective_environment_digest: str
    capability_report_digest: str
    capability_report: ProductionExecutorCapabilitySnapshotV2
    required_capabilities: tuple[str, ...]
    verified_capabilities: tuple[str, ...]
    input_tree_digest_before: str
    input_tree_digest_after: str
    inputs: tuple[CapturedVerifierFileV2, ...]
    output_tree_digest: str
    outputs: tuple[CapturedVerifierFileV2, ...]
    stdout: bytes
    stdout_digest: str
    stderr: bytes
    stderr_digest: str
    exit_code: int
    exit_status: str
    wall_time_seconds: float
    peak_memory_bytes: int | None
    isolation_backend: str
    cache_used: bool
    execution_origin: str = LOCAL_LINUX_EXECUTION_ORIGIN_V2
    source_execution_digest: str | None = None
    host_operating_system: str | None = None
    host_architecture: str | None = None
    host_configuration_digest: str | None = None
    host_adapter_implementation_digest: str | None = None
    vm_runner_implementation_digest: str | None = None
    vm_runner_executable_digest: str | None = None
    vm_image_manifest_digest: str | None = None
    vm_bootstrap_digest: str | None = None
    vm_request_digest: str | None = None
    vm_request_envelope_digest: str | None = None
    vm_guest_response_digest: str | None = None
    vm_boot_evidence_digest: str | None = None
    vm_setup_evidence_digest: str | None = None
    guest_operating_system: str | None = None
    guest_architecture: str | None = None
    guest_kernel_release: str | None = None
    guest_isolation_backend: str | None = None
    guest_agent_implementation_digest: str | None = None

    def __post_init__(self, _factory_token: object) -> None:
        if _factory_token is not _RAW_EXECUTION_FACTORY_TOKEN:
            raise TypeError(
                "RawVerifierExecutionV2 can only be created by "
                "ProductionVerifierRuntimeV2"
            )
        self.require_valid()

    def identity_object(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "profile": RAW_VERIFIER_EXECUTION_V2_PROFILE,
            "nonce": self.nonce,
            "profile_digest": self.profile_digest,
            "deployment_review_digest": self.deployment_review_digest,
            "approval_digest": self.approval_digest,
            "certification_scope_digest": self.certification_scope_digest,
            "authority_timestamp": self.authority_timestamp,
            "subject_digest": self.subject_digest,
            "stage": self.stage,
            "run_configuration": self.run_configuration.identity_object(),
            "command_digest": self.command_digest,
            "executable_alias": self.executable_alias,
            "executable_digest": self.executable_digest,
            "checker_identity_digests": list(self.checker_identity_digests),
            "toolchain_manifest_digest": self.toolchain_manifest_digest,
            "executor_interface_digest": self.executor_interface_digest,
            "executor_implementation_digest": self.executor_implementation_digest,
            "runtime_implementation_digest": self.runtime_implementation_digest,
            "executor_configuration_digest": self.executor_configuration_digest,
            "deployment_configuration_digest": self.deployment_configuration_digest,
            "run_configuration_digest": self.run_configuration_digest,
            "environment_manifest_digest": self.environment_manifest_digest,
            "declared_environment_digest": self.declared_environment_digest,
            "effective_environment_digest": self.effective_environment_digest,
            "capability_report_digest": self.capability_report_digest,
            "capability_report": self.capability_report.identity_object(),
            "required_capabilities": list(self.required_capabilities),
            "verified_capabilities": list(self.verified_capabilities),
            "input_tree_digest_before": self.input_tree_digest_before,
            "input_tree_digest_after": self.input_tree_digest_after,
            "inputs": [item.identity_object() for item in self.inputs],
            "output_tree_digest": self.output_tree_digest,
            "outputs": [item.identity_object() for item in self.outputs],
            "stdout_digest": self.stdout_digest,
            "stdout_size_bytes": len(self.stdout),
            "stderr_digest": self.stderr_digest,
            "stderr_size_bytes": len(self.stderr),
            "exit_code": self.exit_code,
            "exit_status": self.exit_status,
            "wall_time_seconds": self.wall_time_seconds,
            "peak_memory_bytes": self.peak_memory_bytes,
            "isolation_backend": self.isolation_backend,
            "cache_used": self.cache_used,
            "execution_origin": self.execution_origin,
            "source_execution_digest": self.source_execution_digest,
            "host_operating_system": self.host_operating_system,
            "host_architecture": self.host_architecture,
            "host_configuration_digest": self.host_configuration_digest,
            "host_adapter_implementation_digest": (
                self.host_adapter_implementation_digest
            ),
            "vm_runner_implementation_digest": (
                self.vm_runner_implementation_digest
            ),
            "vm_runner_executable_digest": self.vm_runner_executable_digest,
            "vm_image_manifest_digest": self.vm_image_manifest_digest,
            "vm_bootstrap_digest": self.vm_bootstrap_digest,
            "vm_request_digest": self.vm_request_digest,
            "vm_request_envelope_digest": self.vm_request_envelope_digest,
            "vm_guest_response_digest": self.vm_guest_response_digest,
            "vm_boot_evidence_digest": self.vm_boot_evidence_digest,
            "vm_setup_evidence_digest": self.vm_setup_evidence_digest,
            "guest_operating_system": self.guest_operating_system,
            "guest_architecture": self.guest_architecture,
            "guest_kernel_release": self.guest_kernel_release,
            "guest_isolation_backend": self.guest_isolation_backend,
            "guest_agent_implementation_digest": (
                self.guest_agent_implementation_digest
            ),
        }

    def _computed_digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.identity_object()))

    def verify_digest(self) -> bool:
        try:
            return self.snapshot_digest == self._computed_digest()
        except (TypeError, ValueError):
            return False

    def require_valid(self) -> None:
        for label, value in (
            ("snapshot_digest", self.snapshot_digest),
            ("profile_digest", self.profile_digest),
            ("deployment_review_digest", self.deployment_review_digest),
            ("approval_digest", self.approval_digest),
            ("certification_scope_digest", self.certification_scope_digest),
            ("subject_digest", self.subject_digest),
            ("command_digest", self.command_digest),
            ("executable_digest", self.executable_digest),
            ("toolchain_manifest_digest", self.toolchain_manifest_digest),
            ("executor_interface_digest", self.executor_interface_digest),
            ("executor_implementation_digest", self.executor_implementation_digest),
            ("runtime_implementation_digest", self.runtime_implementation_digest),
            ("executor_configuration_digest", self.executor_configuration_digest),
            ("deployment_configuration_digest", self.deployment_configuration_digest),
            ("run_configuration_digest", self.run_configuration_digest),
            ("environment_manifest_digest", self.environment_manifest_digest),
            ("declared_environment_digest", self.declared_environment_digest),
            ("effective_environment_digest", self.effective_environment_digest),
            ("capability_report_digest", self.capability_report_digest),
            ("input_tree_digest_before", self.input_tree_digest_before),
            ("input_tree_digest_after", self.input_tree_digest_after),
            ("output_tree_digest", self.output_tree_digest),
            ("stdout_digest", self.stdout_digest),
            ("stderr_digest", self.stderr_digest),
        ):
            _require_digest(value, f"snapshot {label}")
        if type(self.nonce) is not str or _NONCE.fullmatch(self.nonce) is None:
            raise VerifierRuntimeV2Error("snapshot nonce is invalid")
        if self.nonce == "0" * 64:
            raise VerifierRuntimeV2Error("snapshot nonce must not be all-zero")
        if type(self.stage) is not str or _SAFE_STAGE.fullmatch(self.stage) is None:
            raise VerifierRuntimeV2Error("snapshot stage is invalid")
        if type(self.run_configuration) is not VerifierRunConfigurationV2:
            raise VerifierRuntimeV2Error("snapshot run configuration is inexact")
        if self.run_configuration.digest != self.run_configuration_digest:
            raise VerifierRuntimeV2Error(
                "snapshot run configuration digest does not match"
            )
        if self.execution_origin in (
            LOCAL_LINUX_EXECUTION_ORIGIN_V2,
            MAC_HOSTED_LINUX_VM_EXECUTION_ORIGIN_V2,
        ):
            if type(self.capability_report) is not ExecutorCapabilitySnapshotV2:
                raise VerifierRuntimeV2Error("snapshot Linux capability report is inexact")
            _require_archived_capability_snapshot_v2(self.capability_report)
        elif self.execution_origin == NATIVE_DARWIN_EXECUTION_ORIGIN_V2:
            if (
                type(self.capability_report)
                is not NativeDarwinExecutorCapabilitySnapshotV2
            ):
                raise VerifierRuntimeV2Error(
                    "snapshot native Darwin capability report is inexact"
                )
        else:
            raise VerifierRuntimeV2Error("snapshot execution origin is unsupported")
        expected_command_digest = sha256_digest(
            canonical_json_bytes(list(self.run_configuration.command))
        )
        if self.command_digest != expected_command_digest:
            raise VerifierRuntimeV2Error(
                "snapshot command digest does not identify its exact command"
            )
        if self.executable_alias != self.run_configuration.command[0]:
            raise VerifierRuntimeV2Error(
                "snapshot executable alias differs from its exact command"
            )
        declared_environment = dict(self.run_configuration.request_environment)
        if self.declared_environment_digest != sha256_digest(
            canonical_json_bytes(declared_environment)
        ):
            raise VerifierRuntimeV2Error(
                "snapshot declared checker environment differs from its run configuration"
            )
        effective_environment = {
            **declared_environment,
            "PROOFGRAPH_RUN_NONCE": self.nonce,
        }
        if self.effective_environment_digest != sha256_digest(
            canonical_json_bytes(effective_environment)
        ):
            raise VerifierRuntimeV2Error(
                "snapshot effective environment does not bind its declared values and nonce"
            )
        for values, label in (
            (self.checker_identity_digests, "checker_identity_digests"),
            (self.required_capabilities, "required_capabilities"),
            (self.verified_capabilities, "verified_capabilities"),
        ):
            if type(values) is not tuple or values != tuple(sorted(set(values))):
                raise VerifierRuntimeV2Error(
                    f"snapshot {label} must be sorted and unique"
                )
        for digest in self.checker_identity_digests:
            _require_digest(digest, "snapshot checker identity")
        if self.executable_digest not in self.checker_identity_digests:
            raise VerifierRuntimeV2Error(
                "snapshot executable is outside the profile checker identities"
            )
        if not set(self.required_capabilities).issubset(self.verified_capabilities):
            raise VerifierRuntimeV2Error(
                "snapshot deployment review omits profile-required capabilities"
            )
        if type(self.inputs) is not tuple or any(
            type(item) is not CapturedVerifierFileV2 for item in self.inputs
        ):
            raise VerifierRuntimeV2Error("snapshot inputs are inexact")
        if type(self.outputs) is not tuple or any(
            type(item) is not CapturedVerifierFileV2 for item in self.outputs
        ):
            raise VerifierRuntimeV2Error("snapshot outputs are inexact")
        for collection, label in ((self.inputs, "input"), (self.outputs, "output")):
            paths = tuple(item.relative_path for item in collection)
            if paths != tuple(sorted(set(paths))):
                raise VerifierRuntimeV2Error(
                    f"snapshot {label} paths must be sorted and unique"
                )
            path_set = set(paths)
            for path in paths:
                parts = PurePosixPath(path).parts
                prefix = parts[0]
                for part in parts[1:]:
                    if prefix in path_set:
                        raise VerifierRuntimeV2Error(
                            f"snapshot {label} file cannot also be another file's directory"
                        )
                    prefix = f"{prefix}/{part}"
        if sum(item.size_bytes for item in self.inputs) > _MAX_AGGREGATE_INPUT_BYTES:
            raise VerifierRuntimeV2Error("snapshot inputs exceed their aggregate cap")
        if len(self.outputs) > self.run_configuration.max_output_entries:
            raise VerifierRuntimeV2Error("snapshot outputs exceed their entry cap")
        if any(
            item.size_bytes > self.run_configuration.max_output_file_bytes
            for item in self.outputs
        ):
            raise VerifierRuntimeV2Error("snapshot output exceeds its per-file cap")
        if sum(item.size_bytes for item in self.outputs) > (
            self.run_configuration.max_aggregate_output_bytes
        ):
            raise VerifierRuntimeV2Error("snapshot outputs exceed their aggregate cap")
        if type(self.stdout) is not bytes or sha256_digest(self.stdout) != self.stdout_digest:
            raise VerifierRuntimeV2Error("snapshot stdout identity does not match")
        if type(self.stderr) is not bytes or sha256_digest(self.stderr) != self.stderr_digest:
            raise VerifierRuntimeV2Error("snapshot stderr identity does not match")
        if len(self.stdout) > self.run_configuration.max_stdout_bytes:
            raise VerifierRuntimeV2Error("snapshot stdout exceeds its run cap")
        if len(self.stderr) > self.run_configuration.max_stderr_bytes:
            raise VerifierRuntimeV2Error("snapshot stderr exceeds its run cap")
        if self.input_tree_digest_before != self.input_tree_digest_after:
            raise VerifierRuntimeV2Error("snapshot staged inputs changed during execution")
        if type(self.exit_code) is not int or self.exit_code != 0:
            raise VerifierRuntimeV2Error("snapshot must describe exit code zero")
        if self.exit_status != "succeeded":
            raise VerifierRuntimeV2Error("snapshot must describe successful execution")
        if (
            isinstance(self.wall_time_seconds, bool)
            or not isinstance(self.wall_time_seconds, (int, float))
            or not math.isfinite(self.wall_time_seconds)
            or self.wall_time_seconds < 0
            or self.wall_time_seconds > self.run_configuration.timeout_seconds + 2.0
        ):
            raise VerifierRuntimeV2Error("snapshot wall time is invalid")
        if self.peak_memory_bytes is not None and (
            type(self.peak_memory_bytes) is not int or self.peak_memory_bytes < 0
        ):
            raise VerifierRuntimeV2Error("snapshot peak memory is invalid")
        if type(self.cache_used) is not bool or self.cache_used:
            raise VerifierRuntimeV2Error("snapshot must describe a fresh uncached run")
        vm_digest_fields = (
            "source_execution_digest",
            "host_configuration_digest",
            "host_adapter_implementation_digest",
            "vm_runner_implementation_digest",
            "vm_runner_executable_digest",
            "vm_image_manifest_digest",
            "vm_bootstrap_digest",
            "vm_request_digest",
            "vm_request_envelope_digest",
            "vm_guest_response_digest",
            "vm_boot_evidence_digest",
            "vm_setup_evidence_digest",
            "guest_agent_implementation_digest",
        )
        vm_text_fields = (
            "host_operating_system",
            "host_architecture",
            "guest_operating_system",
            "guest_architecture",
            "guest_kernel_release",
            "guest_isolation_backend",
        )
        if self.execution_origin in (
            LOCAL_LINUX_EXECUTION_ORIGIN_V2,
            NATIVE_DARWIN_EXECUTION_ORIGIN_V2,
        ):
            if any(getattr(self, field) is not None for field in (*vm_digest_fields, *vm_text_fields)):
                raise VerifierRuntimeV2Error(
                    "direct native snapshot must not claim Mac-hosted VM evidence"
                )
            if self.executor_configuration_digest != self.deployment_configuration_digest:
                raise VerifierRuntimeV2Error(
                    "direct native executor configuration differs from its deployment"
                )
            if self.execution_origin == LOCAL_LINUX_EXECUTION_ORIGIN_V2:
                if type(self.capability_report) is not ExecutorCapabilitySnapshotV2:
                    raise VerifierRuntimeV2Error(
                        "local Linux capability report is inexact"
                    )
                expected_capability_digest = (
                    _local_archived_capability_report_digest_v2(
                        self.capability_report,
                        executor_implementation_digest=(
                            self.executor_implementation_digest
                        ),
                        executor_configuration_digest=(
                            self.executor_configuration_digest
                        ),
                    )
                )
            else:
                if (
                    type(self.capability_report)
                    is not NativeDarwinExecutorCapabilitySnapshotV2
                ):
                    raise VerifierRuntimeV2Error(
                        "native Darwin capability report is inexact"
                    )
                if (
                    self.capability_report.executor_implementation_digest
                    != self.executor_implementation_digest
                    or self.capability_report.executor_configuration_digest
                    != self.executor_configuration_digest
                    or self.peak_memory_bytes is None
                    or self.peak_memory_bytes > self.run_configuration.memory_bytes
                ):
                    raise VerifierRuntimeV2Error(
                        "native Darwin capability or accepted memory facts differ"
                    )
                expected_capability_digest = (
                    _native_darwin_archived_capability_report_digest_v2(
                        self.capability_report
                    )
                )
            expected_input_tree_digest = _local_archived_input_tree_digest_v2(
                self.inputs
            )
            if (
                self.input_tree_digest_before != expected_input_tree_digest
                or self.input_tree_digest_after != expected_input_tree_digest
            ):
                raise VerifierRuntimeV2Error(
                    "direct native input tree differs from its retained files"
                )
            expected_output_tree_digest = _local_archived_output_tree_digest_v2(
                self.outputs
            )
            if self.output_tree_digest != expected_output_tree_digest:
                raise VerifierRuntimeV2Error(
                    "direct native output tree differs from its retained files"
                )
        elif self.execution_origin == MAC_HOSTED_LINUX_VM_EXECUTION_ORIGIN_V2:
            for field in vm_digest_fields:
                value = getattr(self, field)
                if value is None:
                    raise VerifierRuntimeV2Error(
                        f"Mac-hosted VM snapshot omits {field}"
                    )
                _require_digest(value, f"snapshot {field}")
            for field in vm_text_fields:
                value = getattr(self, field)
                if type(value) is not str or not value or "\x00" in value:
                    raise VerifierRuntimeV2Error(
                        f"Mac-hosted VM snapshot has invalid {field}"
                    )
            if self.host_operating_system != "darwin":
                raise VerifierRuntimeV2Error(
                    "Mac-hosted VM snapshot must identify its host as Darwin"
                )
            if self.guest_operating_system != "linux":
                raise VerifierRuntimeV2Error(
                    "Mac-hosted VM snapshot must separately identify its guest as Linux"
                )
            if self.deployment_configuration_digest != self.host_configuration_digest:
                raise VerifierRuntimeV2Error(
                    "Mac-hosted VM deployment must be the exact host configuration"
                )
            if (
                self.capability_report.machine != self.guest_architecture
                or self.capability_report.kernel_release != self.guest_kernel_release
            ):
                raise VerifierRuntimeV2Error(
                    "Mac-hosted VM capability facts differ from the Linux guest"
                )
            expected_capability_digest = _mac_archived_capability_report_digest_v2(
                self.capability_report,
                host_configuration_digest=self.host_configuration_digest,
                image_manifest_digest=self.vm_image_manifest_digest,
                bootstrap_digest=self.vm_bootstrap_digest,
            )
            expected_input_tree_digest, expected_output_tree_digest = (
                _mac_archived_tree_digests_v2(self.inputs, self.outputs)
            )
            if (
                self.input_tree_digest_before != expected_input_tree_digest
                or self.input_tree_digest_after != expected_input_tree_digest
                or self.output_tree_digest != expected_output_tree_digest
            ):
                raise VerifierRuntimeV2Error(
                    "Mac-hosted VM tree identities differ from retained files"
                )
        else:
            raise VerifierRuntimeV2Error("snapshot execution origin is unsupported")
        if self.capability_report_digest != expected_capability_digest:
            raise VerifierRuntimeV2Error(
                "snapshot capability report differs from its qualified deployment identity"
            )
        if not self.verify_digest():
            raise VerifierRuntimeV2Error("snapshot digest does not match its content")


@dataclass(frozen=True, slots=True)
class _TreeCapture:
    tree_digest: str
    files: tuple[CapturedVerifierFileV2, ...]


@dataclass(frozen=True, slots=True)
class _RawExecutionIdentitySeal:
    reference: weakref.ReferenceType[RawVerifierExecutionV2]
    snapshot_digest: str
    profile_digest: str
    deployment_review_digest: str
    approval_digest: str
    subject_digest: str
    run_configuration_identity: int
    capability_report_identity: int
    inputs_identity: int
    input_item_identities: tuple[int, ...]
    outputs_identity: int
    output_item_identities: tuple[int, ...]
    stdout_identity: int
    stderr_identity: int
    source_execution: object | None


_ISSUED_RAW_EXECUTION_LOCK = threading.Lock()
_ISSUED_RAW_EXECUTIONS: dict[int, _RawExecutionIdentitySeal] = {}


def _register_runtime_issued_raw_execution(
    raw: RawVerifierExecutionV2,
    *,
    source_execution: object | None = None,
) -> RawVerifierExecutionV2:
    identity = id(raw)

    def discard(reference: weakref.ReferenceType[RawVerifierExecutionV2]) -> None:
        with _ISSUED_RAW_EXECUTION_LOCK:
            current = _ISSUED_RAW_EXECUTIONS.get(identity)
            if current is not None and current.reference is reference:
                del _ISSUED_RAW_EXECUTIONS[identity]

    reference = weakref.ref(raw, discard)
    seal = _RawExecutionIdentitySeal(
        reference=reference,
        snapshot_digest=raw.snapshot_digest,
        profile_digest=raw.profile_digest,
        deployment_review_digest=raw.deployment_review_digest,
        approval_digest=raw.approval_digest,
        subject_digest=raw.subject_digest,
        run_configuration_identity=id(raw.run_configuration),
        capability_report_identity=id(raw.capability_report),
        inputs_identity=id(raw.inputs),
        input_item_identities=tuple(id(item) for item in raw.inputs),
        outputs_identity=id(raw.outputs),
        output_item_identities=tuple(id(item) for item in raw.outputs),
        stdout_identity=id(raw.stdout),
        stderr_identity=id(raw.stderr),
        source_execution=source_execution,
    )
    with _ISSUED_RAW_EXECUTION_LOCK:
        existing = _ISSUED_RAW_EXECUTIONS.get(identity)
        if existing is not None and existing.reference() is not None:
            raise VerifierRuntimeV2Error("raw execution identity is already registered")
        _ISSUED_RAW_EXECUTIONS[identity] = seal
    return raw


def require_runtime_issued_raw_execution(raw: object) -> RawVerifierExecutionV2:
    """Require the exact live object issued by this runtime factory.

    Equality, copied fields, valid content digests, and an ``object.__new__``
    instance are insufficient.  The identity seal also detects mutation via
    low-level ``object.__setattr__`` before any snapshot field is trusted.
    """

    if type(raw) is not RawVerifierExecutionV2:
        raise VerifierRuntimeV2Error(
            "raw execution must be an exact runtime-issued RawVerifierExecutionV2"
        )
    with _ISSUED_RAW_EXECUTION_LOCK:
        seal = _ISSUED_RAW_EXECUTIONS.get(id(raw))
        if seal is None or seal.reference() is not raw:
            raise VerifierRuntimeV2Error(
                "raw execution was not issued by ProductionVerifierRuntimeV2"
            )
        expected = (
            seal.snapshot_digest,
            seal.profile_digest,
            seal.deployment_review_digest,
            seal.approval_digest,
            seal.subject_digest,
        )
    observed = (
        raw.snapshot_digest,
        raw.profile_digest,
        raw.deployment_review_digest,
        raw.approval_digest,
        raw.subject_digest,
    )
    if observed != expected:
        raise VerifierRuntimeV2Error("raw execution differs from its issuance seal")
    observed_nested_identity = (
        id(raw.run_configuration),
        id(raw.capability_report),
        id(raw.inputs),
        tuple(id(item) for item in raw.inputs),
        id(raw.outputs),
        tuple(id(item) for item in raw.outputs),
        id(raw.stdout),
        id(raw.stderr),
    )
    expected_nested_identity = (
        seal.run_configuration_identity,
        seal.capability_report_identity,
        seal.inputs_identity,
        seal.input_item_identities,
        seal.outputs_identity,
        seal.output_item_identities,
        seal.stdout_identity,
        seal.stderr_identity,
    )
    if observed_nested_identity != expected_nested_identity:
        raise VerifierRuntimeV2Error(
            "raw execution nested values differ from their issuance identities"
        )
    if raw.execution_origin == MAC_HOSTED_LINUX_VM_EXECUTION_ORIGIN_V2:
        source = seal.source_execution
        if source is None:
            raise VerifierRuntimeV2Error(
                "Mac-hosted VM raw execution lost its sealed source evidence"
            )
        from .verification_vm_runtime_v2 import (
            require_mac_hosted_linux_vm_execution_v2,
        )

        checked_source = require_mac_hosted_linux_vm_execution_v2(source)
        if (
            checked_source is not source
            or checked_source.snapshot_digest != raw.source_execution_digest
        ):
            raise VerifierRuntimeV2Error(
                "Mac-hosted VM source evidence differs from its raw bridge"
            )
    elif seal.source_execution is not None:
        raise VerifierRuntimeV2Error(
            "direct native raw execution unexpectedly retains external source evidence"
        )
    raw.require_valid()
    return raw


def _review_archived_raw_execution_v2(
    *,
    snapshot_digest: object,
    identity_object: object,
    input_payloads: Mapping[str, bytes],
    output_payloads: Mapping[str, bytes],
    stdout: object,
    stderr: object,
) -> RawVerifierExecutionV2:
    """Reconstruct one *unregistered* raw run for durable evidence review.

    This is deliberately private and deliberately does not call
    :func:`_register_runtime_issued_raw_execution`.  A structurally valid
    archive record therefore cannot enter a live issuance factory.  The
    durable archive reviewer uses this object only after checking an external
    journal commitment and then re-derives the higher-level evidence against a
    historically resolved authority chain.

    ``identity_object`` is the exact value returned by
    :meth:`RawVerifierExecutionV2.identity_object`; payload bytes are kept in
    separate content-addressed archive members.  Requiring an exact round trip
    here prevents the archive format from becoming a second, looser schema.
    """

    _require_digest(snapshot_digest, "archived snapshot_digest")
    if type(identity_object) is not dict:
        raise VerifierRuntimeV2Error(
            "archived raw execution identity must be an exact object"
        )
    identity: dict[str, Any] = identity_object
    if identity.get("schema_version") != 1:
        raise VerifierRuntimeV2Error(
            "archived raw execution has the wrong schema version"
        )
    if identity.get("profile") != RAW_VERIFIER_EXECUTION_V2_PROFILE:
        raise VerifierRuntimeV2Error(
            "archived raw execution has the wrong record profile"
        )
    if not isinstance(input_payloads, Mapping) or not isinstance(
        output_payloads, Mapping
    ):
        raise VerifierRuntimeV2Error(
            "archived raw payload indexes must be exact mappings"
        )
    if type(stdout) is not bytes or type(stderr) is not bytes:
        raise VerifierRuntimeV2Error(
            "archived raw process channels must be exact bytes"
        )

    run_value = identity.get("run_configuration")
    if type(run_value) is not dict:
        raise VerifierRuntimeV2Error(
            "archived raw run configuration must be an exact object"
        )
    run_expected_keys = {
        "schema_version",
        "profile",
        "command",
        "timeout_seconds",
        "memory_bytes",
        "process_limit",
        "network_policy",
        "max_stdout_bytes",
        "max_stderr_bytes",
        "max_output_file_bytes",
        "max_aggregate_output_bytes",
        "max_output_entries",
        "request_environment",
        "reserved_executor_environment",
        "cache_policy",
        "fresh_nonce_required",
    }
    if set(run_value) != run_expected_keys:
        raise VerifierRuntimeV2Error(
            "archived raw run configuration has missing or extra fields"
        )
    if (
        run_value["schema_version"] != 1
        or run_value["profile"] != VERIFICATION_RUN_CONFIGURATION_V2_PROFILE
        or type(run_value["command"]) is not list
        or type(run_value["request_environment"]) is not dict
        or run_value["reserved_executor_environment"]
        != {"PROOFGRAPH_RUN_NONCE": "execution-request.attempt_id"}
    ):
        raise VerifierRuntimeV2Error(
            "archived raw run configuration is not canonical"
        )
    run = VerifierRunConfigurationV2(
        command=tuple(run_value["command"]),
        timeout_seconds=run_value["timeout_seconds"],
        memory_bytes=run_value["memory_bytes"],
        process_limit=run_value["process_limit"],
        network_policy=run_value["network_policy"],
        max_stdout_bytes=run_value["max_stdout_bytes"],
        max_stderr_bytes=run_value["max_stderr_bytes"],
        max_output_file_bytes=run_value["max_output_file_bytes"],
        max_aggregate_output_bytes=run_value["max_aggregate_output_bytes"],
        max_output_entries=run_value["max_output_entries"],
        request_environment=tuple(sorted(run_value["request_environment"].items())),
        cache_policy=run_value["cache_policy"],
        fresh_nonce_required=run_value["fresh_nonce_required"],
    )

    capability_value = identity.get("capability_report")
    if type(capability_value) is not dict:
        raise VerifierRuntimeV2Error(
            "archived capability report must be an exact object"
        )
    capability_profile = capability_value.get("profile")
    if capability_profile == LOCAL_EXECUTOR_V2_CAPABILITY_REPORT_PROFILE:
        capability_expected_keys = {
            "schema_version",
            "profile",
            "report_type",
            "machine",
            "kernel_release",
            "landlock_abi",
            "libseccomp_argument_filtering",
            "seccomp_filter_probe_passed",
            "descriptor_execve",
            "known_qemu_user_indicators_absent",
            "stable_unprivileged_identity",
            "capability_sets_empty",
            "enforceable",
        }
        if (
            set(capability_value) != capability_expected_keys
            or capability_value["schema_version"] != 1
        ):
            raise VerifierRuntimeV2Error(
                "archived Linux capability report has missing or extra fields"
            )
        capability: ProductionExecutorCapabilitySnapshotV2 = (
            ExecutorCapabilitySnapshotV2(
                report_type=capability_value["report_type"],
                machine=capability_value["machine"],
                kernel_release=capability_value["kernel_release"],
                landlock_abi=capability_value["landlock_abi"],
                libseccomp_argument_filtering=capability_value[
                    "libseccomp_argument_filtering"
                ],
                seccomp_filter_probe_passed=capability_value[
                    "seccomp_filter_probe_passed"
                ],
                descriptor_execve=capability_value["descriptor_execve"],
                known_qemu_user_indicators_absent=capability_value[
                    "known_qemu_user_indicators_absent"
                ],
                stable_unprivileged_identity=capability_value[
                    "stable_unprivileged_identity"
                ],
                capability_sets_empty=capability_value["capability_sets_empty"],
                enforceable=capability_value["enforceable"],
            )
        )
    elif capability_profile == NATIVE_DARWIN_EXECUTOR_V2_CAPABILITY_REPORT_PROFILE:
        expected_keys = {
            "schema_version",
            "profile",
            "report_type",
            "stable_report_identity",
            "probe_run_nonce_before",
            "probe_run_nonce_after",
            "probe_report_digest_before",
            "probe_report_digest_after",
            "probe_exit_code_before",
            "probe_exit_code_after",
            "observations",
            "enforceable",
        }
        stable = capability_value.get("stable_report_identity")
        observations = capability_value.get("observations")
        stable_keys = {
            "schema_version",
            "interface_version",
            "authority_eligible",
            "machine",
            "kernel_release",
            "macos_version",
            "translated_process",
            "real_uid",
            "effective_uid",
            "real_gid",
            "effective_gid",
            "credential_taint_absent",
            "sandbox_exec_path",
            "sandbox_exec_digest",
            "launcher_executable_path",
            "launcher_executable_digest",
            "worker_digest",
            "executor_implementation_digest",
            "executor_configuration_digest",
            "required_observation_contract",
        }
        if (
            set(capability_value) != expected_keys
            or capability_value.get("schema_version") != 1
            or capability_value.get("enforceable") is not True
            or type(stable) is not dict
            or set(stable) != stable_keys
            or stable.get("schema_version") != 1
            or stable.get("interface_version")
            != NativeDarwinCapabilityReportV2.interface_version
            or stable.get("authority_eligible")
            is not NativeDarwinCapabilityReportV2.authority_eligible
            or type(observations) is not dict
            or set(observations) != set(_NATIVE_DARWIN_REQUIRED_OBSERVATIONS)
        ):
            raise VerifierRuntimeV2Error(
                "archived native Darwin capability report is noncanonical"
            )
        capability = NativeDarwinExecutorCapabilitySnapshotV2(
            report_type=capability_value["report_type"],
            machine=stable["machine"],
            kernel_release=stable["kernel_release"],
            macos_version=stable["macos_version"],
            translated_process=stable["translated_process"],
            real_uid=stable["real_uid"],
            effective_uid=stable["effective_uid"],
            real_gid=stable["real_gid"],
            effective_gid=stable["effective_gid"],
            credential_taint_absent=stable["credential_taint_absent"],
            sandbox_exec_path=stable["sandbox_exec_path"],
            sandbox_exec_digest=stable["sandbox_exec_digest"],
            launcher_executable_path=stable["launcher_executable_path"],
            launcher_executable_digest=stable["launcher_executable_digest"],
            worker_digest=stable["worker_digest"],
            executor_implementation_digest=stable[
                "executor_implementation_digest"
            ],
            executor_configuration_digest=stable[
                "executor_configuration_digest"
            ],
            required_observation_contract=tuple(
                stable["required_observation_contract"]
            ),
            probe_run_nonce_before=capability_value["probe_run_nonce_before"],
            probe_run_nonce_after=capability_value["probe_run_nonce_after"],
            probe_report_digest_before=capability_value[
                "probe_report_digest_before"
            ],
            probe_report_digest_after=capability_value[
                "probe_report_digest_after"
            ],
            probe_exit_code_before=capability_value["probe_exit_code_before"],
            probe_exit_code_after=capability_value["probe_exit_code_after"],
            observations=tuple(
                (name, observations[name])
                for name in _NATIVE_DARWIN_REQUIRED_OBSERVATIONS
            ),
        )
    else:
        raise VerifierRuntimeV2Error(
            "archived capability report has the wrong profile"
        )

    def captured(
        value: object,
        payloads: Mapping[str, bytes],
        *,
        label: str,
    ) -> tuple[CapturedVerifierFileV2, ...]:
        if type(value) is not list:
            raise VerifierRuntimeV2Error(
                f"archived raw {label} inventory must be an exact array"
            )
        items: list[CapturedVerifierFileV2] = []
        expected_paths: list[str] = []
        for index, item in enumerate(value):
            if type(item) is not dict or set(item) != {
                "relative_path",
                "payload_digest",
                "size_bytes",
            }:
                raise VerifierRuntimeV2Error(
                    f"archived raw {label}[{index}] has an inexact identity"
                )
            path = _safe_relative_path(
                item["relative_path"],
                label=f"archived raw {label}[{index}] path",
            )
            expected_paths.append(path)
            payload = payloads.get(path)
            if type(payload) is not bytes:
                raise VerifierRuntimeV2Error(
                    f"archived raw {label} payload is missing at {path!r}"
                )
            items.append(
                CapturedVerifierFileV2(
                    relative_path=path,
                    payload=payload,
                    payload_digest=item["payload_digest"],
                    size_bytes=item["size_bytes"],
                )
            )
        if set(payloads) != set(expected_paths):
            raise VerifierRuntimeV2Error(
                f"archived raw {label} payload index has missing or extra paths"
            )
        return tuple(items)

    inputs = captured(identity.get("inputs"), input_payloads, label="inputs")
    outputs = captured(identity.get("outputs"), output_payloads, label="outputs")

    raw_field_names = {field.name for field in fields(RawVerifierExecutionV2)}
    special_identity_fields = {
        "schema_version",
        "profile",
        "run_configuration",
        "capability_report",
        "inputs",
        "outputs",
        "stdout_size_bytes",
        "stderr_size_bytes",
    }
    scalar_names = raw_field_names - {
        "snapshot_digest",
        "run_configuration",
        "capability_report",
        "inputs",
        "outputs",
        "stdout",
        "stderr",
    }
    expected_identity_keys = special_identity_fields | scalar_names
    if set(identity) != expected_identity_keys:
        raise VerifierRuntimeV2Error(
            "archived raw execution identity has missing or extra fields"
        )
    if (
        identity["stdout_size_bytes"] != len(stdout)
        or identity["stderr_size_bytes"] != len(stderr)
    ):
        raise VerifierRuntimeV2Error(
            "archived raw process-channel sizes differ from retained bytes"
        )
    values = {name: identity[name] for name in scalar_names}
    for name in (
        "checker_identity_digests",
        "required_capabilities",
        "verified_capabilities",
    ):
        if type(values[name]) is not list:
            raise VerifierRuntimeV2Error(
                f"archived raw {name} must be an exact array"
            )
        values[name] = tuple(values[name])
    raw = RawVerifierExecutionV2(
        _factory_token=_RAW_EXECUTION_FACTORY_TOKEN,
        snapshot_digest=snapshot_digest,
        run_configuration=run,
        capability_report=capability,
        inputs=inputs,
        outputs=outputs,
        stdout=stdout,
        stderr=stderr,
        **values,
    )
    if raw.identity_object() != identity:
        raise VerifierRuntimeV2Error(
            "archived raw execution changed during exact schema reconstruction"
        )
    # Intentionally return the valid but unregistered object.  Live issuance
    # factories continue to reject it through require_runtime_issued_*.
    return raw


def _issue_mac_hosted_linux_vm_raw_execution_v2(
    source_execution: object,
) -> RawVerifierExecutionV2:
    """Bridge one exact factory-issued Mac/VM snapshot into the V2 stage type.

    This private bridge deliberately accepts no caller-provided field mapping.
    The issuing Mac runtime revalidates its exact live snapshot and returns the
    complete projection.  A merely digest-valid dataclass or copied object
    therefore cannot enter the existing stage-evidence factory.
    """

    from .verification_vm_runtime_v2 import (
        _raw_execution_values_for_bridge,
        require_mac_hosted_linux_vm_execution_v2,
    )

    checked = require_mac_hosted_linux_vm_execution_v2(source_execution)
    values = _raw_execution_values_for_bridge(checked)
    provisional = _snapshot_identity_from_values(values)
    snapshot_digest = sha256_digest(canonical_json_bytes(provisional))
    raw = RawVerifierExecutionV2(
        _factory_token=_RAW_EXECUTION_FACTORY_TOKEN,
        snapshot_digest=snapshot_digest,
        **values,  # type: ignore[arg-type]
    )
    return _register_runtime_issued_raw_execution(
        raw,
        source_execution=checked,
    )


class ProductionVerifierRuntimeV2:
    """One coordinator-owned staging root bound to one exact local executor."""

    __slots__ = (
        "_authority_root",
        "_authority_root_identity",
        "_environment_manifest",
        "_executor",
    )

    def __init__(
        self,
        *,
        authority_root: Path,
        executor: ProductionNativeExecutorV2,
        environment_manifest: VerificationEnvironmentManifest,
    ) -> None:
        self._executor = _require_exact_executor(executor)
        self._authority_root = self._require_authority_root(authority_root)
        self._authority_root_identity = (
            _native_darwin_acl_free_directory_identity(
                self._authority_root,
                label="native Darwin production authority root",
            )
            if _is_native_darwin_executor(self._executor)
            else None
        )
        self._require_root_for_executor()
        self._environment_manifest = self._require_environment_manifest(
            environment_manifest
        )

    @property
    def authority_root(self) -> Path:
        return self._authority_root

    @property
    def executor(self) -> ProductionNativeExecutorV2:
        return self._executor

    @property
    def environment_manifest(self) -> VerificationEnvironmentManifest:
        return self._environment_manifest

    def _require_environment_manifest(
        self,
        raw: object,
    ) -> VerificationEnvironmentManifest:
        if _is_native_darwin_executor(self._executor):
            try:
                manifest = require_current_native_darwin_verification_environment_v2(
                    raw
                )
            except NativeDarwinVerificationEnvironmentV2Error as exc:
                raise VerifierRuntimeV2Error(
                    "exact native Darwin verification environment is unavailable"
                ) from exc
            operating_system = "darwin"
            interface_digest = native_darwin_executor_v2_interface_digest()
        else:
            try:
                manifest = require_current_verification_environment_v2(raw)
            except VerificationEnvironmentV2Error as exc:
                raise VerifierRuntimeV2Error(
                    "exact native Linux verification environment is unavailable"
                ) from exc
            operating_system = "linux"
            interface_digest = local_executor_v2_interface_digest()
        executor_type = type(self._executor)
        expected = {
            "operating_system": operating_system,
            "architecture": executor_type.native_machine,
            "isolation_backend": executor_type.isolation_backend,
            "executor_interface_digest": interface_digest,
            "executor_implementation_digest": executor_type.implementation_digest(),
            "executor_configuration_digest": self._executor.configuration_digest,
            "coordinator_runtime_implementation_digest": (
                verification_runtime_v2_implementation_digest()
            ),
        }
        for field, expected_value in expected.items():
            if getattr(manifest, field) != expected_value:
                raise VerifierRuntimeV2Error(
                    f"environment manifest {field} does not match this runtime"
                )
        return manifest

    def _recheck_environment_manifest(self) -> None:
        """Re-read every declared critical file and all bound identities."""

        checked = self._require_environment_manifest(self._environment_manifest)
        if checked is not self._environment_manifest:
            raise VerifierRuntimeV2Error(
                "verification environment manifest identity was substituted"
            )

    def _require_authority_root(self, raw: Path) -> Path:
        if type(raw) is not type(Path()) or not raw.is_absolute():
            raise VerifierRuntimeV2Error(
                "authority_root must be an exact absolute Path"
            )
        try:
            metadata = raw.lstat()
            resolved = raw.resolve(strict=True)
        except OSError as exc:
            raise VerifierRuntimeV2Error("authority_root is unavailable") from exc
        if not stat.S_ISDIR(metadata.st_mode) or stat.S_ISLNK(metadata.st_mode):
            raise VerifierRuntimeV2Error("authority_root must be a real directory")
        resolved_metadata = resolved.stat(follow_symlinks=False)
        if (
            resolved_metadata.st_uid != os.geteuid()
            or resolved_metadata.st_mode & 0o077
            or resolved_metadata.st_mode & 0o700 != 0o700
        ):
            raise VerifierRuntimeV2Error(
                "authority_root must be current-user-owned with mode 0700"
            )
        return resolved

    def _require_root_for_executor(self) -> None:
        try:
            configured = self._executor.execution_roots
        except (AttributeError, IsolationError) as exc:
            raise VerifierRuntimeV2Error(
                "executor execution-root identity is malformed"
            ) from exc
        if type(configured) is not tuple or not configured:
            raise VerifierRuntimeV2Error(
                "executor has no exact constructor-bound execution roots"
            )
        if not any(
            root == self._authority_root or root in self._authority_root.parents
            for root in configured
        ):
            raise VerifierRuntimeV2Error(
                "authority_root is outside the executor's configured execution roots"
            )

    def _recheck_native_darwin_authority_root(self) -> None:
        expected = self._authority_root_identity
        if expected is None:
            return
        observed = _native_darwin_acl_free_directory_identity(
            self._authority_root,
            label="native Darwin production authority root",
        )
        if observed != expected:
            raise VerifierRuntimeV2Error(
                "native Darwin production authority-root identity drifted"
            )

    def _require_active_binding(
        self,
        active: ActiveVerifierV2,
        run_configuration: VerifierRunConfigurationV2,
        capability_report_digest: str,
    ) -> tuple[str, str, str]:
        executor_type = type(self._executor)
        profile = active.profile
        deployment_review = active.deployment_review
        approval = active.approval
        if active.historical_resolution:
            raise VerifierRuntimeV2Error(
                "historical verifier resolution cannot issue a new execution"
            )
        if _is_native_darwin_executor(self._executor):
            operating_system = VerifierOperatingSystem.DARWIN
            interface_digest = native_darwin_executor_v2_interface_digest()
            isolation_policy_digest = native_darwin_v2_isolation_policy_digest(
                self._executor
            )
            resource_policy_digest = native_darwin_v2_resource_policy_digest(
                self._executor
            )
            network_policy_digest = native_darwin_v2_network_policy_digest(
                self._executor
            )
            required_components = native_darwin_v2_required_profile_component_digests(
                self._executor
            )
        else:
            operating_system = VerifierOperatingSystem.LINUX
            interface_digest = local_executor_v2_interface_digest()
            isolation_policy_digest = local_linux_v2_isolation_policy_digest(
                self._executor
            )
            resource_policy_digest = local_linux_v2_resource_policy_digest(
                self._executor
            )
            network_policy_digest = local_linux_v2_network_policy_digest(
                self._executor
            )
            required_components = local_linux_v2_required_profile_component_digests(
                self._executor
            )
        expected = {
            "operating_system": operating_system,
            "architecture": executor_type.native_machine,
            "isolation_backend": executor_type.isolation_backend,
            "executor_interface_digest": interface_digest,
            "executor_implementation_digest": executor_type.implementation_digest(),
            "runner_implementation_digest": (
                verification_runtime_v2_implementation_digest()
            ),
            "isolation_policy_digest": isolation_policy_digest,
            "resource_policy_digest": resource_policy_digest,
            "network_policy_digest": network_policy_digest,
        }
        for field, expected_value in expected.items():
            if getattr(profile, field) != expected_value:
                raise VerifierRuntimeV2Error(
                    f"active verifier {field} does not match the exact executor runtime"
                )
        if not set(required_components).issubset(profile.critical_component_digests):
            raise VerifierRuntimeV2Error(
                "active profile omits a trusted native runtime component"
            )
        executor_configuration_digest = self._executor.configuration_digest
        if (
            deployment_review.deployment_configuration_digest
            != executor_configuration_digest
        ):
            raise VerifierRuntimeV2Error(
                "active deployment configuration does not match the executor"
            )
        if approval.run_configuration_digest != run_configuration.digest:
            raise VerifierRuntimeV2Error(
                "active run configuration does not match the fixed request"
            )
        if deployment_review.capability_report_digest != capability_report_digest:
            raise VerifierRuntimeV2Error(
                "fresh capability report does not match the reviewed deployment"
            )
        if not set(profile.required_capabilities).issubset(
            deployment_review.verified_capabilities
        ):
            raise VerifierRuntimeV2Error(
                "deployment review does not cover every profile-required capability"
            )
        if CRITICAL_CLOSURE_EXACT_CAPABILITY not in (
            deployment_review.verified_capabilities
        ):
            raise VerifierRuntimeV2Error(
                "deployment review does not assert exact declared critical closure"
            )
        manifest = self._environment_manifest
        if (
            deployment_review.environment_manifest_digest
            != manifest.environment_manifest_digest
        ):
            raise VerifierRuntimeV2Error(
                "active environment identity does not match the exact deployment"
            )
        if profile.toolchain_manifest_digest != manifest.toolchain_manifest_digest:
            raise VerifierRuntimeV2Error(
                "active profile toolchain does not match the path-independent "
                "critical contents"
            )
        alias = run_configuration.command[0]
        try:
            binding = self._executor.executable_binding(alias)
            executable_digest = binding.digest
            critical_inventory = (
                self._executor.deployment_critical_file_inventory(alias)
                if _is_native_darwin_executor(self._executor)
                else self._executor.critical_file_inventory(alias)
            )
        except (AttributeError, IsolationError, TypeError, ValueError) as exc:
            raise VerifierRuntimeV2Error(
                "executor command binding is malformed"
            ) from exc
        if executable_digest not in profile.checker_identity_digests:
            raise VerifierRuntimeV2Error(
                "active profile does not authorize the selected checker executable"
            )
        declared_by_path = {
            item.absolute_path: item for item in manifest.critical_files
        }
        for critical in critical_inventory:
            if _is_native_darwin_executor(self._executor):
                critical_path = critical.path
                critical_executable = critical.execute_permitted
            else:
                critical_path = critical.path.as_posix()
                critical_executable = critical.executable
            declared = declared_by_path.get(critical_path)
            if (
                declared is None
                or declared.content_digest != critical.digest
                or declared.executable != critical_executable
            ):
                raise VerifierRuntimeV2Error(
                    "executor-exposed critical file is absent or differs from "
                    "the exact environment manifest"
                )
        active.require_execution_binding(
            operating_system=operating_system,
            architecture=executor_type.native_machine,
            isolation_backend=executor_type.isolation_backend,
            deployment_configuration_digest=executor_configuration_digest,
            environment_manifest_digest=manifest.environment_manifest_digest,
            run_configuration_digest=run_configuration.digest,
        )
        return (
            executable_digest,
            executor_configuration_digest,
            expected["runner_implementation_digest"],
        )

    def execute(
        self,
        active_verifier: ActiveVerifierV2,
        *,
        subject_digest: str,
        stage: str,
        command: tuple[str, ...],
        inputs: tuple[tuple[str, bytes, str], ...],
        timeout_seconds: int,
        memory_bytes: int,
        request_environment: Mapping[str, str] | None = None,
    ) -> RawVerifierExecutionV2:
        # Claim is deliberately the first operation: once a live authority
        # capability enters an execution attempt, every validation, executor,
        # cleanup, finalization, and evidence-construction failure burns it.
        active = claim_resolver_issued_live_active_verifier(active_verifier)
        try:
            return self._execute_claimed(
                active,
                subject_digest=subject_digest,
                stage=stage,
                command=command,
                inputs=inputs,
                timeout_seconds=timeout_seconds,
                memory_bytes=memory_bytes,
                request_environment=request_environment,
            )
        except BaseException:
            try:
                spend_claimed_live_active_verifier(active)
            except VerifierAuthorityError:
                # Finalization itself burns a failed recheck, and integrity
                # mutation may make the original capability uninspectable.
                # Neither condition may replace the execution's root error.
                pass
            raise

    def _execute_claimed(
        self,
        active: ActiveVerifierV2,
        *,
        subject_digest: str,
        stage: str,
        command: tuple[str, ...],
        inputs: tuple[tuple[str, bytes, str], ...],
        timeout_seconds: int,
        memory_bytes: int,
        request_environment: Mapping[str, str] | None,
    ) -> RawVerifierExecutionV2:
        _require_digest(subject_digest, "subject_digest")
        if type(stage) is not str or _SAFE_STAGE.fullmatch(stage) is None:
            raise VerifierRuntimeV2Error(
                "stage must be a canonical lowercase verifier-stage token"
            )
        normalized_inputs = _normalize_inputs(inputs, self._executor.policy)
        run_configuration = VerifierRunConfigurationV2.for_executor(
            self._executor,
            command=command,
            timeout_seconds=timeout_seconds,
            memory_bytes=memory_bytes,
            request_environment=request_environment,
        )
        _require_run_within_policy(run_configuration, self._executor.policy)

        # Correctness is preferred over caching here: the complete declared
        # environment is hashed once at construction and again around every
        # execution that could otherwise produce accepted evidence.
        self._recheck_native_darwin_authority_root()
        self._recheck_environment_manifest()

        report_before = _fresh_capability_report(self._executor)
        if _is_native_darwin_executor(self._executor):
            if type(report_before) is not NativeDarwinCapabilityReportV2:
                raise VerifierRuntimeV2Error(
                    "fresh native Darwin capability report is inexact"
                )
            capability_report_digest = (
                native_darwin_executor_v2_capability_report_digest(
                    self._executor, report_before
                )
            )
            capability_snapshot: ProductionExecutorCapabilitySnapshotV2 | None = None
        else:
            if type(report_before) not in (
                LocalExecutorV2CapabilityReport,
                LocalExecutorV2Arm64CapabilityReport,
            ):
                raise VerifierRuntimeV2Error(
                    "fresh native Linux capability report is inexact"
                )
            capability_snapshot = ExecutorCapabilitySnapshotV2.from_report(
                report_before
            )
            if not capability_snapshot.enforceable:
                raise VerifierRuntimeV2Error(
                    "fresh executor capability report is not enforceable"
                )
            capability_report_digest = local_executor_v2_capability_report_digest(
                self._executor, report_before
            )
        (
            executable_digest,
            executor_configuration_digest,
            runtime_implementation_digest,
        ) = self._require_active_binding(
            active,
            run_configuration,
            capability_report_digest,
        )

        nonce = secrets.token_hex(32)
        if nonce == "0" * 64 or _NONCE.fullmatch(nonce) is None:
            raise VerifierRuntimeV2Error("secure nonce generation failed")
        job_root = Path(
            tempfile.mkdtemp(
                prefix=f".verification-v2-{nonce}-",
                dir=self._authority_root,
            )
        )
        os.chmod(job_root, 0o700)
        try:
            input_root = job_root / "input"
            output_root = job_root / "output"
            input_root.mkdir(mode=0o700)
            output_root.mkdir(mode=0o700)
            staged_paths = _stage_inputs(input_root, normalized_inputs)
            capture_before = _capture_tree(
                input_root,
                policy=self._executor.policy,
                require_read_only=True,
            )
            if capture_before.files != normalized_inputs:
                raise VerifierRuntimeV2Error(
                    "staged input bytes differ from caller-supplied identities"
                )
            request = ExecutionRequest(
                attempt_id=nonce,
                node_spec_digest=run_configuration.digest,
                command=run_configuration.command,
                input_paths=staged_paths,
                output_directory=output_root,
                working_directory=input_root,
                environment=dict(run_configuration.request_environment),
                timeout_seconds=run_configuration.timeout_seconds,
                memory_bytes=run_configuration.memory_bytes,
                process_limit=1,
                network_policy="disabled",
            )
            result = self._executor.execute(request)
            _require_success_result(result, self._executor, run_configuration)

            report_after = _fresh_capability_report(self._executor)
            if _is_native_darwin_executor(self._executor):
                if (
                    type(report_before) is not NativeDarwinCapabilityReportV2
                    or type(report_after) is not NativeDarwinCapabilityReportV2
                ):
                    raise VerifierRuntimeV2Error(
                        "native Darwin capability report type changed across the run"
                    )
                report_digest_after = (
                    native_darwin_executor_v2_capability_report_digest(
                        self._executor, report_after
                    )
                )
                if (
                    report_digest_after != capability_report_digest
                    or report_before.probe_run_nonce == report_after.probe_run_nonce
                    or report_before.stable_identity_object()
                    != report_after.stable_identity_object()
                ):
                    raise VerifierRuntimeV2Error(
                        "native Darwin capability identity or freshness changed "
                        "across the run"
                    )
                capability_snapshot = (
                    NativeDarwinExecutorCapabilitySnapshotV2.from_reports(
                        report_before, report_after
                    )
                )
            else:
                if type(report_after) not in (
                    LocalExecutorV2CapabilityReport,
                    LocalExecutorV2Arm64CapabilityReport,
                ):
                    raise VerifierRuntimeV2Error(
                        "native Linux capability report type changed across the run"
                    )
                capability_after = ExecutorCapabilitySnapshotV2.from_report(
                    report_after
                )
                report_digest_after = local_executor_v2_capability_report_digest(
                    self._executor, report_after
                )
                if (
                    not capability_after.enforceable
                    or report_digest_after != capability_report_digest
                    or capability_after != capability_snapshot
                ):
                    raise VerifierRuntimeV2Error(
                        "executor capability identity changed across the run"
                    )
            if type(self._executor).implementation_digest() != (
                active.profile.executor_implementation_digest
            ):
                raise VerifierRuntimeV2Error(
                    "executor implementation changed across the run"
                )
            if verification_runtime_v2_implementation_digest() != (
                runtime_implementation_digest
            ):
                raise VerifierRuntimeV2Error(
                    "verification runtime implementation changed across the run"
                )
            if self._executor.configuration_digest != executor_configuration_digest:
                raise VerifierRuntimeV2Error(
                    "executor configuration changed across the run"
                )
            capture_after = _capture_tree(
                input_root,
                policy=self._executor.policy,
                require_read_only=True,
            )
            if capture_before != capture_after:
                raise VerifierRuntimeV2Error(
                    "staged input tree changed during verifier execution"
                )
            output_before_normalization = _capture_tree(
                output_root,
                policy=self._executor.policy,
                require_read_only=False,
            )
            _require_result_output_paths(
                result.output_paths,
                output_root,
                output_before_normalization.files,
            )
            _canonicalize_output_tree(
                output_root,
                output_before_normalization.files,
            )
            output_capture = _capture_tree(
                output_root,
                policy=self._executor.policy,
                require_read_only=False,
            )
            if output_capture.files != output_before_normalization.files:
                raise VerifierRuntimeV2Error(
                    "output bytes changed while being normalized"
                )
            expected_output_tree_digest = _local_archived_output_tree_digest_v2(
                output_capture.files
            )
            if output_capture.tree_digest != expected_output_tree_digest:
                raise VerifierRuntimeV2Error(
                    "normalized output tree is not reconstructible"
                )
            # Keep the final full-closure read as close as possible to evidence
            # construction. No successful result is accepted when the declared
            # environment changed at any point across the run.
            self._recheck_environment_manifest()
            if capability_snapshot is None:
                raise AssertionError("native capability snapshot was not finalized")
            execution_origin = (
                NATIVE_DARWIN_EXECUTION_ORIGIN_V2
                if _is_native_darwin_executor(self._executor)
                else LOCAL_LINUX_EXECUTION_ORIGIN_V2
            )
            snapshot_values: dict[str, object] = {
                "nonce": nonce,
                "profile_digest": active.profile.profile_digest,
                "deployment_review_digest": (
                    active.deployment_review.deployment_review_digest
                ),
                "approval_digest": active.approval.approval_digest,
                "certification_scope_digest": (
                    active.approval.certification_scope_digest
                ),
                "authority_timestamp": active.authority_timestamp,
                "subject_digest": subject_digest,
                "stage": stage,
                "run_configuration": run_configuration,
                "command_digest": sha256_digest(
                    canonical_json_bytes(list(run_configuration.command))
                ),
                "executable_alias": run_configuration.command[0],
                "executable_digest": executable_digest,
                "checker_identity_digests": (
                    active.profile.checker_identity_digests
                ),
                "toolchain_manifest_digest": (
                    self._environment_manifest.toolchain_manifest_digest
                ),
                "executor_interface_digest": (
                    active.profile.executor_interface_digest
                ),
                "executor_implementation_digest": (
                    active.profile.executor_implementation_digest
                ),
                "runtime_implementation_digest": runtime_implementation_digest,
                "executor_configuration_digest": executor_configuration_digest,
                "deployment_configuration_digest": (
                    active.deployment_review.deployment_configuration_digest
                ),
                "run_configuration_digest": run_configuration.digest,
                "environment_manifest_digest": (
                    self._environment_manifest.environment_manifest_digest
                ),
                "declared_environment_digest": sha256_digest(
                    canonical_json_bytes(dict(run_configuration.request_environment))
                ),
                "effective_environment_digest": sha256_digest(
                    canonical_json_bytes(
                        {
                            **dict(run_configuration.request_environment),
                            "PROOFGRAPH_RUN_NONCE": nonce,
                        }
                    )
                ),
                "capability_report_digest": capability_report_digest,
                "capability_report": capability_snapshot,
                "required_capabilities": active.profile.required_capabilities,
                "verified_capabilities": (
                    active.deployment_review.verified_capabilities
                ),
                "input_tree_digest_before": capture_before.tree_digest,
                "input_tree_digest_after": capture_after.tree_digest,
                "inputs": capture_before.files,
                "output_tree_digest": output_capture.tree_digest,
                "outputs": output_capture.files,
                "stdout": result.stdout,
                "stdout_digest": sha256_digest(result.stdout),
                "stderr": result.stderr,
                "stderr_digest": sha256_digest(result.stderr),
                "exit_code": 0,
                "exit_status": "succeeded",
                "wall_time_seconds": float(result.wall_time_seconds),
                "peak_memory_bytes": result.peak_memory_bytes,
                "isolation_backend": result.isolation_backend,
                "cache_used": False,
                "execution_origin": execution_origin,
                "source_execution_digest": None,
                "host_operating_system": None,
                "host_architecture": None,
                "host_configuration_digest": None,
                "host_adapter_implementation_digest": None,
                "vm_runner_implementation_digest": None,
                "vm_runner_executable_digest": None,
                "vm_image_manifest_digest": None,
                "vm_bootstrap_digest": None,
                "vm_request_digest": None,
                "vm_request_envelope_digest": None,
                "vm_guest_response_digest": None,
                "vm_boot_evidence_digest": None,
                "vm_setup_evidence_digest": None,
                "guest_operating_system": None,
                "guest_architecture": None,
                "guest_kernel_release": None,
                "guest_isolation_backend": None,
                "guest_agent_implementation_digest": None,
            }
        finally:
            _cleanup_job(job_root)

        # The post-execution authority observation occurs only after complete
        # cleanup, immediately before raw evidence construction.  Its timestamp
        # is therefore not caller-controlled or reusable across attempts.
        self._recheck_native_darwin_authority_root()
        active = finalize_claimed_live_active_verifier(active)
        snapshot_values["authority_timestamp"] = active.authority_timestamp
        provisional = _snapshot_identity_from_values(snapshot_values)
        snapshot_digest = sha256_digest(canonical_json_bytes(provisional))
        return _register_runtime_issued_raw_execution(
            RawVerifierExecutionV2(
                _factory_token=_RAW_EXECUTION_FACTORY_TOKEN,
                snapshot_digest=snapshot_digest,
                **snapshot_values,  # type: ignore[arg-type]
            )
        )


def _snapshot_identity_from_values(values: dict[str, object]) -> dict[str, object]:
    run_configuration = values["run_configuration"]
    capability_report = values["capability_report"]
    inputs = values["inputs"]
    outputs = values["outputs"]
    if type(run_configuration) is not VerifierRunConfigurationV2:
        raise AssertionError("internal run-configuration type drift")
    if type(capability_report) not in (
        ExecutorCapabilitySnapshotV2,
        NativeDarwinExecutorCapabilitySnapshotV2,
    ):
        raise AssertionError("internal capability-report type drift")
    if type(inputs) is not tuple or type(outputs) is not tuple:
        raise AssertionError("internal file-capture type drift")
    return {
        "schema_version": 1,
        "profile": RAW_VERIFIER_EXECUTION_V2_PROFILE,
        **{
            key: value
            for key, value in values.items()
            if key
            not in {
                "run_configuration",
                "capability_report",
                "inputs",
                "outputs",
                "stdout",
                "stderr",
            }
        },
        "run_configuration": run_configuration.identity_object(),
        "capability_report": capability_report.identity_object(),
        "inputs": [item.identity_object() for item in inputs],
        "outputs": [item.identity_object() for item in outputs],
        "stdout_size_bytes": len(values["stdout"]),  # type: ignore[arg-type]
        "stderr_size_bytes": len(values["stderr"]),  # type: ignore[arg-type]
    }


def _normalize_inputs(
    raw: object,
    policy: ProductionExecutorPolicyV2,
) -> tuple[CapturedVerifierFileV2, ...]:
    if type(raw) is not tuple:
        raise VerifierRuntimeV2Error("inputs must be an exact immutable tuple")
    if len(raw) > policy.max_input_paths:
        raise VerifierRuntimeV2Error("inputs exceed the executor path-count cap")
    captured: list[CapturedVerifierFileV2] = []
    total = 0
    for index, item in enumerate(raw):
        if type(item) is not tuple or len(item) != 3:
            raise VerifierRuntimeV2Error(
                f"inputs[{index}] must be (relative_path, exact_bytes, declared_digest)"
            )
        relative_path, payload, declared_digest = item
        relative = _safe_relative_path(
            relative_path,
            label=f"inputs[{index}].relative_path",
        )
        if type(payload) is not bytes:
            raise VerifierRuntimeV2Error(
                f"inputs[{index}].payload must be exact bytes"
            )
        digest = _require_digest(
            declared_digest,
            f"inputs[{index}].declared_digest",
        )
        if sha256_digest(payload) != digest:
            raise VerifierRuntimeV2Error(
                f"inputs[{index}] bytes do not match their declared digest"
            )
        total += len(payload)
        if total > _MAX_AGGREGATE_INPUT_BYTES:
            raise VerifierRuntimeV2Error("inputs exceed the aggregate byte cap")
        captured.append(
            CapturedVerifierFileV2(
                relative_path=relative,
                payload=payload,
                payload_digest=digest,
                size_bytes=len(payload),
            )
        )
    captured.sort(key=lambda item: item.relative_path)
    paths = tuple(item.relative_path for item in captured)
    if paths != tuple(sorted(set(paths))):
        raise VerifierRuntimeV2Error("input paths must be unique")
    for index, path in enumerate(paths):
        parts = PurePosixPath(path).parts
        for other in paths[index + 1 :]:
            other_parts = PurePosixPath(other).parts
            if len(other_parts) > len(parts) and other_parts[: len(parts)] == parts:
                raise VerifierRuntimeV2Error(
                    "an input file path cannot also be another input's directory"
                )
    return tuple(captured)


def _require_run_within_policy(
    run: VerifierRunConfigurationV2,
    policy: ProductionExecutorPolicyV2,
) -> None:
    if run.timeout_seconds > policy.max_timeout_seconds:
        raise VerifierRuntimeV2Error("run timeout exceeds executor policy")
    if not policy.min_memory_bytes <= run.memory_bytes <= policy.max_memory_bytes:
        raise VerifierRuntimeV2Error("run memory is outside executor policy")
    if len(run.command) > policy.max_command_parts:
        raise VerifierRuntimeV2Error("run command exceeds executor part cap")
    if len(run.request_environment) > policy.max_environment_keys:
        raise VerifierRuntimeV2Error("declared environment exceeds executor key cap")
    environment_bytes = sum(
        len(key.encode("ascii")) + len(value.encode("utf-8"))
        for key, value in run.request_environment
    )
    if environment_bytes > policy.max_environment_bytes:
        raise VerifierRuntimeV2Error("declared environment exceeds executor byte cap")


def _fresh_capability_report(
    executor: ProductionNativeExecutorV2,
) -> (
    LocalExecutorV2CapabilityReport
    | LocalExecutorV2Arm64CapabilityReport
    | NativeDarwinCapabilityReportV2
):
    report = (
        executor.capability_report()
        if _is_native_darwin_executor(executor)
        else type(executor).capability_report()
    )
    if type(report) is not type(executor).capability_report_type:
        raise VerifierRuntimeV2Error(
            "executor returned the wrong exact capability report type"
        )
    return report


def _stage_inputs(
    root: Path,
    inputs: tuple[CapturedVerifierFileV2, ...],
) -> tuple[Path, ...]:
    directories: set[Path] = {root}
    staged: list[Path] = []
    for item in inputs:
        relative = PurePosixPath(item.relative_path)
        parent = root.joinpath(*relative.parts[:-1])
        missing: list[Path] = []
        cursor = parent
        while cursor != root and not cursor.exists():
            missing.append(cursor)
            cursor = cursor.parent
        for directory in reversed(missing):
            directory.mkdir(mode=0o700)
            os.chmod(directory, 0o700)
            directories.add(directory)
        target = root.joinpath(*relative.parts)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(target, flags, 0o600)
        except OSError as exc:
            raise VerifierRuntimeV2Error("cannot create a private staged input") from exc
        try:
            view = memoryview(item.payload)
            written = 0
            while written < len(view):
                count = os.write(descriptor, view[written:])
                if count <= 0:
                    raise VerifierRuntimeV2Error("short write while staging input")
                written += count
            metadata = os.fstat(descriptor)
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_nlink != 1
                or metadata.st_uid != os.geteuid()
            ):
                raise VerifierRuntimeV2Error("staged input file identity is unsafe")
            os.fchmod(descriptor, 0o400)
        finally:
            os.close(descriptor)
        staged.append(target)
    for directory in sorted(directories, key=lambda path: len(path.parts), reverse=True):
        os.chmod(directory, 0o500)
    return tuple(staged)


def _capture_tree(
    root: Path,
    *,
    policy: ProductionExecutorPolicyV2,
    require_read_only: bool,
) -> _TreeCapture:
    files: list[CapturedVerifierFileV2] = []
    identities: list[dict[str, object]] = []
    entries_seen = 0
    bytes_seen = 0
    path_bytes = 0
    stack: list[tuple[Path, PurePosixPath]] = [(root, PurePosixPath())]
    while stack:
        directory, relative_root = stack.pop()
        try:
            entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError as exc:
            raise VerifierRuntimeV2Error("cannot scan staged execution tree") from exc
        for entry in entries:
            entries_seen += 1
            if entries_seen > policy.max_output_entries:
                raise VerifierRuntimeV2Error("execution tree exceeds its entry cap")
            relative = relative_root / entry.name
            relative_text = relative.as_posix()
            try:
                path_bytes += len(relative_text.encode("utf-8"))
            except UnicodeEncodeError as exc:
                raise VerifierRuntimeV2Error(
                    "execution tree path is not valid UTF-8"
                ) from exc
            if path_bytes > policy.max_path_bytes:
                raise VerifierRuntimeV2Error("execution tree paths exceed their byte cap")
            if len(relative.parts) > policy.max_output_depth:
                raise VerifierRuntimeV2Error("execution tree exceeds its depth cap")
            metadata = entry.stat(follow_symlinks=False)
            if stat.S_ISLNK(metadata.st_mode):
                raise VerifierRuntimeV2Error("execution tree contains a symbolic link")
            if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o022:
                raise VerifierRuntimeV2Error(
                    "execution tree contains an unowned or shared-writable entry"
                )
            if stat.S_ISDIR(metadata.st_mode):
                identities.append(
                    {
                        "relative_path": relative_text,
                        "kind": "directory",
                        "mode": stat.S_IMODE(metadata.st_mode),
                    }
                )
                stack.append((Path(entry.path), relative))
                continue
            if not stat.S_ISREG(metadata.st_mode):
                raise VerifierRuntimeV2Error(
                    "execution tree contains a special file"
                )
            if metadata.st_mode & 0o111:
                raise VerifierRuntimeV2Error(
                    "execution tree contains an executable data file"
                )
            if require_read_only and stat.S_IMODE(metadata.st_mode) != 0o400:
                raise VerifierRuntimeV2Error("staged input is not exactly read-only")
            if metadata.st_nlink != 1:
                raise VerifierRuntimeV2Error("execution file has multiple hard links")
            payload = _read_exact_file(Path(entry.path), metadata)
            if len(payload) > policy.max_output_file_bytes and not require_read_only:
                raise VerifierRuntimeV2Error("output exceeds its per-file byte cap")
            bytes_seen += len(payload)
            if not require_read_only and bytes_seen > policy.max_aggregate_output_bytes:
                raise VerifierRuntimeV2Error("outputs exceed their aggregate byte cap")
            digest = sha256_digest(payload)
            captured = CapturedVerifierFileV2(
                relative_path=relative_text,
                payload=payload,
                payload_digest=digest,
                size_bytes=len(payload),
            )
            files.append(captured)
            identities.append(
                {
                    **captured.identity_object(),
                    "kind": "file",
                    "mode": stat.S_IMODE(metadata.st_mode),
                }
            )
    files.sort(key=lambda item: item.relative_path)
    identities.sort(key=lambda item: str(item["relative_path"]))
    tree_digest = sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1,
                "profile": "proofgraph.verifier-staged-tree/1",
                "entries": identities,
            }
        )
    )
    return _TreeCapture(tree_digest=tree_digest, files=tuple(files))


def _canonicalize_output_tree(
    root: Path,
    captured_files: tuple[CapturedVerifierFileV2, ...],
) -> None:
    """Normalize a stopped checker's accepted output into a durable shape.

    The job root is coordinator-owned and private, and the executor has already
    returned with child creation denied. We nevertheless recheck every entry,
    reject links/special files and unrepresented empty directories, and use
    no-follow descriptors for the mode transition. A subsequent full capture
    verifies that neither paths nor bytes changed.
    """

    expected_files = {item.relative_path for item in captured_files}
    expected_directories: set[str] = set()
    for relative_path in expected_files:
        parts = PurePosixPath(relative_path).parts
        for length in range(1, len(parts)):
            expected_directories.add(PurePosixPath(*parts[:length]).as_posix())

    observed_files: set[str] = set()
    observed_directories: set[str] = set()
    directories: list[Path] = []
    stack: list[tuple[Path, PurePosixPath]] = [(root, PurePosixPath())]
    while stack:
        directory, relative_root = stack.pop()
        try:
            entries = sorted(os.scandir(directory), key=lambda entry: entry.name)
        except OSError as exc:
            raise VerifierRuntimeV2Error(
                "cannot scan output tree during normalization"
            ) from exc
        for entry in entries:
            relative = relative_root / entry.name
            relative_text = relative.as_posix()
            try:
                metadata = entry.stat(follow_symlinks=False)
            except OSError as exc:
                raise VerifierRuntimeV2Error(
                    "output entry changed during normalization"
                ) from exc
            path = Path(entry.path)
            if stat.S_ISLNK(metadata.st_mode):
                raise VerifierRuntimeV2Error(
                    "output tree contains a symbolic link during normalization"
                )
            if metadata.st_uid != os.geteuid() or metadata.st_mode & 0o022:
                raise VerifierRuntimeV2Error(
                    "output tree ownership changed during normalization"
                )
            if stat.S_ISDIR(metadata.st_mode):
                observed_directories.add(relative_text)
                directories.append(path)
                stack.append((path, relative))
                continue
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise VerifierRuntimeV2Error(
                    "output tree contains an unsafe entry during normalization"
                )
            observed_files.add(relative_text)
            flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
            flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            try:
                descriptor = os.open(path, flags)
            except OSError as exc:
                raise VerifierRuntimeV2Error(
                    "cannot reopen output file for normalization"
                ) from exc
            try:
                opened = os.fstat(descriptor)
                if (
                    not stat.S_ISREG(opened.st_mode)
                    or opened.st_dev != metadata.st_dev
                    or opened.st_ino != metadata.st_ino
                    or opened.st_nlink != 1
                    or opened.st_uid != os.geteuid()
                ):
                    raise VerifierRuntimeV2Error(
                        "output file identity changed during normalization"
                    )
                os.fchmod(descriptor, 0o400)
            except OSError as exc:
                raise VerifierRuntimeV2Error(
                    "cannot normalize output file mode"
                ) from exc
            finally:
                os.close(descriptor)

    if observed_files != expected_files:
        raise VerifierRuntimeV2Error(
            "output file set changed during normalization"
        )
    if observed_directories != expected_directories:
        raise VerifierRuntimeV2Error(
            "output tree contains an empty or unrepresented directory"
        )
    for directory in sorted(
        directories,
        key=lambda item: len(item.parts),
        reverse=True,
    ):
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(directory, flags)
        except OSError as exc:
            raise VerifierRuntimeV2Error(
                "cannot reopen output directory for normalization"
            ) from exc
        try:
            metadata = os.fstat(descriptor)
            if not stat.S_ISDIR(metadata.st_mode) or metadata.st_uid != os.geteuid():
                raise VerifierRuntimeV2Error(
                    "output directory identity changed during normalization"
                )
            os.fchmod(descriptor, 0o500)
        except OSError as exc:
            raise VerifierRuntimeV2Error(
                "cannot normalize output directory mode"
            ) from exc
        finally:
            os.close(descriptor)


def _read_exact_file(path: Path, expected: os.stat_result) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise VerifierRuntimeV2Error("cannot open execution file safely") from exc
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_dev != expected.st_dev
            or before.st_ino != expected.st_ino
            or before.st_size != expected.st_size
            or before.st_mode != expected.st_mode
            or before.st_nlink != 1
        ):
            raise VerifierRuntimeV2Error("execution file identity changed while opening")
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 1024 * 1024))
            if not chunk:
                raise VerifierRuntimeV2Error("execution file was truncated while reading")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise VerifierRuntimeV2Error("execution file grew while reading")
        after = os.fstat(descriptor)
        if (
            after.st_dev,
            after.st_ino,
            after.st_size,
            after.st_mode,
            after.st_nlink,
        ) != (
            before.st_dev,
            before.st_ino,
            before.st_size,
            before.st_mode,
            before.st_nlink,
        ):
            raise VerifierRuntimeV2Error("execution file changed while reading")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _require_success_result(
    result: object,
    executor: ProductionNativeExecutorV2,
    run: VerifierRunConfigurationV2,
) -> ExecutionResult:
    if type(result) is not ExecutionResult:
        raise VerifierRuntimeV2Error("executor returned an inexact ExecutionResult")
    if (
        type(result.exit_code) is not int
        or result.exit_code != 0
        or type(result.exit_status) is not str
        or result.exit_status != "succeeded"
        or type(result.timed_out) is not bool
        or result.timed_out
    ):
        raise VerifierRuntimeV2Error(
            "executor did not return an untruncated successful outcome"
        )
    if type(result.stdout) is not bytes or len(result.stdout) > run.max_stdout_bytes:
        raise VerifierRuntimeV2Error("executor stdout is invalid or exceeds its cap")
    if type(result.stderr) is not bytes or len(result.stderr) > run.max_stderr_bytes:
        raise VerifierRuntimeV2Error("executor stderr is invalid or exceeds its cap")
    if (
        isinstance(result.wall_time_seconds, bool)
        or not isinstance(result.wall_time_seconds, (int, float))
        or not math.isfinite(result.wall_time_seconds)
        or result.wall_time_seconds < 0
        or result.wall_time_seconds > run.timeout_seconds + 2.0
    ):
        raise VerifierRuntimeV2Error("executor wall time is invalid")
    if result.peak_memory_bytes is not None and (
        type(result.peak_memory_bytes) is not int or result.peak_memory_bytes < 0
    ):
        raise VerifierRuntimeV2Error("executor peak memory is invalid")
    if _is_native_darwin_executor(executor) and (
        result.peak_memory_bytes is None
        or result.peak_memory_bytes > run.memory_bytes
    ):
        raise VerifierRuntimeV2Error(
            "native Darwin accepted result lacks an in-budget final peak RSS"
        )
    if result.isolation_backend != type(executor).isolation_backend:
        raise VerifierRuntimeV2Error("executor reported a substituted isolation backend")
    if type(result.output_paths) is not tuple:
        raise VerifierRuntimeV2Error("executor output paths are not immutable")
    return result


def _require_result_output_paths(
    raw_paths: tuple[Path, ...],
    output_root: Path,
    captured: tuple[CapturedVerifierFileV2, ...],
) -> None:
    expected = tuple(
        output_root.joinpath(*PurePosixPath(item.relative_path).parts)
        for item in captured
    )
    if any(type(path) is not type(Path()) for path in raw_paths):
        raise VerifierRuntimeV2Error("executor returned an inexact output Path")
    if raw_paths != tuple(sorted(set(raw_paths))):
        raise VerifierRuntimeV2Error("executor output paths are not sorted and unique")
    if raw_paths != expected:
        raise VerifierRuntimeV2Error(
            "executor output path report does not match captured output bytes"
        )


def _cleanup_job(job_root: Path) -> None:
    if not job_root.exists():
        raise VerifierRuntimeV2Error(
            "private verifier job directory disappeared before coordinator cleanup"
        )
    for directory, child_directories, _files in os.walk(
        job_root,
        topdown=False,
        followlinks=False,
    ):
        for child in child_directories:
            path = Path(directory) / child
            try:
                if not path.is_symlink():
                    os.chmod(path, 0o700)
            except OSError:
                pass
        try:
            os.chmod(directory, 0o700)
        except OSError:
            pass
    try:
        shutil.rmtree(job_root)
    except OSError as exc:
        raise VerifierRuntimeV2Error(
            "could not remove private verifier job directory"
        ) from exc


__all__ = [
    "CapturedVerifierFileV2",
    "ExecutorCapabilitySnapshotV2",
    "LOCAL_LINUX_EXECUTION_ORIGIN_V2",
    "LOCAL_EXECUTOR_V2_CAPABILITY_REPORT_PROFILE",
    "LOCAL_EXECUTOR_V2_INTERFACE_PROFILE",
    "LOCAL_LINUX_V2_ISOLATION_POLICY_PROFILE",
    "LOCAL_LINUX_V2_NETWORK_POLICY_PROFILE",
    "MAC_HOSTED_LINUX_VM_EXECUTION_ORIGIN_V2",
    "NATIVE_DARWIN_EXECUTION_ORIGIN_V2",
    "NATIVE_DARWIN_EXECUTOR_V2_CAPABILITY_REPORT_PROFILE",
    "NATIVE_DARWIN_EXECUTOR_V2_INTERFACE_PROFILE",
    "NATIVE_DARWIN_V2_ISOLATION_POLICY_PROFILE",
    "NATIVE_DARWIN_V2_NETWORK_POLICY_PROFILE",
    "NATIVE_DARWIN_V2_SEATBELT_POLICY_PROFILE",
    "NativeDarwinExecutorCapabilitySnapshotV2",
    "RAW_VERIFIER_EXECUTION_V2_PROFILE",
    "RawVerifierExecutionV2",
    "ProductionVerifierRuntimeV2",
    "VERIFICATION_RUN_CONFIGURATION_V2_PROFILE",
    "VERIFICATION_RUNTIME_V2_PROFILE",
    "VerifierRunConfigurationV2",
    "VerifierRuntimeV2Error",
    "local_executor_v2_capability_report_digest",
    "local_executor_v2_interface_digest",
    "local_linux_v2_isolation_policy_digest",
    "local_linux_v2_network_policy_digest",
    "local_linux_v2_required_profile_component_digests",
    "local_linux_v2_resource_policy_digest",
    "native_darwin_executor_v2_capability_report_digest",
    "native_darwin_executor_v2_interface_digest",
    "native_darwin_v2_isolation_policy_digest",
    "native_darwin_v2_network_policy_digest",
    "native_darwin_v2_required_profile_component_digests",
    "native_darwin_v2_resource_policy_digest",
    "native_darwin_v2_seatbelt_policy_digest",
    "require_runtime_issued_raw_execution",
    "verification_runtime_v2_implementation_digest",
]
