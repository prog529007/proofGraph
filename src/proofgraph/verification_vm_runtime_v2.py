"""Authority-side runtime for a Darwin-hosted native Linux verifier VM.

The VM image, guest agent, and virtio-socket transport remain authority-inert.
This module is the trusted coordinator boundary that combines an exact reviewed
VM deployment with an authority-state-enabled approval, sends a locked request
envelope, validates all returned evidence, retains the exact bytes, and bridges
only a factory-sealed successful run into the V2 stage-evidence layer.

Nothing here creates a deployment review, approval, authority-state transition,
closure, or claim status.  A compromised trusted interpreter is outside this
in-process identity boundary, just as it is for the local Linux V2 runtime.
"""

from __future__ import annotations

from dataclasses import InitVar, dataclass
import json
import re
import secrets
import threading
from pathlib import Path
from typing import Final, Mapping
import weakref

from .canonical import canonical_json_bytes, sha256_digest, validate_digest
from .errors import IntegrityError
from .executor_v2 import LocalExecutorV2, LocalExecutorV2Arm64, LocalExecutorV2Policy
from .verification_authority import (
    ActiveVerifierV2,
    VerifierAuthorityError,
    VerifierOperatingSystem,
    claim_resolver_issued_live_active_verifier,
    finalize_claimed_live_active_verifier,
    require_resolver_issued_active_verifier,
    spend_claimed_live_active_verifier,
)
from .verification_runtime_v2 import (
    CapturedVerifierFileV2,
    ExecutorCapabilitySnapshotV2,
    MAC_HOSTED_LINUX_VM_EXECUTION_ORIGIN_V2,
    RawVerifierExecutionV2,
    VerifierRunConfigurationV2,
    _issue_mac_hosted_linux_vm_raw_execution_v2,
    local_executor_v2_interface_digest,
)
from .verifier_vm import (
    APPLE_VIRTUALIZATION_BACKEND,
    LinuxVerifierVMImageManifest,
    MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES,
    maximum_vm_protocol_response_bytes,
    VerifierVMExitStatus,
    VerifierVMRunStage,
)
from .verifier_vm_protocol import (
    MAX_VM_PROTOCOL_BOOTSTRAP_BYTES,
    MAX_VM_PROTOCOL_COMMAND_BYTES,
    MAX_VM_PROTOCOL_COMMAND_PARTS,
    MAX_VM_PROTOCOL_INPUT_BYTES,
    MAX_VM_PROTOCOL_INPUT_FILES,
    MAX_VM_PROTOCOL_INPUT_FILE_BYTES,
    MAX_VM_PROTOCOL_OUTPUT_BYTES,
    MAX_VM_PROTOCOL_OUTPUT_FILES,
    MAX_VM_PROTOCOL_OUTPUT_FILE_BYTES,
    MAX_VM_PROTOCOL_PATH_BYTES,
    MAX_VM_PROTOCOL_PATH_TOTAL_BYTES,
    MAX_VM_PROTOCOL_REQUEST_BYTES,
    MAX_VM_PROTOCOL_RESPONSE_BYTES,
    MAX_VM_PROTOCOL_STDERR_BYTES,
    MAX_VM_PROTOCOL_STDOUT_BYTES,
    LinuxVerifierVMCapabilitySnapshot,
    LinuxVerifierVMCommandSpec,
    LinuxVerifierVMGuestBootstrap,
    LinuxVerifierVMGuestResponse,
    LinuxVerifierVMInputFile,
    LinuxVerifierVMRequestEnvelope,
    guest_agent_implementation_digest,
    linux_verifier_vm_input_blob_digests,
    linux_verifier_vm_input_tree_digest,
)
from .verifier_vm_runner import MacOSLinuxVerifierVMHostAdapter


MAC_HOSTED_LINUX_VERIFIER_RUNTIME_V2_PROFILE: Final = (
    "proofgraph.mac-hosted-linux-verifier-runtime-v2/1"
)
MAC_HOSTED_LINUX_VERIFIER_CAPABILITY_REPORT_V2_PROFILE: Final = (
    "proofgraph.mac-hosted-linux-verifier-capability-report-v2/1"
)
MAC_HOSTED_LINUX_VERIFIER_ISOLATION_BACKEND: Final = (
    "apple-virtualization-linux-vm/2"
)
MAC_HOSTED_LINUX_VM_RAW_EXECUTION_V2_PROFILE: Final = (
    "proofgraph.mac-hosted-linux-vm-raw-execution-v2/2"
)
MAC_HOSTED_LINUX_VM_ISOLATION_POLICY_V2_PROFILE: Final = (
    "proofgraph.mac-hosted-linux-vm-isolation-policy-v2/2"
)
MAC_HOSTED_LINUX_VM_RESOURCE_POLICY_V2_PROFILE: Final = (
    "proofgraph.mac-hosted-linux-vm-resource-policy-v2/3"
)
MAC_HOSTED_LINUX_VM_NETWORK_POLICY_V2_PROFILE: Final = (
    "proofgraph.mac-hosted-linux-vm-network-policy-v2/1"
)

_SAFE_STAGE = re.compile(r"\A[a-z][a-z0-9_.-]{0,63}\Z")
_NONCE = re.compile(r"\A[0-9a-f]{64}\Z")
_MAC_VM_EXECUTION_FACTORY_TOKEN = object()


class MacHostedLinuxVerifierRuntimeV2Error(IntegrityError):
    """A Mac-hosted Linux VM run cannot enter V2 execution evidence."""


def mac_hosted_linux_vm_operational_checker_digests(
    bootstrap: object,
) -> tuple[str, ...]:
    """Return exact domain checker identities, excluding probe-only tools.

    The image-owned command registry is a transport/dispatch allowlist, not
    the domain ``ValidatorRegistry``.  Likewise, executables used solely by
    the qualification corpus are qualification dependencies, not validator
    identities that may later verify artifacts or reproductions.
    """

    if type(bootstrap) is not LinuxVerifierVMGuestBootstrap:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "operational checker resolution requires an exact guest bootstrap"
        )
    try:
        bootstrap.require_valid_digest()
    except Exception as exc:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "guest bootstrap identity is invalid"
        ) from exc
    operational_aliases = {
        command.command[0]
        for command in bootstrap.command_registry.commands
        if command.stage is not VerifierVMRunStage.QUALIFICATION_PROBE
    }
    if not operational_aliases:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "guest bootstrap has no operational verifier command"
        )
    bindings = {
        item.alias: item.digest
        for item in bootstrap.executable_bindings
        if item.alias in operational_aliases
    }
    if set(bindings) != operational_aliases:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "operational VM command aliases lack exact executable bindings"
        )
    return tuple(sorted(set(bindings.values())))


def _require_digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            f"{label} must be a canonical SHA-256 digest"
        ) from exc


def _implementation_source_digest(name: str) -> str:
    return sha256_digest((Path(__file__).resolve().parent / name).read_bytes())


def mac_hosted_linux_verifier_runtime_v2_implementation_digest() -> str:
    """Identify the trusted Mac coordinator and all source it interprets."""

    source_digests = {
        name: _implementation_source_digest(name)
        for name in (
            "canonical.py",
            "errors.py",
            "executor_v2.py",
            "interfaces.py",
            "models.py",
            "verification_authority.py",
            "verification_authority_state_v2.py",
            "verification_deployment_review_v2.py",
            "verification_environment_v2.py",
            "verification_reproducer_binding_v2.py",
            "verification_runtime_v2.py",
            "verification_vm_runtime_v2.py",
            "verifier_vm.py",
            "verifier_vm_protocol.py",
            "verifier_vm_runner.py",
        )
    }
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1,
                "profile": MAC_HOSTED_LINUX_VERIFIER_RUNTIME_V2_PROFILE,
                "source_digests": source_digests,
            }
        )
    )


def _executor_type_for(image: LinuxVerifierVMImageManifest):
    return LocalExecutorV2 if image.architecture == "x86_64" else LocalExecutorV2Arm64


def _guest_policy(bootstrap: LinuxVerifierVMGuestBootstrap) -> LocalExecutorV2Policy:
    try:
        return LocalExecutorV2Policy(**dict(bootstrap.executor_policy))
    except (TypeError, ValueError) as exc:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "guest bootstrap executor policy is invalid"
        ) from exc


def _require_guest_protocol_resource_compatibility(
    image: LinuxVerifierVMImageManifest,
    bootstrap: LinuxVerifierVMGuestBootstrap,
) -> LocalExecutorV2Policy:
    """Reject a guest policy the fixed host/guest protocol cannot preserve."""

    policy = _guest_policy(bootstrap)
    ceilings = (
        ("stdout", policy.max_stdout_bytes, MAX_VM_PROTOCOL_STDOUT_BYTES),
        ("stderr", policy.max_stderr_bytes, MAX_VM_PROTOCOL_STDERR_BYTES),
        (
            "per-file output",
            policy.max_output_file_bytes,
            MAX_VM_PROTOCOL_OUTPUT_FILE_BYTES,
        ),
        (
            "aggregate output",
            policy.max_aggregate_output_bytes,
            MAX_VM_PROTOCOL_OUTPUT_BYTES,
        ),
        ("output file count", policy.max_output_entries, MAX_VM_PROTOCOL_OUTPUT_FILES),
        ("input file count", policy.max_input_paths, MAX_VM_PROTOCOL_INPUT_FILES),
        ("command part count", policy.max_command_parts, MAX_VM_PROTOCOL_COMMAND_PARTS),
        ("command bytes", policy.max_command_bytes, MAX_VM_PROTOCOL_COMMAND_BYTES),
    )
    for label, value, maximum in ceilings:
        if value > maximum:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                f"guest {label} policy exceeds the fixed VM protocol cap"
            )
    if policy.max_aggregate_output_bytes > image.scratch_disk_bytes:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "guest aggregate output policy exceeds disposable VM scratch"
        )
    required_response_bytes = maximum_vm_protocol_response_bytes(
        max_stdout_bytes=policy.max_stdout_bytes,
        max_stderr_bytes=policy.max_stderr_bytes,
        max_aggregate_output_bytes=policy.max_aggregate_output_bytes,
        max_output_files=policy.max_output_entries,
    )
    if required_response_bytes > MAX_VM_PROTOCOL_RESPONSE_BYTES:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "guest output policy cannot fit the fixed encoded response envelope"
        )
    if image.memory_bytes < (
        policy.min_memory_bytes + MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES
    ):
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "VM memory cannot fit the minimum target allocation plus the fixed "
            "guest protocol overhead"
        )
    return policy


def mac_hosted_linux_vm_isolation_policy_digest(
    image: LinuxVerifierVMImageManifest,
    bootstrap: LinuxVerifierVMGuestBootstrap,
) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1,
                "profile": MAC_HOSTED_LINUX_VM_ISOLATION_POLICY_V2_PROFILE,
                "host_backend": image.virtualization_backend,
                "management_transport": image.management_transport,
                "guest_control_port": image.guest_port,
                "init_lifecycle_digest": image.init_lifecycle_digest,
                "kernel_command_line": image.kernel_command_line,
                "guest_backend": bootstrap.environment_manifest.isolation_backend,
                "root_filesystem_read_only": image.root_filesystem_read_only,
                "disposable_scratch": image.disposable_scratch,
                "directory_sharing_device_present": (
                    image.directory_sharing_device_present
                ),
                "rosetta_enabled": image.rosetta_enabled,
                "snapshot_resume_enabled": image.snapshot_resume_enabled,
                "fresh_boot_required": True,
            }
        )
    )


def mac_hosted_linux_vm_resource_policy_digest(
    image: LinuxVerifierVMImageManifest,
    bootstrap: LinuxVerifierVMGuestBootstrap,
) -> str:
    _require_guest_protocol_resource_compatibility(image, bootstrap)
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1,
                "profile": MAC_HOSTED_LINUX_VM_RESOURCE_POLICY_V2_PROFILE,
                "virtual_cpu_count": image.virtual_cpu_count,
                "vm_memory_ceiling_bytes": image.memory_bytes,
                "guest_protocol_overhead_reserve_bytes": (
                    MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES
                ),
                "target_memory_accounting": (
                    "request-memory-plus-fixed-guest-protocol-overhead"
                ),
                "scratch_disk_bytes": image.scratch_disk_bytes,
                "guest_executor_policy": dict(bootstrap.executor_policy),
                "protocol_limits": {
                    "request_envelope_bytes": MAX_VM_PROTOCOL_REQUEST_BYTES,
                    "response_envelope_bytes": MAX_VM_PROTOCOL_RESPONSE_BYTES,
                    "input_file_bytes": MAX_VM_PROTOCOL_INPUT_FILE_BYTES,
                    "aggregate_input_bytes": MAX_VM_PROTOCOL_INPUT_BYTES,
                    "input_files": MAX_VM_PROTOCOL_INPUT_FILES,
                    "output_file_bytes": MAX_VM_PROTOCOL_OUTPUT_FILE_BYTES,
                    "aggregate_output_bytes": MAX_VM_PROTOCOL_OUTPUT_BYTES,
                    "output_files": MAX_VM_PROTOCOL_OUTPUT_FILES,
                    "stdout_bytes": MAX_VM_PROTOCOL_STDOUT_BYTES,
                    "stderr_bytes": MAX_VM_PROTOCOL_STDERR_BYTES,
                    "relative_path_bytes": MAX_VM_PROTOCOL_PATH_BYTES,
                    "aggregate_path_bytes": MAX_VM_PROTOCOL_PATH_TOTAL_BYTES,
                    "command_parts": MAX_VM_PROTOCOL_COMMAND_PARTS,
                    "command_bytes": MAX_VM_PROTOCOL_COMMAND_BYTES,
                    "bootstrap_bytes": MAX_VM_PROTOCOL_BOOTSTRAP_BYTES,
                },
                # Production topology requires the host adapter to use this
                # exact portable cap; a deployment-local smaller value cannot
                # silently narrow an otherwise identical profile.
                "host_adapter_maximum_response_bytes": (
                    MAX_VM_PROTOCOL_RESPONSE_BYTES
                ),
            }
        )
    )


def mac_hosted_linux_vm_network_policy_digest(
    image: LinuxVerifierVMImageManifest,
) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1,
                "profile": MAC_HOSTED_LINUX_VM_NETWORK_POLICY_V2_PROFILE,
                "network_device_present": image.network_device_present,
                "guest_request_network_policy": "disabled",
            }
        )
    )


def mac_hosted_linux_vm_capability_report_digest(
    *,
    host_configuration_digest: str,
    image_manifest_digest: str,
    bootstrap_digest: str,
    capability: LinuxVerifierVMCapabilitySnapshot,
) -> str:
    """Stable qualified-deployment identity for fresh guest capability facts."""

    for label, value in (
        ("host_configuration_digest", host_configuration_digest),
        ("image_manifest_digest", image_manifest_digest),
        ("bootstrap_digest", bootstrap_digest),
    ):
        _require_digest(value, label)
    if type(capability) is not LinuxVerifierVMCapabilitySnapshot:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "capability report requires an exact VM capability snapshot"
        )
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1,
                "profile": MAC_HOSTED_LINUX_VERIFIER_CAPABILITY_REPORT_V2_PROFILE,
                "host_configuration_digest": host_configuration_digest,
                "image_manifest_digest": image_manifest_digest,
                "bootstrap_digest": bootstrap_digest,
                "capability": capability.to_dict(),
            }
        )
    )


def _canonical_host_configuration(adapter: MacOSLinuxVerifierVMHostAdapter) -> bytes:
    payload = adapter.configuration_bytes
    if type(payload) is not bytes or not payload:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "host adapter configuration bytes are unavailable"
        )
    try:
        decoded = json.loads(payload.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "host adapter configuration is not canonical JSON"
        ) from exc
    if type(decoded) is not dict or canonical_json_bytes(decoded) != payload:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "host adapter configuration is not a canonical object"
        )
    if sha256_digest(payload) != adapter.configuration_digest:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "host adapter configuration digest differs from its bytes"
        )
    host = decoded.get("darwin_host_identity")
    if (
        type(host) is not dict
        or host.get("operating_system") != "darwin"
        or host.get("architecture") != adapter.image_manifest.host_architecture
    ):
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "host configuration does not retain the exact Darwin identity"
        )
    if decoded.get("image_manifest_digest") != adapter.image_manifest.manifest_digest:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "host configuration names a different VM image"
        )
    return payload


def _darwin_host_identity_digest(host_configuration: bytes) -> str:
    decoded = json.loads(host_configuration.decode("utf-8"))
    return sha256_digest(canonical_json_bytes(decoded["darwin_host_identity"]))


def _require_topology(
    adapter: MacOSLinuxVerifierVMHostAdapter,
    bootstrap: LinuxVerifierVMGuestBootstrap,
) -> tuple[LinuxVerifierVMImageManifest, bytes]:
    if type(adapter) is not MacOSLinuxVerifierVMHostAdapter:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "runtime requires an exact MacOSLinuxVerifierVMHostAdapter"
        )
    if type(bootstrap) is not LinuxVerifierVMGuestBootstrap:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "runtime requires an exact LinuxVerifierVMGuestBootstrap"
        )
    try:
        adapter._require_stable_configuration()
        image = adapter.image_manifest
        image.require_valid_digest()
        bootstrap.require_valid_digest()
    except Exception as exc:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "Mac/VM deployment identity is unavailable or drifted"
        ) from exc
    if type(image) is not LinuxVerifierVMImageManifest:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "host adapter image manifest has an inexact type"
        )
    if adapter.maximum_response_bytes != MAX_VM_PROTOCOL_RESPONSE_BYTES:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "host adapter response cap differs from the portable VM protocol cap"
        )
    if (
        adapter.guest_port != image.guest_port
        or adapter.kernel_command_line != image.kernel_command_line
    ):
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "host adapter launch topology differs from the sealed VM image"
        )
    _require_guest_protocol_resource_compatibility(image, bootstrap)
    environment = bootstrap.environment_manifest
    executor_type = _executor_type_for(image)
    expected = {
        "bootstrap_digest": image.runtime_manifest_digest,
        "bootstrap architecture": image.architecture,
        "guest port": image.guest_port,
        "command registry": image.command_registry_digest,
        "environment manifest": image.environment_manifest_digest,
        "toolchain manifest": image.toolchain_manifest_digest,
        "executor configuration": image.executor_configuration_digest,
        "environment operating system": "linux",
        "environment architecture": image.architecture,
        "environment kernel": image.kernel_release,
        "environment isolation backend": executor_type.isolation_backend,
        "environment executor interface": local_executor_v2_interface_digest(),
        "environment executor implementation": image.executor_implementation_digest,
        "environment executor configuration": image.executor_configuration_digest,
        "environment guest runtime": image.guest_agent_implementation_digest,
    }
    observed = {
        "bootstrap_digest": bootstrap.bootstrap_digest,
        "bootstrap architecture": bootstrap.architecture,
        "guest port": bootstrap.guest_port,
        "command registry": bootstrap.command_registry.command_registry_digest,
        "environment manifest": environment.environment_manifest_digest,
        "toolchain manifest": environment.toolchain_manifest_digest,
        "executor configuration": bootstrap.expected_executor_configuration_digest,
        "environment operating system": environment.operating_system,
        "environment architecture": environment.architecture,
        "environment kernel": environment.kernel_release,
        "environment isolation backend": environment.isolation_backend,
        "environment executor interface": environment.executor_interface_digest,
        "environment executor implementation": environment.executor_implementation_digest,
        "environment executor configuration": environment.executor_configuration_digest,
        "environment guest runtime": environment.coordinator_runtime_implementation_digest,
    }
    for label, expected_value in expected.items():
        if observed[label] != expected_value:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                f"{label} differs across image, bootstrap, and environment"
            )
    if image.guest_agent_implementation_digest != guest_agent_implementation_digest():
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "image guest agent differs from the current exact protocol implementation"
        )
    declared = {
        item.absolute_path: item for item in environment.critical_files
    }
    for binding in bootstrap.executable_bindings:
        executable = declared.get(binding.path)
        if (
            executable is None
            or executable.content_digest != binding.digest
            or not executable.executable
        ):
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "bootstrap executable is outside the exact environment closure"
            )
        for path in binding.runtime_read_paths:
            if path not in declared:
                raise MacHostedLinuxVerifierRuntimeV2Error(
                    "bootstrap runtime read is outside the exact environment closure"
                )
        for path in binding.runtime_execute_paths:
            dependency = declared.get(path)
            if dependency is None or not dependency.executable:
                raise MacHostedLinuxVerifierRuntimeV2Error(
                    "bootstrap runtime executable is outside the exact environment closure"
                )
    for path in bootstrap.system_read_paths:
        if path not in declared:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "bootstrap system read is outside the exact environment closure"
            )
    if image.virtualization_backend != APPLE_VIRTUALIZATION_BACKEND:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "image does not use the qualified Apple virtualization backend"
        )
    return image, _canonical_host_configuration(adapter)


def _captured_inputs(
    envelope: LinuxVerifierVMRequestEnvelope,
) -> tuple[CapturedVerifierFileV2, ...]:
    return tuple(
        CapturedVerifierFileV2(
            relative_path=item.relative_path,
            payload=item.payload,
            payload_digest=item.payload_digest,
            size_bytes=item.size_bytes,
        )
        for item in envelope.inputs
    )


def _captured_outputs(
    response: LinuxVerifierVMGuestResponse,
) -> tuple[CapturedVerifierFileV2, ...]:
    return tuple(
        CapturedVerifierFileV2(
            relative_path=item.relative_path,
            payload=item.payload,
            payload_digest=item.payload_digest,
            size_bytes=item.size_bytes,
        )
        for item in response.outputs
    )


@dataclass(frozen=True, slots=True, weakref_slot=True, kw_only=True, eq=False)
class MacHostedLinuxVMExecutionV2:
    """Factory-sealed, fully retained authority-side Mac/VM run evidence."""

    _factory_token: InitVar[object]
    snapshot_digest: str
    active_verifier: ActiveVerifierV2
    subject_digest: str
    stage: str
    run_configuration: VerifierRunConfigurationV2
    executable_digest: str
    runtime_implementation_digest: str
    host_configuration_bytes: bytes
    host_configuration_digest: str
    darwin_host_identity_digest: str
    image_manifest: LinuxVerifierVMImageManifest
    bootstrap: LinuxVerifierVMGuestBootstrap
    envelope: LinuxVerifierVMRequestEnvelope
    response: LinuxVerifierVMGuestResponse
    capability_report_digest: str

    def __post_init__(self, _factory_token: object) -> None:
        if _factory_token is not _MAC_VM_EXECUTION_FACTORY_TOKEN:
            raise TypeError(
                "MacHostedLinuxVMExecutionV2 can only be created by its runtime"
            )
        self.require_valid()

    def identity_object(self) -> dict[str, object]:
        active = self.active_verifier
        response = self.response
        return {
            "schema_version": 1,
            "profile": MAC_HOSTED_LINUX_VM_RAW_EXECUTION_V2_PROFILE,
            "profile_digest": active.profile.profile_digest,
            "deployment_review_digest": (
                active.deployment_review.deployment_review_digest
            ),
            "approval_digest": active.approval.approval_digest,
            "certification_scope_digest": active.approval.certification_scope_digest,
            "authority_timestamp": active.authority_timestamp,
            "subject_digest": self.subject_digest,
            "stage": self.stage,
            "run_configuration": self.run_configuration.identity_object(),
            "executable_digest": self.executable_digest,
            "runtime_implementation_digest": self.runtime_implementation_digest,
            "host_operating_system": "darwin",
            "host_architecture": self.image_manifest.host_architecture,
            "host_configuration_digest": self.host_configuration_digest,
            "host_configuration_size_bytes": len(self.host_configuration_bytes),
            "darwin_host_identity_digest": self.darwin_host_identity_digest,
            "host_adapter_implementation_digest": (
                json.loads(self.host_configuration_bytes)["adapter_implementation"][
                    "digest"
                ]
            ),
            "vm_runner_implementation_digest": (
                self.image_manifest.vm_runner_implementation_digest
            ),
            "vm_runner_executable_digest": (
                self.image_manifest.vm_runner_executable_digest
            ),
            "vm_image_manifest_digest": self.image_manifest.manifest_digest,
            "vm_bootstrap_digest": self.bootstrap.bootstrap_digest,
            "vm_request_digest": self.envelope.request_digest,
            "vm_request_envelope_digest": self.envelope.envelope_digest,
            "vm_guest_response_digest": response.response_digest,
            "vm_boot_evidence_digest": response.boot_evidence.boot_evidence_digest,
            "vm_setup_evidence_digest": response.setup_evidence.setup_evidence_digest,
            "guest_operating_system": "linux",
            "guest_architecture": self.image_manifest.architecture,
            "guest_kernel_release": self.image_manifest.kernel_release,
            "guest_isolation_backend": response.isolation_backend,
            "guest_agent_implementation_digest": (
                response.guest_agent_implementation_digest
            ),
            "environment_manifest_digest": response.environment_manifest_digest,
            "toolchain_manifest_digest": response.toolchain_manifest_digest,
            "executor_implementation_digest": response.executor_implementation_digest,
            "executor_configuration_digest": response.executor_configuration_digest,
            "command_registry_digest": response.command_registry_digest,
            "command_spec_digest": response.command_spec_digest,
            "capability_report_digest": self.capability_report_digest,
            "capability_evidence_digest": response.capability_evidence_digest,
            "input_tree_digest": self.envelope.input_tree_digest,
            "input_blob_digests": list(self.envelope.input_blob_digests),
            "output_tree_digest": response.output_tree_digest,
            "stdout_digest": response.stdout_digest,
            "stdout_size_bytes": response.stdout_size,
            "stderr_digest": response.stderr_digest,
            "stderr_size_bytes": response.stderr_size,
            "exit_status": response.exit_status.value,
            "exit_code": response.exit_code,
            "wall_time_seconds": response.wall_time_seconds,
            "peak_memory_bytes": response.peak_memory_bytes,
        }

    def require_valid(self) -> None:
        _require_digest(self.snapshot_digest, "Mac/VM snapshot_digest")
        active = require_resolver_issued_active_verifier(self.active_verifier)
        _require_digest(self.subject_digest, "Mac/VM subject_digest")
        if type(self.stage) is not str or _SAFE_STAGE.fullmatch(self.stage) is None:
            raise MacHostedLinuxVerifierRuntimeV2Error("Mac/VM stage is invalid")
        if type(self.run_configuration) is not VerifierRunConfigurationV2:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "Mac/VM run configuration is inexact"
            )
        _require_digest(self.executable_digest, "Mac/VM executable_digest")
        _require_digest(
            self.runtime_implementation_digest,
            "Mac/VM runtime_implementation_digest",
        )
        if self.runtime_implementation_digest != (
            mac_hosted_linux_verifier_runtime_v2_implementation_digest()
        ):
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "Mac/VM trusted runtime implementation drifted"
            )
        if (
            type(self.host_configuration_bytes) is not bytes
            or sha256_digest(self.host_configuration_bytes)
            != self.host_configuration_digest
        ):
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "Mac/VM retained host configuration differs from its digest"
            )
        try:
            host = json.loads(self.host_configuration_bytes.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "Mac/VM retained host configuration is invalid"
            ) from exc
        if type(host) is not dict or canonical_json_bytes(host) != self.host_configuration_bytes:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "Mac/VM retained host configuration is noncanonical"
            )
        if _darwin_host_identity_digest(self.host_configuration_bytes) != (
            self.darwin_host_identity_digest
        ):
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "Mac/VM Darwin host identity differs from retained configuration"
            )
        for value, expected, label in (
            (self.image_manifest, LinuxVerifierVMImageManifest, "image manifest"),
            (self.bootstrap, LinuxVerifierVMGuestBootstrap, "bootstrap"),
            (self.envelope, LinuxVerifierVMRequestEnvelope, "request envelope"),
            (self.response, LinuxVerifierVMGuestResponse, "guest response"),
        ):
            if type(value) is not expected:
                raise MacHostedLinuxVerifierRuntimeV2Error(
                    f"Mac/VM {label} has an inexact type"
                )
        self.image_manifest.require_valid_digest()
        self.bootstrap.require_valid_digest()
        self.envelope.require_valid_digest()
        self.response.require_for(self.envelope)
        if self.envelope.image_manifest != self.image_manifest:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "Mac/VM envelope embeds a different image manifest"
            )
        if self.bootstrap.bootstrap_digest != self.image_manifest.runtime_manifest_digest:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "Mac/VM bootstrap differs from its image manifest"
            )
        if self.response.exit_status is not VerifierVMExitStatus.SUCCEEDED:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "Mac/VM raw authority snapshot must be successful"
            )
        if self.response.exit_code != 0 or self.response.timed_out:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "Mac/VM successful response has an invalid process outcome"
            )
        if self.executable_digest not in active.profile.checker_identity_digests:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "Mac/VM executable is outside the active checker identities"
            )
        if self.host_configuration_digest != (
            active.deployment_review.deployment_configuration_digest
        ):
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "Mac/VM host configuration differs from the reviewed deployment"
            )
        if self.run_configuration.digest != active.approval.run_configuration_digest:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "Mac/VM run configuration differs from the approval"
            )
        if self.capability_report_digest != (
            active.deployment_review.capability_report_digest
        ):
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "Mac/VM fresh capabilities differ from the reviewed deployment"
            )
        if self.snapshot_digest != sha256_digest(
            canonical_json_bytes(self.identity_object())
        ):
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "Mac/VM snapshot digest differs from retained evidence"
            )


@dataclass(frozen=True, slots=True)
class _MacVMExecutionSeal:
    reference: weakref.ReferenceType[MacHostedLinuxVMExecutionV2]
    active_verifier: ActiveVerifierV2
    snapshot_digest: str
    run_configuration_identity: int
    image_identity: int
    bootstrap_identity: int
    envelope_identity: int
    response_identity: int
    host_configuration_identity: int


_ISSUED_MAC_VM_EXECUTIONS_LOCK = threading.Lock()
_ISSUED_MAC_VM_EXECUTIONS: dict[int, _MacVMExecutionSeal] = {}


def _register_mac_vm_execution(
    execution: MacHostedLinuxVMExecutionV2,
) -> MacHostedLinuxVMExecutionV2:
    identity = id(execution)

    def discard(reference: weakref.ReferenceType[MacHostedLinuxVMExecutionV2]) -> None:
        with _ISSUED_MAC_VM_EXECUTIONS_LOCK:
            current = _ISSUED_MAC_VM_EXECUTIONS.get(identity)
            if current is not None and current.reference is reference:
                del _ISSUED_MAC_VM_EXECUTIONS[identity]

    reference = weakref.ref(execution, discard)
    seal = _MacVMExecutionSeal(
        reference=reference,
        active_verifier=execution.active_verifier,
        snapshot_digest=execution.snapshot_digest,
        run_configuration_identity=id(execution.run_configuration),
        image_identity=id(execution.image_manifest),
        bootstrap_identity=id(execution.bootstrap),
        envelope_identity=id(execution.envelope),
        response_identity=id(execution.response),
        host_configuration_identity=id(execution.host_configuration_bytes),
    )
    with _ISSUED_MAC_VM_EXECUTIONS_LOCK:
        if identity in _ISSUED_MAC_VM_EXECUTIONS:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "Mac/VM execution identity is already registered"
            )
        _ISSUED_MAC_VM_EXECUTIONS[identity] = seal
    return execution


def require_mac_hosted_linux_vm_execution_v2(
    execution: object,
) -> MacHostedLinuxVMExecutionV2:
    """Require the exact live Mac runtime-issued source evidence object."""

    if type(execution) is not MacHostedLinuxVMExecutionV2:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "Mac/VM source must be an exact runtime-issued execution"
        )
    with _ISSUED_MAC_VM_EXECUTIONS_LOCK:
        seal = _ISSUED_MAC_VM_EXECUTIONS.get(id(execution))
    if seal is None or seal.reference() is not execution:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "Mac/VM execution identity was not issued by its runtime"
        )
    if (
        execution.active_verifier is not seal.active_verifier
        or execution.snapshot_digest != seal.snapshot_digest
        or (
            id(execution.run_configuration),
            id(execution.image_manifest),
            id(execution.bootstrap),
            id(execution.envelope),
            id(execution.response),
            id(execution.host_configuration_bytes),
        )
        != (
            seal.run_configuration_identity,
            seal.image_identity,
            seal.bootstrap_identity,
            seal.envelope_identity,
            seal.response_identity,
            seal.host_configuration_identity,
        )
    ):
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "Mac/VM execution differs from its issuance identity"
        )
    execution.require_valid()
    return execution


def _raw_execution_values_for_bridge(
    execution: MacHostedLinuxVMExecutionV2,
) -> dict[str, object]:
    checked = require_mac_hosted_linux_vm_execution_v2(execution)
    active = checked.active_verifier
    image = checked.image_manifest
    envelope = checked.envelope
    request = envelope.run_request
    response = checked.response
    capability = response.capability_before
    capability_snapshot = ExecutorCapabilitySnapshotV2(
        report_type=capability.report_type,
        machine=capability.machine,
        kernel_release=capability.kernel_release,
        landlock_abi=capability.landlock_abi,
        libseccomp_argument_filtering=capability.libseccomp_argument_filtering,
        seccomp_filter_probe_passed=capability.seccomp_filter_probe_passed,
        descriptor_execve=capability.descriptor_execve,
        known_qemu_user_indicators_absent=(
            capability.known_qemu_user_indicators_absent
        ),
        stable_unprivileged_identity=capability.stable_unprivileged_identity,
        capability_sets_empty=capability.capability_sets_empty,
        enforceable=capability.enforceable,
    )
    host_configuration = json.loads(checked.host_configuration_bytes)
    return {
        "nonce": request.nonce,
        "profile_digest": active.profile.profile_digest,
        "deployment_review_digest": (
            active.deployment_review.deployment_review_digest
        ),
        "approval_digest": active.approval.approval_digest,
        "certification_scope_digest": active.approval.certification_scope_digest,
        "authority_timestamp": active.authority_timestamp,
        "subject_digest": checked.subject_digest,
        "stage": checked.stage,
        "run_configuration": checked.run_configuration,
        "command_digest": sha256_digest(
            canonical_json_bytes(list(checked.run_configuration.command))
        ),
        "executable_alias": checked.run_configuration.command[0],
        "executable_digest": checked.executable_digest,
        "checker_identity_digests": active.profile.checker_identity_digests,
        "toolchain_manifest_digest": image.toolchain_manifest_digest,
        "executor_interface_digest": active.profile.executor_interface_digest,
        "executor_implementation_digest": image.executor_implementation_digest,
        "runtime_implementation_digest": checked.runtime_implementation_digest,
        "executor_configuration_digest": image.executor_configuration_digest,
        "deployment_configuration_digest": checked.host_configuration_digest,
        "run_configuration_digest": checked.run_configuration.digest,
        "environment_manifest_digest": image.environment_manifest_digest,
        "declared_environment_digest": sha256_digest(
            canonical_json_bytes(dict(checked.run_configuration.request_environment))
        ),
        "effective_environment_digest": sha256_digest(
            canonical_json_bytes(
                {
                    **dict(checked.run_configuration.request_environment),
                    "PROOFGRAPH_RUN_NONCE": request.nonce,
                }
            )
        ),
        "capability_report_digest": checked.capability_report_digest,
        "capability_report": capability_snapshot,
        "required_capabilities": active.profile.required_capabilities,
        "verified_capabilities": active.deployment_review.verified_capabilities,
        "input_tree_digest_before": envelope.input_tree_digest,
        "input_tree_digest_after": envelope.input_tree_digest,
        "inputs": _captured_inputs(envelope),
        "output_tree_digest": response.output_tree_digest,
        "outputs": _captured_outputs(response),
        "stdout": response.stdout,
        "stdout_digest": response.stdout_digest,
        "stderr": response.stderr,
        "stderr_digest": response.stderr_digest,
        "exit_code": 0,
        "exit_status": "succeeded",
        "wall_time_seconds": float(response.wall_time_seconds),
        "peak_memory_bytes": response.peak_memory_bytes,
        "isolation_backend": MAC_HOSTED_LINUX_VERIFIER_ISOLATION_BACKEND,
        "cache_used": False,
        "execution_origin": MAC_HOSTED_LINUX_VM_EXECUTION_ORIGIN_V2,
        "source_execution_digest": checked.snapshot_digest,
        "host_operating_system": "darwin",
        "host_architecture": image.host_architecture,
        "host_configuration_digest": checked.host_configuration_digest,
        "host_adapter_implementation_digest": host_configuration[
            "adapter_implementation"
        ]["digest"],
        "vm_runner_implementation_digest": image.vm_runner_implementation_digest,
        "vm_runner_executable_digest": image.vm_runner_executable_digest,
        "vm_image_manifest_digest": image.manifest_digest,
        "vm_bootstrap_digest": checked.bootstrap.bootstrap_digest,
        "vm_request_digest": request.request_digest,
        "vm_request_envelope_digest": envelope.envelope_digest,
        "vm_guest_response_digest": response.response_digest,
        "vm_boot_evidence_digest": response.boot_evidence.boot_evidence_digest,
        "vm_setup_evidence_digest": response.setup_evidence.setup_evidence_digest,
        "guest_operating_system": "linux",
        "guest_architecture": image.architecture,
        "guest_kernel_release": image.kernel_release,
        "guest_isolation_backend": response.isolation_backend,
        "guest_agent_implementation_digest": response.guest_agent_implementation_digest,
    }


class MacHostedLinuxVerifierRuntimeV2:
    """Trusted Darwin coordinator for one exact native Linux VM deployment."""

    __slots__ = (
        "_adapter",
        "_bootstrap",
        "_host_configuration_bytes",
        "_image",
        "_replay_lock",
        "_used_boot_ids",
        "_used_nonces",
    )

    def __init__(
        self,
        *,
        host_adapter: MacOSLinuxVerifierVMHostAdapter,
        guest_bootstrap: LinuxVerifierVMGuestBootstrap,
    ) -> None:
        image, host_configuration = _require_topology(
            host_adapter,
            guest_bootstrap,
        )
        self._adapter = host_adapter
        self._bootstrap = guest_bootstrap
        self._image = image
        self._host_configuration_bytes = host_configuration
        self._replay_lock = threading.Lock()
        self._used_boot_ids: set[str] = set()
        self._used_nonces: set[str] = set()

    @property
    def deployment_configuration_digest(self) -> str:
        return self._adapter.configuration_digest

    @property
    def environment_manifest_digest(self) -> str:
        return self._image.environment_manifest_digest

    @property
    def image_manifest(self) -> LinuxVerifierVMImageManifest:
        return self._image

    @property
    def guest_bootstrap(self) -> LinuxVerifierVMGuestBootstrap:
        return self._bootstrap

    @property
    def required_profile_component_digests(self) -> tuple[str, ...]:
        values = {
            self._adapter.adapter_implementation_digest,
            self._image.vm_runner_implementation_digest,
            self._image.guest_agent_implementation_digest,
            self._image.executor_implementation_digest,
        }
        return tuple(sorted(values))

    def _select_command(
        self,
        command_spec_digest: str,
        vm_stage: VerifierVMRunStage,
    ) -> tuple[LinuxVerifierVMCommandSpec, str]:
        _require_digest(command_spec_digest, "command_spec_digest")
        if type(vm_stage) is not VerifierVMRunStage:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "vm_stage must be an exact VerifierVMRunStage"
            )
        if vm_stage is VerifierVMRunStage.QUALIFICATION_PROBE:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "qualification probes cannot issue authority-side raw executions"
            )
        matches = tuple(
            item
            for item in self._bootstrap.command_registry.commands
            if item.command_spec_digest == command_spec_digest
        )
        if len(matches) != 1 or matches[0].stage is not vm_stage:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "command digest/stage is absent from the locked guest registry"
            )
        command = matches[0]
        bindings = tuple(
            item
            for item in self._bootstrap.executable_bindings
            if item.alias == command.command[0]
        )
        if len(bindings) != 1:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "locked command alias has no unique executable binding"
            )
        return command, bindings[0].digest

    def run_configuration_for(
        self,
        *,
        command_spec_digest: str,
        vm_stage: VerifierVMRunStage,
        timeout_seconds: int,
        memory_bytes: int,
    ) -> VerifierRunConfigurationV2:
        command, _digest = self._select_command(command_spec_digest, vm_stage)
        policy = _guest_policy(self._bootstrap)
        if (
            type(timeout_seconds) is not int
            or timeout_seconds < 1
            or timeout_seconds > policy.max_timeout_seconds
        ):
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "timeout is outside the guest executor policy"
            )
        if (
            type(memory_bytes) is not int
            or not policy.min_memory_bytes <= memory_bytes <= policy.max_memory_bytes
            or memory_bytes
            > self._image.memory_bytes - MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES
            or memory_bytes % (1024 * 1024)
        ):
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "memory is outside the guest/VM policy or not MiB-aligned"
            )
        if len(command.command) > policy.max_command_parts:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "locked command exceeds the guest executor policy"
            )
        return VerifierRunConfigurationV2(
            command=command.command,
            timeout_seconds=timeout_seconds,
            memory_bytes=memory_bytes,
            process_limit=1,
            network_policy="disabled",
            max_stdout_bytes=policy.max_stdout_bytes,
            max_stderr_bytes=policy.max_stderr_bytes,
            max_output_file_bytes=policy.max_output_file_bytes,
            max_aggregate_output_bytes=policy.max_aggregate_output_bytes,
            max_output_entries=policy.max_output_entries,
            request_environment=tuple(sorted(command.declared_environment.items())),
            cache_policy="disabled",
            fresh_nonce_required=True,
        )

    def _require_active(
        self,
        active: ActiveVerifierV2,
        run: VerifierRunConfigurationV2,
        executable_digest: str,
    ) -> None:
        if active.historical_resolution:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "historical authority cannot issue a new Mac/VM execution"
            )
        profile = active.profile
        expected = {
            "operating_system": VerifierOperatingSystem.DARWIN,
            "architecture": self._image.host_architecture,
            "isolation_backend": MAC_HOSTED_LINUX_VERIFIER_ISOLATION_BACKEND,
            "executor_interface_digest": local_executor_v2_interface_digest(),
            "executor_implementation_digest": self._image.executor_implementation_digest,
            "runner_implementation_digest": (
                mac_hosted_linux_verifier_runtime_v2_implementation_digest()
            ),
            "toolchain_manifest_digest": self._image.toolchain_manifest_digest,
            "isolation_policy_digest": mac_hosted_linux_vm_isolation_policy_digest(
                self._image, self._bootstrap
            ),
            "resource_policy_digest": mac_hosted_linux_vm_resource_policy_digest(
                self._image, self._bootstrap
            ),
            "network_policy_digest": mac_hosted_linux_vm_network_policy_digest(
                self._image
            ),
        }
        for field, expected_value in expected.items():
            if getattr(profile, field) != expected_value:
                raise MacHostedLinuxVerifierRuntimeV2Error(
                    f"active verifier {field} differs from the Mac/VM deployment"
                )
        if not set(self.required_profile_component_digests).issubset(
            profile.critical_component_digests
        ):
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "active profile omits a trusted Mac/VM implementation component"
            )
        expected_checkers = mac_hosted_linux_vm_operational_checker_digests(
            self._bootstrap
        )
        if profile.checker_identity_digests != expected_checkers:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "active checker identities differ from the locked operational "
                "guest commands"
            )
        if executable_digest not in profile.checker_identity_digests:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "selected guest checker is outside the active profile"
            )
        if active.deployment_review.deployment_configuration_digest != (
            self.deployment_configuration_digest
        ):
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "active deployment differs from the exact Darwin host configuration"
            )
        if active.deployment_review.environment_manifest_digest != (
            self.environment_manifest_digest
        ):
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "active environment differs from the exact Linux guest image"
            )
        if active.approval.run_configuration_digest != run.digest:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "active run configuration differs from the locked VM request"
            )
        active.require_execution_binding(
            operating_system=VerifierOperatingSystem.DARWIN,
            architecture=self._image.host_architecture,
            isolation_backend=MAC_HOSTED_LINUX_VERIFIER_ISOLATION_BACKEND,
            deployment_configuration_digest=self.deployment_configuration_digest,
            environment_manifest_digest=self.environment_manifest_digest,
            run_configuration_digest=run.digest,
        )

    def _fresh_nonce(self) -> str:
        nonce = secrets.token_hex(32)
        if type(nonce) is not str or _NONCE.fullmatch(nonce) is None or nonce == "0" * 64:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "secure VM request nonce generation failed"
            )
        with self._replay_lock:
            if nonce in self._used_nonces:
                raise MacHostedLinuxVerifierRuntimeV2Error(
                    "VM request nonce was already consumed"
                )
            self._used_nonces.add(nonce)
        return nonce

    def _consume_boot_id(self, boot_id: str) -> None:
        with self._replay_lock:
            if boot_id in self._used_boot_ids:
                raise MacHostedLinuxVerifierRuntimeV2Error(
                    "guest boot identity was reused instead of freshly booted"
                )
            self._used_boot_ids.add(boot_id)

    def _validate_response(
        self,
        envelope: LinuxVerifierVMRequestEnvelope,
        response_bytes: bytes,
    ) -> tuple[LinuxVerifierVMGuestResponse, str]:
        if type(response_bytes) is not bytes:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "VM host adapter returned an inexact response type"
            )
        try:
            response = LinuxVerifierVMGuestResponse.from_bytes(response_bytes)
            response.require_for(envelope)
        except Exception as exc:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "VM guest response is fabricated, malformed, or misbound"
            ) from exc
        image = self._image
        executor_type = _executor_type_for(image)
        before = response.capability_before
        after = response.capability_after
        expected_report = (
            "LocalExecutorV2CapabilityReport"
            if image.architecture == "x86_64"
            else "LocalExecutorV2Arm64CapabilityReport"
        )
        if (
            before != after
            or not before.enforceable
            or before.report_type != expected_report
            or before.machine != image.architecture
            or before.kernel_release != image.kernel_release
            or response.boot_evidence.kernel_release != image.kernel_release
            or response.executor_implementation_digest
            != image.executor_implementation_digest
            or response.executor_configuration_digest
            != image.executor_configuration_digest
            or response.environment_manifest_digest
            != image.environment_manifest_digest
            or response.toolchain_manifest_digest != image.toolchain_manifest_digest
            or response.guest_agent_implementation_digest
            != image.guest_agent_implementation_digest
            or response.isolation_backend != executor_type.isolation_backend
        ):
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "VM guest facts differ from the qualified image and bootstrap"
            )
        self._consume_boot_id(response.boot_evidence.boot_id)
        if (
            response.exit_status is not VerifierVMExitStatus.SUCCEEDED
            or response.exit_code != 0
            or response.timed_out
        ):
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "failed, stale, or timed-out VM execution cannot issue raw evidence"
            )
        if any(item.executable for item in response.outputs):
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "VM guest response contains executable output data"
            )
        capability_digest = mac_hosted_linux_vm_capability_report_digest(
            host_configuration_digest=self.deployment_configuration_digest,
            image_manifest_digest=image.manifest_digest,
            bootstrap_digest=self._bootstrap.bootstrap_digest,
            capability=before,
        )
        return response, capability_digest

    def execute(
        self,
        active_verifier: ActiveVerifierV2,
        *,
        subject_digest: str,
        stage: str,
        vm_stage: VerifierVMRunStage,
        command_spec_digest: str,
        inputs: tuple[tuple[str, bytes, str], ...],
        timeout_seconds: int,
        memory_bytes: int,
    ) -> RawVerifierExecutionV2:
        # Claim before inspecting request or topology state. Every failed
        # attempt, including transport, cleanup, authority recheck, and source
        # construction failures, irreversibly burns this live capability.
        active = claim_resolver_issued_live_active_verifier(active_verifier)
        try:
            return self._execute_claimed(
                active,
                subject_digest=subject_digest,
                stage=stage,
                vm_stage=vm_stage,
                command_spec_digest=command_spec_digest,
                inputs=inputs,
                timeout_seconds=timeout_seconds,
                memory_bytes=memory_bytes,
            )
        except BaseException:
            try:
                spend_claimed_live_active_verifier(active)
            except VerifierAuthorityError:
                pass
            raise

    def _execute_claimed(
        self,
        active: ActiveVerifierV2,
        *,
        subject_digest: str,
        stage: str,
        vm_stage: VerifierVMRunStage,
        command_spec_digest: str,
        inputs: tuple[tuple[str, bytes, str], ...],
        timeout_seconds: int,
        memory_bytes: int,
    ) -> RawVerifierExecutionV2:
        _require_digest(subject_digest, "subject_digest")
        if type(stage) is not str or _SAFE_STAGE.fullmatch(stage) is None:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "stage must be a canonical exact verifier-stage token"
            )
        image, host_configuration = _require_topology(
            self._adapter,
            self._bootstrap,
        )
        if image is not self._image or host_configuration != self._host_configuration_bytes:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "Mac/VM deployment identity changed after runtime construction"
            )
        command, executable_digest = self._select_command(
            command_spec_digest,
            vm_stage,
        )
        run = self.run_configuration_for(
            command_spec_digest=command_spec_digest,
            vm_stage=vm_stage,
            timeout_seconds=timeout_seconds,
            memory_bytes=memory_bytes,
        )
        self._require_active(active, run, executable_digest)
        if type(inputs) is not tuple:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "inputs must be an exact immutable tuple"
            )
        policy = _guest_policy(self._bootstrap)
        if len(inputs) > policy.max_input_paths:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "inputs exceed the qualified guest path limit"
            )
        wire_inputs: list[LinuxVerifierVMInputFile] = []
        for index, item in enumerate(inputs):
            if type(item) is not tuple or len(item) != 3:
                raise MacHostedLinuxVerifierRuntimeV2Error(
                    f"inputs[{index}] must be (relative_path, exact_bytes, digest)"
                )
            relative_path, payload, declared_digest = item
            digest = _require_digest(declared_digest, f"inputs[{index}] digest")
            if type(payload) is not bytes or sha256_digest(payload) != digest:
                raise MacHostedLinuxVerifierRuntimeV2Error(
                    f"inputs[{index}] bytes differ from their declared digest"
                )
            try:
                wire_inputs.append(
                    LinuxVerifierVMInputFile.from_payload(relative_path, payload)
                )
            except Exception as exc:
                raise MacHostedLinuxVerifierRuntimeV2Error(
                    f"inputs[{index}] cannot enter the bounded VM envelope"
                ) from exc
        wire_tuple = tuple(sorted(wire_inputs, key=lambda item: item.relative_path))
        paths = tuple(item.relative_path for item in wire_tuple)
        if paths != tuple(sorted(set(paths))):
            raise MacHostedLinuxVerifierRuntimeV2Error("VM input paths are not unique")
        input_tree_digest = linux_verifier_vm_input_tree_digest(wire_tuple)
        nonce = self._fresh_nonce()
        request = self._image_request(
            nonce=nonce,
            subject_digest=subject_digest,
            vm_stage=vm_stage,
            command=command,
            run=run,
            input_tree_digest=input_tree_digest,
            input_blob_digests=linux_verifier_vm_input_blob_digests(wire_tuple),
        )
        envelope = LinuxVerifierVMRequestEnvelope.bind(
            self._image,
            request,
            wire_tuple,
        )
        try:
            response_bytes = self._adapter.run_envelope(envelope)
        except Exception as exc:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "exact Mac VM host adapter failed closed"
            ) from exc
        response, capability_report_digest = self._validate_response(
            envelope,
            response_bytes,
        )
        if capability_report_digest != active.deployment_review.capability_report_digest:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "fresh VM capabilities do not match the qualified deployment"
            )
        # Revalidate every locally observable identity after consuming the
        # untrusted transport response and before sealing authority evidence.
        image_after, host_after = _require_topology(self._adapter, self._bootstrap)
        if image_after is not self._image or host_after != self._host_configuration_bytes:
            raise MacHostedLinuxVerifierRuntimeV2Error(
                "Mac/VM deployment drifted across execution"
            )
        # run_envelope returns only after the fresh VM lifecycle has completed
        # and stopped. Recheck current authority now, immediately before the
        # authority-side execution source and Raw evidence are constructed.
        active = finalize_claimed_live_active_verifier(active)
        values = {
            "active_verifier": active,
            "subject_digest": subject_digest,
            "stage": stage,
            "run_configuration": run,
            "executable_digest": executable_digest,
            "runtime_implementation_digest": (
                mac_hosted_linux_verifier_runtime_v2_implementation_digest()
            ),
            "host_configuration_bytes": self._host_configuration_bytes,
            "host_configuration_digest": self.deployment_configuration_digest,
            "darwin_host_identity_digest": _darwin_host_identity_digest(
                self._host_configuration_bytes
            ),
            "image_manifest": self._image,
            "bootstrap": self._bootstrap,
            "envelope": envelope,
            "response": response,
            "capability_report_digest": capability_report_digest,
        }
        provisional = MacHostedLinuxVMExecutionV2(
            _factory_token=_MAC_VM_EXECUTION_FACTORY_TOKEN,
            snapshot_digest=sha256_digest(
                canonical_json_bytes(
                    _mac_vm_identity_from_values(values)
                )
            ),
            **values,  # type: ignore[arg-type]
        )
        source = _register_mac_vm_execution(provisional)
        return _issue_mac_hosted_linux_vm_raw_execution_v2(source)

    def _image_request(
        self,
        *,
        nonce: str,
        subject_digest: str,
        vm_stage: VerifierVMRunStage,
        command: LinuxVerifierVMCommandSpec,
        run: VerifierRunConfigurationV2,
        input_tree_digest: str,
        input_blob_digests: tuple[str, ...],
    ):
        from .verifier_vm import LinuxVerifierVMRunRequest

        return LinuxVerifierVMRunRequest.bind(
            self._image,
            nonce=nonce,
            subject_digest=subject_digest,
            stage=vm_stage,
            command_spec_digest=command.command_spec_digest,
            input_tree_digest=input_tree_digest,
            input_blob_digests=input_blob_digests,
            timeout_seconds=run.timeout_seconds,
            memory_bytes=run.memory_bytes,
            process_limit=1,
            max_stdout_bytes=run.max_stdout_bytes,
            max_stderr_bytes=run.max_stderr_bytes,
            max_output_file_bytes=run.max_output_file_bytes,
            max_aggregate_output_bytes=run.max_aggregate_output_bytes,
            max_output_files=run.max_output_entries,
        )


def _mac_vm_identity_from_values(values: Mapping[str, object]) -> dict[str, object]:
    active = values["active_verifier"]
    run = values["run_configuration"]
    image = values["image_manifest"]
    bootstrap = values["bootstrap"]
    envelope = values["envelope"]
    response = values["response"]
    if (
        type(active) is not ActiveVerifierV2
        or type(run) is not VerifierRunConfigurationV2
        or type(image) is not LinuxVerifierVMImageManifest
        or type(bootstrap) is not LinuxVerifierVMGuestBootstrap
        or type(envelope) is not LinuxVerifierVMRequestEnvelope
        or type(response) is not LinuxVerifierVMGuestResponse
    ):
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "internal Mac/VM execution values have inexact types"
        )
    host_bytes = values["host_configuration_bytes"]
    if type(host_bytes) is not bytes:
        raise MacHostedLinuxVerifierRuntimeV2Error(
            "internal Mac/VM host configuration has an inexact type"
        )
    host_configuration = json.loads(host_bytes.decode("utf-8"))
    return {
        "schema_version": 1,
        "profile": MAC_HOSTED_LINUX_VM_RAW_EXECUTION_V2_PROFILE,
        "profile_digest": active.profile.profile_digest,
        "deployment_review_digest": (
            active.deployment_review.deployment_review_digest
        ),
        "approval_digest": active.approval.approval_digest,
        "certification_scope_digest": active.approval.certification_scope_digest,
        "authority_timestamp": active.authority_timestamp,
        "subject_digest": values["subject_digest"],
        "stage": values["stage"],
        "run_configuration": run.identity_object(),
        "executable_digest": values["executable_digest"],
        "runtime_implementation_digest": values["runtime_implementation_digest"],
        "host_operating_system": "darwin",
        "host_architecture": image.host_architecture,
        "host_configuration_digest": values["host_configuration_digest"],
        "host_configuration_size_bytes": len(host_bytes),
        "darwin_host_identity_digest": values["darwin_host_identity_digest"],
        "host_adapter_implementation_digest": host_configuration[
            "adapter_implementation"
        ]["digest"],
        "vm_runner_implementation_digest": image.vm_runner_implementation_digest,
        "vm_runner_executable_digest": image.vm_runner_executable_digest,
        "vm_image_manifest_digest": image.manifest_digest,
        "vm_bootstrap_digest": bootstrap.bootstrap_digest,
        "vm_request_digest": envelope.request_digest,
        "vm_request_envelope_digest": envelope.envelope_digest,
        "vm_guest_response_digest": response.response_digest,
        "vm_boot_evidence_digest": response.boot_evidence.boot_evidence_digest,
        "vm_setup_evidence_digest": response.setup_evidence.setup_evidence_digest,
        "guest_operating_system": "linux",
        "guest_architecture": image.architecture,
        "guest_kernel_release": image.kernel_release,
        "guest_isolation_backend": response.isolation_backend,
        "guest_agent_implementation_digest": response.guest_agent_implementation_digest,
        "environment_manifest_digest": response.environment_manifest_digest,
        "toolchain_manifest_digest": response.toolchain_manifest_digest,
        "executor_implementation_digest": response.executor_implementation_digest,
        "executor_configuration_digest": response.executor_configuration_digest,
        "command_registry_digest": response.command_registry_digest,
        "command_spec_digest": response.command_spec_digest,
        "capability_report_digest": values["capability_report_digest"],
        "capability_evidence_digest": response.capability_evidence_digest,
        "input_tree_digest": envelope.input_tree_digest,
        "input_blob_digests": list(envelope.input_blob_digests),
        "output_tree_digest": response.output_tree_digest,
        "stdout_digest": response.stdout_digest,
        "stdout_size_bytes": response.stdout_size,
        "stderr_digest": response.stderr_digest,
        "stderr_size_bytes": response.stderr_size,
        "exit_status": response.exit_status.value,
        "exit_code": response.exit_code,
        "wall_time_seconds": response.wall_time_seconds,
        "peak_memory_bytes": response.peak_memory_bytes,
    }


__all__ = [
    "MAC_HOSTED_LINUX_VERIFIER_CAPABILITY_REPORT_V2_PROFILE",
    "MAC_HOSTED_LINUX_VERIFIER_ISOLATION_BACKEND",
    "MAC_HOSTED_LINUX_VERIFIER_RUNTIME_V2_PROFILE",
    "MacHostedLinuxVMExecutionV2",
    "MacHostedLinuxVerifierRuntimeV2",
    "MacHostedLinuxVerifierRuntimeV2Error",
    "mac_hosted_linux_verifier_runtime_v2_implementation_digest",
    "mac_hosted_linux_vm_operational_checker_digests",
    "mac_hosted_linux_vm_capability_report_digest",
    "mac_hosted_linux_vm_isolation_policy_digest",
    "mac_hosted_linux_vm_network_policy_digest",
    "mac_hosted_linux_vm_resource_policy_digest",
    "require_mac_hosted_linux_vm_execution_v2",
]
