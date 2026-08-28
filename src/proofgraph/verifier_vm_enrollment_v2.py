"""One-shot, authority-inert enrollment protocol for a verifier VM image.

The ordinary verifier guest cannot start until its exact deployment-specific
``VerificationEnvironmentManifestV2`` already exists.  This module provides
the deliberately narrower bootstrap used to obtain that manifest from one
provisional candidate boot.  It accepts one digest-bound challenge, constructs
the intended native executor, captures the declared critical files in the
running guest, and returns a *candidate observation*.  None of these records
qualifies, approves, activates, or authorizes the resulting image.

The candidate bootstrap is not accepted by the normal verifier agent, and the
normal final bootstrap is not accepted here.  A final image therefore has to
be rebuilt with the returned ``LinuxVerifierVMGuestBootstrap`` before it can
enter qualification.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path, PurePosixPath
import re
import socket
import stat
from typing import BinaryIO, ClassVar, Final, Mapping

from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .errors import IsolationError, SchemaError
from .executor_v2 import (
    ExecutableBindingV2,
    LocalExecutorV2,
    LocalExecutorV2Arm64,
    LocalExecutorV2Policy,
)
from .models import StrictModel
from .verification_environment_v2 import (
    VerificationEnvironmentV2Error,
    capture_verification_environment_v2,
)
from .verifier_vm import (
    MAX_VM_PROTOCOL_BOOTSTRAP_BYTES,
    _decode_bounded_canonical_json_object,
)
from .verifier_vm_protocol import (
    LinuxVerifierVMCommandRegistry,
    LinuxVerifierVMExecutableBootstrap,
    LinuxVerifierVMGuestBootstrap,
    guest_agent_implementation_digest,
    read_vm_protocol_frame,
    write_vm_protocol_frame,
)


NO_AUTHORITY: Final = "none"
LINUX_VERIFIER_VM_CANDIDATE_CRITICAL_PATH_PROFILE: Final = (
    "proofgraph.linux-verifier-vm-candidate-critical-path/2"
)
LINUX_VERIFIER_VM_CANDIDATE_BOOTSTRAP_PROFILE: Final = (
    "proofgraph.linux-verifier-vm-candidate-bootstrap/2"
)
LINUX_VERIFIER_VM_CANDIDATE_REQUEST_PROFILE: Final = (
    "proofgraph.linux-verifier-vm-candidate-request/2"
)
LINUX_VERIFIER_VM_CANDIDATE_RESPONSE_PROFILE: Final = (
    "proofgraph.linux-verifier-vm-candidate-response/2"
)

MAX_CANDIDATE_REQUEST_BYTES: Final = 64 * 1024
MAX_CANDIDATE_RESPONSE_BYTES: Final = 16 * 1024 * 1024
_READ_CHUNK_BYTES: Final = 1024 * 1024
_NONCE = re.compile(r"\A[0-9a-f]{64}\Z")
_BOOT_ID = re.compile(
    r"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z"
)
_SAFE_ROLE = re.compile(r"\A[a-z][a-z0-9]*(?:[.-][a-z0-9]+)*\Z")
_SAFE_KERNEL_RELEASE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")


class VerifierVMCandidateEnrollmentV2Error(RuntimeError):
    """A candidate enrollment input or observation failed closed."""


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _require_digest(value: object, *, field: str, draft: bool = False) -> str:
    if draft and value == "":
        return ""
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field, "must be a canonical SHA-256 digest") from exc


def _require_inert(record: StrictModel, *, profile: str) -> None:
    if getattr(record, "profile", None) != profile:
        raise SchemaValidationError(f"{type(record).__name__}.profile is invalid")
    if getattr(record, "authority_effect", None) != NO_AUTHORITY:
        raise SchemaValidationError(f"{type(record).__name__} cannot create authority")
    for name in (
        "qualification_created",
        "closure_created",
        "authoritative_status_created",
    ):
        if getattr(record, name, None) is not False:
            raise SchemaValidationError(f"{type(record).__name__}.{name} must be false")


def _safe_absolute_path(value: object, *, field: str) -> str:
    if type(value) is not str or not value or value == "/" or "\x00" in value:
        raise _schema_error(field, "must be a normalized non-root absolute path")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise _schema_error(field, "must be valid UTF-8") from exc
    path = PurePosixPath(value)
    if (
        len(encoded) > 64 * 1024
        or not path.is_absolute()
        or path.as_posix() != value
        or any(part in {"", ".", ".."} for part in path.parts[1:])
    ):
        raise _schema_error(field, "must be a normalized non-root absolute path")
    return value


def _canonical_record_bytes(record: StrictModel) -> bytes:
    record.require_valid_digest()
    return canonical_json_bytes(record.to_dict())


def _from_canonical_bytes(cls, payload: bytes, *, maximum_bytes: int):
    decoded = _decode_bounded_canonical_json_object(
        payload,
        label=cls.__name__,
        maximum_bytes=maximum_bytes,
        maximum_items=100_000,
    )
    result = cls.from_dict(decoded)
    if type(result) is not cls:
        raise AssertionError("strict parser returned an inexact enrollment record")
    return result


def _local_executor_interface_digest() -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.local-executor-interface/2",
                "interface_version": LocalExecutorV2.interface_version,
                "request_type": "proofgraph.interfaces.ExecutionRequest",
                "result_type": "proofgraph.interfaces.ExecutionResult",
            }
        )
    )


def candidate_observer_implementation_digest() -> str:
    """Identify every Python source file used by candidate observation."""

    module_root = Path(__file__).resolve().parent
    repository_root = module_root.parents[1]
    guest_entry = repository_root / "tools" / "proofgraph_verifier_vm_guest.py"
    source_paths = (
        module_root / "verifier_vm_enrollment_v2.py",
        module_root / "verifier_vm_protocol.py",
        module_root / "verifier_vm.py",
        module_root / "executor_v2.py",
        module_root / "_executor_v2_worker.py",
        module_root / "canonical.py",
        module_root / "errors.py",
        module_root / "models.py",
        module_root / "interfaces.py",
        module_root / "verification_environment_v2.py",
        guest_entry,
    )
    identities = {
        path.relative_to(repository_root).as_posix(): sha256_digest(path.read_bytes())
        for path in source_paths
    }
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.linux-verifier-vm-candidate-observer-implementation/2",
                "source_digests": identities,
            }
        )
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMCandidateCriticalPathV2(StrictModel):
    """One role/path the candidate guest must capture from its mounted root."""

    schema_version: int = SCHEMA_VERSION
    role: str
    absolute_path: str
    profile: str = LINUX_VERIFIER_VM_CANDIDATE_CRITICAL_PATH_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        if type(self.role) is not str or _SAFE_ROLE.fullmatch(self.role) is None:
            raise _schema_error("candidate critical role", "is invalid")
        _safe_absolute_path(self.absolute_path, field="candidate critical path")
        _require_inert(
            self,
            profile=LINUX_VERIFIER_VM_CANDIDATE_CRITICAL_PATH_PROFILE,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMCandidateBootstrapV2(StrictModel):
    """Candidate-only desired configuration, with no fabricated environment."""

    IDENTITY_FIELD: ClassVar[str] = "bootstrap_digest"

    schema_version: int = SCHEMA_VERSION
    bootstrap_digest: str = ""
    nonce: str
    architecture: str
    expected_kernel_release: str
    command_registry: LinuxVerifierVMCommandRegistry
    executable_bindings: tuple[LinuxVerifierVMExecutableBootstrap, ...]
    system_read_paths: tuple[str, ...]
    execution_roots: tuple[str, ...]
    scratch_root: str
    executor_policy: Mapping[str, int]
    critical_paths: tuple[LinuxVerifierVMCandidateCriticalPathV2, ...]
    guest_port: int
    expected_executor_interface_digest: str
    expected_executor_implementation_digest: str
    expected_isolation_backend: str
    final_guest_agent_implementation_digest: str
    observer_implementation_digest: str
    candidate_only: bool = True
    final_environment_present: bool = False
    production_authority_created: bool = False
    profile: str = LINUX_VERIFIER_VM_CANDIDATE_BOOTSTRAP_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.bootstrap_digest, field="candidate bootstrap digest", draft=True)
        if type(self.nonce) is not str or _NONCE.fullmatch(self.nonce) is None:
            raise _schema_error("candidate nonce", "must be 32 lowercase hexadecimal bytes")
        if self.nonce == "0" * 64:
            raise _schema_error("candidate nonce", "must not be all-zero")
        if self.architecture not in {"aarch64", "x86_64"}:
            raise _schema_error("candidate architecture", "is unsupported")
        if (
            type(self.expected_kernel_release) is not str
            or _SAFE_KERNEL_RELEASE.fullmatch(self.expected_kernel_release) is None
        ):
            raise _schema_error("candidate kernel release", "is invalid")
        if type(self.command_registry) is not LinuxVerifierVMCommandRegistry:
            raise _schema_error("candidate command registry", "has an inexact type")
        self.command_registry.require_valid_digest()
        if not self.executable_bindings or any(
            type(item) is not LinuxVerifierVMExecutableBootstrap
            for item in self.executable_bindings
        ):
            raise _schema_error("candidate bindings", "must be a nonempty exact tuple")
        aliases = tuple(item.alias for item in self.executable_bindings)
        if aliases != tuple(sorted(set(aliases))):
            raise _schema_error("candidate bindings", "must be alias-sorted and unique")
        command_aliases = {item.command[0] for item in self.command_registry.commands}
        if command_aliases - set(aliases):
            raise _schema_error("candidate registry", "selects an unbound alias")
        for name, values, nonempty in (
            ("system_read_paths", self.system_read_paths, False),
            ("execution_roots", self.execution_roots, True),
        ):
            if (
                type(values) is not tuple
                or (nonempty and not values)
                or values != tuple(sorted(set(values)))
            ):
                raise _schema_error(name, "must be sorted and unique")
            for value in values:
                _safe_absolute_path(value, field=f"candidate {name}")
        _safe_absolute_path(self.scratch_root, field="candidate scratch root")
        if self.scratch_root not in self.execution_roots:
            raise _schema_error("candidate scratch root", "must be an execution root")
        policy_names = set(LocalExecutorV2Policy.__dataclass_fields__)
        if set(self.executor_policy) != policy_names or any(
            type(value) is not int or value <= 0
            for value in self.executor_policy.values()
        ):
            raise _schema_error("candidate executor policy", "has an inexact field set")
        try:
            LocalExecutorV2Policy(**dict(self.executor_policy))
        except SchemaError as exc:
            raise _schema_error("candidate executor policy", "is inconsistent") from exc
        if not self.critical_paths or any(
            type(item) is not LinuxVerifierVMCandidateCriticalPathV2
            for item in self.critical_paths
        ):
            raise _schema_error("candidate critical paths", "must be a nonempty exact tuple")
        ordered = tuple(
            sorted(self.critical_paths, key=lambda item: (item.role, item.absolute_path))
        )
        if self.critical_paths != ordered:
            raise _schema_error("candidate critical paths", "must be canonically sorted")
        roles = tuple(item.role for item in self.critical_paths)
        paths = tuple(item.absolute_path for item in self.critical_paths)
        if len(set(roles)) != len(roles) or len(set(paths)) != len(paths):
            raise _schema_error("candidate critical paths", "contain a duplicate role/path")
        if type(self.guest_port) is not int or not 1024 <= self.guest_port <= (1 << 32) - 1:
            raise _schema_error("candidate guest port", "is outside its range")
        for name in (
            "expected_executor_interface_digest",
            "expected_executor_implementation_digest",
            "final_guest_agent_implementation_digest",
            "observer_implementation_digest",
        ):
            _require_digest(getattr(self, name), field=f"candidate {name}")
        expected_backend = (
            LocalExecutorV2.isolation_backend
            if self.architecture == "x86_64"
            else LocalExecutorV2Arm64.isolation_backend
        )
        if self.expected_isolation_backend != expected_backend:
            raise _schema_error("candidate isolation backend", "differs from architecture")
        if (
            self.candidate_only is not True
            or self.final_environment_present is not False
            or self.production_authority_created is not False
        ):
            raise _schema_error("candidate bootstrap phase", "must remain provisional")
        _require_inert(self, profile=LINUX_VERIFIER_VM_CANDIDATE_BOOTSTRAP_PROFILE)

    def to_bytes(self) -> bytes:
        payload = _canonical_record_bytes(self)
        if len(payload) > MAX_VM_PROTOCOL_BOOTSTRAP_BYTES:
            raise SchemaValidationError("candidate bootstrap exceeds its byte cap")
        return payload

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LinuxVerifierVMCandidateBootstrapV2":
        return _from_canonical_bytes(
            cls,
            payload,
            maximum_bytes=MAX_VM_PROTOCOL_BOOTSTRAP_BYTES,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMCandidateRequestV2(StrictModel):
    """Exact host challenge sent to one provisional candidate boot."""

    IDENTITY_FIELD: ClassVar[str] = "request_digest"

    schema_version: int = SCHEMA_VERSION
    request_digest: str = ""
    enrollment_digest: str
    candidate_bootstrap_digest: str
    nonce: str
    kernel_image_digest: str
    candidate_initial_ramdisk_digest: str
    candidate_root_filesystem_digest: str
    profile: str = LINUX_VERIFIER_VM_CANDIDATE_REQUEST_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        for name in (
            "request_digest",
            "enrollment_digest",
            "candidate_bootstrap_digest",
            "kernel_image_digest",
            "candidate_initial_ramdisk_digest",
            "candidate_root_filesystem_digest",
        ):
            _require_digest(
                getattr(self, name),
                field=f"candidate request {name}",
                draft=name == "request_digest",
            )
        if type(self.nonce) is not str or _NONCE.fullmatch(self.nonce) is None:
            raise _schema_error("candidate request nonce", "is invalid")
        if self.nonce == "0" * 64:
            raise _schema_error("candidate request nonce", "must not be all-zero")
        _require_inert(self, profile=LINUX_VERIFIER_VM_CANDIDATE_REQUEST_PROFILE)

    def to_bytes(self) -> bytes:
        payload = _canonical_record_bytes(self)
        if len(payload) > MAX_CANDIDATE_REQUEST_BYTES:
            raise SchemaValidationError("candidate request exceeds its byte cap")
        return payload

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LinuxVerifierVMCandidateRequestV2":
        return _from_canonical_bytes(
            cls,
            payload,
            maximum_bytes=MAX_CANDIDATE_REQUEST_BYTES,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMCandidateResponseV2(StrictModel):
    """Guest-produced live observation; evidence only, never attestation."""

    IDENTITY_FIELD: ClassVar[str] = "response_digest"

    schema_version: int = SCHEMA_VERSION
    response_digest: str = ""
    request_digest: str
    enrollment_digest: str
    candidate_bootstrap_digest: str
    nonce: str
    boot_id: str
    architecture: str
    kernel_release: str
    observer_implementation_digest: str
    final_bootstrap: LinuxVerifierVMGuestBootstrap
    live_observation_completed: bool = True
    candidate_only: bool = True
    final_artifact_verified: bool = False
    profile: str = LINUX_VERIFIER_VM_CANDIDATE_RESPONSE_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        for name in (
            "response_digest",
            "request_digest",
            "enrollment_digest",
            "candidate_bootstrap_digest",
            "observer_implementation_digest",
        ):
            _require_digest(
                getattr(self, name),
                field=f"candidate response {name}",
                draft=name == "response_digest",
            )
        if type(self.nonce) is not str or _NONCE.fullmatch(self.nonce) is None:
            raise _schema_error("candidate response nonce", "is invalid")
        if type(self.boot_id) is not str or _BOOT_ID.fullmatch(self.boot_id) is None:
            raise _schema_error("candidate response boot id", "is invalid")
        if self.architecture not in {"aarch64", "x86_64"}:
            raise _schema_error("candidate response architecture", "is unsupported")
        if (
            type(self.kernel_release) is not str
            or _SAFE_KERNEL_RELEASE.fullmatch(self.kernel_release) is None
        ):
            raise _schema_error("candidate response kernel release", "is invalid")
        if type(self.final_bootstrap) is not LinuxVerifierVMGuestBootstrap:
            raise _schema_error("candidate final bootstrap", "has an inexact type")
        self.final_bootstrap.require_valid_digest()
        if self.final_bootstrap.architecture != self.architecture:
            raise _schema_error("candidate final bootstrap", "has the wrong architecture")
        if (
            self.live_observation_completed is not True
            or self.candidate_only is not True
            or self.final_artifact_verified is not False
        ):
            raise _schema_error("candidate response phase", "cannot claim final status")
        _require_inert(self, profile=LINUX_VERIFIER_VM_CANDIDATE_RESPONSE_PROFILE)

    def require_for(
        self,
        request: LinuxVerifierVMCandidateRequestV2,
        bootstrap: LinuxVerifierVMCandidateBootstrapV2,
    ) -> None:
        self.require_valid_digest()
        request.require_valid_digest()
        bootstrap.require_valid_digest()
        expected = (
            request.request_digest,
            request.enrollment_digest,
            bootstrap.bootstrap_digest,
            bootstrap.nonce,
            bootstrap.architecture,
            bootstrap.expected_kernel_release,
            bootstrap.observer_implementation_digest,
            bootstrap.guest_port,
            bootstrap.command_registry.command_registry_digest,
            bootstrap.final_guest_agent_implementation_digest,
        )
        observed = (
            self.request_digest,
            self.enrollment_digest,
            self.candidate_bootstrap_digest,
            self.nonce,
            self.architecture,
            self.kernel_release,
            self.observer_implementation_digest,
            self.final_bootstrap.guest_port,
            self.final_bootstrap.command_registry.command_registry_digest,
            self.final_bootstrap.environment_manifest.coordinator_runtime_implementation_digest,
        )
        if observed != expected:
            raise VerifierVMCandidateEnrollmentV2Error(
                "candidate response differs from its request/bootstrap"
            )
        if request.candidate_bootstrap_digest != bootstrap.bootstrap_digest:
            raise VerifierVMCandidateEnrollmentV2Error(
                "candidate request names a different bootstrap"
            )
        if self.final_bootstrap.bootstrap_digest == bootstrap.bootstrap_digest:
            raise VerifierVMCandidateEnrollmentV2Error(
                "candidate response reused the provisional bootstrap"
            )

    def to_bytes(self) -> bytes:
        payload = _canonical_record_bytes(self)
        if len(payload) > MAX_CANDIDATE_RESPONSE_BYTES:
            raise SchemaValidationError("candidate response exceeds its byte cap")
        return payload

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LinuxVerifierVMCandidateResponseV2":
        return _from_canonical_bytes(
            cls,
            payload,
            maximum_bytes=MAX_CANDIDATE_RESPONSE_BYTES,
        )


def candidate_request_for_enrollment_v2(
    *,
    enrollment_digest: str,
    bootstrap: LinuxVerifierVMCandidateBootstrapV2,
    kernel_image_digest: str,
    candidate_initial_ramdisk_digest: str,
    candidate_root_filesystem_digest: str,
) -> LinuxVerifierVMCandidateRequestV2:
    """Construct the sole challenge accepted by the candidate bootstrap."""

    if type(bootstrap) is not LinuxVerifierVMCandidateBootstrapV2:
        raise VerifierVMCandidateEnrollmentV2Error(
            "candidate request requires an exact bootstrap"
        )
    bootstrap.require_valid_digest()
    return LinuxVerifierVMCandidateRequestV2(
        enrollment_digest=enrollment_digest,
        candidate_bootstrap_digest=bootstrap.bootstrap_digest,
        nonce=bootstrap.nonce,
        kernel_image_digest=kernel_image_digest,
        candidate_initial_ramdisk_digest=candidate_initial_ramdisk_digest,
        candidate_root_filesystem_digest=candidate_root_filesystem_digest,
    ).with_digest()


def _read_boot_id() -> str:
    path = Path("/proc/sys/kernel/random/boot_id")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise VerifierVMCandidateEnrollmentV2Error(
            "candidate guest cannot read its boot ID safely"
        ) from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise VerifierVMCandidateEnrollmentV2Error(
                "candidate boot ID source is not regular"
            )
        payload = os.read(descriptor, 65)
        if len(payload) > 64 or os.read(descriptor, 1):
            raise VerifierVMCandidateEnrollmentV2Error(
                "candidate boot ID exceeds its byte cap"
            )
    finally:
        os.close(descriptor)
    try:
        value = payload.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise VerifierVMCandidateEnrollmentV2Error(
            "candidate boot ID is not ASCII"
        ) from exc
    if _BOOT_ID.fullmatch(value) is None:
        raise VerifierVMCandidateEnrollmentV2Error(
            "candidate boot ID is not canonical"
        )
    return value


def _build_candidate_executor(
    bootstrap: LinuxVerifierVMCandidateBootstrapV2,
) -> LocalExecutorV2 | LocalExecutorV2Arm64:
    executor_type = (
        LocalExecutorV2
        if bootstrap.architecture == "x86_64"
        else LocalExecutorV2Arm64
    )
    if _local_executor_interface_digest() != bootstrap.expected_executor_interface_digest:
        raise VerifierVMCandidateEnrollmentV2Error(
            "candidate executor interface implementation drifted"
        )
    if executor_type.implementation_digest() != bootstrap.expected_executor_implementation_digest:
        raise VerifierVMCandidateEnrollmentV2Error(
            "candidate executor implementation drifted"
        )
    if executor_type.isolation_backend != bootstrap.expected_isolation_backend:
        raise VerifierVMCandidateEnrollmentV2Error(
            "candidate executor isolation backend drifted"
        )
    bindings = {
        item.alias: ExecutableBindingV2(
            path=Path(item.path),
            digest=item.digest,
            runtime_read_paths=tuple(Path(path) for path in item.runtime_read_paths),
            runtime_execute_paths=tuple(Path(path) for path in item.runtime_execute_paths),
        )
        for item in bootstrap.executable_bindings
    }
    try:
        executor = executor_type(
            executable_bindings=bindings,
            system_read_paths=tuple(Path(path) for path in bootstrap.system_read_paths),
            execution_roots=tuple(Path(path) for path in bootstrap.execution_roots),
            policy=LocalExecutorV2Policy(**dict(bootstrap.executor_policy)),
        )
    except (IsolationError, SchemaError, OSError, ValueError) as exc:
        raise VerifierVMCandidateEnrollmentV2Error(
            "candidate executor configuration is not enforceable"
        ) from exc
    required_paths: set[str] = set()
    for command in bootstrap.command_registry.commands:
        try:
            inventory = executor.critical_file_inventory(command.command[0])
        except (IsolationError, SchemaError, ValueError) as exc:
            raise VerifierVMCandidateEnrollmentV2Error(
                "candidate command has no exact executor closure"
            ) from exc
        required_paths.update(item.path.as_posix() for item in inventory)
    declared_paths = {item.absolute_path for item in bootstrap.critical_paths}
    if not required_paths.issubset(declared_paths):
        raise VerifierVMCandidateEnrollmentV2Error(
            "candidate critical path inventory omits executor-readable bytes"
        )
    return executor


def observe_candidate_guest_v2(
    bootstrap: LinuxVerifierVMCandidateBootstrapV2,
    request: LinuxVerifierVMCandidateRequestV2,
    *,
    boot_id: str | None = None,
) -> LinuxVerifierVMCandidateResponseV2:
    """Perform the live guest observation and construct the final bootstrap."""

    if type(bootstrap) is not LinuxVerifierVMCandidateBootstrapV2:
        raise VerifierVMCandidateEnrollmentV2Error(
            "candidate observation requires an exact bootstrap"
        )
    if type(request) is not LinuxVerifierVMCandidateRequestV2:
        raise VerifierVMCandidateEnrollmentV2Error(
            "candidate observation requires an exact request"
        )
    bootstrap.require_valid_digest()
    request.require_valid_digest()
    if (
        request.candidate_bootstrap_digest != bootstrap.bootstrap_digest
        or request.nonce != bootstrap.nonce
    ):
        raise VerifierVMCandidateEnrollmentV2Error(
            "candidate request is not bound to this bootstrap"
        )
    try:
        identity = os.uname()
    except OSError as exc:
        raise VerifierVMCandidateEnrollmentV2Error(
            "candidate Linux identity is unavailable"
        ) from exc
    if (
        identity.sysname != "Linux"
        or identity.machine != bootstrap.architecture
        or identity.release != bootstrap.expected_kernel_release
    ):
        raise VerifierVMCandidateEnrollmentV2Error(
            "candidate native Linux identity differs from its bootstrap"
        )
    observed_implementation = candidate_observer_implementation_digest()
    if observed_implementation != bootstrap.observer_implementation_digest:
        raise VerifierVMCandidateEnrollmentV2Error(
            "candidate observer implementation drifted"
        )
    final_agent_digest = guest_agent_implementation_digest()
    if final_agent_digest != bootstrap.final_guest_agent_implementation_digest:
        raise VerifierVMCandidateEnrollmentV2Error(
            "candidate final guest implementation drifted"
        )
    executor = _build_candidate_executor(bootstrap)
    try:
        environment = capture_verification_environment_v2(
            critical_files=tuple(
                (item.role, Path(item.absolute_path))
                for item in bootstrap.critical_paths
            ),
            isolation_backend=bootstrap.expected_isolation_backend,
            executor_interface_digest=bootstrap.expected_executor_interface_digest,
            executor_implementation_digest=(
                bootstrap.expected_executor_implementation_digest
            ),
            executor_configuration_digest=executor.configuration_digest,
            coordinator_runtime_implementation_digest=final_agent_digest,
        )
    except VerificationEnvironmentV2Error as exc:
        raise VerifierVMCandidateEnrollmentV2Error(
            "candidate critical environment could not be captured"
        ) from exc
    final_bootstrap = LinuxVerifierVMGuestBootstrap(
        architecture=bootstrap.architecture,
        command_registry=bootstrap.command_registry,
        environment_manifest=environment,
        expected_executor_configuration_digest=executor.configuration_digest,
        executable_bindings=bootstrap.executable_bindings,
        system_read_paths=bootstrap.system_read_paths,
        execution_roots=bootstrap.execution_roots,
        scratch_root=bootstrap.scratch_root,
        executor_policy=bootstrap.executor_policy,
        guest_port=bootstrap.guest_port,
    ).with_digest()
    selected_boot_id = _read_boot_id() if boot_id is None else boot_id
    response = LinuxVerifierVMCandidateResponseV2(
        request_digest=request.request_digest,
        enrollment_digest=request.enrollment_digest,
        candidate_bootstrap_digest=bootstrap.bootstrap_digest,
        nonce=bootstrap.nonce,
        boot_id=selected_boot_id,
        architecture=bootstrap.architecture,
        kernel_release=bootstrap.expected_kernel_release,
        observer_implementation_digest=observed_implementation,
        final_bootstrap=final_bootstrap,
    ).with_digest()
    response.require_for(request, bootstrap)
    return response


def serve_one_candidate_stream_v2(
    bootstrap: LinuxVerifierVMCandidateBootstrapV2,
    reader: BinaryIO,
    writer: BinaryIO,
) -> None:
    """Accept exactly one enrollment challenge on an already-open stream."""

    request_bytes = read_vm_protocol_frame(
        reader,
        maximum_bytes=MAX_CANDIDATE_REQUEST_BYTES,
    )
    request = LinuxVerifierVMCandidateRequestV2.from_bytes(request_bytes)
    response = observe_candidate_guest_v2(bootstrap, request)
    write_vm_protocol_frame(
        writer,
        response.to_bytes(),
        maximum_bytes=MAX_CANDIDATE_RESPONSE_BYTES,
    )


def serve_one_candidate_vsock_v2(
    bootstrap: LinuxVerifierVMCandidateBootstrapV2,
) -> None:
    """Serve one candidate observation over the existing virtio-socket path."""

    if type(bootstrap) is not LinuxVerifierVMCandidateBootstrapV2:
        raise VerifierVMCandidateEnrollmentV2Error(
            "candidate server requires an exact bootstrap"
        )
    listener = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    try:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((socket.VMADDR_CID_ANY, bootstrap.guest_port))
        listener.listen(1)
        connection, _address = listener.accept()
        try:
            with connection.makefile("rb", buffering=0) as reader, connection.makefile(
                "wb", buffering=0
            ) as writer:
                serve_one_candidate_stream_v2(bootstrap, reader, writer)
        finally:
            connection.close()
    finally:
        listener.close()


__all__ = [
    "LINUX_VERIFIER_VM_CANDIDATE_BOOTSTRAP_PROFILE",
    "LINUX_VERIFIER_VM_CANDIDATE_REQUEST_PROFILE",
    "LINUX_VERIFIER_VM_CANDIDATE_RESPONSE_PROFILE",
    "LinuxVerifierVMCandidateBootstrapV2",
    "LinuxVerifierVMCandidateCriticalPathV2",
    "LinuxVerifierVMCandidateRequestV2",
    "LinuxVerifierVMCandidateResponseV2",
    "MAX_CANDIDATE_REQUEST_BYTES",
    "MAX_CANDIDATE_RESPONSE_BYTES",
    "VerifierVMCandidateEnrollmentV2Error",
    "candidate_observer_implementation_digest",
    "candidate_request_for_enrollment_v2",
    "observe_candidate_guest_v2",
    "serve_one_candidate_stream_v2",
    "serve_one_candidate_vsock_v2",
]
