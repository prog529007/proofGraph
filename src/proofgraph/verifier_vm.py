"""Canonical, authority-inert contracts for a Mac-hosted Linux verifier VM.

The records in this module identify immutable VM inputs and bind one live run
to retained execution bytes.  They deliberately do not launch a VM, attest a
physical Mac, qualify an environment, approve a verifier, activate a policy,
or change claim status.  Those decisions require separate evidence and
authority records.

This first profile is intentionally narrow: Apple Virtualization.framework,
native Linux ``aarch64`` or ``x86_64``, a read-only root filesystem, disposable
scratch storage, no network or directory-sharing device, no Rosetta, and no
snapshot resume.  Inputs cross the boundary by a bounded virtio-socket
protocol and select a digest-bound command specification rather than supplying
an arbitrary executable or argument vector.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import json
import math
from pathlib import PurePosixPath
import re
from typing import ClassVar, Final, TypeVar

from .canonical import (
    CanonicalizationError,
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .models import StrictModel


LINUX_VERIFIER_VM_IMAGE_PROFILE = "proofgraph.linux-verifier-vm-image/2"
LINUX_VERIFIER_VM_RUN_REQUEST_PROFILE = (
    "proofgraph.linux-verifier-vm-run-request/2"
)
LINUX_VERIFIER_VM_RUN_RECEIPT_PROFILE = (
    "proofgraph.linux-verifier-vm-run-receipt/1"
)

NO_AUTHORITY = "none"
APPLE_VIRTUALIZATION_BACKEND = "apple-virtualization-framework/1"
VIRTIO_SOCKET_TRANSPORT = "virtio-socket/1"
LINUX_VERIFIER_VM_KERNEL_COMMAND_LINE = "console=hvc0 panic=-1 ro rdinit=/init"

_SUPPORTED_DARWIN_ARCHITECTURES = frozenset({"arm64", "x86_64"})
_SUPPORTED_LINUX_ARCHITECTURES = frozenset({"aarch64", "x86_64"})
_NATIVE_ARCHITECTURE_PAIRS = frozenset(
    {("arm64", "aarch64"), ("x86_64", "x86_64")}
)
_LINUX_LABEL = re.compile(r"\A[a-z0-9][a-z0-9._+:/-]{0,127}\Z")
_NONCE = re.compile(r"\A[0-9a-f]{64}\Z")
_MAX_LABEL_BYTES = 128
_MAX_INPUT_DIGESTS = 100_000
_MAX_OUTPUT_IDENTITIES = 100_000
_MAX_RELATIVE_PATH_BYTES = 4096
_MAX_TOTAL_PATH_BYTES = 64 * 1024 * 1024
_MAX_BYTE_COUNT = (1 << 63) - 1
_MAX_VIRTUAL_CPUS = 256
_MIN_VM_MEMORY_BYTES = 256 * 1024 * 1024
_MAX_VM_MEMORY_BYTES = 1024 * 1024 * 1024 * 1024
_MIN_SCRATCH_BYTES = 64 * 1024 * 1024
_MAX_SCRATCH_BYTES = 1024 * 1024 * 1024 * 1024
_MAX_TIMEOUT_SECONDS = 24 * 60 * 60
_MAX_PROCESS_LIMIT = 65_536
_MAX_BOOT_EVIDENCE_BYTES = 16 * 1024 * 1024

# All VM JSON crosses either an untrusted guest boundary or an operator-facing
# artifact boundary.  A byte ceiling alone does not prevent a deeply nested
# document, an enormous integer token, or a duplicate-key object from making
# the trusted coordinator do disproportionate work before canonicality is
# checked.  These are deliberately wire-format-neutral parser ceilings: every
# currently valid VM record is far shallower, and even the 200,000-entry image
# build inventory remains below the item ceiling.
_MAX_VM_JSON_DEPTH: Final = 64
_MAX_VM_JSON_ITEMS: Final = 2_000_000
_MIN_VM_JSON_INTEGER: Final = -(1 << 63)
_MAX_VM_JSON_INTEGER: Final = (1 << 63) - 1
_MAX_VM_JSON_UNSIGNED_INTEGER: Final = (1 << 64) - 1
_MAX_VM_JSON_FLOAT_TOKEN_BYTES: Final = 64
_MAX_VM_JSON_FLOAT_MAGNITUDE: Final = 1_000_000_000_000.0

# Exact shared host/guest wire ceilings.  They live with the run request so
# the digest-only launch contract, byte-carrying protocol, Python host adapter,
# and Swift runner cannot silently assign different meanings to one request.
MAX_VM_PROTOCOL_REQUEST_BYTES = 256 * 1024 * 1024
MAX_VM_PROTOCOL_RESPONSE_BYTES = 416 * 1024 * 1024
MAX_VM_PROTOCOL_INPUT_BYTES = 128 * 1024 * 1024
MAX_VM_PROTOCOL_INPUT_FILES = 4096
MAX_VM_PROTOCOL_INPUT_FILE_BYTES = 64 * 1024 * 1024
MAX_VM_PROTOCOL_OUTPUT_BYTES = 256 * 1024 * 1024
MAX_VM_PROTOCOL_OUTPUT_FILES = 4096
MAX_VM_PROTOCOL_OUTPUT_FILE_BYTES = 64 * 1024 * 1024
MAX_VM_PROTOCOL_STDOUT_BYTES = 4 * 1024 * 1024
MAX_VM_PROTOCOL_STDERR_BYTES = 4 * 1024 * 1024
MAX_VM_PROTOCOL_PATH_BYTES = 4096
MAX_VM_PROTOCOL_PATH_TOTAL_BYTES = 16 * 1024 * 1024
MAX_VM_PROTOCOL_COMMAND_PARTS = 256
MAX_VM_PROTOCOL_COMMAND_BYTES = 1024 * 1024
MAX_VM_PROTOCOL_BOOTSTRAP_BYTES = 4 * 1024 * 1024
# The target timeout is enforced inside the guest and must not be consumed by
# cold boot/connect or bounded response transport. These fixed, non-caller-
# controlled host phase budgets are carried in the launch/candidate identities
# and checked again by the Swift runner. Cleanup has its own final phase.
MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS = 30
MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS = 30
MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS = 12
_MAX_EXECUTION_EVIDENCE_BYTES = MAX_VM_PROTOCOL_RESPONSE_BYTES

# The guest coordinator holds canonical and decoded representations while the
# target subprocess is still accounted independently by ``memory_bytes``.
# Reserve two request envelopes, decoded inputs, two response envelopes,
# decoded retained outputs/streams, and a fixed Python/agent working set.  The
# contract is intentionally conservative until the protocol is streaming.
VM_PROTOCOL_GUEST_AGENT_BASE_MEMORY_BYTES = 256 * 1024 * 1024
MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES = (
    VM_PROTOCOL_GUEST_AGENT_BASE_MEMORY_BYTES
    + 2 * MAX_VM_PROTOCOL_REQUEST_BYTES
    + MAX_VM_PROTOCOL_INPUT_BYTES
    + 2 * MAX_VM_PROTOCOL_RESPONSE_BYTES
    + MAX_VM_PROTOCOL_OUTPUT_BYTES
    + MAX_VM_PROTOCOL_STDOUT_BYTES
    + MAX_VM_PROTOCOL_STDERR_BYTES
)

# A response carries three independently base64-encoded byte families plus
# canonical JSON paths and retained-file metadata.  The fixed reserve covers
# the boot, capability, setup, and response identity records.  Keeping this
# calculation explicit prevents a decoded-output ceiling from accidentally
# becoming an impossible encoded-wire promise.
_VM_PROTOCOL_RESPONSE_FIXED_RESERVE_BYTES = 16 * 1024 * 1024
_VM_PROTOCOL_RESPONSE_FILE_METADATA_BYTES = 1024


def maximum_vm_protocol_response_bytes(
    *,
    max_stdout_bytes: int,
    max_stderr_bytes: int,
    max_aggregate_output_bytes: int,
    max_output_files: int,
) -> int:
    """Return a conservative canonical response bound for exact run limits."""

    for name, value, maximum in (
        ("max_stdout_bytes", max_stdout_bytes, MAX_VM_PROTOCOL_STDOUT_BYTES),
        ("max_stderr_bytes", max_stderr_bytes, MAX_VM_PROTOCOL_STDERR_BYTES),
        (
            "max_aggregate_output_bytes",
            max_aggregate_output_bytes,
            MAX_VM_PROTOCOL_OUTPUT_BYTES,
        ),
        ("max_output_files", max_output_files, MAX_VM_PROTOCOL_OUTPUT_FILES),
    ):
        _require_positive_int(value, name, maximum=maximum)

    def encoded_size(decoded_size: int) -> int:
        return 4 * ((decoded_size + 2) // 3)

    path_bytes = min(
        MAX_VM_PROTOCOL_PATH_TOTAL_BYTES,
        max_output_files * MAX_VM_PROTOCOL_PATH_BYTES,
    )
    return (
        encoded_size(max_stdout_bytes)
        + encoded_size(max_stderr_bytes)
        + encoded_size(max_aggregate_output_bytes)
        + 2 * path_bytes  # worst-case JSON escaping for accepted path bytes
        + max_output_files * _VM_PROTOCOL_RESPONSE_FILE_METADATA_BYTES
        + _VM_PROTOCOL_RESPONSE_FIXED_RESERVE_BYTES
    )


_T = TypeVar("_T", bound=StrictModel)


class VerifierVMRunStage(str, Enum):
    """Closed purposes accepted by the first verifier-VM wire profile."""

    VALIDATION = "validation"
    AUDIT = "audit"
    REPRODUCTION = "reproduction"
    QUALIFICATION_PROBE = "qualification_probe"


class VerifierVMExitStatus(str, Enum):
    """Raw process outcomes; none of these values grants authority itself."""

    SUCCEEDED = "succeeded"
    FAILED = "failed"
    SIGNALED = "signaled"
    TIMED_OUT = "timed_out"
    RESOURCE_LIMIT = "resource_limit"
    SANDBOX_FAILURE = "sandbox_failure"
    INVALID_OUTPUT = "invalid_output"


def _schema_error(label: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{label} {message}")


def _require_digest(value: object, label: str, *, draft: bool = False) -> None:
    if draft and value == "":
        return
    try:
        validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(label, "must be a canonical SHA-256 digest") from exc


def _require_label(value: object, label: str) -> None:
    if (
        type(value) is not str
        or _LINUX_LABEL.fullmatch(value) is None
        or len(value.encode("ascii")) > _MAX_LABEL_BYTES
    ):
        raise _schema_error(label, "must be a bounded lowercase platform label")


def _require_positive_int(
    value: object,
    label: str,
    *,
    minimum: int = 1,
    maximum: int = _MAX_BYTE_COUNT,
) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise _schema_error(label, f"must be an integer in [{minimum}, {maximum}]")
    return value


if maximum_vm_protocol_response_bytes(
    max_stdout_bytes=MAX_VM_PROTOCOL_STDOUT_BYTES,
    max_stderr_bytes=MAX_VM_PROTOCOL_STDERR_BYTES,
    max_aggregate_output_bytes=MAX_VM_PROTOCOL_OUTPUT_BYTES,
    max_output_files=MAX_VM_PROTOCOL_OUTPUT_FILES,
) > MAX_VM_PROTOCOL_RESPONSE_BYTES:
    raise AssertionError("verifier VM response envelope does not cover its decoded caps")


def _require_inert(record: StrictModel, expected_profile: str) -> None:
    if getattr(record, "profile", None) != expected_profile:
        raise SchemaValidationError(
            f"{type(record).__name__}.profile is not the exact wire profile"
        )
    if getattr(record, "authority_effect", None) != NO_AUTHORITY:
        raise SchemaValidationError(
            f"{type(record).__name__} cannot create authority"
        )
    for name in ("qualification_created", "closure_created", "authoritative_status_created"):
        value = getattr(record, name, None)
        if type(value) is not bool or value:
            raise SchemaValidationError(
                f"{type(record).__name__}.{name} must remain false"
            )


def _canonical_bytes(record: StrictModel) -> bytes:
    record.require_valid_digest()
    return canonical_json_bytes(record.to_dict())


def _decode_bounded_canonical_json_object(
    payload: bytes,
    *,
    label: str,
    maximum_bytes: int,
    maximum_items: int = _MAX_VM_JSON_ITEMS,
    allow_finite_floats: bool = False,
    allow_unsigned_integers: bool = False,
) -> dict[str, object]:
    """Decode one exact canonical object under pre- and post-decode bounds.

    This private primitive is shared by the base VM records, byte-carrying
    protocol, enrollment records, image-build records, and host adapter.  The
    raw scan bounds nesting and structural work before ``json.loads``.  The
    decoder rejects duplicate keys, over-wide integers, non-finite constants,
    and (except for the guest response's wall-time field) float tokens.  A
    final traversal and canonical re-encoding make the accepted bytes exact.
    Host configurations can opt into unsigned 64-bit filesystem identities.
    """

    if type(payload) is not bytes:
        raise TypeError(f"{label} payload must be exact bytes")
    if (
        type(maximum_bytes) is not int
        or maximum_bytes <= 0
        or not payload
        or len(payload) > maximum_bytes
    ):
        raise SchemaValidationError(f"{label} payload exceeds its byte cap")
    if type(maximum_items) is not int or maximum_items <= 0:
        raise ValueError("maximum_items must be a positive integer")
    if type(allow_finite_floats) is not bool:
        raise ValueError("allow_finite_floats must be an exact boolean")
    if type(allow_unsigned_integers) is not bool:
        raise ValueError("allow_unsigned_integers must be an exact boolean")
    maximum_integer = _MAX_VM_JSON_UNSIGNED_INTEGER if allow_unsigned_integers else _MAX_VM_JSON_INTEGER

    depth = 0
    structural_items = 0
    in_string = False
    escaped = False
    for byte in payload:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:  # backslash
                escaped = True
            elif byte == 0x22:  # quote
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):  # { [
            depth += 1
            structural_items += 1
            if depth > _MAX_VM_JSON_DEPTH:
                raise SchemaValidationError(
                    f"{label} payload exceeds its JSON nesting cap"
                )
        elif byte in (0x7D, 0x5D):  # } ]
            depth -= 1
            if depth < 0:
                raise SchemaValidationError(f"{label} payload is not valid JSON")
        elif byte in (0x2C, 0x3A):  # , :
            structural_items += 1
        if structural_items > 4 * maximum_items:
            raise SchemaValidationError(f"{label} payload exceeds its JSON item cap")
    if in_string or escaped or depth != 0:
        raise SchemaValidationError(f"{label} payload is not valid JSON")

    def unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate VM JSON object key")
            result[key] = value
        return result

    def bounded_integer(token: str) -> int:
        if len(token) > 20:
            raise ValueError("VM JSON integer token exceeds its bound")
        value = int(token)
        if not _MIN_VM_JSON_INTEGER <= value <= maximum_integer:
            raise ValueError("VM JSON integer exceeds its bound")
        return value

    def bounded_float(token: str) -> float:
        if not allow_finite_floats:
            raise ValueError("VM JSON float tokens are forbidden for this record")
        if len(token.encode("ascii")) > _MAX_VM_JSON_FLOAT_TOKEN_BYTES:
            raise ValueError("VM JSON float token exceeds its bound")
        value = float(token)
        if (
            not math.isfinite(value)
            or abs(value) > _MAX_VM_JSON_FLOAT_MAGNITUDE
        ):
            raise ValueError("VM JSON float is non-finite or exceeds its bound")
        return value

    def reject_constant(_token: str) -> object:
        raise ValueError("VM JSON non-finite constants are forbidden")

    try:
        decoded = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=unique_object,
            parse_int=bounded_integer,
            parse_float=bounded_float,
            parse_constant=reject_constant,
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
        raise SchemaValidationError(f"{label} payload is not valid bounded JSON") from exc
    if type(decoded) is not dict:
        raise SchemaValidationError(f"{label} payload must be a JSON object")

    items = 0
    pending: list[tuple[object, int]] = [(decoded, 1)]
    while pending:
        value, value_depth = pending.pop()
        items += 1
        if items > maximum_items:
            raise SchemaValidationError(f"{label} payload exceeds its JSON item cap")
        if value_depth > _MAX_VM_JSON_DEPTH:
            raise SchemaValidationError(
                f"{label} payload exceeds its JSON nesting cap"
            )
        if type(value) is dict:
            items += len(value)
            if items > maximum_items:
                raise SchemaValidationError(
                    f"{label} payload exceeds its JSON item cap"
                )
            pending.extend((item, value_depth + 1) for item in value.values())
        elif type(value) is list:
            pending.extend((item, value_depth + 1) for item in value)
        elif isinstance(value, float):
            if (
                not allow_finite_floats
                or not math.isfinite(value)
                or abs(value) > _MAX_VM_JSON_FLOAT_MAGNITUDE
            ):
                raise SchemaValidationError(f"{label} payload contains an invalid float")
        elif type(value) is int:
            if not _MIN_VM_JSON_INTEGER <= value <= maximum_integer:
                raise SchemaValidationError(
                    f"{label} payload contains an out-of-range integer"
                )
        elif value is not None and type(value) not in (str, bool):
            raise SchemaValidationError(f"{label} payload contains a non-JSON value")

    try:
        canonical = canonical_json_bytes(decoded)
    except (
        CanonicalizationError,
        MemoryError,
        OverflowError,
        RecursionError,
        TypeError,
        ValueError,
    ) as exc:
        raise SchemaValidationError(f"{label} payload cannot be canonicalized") from exc
    if canonical != payload:
        raise SchemaValidationError(f"{label} payload is not canonically encoded")
    return decoded


def _from_canonical_bytes(
    cls: type[_T],
    payload: bytes,
    *,
    maximum_bytes: int,
) -> _T:
    if type(payload) is not bytes:
        raise TypeError(f"{cls.__name__} payload must be exact bytes")
    decoded = _decode_bounded_canonical_json_object(
        payload,
        label=cls.__name__,
        maximum_bytes=maximum_bytes,
    )
    result = cls.from_dict(decoded)
    if type(result) is not cls:
        raise AssertionError("strict parser returned an unexpected record type")
    return result


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMImageManifest(StrictModel):
    """Exact immutable inputs and device policy for one Linux verifier VM.

    The manifest digest is a deployable compatibility identity.  It is not
    evidence that these bytes booted, that a host enforced the device policy,
    or that an owner approved the environment.
    """

    IDENTITY_FIELD: ClassVar[str] = "manifest_digest"

    schema_version: int = SCHEMA_VERSION
    manifest_digest: str = ""
    host_operating_system: str
    guest_operating_system: str
    linux_distribution: str
    linux_release: str
    kernel_release: str
    host_architecture: str
    architecture: str
    virtualization_backend: str
    management_transport: str
    image_build_recipe_digest: str
    init_lifecycle_digest: str
    vm_runner_implementation_digest: str
    vm_runner_executable_digest: str
    kernel_image_digest: str
    initial_ramdisk_digest: str
    root_filesystem_digest: str
    guest_agent_implementation_digest: str
    executor_implementation_digest: str
    executor_configuration_digest: str
    runtime_manifest_digest: str
    environment_manifest_digest: str
    toolchain_manifest_digest: str
    command_registry_digest: str
    guest_port: int
    kernel_command_line: str
    virtual_cpu_count: int
    memory_bytes: int
    scratch_disk_bytes: int
    root_filesystem_read_only: bool
    disposable_scratch: bool
    network_device_present: bool
    directory_sharing_device_present: bool
    rosetta_enabled: bool
    snapshot_resume_enabled: bool
    profile: str = LINUX_VERIFIER_VM_IMAGE_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(
            self.manifest_digest,
            "LinuxVerifierVMImageManifest.manifest_digest",
            draft=True,
        )
        for name in (
            "image_build_recipe_digest",
            "init_lifecycle_digest",
            "vm_runner_implementation_digest",
            "vm_runner_executable_digest",
            "kernel_image_digest",
            "initial_ramdisk_digest",
            "root_filesystem_digest",
            "guest_agent_implementation_digest",
            "executor_implementation_digest",
            "executor_configuration_digest",
            "runtime_manifest_digest",
            "environment_manifest_digest",
            "toolchain_manifest_digest",
            "command_registry_digest",
        ):
            _require_digest(
                getattr(self, name),
                f"LinuxVerifierVMImageManifest.{name}",
            )
        for name in (
            "host_operating_system",
            "guest_operating_system",
            "linux_distribution",
            "linux_release",
            "kernel_release",
            "host_architecture",
            "architecture",
            "virtualization_backend",
            "management_transport",
        ):
            _require_label(
                getattr(self, name),
                f"LinuxVerifierVMImageManifest.{name}",
            )
        if self.host_operating_system != "darwin":
            raise SchemaValidationError(
                "LinuxVerifierVMImageManifest requires a Darwin host"
            )
        if self.guest_operating_system != "linux":
            raise SchemaValidationError(
                "LinuxVerifierVMImageManifest requires a Linux guest"
            )
        if self.host_architecture not in _SUPPORTED_DARWIN_ARCHITECTURES:
            raise SchemaValidationError(
                "LinuxVerifierVMImageManifest Darwin host architecture must be arm64 or x86_64"
            )
        if self.architecture not in _SUPPORTED_LINUX_ARCHITECTURES:
            raise SchemaValidationError(
                "LinuxVerifierVMImageManifest architecture must be native aarch64 or x86_64"
            )
        if (self.host_architecture, self.architecture) not in _NATIVE_ARCHITECTURE_PAIRS:
            raise SchemaValidationError(
                "LinuxVerifierVMImageManifest requires a native Darwin-host/Linux-guest architecture pair"
            )
        if self.virtualization_backend != APPLE_VIRTUALIZATION_BACKEND:
            raise SchemaValidationError(
                "LinuxVerifierVMImageManifest requires Apple Virtualization.framework"
            )
        if self.management_transport != VIRTIO_SOCKET_TRANSPORT:
            raise SchemaValidationError(
                "LinuxVerifierVMImageManifest requires the virtio-socket transport"
            )
        _require_positive_int(
            self.guest_port,
            "LinuxVerifierVMImageManifest.guest_port",
            minimum=1024,
            maximum=(1 << 32) - 1,
        )
        if self.kernel_command_line != LINUX_VERIFIER_VM_KERNEL_COMMAND_LINE:
            raise SchemaValidationError(
                "LinuxVerifierVMImageManifest kernel command line differs from "
                "the sealed init lifecycle"
            )
        _require_positive_int(
            self.virtual_cpu_count,
            "LinuxVerifierVMImageManifest.virtual_cpu_count",
            maximum=_MAX_VIRTUAL_CPUS,
        )
        _require_positive_int(
            self.memory_bytes,
            "LinuxVerifierVMImageManifest.memory_bytes",
            minimum=_MIN_VM_MEMORY_BYTES,
            maximum=_MAX_VM_MEMORY_BYTES,
        )
        _require_positive_int(
            self.scratch_disk_bytes,
            "LinuxVerifierVMImageManifest.scratch_disk_bytes",
            minimum=_MIN_SCRATCH_BYTES,
            maximum=_MAX_SCRATCH_BYTES,
        )
        if self.memory_bytes % 4096 or self.scratch_disk_bytes % 4096:
            raise SchemaValidationError(
                "LinuxVerifierVMImageManifest memory and scratch sizes must be page-aligned"
            )
        required_true = {
            "root_filesystem_read_only": self.root_filesystem_read_only,
            "disposable_scratch": self.disposable_scratch,
        }
        required_false = {
            "network_device_present": self.network_device_present,
            "directory_sharing_device_present": self.directory_sharing_device_present,
            "rosetta_enabled": self.rosetta_enabled,
            "snapshot_resume_enabled": self.snapshot_resume_enabled,
        }
        if any(type(value) is not bool or not value for value in required_true.values()):
            raise SchemaValidationError(
                "LinuxVerifierVMImageManifest requires a read-only root and disposable scratch"
            )
        if any(type(value) is not bool or value for value in required_false.values()):
            raise SchemaValidationError(
                "LinuxVerifierVMImageManifest forbids network, host directory sharing, "
                "Rosetta, and snapshot resume"
            )
        _require_inert(self, LINUX_VERIFIER_VM_IMAGE_PROFILE)

    def to_bytes(self) -> bytes:
        return _canonical_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LinuxVerifierVMImageManifest":
        return _from_canonical_bytes(
            cls,
            payload,
            maximum_bytes=MAX_VM_PROTOCOL_BOOTSTRAP_BYTES,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMRunRequest(StrictModel):
    """One nonce-bound selection from an image's locked command registry."""

    IDENTITY_FIELD: ClassVar[str] = "request_digest"

    schema_version: int = SCHEMA_VERSION
    request_digest: str = ""
    image_manifest_digest: str
    nonce: str
    subject_digest: str
    stage: VerifierVMRunStage
    command_spec_digest: str
    input_tree_digest: str
    input_blob_digests: tuple[str, ...]
    timeout_seconds: int
    memory_bytes: int
    process_limit: int
    max_stdout_bytes: int
    max_stderr_bytes: int
    max_output_file_bytes: int
    max_aggregate_output_bytes: int
    max_output_files: int
    network_policy: str
    fresh_boot_required: bool
    profile: str = LINUX_VERIFIER_VM_RUN_REQUEST_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(
            self.request_digest,
            "LinuxVerifierVMRunRequest.request_digest",
            draft=True,
        )
        for name in (
            "image_manifest_digest",
            "subject_digest",
            "command_spec_digest",
            "input_tree_digest",
        ):
            _require_digest(
                getattr(self, name),
                f"LinuxVerifierVMRunRequest.{name}",
            )
        if type(self.nonce) is not str or _NONCE.fullmatch(self.nonce) is None:
            raise SchemaValidationError(
                "LinuxVerifierVMRunRequest.nonce must be 32 lowercase hexadecimal bytes"
            )
        if self.nonce == "0" * 64:
            raise SchemaValidationError(
                "LinuxVerifierVMRunRequest.nonce must not be the all-zero value"
            )
        if len(self.input_blob_digests) > _MAX_INPUT_DIGESTS:
            raise SchemaValidationError(
                "LinuxVerifierVMRunRequest has too many input blob identities"
            )
        for index, digest in enumerate(self.input_blob_digests):
            _require_digest(
                digest,
                f"LinuxVerifierVMRunRequest.input_blob_digests[{index}]",
            )
        if self.input_blob_digests != tuple(sorted(set(self.input_blob_digests))):
            raise SchemaValidationError(
                "LinuxVerifierVMRunRequest input blob identities must be sorted and unique"
            )
        _require_positive_int(
            self.timeout_seconds,
            "LinuxVerifierVMRunRequest.timeout_seconds",
            maximum=_MAX_TIMEOUT_SECONDS,
        )
        _require_positive_int(
            self.memory_bytes,
            "LinuxVerifierVMRunRequest.memory_bytes",
            maximum=_MAX_VM_MEMORY_BYTES,
        )
        _require_positive_int(
            self.process_limit,
            "LinuxVerifierVMRunRequest.process_limit",
            maximum=_MAX_PROCESS_LIMIT,
        )
        for name in (
            "max_stdout_bytes",
            "max_stderr_bytes",
            "max_output_file_bytes",
            "max_aggregate_output_bytes",
            "max_output_files",
        ):
            _require_positive_int(
                getattr(self, name),
                f"LinuxVerifierVMRunRequest.{name}",
            )
        if self.max_stdout_bytes > MAX_VM_PROTOCOL_STDOUT_BYTES:
            raise SchemaValidationError(
                "LinuxVerifierVMRunRequest.max_stdout_bytes exceeds the wire cap"
            )
        if self.max_stderr_bytes > MAX_VM_PROTOCOL_STDERR_BYTES:
            raise SchemaValidationError(
                "LinuxVerifierVMRunRequest.max_stderr_bytes exceeds the wire cap"
            )
        if self.max_output_file_bytes > MAX_VM_PROTOCOL_OUTPUT_FILE_BYTES:
            raise SchemaValidationError(
                "LinuxVerifierVMRunRequest.max_output_file_bytes exceeds the wire cap"
            )
        if self.max_aggregate_output_bytes > MAX_VM_PROTOCOL_OUTPUT_BYTES:
            raise SchemaValidationError(
                "LinuxVerifierVMRunRequest.max_aggregate_output_bytes exceeds the wire cap"
            )
        if self.max_output_file_bytes > self.max_aggregate_output_bytes:
            raise SchemaValidationError(
                "LinuxVerifierVMRunRequest per-file output cap exceeds its aggregate cap"
            )
        if self.max_output_files > min(
            _MAX_OUTPUT_IDENTITIES,
            MAX_VM_PROTOCOL_OUTPUT_FILES,
        ):
            raise SchemaValidationError(
                "LinuxVerifierVMRunRequest.max_output_files exceeds the wire cap"
            )
        if self.network_policy != "disabled":
            raise SchemaValidationError(
                "LinuxVerifierVMRunRequest requires disabled network"
            )
        if type(self.fresh_boot_required) is not bool or not self.fresh_boot_required:
            raise SchemaValidationError(
                "LinuxVerifierVMRunRequest requires a fresh non-snapshot boot"
            )
        _require_inert(self, LINUX_VERIFIER_VM_RUN_REQUEST_PROFILE)

    @classmethod
    def bind(
        cls,
        image_manifest: LinuxVerifierVMImageManifest,
        *,
        nonce: str,
        subject_digest: str,
        stage: VerifierVMRunStage,
        command_spec_digest: str,
        input_tree_digest: str,
        input_blob_digests: tuple[str, ...],
        timeout_seconds: int,
        memory_bytes: int,
        process_limit: int,
        max_stdout_bytes: int,
        max_stderr_bytes: int,
        max_output_file_bytes: int,
        max_aggregate_output_bytes: int,
        max_output_files: int,
    ) -> "LinuxVerifierVMRunRequest":
        if type(image_manifest) is not LinuxVerifierVMImageManifest:
            raise SchemaValidationError(
                "LinuxVerifierVMRunRequest requires an exact image manifest"
            )
        image_manifest.require_valid_digest()
        result = cls(
            image_manifest_digest=image_manifest.manifest_digest,
            nonce=nonce,
            subject_digest=subject_digest,
            stage=stage,
            command_spec_digest=command_spec_digest,
            input_tree_digest=input_tree_digest,
            input_blob_digests=input_blob_digests,
            timeout_seconds=timeout_seconds,
            memory_bytes=memory_bytes,
            process_limit=process_limit,
            max_stdout_bytes=max_stdout_bytes,
            max_stderr_bytes=max_stderr_bytes,
            max_output_file_bytes=max_output_file_bytes,
            max_aggregate_output_bytes=max_aggregate_output_bytes,
            max_output_files=max_output_files,
            network_policy="disabled",
            fresh_boot_required=True,
        ).with_digest()
        result.require_for_image(image_manifest)
        return result

    def require_for_image(
        self, image_manifest: LinuxVerifierVMImageManifest
    ) -> None:
        self.require_valid_digest()
        if type(image_manifest) is not LinuxVerifierVMImageManifest:
            raise SchemaValidationError(
                "LinuxVerifierVMRunRequest image has the wrong record type"
            )
        image_manifest.require_valid_digest()
        if self.image_manifest_digest != image_manifest.manifest_digest:
            raise SchemaValidationError(
                "LinuxVerifierVMRunRequest names a different image manifest"
            )
        if self.memory_bytes > image_manifest.memory_bytes:
            raise SchemaValidationError(
                "LinuxVerifierVMRunRequest memory exceeds the VM memory ceiling"
            )
        if self.memory_bytes > (
            image_manifest.memory_bytes - MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES
        ):
            raise SchemaValidationError(
                "LinuxVerifierVMRunRequest target memory plus the fixed guest "
                "protocol overhead exceeds VM memory"
            )
        if self.max_aggregate_output_bytes > image_manifest.scratch_disk_bytes:
            raise SchemaValidationError(
                "LinuxVerifierVMRunRequest output exceeds disposable scratch capacity"
            )

    def to_bytes(self) -> bytes:
        return _canonical_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LinuxVerifierVMRunRequest":
        return _from_canonical_bytes(
            cls,
            payload,
            maximum_bytes=MAX_VM_PROTOCOL_REQUEST_BYTES,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMOutputIdentity(StrictModel):
    """Canonical identity of one regular output retained outside the VM."""

    schema_version: int = SCHEMA_VERSION
    relative_path: str
    payload_digest: str
    size_bytes: int
    executable: bool

    def __post_init__(self) -> None:
        super().__post_init__()
        if type(self.relative_path) is not str or not self.relative_path:
            raise SchemaValidationError(
                "LinuxVerifierVMOutputIdentity.relative_path must not be empty"
            )
        try:
            encoded = self.relative_path.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise SchemaValidationError(
                "LinuxVerifierVMOutputIdentity.relative_path is not valid UTF-8"
            ) from exc
        path = PurePosixPath(self.relative_path)
        if (
            len(encoded) > _MAX_RELATIVE_PATH_BYTES
            or path.is_absolute()
            or not path.parts
            or path.as_posix() != self.relative_path
            or any(part in {"", ".", ".."} for part in path.parts)
            or "\\" in self.relative_path
            or "\x00" in self.relative_path
            or any(ord(character) < 32 for character in self.relative_path)
        ):
            raise SchemaValidationError(
                "LinuxVerifierVMOutputIdentity.relative_path is not a safe canonical path"
            )
        _require_digest(
            self.payload_digest,
            "LinuxVerifierVMOutputIdentity.payload_digest",
        )
        _require_positive_int(
            self.size_bytes,
            "LinuxVerifierVMOutputIdentity.size_bytes",
            minimum=0,
        )
        if type(self.executable) is not bool:
            raise SchemaValidationError(
                "LinuxVerifierVMOutputIdentity.executable must be a boolean"
            )


def _output_tree_digest(outputs: tuple[LinuxVerifierVMOutputIdentity, ...]) -> str:
    return sha256_digest(
        canonical_json_bytes([output.to_dict() for output in outputs])
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMRunReceipt(StrictModel):
    """Exact, authority-inert linkage to one VM run and its retained bytes.

    A digest-valid receipt can still be caller-authored.  Authority consumers
    must call :meth:`require_for` with the exact manifest, request, boot
    evidence, execution evidence, streams, and output identities retained by
    their identity-bearing runner.
    """

    IDENTITY_FIELD: ClassVar[str] = "receipt_digest"

    schema_version: int = SCHEMA_VERSION
    receipt_digest: str = ""
    image_manifest_digest: str
    environment_manifest_digest: str
    run_request_digest: str
    nonce: str
    boot_evidence_digest: str
    boot_evidence_size: int
    execution_evidence_digest: str
    execution_evidence_size: int
    exit_status: VerifierVMExitStatus
    stdout_digest: str
    stdout_size: int
    stderr_digest: str
    stderr_size: int
    output_tree_digest: str
    outputs: tuple[LinuxVerifierVMOutputIdentity, ...]
    exit_code: int | None = None
    profile: str = LINUX_VERIFIER_VM_RUN_RECEIPT_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(
            self.receipt_digest,
            "LinuxVerifierVMRunReceipt.receipt_digest",
            draft=True,
        )
        for name in (
            "image_manifest_digest",
            "environment_manifest_digest",
            "run_request_digest",
            "boot_evidence_digest",
            "execution_evidence_digest",
            "stdout_digest",
            "stderr_digest",
            "output_tree_digest",
        ):
            _require_digest(
                getattr(self, name),
                f"LinuxVerifierVMRunReceipt.{name}",
            )
        if type(self.nonce) is not str or _NONCE.fullmatch(self.nonce) is None:
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt.nonce must be 32 lowercase hexadecimal bytes"
            )
        if self.nonce == "0" * 64:
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt.nonce must not be the all-zero value"
            )
        _require_positive_int(
            self.boot_evidence_size,
            "LinuxVerifierVMRunReceipt.boot_evidence_size",
            maximum=_MAX_BOOT_EVIDENCE_BYTES,
        )
        _require_positive_int(
            self.execution_evidence_size,
            "LinuxVerifierVMRunReceipt.execution_evidence_size",
            maximum=_MAX_EXECUTION_EVIDENCE_BYTES,
        )
        for name in ("stdout_size", "stderr_size"):
            _require_positive_int(
                getattr(self, name),
                f"LinuxVerifierVMRunReceipt.{name}",
                minimum=0,
            )
        if self.exit_code is not None and type(self.exit_code) is not int:
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt.exit_code must be an integer or omitted"
            )
        if self.exit_status is VerifierVMExitStatus.SUCCEEDED and self.exit_code != 0:
            raise SchemaValidationError(
                "a succeeded LinuxVerifierVMRunReceipt requires exit code zero"
            )
        if self.exit_status is VerifierVMExitStatus.FAILED and (
            self.exit_code is None or self.exit_code <= 0
        ):
            raise SchemaValidationError(
                "a failed LinuxVerifierVMRunReceipt requires a positive exit code"
            )
        if self.exit_status is VerifierVMExitStatus.SIGNALED and (
            self.exit_code is None or self.exit_code >= 0
        ):
            raise SchemaValidationError(
                "a signaled LinuxVerifierVMRunReceipt requires a negative exit code"
            )
        if len(self.outputs) > _MAX_OUTPUT_IDENTITIES:
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt has too many output identities"
            )
        if any(type(output) is not LinuxVerifierVMOutputIdentity for output in self.outputs):
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt outputs must use the exact output identity type"
            )
        paths = tuple(output.relative_path for output in self.outputs)
        if paths != tuple(sorted(set(paths))):
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt output paths must be sorted and unique"
            )
        if sum(len(path.encode("utf-8")) for path in paths) > _MAX_TOTAL_PATH_BYTES:
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt output paths exceed their aggregate cap"
            )
        if self.output_tree_digest != _output_tree_digest(self.outputs):
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt output tree digest does not match its outputs"
            )
        _require_inert(self, LINUX_VERIFIER_VM_RUN_RECEIPT_PROFILE)

    @classmethod
    def bind(
        cls,
        image_manifest: LinuxVerifierVMImageManifest,
        request: LinuxVerifierVMRunRequest,
        *,
        boot_evidence: bytes,
        execution_evidence: bytes,
        exit_status: VerifierVMExitStatus,
        exit_code: int | None,
        stdout: bytes,
        stderr: bytes,
        outputs: tuple[LinuxVerifierVMOutputIdentity, ...],
    ) -> "LinuxVerifierVMRunReceipt":
        if type(image_manifest) is not LinuxVerifierVMImageManifest:
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt requires an exact image manifest"
            )
        if type(request) is not LinuxVerifierVMRunRequest:
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt requires an exact run request"
            )
        request.require_for_image(image_manifest)
        for name, value, maximum in (
            ("boot_evidence", boot_evidence, _MAX_BOOT_EVIDENCE_BYTES),
            (
                "execution_evidence",
                execution_evidence,
                _MAX_EXECUTION_EVIDENCE_BYTES,
            ),
        ):
            if type(value) is not bytes or not value or len(value) > maximum:
                raise SchemaValidationError(
                    f"LinuxVerifierVMRunReceipt {name} must be nonempty bounded bytes"
                )
        for name, value in (("stdout", stdout), ("stderr", stderr)):
            if type(value) is not bytes:
                raise SchemaValidationError(
                    f"LinuxVerifierVMRunReceipt {name} must be exact bytes"
                )
        if len(stdout) > request.max_stdout_bytes:
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt stdout exceeds the request cap"
            )
        if len(stderr) > request.max_stderr_bytes:
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt stderr exceeds the request cap"
            )
        if type(outputs) is not tuple or any(
            type(output) is not LinuxVerifierVMOutputIdentity for output in outputs
        ):
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt outputs must be an exact tuple of identities"
            )
        if len(outputs) > request.max_output_files:
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt outputs exceed the request file-count cap"
            )
        if any(
            output.size_bytes > request.max_output_file_bytes for output in outputs
        ):
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt output exceeds the request per-file cap"
            )
        if (
            sum(output.size_bytes for output in outputs)
            > request.max_aggregate_output_bytes
        ):
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt outputs exceed the request aggregate byte cap"
            )
        return cls(
            image_manifest_digest=image_manifest.manifest_digest,
            environment_manifest_digest=image_manifest.environment_manifest_digest,
            run_request_digest=request.request_digest,
            nonce=request.nonce,
            boot_evidence_digest=sha256_digest(boot_evidence),
            boot_evidence_size=len(boot_evidence),
            execution_evidence_digest=sha256_digest(execution_evidence),
            execution_evidence_size=len(execution_evidence),
            exit_status=exit_status,
            exit_code=exit_code,
            stdout_digest=sha256_digest(stdout),
            stdout_size=len(stdout),
            stderr_digest=sha256_digest(stderr),
            stderr_size=len(stderr),
            output_tree_digest=_output_tree_digest(outputs),
            outputs=outputs,
        ).with_digest()

    def require_bindings(
        self,
        image_manifest: LinuxVerifierVMImageManifest,
        request: LinuxVerifierVMRunRequest,
    ) -> None:
        self.require_valid_digest()
        if type(image_manifest) is not LinuxVerifierVMImageManifest:
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt image has the wrong record type"
            )
        if type(request) is not LinuxVerifierVMRunRequest:
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt request has the wrong record type"
            )
        request.require_for_image(image_manifest)
        if self.image_manifest_digest != image_manifest.manifest_digest:
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt names a different image manifest"
            )
        if self.environment_manifest_digest != image_manifest.environment_manifest_digest:
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt names a different environment manifest"
            )
        if self.run_request_digest != request.request_digest:
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt names a different run request"
            )
        if self.nonce != request.nonce:
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt nonce differs from its request"
            )
        if self.stdout_size > request.max_stdout_bytes:
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt stdout exceeds its request"
            )
        if self.stderr_size > request.max_stderr_bytes:
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt stderr exceeds its request"
            )
        if len(self.outputs) > request.max_output_files:
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt output count exceeds its request"
            )
        if any(
            output.size_bytes > request.max_output_file_bytes
            for output in self.outputs
        ):
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt output exceeds its request per-file cap"
            )
        if (
            sum(output.size_bytes for output in self.outputs)
            > request.max_aggregate_output_bytes
        ):
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt aggregate output bytes exceed its request"
            )

    def require_for(
        self,
        image_manifest: LinuxVerifierVMImageManifest,
        request: LinuxVerifierVMRunRequest,
        *,
        boot_evidence: bytes,
        execution_evidence: bytes,
        exit_status: VerifierVMExitStatus,
        exit_code: int | None,
        stdout: bytes,
        stderr: bytes,
        outputs: tuple[LinuxVerifierVMOutputIdentity, ...],
    ) -> None:
        self.require_bindings(image_manifest, request)
        expected = type(self).bind(
            image_manifest,
            request,
            boot_evidence=boot_evidence,
            execution_evidence=execution_evidence,
            exit_status=exit_status,
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            outputs=outputs,
        )
        if self != expected:
            raise SchemaValidationError(
                "LinuxVerifierVMRunReceipt differs from the exact retained execution"
            )

    def to_bytes(self) -> bytes:
        return _canonical_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LinuxVerifierVMRunReceipt":
        return _from_canonical_bytes(
            cls,
            payload,
            maximum_bytes=MAX_VM_PROTOCOL_RESPONSE_BYTES,
        )


__all__ = [
    "APPLE_VIRTUALIZATION_BACKEND",
    "LINUX_VERIFIER_VM_IMAGE_PROFILE",
    "LINUX_VERIFIER_VM_KERNEL_COMMAND_LINE",
    "LINUX_VERIFIER_VM_RUN_RECEIPT_PROFILE",
    "LINUX_VERIFIER_VM_RUN_REQUEST_PROFILE",
    "MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS",
    "MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS",
    "MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS",
    "MAX_VM_PROTOCOL_BOOTSTRAP_BYTES",
    "MAX_VM_PROTOCOL_COMMAND_BYTES",
    "MAX_VM_PROTOCOL_COMMAND_PARTS",
    "MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES",
    "MAX_VM_PROTOCOL_INPUT_BYTES",
    "MAX_VM_PROTOCOL_INPUT_FILES",
    "MAX_VM_PROTOCOL_INPUT_FILE_BYTES",
    "MAX_VM_PROTOCOL_OUTPUT_BYTES",
    "MAX_VM_PROTOCOL_OUTPUT_FILES",
    "MAX_VM_PROTOCOL_OUTPUT_FILE_BYTES",
    "MAX_VM_PROTOCOL_PATH_BYTES",
    "MAX_VM_PROTOCOL_PATH_TOTAL_BYTES",
    "MAX_VM_PROTOCOL_REQUEST_BYTES",
    "MAX_VM_PROTOCOL_RESPONSE_BYTES",
    "MAX_VM_PROTOCOL_STDERR_BYTES",
    "MAX_VM_PROTOCOL_STDOUT_BYTES",
    "VM_PROTOCOL_GUEST_AGENT_BASE_MEMORY_BYTES",
    "LinuxVerifierVMImageManifest",
    "LinuxVerifierVMOutputIdentity",
    "LinuxVerifierVMRunReceipt",
    "LinuxVerifierVMRunRequest",
    "VIRTIO_SOCKET_TRANSPORT",
    "VerifierVMExitStatus",
    "VerifierVMRunStage",
    "maximum_vm_protocol_response_bytes",
]
