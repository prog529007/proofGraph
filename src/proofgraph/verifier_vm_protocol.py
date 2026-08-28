"""Bounded, authority-inert protocol for the Linux verifier VM guest.

The macOS VM runner transports one canonical request envelope to a freshly
booted Linux guest.  This module defines that envelope, the immutable command
registry used by the guest, the canonical response, and the one-shot guest
core.  It deliberately does not authenticate the virtio-socket transport and
does not qualify, approve, activate, or authorize a verifier.

Unlike :mod:`proofgraph.verifier_vm`'s digest-only launch contract, the
envelope below carries every exact input byte.  The guest recomputes the blob
and tree identities before staging, selects a command solely by a digest in a
locally locked registry, executes an exact native ``LocalExecutorV2`` once,
and returns the retained output bytes.  Callers must still pass the response
through the separate qualification/activation and verification-evidence
layers before it can affect a claim.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import asdict, dataclass, field, fields
import math
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import socket
import stat
import struct
import tempfile
from typing import BinaryIO, ClassVar, Final, Mapping

from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .executor_v2 import (
    ExecutableBindingV2,
    LocalExecutorV2,
    LocalExecutorV2Arm64,
    LocalExecutorV2Arm64CapabilityReport,
    LocalExecutorV2CapabilityReport,
    LocalExecutorV2Policy,
)
from .errors import IsolationError, SchemaError
from .interfaces import ExecutionRequest, ExecutionResult
from .models import StrictModel
from .verifier_vm import (
    LinuxVerifierVMImageManifest,
    LinuxVerifierVMRunRequest,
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
    VerifierVMExitStatus,
    VerifierVMRunStage,
    _decode_bounded_canonical_json_object,
)
from .verification_environment_v2 import (
    VerificationEnvironmentManifestV2,
    VerificationEnvironmentV2Error,
    require_current_verification_environment_v2,
)


NO_AUTHORITY: Final = "none"
LINUX_VERIFIER_VM_COMMAND_SPEC_PROFILE: Final = (
    "proofgraph.linux-verifier-vm-command-spec/1"
)
LINUX_VERIFIER_VM_COMMAND_REGISTRY_PROFILE: Final = (
    "proofgraph.linux-verifier-vm-command-registry/1"
)
LINUX_VERIFIER_VM_INPUT_FILE_PROFILE: Final = (
    "proofgraph.linux-verifier-vm-input-file/1"
)
LINUX_VERIFIER_VM_REQUEST_ENVELOPE_PROFILE: Final = (
    "proofgraph.linux-verifier-vm-request-envelope/2"
)
LINUX_VERIFIER_VM_RETAINED_FILE_PROFILE: Final = (
    "proofgraph.linux-verifier-vm-retained-file/1"
)
LINUX_VERIFIER_VM_BOOT_EVIDENCE_PROFILE: Final = (
    "proofgraph.linux-verifier-vm-boot-evidence/1"
)
LINUX_VERIFIER_VM_CAPABILITY_SNAPSHOT_PROFILE: Final = (
    "proofgraph.linux-verifier-vm-capability-snapshot/1"
)
LINUX_VERIFIER_VM_SETUP_EVIDENCE_PROFILE: Final = (
    "proofgraph.linux-verifier-vm-setup-evidence/1"
)
LINUX_VERIFIER_VM_GUEST_RESPONSE_PROFILE: Final = (
    "proofgraph.linux-verifier-vm-guest-response/2"
)
LINUX_VERIFIER_VM_GUEST_BOOTSTRAP_PROFILE: Final = (
    "proofgraph.linux-verifier-vm-guest-bootstrap/1"
)
LINUX_VERIFIER_VM_EXECUTABLE_BOOTSTRAP_PROFILE: Final = (
    "proofgraph.linux-verifier-vm-executable-bootstrap/1"
)

_FRAME_HEADER = struct.Struct(">Q")
_NONCE = re.compile(r"\A[0-9a-f]{64}\Z")
_BOOT_ID = re.compile(
    r"\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z"
)
_JOB_ROOT_WRITE_CONTROL_NAME: Final = ".proofgraph-owner-write-control"
_JOB_ROOT_WRITE_CONTROL_PAYLOAD: Final = b"proofgraph-owner-write-control-v2\n"
_SAFE_ALIAS = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z")
_SAFE_KERNEL_RELEASE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")
_SAFE_DECLARED_ENVIRONMENT_KEY = re.compile(r"\A[A-Z_][A-Z0-9_]{0,63}\Z")
_BLOCKED_DECLARED_ENVIRONMENT_KEYS = frozenset(
    {
        "BASH_ENV",
        "ENV",
        "LD_AUDIT",
        "LD_LIBRARY_PATH",
        "LD_PRELOAD",
        "PYTHONINSPECT",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "HOME",
        "LANG",
        "LC_ALL",
        "PATH",
        "PROOFGRAPH_DESCRIPTOR_PROBE_FD",
        "PROOFGRAPH_OUTPUT_DIR",
        "PROOFGRAPH_RUN_NONCE",
        "PYTHONHASHSEED",
        "TZ",
    }
)
_READ_CHUNK_BYTES = 1024 * 1024
_MAX_WIRE_JSON_ITEMS: Final = 250_000


class VerifierVMProtocolError(RuntimeError):
    """The authority-inert host/guest protocol failed closed."""


def _schema_error(label: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{label} {message}")


def _require_digest(value: object, label: str, *, draft: bool = False) -> str:
    if draft and value == "":
        return ""
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(label, "must be a canonical SHA-256 digest") from exc


def _require_inert(record: StrictModel, expected_profile: str) -> None:
    if getattr(record, "profile", None) != expected_profile:
        raise SchemaValidationError(
            f"{type(record).__name__}.profile is not the exact protocol profile"
        )
    if getattr(record, "authority_effect", None) != NO_AUTHORITY:
        raise SchemaValidationError(f"{type(record).__name__} cannot create authority")
    for name in (
        "qualification_created",
        "closure_created",
        "authoritative_status_created",
    ):
        if getattr(record, name, None) is not False:
            raise SchemaValidationError(f"{type(record).__name__}.{name} must be false")


def _safe_relative_path(value: object, label: str) -> str:
    if type(value) is not str or not value or "\\" in value or "\x00" in value:
        raise _schema_error(label, "must be a canonical POSIX relative path")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise _schema_error(label, "must be valid UTF-8") from exc
    path = PurePosixPath(value)
    if (
        len(encoded) > MAX_VM_PROTOCOL_PATH_BYTES
        or path.is_absolute()
        or path.as_posix() != value
        or not path.parts
        or any(part in {"", ".", ".."} for part in path.parts)
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        raise _schema_error(label, "must be a safe normalized POSIX relative path")
    return value


def _safe_absolute_path(value: object, label: str) -> Path:
    if type(value) is not str or not value or "\x00" in value or "\\" in value:
        raise _schema_error(label, "must be an absolute POSIX path")
    try:
        value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise _schema_error(label, "must be ASCII") from exc
    path = PurePosixPath(value)
    if not path.is_absolute() or path.as_posix() != value or ".." in path.parts:
        raise _schema_error(label, "must be a normalized absolute POSIX path")
    return Path(value)


def _decode_base64(value: object, *, label: str, maximum_bytes: int) -> bytes:
    if type(value) is not str:
        raise _schema_error(label, "must be canonical base64 text")
    try:
        encoded = value.encode("ascii")
        # Reject an impossible decoded length before allocating the decoded
        # payload.  The canonical padded encoding of at most N bytes is never
        # longer than 4 * ceil(N / 3).
        if len(encoded) > 4 * ((maximum_bytes + 2) // 3):
            raise ValueError("encoded payload exceeds its decoded byte cap")
        payload = base64.b64decode(encoded, validate=True)
    except (UnicodeEncodeError, ValueError) as exc:
        raise _schema_error(label, "must be canonical base64 text") from exc
    if base64.b64encode(payload).decode("ascii") != value:
        raise _schema_error(label, "must use the canonical padded base64 encoding")
    if len(payload) > maximum_bytes:
        raise _schema_error(label, "exceeds its decoded byte cap")
    return payload


def _encode_base64(payload: bytes) -> str:
    if type(payload) is not bytes:
        raise TypeError("protocol payload must be exact bytes")
    return base64.b64encode(payload).decode("ascii")


def _canonical_record_bytes(record: StrictModel) -> bytes:
    if record.IDENTITY_FIELD is not None:
        record.require_valid_digest()
    return canonical_json_bytes(record.to_dict())


def _from_canonical_bytes(
    cls,
    payload: bytes,
    *,
    maximum_bytes: int,
    allow_finite_floats: bool = False,
):
    decoded = _decode_bounded_canonical_json_object(
        payload,
        label=cls.__name__,
        maximum_bytes=maximum_bytes,
        maximum_items=_MAX_WIRE_JSON_ITEMS,
        allow_finite_floats=allow_finite_floats,
    )
    result = cls.from_dict(decoded)
    if type(result) is not cls:
        raise AssertionError("strict parser returned an inexact protocol record")
    return result


def _require_sorted_paths(files: tuple[StrictModel, ...], *, label: str) -> None:
    paths = tuple(getattr(item, "relative_path", None) for item in files)
    if paths != tuple(sorted(set(paths))):
        raise _schema_error(label, "paths must be sorted and unique")
    total = sum(len(path.encode("utf-8")) for path in paths)
    if total > MAX_VM_PROTOCOL_PATH_TOTAL_BYTES:
        raise _schema_error(label, "paths exceed their aggregate byte cap")
    parts = tuple(PurePosixPath(path).parts for path in paths)
    for index, prefix in enumerate(parts):
        for candidate in parts[index + 1 :]:
            if len(candidate) > len(prefix) and candidate[: len(prefix)] == prefix:
                raise _schema_error(
                    label,
                    "a regular-file path cannot also prefix another file path",
                )


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMCommandSpec(StrictModel):
    """One digest-addressed, image-owned command; requests carry no argv."""

    IDENTITY_FIELD: ClassVar[str] = "command_spec_digest"

    schema_version: int = SCHEMA_VERSION
    command_spec_digest: str = ""
    stage: VerifierVMRunStage
    command: tuple[str, ...]
    declared_environment: Mapping[str, str] = field(default_factory=dict)
    # Operational validator commands carry the exact domain command-contract
    # identity they implement.  Qualification-only probes and reproduction
    # commands omit this field.  Keeping the link inside the image-owned
    # registry prevents a command with coincidentally identical argv from
    # being substituted for the reviewed ValidatorCommandSpec.
    validator_command_spec_digest: str | None = None
    profile: str = LINUX_VERIFIER_VM_COMMAND_SPEC_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.command_spec_digest, "command_spec_digest", draft=True)
        if (
            not self.command
            or len(self.command) > MAX_VM_PROTOCOL_COMMAND_PARTS
            or _SAFE_ALIAS.fullmatch(self.command[0]) is None
            or any(
                type(part) is not str
                or not part
                or "\x00" in part
                or "\n" in part
                or "\r" in part
                for part in self.command
            )
        ):
            raise SchemaValidationError("command spec contains an unsafe command")
        try:
            command_bytes = sum(len(part.encode("utf-8")) for part in self.command)
        except UnicodeEncodeError as exc:
            raise SchemaValidationError("command spec is not valid UTF-8") from exc
        if command_bytes > MAX_VM_PROTOCOL_COMMAND_BYTES:
            raise SchemaValidationError("command spec exceeds its command byte cap")
        if (
            not isinstance(self.declared_environment, Mapping)
            or len(self.declared_environment) > 64
            or tuple(self.declared_environment)
            != tuple(sorted(self.declared_environment))
        ):
            raise SchemaValidationError(
                "command spec declared environment is not a bounded canonical mapping"
            )
        total_environment_bytes = 0
        for key, value in self.declared_environment.items():
            if (
                type(key) is not str
                or _SAFE_DECLARED_ENVIRONMENT_KEY.fullmatch(key) is None
                or key in _BLOCKED_DECLARED_ENVIRONMENT_KEYS
                or type(value) is not str
                or "\x00" in value
            ):
                raise SchemaValidationError(
                    "command spec declared environment contains an unsafe binding"
                )
            try:
                total_environment_bytes += len(key.encode("ascii")) + len(
                    value.encode("utf-8")
                )
            except UnicodeEncodeError as exc:
                raise SchemaValidationError(
                    "command spec declared environment is not valid Unicode"
                ) from exc
        if total_environment_bytes > 64 * 1024:
            raise SchemaValidationError(
                "command spec declared environment exceeds its byte cap"
            )
        if self.validator_command_spec_digest is not None:
            _require_digest(
                self.validator_command_spec_digest,
                "validator_command_spec_digest",
            )
            if self.stage not in {
                VerifierVMRunStage.VALIDATION,
                VerifierVMRunStage.AUDIT,
            }:
                raise SchemaValidationError(
                    "linked validator command spec requires validation or audit stage"
                )
        _require_inert(self, LINUX_VERIFIER_VM_COMMAND_SPEC_PROFILE)


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMCommandRegistry(StrictModel):
    """Canonical image-owned set of digest-addressed command specs."""

    IDENTITY_FIELD: ClassVar[str] = "command_registry_digest"

    schema_version: int = SCHEMA_VERSION
    command_registry_digest: str = ""
    commands: tuple[LinuxVerifierVMCommandSpec, ...]
    profile: str = LINUX_VERIFIER_VM_COMMAND_REGISTRY_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.command_registry_digest, "command_registry_digest", draft=True)
        if not self.commands or len(self.commands) > 4096:
            raise SchemaValidationError("command registry must contain bounded commands")
        if any(type(command) is not LinuxVerifierVMCommandSpec for command in self.commands):
            raise SchemaValidationError("command registry requires exact command specs")
        for command in self.commands:
            command.require_valid_digest()
        digests = tuple(command.command_spec_digest for command in self.commands)
        if digests != tuple(sorted(set(digests))):
            raise SchemaValidationError("command registry specs must be digest-sorted and unique")
        _require_inert(self, LINUX_VERIFIER_VM_COMMAND_REGISTRY_PROFILE)

    def select(self, request: LinuxVerifierVMRunRequest) -> LinuxVerifierVMCommandSpec:
        if type(request) is not LinuxVerifierVMRunRequest:
            raise VerifierVMProtocolError("command selection requires an exact VM request")
        self.require_valid_digest()
        for command in self.commands:
            if command.command_spec_digest == request.command_spec_digest:
                if command.stage is not request.stage:
                    raise VerifierVMProtocolError("locked command stage differs from request")
                return command
        raise VerifierVMProtocolError("request command digest is absent from locked registry")

    def to_bytes(self) -> bytes:
        return _canonical_record_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LinuxVerifierVMCommandRegistry":
        return _from_canonical_bytes(cls, payload, maximum_bytes=MAX_VM_PROTOCOL_BOOTSTRAP_BYTES)


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMInputFile(StrictModel):
    """One exact non-executable regular input transported into the guest."""

    schema_version: int = SCHEMA_VERSION
    relative_path: str
    payload_base64: str
    payload_digest: str
    size_bytes: int
    executable: bool = False
    profile: str = LINUX_VERIFIER_VM_INPUT_FILE_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _safe_relative_path(self.relative_path, "input relative_path")
        payload = _decode_base64(
            self.payload_base64,
            label="input payload_base64",
            maximum_bytes=MAX_VM_PROTOCOL_INPUT_FILE_BYTES,
        )
        _require_digest(self.payload_digest, "input payload_digest")
        if type(self.size_bytes) is not int or self.size_bytes < 0:
            raise SchemaValidationError("input size_bytes must be nonnegative")
        if self.size_bytes != len(payload) or sha256_digest(payload) != self.payload_digest:
            raise SchemaValidationError("input size/digest does not match exact bytes")
        if self.executable is not False:
            raise SchemaValidationError("VM inputs must be non-executable data files")
        _require_inert(self, LINUX_VERIFIER_VM_INPUT_FILE_PROFILE)

    @classmethod
    def from_payload(cls, relative_path: str, payload: bytes) -> "LinuxVerifierVMInputFile":
        if type(payload) is not bytes:
            raise TypeError("input payload must be exact bytes")
        return cls(
            relative_path=relative_path,
            payload_base64=_encode_base64(payload),
            payload_digest=sha256_digest(payload),
            size_bytes=len(payload),
        )

    @classmethod
    def from_path(
        cls,
        relative_path: str,
        source: Path,
    ) -> "LinuxVerifierVMInputFile":
        """Read one stable, non-executable regular source without following links."""

        if type(source) is not type(Path()):
            raise TypeError("input source must be an exact pathlib.Path")
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            descriptor = os.open(source, flags)
        except OSError as exc:
            raise VerifierVMProtocolError(
                "input source is missing, a symlink, or cannot be opened safely"
            ) from exc
        try:
            before = os.fstat(descriptor)
            if (
                not stat.S_ISREG(before.st_mode)
                or before.st_size < 0
                or before.st_size > MAX_VM_PROTOCOL_INPUT_FILE_BYTES
                or before.st_mode & 0o111
            ):
                raise VerifierVMProtocolError(
                    "input source must be a bounded non-executable regular file"
                )
            remaining = before.st_size
            chunks: list[bytes] = []
            while remaining:
                chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
                if not chunk:
                    raise VerifierVMProtocolError("input source was truncated")
                chunks.append(chunk)
                remaining -= len(chunk)
            if os.read(descriptor, 1):
                raise VerifierVMProtocolError("input source grew while being read")
            after = os.fstat(descriptor)
            stable = (
                "st_dev",
                "st_ino",
                "st_mode",
                "st_uid",
                "st_nlink",
                "st_size",
                "st_mtime_ns",
                "st_ctime_ns",
            )
            if any(getattr(before, name) != getattr(after, name) for name in stable):
                raise VerifierVMProtocolError("input source changed while being read")
        finally:
            os.close(descriptor)
        return cls.from_payload(relative_path, b"".join(chunks))

    @property
    def payload(self) -> bytes:
        return _decode_base64(
            self.payload_base64,
            label="input payload_base64",
            maximum_bytes=MAX_VM_PROTOCOL_INPUT_FILE_BYTES,
        )

    def identity_object(self) -> dict[str, object]:
        return {
            "relative_path": self.relative_path,
            "payload_digest": self.payload_digest,
            "size_bytes": self.size_bytes,
            "executable": False,
        }


def linux_verifier_vm_input_tree_digest(
    inputs: tuple[LinuxVerifierVMInputFile, ...],
) -> str:
    if type(inputs) is not tuple or any(type(item) is not LinuxVerifierVMInputFile for item in inputs):
        raise SchemaValidationError("input tree requires exact input file records")
    _require_sorted_paths(inputs, label="input tree")
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.linux-verifier-vm-input-tree/1",
                "files": [item.identity_object() for item in inputs],
            }
        )
    )


def linux_verifier_vm_input_blob_digests(
    inputs: tuple[LinuxVerifierVMInputFile, ...],
) -> tuple[str, ...]:
    return tuple(sorted({item.payload_digest for item in inputs}))


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMRequestEnvelope(StrictModel):
    """Canonical bounded image, request, and exact input bytes sent to a VM."""

    IDENTITY_FIELD: ClassVar[str] = "envelope_digest"

    schema_version: int = SCHEMA_VERSION
    envelope_digest: str = ""
    image_manifest_base64: str
    image_manifest_size: int
    image_manifest_digest: str
    request_base64: str
    request_size: int
    request_digest: str
    nonce: str
    command_registry_digest: str
    command_spec_digest: str
    input_tree_digest: str
    input_blob_digests: tuple[str, ...]
    inputs: tuple[LinuxVerifierVMInputFile, ...]
    profile: str = LINUX_VERIFIER_VM_REQUEST_ENVELOPE_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.envelope_digest, "envelope_digest", draft=True)
        for name in (
            "image_manifest_digest",
            "request_digest",
            "command_registry_digest",
            "command_spec_digest",
            "input_tree_digest",
        ):
            _require_digest(getattr(self, name), name)
        if type(self.nonce) is not str or _NONCE.fullmatch(self.nonce) is None or self.nonce == "0" * 64:
            raise SchemaValidationError("envelope nonce must be nonzero lowercase hex")
        image_bytes = _decode_base64(
            self.image_manifest_base64,
            label="image_manifest_base64",
            maximum_bytes=MAX_VM_PROTOCOL_BOOTSTRAP_BYTES,
        )
        request_bytes = _decode_base64(
            self.request_base64,
            label="request_base64",
            maximum_bytes=MAX_VM_PROTOCOL_REQUEST_BYTES,
        )
        if self.image_manifest_size != len(image_bytes) or self.request_size != len(request_bytes):
            raise SchemaValidationError("envelope embedded record sizes do not match bytes")
        image = LinuxVerifierVMImageManifest.from_bytes(image_bytes)
        request = LinuxVerifierVMRunRequest.from_bytes(request_bytes)
        if image.manifest_digest != self.image_manifest_digest:
            raise SchemaValidationError("envelope image digest differs from exact image bytes")
        if request.request_digest != self.request_digest:
            raise SchemaValidationError("envelope request digest differs from exact request bytes")
        request.require_for_image(image)
        if (
            request.image_manifest_digest != self.image_manifest_digest
            or request.nonce != self.nonce
            or image.command_registry_digest != self.command_registry_digest
            or request.command_spec_digest != self.command_spec_digest
            or request.input_tree_digest != self.input_tree_digest
            or request.input_blob_digests != self.input_blob_digests
        ):
            raise SchemaValidationError("envelope bindings differ from embedded image/request")
        if len(self.inputs) > MAX_VM_PROTOCOL_INPUT_FILES:
            raise SchemaValidationError("envelope has too many input files")
        if any(type(item) is not LinuxVerifierVMInputFile for item in self.inputs):
            raise SchemaValidationError("envelope inputs require exact input records")
        _require_sorted_paths(self.inputs, label="envelope inputs")
        if sum(item.size_bytes for item in self.inputs) > MAX_VM_PROTOCOL_INPUT_BYTES:
            raise SchemaValidationError("envelope input bytes exceed their aggregate cap")
        if linux_verifier_vm_input_tree_digest(self.inputs) != self.input_tree_digest:
            raise SchemaValidationError("envelope input tree identity does not match bytes")
        if linux_verifier_vm_input_blob_digests(self.inputs) != self.input_blob_digests:
            raise SchemaValidationError("envelope input blob identities do not match bytes")
        _require_inert(self, LINUX_VERIFIER_VM_REQUEST_ENVELOPE_PROFILE)

    @classmethod
    def bind(
        cls,
        image: LinuxVerifierVMImageManifest,
        request: LinuxVerifierVMRunRequest,
        inputs: tuple[LinuxVerifierVMInputFile, ...],
    ) -> "LinuxVerifierVMRequestEnvelope":
        if type(image) is not LinuxVerifierVMImageManifest or type(request) is not LinuxVerifierVMRunRequest:
            raise SchemaValidationError("envelope requires exact image and request records")
        image.require_valid_digest()
        request.require_for_image(image)
        if type(inputs) is not tuple:
            raise SchemaValidationError("envelope inputs must be a tuple")
        image_bytes = image.to_bytes()
        request_bytes = request.to_bytes()
        result = cls(
            image_manifest_base64=_encode_base64(image_bytes),
            image_manifest_size=len(image_bytes),
            image_manifest_digest=image.manifest_digest,
            request_base64=_encode_base64(request_bytes),
            request_size=len(request_bytes),
            request_digest=request.request_digest,
            nonce=request.nonce,
            command_registry_digest=image.command_registry_digest,
            command_spec_digest=request.command_spec_digest,
            input_tree_digest=request.input_tree_digest,
            input_blob_digests=request.input_blob_digests,
            inputs=inputs,
        ).with_digest()
        if len(result.to_bytes()) > MAX_VM_PROTOCOL_REQUEST_BYTES:
            raise SchemaValidationError("canonical envelope exceeds its wire byte cap")
        return result

    @property
    def image_manifest(self) -> LinuxVerifierVMImageManifest:
        return LinuxVerifierVMImageManifest.from_bytes(
            _decode_base64(
                self.image_manifest_base64,
                label="image_manifest_base64",
                maximum_bytes=MAX_VM_PROTOCOL_BOOTSTRAP_BYTES,
            )
        )

    @property
    def run_request(self) -> LinuxVerifierVMRunRequest:
        return LinuxVerifierVMRunRequest.from_bytes(
            _decode_base64(
                self.request_base64,
                label="request_base64",
                maximum_bytes=MAX_VM_PROTOCOL_REQUEST_BYTES,
            )
        )

    def to_bytes(self) -> bytes:
        return _canonical_record_bytes(self)

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LinuxVerifierVMRequestEnvelope":
        return _from_canonical_bytes(cls, payload, maximum_bytes=MAX_VM_PROTOCOL_REQUEST_BYTES)


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMRetainedFile(StrictModel):
    """One exact regular output retained in the guest response."""

    schema_version: int = SCHEMA_VERSION
    relative_path: str
    payload_base64: str
    payload_digest: str
    size_bytes: int
    executable: bool
    profile: str = LINUX_VERIFIER_VM_RETAINED_FILE_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _safe_relative_path(self.relative_path, "retained relative_path")
        payload = _decode_base64(
            self.payload_base64,
            label="retained payload_base64",
            maximum_bytes=MAX_VM_PROTOCOL_OUTPUT_FILE_BYTES,
        )
        _require_digest(self.payload_digest, "retained payload_digest")
        if type(self.size_bytes) is not int or self.size_bytes < 0:
            raise SchemaValidationError("retained size_bytes must be nonnegative")
        if self.size_bytes != len(payload) or sha256_digest(payload) != self.payload_digest:
            raise SchemaValidationError("retained size/digest does not match exact bytes")
        if type(self.executable) is not bool:
            raise SchemaValidationError("retained executable must be a boolean")
        _require_inert(self, LINUX_VERIFIER_VM_RETAINED_FILE_PROFILE)

    @classmethod
    def from_payload(
        cls, relative_path: str, payload: bytes, *, executable: bool
    ) -> "LinuxVerifierVMRetainedFile":
        if type(payload) is not bytes or type(executable) is not bool:
            raise TypeError("retained payload/executable types are inexact")
        return cls(
            relative_path=relative_path,
            payload_base64=_encode_base64(payload),
            payload_digest=sha256_digest(payload),
            size_bytes=len(payload),
            executable=executable,
        )

    @property
    def payload(self) -> bytes:
        return _decode_base64(
            self.payload_base64,
            label="retained payload_base64",
            maximum_bytes=MAX_VM_PROTOCOL_OUTPUT_FILE_BYTES,
        )

    def identity_object(self) -> dict[str, object]:
        return {
            "relative_path": self.relative_path,
            "payload_digest": self.payload_digest,
            "size_bytes": self.size_bytes,
            "executable": self.executable,
        }


def linux_verifier_vm_output_tree_digest(
    outputs: tuple[LinuxVerifierVMRetainedFile, ...],
) -> str:
    if type(outputs) is not tuple or any(type(item) is not LinuxVerifierVMRetainedFile for item in outputs):
        raise SchemaValidationError("output tree requires exact retained-file records")
    _require_sorted_paths(outputs, label="output tree")
    # Deliberately matches LinuxVerifierVMRunReceipt's output identity digest.
    return sha256_digest(canonical_json_bytes([item.identity_object() for item in outputs]))


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMBootEvidence(StrictModel):
    """Guest-observed fresh-boot identity; evidence, not attestation."""

    IDENTITY_FIELD: ClassVar[str] = "boot_evidence_digest"
    schema_version: int = SCHEMA_VERSION
    boot_evidence_digest: str = ""
    image_manifest_digest: str
    request_digest: str
    nonce: str
    boot_id: str
    kernel_release: str
    guest_agent_implementation_digest: str
    profile: str = LINUX_VERIFIER_VM_BOOT_EVIDENCE_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.boot_evidence_digest, "boot_evidence_digest", draft=True)
        for name in ("image_manifest_digest", "request_digest", "guest_agent_implementation_digest"):
            _require_digest(getattr(self, name), name)
        if type(self.nonce) is not str or _NONCE.fullmatch(self.nonce) is None or self.nonce == "0" * 64:
            raise SchemaValidationError("boot evidence nonce is invalid")
        if type(self.boot_id) is not str or _BOOT_ID.fullmatch(self.boot_id) is None:
            raise SchemaValidationError("boot evidence requires a canonical Linux boot UUID")
        if type(self.kernel_release) is not str or _SAFE_KERNEL_RELEASE.fullmatch(self.kernel_release) is None:
            raise SchemaValidationError("boot evidence kernel release is invalid")
        _require_inert(self, LINUX_VERIFIER_VM_BOOT_EVIDENCE_PROFILE)


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMCapabilitySnapshot(StrictModel):
    """Exact fields returned by one native V2 capability probe."""

    schema_version: int = SCHEMA_VERSION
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
    profile: str = LINUX_VERIFIER_VM_CAPABILITY_SNAPSHOT_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.report_type not in {
            "LocalExecutorV2CapabilityReport",
            "LocalExecutorV2Arm64CapabilityReport",
        }:
            raise SchemaValidationError("unsupported capability report type")
        if type(self.machine) is not str or not self.machine:
            raise SchemaValidationError("capability machine is invalid")
        if type(self.kernel_release) is not str or not self.kernel_release:
            raise SchemaValidationError("capability kernel release is invalid")
        if type(self.landlock_abi) is not int or self.landlock_abi < 0:
            raise SchemaValidationError("capability Landlock ABI is invalid")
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
                raise SchemaValidationError(f"capability {name} must be a boolean")
        _require_inert(self, LINUX_VERIFIER_VM_CAPABILITY_SNAPSHOT_PROFILE)

    @classmethod
    def from_report(
        cls,
        report: LocalExecutorV2CapabilityReport | LocalExecutorV2Arm64CapabilityReport,
    ) -> "LinuxVerifierVMCapabilitySnapshot":
        if type(report) not in (
            LocalExecutorV2CapabilityReport,
            LocalExecutorV2Arm64CapabilityReport,
        ):
            raise VerifierVMProtocolError("guest received an inexact capability report")
        return cls(
            report_type=type(report).__name__,
            **asdict(report),
            enforceable=report.enforceable,
        )

    @property
    def digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.to_dict()))


def _capability_evidence_digest(
    *,
    envelope: LinuxVerifierVMRequestEnvelope,
    executor_implementation_digest: str,
    executor_configuration_digest: str,
    environment_manifest_digest: str,
    toolchain_manifest_digest: str,
    before: LinuxVerifierVMCapabilitySnapshot,
    after: LinuxVerifierVMCapabilitySnapshot,
) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.linux-verifier-vm-capability-evidence/1",
                "image_manifest_digest": envelope.image_manifest_digest,
                "request_digest": envelope.request_digest,
                "envelope_digest": envelope.envelope_digest,
                "nonce": envelope.nonce,
                "executor_implementation_digest": executor_implementation_digest,
                "executor_configuration_digest": executor_configuration_digest,
                "environment_manifest_digest": environment_manifest_digest,
                "toolchain_manifest_digest": toolchain_manifest_digest,
                "before": before.to_dict(),
                "after": after.to_dict(),
                "authority_effect": NO_AUTHORITY,
            }
        )
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMSetupEvidence(StrictModel):
    """Guest linkage for the one exact executor invocation."""

    IDENTITY_FIELD: ClassVar[str] = "setup_evidence_digest"
    schema_version: int = SCHEMA_VERSION
    setup_evidence_digest: str = ""
    image_manifest_digest: str
    request_digest: str
    envelope_digest: str
    nonce: str
    command_registry_digest: str
    command_spec_digest: str
    executor_implementation_digest: str
    executor_configuration_digest: str
    environment_manifest_digest: str
    toolchain_manifest_digest: str
    capability_evidence_digest: str
    execution_result_digest: str
    execution_attempted: bool
    executor_reported_status: VerifierVMExitStatus
    isolation_backend: str
    profile: str = LINUX_VERIFIER_VM_SETUP_EVIDENCE_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.setup_evidence_digest, "setup_evidence_digest", draft=True)
        for name in (
            "image_manifest_digest",
            "request_digest",
            "envelope_digest",
            "command_registry_digest",
            "command_spec_digest",
            "executor_implementation_digest",
            "executor_configuration_digest",
            "environment_manifest_digest",
            "toolchain_manifest_digest",
            "capability_evidence_digest",
            "execution_result_digest",
        ):
            _require_digest(getattr(self, name), name)
        if type(self.nonce) is not str or _NONCE.fullmatch(self.nonce) is None or self.nonce == "0" * 64:
            raise SchemaValidationError("setup evidence nonce is invalid")
        if self.execution_attempted is not True:
            raise SchemaValidationError("returned setup evidence requires one attempted execution")
        if type(self.isolation_backend) is not str or not self.isolation_backend:
            raise SchemaValidationError("setup evidence isolation backend is invalid")
        _require_inert(self, LINUX_VERIFIER_VM_SETUP_EVIDENCE_PROFILE)


def _execution_result_digest(
    result: ExecutionResult,
    outputs: tuple[LinuxVerifierVMRetainedFile, ...],
) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": "proofgraph.linux-verifier-vm-execution-result/1",
                "exit_code": result.exit_code,
                "exit_status": result.exit_status,
                "stdout_digest": sha256_digest(result.stdout),
                "stdout_size": len(result.stdout),
                "stderr_digest": sha256_digest(result.stderr),
                "stderr_size": len(result.stderr),
                "wall_time_seconds": result.wall_time_seconds,
                "timed_out": result.timed_out,
                "peak_memory_bytes": result.peak_memory_bytes,
                "isolation_backend": result.isolation_backend,
                "output_tree_digest": linux_verifier_vm_output_tree_digest(outputs),
                "outputs": [item.identity_object() for item in outputs],
                "authority_effect": NO_AUTHORITY,
            }
        )
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMGuestResponse(StrictModel):
    """Canonical exact bytes and inert evidence returned by one fresh guest."""

    IDENTITY_FIELD: ClassVar[str] = "response_digest"
    schema_version: int = SCHEMA_VERSION
    response_digest: str = ""
    image_manifest_digest: str
    request_digest: str
    envelope_digest: str
    nonce: str
    boot_evidence: LinuxVerifierVMBootEvidence
    guest_agent_implementation_digest: str
    executor_implementation_digest: str
    executor_configuration_digest: str
    environment_manifest_digest: str
    toolchain_manifest_digest: str
    command_registry_digest: str
    command_spec_digest: str
    capability_before: LinuxVerifierVMCapabilitySnapshot
    capability_after: LinuxVerifierVMCapabilitySnapshot
    capability_evidence_digest: str
    setup_evidence: LinuxVerifierVMSetupEvidence
    exit_status: VerifierVMExitStatus
    exit_code: int | None = None
    timed_out: bool
    wall_time_seconds: float
    peak_memory_bytes: int | None = None
    isolation_backend: str
    stdout_base64: str
    stdout_digest: str
    stdout_size: int
    stderr_base64: str
    stderr_digest: str
    stderr_size: int
    output_tree_digest: str
    outputs: tuple[LinuxVerifierVMRetainedFile, ...]
    profile: str = LINUX_VERIFIER_VM_GUEST_RESPONSE_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.response_digest, "response_digest", draft=True)
        for name in (
            "image_manifest_digest",
            "request_digest",
            "envelope_digest",
            "guest_agent_implementation_digest",
            "executor_implementation_digest",
            "executor_configuration_digest",
            "environment_manifest_digest",
            "toolchain_manifest_digest",
            "command_registry_digest",
            "command_spec_digest",
            "capability_evidence_digest",
            "stdout_digest",
            "stderr_digest",
            "output_tree_digest",
        ):
            _require_digest(getattr(self, name), name)
        if type(self.nonce) is not str or _NONCE.fullmatch(self.nonce) is None or self.nonce == "0" * 64:
            raise SchemaValidationError("guest response nonce is invalid")
        if type(self.boot_evidence) is not LinuxVerifierVMBootEvidence:
            raise SchemaValidationError("guest response requires exact boot evidence")
        self.boot_evidence.require_valid_digest()
        if type(self.capability_before) is not LinuxVerifierVMCapabilitySnapshot or type(self.capability_after) is not LinuxVerifierVMCapabilitySnapshot:
            raise SchemaValidationError("guest response requires exact capability snapshots")
        if type(self.setup_evidence) is not LinuxVerifierVMSetupEvidence:
            raise SchemaValidationError("guest response requires exact setup evidence")
        self.setup_evidence.require_valid_digest()
        stdout = _decode_base64(
            self.stdout_base64,
            label="stdout_base64",
            maximum_bytes=MAX_VM_PROTOCOL_STDOUT_BYTES,
        )
        stderr = _decode_base64(
            self.stderr_base64,
            label="stderr_base64",
            maximum_bytes=MAX_VM_PROTOCOL_STDERR_BYTES,
        )
        if (
            self.stdout_size != len(stdout)
            or self.stderr_size != len(stderr)
            or self.stdout_digest != sha256_digest(stdout)
            or self.stderr_digest != sha256_digest(stderr)
        ):
            raise SchemaValidationError("guest response stream identities differ from bytes")
        if type(self.timed_out) is not bool:
            raise SchemaValidationError("guest response timed_out must be a boolean")
        if isinstance(self.wall_time_seconds, bool) or not isinstance(self.wall_time_seconds, (int, float)) or not math.isfinite(self.wall_time_seconds) or self.wall_time_seconds < 0:
            raise SchemaValidationError("guest response wall time must be finite and nonnegative")
        if self.peak_memory_bytes is not None and (type(self.peak_memory_bytes) is not int or self.peak_memory_bytes < 0):
            raise SchemaValidationError("guest response peak memory must be nonnegative or omitted")
        if self.exit_code is not None and type(self.exit_code) is not int:
            raise SchemaValidationError("guest response exit code must be integer or omitted")
        if self.exit_status is VerifierVMExitStatus.SUCCEEDED and (self.exit_code != 0 or self.timed_out):
            raise SchemaValidationError("succeeded response requires exit code zero")
        if self.exit_status is VerifierVMExitStatus.FAILED and (self.exit_code is None or self.exit_code <= 0 or self.timed_out):
            raise SchemaValidationError("failed response requires a positive exit code")
        if self.exit_status is VerifierVMExitStatus.SIGNALED and (self.exit_code is None or self.exit_code >= 0 or self.timed_out):
            raise SchemaValidationError("signaled response requires a negative exit code")
        if self.exit_status is VerifierVMExitStatus.TIMED_OUT and not self.timed_out:
            raise SchemaValidationError("timed-out response requires timed_out=true")
        if self.timed_out and self.exit_status is not VerifierVMExitStatus.TIMED_OUT:
            raise SchemaValidationError("timed_out=true requires timed_out status")
        if type(self.isolation_backend) is not str or not self.isolation_backend:
            raise SchemaValidationError("guest response isolation backend is invalid")
        if any(type(item) is not LinuxVerifierVMRetainedFile for item in self.outputs):
            raise SchemaValidationError("guest response outputs require exact retained files")
        _require_sorted_paths(self.outputs, label="guest response outputs")
        if linux_verifier_vm_output_tree_digest(self.outputs) != self.output_tree_digest:
            raise SchemaValidationError("guest response output tree identity differs from bytes")
        _require_inert(self, LINUX_VERIFIER_VM_GUEST_RESPONSE_PROFILE)

    @property
    def stdout(self) -> bytes:
        return _decode_base64(
            self.stdout_base64,
            label="stdout_base64",
            maximum_bytes=MAX_VM_PROTOCOL_STDOUT_BYTES,
        )

    @property
    def stderr(self) -> bytes:
        return _decode_base64(
            self.stderr_base64,
            label="stderr_base64",
            maximum_bytes=MAX_VM_PROTOCOL_STDERR_BYTES,
        )

    def require_for(self, envelope: LinuxVerifierVMRequestEnvelope) -> None:
        self.require_valid_digest()
        if type(envelope) is not LinuxVerifierVMRequestEnvelope:
            raise SchemaValidationError("guest response requires an exact request envelope")
        envelope.require_valid_digest()
        request = envelope.run_request
        image = envelope.image_manifest
        if (
            self.environment_manifest_digest != image.environment_manifest_digest
            or self.toolchain_manifest_digest != image.toolchain_manifest_digest
        ):
            raise SchemaValidationError(
                "guest response environment identities differ from its image"
            )
        expected = (
            envelope.image_manifest_digest,
            envelope.request_digest,
            envelope.envelope_digest,
            envelope.nonce,
            envelope.command_registry_digest,
            envelope.command_spec_digest,
        )
        observed = (
            self.image_manifest_digest,
            self.request_digest,
            self.envelope_digest,
            self.nonce,
            self.command_registry_digest,
            self.command_spec_digest,
        )
        if observed != expected:
            raise SchemaValidationError("guest response names a different request envelope")
        boot = self.boot_evidence
        if (
            boot.image_manifest_digest,
            boot.request_digest,
            boot.nonce,
            boot.guest_agent_implementation_digest,
        ) != (
            envelope.image_manifest_digest,
            envelope.request_digest,
            envelope.nonce,
            self.guest_agent_implementation_digest,
        ):
            raise SchemaValidationError("boot evidence is not bound to this response")
        expected_capability = _capability_evidence_digest(
            envelope=envelope,
            executor_implementation_digest=self.executor_implementation_digest,
            executor_configuration_digest=self.executor_configuration_digest,
            environment_manifest_digest=self.environment_manifest_digest,
            toolchain_manifest_digest=self.toolchain_manifest_digest,
            before=self.capability_before,
            after=self.capability_after,
        )
        if self.capability_evidence_digest != expected_capability:
            raise SchemaValidationError("capability evidence binding is invalid")
        setup = self.setup_evidence
        setup_expected = (
            envelope.image_manifest_digest,
            envelope.request_digest,
            envelope.envelope_digest,
            envelope.nonce,
            envelope.command_registry_digest,
            envelope.command_spec_digest,
            self.executor_implementation_digest,
            self.executor_configuration_digest,
            self.environment_manifest_digest,
            self.toolchain_manifest_digest,
            self.capability_evidence_digest,
            self.exit_status,
            self.isolation_backend,
        )
        setup_observed = (
            setup.image_manifest_digest,
            setup.request_digest,
            setup.envelope_digest,
            setup.nonce,
            setup.command_registry_digest,
            setup.command_spec_digest,
            setup.executor_implementation_digest,
            setup.executor_configuration_digest,
            setup.environment_manifest_digest,
            setup.toolchain_manifest_digest,
            setup.capability_evidence_digest,
            setup.executor_reported_status,
            setup.isolation_backend,
        )
        if setup_observed != setup_expected:
            raise SchemaValidationError("setup evidence is not bound to this response")
        result = ExecutionResult(
            exit_code=self.exit_code,
            exit_status=self.exit_status.value,
            stdout=self.stdout,
            stderr=self.stderr,
            wall_time_seconds=float(self.wall_time_seconds),
            timed_out=self.timed_out,
            peak_memory_bytes=self.peak_memory_bytes,
            isolation_backend=self.isolation_backend,
            output_paths=(),
        )
        if setup.execution_result_digest != _execution_result_digest(result, self.outputs):
            raise SchemaValidationError("setup evidence does not bind retained result bytes")
        if self.stdout_size > request.max_stdout_bytes or self.stderr_size > request.max_stderr_bytes:
            raise SchemaValidationError("guest response streams exceed request limits")
        if len(self.outputs) > request.max_output_files:
            raise SchemaValidationError("guest response outputs exceed request limits")
        if any(
            item.size_bytes > request.max_output_file_bytes for item in self.outputs
        ):
            raise SchemaValidationError(
                "guest response output exceeds the request per-file limit"
            )
        if (
            sum(item.size_bytes for item in self.outputs)
            > request.max_aggregate_output_bytes
        ):
            raise SchemaValidationError("guest response outputs exceed request limits")

    def to_bytes(self) -> bytes:
        payload = _canonical_record_bytes(self)
        if len(payload) > MAX_VM_PROTOCOL_RESPONSE_BYTES:
            raise SchemaValidationError("canonical guest response exceeds its wire cap")
        return payload

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LinuxVerifierVMGuestResponse":
        return _from_canonical_bytes(
            cls,
            payload,
            maximum_bytes=MAX_VM_PROTOCOL_RESPONSE_BYTES,
            allow_finite_floats=True,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMExecutableBootstrap(StrictModel):
    """Image-owned path and digest used to construct one exact executor."""

    schema_version: int = SCHEMA_VERSION
    alias: str
    path: str
    digest: str
    runtime_read_paths: tuple[str, ...]
    runtime_execute_paths: tuple[str, ...] = ()
    profile: str = LINUX_VERIFIER_VM_EXECUTABLE_BOOTSTRAP_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        if _SAFE_ALIAS.fullmatch(self.alias) is None:
            raise SchemaValidationError("bootstrap executable alias is unsafe")
        _safe_absolute_path(self.path, "bootstrap executable path")
        _require_digest(self.digest, "bootstrap executable digest")
        for label, values, maximum in (
            ("runtime read paths", self.runtime_read_paths, 4096),
            ("runtime execute paths", self.runtime_execute_paths, 8),
        ):
            if type(values) is not tuple or len(values) > maximum:
                raise SchemaValidationError(f"bootstrap {label} exceed their cap")
            for value in values:
                _safe_absolute_path(value, f"bootstrap {label}")
            if values != tuple(sorted(set(values))):
                raise SchemaValidationError(
                    f"bootstrap {label} must be sorted and unique"
                )
        _require_inert(self, LINUX_VERIFIER_VM_EXECUTABLE_BOOTSTRAP_PROFILE)


@dataclass(frozen=True, slots=True, kw_only=True)
class LinuxVerifierVMGuestBootstrap(StrictModel):
    """Content-addressed local guest startup configuration.

    A VM image binds this digest through ``runtime_manifest_digest``.  The
    bootstrap intentionally contains no image manifest, avoiding a digest
    cycle; the exact image manifest arrives inside the request envelope.
    """

    IDENTITY_FIELD: ClassVar[str] = "bootstrap_digest"
    schema_version: int = SCHEMA_VERSION
    bootstrap_digest: str = ""
    architecture: str
    command_registry: LinuxVerifierVMCommandRegistry
    environment_manifest: VerificationEnvironmentManifestV2
    expected_executor_configuration_digest: str
    executable_bindings: tuple[LinuxVerifierVMExecutableBootstrap, ...]
    system_read_paths: tuple[str, ...]
    execution_roots: tuple[str, ...]
    scratch_root: str
    executor_policy: Mapping[str, int]
    guest_port: int
    profile: str = LINUX_VERIFIER_VM_GUEST_BOOTSTRAP_PROFILE
    authority_effect: str = NO_AUTHORITY
    qualification_created: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.bootstrap_digest, "bootstrap_digest", draft=True)
        _require_digest(
            self.expected_executor_configuration_digest,
            "expected_executor_configuration_digest",
        )
        if self.architecture not in {"x86_64", "aarch64"}:
            raise SchemaValidationError("bootstrap architecture is unsupported")
        if type(self.command_registry) is not LinuxVerifierVMCommandRegistry:
            raise SchemaValidationError("bootstrap requires an exact command registry")
        self.command_registry.require_valid_digest()
        if type(self.environment_manifest) is not VerificationEnvironmentManifestV2:
            raise SchemaValidationError(
                "bootstrap requires an exact verification environment manifest"
            )
        self.environment_manifest.require_valid_digest()
        if self.environment_manifest.architecture != self.architecture:
            raise SchemaValidationError(
                "bootstrap environment architecture differs from bootstrap"
            )
        if not self.executable_bindings or any(type(item) is not LinuxVerifierVMExecutableBootstrap for item in self.executable_bindings):
            raise SchemaValidationError("bootstrap requires exact executable bindings")
        aliases = tuple(item.alias for item in self.executable_bindings)
        if aliases != tuple(sorted(set(aliases))):
            raise SchemaValidationError("bootstrap executable bindings must be alias-sorted and unique")
        for name, values, nonempty in (
            ("system_read_paths", self.system_read_paths, False),
            ("execution_roots", self.execution_roots, True),
        ):
            if (
                type(values) is not tuple
                or (nonempty and not values)
                or values != tuple(sorted(set(values)))
            ):
                qualifier = "nonempty, " if nonempty else ""
                raise SchemaValidationError(
                    f"bootstrap {name} must be {qualifier}sorted, and unique"
                )
            for value in values:
                _safe_absolute_path(value, f"bootstrap {name}")
        _safe_absolute_path(self.scratch_root, "bootstrap scratch_root")
        if self.scratch_root not in self.execution_roots:
            raise SchemaValidationError("bootstrap scratch root must be an execution root")
        policy_names = {field.name for field in fields(LocalExecutorV2Policy)}
        if set(self.executor_policy) != policy_names:
            raise SchemaValidationError("bootstrap executor policy has an inexact field set")
        if any(type(value) is not int or value <= 0 for value in self.executor_policy.values()):
            raise SchemaValidationError("bootstrap executor policy values must be positive integers")
        # Run the policy's relational validation now as well as during startup.
        try:
            LocalExecutorV2Policy(**dict(self.executor_policy))
        except SchemaError as exc:
            raise SchemaValidationError(
                "bootstrap executor policy is internally inconsistent"
            ) from exc
        if type(self.guest_port) is not int or not 1024 <= self.guest_port <= (1 << 32) - 1:
            raise SchemaValidationError("bootstrap guest port is outside its range")
        _require_inert(self, LINUX_VERIFIER_VM_GUEST_BOOTSTRAP_PROFILE)

    def to_bytes(self) -> bytes:
        payload = _canonical_record_bytes(self)
        if len(payload) > MAX_VM_PROTOCOL_BOOTSTRAP_BYTES:
            raise SchemaValidationError("guest bootstrap exceeds its byte cap")
        return payload

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LinuxVerifierVMGuestBootstrap":
        return _from_canonical_bytes(cls, payload, maximum_bytes=MAX_VM_PROTOCOL_BOOTSTRAP_BYTES)

    def build_agent(self) -> "LinuxVerifierVMGuestAgent":
        executor_type = LocalExecutorV2 if self.architecture == "x86_64" else LocalExecutorV2Arm64
        bindings = {
            item.alias: ExecutableBindingV2(
                path=Path(item.path),
                digest=item.digest,
                runtime_read_paths=tuple(Path(path) for path in item.runtime_read_paths),
                runtime_execute_paths=tuple(
                    Path(path) for path in item.runtime_execute_paths
                ),
            )
            for item in self.executable_bindings
        }
        executor = executor_type(
            executable_bindings=bindings,
            system_read_paths=tuple(Path(path) for path in self.system_read_paths),
            execution_roots=tuple(Path(path) for path in self.execution_roots),
            policy=LocalExecutorV2Policy(**dict(self.executor_policy)),
        )
        if executor.configuration_digest != self.expected_executor_configuration_digest:
            raise VerifierVMProtocolError("bootstrapped executor configuration digest differs")
        return LinuxVerifierVMGuestAgent(
            command_registry=self.command_registry,
            environment_manifest=self.environment_manifest,
            executor=executor,
            scratch_root=Path(self.scratch_root),
            bootstrap_digest=self.bootstrap_digest,
        )


def guest_agent_implementation_digest() -> str:
    """Identify the exact Python source closure of this guest protocol."""

    module_root = Path(__file__).resolve().parent
    repository_root = module_root.parents[1]
    guest_entry = repository_root / "tools" / "proofgraph_verifier_vm_guest.py"
    source_paths = (
        module_root / "verifier_vm_protocol.py",
        module_root / "verifier_vm.py",
        module_root / "executor_v2.py",
        module_root / "_executor_v2_worker.py",
        module_root / "canonical.py",
        module_root / "errors.py",
        module_root / "models.py",
        module_root / "interfaces.py",
        module_root / "verification_environment_v2.py",
        module_root / "verifier_vm_enrollment_v2.py",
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
                "profile": "proofgraph.linux-verifier-vm-guest-implementation/1",
                "source_digests": identities,
            }
        )
    )


def _local_executor_interface_digest() -> str:
    """Match the stable V2 executor-interface identity without authority imports."""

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


def _native_linux_machine() -> str:
    if platform.system() != "Linux":
        raise VerifierVMProtocolError("verifier VM guest requires native Linux")
    machine = os.uname().machine
    if machine not in {"x86_64", "aarch64"}:
        raise VerifierVMProtocolError("verifier VM guest architecture is unsupported")
    return machine


def _read_boot_id() -> str:
    path = Path("/proc/sys/kernel/random/boot_id")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise VerifierVMProtocolError("cannot read the Linux boot ID safely") from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise VerifierVMProtocolError("Linux boot ID source is not regular")
        payload = os.read(descriptor, 65)
        if len(payload) > 64 or os.read(descriptor, 1):
            raise VerifierVMProtocolError("Linux boot ID exceeds its byte cap")
    finally:
        os.close(descriptor)
    try:
        value = payload.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise VerifierVMProtocolError("Linux boot ID is not ASCII") from exc
    if _BOOT_ID.fullmatch(value) is None:
        raise VerifierVMProtocolError("Linux boot ID is not canonical")
    return value


def _require_private_scratch_root(path: Path) -> Path:
    if type(path) is not type(Path()) or not path.is_absolute():
        raise VerifierVMProtocolError("guest scratch root must be an exact absolute Path")
    try:
        metadata = path.stat(follow_symlinks=False)
    except OSError as exc:
        raise VerifierVMProtocolError("guest scratch root is unavailable") from exc
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.geteuid()
        or metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
    ):
        raise VerifierVMProtocolError("guest scratch root must be private and current-user-owned")
    return path.resolve(strict=True)


def _require_owner_writable_job_root(path: Path) -> None:
    """Prove the guest job parent is DAC-writable before isolation testing.

    The undeclared-write qualification probe targets a sibling of the output
    directory.  This precondition demonstrates that ordinary owner DAC would
    permit that write, so a denial by the target is evidence of the executor's
    Landlock policy rather than an accidentally unwritable parent directory.
    """

    directory_descriptor = -1
    control_descriptor = -1
    control_created = False
    directory_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    directory_flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    control_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    control_flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        directory_descriptor = os.open(path, directory_flags)
        directory_identity = os.fstat(directory_descriptor)
        if (
            not stat.S_ISDIR(directory_identity.st_mode)
            or stat.S_IMODE(directory_identity.st_mode) != 0o700
            or directory_identity.st_uid != os.geteuid()
            or directory_identity.st_gid != os.getegid()
        ):
            raise VerifierVMProtocolError(
                "guest job root is not exact mode-0700 current-user storage"
            )
        control_descriptor = os.open(
            _JOB_ROOT_WRITE_CONTROL_NAME,
            control_flags,
            0o600,
            dir_fd=directory_descriptor,
        )
        control_created = True
        before = os.fstat(control_descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or stat.S_IMODE(before.st_mode) != 0o600
            or before.st_uid != os.geteuid()
            or before.st_gid != os.getegid()
            or before.st_nlink != 1
            or before.st_size != 0
        ):
            raise VerifierVMProtocolError(
                "guest job-root write control has an unsafe identity"
            )
        written = os.write(control_descriptor, _JOB_ROOT_WRITE_CONTROL_PAYLOAD)
        if written != len(_JOB_ROOT_WRITE_CONTROL_PAYLOAD):
            raise VerifierVMProtocolError(
                "short write while proving guest job-root owner access"
            )
        after = os.fstat(control_descriptor)
        if (
            (after.st_dev, after.st_ino, after.st_uid, after.st_gid, after.st_nlink)
            != (before.st_dev, before.st_ino, before.st_uid, before.st_gid, 1)
            or not stat.S_ISREG(after.st_mode)
            or stat.S_IMODE(after.st_mode) != 0o600
            or after.st_size != len(_JOB_ROOT_WRITE_CONTROL_PAYLOAD)
        ):
            raise VerifierVMProtocolError(
                "guest job-root write control changed during its proof"
            )
        closing_descriptor = control_descriptor
        control_descriptor = -1
        os.close(closing_descriptor)
        path_identity = os.stat(
            _JOB_ROOT_WRITE_CONTROL_NAME,
            dir_fd=directory_descriptor,
            follow_symlinks=False,
        )
        if (
            (path_identity.st_dev, path_identity.st_ino)
            != (after.st_dev, after.st_ino)
            or not stat.S_ISREG(path_identity.st_mode)
            or path_identity.st_nlink != 1
        ):
            raise VerifierVMProtocolError(
                "guest job-root write control path changed before unlink"
            )
        os.unlink(_JOB_ROOT_WRITE_CONTROL_NAME, dir_fd=directory_descriptor)
        control_created = False
        try:
            os.stat(
                _JOB_ROOT_WRITE_CONTROL_NAME,
                dir_fd=directory_descriptor,
                follow_symlinks=False,
            )
        except FileNotFoundError:
            pass
        else:
            raise VerifierVMProtocolError(
                "guest job-root write control survived unlink"
            )
        closing_directory = directory_descriptor
        directory_descriptor = -1
        os.close(closing_directory)
    except VerifierVMProtocolError:
        raise
    except OSError as exc:
        raise VerifierVMProtocolError(
            "guest job root is not provably owner-writable"
        ) from exc
    finally:
        if control_descriptor >= 0:
            try:
                os.close(control_descriptor)
            except OSError:
                pass
        if control_created and directory_descriptor >= 0:
            try:
                os.unlink(
                    _JOB_ROOT_WRITE_CONTROL_NAME,
                    dir_fd=directory_descriptor,
                )
            except OSError:
                pass
        if directory_descriptor >= 0:
            try:
                os.close(directory_descriptor)
            except OSError:
                pass


def _write_staged_input(root: Path, item: LinuxVerifierVMInputFile) -> Path:
    relative = PurePosixPath(item.relative_path)
    cursor = root
    for part in relative.parts[:-1]:
        cursor = cursor / part
        try:
            cursor.mkdir(mode=0o700)
        except FileExistsError:
            metadata = cursor.stat(follow_symlinks=False)
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
                raise VerifierVMProtocolError("staged input parent is not a safe directory")
        os.chmod(cursor, 0o700)
    target = root.joinpath(*relative.parts)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(target, flags, 0o600)
    except OSError as exc:
        raise VerifierVMProtocolError("cannot create a private staged input") from exc
    try:
        payload = item.payload
        view = memoryview(payload)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:
                raise VerifierVMProtocolError("short write while staging VM input")
            view = view[written:]
        os.fsync(descriptor)
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid() or metadata.st_nlink != 1:
            raise VerifierVMProtocolError("staged VM input has an unsafe identity")
        os.fchmod(descriptor, 0o400)
    finally:
        os.close(descriptor)
    return target


def _make_staged_tree_removable(root: Path) -> None:
    """Restore owner-write on guest-created input directories for disposal."""

    try:
        root_metadata = root.stat(follow_symlinks=False)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise VerifierVMProtocolError("cannot inspect staged input during cleanup") from exc
    if stat.S_ISLNK(root_metadata.st_mode) or not stat.S_ISDIR(root_metadata.st_mode):
        raise VerifierVMProtocolError("staged input root changed before cleanup")
    directories: list[Path] = []
    for directory, child_names, _file_names in os.walk(
        root,
        topdown=True,
        followlinks=False,
    ):
        current = Path(directory)
        directories.append(current)
        for name in child_names:
            child = current / name
            metadata = child.stat(follow_symlinks=False)
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
                raise VerifierVMProtocolError(
                    "staged input directory changed before cleanup"
                )
    flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    for directory in reversed(directories):
        try:
            descriptor = os.open(directory, flags)
        except OSError as exc:
            raise VerifierVMProtocolError(
                "cannot open staged input directory for cleanup"
            ) from exc
        try:
            os.fchmod(descriptor, 0o700)
        finally:
            os.close(descriptor)


def _read_regular_output(path: Path, root: Path, *, maximum_bytes: int) -> LinuxVerifierVMRetainedFile:
    try:
        relative = path.relative_to(root).as_posix()
    except ValueError as exc:
        raise VerifierVMProtocolError("executor returned an output outside its root") from exc
    _safe_relative_path(relative, "executor output path")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise VerifierVMProtocolError("cannot open executor output safely") from exc
    try:
        before = os.fstat(descriptor)
        if (
            not stat.S_ISREG(before.st_mode)
            or before.st_uid != os.geteuid()
            or before.st_nlink != 1
            or before.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
            or before.st_size < 0
            or before.st_size > maximum_bytes
        ):
            raise VerifierVMProtocolError("executor output has an unsafe identity or size")
        remaining = before.st_size
        chunks: list[bytes] = []
        while remaining:
            chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
            if not chunk:
                raise VerifierVMProtocolError("executor output was truncated")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise VerifierVMProtocolError("executor output grew while being read")
        after = os.fstat(descriptor)
        stable = ("st_dev", "st_ino", "st_mode", "st_uid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
        if any(getattr(before, name) != getattr(after, name) for name in stable):
            raise VerifierVMProtocolError("executor output changed while being read")
    finally:
        os.close(descriptor)
    return LinuxVerifierVMRetainedFile.from_payload(
        relative,
        b"".join(chunks),
        executable=bool(before.st_mode & 0o111),
    )


def _capture_outputs(
    root: Path,
    result: ExecutionResult,
    request: LinuxVerifierVMRunRequest,
) -> tuple[LinuxVerifierVMRetainedFile, ...]:
    discovered: list[Path] = []
    stack = [root]
    entries = 0
    while stack:
        directory = stack.pop()
        try:
            children = sorted(os.scandir(directory), key=lambda item: item.name)
        except OSError as exc:
            raise VerifierVMProtocolError("cannot scan executor output tree") from exc
        for child in children:
            entries += 1
            if entries > request.max_output_files * 64 + 64:
                raise VerifierVMProtocolError("executor output tree exceeds its entry cap")
            metadata = child.stat(follow_symlinks=False)
            if stat.S_ISLNK(metadata.st_mode):
                raise VerifierVMProtocolError("executor output contains a symlink")
            if metadata.st_uid != os.geteuid() or metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                raise VerifierVMProtocolError("executor output is unowned or shared-writable")
            candidate = Path(child.path)
            if stat.S_ISDIR(metadata.st_mode):
                stack.append(candidate)
            elif stat.S_ISREG(metadata.st_mode):
                discovered.append(candidate)
            else:
                raise VerifierVMProtocolError("executor output contains a special file")
    declared = tuple(sorted(path.resolve(strict=True) for path in result.output_paths))
    observed = tuple(sorted(path.resolve(strict=True) for path in discovered))
    if declared != observed or len(observed) > request.max_output_files:
        raise VerifierVMProtocolError("executor output listing is incomplete or exceeds its cap")
    captured = tuple(
        sorted(
            (
                _read_regular_output(
                    path,
                    root,
                    maximum_bytes=request.max_output_file_bytes,
                )
                for path in observed
            ),
            key=lambda item: item.relative_path,
        )
    )
    if (
        sum(item.size_bytes for item in captured)
        > request.max_aggregate_output_bytes
    ):
        raise VerifierVMProtocolError(
            "executor outputs exceed the request aggregate byte cap"
        )
    _require_sorted_paths(captured, label="captured outputs")
    return captured


def _exit_status(value: str) -> VerifierVMExitStatus:
    try:
        return VerifierVMExitStatus(value)
    except (TypeError, ValueError) as exc:
        raise VerifierVMProtocolError("executor returned an unknown exit status") from exc


def _require_executor_manifest_coverage(
    *,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
    alias: str,
    environment: VerificationEnvironmentManifestV2,
) -> None:
    """Require every guest-readable/executable regular file in the manifest."""

    try:
        executor.executable_binding(alias)
        inventory = executor.critical_file_inventory(alias)
    except (AttributeError, IsolationError, SchemaError, ValueError) as exc:
        raise VerifierVMProtocolError(
            "locked VM command has no exact executor binding"
        ) from exc
    declared = {item.absolute_path: item for item in environment.critical_files}
    for critical in inventory:
        observed = declared.get(critical.path.as_posix())
        if (
            observed is None
            or observed.content_digest != critical.digest
            or observed.executable != critical.executable
        ):
            raise VerifierVMProtocolError(
                "guest executor critical file is absent or differs from its "
                "environment manifest"
            )


class LinuxVerifierVMGuestAgent:
    """One-shot native Linux guest core; this object has no authority effect."""

    authority_effect = NO_AUTHORITY
    qualification_created = False
    closure_created = False
    authoritative_status_created = False

    def __init__(
        self,
        *,
        command_registry: LinuxVerifierVMCommandRegistry,
        environment_manifest: VerificationEnvironmentManifestV2,
        executor: LocalExecutorV2 | LocalExecutorV2Arm64,
        scratch_root: Path,
        bootstrap_digest: str,
    ) -> None:
        if type(command_registry) is not LinuxVerifierVMCommandRegistry:
            raise VerifierVMProtocolError("guest requires an exact command registry")
        command_registry.require_valid_digest()
        if type(environment_manifest) is not VerificationEnvironmentManifestV2:
            raise VerifierVMProtocolError(
                "guest requires an exact verification environment manifest"
            )
        environment_manifest.require_valid_digest()
        if type(executor) not in (LocalExecutorV2, LocalExecutorV2Arm64):
            raise VerifierVMProtocolError("guest requires an exact native V2 executor")
        _require_digest(bootstrap_digest, "guest bootstrap_digest")
        executor._require_sealed_configuration()
        self.command_registry = command_registry
        self.environment_manifest = environment_manifest
        self.executor = executor
        self.scratch_root = _require_private_scratch_root(scratch_root)
        self.bootstrap_digest = bootstrap_digest
        self._consumed = False

    def process_envelope_bytes(self, payload: bytes) -> bytes:
        if self._consumed:
            raise VerifierVMProtocolError("fresh VM guest accepts exactly one request")
        self._consumed = True
        try:
            envelope = LinuxVerifierVMRequestEnvelope.from_bytes(payload)
            response = self.execute(envelope)
            response.require_for(envelope)
            return response.to_bytes()
        except VerifierVMProtocolError:
            raise
        except (
            OSError,
            SchemaValidationError,
            VerificationEnvironmentV2Error,
            ValueError,
            TypeError,
        ) as exc:
            raise VerifierVMProtocolError("guest rejected the request envelope") from exc

    def execute(self, envelope: LinuxVerifierVMRequestEnvelope) -> LinuxVerifierVMGuestResponse:
        if type(envelope) is not LinuxVerifierVMRequestEnvelope:
            raise VerifierVMProtocolError("guest requires an exact request envelope")
        envelope.require_valid_digest()
        image = envelope.image_manifest
        request = envelope.run_request
        machine = _native_linux_machine()
        expected_type = LocalExecutorV2 if machine == "x86_64" else LocalExecutorV2Arm64
        if type(self.executor) is not expected_type or image.architecture != machine:
            raise VerifierVMProtocolError("guest image/executor does not match native architecture")
        if platform.release() != image.kernel_release:
            raise VerifierVMProtocolError("guest kernel release differs from image manifest")
        implementation_digest = type(self.executor).implementation_digest()
        agent_digest = guest_agent_implementation_digest()
        environment = self.environment_manifest
        if (
            image.guest_agent_implementation_digest != agent_digest
            or image.executor_implementation_digest != implementation_digest
            or image.executor_configuration_digest != self.executor.configuration_digest
            or image.command_registry_digest != self.command_registry.command_registry_digest
            or image.runtime_manifest_digest != self.bootstrap_digest
            or image.environment_manifest_digest
            != environment.environment_manifest_digest
            or image.toolchain_manifest_digest != environment.toolchain_manifest_digest
        ):
            raise VerifierVMProtocolError("guest image bindings differ from installed runtime")
        expected_environment = {
            "operating_system": "linux",
            "architecture": machine,
            "kernel_release": image.kernel_release,
            "isolation_backend": type(self.executor).isolation_backend,
            "executor_interface_digest": _local_executor_interface_digest(),
            "executor_implementation_digest": implementation_digest,
            "executor_configuration_digest": self.executor.configuration_digest,
            "coordinator_runtime_implementation_digest": agent_digest,
        }
        for name, expected in expected_environment.items():
            if getattr(environment, name) != expected:
                raise VerifierVMProtocolError(
                    f"guest environment manifest {name} differs from installed runtime"
                )
        checked_environment = require_current_verification_environment_v2(environment)
        if checked_environment is not environment:
            raise VerifierVMProtocolError("guest environment manifest was substituted")
        command_spec = self.command_registry.select(request)
        _require_executor_manifest_coverage(
            executor=self.executor,
            alias=command_spec.command[0],
            environment=environment,
        )
        before_report = type(self.executor).capability_report()
        if type(before_report) is not type(self.executor).capability_report_type:
            raise VerifierVMProtocolError("executor returned an inexact capability report")
        before = LinuxVerifierVMCapabilitySnapshot.from_report(before_report)
        if not before.enforceable or before.machine != machine or before.kernel_release != image.kernel_release:
            raise VerifierVMProtocolError("guest capability probe is not enforceable for this image")
        boot = LinuxVerifierVMBootEvidence(
            image_manifest_digest=image.manifest_digest,
            request_digest=request.request_digest,
            nonce=request.nonce,
            boot_id=_read_boot_id(),
            kernel_release=platform.release(),
            guest_agent_implementation_digest=agent_digest,
        ).with_digest()

        job_raw = tempfile.mkdtemp(prefix=f"proofgraph-vm-{request.nonce}-", dir=self.scratch_root)
        job_root = Path(job_raw)
        input_root = job_root / "input"
        cleanup_error: BaseException | None = None
        environment_error: BaseException | None = None
        execution_attempted = False
        try:
            os.chmod(job_root, 0o700)
            output_root = job_root / "output"
            input_root.mkdir(mode=0o700)
            output_root.mkdir(mode=0o700)
            staged = tuple(_write_staged_input(input_root, item) for item in envelope.inputs)
            for directory, _subdirectories, _files in os.walk(input_root, topdown=False, followlinks=False):
                os.chmod(directory, 0o500)
            # Re-read every staged regular file before the executor sees it.
            for item, path in zip(envelope.inputs, staged, strict=True):
                observed = _read_regular_output(
                    path,
                    input_root,
                    maximum_bytes=MAX_VM_PROTOCOL_INPUT_FILE_BYTES,
                )
                if observed.relative_path != item.relative_path or observed.payload != item.payload or observed.executable:
                    raise VerifierVMProtocolError("staged input identity differs from envelope")
            _require_owner_writable_job_root(job_root)
            execution_request = ExecutionRequest(
                attempt_id=request.nonce,
                node_spec_digest=command_spec.command_spec_digest,
                command=command_spec.command,
                input_paths=(),
                output_directory=output_root,
                working_directory=input_root,
                environment=command_spec.declared_environment,
                timeout_seconds=request.timeout_seconds,
                memory_bytes=request.memory_bytes,
                process_limit=request.process_limit,
                network_policy="disabled",
            )
            execution_attempted = True
            result = self.executor.execute(execution_request)
            if type(result) is not ExecutionResult:
                raise VerifierVMProtocolError("executor returned an inexact execution result")
            if result.isolation_backend != type(self.executor).isolation_backend:
                raise VerifierVMProtocolError("executor result names the wrong isolation backend")
            status = _exit_status(result.exit_status)
            if result.timed_out != (status is VerifierVMExitStatus.TIMED_OUT):
                raise VerifierVMProtocolError("executor timeout flag/status disagree")
            if len(result.stdout) > request.max_stdout_bytes or len(result.stderr) > request.max_stderr_bytes:
                raise VerifierVMProtocolError("executor streams exceed request limits")
            outputs = _capture_outputs(output_root, result, request)
            after_report = type(self.executor).capability_report()
            if type(after_report) is not type(self.executor).capability_report_type:
                raise VerifierVMProtocolError("executor returned an inexact post-run capability report")
            after = LinuxVerifierVMCapabilitySnapshot.from_report(after_report)
            if after != before:
                raise VerifierVMProtocolError("guest capability facts changed during execution")
            capability_digest = _capability_evidence_digest(
                envelope=envelope,
                executor_implementation_digest=implementation_digest,
                executor_configuration_digest=self.executor.configuration_digest,
                environment_manifest_digest=environment.environment_manifest_digest,
                toolchain_manifest_digest=environment.toolchain_manifest_digest,
                before=before,
                after=after,
            )
            result_digest = _execution_result_digest(result, outputs)
            setup = LinuxVerifierVMSetupEvidence(
                image_manifest_digest=image.manifest_digest,
                request_digest=request.request_digest,
                envelope_digest=envelope.envelope_digest,
                nonce=request.nonce,
                command_registry_digest=self.command_registry.command_registry_digest,
                command_spec_digest=command_spec.command_spec_digest,
                executor_implementation_digest=implementation_digest,
                executor_configuration_digest=self.executor.configuration_digest,
                environment_manifest_digest=environment.environment_manifest_digest,
                toolchain_manifest_digest=environment.toolchain_manifest_digest,
                capability_evidence_digest=capability_digest,
                execution_result_digest=result_digest,
                execution_attempted=True,
                executor_reported_status=status,
                isolation_backend=result.isolation_backend,
            ).with_digest()
            response = LinuxVerifierVMGuestResponse(
                image_manifest_digest=image.manifest_digest,
                request_digest=request.request_digest,
                envelope_digest=envelope.envelope_digest,
                nonce=request.nonce,
                boot_evidence=boot,
                guest_agent_implementation_digest=agent_digest,
                executor_implementation_digest=implementation_digest,
                executor_configuration_digest=self.executor.configuration_digest,
                environment_manifest_digest=environment.environment_manifest_digest,
                toolchain_manifest_digest=environment.toolchain_manifest_digest,
                command_registry_digest=self.command_registry.command_registry_digest,
                command_spec_digest=command_spec.command_spec_digest,
                capability_before=before,
                capability_after=after,
                capability_evidence_digest=capability_digest,
                setup_evidence=setup,
                exit_status=status,
                exit_code=result.exit_code,
                timed_out=result.timed_out,
                wall_time_seconds=result.wall_time_seconds,
                peak_memory_bytes=result.peak_memory_bytes,
                isolation_backend=result.isolation_backend,
                stdout_base64=_encode_base64(result.stdout),
                stdout_digest=sha256_digest(result.stdout),
                stdout_size=len(result.stdout),
                stderr_base64=_encode_base64(result.stderr),
                stderr_digest=sha256_digest(result.stderr),
                stderr_size=len(result.stderr),
                output_tree_digest=linux_verifier_vm_output_tree_digest(outputs),
                outputs=outputs,
            ).with_digest()
            response.require_for(envelope)
            response.to_bytes()  # Enforce the final encoded response cap in the guest.
            return response
        finally:
            if execution_attempted:
                try:
                    checked_after = require_current_verification_environment_v2(
                        environment
                    )
                    if checked_after is not environment:
                        raise VerifierVMProtocolError(
                            "guest environment manifest was substituted after execution"
                        )
                except BaseException as exc:
                    environment_error = exc
            try:
                _make_staged_tree_removable(input_root)
                shutil.rmtree(job_root)
            except (OSError, VerifierVMProtocolError) as exc:
                cleanup_error = exc
            if cleanup_error is not None:
                raise VerifierVMProtocolError("guest could not remove disposable run state") from cleanup_error
            if environment_error is not None:
                raise VerifierVMProtocolError(
                    "guest verification environment drifted during execution"
                ) from environment_error


def write_vm_protocol_frame(
    stream: BinaryIO,
    payload: bytes,
    *,
    maximum_bytes: int,
) -> None:
    """Write one Swift-compatible UInt64-big-endian bounded frame."""

    if type(payload) is not bytes or not payload:
        raise VerifierVMProtocolError("protocol frame payload must be nonempty exact bytes")
    if type(maximum_bytes) is not int or maximum_bytes <= 0 or len(payload) > maximum_bytes:
        raise VerifierVMProtocolError("protocol frame exceeds its byte cap")
    data = _FRAME_HEADER.pack(len(payload)) + payload
    view = memoryview(data)
    while view:
        written = stream.write(view)
        if written is None:
            # Buffered writers are permitted to return None only when they
            # accepted the full buffer.
            break
        if type(written) is not int or written <= 0:
            raise VerifierVMProtocolError("short write while sending protocol frame")
        view = view[written:]
    stream.flush()


def _read_exact(stream: BinaryIO, count: int) -> bytes:
    chunks: list[bytes] = []
    remaining = count
    while remaining:
        chunk = stream.read(remaining)
        if not chunk:
            raise VerifierVMProtocolError("protocol stream closed before a complete frame")
        if type(chunk) is not bytes:
            raise VerifierVMProtocolError("protocol stream returned non-byte data")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def read_vm_protocol_frame(stream: BinaryIO, *, maximum_bytes: int) -> bytes:
    """Read one Swift-compatible UInt64-big-endian bounded frame."""

    if type(maximum_bytes) is not int or maximum_bytes <= 0:
        raise VerifierVMProtocolError("protocol frame cap must be positive")
    (length,) = _FRAME_HEADER.unpack(_read_exact(stream, _FRAME_HEADER.size))
    if length == 0 or length > maximum_bytes:
        raise VerifierVMProtocolError("protocol frame declares an invalid byte count")
    return _read_exact(stream, length)


def serve_one_vm_protocol_stream(
    agent: LinuxVerifierVMGuestAgent,
    reader: BinaryIO,
    writer: BinaryIO,
) -> None:
    """Process exactly one framed envelope on an already-established channel."""

    if type(agent) is not LinuxVerifierVMGuestAgent:
        raise VerifierVMProtocolError("stream server requires an exact guest agent")
    request = read_vm_protocol_frame(reader, maximum_bytes=MAX_VM_PROTOCOL_REQUEST_BYTES)
    response = agent.process_envelope_bytes(request)
    write_vm_protocol_frame(writer, response, maximum_bytes=MAX_VM_PROTOCOL_RESPONSE_BYTES)


def serve_one_vsock(agent: LinuxVerifierVMGuestAgent, *, port: int) -> None:
    """Accept one unauthenticated host connection on the VM's virtio socket."""

    if not hasattr(socket, "AF_VSOCK") or not hasattr(socket, "VMADDR_CID_ANY"):
        raise VerifierVMProtocolError("this Linux runtime lacks AF_VSOCK support")
    if type(port) is not int or not 1024 <= port <= (1 << 32) - 1:
        raise VerifierVMProtocolError("virtio socket port is outside its range")
    listener = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    try:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((socket.VMADDR_CID_ANY, port))
        listener.listen(1)
        connection, _address = listener.accept()
        try:
            with connection.makefile("rb", buffering=0) as reader, connection.makefile("wb", buffering=0) as writer:
                serve_one_vm_protocol_stream(agent, reader, writer)
        finally:
            connection.close()
    finally:
        listener.close()


def _read_bootstrap_file(path: Path) -> bytes:
    if type(path) is not type(Path()) or not path.is_absolute():
        raise VerifierVMProtocolError("bootstrap path must be an exact absolute Path")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise VerifierVMProtocolError("cannot open guest bootstrap safely") from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size < 1 or metadata.st_size > MAX_VM_PROTOCOL_BOOTSTRAP_BYTES:
            raise VerifierVMProtocolError("guest bootstrap is not a bounded regular file")
        chunks: list[bytes] = []
        remaining = metadata.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
            if not chunk:
                raise VerifierVMProtocolError("guest bootstrap was truncated")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise VerifierVMProtocolError("guest bootstrap grew while being read")
    finally:
        os.close(descriptor)
    return b"".join(chunks)


def guest_main(argv: tuple[str, ...] | None = None) -> int:
    """Serve either one candidate observation or one final verifier request."""

    parser = argparse.ArgumentParser(description="ProofGraph authority-inert verifier VM guest")
    parser.add_argument("--bootstrap", required=True, type=Path)
    arguments = parser.parse_args(None if argv is None else list(argv))
    payload = _read_bootstrap_file(arguments.bootstrap)
    try:
        decoded = _decode_bounded_canonical_json_object(
            payload,
            label="guest bootstrap",
            maximum_bytes=MAX_VM_PROTOCOL_BOOTSTRAP_BYTES,
            maximum_items=_MAX_WIRE_JSON_ITEMS,
        )
    except SchemaValidationError as exc:
        raise VerifierVMProtocolError("guest bootstrap is not canonical JSON") from exc
    # PID 1 intentionally launches one immutable entry point for both phases.
    # Dispatch is closed over exact bootstrap profiles; candidate records can
    # never reach the final verifier agent and final records can never invoke
    # the enrollment observer.
    from .verifier_vm_enrollment_v2 import (
        LINUX_VERIFIER_VM_CANDIDATE_BOOTSTRAP_PROFILE,
        LinuxVerifierVMCandidateBootstrapV2,
        serve_one_candidate_vsock_v2,
    )

    if decoded.get("profile") == LINUX_VERIFIER_VM_CANDIDATE_BOOTSTRAP_PROFILE:
        candidate = LinuxVerifierVMCandidateBootstrapV2.from_bytes(payload)
        serve_one_candidate_vsock_v2(candidate)
        return 0
    bootstrap = LinuxVerifierVMGuestBootstrap.from_bytes(payload)
    agent = bootstrap.build_agent()
    serve_one_vsock(agent, port=bootstrap.guest_port)
    return 0


__all__ = [
    "LINUX_VERIFIER_VM_COMMAND_REGISTRY_PROFILE",
    "LINUX_VERIFIER_VM_COMMAND_SPEC_PROFILE",
    "LINUX_VERIFIER_VM_GUEST_RESPONSE_PROFILE",
    "LINUX_VERIFIER_VM_REQUEST_ENVELOPE_PROFILE",
    "MAX_VM_PROTOCOL_BOOTSTRAP_BYTES",
    "MAX_VM_PROTOCOL_COMMAND_BYTES",
    "MAX_VM_PROTOCOL_COMMAND_PARTS",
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
    "LinuxVerifierVMBootEvidence",
    "LinuxVerifierVMCapabilitySnapshot",
    "LinuxVerifierVMCommandRegistry",
    "LinuxVerifierVMCommandSpec",
    "LinuxVerifierVMExecutableBootstrap",
    "LinuxVerifierVMGuestAgent",
    "LinuxVerifierVMGuestBootstrap",
    "LinuxVerifierVMGuestResponse",
    "LinuxVerifierVMInputFile",
    "LinuxVerifierVMRequestEnvelope",
    "LinuxVerifierVMRetainedFile",
    "LinuxVerifierVMSetupEvidence",
    "VerifierVMProtocolError",
    "guest_agent_implementation_digest",
    "guest_main",
    "linux_verifier_vm_input_blob_digests",
    "linux_verifier_vm_input_tree_digest",
    "linux_verifier_vm_output_tree_digest",
    "read_vm_protocol_frame",
    "serve_one_vm_protocol_stream",
    "serve_one_vsock",
    "write_vm_protocol_frame",
]
