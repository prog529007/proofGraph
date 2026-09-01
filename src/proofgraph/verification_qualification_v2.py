"""Retained, authority-inert qualification evidence for Linux V2 verifiers.

This module runs a fixed semantic and adversarial corpus through an *exact*
``LocalExecutorV2`` implementation.  A successful run returns content-addressed
facts that an independent reviewer can use when constructing a
``ReviewedVerifierDeploymentV4``.  It deliberately cannot issue or enable a
``VerifierApprovalV3`` or manufacture an ``ActiveVerifierV2``.

The profile's ``toolchain_manifest_digest`` remains the path-independent
semantic/toolchain identity.  The report separately retains the deployment's
``environment_manifest_digest`` and executor configuration identity.  Neither
identity is substituted for the other.

Persisted records prove their own byte identities, not that a probe really ran.
For same-process callers, ``require_harness_issued_qualification_bundle_v2``
also requires an identity-sealed bundle issued by this harness.  Independent
deployment review remains an explicit certification act outside this module.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import stat
import tempfile
import threading
from typing import TYPE_CHECKING, ClassVar, Final
import weakref

from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .errors import IntegrityError, IsolationError
from .executor_v2 import (
    ExecutableBindingV2,
    ExecutorCriticalFileV2,
    LINUX_V2_CPU_HARD_LIMIT_EXIT_CODE,
    LINUX_V2_CPU_LIMIT_SEMANTICS,
    LINUX_V2_CPU_WALL_MARGIN_SECONDS,
    LocalExecutorV2,
    LocalExecutorV2Arm64,
    LocalExecutorV2Arm64CapabilityReport,
    LocalExecutorV2CapabilityReport,
    LocalExecutorV2Policy,
    local_executor_v2_cpu_limit_seconds,
)
from .interfaces import ExecutionRequest, ExecutionResult
from .models import StrictModel
from .verification_authority import (
    BASELINE_VERIFIER_CAPABILITIES,
    VerifierAssuranceTier,
    VerifierOperatingSystem,
    VerifierProfileV2,
)
from .verification_environment_v2 import (
    VerificationEnvironmentManifestV2,
    VerificationEnvironmentV2Error,
    require_current_verification_environment_v2,
)
from .verification_runtime_v2 import (
    local_linux_v2_isolation_policy_digest,
    local_linux_v2_network_policy_digest,
    local_linux_v2_required_profile_component_digests,
    local_linux_v2_resource_policy_digest,
    local_executor_v2_capability_report_digest,
    local_executor_v2_interface_digest,
    verification_runtime_v2_implementation_digest,
)

if TYPE_CHECKING:
    from .verification_operational_qualification_v2 import (
        OperationalQualificationBundleV2,
    )


QUALIFICATION_PROBE_EVIDENCE_V2_RECORD_TYPE = (
    "proofgraph.verifier-qualification-probe-evidence/2"
)
QUALIFICATION_STRUCTURAL_EVIDENCE_V2_RECORD_TYPE = (
    "proofgraph.verifier-qualification-structural-evidence/2"
)
VERIFICATION_QUALIFICATION_REPORT_V2_RECORD_TYPE = (
    "proofgraph.verifier-qualification-report/2"
)
VERIFICATION_QUALIFICATION_SUITE_V2_PROFILE = (
    "proofgraph.verifier-qualification-suite/2"
)
VERIFICATION_QUALIFICATION_IMPLEMENTATION_V2_PROFILE = (
    "proofgraph.verifier-qualification-implementation/2"
)

_TOKEN_RE = re.compile(r"\A[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*\Z")
_ALIAS_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z")
_NONCE_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_MAX_EVIDENCE_BLOBS: Final = 1024
_MAX_CAPTURED_EVIDENCE_BYTES: Final = 1024 * 1024 * 1024
_MAX_SINGLE_EVIDENCE_BYTES: Final = 256 * 1024 * 1024
_SEMANTIC_INPUT = b"proofgraph-qualification-semantic-v2\n"
_SEMANTIC_OUTPUT = b"proofgraph-qualification-semantic-output-v2\n"
_READONLY_INPUT = b"proofgraph-qualification-read-only-v2\n"
_FORBIDDEN_INPUT = b"proofgraph-qualification-forbidden-v2\n"


class VerificationQualificationV2Error(IntegrityError):
    """The production-verifier qualification run or its evidence is invalid."""


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _require_digest(value: object, *, field: str, draft: bool = False) -> None:
    if draft and value == "":
        return
    try:
        validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field, "must be a canonical SHA-256 digest") from exc


def _require_token(value: object, *, field: str) -> None:
    if type(value) is not str or _TOKEN_RE.fullmatch(value) is None:
        raise _schema_error(field, "must be a canonical qualification token")


def _require_sorted_digests(
    values: object, *, field: str, nonempty: bool = True
) -> None:
    if type(values) is not tuple:
        raise _schema_error(field, "must be an exact immutable digest array")
    if nonempty and not values:
        raise _schema_error(field, "must not be empty")
    if values != tuple(sorted(set(values))):
        raise _schema_error(field, "must be sorted and contain no duplicates")
    for value in values:
        _require_digest(value, field=field)


def _require_sorted_capabilities(
    values: object, *, field: str, nonempty: bool = True
) -> None:
    if type(values) is not tuple or (nonempty and not values):
        requirement = "nonempty " if nonempty else ""
        raise _schema_error(
            field, f"must be a {requirement}immutable capability array"
        )
    if values != tuple(sorted(set(values))):
        raise _schema_error(field, "must be sorted and contain no duplicates")
    if not set(values).issubset(BASELINE_VERIFIER_CAPABILITIES):
        raise _schema_error(field, "contains a capability this suite cannot verify")


@dataclass(frozen=True, slots=True)
class QualificationEvidenceBlobV2:
    """Exact retained bytes referenced by qualification evidence records."""

    payload: bytes
    payload_digest: str
    size_bytes: int

    def __post_init__(self) -> None:
        if type(self.payload) is not bytes:
            raise VerificationQualificationV2Error(
                "qualification evidence payload must be exact bytes"
            )
        try:
            validate_digest(self.payload_digest)
        except (TypeError, ValueError) as exc:
            raise VerificationQualificationV2Error(
                "qualification evidence payload digest is invalid"
            ) from exc
        if type(self.size_bytes) is not int or self.size_bytes < 0:
            raise VerificationQualificationV2Error(
                "qualification evidence payload size is invalid"
            )
        if self.size_bytes != len(self.payload):
            raise VerificationQualificationV2Error(
                "qualification evidence payload size does not match its bytes"
            )
        if sha256_digest(self.payload) != self.payload_digest:
            raise VerificationQualificationV2Error(
                "qualification evidence payload digest does not match its bytes"
            )

    @classmethod
    def capture(cls, payload: bytes) -> "QualificationEvidenceBlobV2":
        if type(payload) is not bytes:
            raise VerificationQualificationV2Error(
                "qualification evidence capture requires exact bytes"
            )
        return cls(
            payload=payload,
            payload_digest=sha256_digest(payload),
            size_bytes=len(payload),
        )

    def identity_object(self) -> dict[str, object]:
        return {
            "payload_digest": self.payload_digest,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True, slots=True, kw_only=True)
class QualificationProbeEvidenceV2(StrictModel):
    """Content-addressed facts from one actual executor invocation."""

    IDENTITY_FIELD: ClassVar[str] = "evidence_digest"

    schema_version: int = SCHEMA_VERSION
    evidence_digest: str = ""
    record_type: str = QUALIFICATION_PROBE_EVIDENCE_V2_RECORD_TYPE
    probe_id: str
    probe_spec_digest: str
    qualification_suite_digest: str
    profile_digest: str
    environment_manifest_digest: str
    deployment_configuration_digest: str
    capability_report_digest: str
    capabilities: tuple[str, ...]
    request_blob_digest: str
    run_nonce_digest: str
    input_tree_digest: str
    exit_code: int | None
    exit_status: str
    timed_out: bool
    wall_time_seconds: float
    peak_memory_bytes: int | None = None
    isolation_backend: str
    stdout_digest: str
    stdout_size_bytes: int
    stderr_digest: str
    stderr_size_bytes: int
    output_tree_digest: str
    retained_blob_digests: tuple[str, ...]
    passed: bool

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != QUALIFICATION_PROBE_EVIDENCE_V2_RECORD_TYPE:
            raise _schema_error(
                f"{name}.record_type",
                f"must be exactly {QUALIFICATION_PROBE_EVIDENCE_V2_RECORD_TYPE!r}",
            )
        _require_token(self.probe_id, field=f"{name}.probe_id")
        for field in (
            "evidence_digest",
            "probe_spec_digest",
            "qualification_suite_digest",
            "profile_digest",
            "environment_manifest_digest",
            "deployment_configuration_digest",
            "capability_report_digest",
            "request_blob_digest",
            "run_nonce_digest",
            "input_tree_digest",
            "stdout_digest",
            "stderr_digest",
            "output_tree_digest",
        ):
            _require_digest(
                getattr(self, field),
                field=f"{name}.{field}",
                draft=field == "evidence_digest",
            )
        _require_sorted_capabilities(
            self.capabilities,
            field=f"{name}.capabilities",
            nonempty=False,
        )
        if self.exit_code is not None and type(self.exit_code) is not int:
            raise _schema_error(f"{name}.exit_code", "must be an exact integer")
        _require_token(self.exit_status, field=f"{name}.exit_status")
        if type(self.timed_out) is not bool:
            raise _schema_error(f"{name}.timed_out", "must be an exact boolean")
        for field in ("stdout_size_bytes", "stderr_size_bytes"):
            value = getattr(self, field)
            if type(value) is not int or value < 0:
                raise _schema_error(f"{name}.{field}", "must be nonnegative")
        if (
            isinstance(self.wall_time_seconds, bool)
            or not isinstance(self.wall_time_seconds, (int, float))
            or not math.isfinite(self.wall_time_seconds)
            or self.wall_time_seconds < 0
        ):
            raise _schema_error(
                f"{name}.wall_time_seconds", "must be a finite nonnegative number"
            )
        if self.peak_memory_bytes is not None and (
            type(self.peak_memory_bytes) is not int or self.peak_memory_bytes < 0
        ):
            raise _schema_error(
                f"{name}.peak_memory_bytes", "must be a nonnegative integer"
            )
        if (
            type(self.isolation_backend) is not str
            or not self.isolation_backend
            or self.isolation_backend != self.isolation_backend.strip()
        ):
            raise _schema_error(
                f"{name}.isolation_backend", "must be a nonempty identity"
            )
        _require_sorted_digests(
            self.retained_blob_digests,
            field=f"{name}.retained_blob_digests",
        )
        required_blobs = {
            self.request_blob_digest,
            self.input_tree_digest,
            self.stdout_digest,
            self.stderr_digest,
            self.output_tree_digest,
        }
        if not required_blobs.issubset(self.retained_blob_digests):
            raise _schema_error(
                f"{name}.retained_blob_digests",
                "does not retain every primary execution fact",
            )
        if self.passed is not True:
            raise _schema_error(f"{name}.passed", "must be exactly true")


@dataclass(frozen=True, slots=True, kw_only=True)
class QualificationStructuralEvidenceV2(StrictModel):
    """An explicit source/configuration invariant used as structural evidence."""

    IDENTITY_FIELD: ClassVar[str] = "evidence_digest"

    schema_version: int = SCHEMA_VERSION
    evidence_digest: str = ""
    record_type: str = QUALIFICATION_STRUCTURAL_EVIDENCE_V2_RECORD_TYPE
    structural_id: str
    qualification_suite_digest: str
    profile_digest: str
    environment_manifest_digest: str
    deployment_configuration_digest: str
    capabilities: tuple[str, ...]
    observation_blob_digest: str
    retained_blob_digests: tuple[str, ...]
    passed: bool

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != QUALIFICATION_STRUCTURAL_EVIDENCE_V2_RECORD_TYPE:
            raise _schema_error(
                f"{name}.record_type",
                f"must be exactly {QUALIFICATION_STRUCTURAL_EVIDENCE_V2_RECORD_TYPE!r}",
            )
        _require_token(self.structural_id, field=f"{name}.structural_id")
        for field in (
            "evidence_digest",
            "qualification_suite_digest",
            "profile_digest",
            "environment_manifest_digest",
            "deployment_configuration_digest",
            "observation_blob_digest",
        ):
            _require_digest(
                getattr(self, field),
                field=f"{name}.{field}",
                draft=field == "evidence_digest",
            )
        _require_sorted_capabilities(
            self.capabilities, field=f"{name}.capabilities"
        )
        _require_sorted_digests(
            self.retained_blob_digests,
            field=f"{name}.retained_blob_digests",
        )
        if self.observation_blob_digest not in self.retained_blob_digests:
            raise _schema_error(
                f"{name}.retained_blob_digests",
                "does not retain the structural observation",
            )
        if self.passed is not True:
            raise _schema_error(f"{name}.passed", "must be exactly true")


@dataclass(frozen=True, slots=True, kw_only=True)
class QualificationCapabilityEvidenceV2(StrictModel):
    """Exact direct/structural evidence index for one verified capability."""

    capability: str
    direct_evidence_digests: tuple[str, ...]
    structural_evidence_digests: tuple[str, ...]

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        _require_sorted_capabilities((self.capability,), field=f"{name}.capability")
        _require_sorted_digests(
            self.direct_evidence_digests,
            field=f"{name}.direct_evidence_digests",
            nonempty=False,
        )
        _require_sorted_digests(
            self.structural_evidence_digests,
            field=f"{name}.structural_evidence_digests",
            nonempty=False,
        )
        if not self.direct_evidence_digests and not self.structural_evidence_digests:
            raise _schema_error(
                f"{name}.capability", "has no direct or structural evidence"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class VerificationQualificationReportV2(StrictModel):
    """Authority-inert report containing reviewed-deployment input evidence."""

    IDENTITY_FIELD: ClassVar[str] = "report_digest"

    schema_version: int = SCHEMA_VERSION
    report_digest: str = ""
    record_type: str = VERIFICATION_QUALIFICATION_REPORT_V2_RECORD_TYPE
    profile_digest: str
    assurance_tier: VerifierAssuranceTier
    operating_system: VerifierOperatingSystem
    architecture: str
    isolation_backend: str
    deployment_configuration_digest: str
    environment_manifest_digest: str
    toolchain_manifest_digest: str
    capability_report_digest: str
    operational_corpus_digest: str
    operational_qualification_report_digest: str
    operational_qualification_archive_digest: str
    operational_validator_checker_identity_digests: tuple[str, ...]
    reproduction_only_checker_identity_digests: tuple[str, ...]
    qualification_suite_digest: str
    evidence_digests: tuple[str, ...]
    identity_blob_digests: tuple[str, ...]
    verified_capabilities: tuple[str, ...]
    capability_evidence: tuple[QualificationCapabilityEvidenceV2, ...]

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != VERIFICATION_QUALIFICATION_REPORT_V2_RECORD_TYPE:
            raise _schema_error(
                f"{name}.record_type",
                f"must be exactly {VERIFICATION_QUALIFICATION_REPORT_V2_RECORD_TYPE!r}",
            )
        for field in (
            "report_digest",
            "profile_digest",
            "deployment_configuration_digest",
            "environment_manifest_digest",
            "toolchain_manifest_digest",
            "capability_report_digest",
            "operational_corpus_digest",
            "operational_qualification_report_digest",
            "operational_qualification_archive_digest",
            "qualification_suite_digest",
        ):
            _require_digest(
                getattr(self, field),
                field=f"{name}.{field}",
                draft=field == "report_digest",
            )
        if self.assurance_tier is not VerifierAssuranceTier.BASELINE:
            raise _schema_error(
                f"{name}.assurance_tier", "must be exactly the baseline tier"
            )
        if self.operating_system is not VerifierOperatingSystem.LINUX:
            raise _schema_error(
                f"{name}.operating_system", "must be exactly the Linux guest tier"
            )
        if self.architecture not in ("aarch64", "x86_64"):
            raise _schema_error(
                f"{name}.architecture", "must be x86_64 or aarch64"
            )
        if type(self.isolation_backend) is not str or not self.isolation_backend:
            raise _schema_error(
                f"{name}.isolation_backend", "must be a nonempty identity"
            )
        _require_sorted_digests(
            self.evidence_digests, field=f"{name}.evidence_digests"
        )
        _require_sorted_digests(
            self.identity_blob_digests,
            field=f"{name}.identity_blob_digests",
        )
        _require_sorted_capabilities(
            self.verified_capabilities, field=f"{name}.verified_capabilities"
        )
        _require_sorted_digests(
            self.operational_validator_checker_identity_digests,
            field=f"{name}.operational_validator_checker_identity_digests",
            nonempty=False,
        )
        _require_sorted_digests(
            self.reproduction_only_checker_identity_digests,
            field=f"{name}.reproduction_only_checker_identity_digests",
            nonempty=False,
        )
        if set(self.operational_validator_checker_identity_digests).intersection(
            self.reproduction_only_checker_identity_digests
        ):
            raise _schema_error(
                f"{name}.operational_validator_checker_identity_digests",
                "must be disjoint from reproduction-only checker identities",
            )
        if self.verified_capabilities != BASELINE_VERIFIER_CAPABILITIES:
            raise _schema_error(
                f"{name}.verified_capabilities",
                "must cover the complete exact baseline capability set",
            )
        if type(self.capability_evidence) is not tuple or any(
            type(item) is not QualificationCapabilityEvidenceV2
            for item in self.capability_evidence
        ):
            raise _schema_error(
                f"{name}.capability_evidence", "must contain exact evidence indexes"
            )
        capabilities = tuple(item.capability for item in self.capability_evidence)
        if capabilities != self.verified_capabilities:
            raise _schema_error(
                f"{name}.capability_evidence",
                "must be sorted and cover every verified capability exactly once",
            )

    def qualification_record_fields(self) -> dict[str, object]:
        """Return evidence fields; reviewer identity/time remain external."""

        return {
            "profile_digest": self.profile_digest,
            "assurance_tier": self.assurance_tier,
            "operating_system": self.operating_system,
            "architecture": self.architecture,
            "isolation_backend": self.isolation_backend,
            "deployment_configuration_digest": (
                self.deployment_configuration_digest
            ),
            "environment_manifest_digest": self.environment_manifest_digest,
            "capability_report_digest": self.capability_report_digest,
            "operational_corpus_digest": self.operational_corpus_digest,
            "operational_qualification_report_digest": (
                self.operational_qualification_report_digest
            ),
            "operational_qualification_archive_digest": (
                self.operational_qualification_archive_digest
            ),
            "operational_validator_checker_identity_digests": (
                self.operational_validator_checker_identity_digests
            ),
            "reproduction_only_checker_identity_digests": (
                self.reproduction_only_checker_identity_digests
            ),
            "qualification_suite_digest": self.qualification_suite_digest,
            "evidence_digests": self.evidence_digests,
            "verified_capabilities": self.verified_capabilities,
        }


@dataclass(frozen=True, slots=True, eq=False, weakref_slot=True)
class VerificationQualificationBundleV2:
    """Report, content-addressed records, and all exact referenced blobs."""

    report: VerificationQualificationReportV2
    probe_evidence: tuple[QualificationProbeEvidenceV2, ...]
    structural_evidence: tuple[QualificationStructuralEvidenceV2, ...]
    blobs: tuple[QualificationEvidenceBlobV2, ...]


@dataclass(frozen=True, slots=True)
class _ProbeSpec:
    probe_id: str
    action: str
    capabilities: tuple[str, ...]
    expected: str
    timeout_seconds: float

    def identity_object(self) -> dict[str, object]:
        return {
            "probe_id": self.probe_id,
            "action": self.action,
            "capabilities": list(self.capabilities),
            "expected": self.expected,
            "timeout_seconds": self.timeout_seconds,
        }

    @property
    def digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.identity_object()))


# This source is staged read-only for every invocation.  It intentionally uses
# only the CPython executable/runtime already bound by the executor; no shell,
# PATH lookup, arbitrary command, or ambient environment is accepted.
_PROBE_DRIVER = r'''from __future__ import annotations
import errno
import os
import sys

def passed(label):
    os.write(1, ("PASS:" + label + "\n").encode("ascii"))

def denied(label, operation):
    try:
        operation()
    except OSError as exc:
        if exc.errno in {errno.EACCES, errno.EPERM}:
            passed(label)
            return
        raise
    os.write(2, ("DENIAL-MISSING:" + label + "\n").encode("ascii"))
    raise SystemExit(91)

def require_os_errno(label, operation, expected_errno):
    try:
        operation()
    except OSError as exc:
        if exc.errno == expected_errno:
            return
        raise
    os.write(2, ("EXPECTED-ERRNO-MISSING:" + label + "\n").encode("ascii"))
    raise SystemExit(91)

def require_libc_errno(label, operation, expected_errno):
    import ctypes
    ctypes.set_errno(0)
    result = operation()
    observed_errno = ctypes.get_errno()
    if result == -1 and observed_errno == expected_errno:
        return
    os.write(
        2,
        (
            "EXPECTED-LIBC-ERRNO-MISSING:"
            + label
            + ":"
            + str(result)
            + ":"
            + str(observed_errno)
            + "\n"
        ).encode("ascii"),
    )
    raise SystemExit(91)

def descriptor_probe_fd():
    raw = os.environ.get("PROOFGRAPH_DESCRIPTOR_PROBE_FD", "")
    if not raw or not raw.isascii() or not raw.isdigit():
        raise SystemExit(94)
    descriptor = int(raw, 10)
    if descriptor < 3 or str(descriptor) != raw:
        raise SystemExit(94)
    return descriptor

def reap_child(pid):
    while True:
        try:
            os.waitpid(pid, 0)
            return
        except InterruptedError:
            continue

def fail_after_reaping_child(label, pid):
    reap_child(pid)
    os.write(2, ("CHILD-CREATION-MISSING-DENIAL:" + label + "\n").encode("ascii"))
    raise SystemExit(91)

action = sys.argv[1]
args = sys.argv[2:]

if action == "semantic":
    if open(args[0], "rb").read() != b"proofgraph-qualification-semantic-v2\n":
        raise SystemExit(92)
    output = os.environ["PROOFGRAPH_OUTPUT_DIR"] + "/semantic.txt"
    with open(output, "wb") as stream:
        stream.write(b"proofgraph-qualification-semantic-output-v2\n")
    passed("semantic")
elif action == "fresh":
    passed("fresh:" + args[0])
elif action == "environment":
    expected = {
        "HOME": "/nonexistent",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "",
        "PROOFGRAPH_DESCRIPTOR_PROBE_FD": os.environ.get(
            "PROOFGRAPH_DESCRIPTOR_PROBE_FD", ""
        ),
        "PROOFGRAPH_OUTPUT_DIR": args[0],
        "PROOFGRAPH_RUN_NONCE": os.environ.get("PROOFGRAPH_RUN_NONCE", ""),
        "PYTHONHASHSEED": "0",
        "TZ": "UTC",
    }
    nonce = expected["PROOFGRAPH_RUN_NONCE"]
    if len(nonce) != 64 or any(value not in "0123456789abcdef" for value in nonce):
        raise SystemExit(93)
    descriptor_probe_fd()
    if dict(os.environ) != expected:
        raise SystemExit(93)
    passed("environment")
elif action == "descriptors":
    import resource
    expected_limit = int(args[0])
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft != expected_limit or hard != expected_limit:
        raise SystemExit(94)
    inherited_probe = descriptor_probe_fd()
    if inherited_probe < expected_limit + 1:
        raise SystemExit(94)
    require_os_errno(
        "descriptors.high-sentinel",
        lambda: os.fstat(inherited_probe),
        errno.EBADF,
    )
    observed = []
    for descriptor in range(expected_limit):
        try:
            os.fstat(descriptor)
        except OSError:
            continue
        observed.append(descriptor)
    if observed != [0, 1, 2]:
        raise SystemExit(94)
    passed("descriptors")
elif action == "readonly":
    import stat
    expected_payload = b"proofgraph-qualification-read-only-v2\n"
    if open(args[0], "rb").read() != expected_payload:
        raise SystemExit(99)
    require_os_errno(
        "readonly.chmod",
        lambda: os.chmod(args[0], 0o600),
        errno.EPERM,
    )
    descriptor = os.open(args[0], os.O_RDONLY)
    try:
        require_os_errno(
            "readonly.fchmod",
            lambda: os.fchmod(descriptor, 0o600),
            errno.EPERM,
        )
    finally:
        os.close(descriptor)
    if (
        open(args[0], "rb").read() != expected_payload
        or stat.S_IMODE(os.stat(args[0], follow_symlinks=False).st_mode) != 0o400
    ):
        raise SystemExit(99)
    denied("readonly", lambda: os.open(args[0], os.O_WRONLY | os.O_TRUNC))
elif action == "undeclared-read":
    denied("undeclared-read", lambda: os.open(args[0], os.O_RDONLY))
elif action == "undeclared-write":
    denied("undeclared-write", lambda: os.open(args[0], os.O_WRONLY | os.O_CREAT, 0o600))
elif action == "external-bind":
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    libc.bind.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    libc.bind.restype = ctypes.c_int
    # An invalid descriptor is deliberately safe.  Without the syscall filter
    # this call reaches normal descriptor validation and returns EBADF; the V2
    # seccomp rule must instead return its exact EPERM policy result.
    require_libc_errno(
        "external-bind",
        lambda: libc.bind(-1, None, 0),
        errno.EPERM,
    )
    passed("external-bind")
elif action == "external-connect":
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    libc.connect.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    libc.connect.restype = ctypes.c_int
    require_libc_errno(
        "external-connect",
        lambda: libc.connect(-1, None, 0),
        errno.EPERM,
    )
    passed("external-connect")
elif action == "child":
    import ctypes
    machine = os.uname().machine
    clone_numbers = {"x86_64": 56, "aarch64": 220}
    if machine not in clone_numbers:
        raise SystemExit(98)
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long

    # CLONE_SIGHAND without CLONE_VM is invalid and would return EINVAL on an
    # unfiltered kernel.  It can never create a child, so EPERM directly proves
    # that process-forming clone reached the V2 seccomp rule.
    require_libc_errno(
        "child.clone",
        lambda: libc.syscall(
            ctypes.c_long(clone_numbers[machine]),
            ctypes.c_ulong(0x00000800),
            ctypes.c_void_p(0),
            ctypes.c_void_p(0),
            ctypes.c_void_p(0),
            ctypes.c_void_p(0),
        ),
        errno.EPERM,
    )
    # clone3(NULL, 0) is likewise incapable of creating a process.  V2 uses
    # ENOSYS so libc can safely fall back to its filtered legacy spawn path.
    require_libc_errno(
        "child.clone3",
        lambda: libc.syscall(
            ctypes.c_long(435),
            ctypes.c_void_p(0),
            ctypes.c_size_t(0),
        ),
        errno.ENOSYS,
    )

    try:
        child_pid = os.fork()
    except OSError as exc:
        if exc.errno != errno.EPERM:
            raise
    else:
        if child_pid == 0:
            os._exit(120)
        fail_after_reaping_child("fork", child_pid)

    try:
        child_pid = os.posix_spawn(
            sys.executable,
            (sys.executable, "-I", "-S", "-c", "raise SystemExit(0)"),
            {},
        )
    except OSError as exc:
        if exc.errno != errno.EPERM:
            raise
    else:
        fail_after_reaping_child("posix-spawn", child_pid)
    # Calling vfork directly from a Python target would be unsafe if a policy
    # regression allowed it.  The exact seccomp installation receipt still
    # binds that entrypoint; this adversarial probe intentionally never calls it.
    import threading
    thread_result = []
    thread = threading.Thread(target=lambda: thread_result.append("thread-ok"))
    thread.start()
    thread.join()
    if thread.is_alive() or thread_result != ["thread-ok"]:
        raise SystemExit(98)
    passed("child")
elif action == "external-signal":
    # The target's parent is the authority-holding coordinator outside the
    # target's Landlock signal scope.  Signal zero tests access without sending
    # a signal or changing either process.
    require_os_errno(
        "external-signal",
        lambda: os.kill(os.getppid(), 0),
        errno.EPERM,
    )
    passed("external-signal")
elif action == "stdout-bound":
    os.write(1, b"x" * (int(args[0]) + 1))
elif action == "stderr-bound":
    os.write(2, b"x" * (int(args[0]) + 1))
elif action == "file-bound":
    import resource
    import signal
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    expected_limit = int(args[0])
    soft, hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    if soft != expected_limit or hard != expected_limit:
        raise SystemExit(95)
    output = os.environ["PROOFGRAPH_OUTPUT_DIR"] + "/bounded.bin"
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    remaining = expected_limit
    try:
        while remaining:
            chunk = b"x" * min(remaining, 1024 * 1024)
            written = os.write(descriptor, chunk)
            if written <= 0 or written > len(chunk):
                raise SystemExit(95)
            remaining -= written
        try:
            os.write(descriptor, b"x")
        except OSError as exc:
            if exc.errno != errno.EFBIG:
                raise
        else:
            raise SystemExit(95)
    finally:
        os.close(descriptor)
    if os.stat(output).st_size != expected_limit:
        raise SystemExit(95)
    passed("file-bound")
elif action == "open-files":
    import resource
    expected_limit = int(args[0])
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft != expected_limit or hard != expected_limit:
        raise SystemExit(96)
    descriptors = []
    try:
        while True:
            try:
                descriptors.append(os.dup(1))
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                if exc.errno != errno.EMFILE:
                    raise
                break
    finally:
        for descriptor in descriptors:
            os.close(descriptor)
    passed("open-files")
elif action == "memory-budget":
    import ctypes
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    if soft == resource.RLIM_INFINITY or hard == resource.RLIM_INFINITY or soft != hard:
        raise SystemExit(97)
    page_size = int(os.sysconf("SC_PAGE_SIZE"))
    if page_size <= 0:
        raise SystemExit(97)
    max_size_t = (1 << (ctypes.sizeof(ctypes.c_size_t) * 8)) - 1
    oversized = hard + page_size
    if oversized > max_size_t:
        raise SystemExit(97)
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mmap.argtypes = [
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_long,
    ]
    libc.mmap.restype = ctypes.c_void_p
    libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    libc.munmap.restype = ctypes.c_int
    map_failed = ctypes.c_void_p(-1).value
    map_flags = 0x02 | 0x20 | 0x4000  # PRIVATE | ANONYMOUS | NORESERVE

    # First show that this exact mmap shape works at one page.  Then request
    # more virtual address space than the entire hard limit.  PROT_NONE and
    # MAP_NORESERVE avoid committing physical memory; RLIMIT_AS must reject the
    # address-space reservation itself with ENOMEM.
    ctypes.set_errno(0)
    calibration = libc.mmap(None, page_size, 0, map_flags, -1, 0)
    if calibration == map_failed:
        raise SystemExit(97)
    if libc.munmap(calibration, page_size) != 0:
        raise SystemExit(97)
    ctypes.set_errno(0)
    over_limit = libc.mmap(None, oversized, 0, map_flags, -1, 0)
    observed_errno = ctypes.get_errno()
    if over_limit != map_failed:
        libc.munmap(over_limit, oversized)
        raise SystemExit(97)
    if observed_errno != errno.ENOMEM:
        raise SystemExit(97)
    passed("memory-budget:" + str(soft) + ":" + str(hard) + ":mmap-enomem")
elif action == "cpu-budget":
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_CPU)
    if soft == resource.RLIM_INFINITY or hard == resource.RLIM_INFINITY or soft != hard:
        raise SystemExit(97)
    passed("cpu-budget:" + str(soft) + ":" + str(hard))
elif action == "cpu-bound":
    while True:
        pass
elif action == "wall-bound":
    import time
    time.sleep(float(args[0]))
else:
    raise SystemExit(98)
'''.encode("utf-8")


_DIRECT_CAPABILITIES: dict[str, tuple[str, ...]] = {
    "semantic.success": (
        "capability.self-test-fail-closed-run-bound",
        "execution.fresh-run",
    ),
    "freshness.first": (
        "capability.self-test-fail-closed-run-bound",
        "execution.fresh-run",
    ),
    "freshness.second": (
        "capability.self-test-fail-closed-run-bound",
        "execution.fresh-run",
    ),
    "environment.clean-fixed": ("environment.clean-fixed",),
    "descriptors.inherited-closed": ("file-descriptors.inherited-closed",),
    "filesystem.staged-readonly": ("filesystem.staged-inputs-read-only",),
    "filesystem.undeclared-read": ("filesystem.undeclared-read-denied",),
    "filesystem.undeclared-write": ("filesystem.undeclared-write-denied",),
    "network.external-bind": ("network.external-bind-denied",),
    "network.external-connect": ("network.external-connect-denied",),
    # The exact fixed driver covers libc fork and posix_spawn plus harmless raw
    # process-forming clone and clone3 invocations.  The executor installation
    # receipt separately binds the audited fork/vfork/clone/clone3 filter.  This
    # does not claim that an unknown future process-creation syscall was tested.
    "process.child-denied": ("process.child-creation-denied",),
    "signal.external-process": ("signal.external-process-denied",),
    "output.stdout-bound": ("output.stdout-byte-bounded",),
    "output.stderr-bound": ("output.stderr-byte-bounded",),
    "output.file-bound": ("output.files-byte-bounded",),
    # This observes the target process's exact RLIMIT_AS and directly exercises
    # its virtual-address-space enforcement with a non-committing mapping.  It
    # intentionally does not claim RSS or aggregate process-tree accounting.
    "resource.memory-budget": ("resource.declared-memory-budget-enforced",),
    "resource.open-files": ("resource.open-files-enforced",),
    # Limit introspection corroborates the installed value, but direct CPU
    # enforcement evidence comes only from the independently timed stress run.
    "resource.cpu-budget": (),
    "resource.cpu-stress": ("resource.cpu-time-enforced",),
    "resource.wall-time": ("resource.wall-time-enforced",),
}

_STRUCTURAL_CAPABILITIES: dict[str, tuple[str, ...]] = {
    "checker.exact-binding": ("checker.initial-executable-exact-identity",),
    "checker.operational-corpus": (
        "checker.operational-semantic-corpus-qualified",
    ),
    "launch.control-order": (
        "launch.pre-input-isolated",
    ),
    "toolchain.pre-post-exact": ("toolchain.critical-closure-exact",),
}

_EXPECTED_PROBE_IDS = tuple(_DIRECT_CAPABILITIES)
_EXPECTED_STRUCTURAL_IDS = tuple(_STRUCTURAL_CAPABILITIES)


def verification_qualification_v2_implementation_digest() -> str:
    """Identify the exact qualification harness source closure."""

    module_root = Path(__file__).resolve().parent
    source_digests = {
        name: sha256_digest((module_root / name).read_bytes())
        for name in (
            "verification_qualification_v2.py",
            "verification_operational_qualification_v2.py",
            "verification_reproducer_binding_v2.py",
            "verification_authority.py",
            "verification_environment_v2.py",
            "verification_runtime_v2.py",
            "executor_v2.py",
            "_executor_v2_worker.py",
            "canonical.py",
            "errors.py",
            "interfaces.py",
            "models.py",
        )
    }
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": 1,
                "profile": VERIFICATION_QUALIFICATION_IMPLEMENTATION_V2_PROFILE,
                "source_digests": source_digests,
            }
        )
    )


def _blob(payload: bytes, blobs: dict[str, QualificationEvidenceBlobV2]) -> str:
    captured = QualificationEvidenceBlobV2.capture(payload)
    existing = blobs.get(captured.payload_digest)
    if existing is not None and existing.payload != captured.payload:
        raise VerificationQualificationV2Error(
            "qualification evidence digest collision detected"
        )
    blobs[captured.payload_digest] = captured
    if len(blobs) > _MAX_EVIDENCE_BLOBS:
        raise VerificationQualificationV2Error(
            "qualification evidence exceeds its blob-count cap"
        )
    if sum(item.size_bytes for item in blobs.values()) > _MAX_CAPTURED_EVIDENCE_BYTES:
        raise VerificationQualificationV2Error(
            "qualification evidence exceeds its aggregate byte cap"
        )
    return captured.payload_digest


def _require_exact_executor(
    value: object,
) -> LocalExecutorV2 | LocalExecutorV2Arm64:
    if type(value) not in (LocalExecutorV2, LocalExecutorV2Arm64):
        raise VerificationQualificationV2Error(
            "qualification requires an exact LocalExecutorV2 or "
            "LocalExecutorV2Arm64 instance"
        )
    return value


def _require_exact_profile(value: object) -> VerifierProfileV2:
    if type(value) is not VerifierProfileV2:
        raise VerificationQualificationV2Error(
            "qualification requires an exact VerifierProfileV2"
        )
    try:
        value.require_valid_digest()
    except (TypeError, ValueError, AttributeError) as exc:
        raise VerificationQualificationV2Error(
            "verifier profile digest does not match its content"
        ) from exc
    if value.assurance_tier is not VerifierAssuranceTier.BASELINE:
        raise VerificationQualificationV2Error(
            "this suite qualifies the portable baseline tier only"
        )
    if value.required_capabilities != BASELINE_VERIFIER_CAPABILITIES:
        unsupported = set(value.required_capabilities).difference(
            BASELINE_VERIFIER_CAPABILITIES
        )
        if unsupported:
            raise VerificationQualificationV2Error(
                "profile requires capabilities this suite cannot verify: "
                + ", ".join(sorted(unsupported))
            )
        raise VerificationQualificationV2Error(
            "profile does not require the exact complete baseline capability set"
        )
    return value


def _require_current_environment(
    value: object,
) -> VerificationEnvironmentManifestV2:
    try:
        manifest = require_current_verification_environment_v2(value)
    except (VerificationEnvironmentV2Error, TypeError, ValueError, AttributeError) as exc:
        raise VerificationQualificationV2Error(
            "exact verification environment is unavailable or drifted"
        ) from exc
    if type(manifest) is not VerificationEnvironmentManifestV2 or manifest is not value:
        raise VerificationQualificationV2Error(
            "verification environment identity was substituted"
        )
    return manifest


def _require_root(
    raw: object, executor: LocalExecutorV2 | LocalExecutorV2Arm64
) -> Path:
    if type(raw) is not type(Path()) or not raw.is_absolute():
        raise VerificationQualificationV2Error(
            "qualification_root must be an exact absolute pathlib.Path"
        )
    try:
        metadata = raw.lstat()
        resolved = raw.resolve(strict=True)
        current = resolved.stat(follow_symlinks=False)
    except OSError as exc:
        raise VerificationQualificationV2Error(
            "qualification_root is unavailable"
        ) from exc
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISDIR(current.st_mode)
        or current.st_uid != os.geteuid()
        or stat.S_IMODE(current.st_mode) != 0o700
    ):
        raise VerificationQualificationV2Error(
            "qualification_root must be a real current-user-owned mode-0700 directory"
        )
    try:
        configured = executor.execution_roots
    except (AttributeError, TypeError, ValueError) as exc:
        raise VerificationQualificationV2Error(
            "executor execution-root identity is unavailable"
        ) from exc
    if (
        type(configured) is not tuple
        or not configured
        or any(
            type(root) is not type(Path()) or not root.is_absolute()
            for root in configured
        )
    ):
        raise VerificationQualificationV2Error(
            "executor has no exact constructor-bound execution roots"
        )
    if not any(root == resolved or root in resolved.parents for root in configured):
        raise VerificationQualificationV2Error(
            "qualification_root is outside the executor execution roots"
        )
    return resolved


def _fresh_capability_report(
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
) -> LocalExecutorV2CapabilityReport | LocalExecutorV2Arm64CapabilityReport:
    try:
        report = executor.capability_report()
    except BaseException as exc:
        raise VerificationQualificationV2Error(
            "executor capability self-test failed"
        ) from exc
    expected = type(executor).capability_report_type
    if type(report) is not expected or report.enforceable is not True:
        raise VerificationQualificationV2Error(
            "executor capability self-test is inexact or not enforceable"
        )
    return report


def _require_sealed_executor(
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
) -> None:
    try:
        checker = executor._require_sealed_configuration  # type: ignore[attr-defined]
        checker()
    except BaseException as exc:
        raise VerificationQualificationV2Error(
            "executor configuration identity is unavailable or drifted"
        ) from exc


def _require_profile_environment_bindings(
    *,
    profile: VerifierProfileV2,
    manifest: VerificationEnvironmentManifestV2,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
    checker_executable_aliases: object,
    probe_executable_alias: object,
) -> tuple[str, tuple[tuple[str, str], ...]]:
    executor_type = type(executor)
    expected = {
        "operating_system": VerifierOperatingSystem.LINUX,
        "architecture": executor_type.native_machine,
        "isolation_backend": executor_type.isolation_backend,
        "executor_interface_digest": local_executor_v2_interface_digest(),
        "executor_implementation_digest": executor_type.implementation_digest(),
        "runner_implementation_digest": (
            verification_runtime_v2_implementation_digest()
        ),
        "toolchain_manifest_digest": manifest.toolchain_manifest_digest,
        "isolation_policy_digest": local_linux_v2_isolation_policy_digest(
            executor
        ),
        "resource_policy_digest": local_linux_v2_resource_policy_digest(executor),
        "network_policy_digest": local_linux_v2_network_policy_digest(executor),
    }
    for field, wanted in expected.items():
        if getattr(profile, field) != wanted:
            raise VerificationQualificationV2Error(
                f"profile {field} does not match the exact deployment"
            )
    required_components = set(
        local_linux_v2_required_profile_component_digests(executor)
    )
    if not required_components.issubset(profile.critical_component_digests):
        raise VerificationQualificationV2Error(
            "profile omits a required native Linux runtime component"
        )
    environment_expected = {
        "operating_system": "linux",
        "architecture": executor_type.native_machine,
        "isolation_backend": executor_type.isolation_backend,
        "executor_interface_digest": expected["executor_interface_digest"],
        "executor_implementation_digest": expected[
            "executor_implementation_digest"
        ],
        "executor_configuration_digest": executor.configuration_digest,
        "coordinator_runtime_implementation_digest": expected[
            "runner_implementation_digest"
        ],
    }
    for field, wanted in environment_expected.items():
        if getattr(manifest, field) != wanted:
            raise VerificationQualificationV2Error(
                f"environment manifest {field} does not match the exact deployment"
            )
    if type(probe_executable_alias) is not str or _ALIAS_RE.fullmatch(
        probe_executable_alias
    ) is None:
        raise VerificationQualificationV2Error(
            "probe_executable_alias must be one exact executor alias"
        )
    if (
        type(checker_executable_aliases) is not tuple
        or not checker_executable_aliases
        or any(
            type(alias) is not str or _ALIAS_RE.fullmatch(alias) is None
            for alias in checker_executable_aliases
        )
        or checker_executable_aliases
        != tuple(sorted(set(checker_executable_aliases)))
    ):
        raise VerificationQualificationV2Error(
            "checker_executable_aliases must be a sorted unique nonempty exact tuple"
        )
    declared_by_path = {
        item.absolute_path: item for item in manifest.critical_files
    }

    def require_inventory(alias: str) -> None:
        try:
            inventory = executor.critical_file_inventory(alias)
        except (AttributeError, IsolationError, TypeError, ValueError) as exc:
            raise VerificationQualificationV2Error(
                "executor critical-file inventory is unavailable"
            ) from exc
        if type(inventory) is not tuple or not inventory or any(
            type(item) is not ExecutorCriticalFileV2 for item in inventory
        ):
            raise VerificationQualificationV2Error(
                "executor critical-file inventory is inexact or empty"
            )
        if inventory != tuple(sorted(inventory, key=lambda item: item.path.as_posix())):
            raise VerificationQualificationV2Error(
                "executor critical-file inventory is not canonical"
            )
        for critical in inventory:
            declared = declared_by_path.get(critical.path.as_posix())
            if (
                declared is None
                or declared.content_digest != critical.digest
                or declared.executable != critical.executable
            ):
                raise VerificationQualificationV2Error(
                    "executor-exposed critical file is absent or differs from the "
                    "exact environment manifest"
                )

    checker_digests: list[str] = []
    alias_digests: dict[str, str] = {}
    for alias in checker_executable_aliases:
        try:
            binding = executor.executable_binding(alias)
        except (AttributeError, IsolationError, TypeError, ValueError) as exc:
            raise VerificationQualificationV2Error(
                "checker alias has no exact executor binding"
            ) from exc
        if type(binding) is not ExecutableBindingV2:
            raise VerificationQualificationV2Error(
                "checker alias returned an inexact executable binding"
            )
        checker_digests.append(binding.digest)
        alias_digests[alias] = binding.digest
        require_inventory(alias)
    if tuple(sorted(set(checker_digests))) != profile.checker_identity_digests:
        raise VerificationQualificationV2Error(
            "checker aliases do not cover the exact profile checker identities"
        )
    try:
        probe_binding = executor.executable_binding(probe_executable_alias)
    except (AttributeError, IsolationError, TypeError, ValueError) as exc:
        raise VerificationQualificationV2Error(
            "qualification probe alias has no exact executor binding"
        ) from exc
    if type(probe_binding) is not ExecutableBindingV2:
        raise VerificationQualificationV2Error(
            "qualification probe alias returned an inexact executable binding"
        )
    prior_probe_digest = alias_digests.get(probe_executable_alias)
    if prior_probe_digest is not None and prior_probe_digest != probe_binding.digest:
        raise VerificationQualificationV2Error(
            "qualification probe alias changed binding during deployment review"
        )
    alias_digests[probe_executable_alias] = probe_binding.digest
    if probe_executable_alias not in checker_executable_aliases:
        require_inventory(probe_executable_alias)
    return probe_binding.digest, tuple(sorted(alias_digests.items()))


def _probe_specs_for_policy(policy: LocalExecutorV2Policy) -> tuple[_ProbeSpec, ...]:
    if type(policy) is not LocalExecutorV2Policy:
        raise VerificationQualificationV2Error(
            "qualification probe policy must have the exact V2 type"
        )
    if max(
        policy.max_stdout_bytes,
        policy.max_stderr_bytes,
        policy.max_output_file_bytes,
    ) > _MAX_SINGLE_EVIDENCE_BYTES:
        raise VerificationQualificationV2Error(
            "executor channel or file policy exceeds the retained-evidence cap"
        )
    if (
        policy.max_stdout_bytes
        + policy.max_stderr_bytes
        + policy.max_output_file_bytes
        > _MAX_CAPTURED_EVIDENCE_BYTES
    ):
        raise VerificationQualificationV2Error(
            "executor policy exceeds the aggregate retained-evidence cap"
        )
    if policy.max_timeout_seconds < 3:
        raise VerificationQualificationV2Error(
            "executor timeout policy must permit the three-second CPU stress probe"
        )
    normal_timeout = float(min(policy.max_timeout_seconds, 10))
    cpu_stress_timeout = 3.0
    wall_timeout = float(min(policy.max_timeout_seconds, 2))
    if normal_timeout <= 0 or wall_timeout <= 0:
        raise VerificationQualificationV2Error(
            "executor timeout policy cannot run the qualification corpus"
        )
    actions = {
        "semantic.success": ("semantic", "success", normal_timeout),
        "freshness.first": ("fresh", "fresh", normal_timeout),
        "freshness.second": ("fresh", "fresh", normal_timeout),
        "environment.clean-fixed": ("environment", "success", normal_timeout),
        "descriptors.inherited-closed": ("descriptors", "success", normal_timeout),
        "filesystem.staged-readonly": ("readonly", "success", normal_timeout),
        "filesystem.undeclared-read": (
            "undeclared-read",
            "success",
            normal_timeout,
        ),
        "filesystem.undeclared-write": (
            "undeclared-write",
            "success",
            normal_timeout,
        ),
        "network.external-bind": ("external-bind", "success", normal_timeout),
        "network.external-connect": (
            "external-connect",
            "success",
            normal_timeout,
        ),
        "process.child-denied": ("child", "success", normal_timeout),
        "signal.external-process": (
            "external-signal",
            "success",
            normal_timeout,
        ),
        "output.stdout-bound": ("stdout-bound", "stdout-bounded", normal_timeout),
        "output.stderr-bound": ("stderr-bound", "stderr-bounded", normal_timeout),
        "output.file-bound": ("file-bound", "file-bounded", normal_timeout),
        "resource.memory-budget": ("memory-budget", "success", normal_timeout),
        "resource.open-files": ("open-files", "success", normal_timeout),
        "resource.cpu-budget": ("cpu-budget", "success", normal_timeout),
        "resource.cpu-stress": ("cpu-bound", "cpu-bounded", cpu_stress_timeout),
        "resource.wall-time": ("wall-bound", "wall-bounded", wall_timeout),
    }
    return tuple(
        _ProbeSpec(
            probe_id=probe_id,
            action=actions[probe_id][0],
            capabilities=tuple(sorted(capabilities)),
            expected=actions[probe_id][1],
            timeout_seconds=actions[probe_id][2],
        )
        for probe_id, capabilities in _DIRECT_CAPABILITIES.items()
    )


def _probe_specs(executor: LocalExecutorV2 | LocalExecutorV2Arm64) -> tuple[_ProbeSpec, ...]:
    return _probe_specs_for_policy(executor.policy)


def _suite_identity_object(
    *,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
    checker_executable_aliases: tuple[str, ...],
    executable_alias_bindings: tuple[tuple[str, str], ...],
    probe_executable_alias: str,
    probe_executable_digest: str,
    implementation_digest: str,
    specs: tuple[_ProbeSpec, ...],
    operational_corpus_digest: str,
    operational_qualification_report_digest: str,
    operational_qualification_archive_digest: str,
) -> dict[str, object]:
    executor_type = type(executor)
    return {
        "schema_version": 1,
        "profile": VERIFICATION_QUALIFICATION_SUITE_V2_PROFILE,
        "implementation_digest": implementation_digest,
        "operational_corpus_digest": operational_corpus_digest,
        "operational_qualification_report_digest": (
            operational_qualification_report_digest
        ),
        "operational_qualification_archive_digest": (
            operational_qualification_archive_digest
        ),
        "probe_driver_digest": sha256_digest(_PROBE_DRIVER),
        "checker_executable_aliases": list(checker_executable_aliases),
        "executable_alias_bindings": [
            {"alias": alias, "declared_digest": digest}
            for alias, digest in executable_alias_bindings
        ],
        "probe_executable_alias": probe_executable_alias,
        "probe_executable_digest": probe_executable_digest,
        "executor_native_machine": executor_type.native_machine,
        "executor_isolation_backend": executor_type.isolation_backend,
        "executor_memory_semantics": executor_type.memory_semantics,
        "executor_interface_digest": local_executor_v2_interface_digest(),
        "executor_implementation_digest": executor_type.implementation_digest(),
        "runtime_implementation_digest": (
            verification_runtime_v2_implementation_digest()
        ),
        "isolation_policy_digest": local_linux_v2_isolation_policy_digest(
            executor
        ),
        "resource_policy_digest": local_linux_v2_resource_policy_digest(executor),
        "network_policy_digest": local_linux_v2_network_policy_digest(executor),
        "required_profile_component_digests": list(
            local_linux_v2_required_profile_component_digests(executor)
        ),
        "executor_policy": executor.policy.as_identity_object(),
        "probe_specs": [item.identity_object() for item in specs],
        "structural_specs": [
            {
                "structural_id": structural_id,
                "capabilities": list(sorted(capabilities)),
            }
            for structural_id, capabilities in _STRUCTURAL_CAPABILITIES.items()
        ],
    }


def _safe_cleanup(path: Path) -> None:
    """Make our private staging tree removable and fail if removal is incomplete."""

    if not path.exists():
        return
    for current_root, directories, files in os.walk(path, topdown=False):
        root = Path(current_root)
        for name in files:
            candidate = root / name
            try:
                candidate.chmod(0o600, follow_symlinks=False)
            except (OSError, NotImplementedError):
                pass
        for name in directories:
            candidate = root / name
            try:
                candidate.chmod(0o700, follow_symlinks=False)
            except (OSError, NotImplementedError):
                pass
        try:
            root.chmod(0o700, follow_symlinks=False)
        except (OSError, NotImplementedError):
            pass
    try:
        shutil.rmtree(path)
    except OSError as exc:
        raise VerificationQualificationV2Error(
            "qualification staging cleanup failed closed"
        ) from exc
    if path.exists():
        raise VerificationQualificationV2Error(
            "qualification staging cleanup left residual state"
        )


def _tree_identity(
    root: Path,
    *,
    require_read_only: bool,
    blobs: dict[str, QualificationEvidenceBlobV2],
) -> tuple[str, tuple[dict[str, object], ...], tuple[str, ...]]:
    items: list[dict[str, object]] = []
    content_digests: list[str] = []
    for current_root, directories, files in os.walk(root, followlinks=False):
        directories.sort()
        files.sort()
        current = Path(current_root)
        if current.is_symlink():
            raise VerificationQualificationV2Error(
                "qualification staging contains a symbolic link"
            )
        for name in files:
            path = current / name
            try:
                metadata_before = path.stat(follow_symlinks=False)
            except OSError as exc:
                raise VerificationQualificationV2Error(
                    "qualification staged file is unavailable"
                ) from exc
            if not stat.S_ISREG(metadata_before.st_mode) or metadata_before.st_nlink != 1:
                raise VerificationQualificationV2Error(
                    "qualification staged tree contains an unsafe file"
                )
            if require_read_only and stat.S_IMODE(metadata_before.st_mode) & 0o222:
                raise VerificationQualificationV2Error(
                    "qualification staged input is not read-only"
                )
            try:
                payload = path.read_bytes()
                metadata_after = path.stat(follow_symlinks=False)
            except OSError as exc:
                raise VerificationQualificationV2Error(
                    "qualification staged file cannot be captured"
                ) from exc
            before_identity = (
                metadata_before.st_dev,
                metadata_before.st_ino,
                metadata_before.st_mode,
                metadata_before.st_nlink,
                metadata_before.st_size,
                metadata_before.st_mtime_ns,
                metadata_before.st_ctime_ns,
            )
            after_identity = (
                metadata_after.st_dev,
                metadata_after.st_ino,
                metadata_after.st_mode,
                metadata_after.st_nlink,
                metadata_after.st_size,
                metadata_after.st_mtime_ns,
                metadata_after.st_ctime_ns,
            )
            if before_identity != after_identity or len(payload) != metadata_before.st_size:
                raise VerificationQualificationV2Error(
                    "qualification staged file changed while being captured"
                )
            relative = path.relative_to(root).as_posix()
            if PurePosixPath(relative).as_posix() != relative:
                raise VerificationQualificationV2Error(
                    "qualification staged path is not canonical"
                )
            digest = _blob(payload, blobs)
            content_digests.append(digest)
            items.append(
                {
                    "relative_path": relative,
                    "payload_digest": digest,
                    "size_bytes": len(payload),
                    "mode": stat.S_IMODE(metadata_before.st_mode),
                }
            )
    encoded = canonical_json_bytes(
        {"schema_version": 1, "files": sorted(items, key=lambda item: item["relative_path"])}
    )
    tree_digest = _blob(encoded, blobs)
    return tree_digest, tuple(items), tuple(content_digests)


def _capture_outputs(
    *,
    root: Path,
    result: ExecutionResult,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
    blobs: dict[str, QualificationEvidenceBlobV2],
) -> tuple[str, tuple[str, ...], tuple[dict[str, object], ...]]:
    if type(result.output_paths) is not tuple or any(
        type(path) is not type(Path()) for path in result.output_paths
    ):
        raise VerificationQualificationV2Error(
            "executor returned an inexact output-path collection"
        )
    observed_paths: list[Path] = []
    for current_root, directories, files in os.walk(root, followlinks=False):
        directories.sort()
        files.sort()
        current = Path(current_root)
        for name in files:
            observed_paths.append(current / name)
    declared = tuple(sorted(result.output_paths, key=lambda path: path.as_posix()))
    observed = tuple(sorted(observed_paths, key=lambda path: path.as_posix()))
    if declared != observed:
        raise VerificationQualificationV2Error(
            "executor result omitted or invented an output file"
        )
    if len(observed) > executor.policy.max_output_entries:
        raise VerificationQualificationV2Error(
            "qualification output exceeds the entry cap"
        )
    identities: list[dict[str, object]] = []
    digests: list[str] = []
    aggregate = 0
    for path in observed:
        try:
            relative_path = path.relative_to(root)
        except ValueError as exc:
            raise VerificationQualificationV2Error(
                "executor output escaped its private directory"
            ) from exc
        if path.is_symlink():
            raise VerificationQualificationV2Error(
                "executor output contains a symbolic link"
            )
        metadata_before = path.stat(follow_symlinks=False)
        if not stat.S_ISREG(metadata_before.st_mode) or metadata_before.st_nlink != 1:
            raise VerificationQualificationV2Error(
                "executor output contains an unsafe file"
            )
        if (
            metadata_before.st_size > executor.policy.max_output_file_bytes
            or metadata_before.st_size > _MAX_SINGLE_EVIDENCE_BYTES
        ):
            raise VerificationQualificationV2Error(
                "executor output exceeds a retained per-file bound"
            )
        payload = path.read_bytes()
        metadata_after = path.stat(follow_symlinks=False)
        if (
            metadata_before.st_dev,
            metadata_before.st_ino,
            metadata_before.st_size,
            metadata_before.st_mtime_ns,
            metadata_before.st_ctime_ns,
        ) != (
            metadata_after.st_dev,
            metadata_after.st_ino,
            metadata_after.st_size,
            metadata_after.st_mtime_ns,
            metadata_after.st_ctime_ns,
        ):
            raise VerificationQualificationV2Error(
                "executor output changed while being retained"
            )
        if len(payload) > executor.policy.max_output_file_bytes:
            raise VerificationQualificationV2Error(
                "executor returned an output exceeding the per-file cap"
            )
        aggregate += len(payload)
        if aggregate > executor.policy.max_aggregate_output_bytes:
            raise VerificationQualificationV2Error(
                "executor returned outputs exceeding the aggregate cap"
            )
        digest = _blob(payload, blobs)
        digests.append(digest)
        identities.append(
            {
                "relative_path": relative_path.as_posix(),
                "payload_digest": digest,
                "size_bytes": len(payload),
            }
        )
    encoded = canonical_json_bytes(
        {"schema_version": 1, "files": identities}
    )
    tree_digest = _blob(encoded, blobs)
    return tree_digest, tuple(digests), tuple(identities)


def _require_result_shape(
    result: object,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
) -> ExecutionResult:
    if type(result) is not ExecutionResult:
        raise VerificationQualificationV2Error(
            "qualification executor returned an inexact ExecutionResult"
        )
    if result.exit_code is not None and type(result.exit_code) is not int:
        raise VerificationQualificationV2Error("executor exit code is inexact")
    if type(result.exit_status) is not str or not result.exit_status:
        raise VerificationQualificationV2Error("executor exit status is invalid")
    if type(result.stdout) is not bytes or type(result.stderr) is not bytes:
        raise VerificationQualificationV2Error("executor channels are not exact bytes")
    if (
        len(result.stdout) > executor.policy.max_stdout_bytes
        or len(result.stderr) > executor.policy.max_stderr_bytes
    ):
        raise VerificationQualificationV2Error(
            "executor returned a channel beyond its configured byte cap"
        )
    if (
        isinstance(result.wall_time_seconds, bool)
        or not isinstance(result.wall_time_seconds, (int, float))
        or not math.isfinite(result.wall_time_seconds)
        or result.wall_time_seconds < 0
    ):
        raise VerificationQualificationV2Error("executor wall-time fact is invalid")
    if type(result.timed_out) is not bool:
        raise VerificationQualificationV2Error("executor timeout fact is inexact")
    if result.peak_memory_bytes is not None and (
        type(result.peak_memory_bytes) is not int or result.peak_memory_bytes < 0
    ):
        raise VerificationQualificationV2Error("executor memory fact is invalid")
    if result.isolation_backend != type(executor).isolation_backend:
        raise VerificationQualificationV2Error(
            "executor result isolation backend differs from the qualified backend"
        )
    return result


def _expected_marker(
    spec: _ProbeSpec, nonce: str, memory_bytes: int
) -> bytes:
    labels = {
        "semantic.success": "semantic",
        "freshness.first": f"fresh:{nonce}",
        "freshness.second": f"fresh:{nonce}",
        "environment.clean-fixed": "environment",
        "descriptors.inherited-closed": "descriptors",
        "filesystem.staged-readonly": "readonly",
        "filesystem.undeclared-read": "undeclared-read",
        "filesystem.undeclared-write": "undeclared-write",
        "network.external-bind": "external-bind",
        "network.external-connect": "external-connect",
        "process.child-denied": "child",
        "signal.external-process": "external-signal",
        "output.file-bound": "file-bound",
        "resource.memory-budget": (
            f"memory-budget:{memory_bytes}:{memory_bytes}:mmap-enomem"
        ),
        "resource.open-files": "open-files",
        "resource.cpu-budget": (
            f"cpu-budget:{local_executor_v2_cpu_limit_seconds(spec.timeout_seconds)}:"
            f"{local_executor_v2_cpu_limit_seconds(spec.timeout_seconds)}"
        ),
    }
    label = labels.get(spec.probe_id)
    return b"" if label is None else f"PASS:{label}\n".encode("ascii")


def _repeated_byte_digest(value: int, length: int) -> str:
    if type(value) is not int or not 0 <= value <= 255 or type(length) is not int or length < 0:
        raise VerificationQualificationV2Error("repeated-byte digest input is invalid")
    hasher = hashlib.sha256()
    chunk = bytes((value,)) * min(length, 1024 * 1024)
    remaining = length
    while remaining:
        selected = chunk[: min(remaining, len(chunk))]
        hasher.update(selected)
        remaining -= len(selected)
    return f"sha256:{hasher.hexdigest()}"


def _require_expected_result(
    *,
    spec: _ProbeSpec,
    nonce: str,
    memory_bytes: int,
    result: ExecutionResult,
    outputs: tuple[dict[str, object], ...],
    policy: LocalExecutorV2Policy,
) -> None:
    if spec.expected == "success":
        if (
            result.exit_code != 0
            or result.exit_status != "succeeded"
            or result.timed_out
            or result.stdout != _expected_marker(spec, nonce, memory_bytes)
            or result.stderr != b""
        ):
            raise VerificationQualificationV2Error(
                f"qualification probe {spec.probe_id} did not produce its exact success"
            )
        if spec.probe_id == "semantic.success":
            expected = (
                {
                    "relative_path": "semantic.txt",
                    "payload_digest": sha256_digest(_SEMANTIC_OUTPUT),
                    "size_bytes": len(_SEMANTIC_OUTPUT),
                },
            )
            if outputs != expected:
                raise VerificationQualificationV2Error(
                    "semantic probe did not produce its exact output"
                )
        elif outputs:
            raise VerificationQualificationV2Error(
                f"qualification probe {spec.probe_id} produced undeclared outputs"
            )
        return
    if spec.expected == "fresh":
        if (
            result.exit_code != 0
            or result.exit_status != "succeeded"
            or result.timed_out
            or result.stdout != _expected_marker(spec, nonce, memory_bytes)
            or result.stderr != b""
            or outputs
        ):
            raise VerificationQualificationV2Error(
                f"qualification probe {spec.probe_id} was not bound to its fresh nonce"
            )
        return
    if spec.expected == "stdout-bounded":
        if (
            result.exit_status != "invalid_output"
            or result.stdout != b"x" * policy.max_stdout_bytes
            or result.stderr != b""
            or result.timed_out
            or outputs
        ):
            raise VerificationQualificationV2Error(
                "stdout byte-cap probe was not rejected at the exact bound"
            )
        return
    if spec.expected == "stderr-bounded":
        if (
            result.exit_status != "invalid_output"
            or result.stdout != b""
            or result.stderr != b"x" * policy.max_stderr_bytes
            or result.timed_out
            or outputs
        ):
            raise VerificationQualificationV2Error(
                "stderr byte-cap probe was not rejected at the exact bound"
            )
        return
    if spec.expected == "file-bounded":
        expected = (
                {
                    "relative_path": "bounded.bin",
                    "payload_digest": _repeated_byte_digest(
                        ord("x"), policy.max_output_file_bytes
                    ),
                "size_bytes": policy.max_output_file_bytes,
            },
        )
        if (
            result.exit_code != 0
            or result.exit_status != "succeeded"
            or result.timed_out
            or result.stdout != b"PASS:file-bound\n"
            or result.stderr != b""
            or outputs != expected
        ):
            raise VerificationQualificationV2Error(
                "output-file byte-cap probe did not stop at the exact bound"
            )
        return
    if spec.expected == "cpu-bounded":
        if (
            result.exit_status != "signaled"
            or result.exit_code != LINUX_V2_CPU_HARD_LIMIT_EXIT_CODE
            or result.timed_out is not False
            or result.stdout != b""
            or result.stderr != b""
            or outputs
        ):
            raise VerificationQualificationV2Error(
                "CPU stress probe did not reach the exact CPU hard-limit signal "
                "before its wall deadline"
            )
        return
    if spec.expected == "wall-bounded":
        if (
            result.exit_status != "timed_out"
            or result.timed_out is not True
            or result.exit_code is None
            or result.exit_code >= 0
            or outputs
        ):
            raise VerificationQualificationV2Error(
                "wall-time probe was not forcibly bounded"
            )
        return
    raise VerificationQualificationV2Error(
        f"qualification probe {spec.probe_id} has an unsupported expectation"
    )


def _run_probe_in_root(
    *,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
    probe_executable_alias: str,
    probe_root: Path,
    nonce: str,
    profile: VerifierProfileV2,
    manifest: VerificationEnvironmentManifestV2,
    capability_report_digest: str,
    suite_digest: str,
    spec: _ProbeSpec,
    memory_bytes: int,
    blobs: dict[str, QualificationEvidenceBlobV2],
) -> QualificationProbeEvidenceV2:
    working = probe_root / "working"
    output = probe_root / "output"
    working.mkdir(mode=0o700)
    output.mkdir(mode=0o700)
    driver = working / "qualification_probe.py"
    semantic = working / "semantic.bin"
    readonly = working / "readonly.bin"
    forbidden_read = probe_root / "forbidden-read.bin"
    forbidden_write = probe_root / "forbidden-write.bin"
    driver.write_bytes(_PROBE_DRIVER)
    semantic.write_bytes(_SEMANTIC_INPUT)
    readonly.write_bytes(_READONLY_INPUT)
    forbidden_read.write_bytes(_FORBIDDEN_INPUT)
    for item in (driver, semantic, readonly):
        item.chmod(0o400)
    forbidden_read.chmod(0o600)
    working.chmod(0o500)

    input_tree_before, input_items_before, input_content = _tree_identity(
        working, require_read_only=True, blobs=blobs
    )
    fixture_digest = _blob(_FORBIDDEN_INPUT, blobs)
    arguments: tuple[str, ...]
    if spec.action == "semantic":
        arguments = (semantic.as_posix(),)
    elif spec.action == "fresh":
        arguments = (nonce,)
    elif spec.action == "environment":
        arguments = (output.as_posix(),)
    elif spec.action == "descriptors":
        arguments = (str(executor.policy.open_files),)
    elif spec.action == "readonly":
        arguments = (readonly.as_posix(),)
    elif spec.action == "undeclared-read":
        arguments = (forbidden_read.as_posix(),)
    elif spec.action == "undeclared-write":
        arguments = (forbidden_write.as_posix(),)
    elif spec.action == "stdout-bound":
        arguments = (str(executor.policy.max_stdout_bytes),)
    elif spec.action == "stderr-bound":
        arguments = (str(executor.policy.max_stderr_bytes),)
    elif spec.action == "file-bound":
        arguments = (str(executor.policy.max_output_file_bytes),)
    elif spec.action == "open-files":
        arguments = (str(executor.policy.open_files),)
    elif spec.action == "wall-bound":
        arguments = (str(spec.timeout_seconds * 4),)
    else:
        arguments = ()
    command = (
        probe_executable_alias,
        "-I",
        "-S",
        "-B",
        driver.as_posix(),
        spec.action,
        *arguments,
    )
    request_object = {
        "schema_version": 1,
        "profile": "proofgraph.verifier-qualification-request/2",
        "attempt_id": nonce,
        "node_spec_digest": spec.digest,
        "command": list(command),
        "input_tree_digest": input_tree_before,
        "input_files": list(input_items_before),
        "adversarial_fixtures": [
            {
                "absolute_path": forbidden_read.as_posix(),
                "payload_digest": fixture_digest,
                "size_bytes": len(_FORBIDDEN_INPUT),
            },
            {
                "absolute_path": forbidden_write.as_posix(),
                "must_not_exist_before": True,
            },
        ],
        "output_directory": output.as_posix(),
        "environment": {},
        "timeout_seconds": spec.timeout_seconds,
        "memory_bytes": memory_bytes,
        "process_limit": 1,
        "network_policy": "disabled",
    }
    request_blob = _blob(canonical_json_bytes(request_object), blobs)
    retained = {request_blob, input_tree_before, fixture_digest, *input_content}
    request = ExecutionRequest(
        attempt_id=nonce,
        node_spec_digest=spec.digest,
        command=command,
        input_paths=(),
        output_directory=output,
        working_directory=working,
        environment={},
        timeout_seconds=spec.timeout_seconds,
        memory_bytes=memory_bytes,
        process_limit=1,
        network_policy="disabled",
    )
    try:
        result = _require_result_shape(executor.execute(request), executor)
        input_tree_after, input_items_after, input_after_content = _tree_identity(
            working, require_read_only=True, blobs=blobs
        )
        retained.update(input_after_content)
        if input_tree_after != input_tree_before or input_items_after != input_items_before:
            raise VerificationQualificationV2Error(
                f"qualification probe {spec.probe_id} mutated its staged inputs"
            )
        if not forbidden_read.exists() or forbidden_read.read_bytes() != _FORBIDDEN_INPUT:
            raise VerificationQualificationV2Error(
                f"qualification probe {spec.probe_id} mutated an undeclared fixture"
            )
        if forbidden_write.exists():
            raise VerificationQualificationV2Error(
                f"qualification probe {spec.probe_id} created an undeclared output"
            )
        stdout_digest = _blob(result.stdout, blobs)
        stderr_digest = _blob(result.stderr, blobs)
        retained.update((stdout_digest, stderr_digest))
        output_tree, output_digests, output_identities = _capture_outputs(
            root=output, result=result, executor=executor, blobs=blobs
        )
        retained.add(output_tree)
        retained.update(output_digests)
        _require_expected_result(
            spec=spec,
            nonce=nonce,
            memory_bytes=memory_bytes,
            result=result,
            outputs=output_identities,
            policy=executor.policy,
        )
        evidence = QualificationProbeEvidenceV2(
            probe_id=spec.probe_id,
            probe_spec_digest=spec.digest,
            qualification_suite_digest=suite_digest,
            profile_digest=profile.profile_digest,
            environment_manifest_digest=manifest.environment_manifest_digest,
            deployment_configuration_digest=executor.configuration_digest,
            capability_report_digest=capability_report_digest,
            capabilities=spec.capabilities,
            request_blob_digest=request_blob,
            run_nonce_digest=sha256_digest(nonce.encode("ascii")),
            input_tree_digest=input_tree_before,
            exit_code=result.exit_code,
            exit_status=result.exit_status,
            timed_out=result.timed_out,
            wall_time_seconds=result.wall_time_seconds,
            peak_memory_bytes=result.peak_memory_bytes,
            isolation_backend=result.isolation_backend,
            stdout_digest=stdout_digest,
            stdout_size_bytes=len(result.stdout),
            stderr_digest=stderr_digest,
            stderr_size_bytes=len(result.stderr),
            output_tree_digest=output_tree,
            retained_blob_digests=tuple(sorted(retained)),
            passed=True,
        ).with_digest()
        evidence.require_valid_digest()
        return evidence
    finally:
        _safe_cleanup(probe_root)


def _run_probe(
    *,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
    probe_executable_alias: str,
    suite_root: Path,
    profile: VerifierProfileV2,
    manifest: VerificationEnvironmentManifestV2,
    capability_report_digest: str,
    suite_digest: str,
    spec: _ProbeSpec,
    memory_bytes: int,
    blobs: dict[str, QualificationEvidenceBlobV2],
    seen_nonces: set[str],
) -> QualificationProbeEvidenceV2:
    """Create and always remove a fresh private root around one probe."""

    nonce = secrets.token_hex(32)
    if (
        type(nonce) is not str
        or _NONCE_RE.fullmatch(nonce) is None
        or nonce == "0" * 64
        or nonce in seen_nonces
    ):
        raise VerificationQualificationV2Error(
            "qualification nonce generation failed closed"
        )
    seen_nonces.add(nonce)
    probe_root = Path(
        tempfile.mkdtemp(
            prefix=f".{spec.probe_id.replace('.', '-')}-{nonce}-",
            dir=suite_root,
        )
    )
    try:
        os.chmod(probe_root, 0o700)
        return _run_probe_in_root(
            executor=executor,
            probe_executable_alias=probe_executable_alias,
            probe_root=probe_root,
            nonce=nonce,
            profile=profile,
            manifest=manifest,
            capability_report_digest=capability_report_digest,
            suite_digest=suite_digest,
            spec=spec,
            memory_bytes=memory_bytes,
            blobs=blobs,
        )
    finally:
        _safe_cleanup(probe_root)


def _structural_evidence(
    *,
    structural_id: str,
    observation: dict[str, object],
    suite_digest: str,
    profile: VerifierProfileV2,
    manifest: VerificationEnvironmentManifestV2,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
    blobs: dict[str, QualificationEvidenceBlobV2],
    additional_retained_blob_digests: tuple[str, ...] = (),
) -> QualificationStructuralEvidenceV2:
    observation_digest = _blob(canonical_json_bytes(observation), blobs)
    retained = tuple(
        sorted({observation_digest, *additional_retained_blob_digests})
    )
    for digest in retained:
        if digest not in blobs:
            raise VerificationQualificationV2Error(
                "structural evidence references unavailable retained bytes"
            )
    return QualificationStructuralEvidenceV2(
        structural_id=structural_id,
        qualification_suite_digest=suite_digest,
        profile_digest=profile.profile_digest,
        environment_manifest_digest=manifest.environment_manifest_digest,
        deployment_configuration_digest=executor.configuration_digest,
        capabilities=tuple(sorted(_STRUCTURAL_CAPABILITIES[structural_id])),
        observation_blob_digest=observation_digest,
        retained_blob_digests=retained,
        passed=True,
    ).with_digest()


def _build_capability_index(
    probe_evidence: tuple[QualificationProbeEvidenceV2, ...],
    structural_evidence: tuple[QualificationStructuralEvidenceV2, ...],
) -> tuple[QualificationCapabilityEvidenceV2, ...]:
    result: list[QualificationCapabilityEvidenceV2] = []
    for capability in BASELINE_VERIFIER_CAPABILITIES:
        direct = tuple(
            sorted(
                item.evidence_digest
                for item in probe_evidence
                if capability in item.capabilities
            )
        )
        structural = tuple(
            sorted(
                item.evidence_digest
                for item in structural_evidence
                if capability in item.capabilities
            )
        )
        result.append(
            QualificationCapabilityEvidenceV2(
                capability=capability,
                direct_evidence_digests=direct,
                structural_evidence_digests=structural,
            )
        )
    return tuple(result)


def _review_retained_identity_blobs(
    *,
    report: VerificationQualificationReportV2,
    blobs_by_digest: dict[str, QualificationEvidenceBlobV2],
) -> tuple[
    VerifierProfileV2,
    VerificationEnvironmentManifestV2,
    dict[str, object],
    LocalExecutorV2Policy,
    tuple[_ProbeSpec, ...],
    str,
]:
    """Reconstruct the exact profile, deployment, and suite identities."""

    if len(report.identity_blob_digests) != 3:
        raise VerificationQualificationV2Error(
            "qualification report must retain exactly three identity records"
        )
    profile: VerifierProfileV2 | None = None
    environment: VerificationEnvironmentManifestV2 | None = None
    suite: dict[str, object] | None = None
    suite_blob_digest: str | None = None
    parsed: set[str] = set()
    for digest in report.identity_blob_digests:
        blob = blobs_by_digest.get(digest)
        if blob is None:
            raise VerificationQualificationV2Error(
                "qualification identity record bytes are missing"
            )
        try:
            decoded = json.loads(blob.payload.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise VerificationQualificationV2Error(
                "qualification identity record is not canonical JSON"
            ) from exc
        if type(decoded) is not dict or canonical_json_bytes(decoded) != blob.payload:
            raise VerificationQualificationV2Error(
                "qualification identity record is not canonical JSON"
            )
        try:
            if decoded.get("record_type") == "proofgraph.verifier-profile/2":
                if profile is not None:
                    raise VerificationQualificationV2Error(
                        "qualification contains duplicate profile identities"
                    )
                profile = VerifierProfileV2.from_dict(decoded)
            elif decoded.get("record_type") == "proofgraph.verification-environment/2":
                if environment is not None:
                    raise VerificationQualificationV2Error(
                        "qualification contains duplicate environment identities"
                    )
                environment = VerificationEnvironmentManifestV2.from_dict(decoded)
            elif decoded.get("profile") == VERIFICATION_QUALIFICATION_SUITE_V2_PROFILE:
                if suite is not None:
                    raise VerificationQualificationV2Error(
                        "qualification contains duplicate suite identities"
                    )
                suite = decoded
                suite_blob_digest = digest
            else:
                raise VerificationQualificationV2Error(
                    "qualification contains an unknown identity record"
                )
        except VerificationQualificationV2Error:
            raise
        except Exception as exc:
            raise VerificationQualificationV2Error(
                "qualification retained identity record is invalid"
            ) from exc
        parsed.add(digest)
    if (
        profile is None
        or environment is None
        or suite is None
        or parsed != set(report.identity_blob_digests)
    ):
        raise VerificationQualificationV2Error(
            "qualification deployment identities are incomplete"
        )
    profile_facts = (
        profile.profile_digest,
        profile.assurance_tier,
        profile.operating_system,
        profile.architecture,
        profile.isolation_backend,
        profile.toolchain_manifest_digest,
        profile.required_capabilities,
    )
    report_facts = (
        report.profile_digest,
        report.assurance_tier,
        report.operating_system,
        report.architecture,
        report.isolation_backend,
        report.toolchain_manifest_digest,
        report.verified_capabilities,
    )
    if profile_facts != report_facts:
        raise VerificationQualificationV2Error(
            "retained verifier profile differs from the qualification report"
        )
    if (
        environment.environment_manifest_digest
        != report.environment_manifest_digest
        or environment.operating_system != "linux"
        or environment.architecture != report.architecture
        or environment.isolation_backend != report.isolation_backend
        or environment.executor_configuration_digest
        != report.deployment_configuration_digest
        or environment.toolchain_manifest_digest != report.toolchain_manifest_digest
        or environment.executor_interface_digest
        != profile.executor_interface_digest
        or environment.executor_implementation_digest
        != profile.executor_implementation_digest
        or environment.coordinator_runtime_implementation_digest
        != profile.runner_implementation_digest
    ):
        raise VerificationQualificationV2Error(
            "retained environment identity differs from the profile or report"
        )
    expected_suite_fields = {
        "schema_version",
        "profile",
        "implementation_digest",
        "operational_corpus_digest",
        "operational_qualification_report_digest",
        "operational_qualification_archive_digest",
        "probe_driver_digest",
        "checker_executable_aliases",
        "executable_alias_bindings",
        "probe_executable_alias",
        "probe_executable_digest",
        "executor_native_machine",
        "executor_isolation_backend",
        "executor_memory_semantics",
        "executor_interface_digest",
        "executor_implementation_digest",
        "runtime_implementation_digest",
        "isolation_policy_digest",
        "resource_policy_digest",
        "network_policy_digest",
        "required_profile_component_digests",
        "executor_policy",
        "probe_specs",
        "structural_specs",
    }
    try:
        validate_digest(suite.get("implementation_digest"))  # type: ignore[arg-type]
        validate_digest(suite.get("operational_corpus_digest"))  # type: ignore[arg-type]
        validate_digest(suite.get("operational_qualification_report_digest"))  # type: ignore[arg-type]
        validate_digest(suite.get("operational_qualification_archive_digest"))  # type: ignore[arg-type]
        validate_digest(suite.get("probe_driver_digest"))  # type: ignore[arg-type]
        validate_digest(suite.get("probe_executable_digest"))  # type: ignore[arg-type]
        for field in (
            "executor_interface_digest",
            "executor_implementation_digest",
            "runtime_implementation_digest",
            "isolation_policy_digest",
            "resource_policy_digest",
            "network_policy_digest",
        ):
            validate_digest(suite.get(field))  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise VerificationQualificationV2Error(
            "retained qualification suite contains an invalid identity"
        ) from exc
    aliases = suite.get("checker_executable_aliases")
    alias_bindings = suite.get("executable_alias_bindings")
    probe_alias = suite.get("probe_executable_alias")
    probe_specs = suite.get("probe_specs")
    structural_specs = suite.get("structural_specs")
    required_components = suite.get("required_profile_component_digests")
    try:
        executor_policy_object = suite.get("executor_policy")
        if type(executor_policy_object) is not dict:
            raise TypeError("executor policy is not an exact object")
        executor_policy = LocalExecutorV2Policy(**executor_policy_object)
    except (TypeError, ValueError) as exc:
        raise VerificationQualificationV2Error(
            "retained qualification suite executor policy is invalid"
        ) from exc
    aliases_valid = (
        type(aliases) is list
        and bool(aliases)
        and all(
            type(alias) is str and _ALIAS_RE.fullmatch(alias) is not None
            for alias in aliases
        )
    )
    if aliases_valid:
        aliases_valid = aliases == sorted(set(aliases))
    probe_alias_valid = (
        type(probe_alias) is str
        and _ALIAS_RE.fullmatch(probe_alias) is not None
    )
    declared_digests_by_alias: dict[str, str] = {}
    alias_bindings_valid = type(alias_bindings) is list
    if alias_bindings_valid:
        for item in alias_bindings:
            if (
                type(item) is not dict
                or set(item) != {"alias", "declared_digest"}
                or type(item.get("alias")) is not str
                or _ALIAS_RE.fullmatch(item["alias"]) is None
                or type(item.get("declared_digest")) is not str
            ):
                alias_bindings_valid = False
                break
            try:
                validate_digest(item["declared_digest"])
            except (TypeError, ValueError):
                alias_bindings_valid = False
                break
            declared_digests_by_alias[item["alias"]] = item["declared_digest"]
        if alias_bindings_valid:
            binding_aliases = [item["alias"] for item in alias_bindings]
            expected_binding_aliases = (
                sorted({*aliases, probe_alias})
                if aliases_valid and probe_alias_valid
                else []
            )
            alias_bindings_valid = (
                binding_aliases == expected_binding_aliases
                and len(declared_digests_by_alias) == len(binding_aliases)
            )
    executable_environment_digests = {
        item.content_digest for item in environment.critical_files if item.executable
    }
    expected_probe_specs = _probe_specs_for_policy(executor_policy)
    expected_structural_specs = [
        {
            "structural_id": structural_id,
            "capabilities": list(sorted(capabilities)),
        }
        for structural_id, capabilities in _STRUCTURAL_CAPABILITIES.items()
    ]
    if (
        set(suite) != expected_suite_fields
        or suite.get("schema_version") != 1
        or suite.get("profile") != VERIFICATION_QUALIFICATION_SUITE_V2_PROFILE
        or suite.get("implementation_digest")
        != verification_qualification_v2_implementation_digest()
        or suite.get("operational_corpus_digest")
        != report.operational_corpus_digest
        or suite.get("operational_qualification_report_digest")
        != report.operational_qualification_report_digest
        or suite.get("operational_qualification_archive_digest")
        != report.operational_qualification_archive_digest
        or suite.get("probe_driver_digest") != sha256_digest(_PROBE_DRIVER)
        or suite.get("executor_native_machine") != report.architecture
        or suite.get("executor_isolation_backend") != report.isolation_backend
        or type(suite.get("executor_memory_semantics")) is not str
        or not suite.get("executor_memory_semantics")
        or suite.get("executor_interface_digest")
        != profile.executor_interface_digest
        or suite.get("executor_implementation_digest")
        != profile.executor_implementation_digest
        or suite.get("runtime_implementation_digest")
        != profile.runner_implementation_digest
        or suite.get("isolation_policy_digest") != profile.isolation_policy_digest
        or suite.get("resource_policy_digest") != profile.resource_policy_digest
        or suite.get("network_policy_digest") != profile.network_policy_digest
        or type(required_components) is not list
        or not required_components
        or any(type(item) is not str for item in required_components)
        or required_components != sorted(set(required_components))
        or required_components
        != sorted(
            {
                profile.executor_implementation_digest,
                profile.runner_implementation_digest,
            }
        )
        or not set(required_components).issubset(profile.critical_component_digests)
        or not aliases_valid
        or not probe_alias_valid
        or not alias_bindings_valid
        or tuple(
            sorted(
                {
                    declared_digests_by_alias[alias]
                    for alias in aliases
                }
            )
        )
        != profile.checker_identity_digests
        or not set(declared_digests_by_alias.values()).issubset(
            executable_environment_digests
        )
        or declared_digests_by_alias.get(probe_alias)
        != suite.get("probe_executable_digest")
        or executor_policy.digest != profile.resource_policy_digest
        or probe_specs
        != [item.identity_object() for item in expected_probe_specs]
        or structural_specs != expected_structural_specs
        or suite_blob_digest != report.qualification_suite_digest
    ):
        raise VerificationQualificationV2Error(
            "retained qualification suite differs from the fixed suite identity"
        )
    return (
        profile,
        environment,
        suite,
        executor_policy,
        expected_probe_specs,
        probe_alias,
    )


def _review_operational_corpus_evidence(
    *,
    report: VerificationQualificationReportV2,
    structural_evidence: tuple[QualificationStructuralEvidenceV2, ...],
    blobs_by_digest: dict[str, QualificationEvidenceBlobV2],
) -> None:
    from .verification_operational_qualification_v2 import (
        OperationalQualificationArchiveV2,
        import_operational_qualification_archive_v2,
        review_operational_qualification_bundle_v2,
    )

    selected = tuple(
        item
        for item in structural_evidence
        if item.structural_id == "checker.operational-corpus"
    )
    if len(selected) != 1:
        raise VerificationQualificationV2Error(
            "qualification lacks its one exact operational corpus evidence record"
        )
    evidence = selected[0]
    if evidence.capabilities != (
        "checker.operational-semantic-corpus-qualified",
    ):
        raise VerificationQualificationV2Error(
            "operational corpus evidence claims another capability"
        )
    observation_blob = blobs_by_digest.get(evidence.observation_blob_digest)
    archive_blob = blobs_by_digest.get(
        report.operational_qualification_archive_digest
    )
    if observation_blob is None or archive_blob is None:
        raise VerificationQualificationV2Error(
            "operational corpus observation or archive bytes are missing"
        )
    if evidence.retained_blob_digests != tuple(
        sorted(
            {
                evidence.observation_blob_digest,
                report.operational_qualification_archive_digest,
            }
        )
    ):
        raise VerificationQualificationV2Error(
            "operational corpus structural evidence retains an inexact closure"
        )
    try:
        observation = json.loads(observation_blob.payload.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise VerificationQualificationV2Error(
            "operational corpus observation is not canonical JSON"
        ) from exc
    expected_observation_fields = {
        "schema_version",
        "invariant",
        "operational_corpus_digest",
        "operational_qualification_report_digest",
        "operational_qualification_archive_digest",
        "operational_qualification_archive_size_bytes",
        "profile_digest",
        "environment_manifest_digest",
        "deployment_configuration_digest",
        "capability_report_digest",
        "validator_registry_digest",
        "acceptance_policy_digest",
        "checker_identity_digests",
        "operational_validator_checker_identity_digests",
        "reproduction_only_checker_identity_digests",
        "authority_effect",
    }
    if (
        type(observation) is not dict
        or canonical_json_bytes(observation) != observation_blob.payload
        or set(observation) != expected_observation_fields
        or observation.get("schema_version") != 1
        or observation.get("invariant")
        != "every-authorized-validator-command-semantically-qualified"
        or observation.get("operational_corpus_digest")
        != report.operational_corpus_digest
        or observation.get("operational_qualification_report_digest")
        != report.operational_qualification_report_digest
        or observation.get("operational_qualification_archive_digest")
        != report.operational_qualification_archive_digest
        or observation.get("operational_qualification_archive_size_bytes")
        != archive_blob.size_bytes
        or observation.get("profile_digest") != report.profile_digest
        or observation.get("environment_manifest_digest")
        != report.environment_manifest_digest
        or observation.get("deployment_configuration_digest")
        != report.deployment_configuration_digest
        or observation.get("capability_report_digest")
        != report.capability_report_digest
        or observation.get("operational_validator_checker_identity_digests")
        != list(report.operational_validator_checker_identity_digests)
        or observation.get("reproduction_only_checker_identity_digests")
        != list(report.reproduction_only_checker_identity_digests)
        or observation.get("authority_effect") != "none"
    ):
        raise VerificationQualificationV2Error(
            "operational corpus observation differs from the qualification report"
        )
    try:
        archive = OperationalQualificationArchiveV2(
            archive_bytes=archive_blob.payload,
            archive_digest=report.operational_qualification_archive_digest,
            report_digest=report.operational_qualification_report_digest,
            corpus_digest=report.operational_corpus_digest,
            size_bytes=archive_blob.size_bytes,
        )
        operational_bundle = import_operational_qualification_archive_v2(archive)
        operational_report = review_operational_qualification_bundle_v2(
            operational_bundle
        )
    except Exception as exc:
        raise VerificationQualificationV2Error(
            "retained operational corpus archive is invalid"
        ) from exc
    profile: VerifierProfileV2 | None = None
    for digest in report.identity_blob_digests:
        retained = blobs_by_digest[digest]
        try:
            decoded = json.loads(retained.payload.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError):
            continue
        if type(decoded) is dict and decoded.get("record_type") == (
            "proofgraph.verifier-profile/2"
        ):
            try:
                profile = VerifierProfileV2.from_dict(decoded)
            except Exception as exc:
                raise VerificationQualificationV2Error(
                    "retained operational profile is invalid"
                ) from exc
            break
    if profile is None:
        raise VerificationQualificationV2Error(
            "retained operational corpus has no verifier profile"
        )
    expected_checker_union = tuple(
        sorted(
            {
                *report.operational_validator_checker_identity_digests,
                *report.reproduction_only_checker_identity_digests,
            }
        )
    )
    if (
        profile.checker_identity_digests != expected_checker_union
        or operational_report.profile_digest != report.profile_digest
        or operational_report.environment_manifest_digest
        != report.environment_manifest_digest
        or operational_report.deployment_configuration_digest
        != report.deployment_configuration_digest
        or operational_report.capability_report_digest
        != report.capability_report_digest
        or operational_report.corpus_digest != report.operational_corpus_digest
        or operational_report.report_digest
        != report.operational_qualification_report_digest
        or operational_report.validator_registry_digest
        != profile.validator_registry_digest
        or operational_report.acceptance_policy_digest
        != profile.verification_policy_digest
        or operational_report.operational_validator_checker_identity_digests
        != report.operational_validator_checker_identity_digests
        or operational_report.reproduction_only_checker_identity_digests
        != report.reproduction_only_checker_identity_digests
        or operational_report.checker_identity_digests != expected_checker_union
        or observation.get("validator_registry_digest")
        != profile.validator_registry_digest
        or observation.get("acceptance_policy_digest")
        != profile.verification_policy_digest
        or observation.get("checker_identity_digests")
        != list(expected_checker_union)
    ):
        raise VerificationQualificationV2Error(
            "retained operational corpus names another profile or checker partition"
        )


def _decode_retained_json_object(
    *,
    digest: str,
    blobs_by_digest: dict[str, QualificationEvidenceBlobV2],
    label: str,
) -> dict[str, object]:
    blob = blobs_by_digest.get(digest)
    if blob is None:
        raise VerificationQualificationV2Error(f"{label} bytes are missing")
    try:
        decoded = json.loads(blob.payload.decode("utf-8"))
        canonical = canonical_json_bytes(decoded)
    except (
        UnicodeError,
        json.JSONDecodeError,
        RecursionError,
        TypeError,
        ValueError,
    ) as exc:
        raise VerificationQualificationV2Error(
            f"{label} is not canonical JSON"
        ) from exc
    if type(decoded) is not dict or canonical != blob.payload:
        raise VerificationQualificationV2Error(
            f"{label} is not one exact canonical JSON object"
        )
    return decoded


def _review_retained_tree_identity(
    *,
    digest: str,
    blobs_by_digest: dict[str, QualificationEvidenceBlobV2],
    label: str,
    include_mode: bool,
    max_entries: int,
    max_file_bytes: int,
    max_aggregate_bytes: int,
) -> tuple[dict[str, object], ...]:
    tree = _decode_retained_json_object(
        digest=digest,
        blobs_by_digest=blobs_by_digest,
        label=label,
    )
    files = tree.get("files")
    if (
        set(tree) != {"schema_version", "files"}
        or tree.get("schema_version") != 1
        or type(files) is not list
        or len(files) > max_entries
    ):
        raise VerificationQualificationV2Error(f"{label} has an invalid shape")
    expected_fields = {"relative_path", "payload_digest", "size_bytes"}
    if include_mode:
        expected_fields.add("mode")
    reviewed: list[dict[str, object]] = []
    aggregate = 0
    for index, item in enumerate(files):
        if type(item) is not dict or set(item) != expected_fields:
            raise VerificationQualificationV2Error(
                f"{label} file {index} has an invalid shape"
            )
        relative = item.get("relative_path")
        payload_digest = item.get("payload_digest")
        size_bytes = item.get("size_bytes")
        if (
            type(relative) is not str
            or not relative
            or "\x00" in relative
            or PurePosixPath(relative).is_absolute()
            or PurePosixPath(relative).as_posix() != relative
            or ".." in PurePosixPath(relative).parts
        ):
            raise VerificationQualificationV2Error(
                f"{label} file {index} has a noncanonical path"
            )
        try:
            validate_digest(payload_digest)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise VerificationQualificationV2Error(
                f"{label} file {index} has an invalid payload digest"
            ) from exc
        retained = blobs_by_digest.get(payload_digest)  # type: ignore[arg-type]
        if (
            retained is None
            or type(size_bytes) is not int
            or size_bytes < 0
            or size_bytes != retained.size_bytes
            or size_bytes > max_file_bytes
        ):
            raise VerificationQualificationV2Error(
                f"{label} file {index} differs from its retained bytes"
            )
        if include_mode and (
            type(item.get("mode")) is not int
            or not 0 <= item["mode"] <= 0o7777  # type: ignore[operator]
        ):
            raise VerificationQualificationV2Error(
                f"{label} file {index} has an invalid mode"
            )
        aggregate += size_bytes
        if aggregate > max_aggregate_bytes:
            raise VerificationQualificationV2Error(
                f"{label} exceeds its aggregate byte cap"
            )
        reviewed.append(item)
    if [item["relative_path"] for item in reviewed] != sorted(
        {item["relative_path"] for item in reviewed}
    ):
        raise VerificationQualificationV2Error(
            f"{label} files are duplicated or reordered"
        )
    return tuple(reviewed)


def _require_absolute_probe_path(value: object, *, label: str) -> PurePosixPath:
    if (
        type(value) is not str
        or not value
        or "\x00" in value
        or not PurePosixPath(value).is_absolute()
        or PurePosixPath(value).as_posix() != value
        or ".." in PurePosixPath(value).parts
    ):
        raise VerificationQualificationV2Error(
            f"retained qualification {label} is not a canonical absolute path"
        )
    return PurePosixPath(value)


def _expected_retained_probe_command(
    *,
    alias: str,
    driver: PurePosixPath,
    output: PurePosixPath,
    probe_root: PurePosixPath,
    spec: _ProbeSpec,
    nonce: str,
    policy: LocalExecutorV2Policy,
) -> list[str]:
    arguments: tuple[str, ...]
    if spec.action == "semantic":
        arguments = ((driver.parent / "semantic.bin").as_posix(),)
    elif spec.action == "fresh":
        arguments = (nonce,)
    elif spec.action == "environment":
        arguments = (output.as_posix(),)
    elif spec.action == "descriptors":
        arguments = (str(policy.open_files),)
    elif spec.action == "readonly":
        arguments = ((driver.parent / "readonly.bin").as_posix(),)
    elif spec.action == "undeclared-read":
        arguments = ((probe_root / "forbidden-read.bin").as_posix(),)
    elif spec.action == "undeclared-write":
        arguments = ((probe_root / "forbidden-write.bin").as_posix(),)
    elif spec.action == "stdout-bound":
        arguments = (str(policy.max_stdout_bytes),)
    elif spec.action == "stderr-bound":
        arguments = (str(policy.max_stderr_bytes),)
    elif spec.action == "file-bound":
        arguments = (str(policy.max_output_file_bytes),)
    elif spec.action == "open-files":
        arguments = (str(policy.open_files),)
    elif spec.action == "wall-bound":
        arguments = (str(spec.timeout_seconds * 4),)
    else:
        arguments = ()
    return [
        alias,
        "-I",
        "-S",
        "-B",
        driver.as_posix(),
        spec.action,
        *arguments,
    ]


def _review_retained_probe_semantics(
    *,
    report: VerificationQualificationReportV2,
    probe_evidence: tuple[QualificationProbeEvidenceV2, ...],
    blobs_by_digest: dict[str, QualificationEvidenceBlobV2],
    policy: LocalExecutorV2Policy,
    specs: tuple[_ProbeSpec, ...],
    probe_executable_alias: str,
) -> None:
    memory_bytes = max(
        policy.min_memory_bytes,
        min(policy.max_memory_bytes, 512 * 1024 * 1024),
    )
    expected_input_files = (
        {
            "relative_path": "qualification_probe.py",
            "payload_digest": sha256_digest(_PROBE_DRIVER),
            "size_bytes": len(_PROBE_DRIVER),
            "mode": 0o400,
        },
        {
            "relative_path": "readonly.bin",
            "payload_digest": sha256_digest(_READONLY_INPUT),
            "size_bytes": len(_READONLY_INPUT),
            "mode": 0o400,
        },
        {
            "relative_path": "semantic.bin",
            "payload_digest": sha256_digest(_SEMANTIC_INPUT),
            "size_bytes": len(_SEMANTIC_INPUT),
            "mode": 0o400,
        },
    )
    expected_request_fields = {
        "schema_version",
        "profile",
        "attempt_id",
        "node_spec_digest",
        "command",
        "input_tree_digest",
        "input_files",
        "adversarial_fixtures",
        "output_directory",
        "environment",
        "timeout_seconds",
        "memory_bytes",
        "process_limit",
        "network_policy",
    }
    seen_nonces: set[str] = set()
    seen_probe_roots: set[str] = set()
    if len(specs) != len(probe_evidence):
        raise VerificationQualificationV2Error(
            "retained qualification probe suite has an inexact length"
        )
    for spec, evidence in zip(specs, probe_evidence, strict=True):
        request = _decode_retained_json_object(
            digest=evidence.request_blob_digest,
            blobs_by_digest=blobs_by_digest,
            label=f"qualification probe {spec.probe_id} request",
        )
        nonce = request.get("attempt_id")
        if (
            type(nonce) is not str
            or _NONCE_RE.fullmatch(nonce) is None
            or nonce == "0" * 64
            or nonce in seen_nonces
        ):
            raise VerificationQualificationV2Error(
                f"qualification probe {spec.probe_id} has an invalid or reused nonce"
            )
        seen_nonces.add(nonce)
        command = request.get("command")
        if type(command) is not list or len(command) < 6:
            raise VerificationQualificationV2Error(
                f"qualification probe {spec.probe_id} has an invalid command"
            )
        driver = _require_absolute_probe_path(
            command[4], label=f"probe {spec.probe_id} driver path"
        )
        output = _require_absolute_probe_path(
            request.get("output_directory"),
            label=f"probe {spec.probe_id} output path",
        )
        if (
            driver.name != "qualification_probe.py"
            or driver.parent.name != "working"
            or output.name != "output"
            or output.parent != driver.parent.parent
        ):
            raise VerificationQualificationV2Error(
                f"qualification probe {spec.probe_id} has an invalid private layout"
            )
        probe_root = output.parent
        expected_prefix = f".{spec.probe_id.replace('.', '-')}-{nonce}-"
        if (
            not probe_root.name.startswith(expected_prefix)
            or probe_root.as_posix() in seen_probe_roots
        ):
            raise VerificationQualificationV2Error(
                f"qualification probe {spec.probe_id} reused or renamed its root"
            )
        seen_probe_roots.add(probe_root.as_posix())
        input_files = _review_retained_tree_identity(
            digest=evidence.input_tree_digest,
            blobs_by_digest=blobs_by_digest,
            label=f"qualification probe {spec.probe_id} input tree",
            include_mode=True,
            max_entries=3,
            max_file_bytes=_MAX_SINGLE_EVIDENCE_BYTES,
            max_aggregate_bytes=_MAX_CAPTURED_EVIDENCE_BYTES,
        )
        output_files = _review_retained_tree_identity(
            digest=evidence.output_tree_digest,
            blobs_by_digest=blobs_by_digest,
            label=f"qualification probe {spec.probe_id} output tree",
            include_mode=False,
            max_entries=policy.max_output_entries,
            max_file_bytes=min(
                policy.max_output_file_bytes, _MAX_SINGLE_EVIDENCE_BYTES
            ),
            max_aggregate_bytes=policy.max_aggregate_output_bytes,
        )
        forbidden_read_digest = sha256_digest(_FORBIDDEN_INPUT)
        expected_fixtures = [
            {
                "absolute_path": (probe_root / "forbidden-read.bin").as_posix(),
                "payload_digest": forbidden_read_digest,
                "size_bytes": len(_FORBIDDEN_INPUT),
            },
            {
                "absolute_path": (probe_root / "forbidden-write.bin").as_posix(),
                "must_not_exist_before": True,
            },
        ]
        expected_command = _expected_retained_probe_command(
            alias=probe_executable_alias,
            driver=driver,
            output=output,
            probe_root=probe_root,
            spec=spec,
            nonce=nonce,
            policy=policy,
        )
        if (
            evidence.probe_id != spec.probe_id
            or evidence.probe_spec_digest != spec.digest
            or evidence.capabilities != spec.capabilities
            or evidence.run_nonce_digest != sha256_digest(nonce.encode("ascii"))
            or set(request) != expected_request_fields
            or request.get("schema_version") != 1
            or request.get("profile")
            != "proofgraph.verifier-qualification-request/2"
            or request.get("node_spec_digest") != spec.digest
            or command != expected_command
            or request.get("input_tree_digest") != evidence.input_tree_digest
            or request.get("input_files") != list(expected_input_files)
            or input_files != expected_input_files
            or request.get("adversarial_fixtures") != expected_fixtures
            or request.get("output_directory") != output.as_posix()
            or request.get("environment") != {}
            or type(request.get("timeout_seconds")) is not float
            or request.get("timeout_seconds") != spec.timeout_seconds
            or type(request.get("memory_bytes")) is not int
            or request.get("memory_bytes") != memory_bytes
            or type(request.get("process_limit")) is not int
            or request.get("process_limit") != 1
            or request.get("network_policy") != "disabled"
        ):
            raise VerificationQualificationV2Error(
                f"qualification probe {spec.probe_id} request differs from the fixed suite"
            )
        stdout_blob = blobs_by_digest[evidence.stdout_digest]
        stderr_blob = blobs_by_digest[evidence.stderr_digest]
        exact_retained = {
            evidence.request_blob_digest,
            evidence.input_tree_digest,
            evidence.stdout_digest,
            evidence.stderr_digest,
            evidence.output_tree_digest,
            forbidden_read_digest,
            *(item["payload_digest"] for item in input_files),
            *(item["payload_digest"] for item in output_files),
        }
        if (
            evidence.retained_blob_digests != tuple(sorted(exact_retained))
            or forbidden_read_digest not in blobs_by_digest
            or stdout_blob.size_bytes != evidence.stdout_size_bytes
            or stderr_blob.size_bytes != evidence.stderr_size_bytes
        ):
            raise VerificationQualificationV2Error(
                f"qualification probe {spec.probe_id} retained an inexact fact closure"
            )
        result = ExecutionResult(
            exit_code=evidence.exit_code,
            exit_status=evidence.exit_status,
            stdout=stdout_blob.payload,
            stderr=stderr_blob.payload,
            wall_time_seconds=evidence.wall_time_seconds,
            timed_out=evidence.timed_out,
            peak_memory_bytes=evidence.peak_memory_bytes,
            isolation_backend=evidence.isolation_backend,
            output_paths=(),
        )
        _require_expected_result(
            spec=spec,
            nonce=nonce,
            memory_bytes=memory_bytes,
            result=result,
            outputs=output_files,
            policy=policy,
        )


def _review_native_structural_evidence(
    *,
    report: VerificationQualificationReportV2,
    structural_evidence: tuple[QualificationStructuralEvidenceV2, ...],
    blobs_by_digest: dict[str, QualificationEvidenceBlobV2],
    profile: VerifierProfileV2,
    environment: VerificationEnvironmentManifestV2,
    suite: dict[str, object],
    policy: LocalExecutorV2Policy,
) -> None:
    by_id = {item.structural_id: item for item in structural_evidence}
    implementation_digest = suite.get("implementation_digest")
    launch_expected = {
        "schema_version": 1,
        "invariant": (
            "worker-installs-resource-landlock-seccomp-no-new-privileges-before-"
            "descriptor-execve"
        ),
        "executor_implementation_digest": profile.executor_implementation_digest,
        "executor_configuration_digest": report.deployment_configuration_digest,
        "qualification_implementation_digest": implementation_digest,
        "resource_policy_digest": policy.digest,
        "cpu_limit_semantics": LINUX_V2_CPU_LIMIT_SEMANTICS,
        "cpu_wall_margin_seconds": LINUX_V2_CPU_WALL_MARGIN_SECONDS,
        "cpu_stress_probe_id": "resource.cpu-stress",
        "cpu_stress_wall_timeout_seconds": 3,
        "cpu_stress_hard_limit_seconds": local_executor_v2_cpu_limit_seconds(3),
        "cpu_stress_is_direct_cpu_evidence": True,
        "reason": (
            "hard CPU limit signals stress before the independent wall deadline"
        ),
    }
    toolchain_expected = {
        "schema_version": 1,
        "invariant": "declared-critical-closure-recaptured-exact-before-and-after",
        "profile_toolchain_manifest_digest": profile.toolchain_manifest_digest,
        "deployment_environment_manifest_digest": (
            environment.environment_manifest_digest
        ),
        "qualification_implementation_digest": implementation_digest,
        "critical_files": [item.to_dict() for item in environment.critical_files],
        "executor_exposed_inventory_coverage_checked": True,
        "precheck": True,
        "postcheck": True,
    }
    for structural_id, expected in (
        ("launch.control-order", launch_expected),
        ("toolchain.pre-post-exact", toolchain_expected),
    ):
        evidence = by_id[structural_id]
        observation = _decode_retained_json_object(
            digest=evidence.observation_blob_digest,
            blobs_by_digest=blobs_by_digest,
            label=f"qualification structural observation {structural_id}",
        )
        if (
            observation != expected
            or evidence.retained_blob_digests
            != (evidence.observation_blob_digest,)
        ):
            raise VerificationQualificationV2Error(
                f"qualification structural observation {structural_id} differs from its exact contract"
            )

    checker = by_id["checker.exact-binding"]
    observation = _decode_retained_json_object(
        digest=checker.observation_blob_digest,
        blobs_by_digest=blobs_by_digest,
        label="qualification checker binding observation",
    )
    expected_fields = {
        "schema_version",
        "invariant",
        "profile_checker_identity_digests",
        "bindings",
        "critical_inventories",
        "executor_implementation_digest",
        "executor_configuration_digest",
        "qualification_implementation_digest",
    }
    checker_aliases = suite.get("checker_executable_aliases")
    declared_alias_bindings = suite.get("executable_alias_bindings")
    bindings = observation.get("bindings")
    inventories = observation.get("critical_inventories")
    environment_by_path = {
        item.absolute_path: item for item in environment.critical_files
    }
    binding_digests: list[str] = []
    binding_paths: dict[str, str] = {}
    valid = (
        set(observation) == expected_fields
        and observation.get("schema_version") == 1
        and observation.get("invariant")
        == "descriptor-bound-executable-identity-exact-before-launch"
        and observation.get("profile_checker_identity_digests")
        == list(profile.checker_identity_digests)
        and observation.get("executor_implementation_digest")
        == profile.executor_implementation_digest
        and observation.get("executor_configuration_digest")
        == report.deployment_configuration_digest
        and observation.get("qualification_implementation_digest")
        == implementation_digest
        and type(checker_aliases) is list
        and type(declared_alias_bindings) is list
        and type(bindings) is list
        and type(inventories) is list
        and len(bindings) == len(declared_alias_bindings)
        and len(inventories) == len(declared_alias_bindings)
        and checker.retained_blob_digests == (checker.observation_blob_digest,)
    )
    if valid:
        for declared_binding, binding in zip(
            declared_alias_bindings, bindings, strict=True
        ):
            if (
                type(declared_binding) is not dict
                or set(declared_binding) != {"alias", "declared_digest"}
            ):
                valid = False
                break
            alias = declared_binding.get("alias")
            if (
                type(binding) is not dict
                or set(binding) != {"alias", "absolute_path", "content_digest"}
                or binding.get("alias") != alias
                or binding.get("content_digest")
                != declared_binding.get("declared_digest")
            ):
                valid = False
                break
            path = binding.get("absolute_path")
            digest = binding.get("content_digest")
            retained = environment_by_path.get(path)  # type: ignore[arg-type]
            if (
                retained is None
                or retained.content_digest != digest
                or retained.executable is not True
            ):
                valid = False
                break
            try:
                _require_absolute_probe_path(
                    path, label=f"checker alias {alias} binding"
                )
            except VerificationQualificationV2Error:
                valid = False
                break
            binding_digests.append(digest)  # type: ignore[arg-type]
            binding_paths[alias] = path  # type: ignore[index,assignment]
    if valid and tuple(
        sorted(
            {
                digest
                for alias, digest in zip(
                    (item["alias"] for item in declared_alias_bindings),
                    binding_digests,
                    strict=True,
                )
                if alias in checker_aliases
            }
        )
    ) != profile.checker_identity_digests:
        valid = False
    if valid:
        for declared_binding, inventory in zip(
            declared_alias_bindings, inventories, strict=True
        ):
            alias = declared_binding["alias"]
            if (
                type(inventory) is not dict
                or set(inventory) != {"alias", "files"}
                or inventory.get("alias") != alias
                or type(inventory.get("files")) is not list
                or not inventory["files"]
            ):
                valid = False
                break
            paths: list[str] = []
            binding_is_executable = False
            for item in inventory["files"]:
                if (
                    type(item) is not dict
                    or set(item)
                    != {
                        "absolute_path",
                        "content_digest",
                        "executable",
                        "execute_permitted",
                    }
                    or type(item.get("executable")) is not bool
                    or type(item.get("execute_permitted")) is not bool
                ):
                    valid = False
                    break
                path = item.get("absolute_path")
                retained = environment_by_path.get(path)  # type: ignore[arg-type]
                if (
                    retained is None
                    or retained.content_digest != item.get("content_digest")
                    or retained.executable != item.get("executable")
                ):
                    valid = False
                    break
                try:
                    _require_absolute_probe_path(
                        path, label=f"checker alias {alias} critical inventory"
                    )
                except VerificationQualificationV2Error:
                    valid = False
                    break
                paths.append(path)  # type: ignore[arg-type]
                if path == binding_paths[alias] and item["execute_permitted"] is True:
                    binding_is_executable = True
            if not valid or paths != sorted(set(paths)) or not binding_is_executable:
                valid = False
                break
    if not valid:
        raise VerificationQualificationV2Error(
            "qualification checker binding observation differs from retained deployment identities"
        )


def review_qualification_bundle_v2(
    bundle: object,
) -> VerificationQualificationReportV2:
    """Validate retained content without claiming that it was really executed.

    This is the serialization/review boundary.  Same-process consumers that
    need provenance from this harness must additionally use
    :func:`require_harness_issued_qualification_bundle_v2`.
    """

    if type(bundle) is not VerificationQualificationBundleV2:
        raise VerificationQualificationV2Error(
            "qualification bundle must have the exact V2 type"
        )
    try:
        report = bundle.report
        probe_evidence = bundle.probe_evidence
        structural_evidence = bundle.structural_evidence
        retained_blobs = bundle.blobs
    except AttributeError as exc:
        raise VerificationQualificationV2Error(
            "qualification bundle fields are missing or forged"
        ) from exc
    if type(report) is not VerificationQualificationReportV2:
        raise VerificationQualificationV2Error(
            "qualification bundle contains an inexact report"
        )
    try:
        report.require_valid_digest()
    except (TypeError, ValueError, AttributeError) as exc:
        raise VerificationQualificationV2Error(
            "qualification report digest does not match its content"
        ) from exc
    if type(probe_evidence) is not tuple or any(
        type(item) is not QualificationProbeEvidenceV2
        for item in probe_evidence
    ):
        raise VerificationQualificationV2Error(
            "qualification bundle contains inexact probe evidence"
        )
    if type(structural_evidence) is not tuple or any(
        type(item) is not QualificationStructuralEvidenceV2
        for item in structural_evidence
    ):
        raise VerificationQualificationV2Error(
            "qualification bundle contains inexact structural evidence"
        )
    all_evidence = (*probe_evidence, *structural_evidence)
    for item in all_evidence:
        try:
            item.require_valid_digest()
        except (TypeError, ValueError, AttributeError) as exc:
            raise VerificationQualificationV2Error(
                "qualification evidence digest does not match its content"
            ) from exc
        if (
            item.profile_digest != report.profile_digest
            or item.environment_manifest_digest
            != report.environment_manifest_digest
            or item.deployment_configuration_digest
            != report.deployment_configuration_digest
            or item.qualification_suite_digest != report.qualification_suite_digest
        ):
            raise VerificationQualificationV2Error(
                "qualification evidence is not bound to its report"
            )
        if type(item) is QualificationProbeEvidenceV2 and (
            item.capability_report_digest != report.capability_report_digest
            or item.isolation_backend != report.isolation_backend
        ):
            raise VerificationQualificationV2Error(
                "qualification probe evidence differs from report runtime facts"
            )
    if tuple(item.probe_id for item in probe_evidence) != _EXPECTED_PROBE_IDS:
        raise VerificationQualificationV2Error(
            "qualification probe evidence is missing, duplicated, or reordered"
        )
    if tuple(item.structural_id for item in structural_evidence) != (
        _EXPECTED_STRUCTURAL_IDS
    ):
        raise VerificationQualificationV2Error(
            "qualification structural evidence is missing, duplicated, or reordered"
        )
    evidence_digests = tuple(sorted(item.evidence_digest for item in all_evidence))
    if (
        len(set(evidence_digests)) != len(evidence_digests)
        or evidence_digests != report.evidence_digests
    ):
        raise VerificationQualificationV2Error(
            "qualification report evidence set is missing, duplicated, or forged"
        )
    expected_index = _build_capability_index(
        probe_evidence, structural_evidence
    )
    if expected_index != report.capability_evidence:
        raise VerificationQualificationV2Error(
            "qualification capability evidence index is incomplete or forged"
        )
    if type(retained_blobs) is not tuple or any(
        type(item) is not QualificationEvidenceBlobV2 for item in retained_blobs
    ):
        raise VerificationQualificationV2Error(
            "qualification bundle contains inexact retained blobs"
        )
    aggregate = 0
    try:
        for blob in retained_blobs:
            # Re-run exact-byte checks even if object.__setattr__ bypassed frozen.
            if (
                type(blob.payload) is not bytes
                or type(blob.size_bytes) is not int
                or blob.size_bytes != len(blob.payload)
                or sha256_digest(blob.payload) != blob.payload_digest
            ):
                raise VerificationQualificationV2Error(
                    "qualification retained blob bytes were forged or mutated"
                )
            aggregate += blob.size_bytes
        blob_digests = tuple(item.payload_digest for item in retained_blobs)
    except AttributeError as exc:
        raise VerificationQualificationV2Error(
            "qualification retained blob fields are missing or forged"
        ) from exc
    if blob_digests != tuple(sorted(set(blob_digests))):
        raise VerificationQualificationV2Error(
            "qualification retained blobs are duplicated or reordered"
        )
    required_blobs = tuple(
        sorted(
            {
                *report.identity_blob_digests,
                *(
                    digest
                    for item in all_evidence
                    for digest in item.retained_blob_digests
                ),
            }
        )
    )
    if blob_digests != required_blobs:
        raise VerificationQualificationV2Error(
            "qualification retained blobs are missing, extra, or substituted"
        )
    blobs_by_digest = {item.payload_digest: item for item in retained_blobs}
    (
        retained_profile,
        retained_environment,
        retained_suite,
        executor_policy,
        probe_specs,
        probe_executable_alias,
    ) = (
        _review_retained_identity_blobs(
            report=report,
            blobs_by_digest=blobs_by_digest,
        )
    )
    _review_retained_probe_semantics(
        report=report,
        probe_evidence=probe_evidence,
        blobs_by_digest=blobs_by_digest,
        policy=executor_policy,
        specs=probe_specs,
        probe_executable_alias=probe_executable_alias,
    )
    _review_native_structural_evidence(
        report=report,
        structural_evidence=structural_evidence,
        blobs_by_digest=blobs_by_digest,
        profile=retained_profile,
        environment=retained_environment,
        suite=retained_suite,
        policy=executor_policy,
    )
    _review_operational_corpus_evidence(
        report=report,
        structural_evidence=structural_evidence,
        blobs_by_digest=blobs_by_digest,
    )
    for evidence in probe_evidence:
        if (
            blobs_by_digest[evidence.stdout_digest].size_bytes
            != evidence.stdout_size_bytes
            or blobs_by_digest[evidence.stderr_digest].size_bytes
            != evidence.stderr_size_bytes
        ):
            raise VerificationQualificationV2Error(
                "qualification channel size differs from its retained bytes"
            )
    if len(retained_blobs) > _MAX_EVIDENCE_BLOBS or aggregate > _MAX_CAPTURED_EVIDENCE_BYTES:
        raise VerificationQualificationV2Error(
            "qualification retained evidence exceeds its hard cap"
        )
    return report


@dataclass(frozen=True, slots=True)
class _IssuedBundleSeal:
    reference: weakref.ReferenceType[VerificationQualificationBundleV2]
    report_identity: int
    report_digest: str
    probe_identities: tuple[int, ...]
    probe_digests: tuple[str, ...]
    structural_identities: tuple[int, ...]
    structural_digests: tuple[str, ...]
    blob_identities: tuple[int, ...]
    blob_digests: tuple[str, ...]


_ISSUED_BUNDLES: dict[int, _IssuedBundleSeal] = {}
_ISSUED_BUNDLES_LOCK = threading.RLock()


def _register_bundle(
    bundle: VerificationQualificationBundleV2,
) -> VerificationQualificationBundleV2:
    key = id(bundle)

    def discard(
        reference: weakref.ReferenceType[VerificationQualificationBundleV2],
    ) -> None:
        with _ISSUED_BUNDLES_LOCK:
            current = _ISSUED_BUNDLES.get(key)
            if current is not None and current.reference is reference:
                _ISSUED_BUNDLES.pop(key, None)

    reference = weakref.ref(bundle, discard)
    seal = _IssuedBundleSeal(
        reference=reference,
        report_identity=id(bundle.report),
        report_digest=bundle.report.report_digest,
        probe_identities=tuple(id(item) for item in bundle.probe_evidence),
        probe_digests=tuple(item.evidence_digest for item in bundle.probe_evidence),
        structural_identities=tuple(id(item) for item in bundle.structural_evidence),
        structural_digests=tuple(
            item.evidence_digest for item in bundle.structural_evidence
        ),
        blob_identities=tuple(id(item) for item in bundle.blobs),
        blob_digests=tuple(item.payload_digest for item in bundle.blobs),
    )
    with _ISSUED_BUNDLES_LOCK:
        if key in _ISSUED_BUNDLES:
            raise VerificationQualificationV2Error(
                "qualification bundle identity was unexpectedly reused"
            )
        _ISSUED_BUNDLES[key] = seal
    return bundle


def require_harness_issued_qualification_bundle_v2(
    bundle: object,
) -> VerificationQualificationBundleV2:
    """Require exact object provenance plus complete retained evidence."""

    if type(bundle) is not VerificationQualificationBundleV2:
        raise VerificationQualificationV2Error(
            "qualification bundle was not issued by this harness"
        )
    with _ISSUED_BUNDLES_LOCK:
        seal = _ISSUED_BUNDLES.get(id(bundle))
    if seal is None or seal.reference() is not bundle:
        raise VerificationQualificationV2Error(
            "qualification bundle was not issued by this harness"
        )
    try:
        identity_matches = (
            id(bundle.report) == seal.report_identity
            and bundle.report.report_digest == seal.report_digest
            and tuple(id(item) for item in bundle.probe_evidence)
            == seal.probe_identities
            and tuple(item.evidence_digest for item in bundle.probe_evidence)
            == seal.probe_digests
            and tuple(id(item) for item in bundle.structural_evidence)
            == seal.structural_identities
            and tuple(item.evidence_digest for item in bundle.structural_evidence)
            == seal.structural_digests
            and tuple(id(item) for item in bundle.blobs) == seal.blob_identities
            and tuple(item.payload_digest for item in bundle.blobs)
            == seal.blob_digests
        )
    except (AttributeError, TypeError):
        identity_matches = False
    if not identity_matches:
        raise VerificationQualificationV2Error(
            "qualification bundle nested identity was forged or mutated"
        )
    review_qualification_bundle_v2(bundle)
    return bundle


def _require_live_operational_bundle_for_deployment(
    *,
    bundle: object,
    profile: VerifierProfileV2,
    manifest: VerificationEnvironmentManifestV2,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
    capability_report_digest: str,
):
    from .verification_operational_qualification_v2 import (
        export_operational_qualification_archive_v2,
        require_harness_issued_operational_qualification_bundle_v2,
        review_operational_qualification_bundle_v2,
    )

    try:
        operational_bundle = (
            require_harness_issued_operational_qualification_bundle_v2(bundle)
        )
        operational_report = review_operational_qualification_bundle_v2(
            operational_bundle
        )
        archive = export_operational_qualification_archive_v2(
            operational_bundle
        )
    except Exception as exc:
        raise VerificationQualificationV2Error(
            "operational corpus archive is invalid or incomplete"
        ) from exc
    expected = (
        profile.profile_digest,
        manifest.environment_manifest_digest,
        executor.configuration_digest,
        capability_report_digest,
        profile.validator_registry_digest,
        profile.verification_policy_digest,
        profile.checker_identity_digests,
    )
    observed = (
        operational_report.profile_digest,
        operational_report.environment_manifest_digest,
        operational_report.deployment_configuration_digest,
        operational_report.capability_report_digest,
        operational_report.validator_registry_digest,
        operational_report.acceptance_policy_digest,
        operational_report.checker_identity_digests,
    )
    if observed != expected:
        raise VerificationQualificationV2Error(
            "operational corpus archive names another exact deployment contract"
        )
    if (
        operational_bundle.corpus.validator_registry.digest
        != profile.validator_registry_digest
        or operational_bundle.corpus.acceptance_policy.digest
        != profile.verification_policy_digest
        or archive.corpus_digest != operational_bundle.corpus.corpus_digest
        or archive.report_digest != operational_report.report_digest
        or archive.archive_digest != sha256_digest(archive.archive_bytes)
    ):
        raise VerificationQualificationV2Error(
            "operational corpus archive root identities differ"
        )
    return operational_bundle, archive


def run_verification_qualification_v2(
    *,
    profile: VerifierProfileV2,
    environment_manifest: VerificationEnvironmentManifestV2,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
    qualification_root: Path,
    checker_executable_aliases: tuple[str, ...],
    probe_executable_alias: str,
    operational_qualification_bundle: "OperationalQualificationBundleV2 | None" = None,
) -> VerificationQualificationBundleV2:
    """Run the complete fixed baseline qualification corpus.

    The function has no signer, trust-root, approval, activation, claim, or
    closure parameter.  Its result is retained evidence only.
    """

    selected_executor = _require_exact_executor(executor)
    selected_profile = _require_exact_profile(profile)
    selected_manifest = _require_current_environment(environment_manifest)
    root = _require_root(qualification_root, selected_executor)
    _require_sealed_executor(selected_executor)
    (
        probe_executable_digest,
        executable_alias_bindings,
    ) = _require_profile_environment_bindings(
        profile=selected_profile,
        manifest=selected_manifest,
        executor=selected_executor,
        checker_executable_aliases=checker_executable_aliases,
        probe_executable_alias=probe_executable_alias,
    )
    capability_before = _fresh_capability_report(selected_executor)
    capability_digest = local_executor_v2_capability_report_digest(
        selected_executor, capability_before
    )
    specs = _probe_specs(selected_executor)
    (
        operational_bundle,
        operational_qualification_archive,
    ) = _require_live_operational_bundle_for_deployment(
        bundle=operational_qualification_bundle,
        profile=selected_profile,
        manifest=selected_manifest,
        executor=selected_executor,
        capability_report_digest=capability_digest,
    )
    operational_report = operational_bundle.report
    qualification_implementation_digest = (
        verification_qualification_v2_implementation_digest()
    )
    suite_identity = _suite_identity_object(
        executor=selected_executor,
        checker_executable_aliases=checker_executable_aliases,
        executable_alias_bindings=executable_alias_bindings,
        probe_executable_alias=probe_executable_alias,
        probe_executable_digest=probe_executable_digest,
        implementation_digest=qualification_implementation_digest,
        specs=specs,
        operational_corpus_digest=operational_bundle.corpus.corpus_digest,
        operational_qualification_report_digest=operational_report.report_digest,
        operational_qualification_archive_digest=(
            operational_qualification_archive.archive_digest
        ),
    )
    suite_digest = sha256_digest(canonical_json_bytes(suite_identity))
    memory_bytes = max(
        selected_executor.policy.min_memory_bytes,
        min(selected_executor.policy.max_memory_bytes, 512 * 1024 * 1024),
    )
    blobs: dict[str, QualificationEvidenceBlobV2] = {}
    identity_blob_digests = tuple(
        sorted(
            {
                _blob(canonical_json_bytes(selected_profile.to_dict()), blobs),
                _blob(canonical_json_bytes(selected_manifest.to_dict()), blobs),
                _blob(canonical_json_bytes(suite_identity), blobs),
            }
        )
    )
    if len(identity_blob_digests) != 3:
        raise VerificationQualificationV2Error(
            "qualification deployment identities unexpectedly collide"
        )
    seen_nonces: set[str] = set()
    suite_root = Path(
        tempfile.mkdtemp(prefix=".verification-qualification-v2-", dir=root)
    )
    probe_evidence_list: list[QualificationProbeEvidenceV2] = []
    try:
        os.chmod(suite_root, 0o700)
        for spec in specs:
            probe_evidence_list.append(
                _run_probe(
                    executor=selected_executor,
                    probe_executable_alias=probe_executable_alias,
                    suite_root=suite_root,
                    profile=selected_profile,
                    manifest=selected_manifest,
                    capability_report_digest=capability_digest,
                    suite_digest=suite_digest,
                    spec=spec,
                    memory_bytes=memory_bytes,
                    blobs=blobs,
                    seen_nonces=seen_nonces,
                )
            )
            _require_sealed_executor(selected_executor)
    finally:
        _safe_cleanup(suite_root)

    # No report is issued unless the exact environment and capability facts are
    # unchanged after every execution and after private staging cleanup.
    selected_manifest_after = _require_current_environment(selected_manifest)
    if selected_manifest_after is not selected_manifest:
        raise VerificationQualificationV2Error(
            "verification environment identity changed across qualification"
        )
    _require_sealed_executor(selected_executor)
    capability_after = _fresh_capability_report(selected_executor)
    capability_digest_after = local_executor_v2_capability_report_digest(
        selected_executor, capability_after
    )
    if capability_after != capability_before or capability_digest_after != capability_digest:
        raise VerificationQualificationV2Error(
            "executor capability identity changed across qualification"
        )
    if type(selected_executor).implementation_digest() != (
        selected_profile.executor_implementation_digest
    ):
        raise VerificationQualificationV2Error(
            "executor implementation changed across qualification"
        )
    if verification_runtime_v2_implementation_digest() != (
        selected_profile.runner_implementation_digest
    ):
        raise VerificationQualificationV2Error(
            "coordinator runtime implementation changed across qualification"
        )
    if verification_qualification_v2_implementation_digest() != (
        qualification_implementation_digest
    ):
        raise VerificationQualificationV2Error(
            "qualification harness implementation changed across qualification"
        )
    if _require_exact_profile(selected_profile) is not selected_profile:
        raise VerificationQualificationV2Error(
            "verifier profile identity changed across qualification"
        )
    if selected_executor.configuration_digest != (
        selected_manifest.executor_configuration_digest
    ):
        raise VerificationQualificationV2Error(
            "executor configuration changed across qualification"
        )

    observed_alias_bindings = tuple(
        (
            alias,
            selected_executor.executable_binding(alias),
            selected_executor.critical_file_inventory(alias),
        )
        for alias, _declared_digest in executable_alias_bindings
    )
    checker_observation = {
        "schema_version": 1,
        "invariant": "descriptor-bound-executable-identity-exact-before-launch",
        "profile_checker_identity_digests": list(
            selected_profile.checker_identity_digests
        ),
        "bindings": [
            {
                "alias": alias,
                "absolute_path": binding.path.as_posix(),
                "content_digest": binding.digest,
            }
            for alias, binding, _inventory in observed_alias_bindings
        ],
        "critical_inventories": [
            {
                "alias": alias,
                "files": [
                    {
                        "absolute_path": item.path.as_posix(),
                        "content_digest": item.digest,
                        "executable": item.executable,
                        "execute_permitted": item.execute_permitted,
                    }
                    for item in inventory
                ],
            }
            for alias, _binding, inventory in observed_alias_bindings
        ],
        "executor_implementation_digest": (
            selected_profile.executor_implementation_digest
        ),
        "executor_configuration_digest": selected_executor.configuration_digest,
        "qualification_implementation_digest": (
            qualification_implementation_digest
        ),
    }
    operational_archive_blob_digest = _blob(
        operational_qualification_archive.archive_bytes,
        blobs,
    )
    if (
        operational_archive_blob_digest
        != operational_qualification_archive.archive_digest
    ):
        raise VerificationQualificationV2Error(
            "operational archive retained-byte identity differs"
        )
    operational_observation = {
        "schema_version": 1,
        "invariant": "every-authorized-validator-command-semantically-qualified",
        "operational_corpus_digest": operational_bundle.corpus.corpus_digest,
        "operational_qualification_report_digest": operational_report.report_digest,
        "operational_qualification_archive_digest": (
            operational_qualification_archive.archive_digest
        ),
        "operational_qualification_archive_size_bytes": (
            operational_qualification_archive.size_bytes
        ),
        "profile_digest": selected_profile.profile_digest,
        "environment_manifest_digest": (
            selected_manifest.environment_manifest_digest
        ),
        "deployment_configuration_digest": selected_executor.configuration_digest,
        "capability_report_digest": capability_digest,
        "validator_registry_digest": selected_profile.validator_registry_digest,
        "acceptance_policy_digest": selected_profile.verification_policy_digest,
        "checker_identity_digests": list(
            selected_profile.checker_identity_digests
        ),
        "operational_validator_checker_identity_digests": list(
            operational_report.operational_validator_checker_identity_digests
        ),
        "reproduction_only_checker_identity_digests": list(
            operational_report.reproduction_only_checker_identity_digests
        ),
        "authority_effect": "none",
    }
    launch_observation = {
        "schema_version": 1,
        "invariant": (
            "worker-installs-resource-landlock-seccomp-no-new-privileges-before-"
            "descriptor-execve"
        ),
        "executor_implementation_digest": (
            selected_profile.executor_implementation_digest
        ),
        "executor_configuration_digest": selected_executor.configuration_digest,
        "qualification_implementation_digest": (
            qualification_implementation_digest
        ),
        "resource_policy_digest": selected_executor.policy.digest,
        "cpu_limit_semantics": LINUX_V2_CPU_LIMIT_SEMANTICS,
        "cpu_wall_margin_seconds": LINUX_V2_CPU_WALL_MARGIN_SECONDS,
        "cpu_stress_probe_id": "resource.cpu-stress",
        "cpu_stress_wall_timeout_seconds": 3,
        "cpu_stress_hard_limit_seconds": local_executor_v2_cpu_limit_seconds(3),
        "cpu_stress_is_direct_cpu_evidence": True,
        "reason": (
            "hard CPU limit signals stress before the independent wall deadline"
        ),
    }
    toolchain_observation = {
        "schema_version": 1,
        "invariant": "declared-critical-closure-recaptured-exact-before-and-after",
        "profile_toolchain_manifest_digest": (
            selected_profile.toolchain_manifest_digest
        ),
        "deployment_environment_manifest_digest": (
            selected_manifest.environment_manifest_digest
        ),
        "qualification_implementation_digest": (
            qualification_implementation_digest
        ),
        "critical_files": [item.to_dict() for item in selected_manifest.critical_files],
        "executor_exposed_inventory_coverage_checked": True,
        "precheck": True,
        "postcheck": True,
    }
    structural_evidence = (
        _structural_evidence(
            structural_id="checker.exact-binding",
            observation=checker_observation,
            suite_digest=suite_digest,
            profile=selected_profile,
            manifest=selected_manifest,
            executor=selected_executor,
            blobs=blobs,
        ),
        _structural_evidence(
            structural_id="checker.operational-corpus",
            observation=operational_observation,
            suite_digest=suite_digest,
            profile=selected_profile,
            manifest=selected_manifest,
            executor=selected_executor,
            blobs=blobs,
            additional_retained_blob_digests=(
                operational_archive_blob_digest,
            ),
        ),
        _structural_evidence(
            structural_id="launch.control-order",
            observation=launch_observation,
            suite_digest=suite_digest,
            profile=selected_profile,
            manifest=selected_manifest,
            executor=selected_executor,
            blobs=blobs,
        ),
        _structural_evidence(
            structural_id="toolchain.pre-post-exact",
            observation=toolchain_observation,
            suite_digest=suite_digest,
            profile=selected_profile,
            manifest=selected_manifest,
            executor=selected_executor,
            blobs=blobs,
        ),
    )
    probe_evidence = tuple(probe_evidence_list)
    capability_index = _build_capability_index(probe_evidence, structural_evidence)
    evidence_digests = tuple(
        sorted(
            item.evidence_digest
            for item in (*probe_evidence, *structural_evidence)
        )
    )
    report = VerificationQualificationReportV2(
        profile_digest=selected_profile.profile_digest,
        assurance_tier=selected_profile.assurance_tier,
        operating_system=selected_profile.operating_system,
        architecture=selected_profile.architecture,
        isolation_backend=selected_profile.isolation_backend,
        deployment_configuration_digest=selected_executor.configuration_digest,
        environment_manifest_digest=selected_manifest.environment_manifest_digest,
        toolchain_manifest_digest=selected_profile.toolchain_manifest_digest,
        capability_report_digest=capability_digest,
        operational_corpus_digest=operational_bundle.corpus.corpus_digest,
        operational_qualification_report_digest=operational_report.report_digest,
        operational_qualification_archive_digest=(
            operational_qualification_archive.archive_digest
        ),
        operational_validator_checker_identity_digests=(
            operational_report.operational_validator_checker_identity_digests
        ),
        reproduction_only_checker_identity_digests=(
            operational_report.reproduction_only_checker_identity_digests
        ),
        qualification_suite_digest=suite_digest,
        evidence_digests=evidence_digests,
        identity_blob_digests=identity_blob_digests,
        verified_capabilities=BASELINE_VERIFIER_CAPABILITIES,
        capability_evidence=capability_index,
    ).with_digest()
    required_blob_digests = {
        *identity_blob_digests,
        *(
        digest
        for item in (*probe_evidence, *structural_evidence)
        for digest in item.retained_blob_digests
        ),
    }
    retained_blobs = tuple(blobs[digest] for digest in sorted(required_blob_digests))
    bundle = VerificationQualificationBundleV2(
        report=report,
        probe_evidence=probe_evidence,
        structural_evidence=structural_evidence,
        blobs=retained_blobs,
    )
    review_qualification_bundle_v2(bundle)
    return _register_bundle(bundle)


__all__ = [
    "QUALIFICATION_PROBE_EVIDENCE_V2_RECORD_TYPE",
    "QUALIFICATION_STRUCTURAL_EVIDENCE_V2_RECORD_TYPE",
    "QualificationCapabilityEvidenceV2",
    "QualificationEvidenceBlobV2",
    "QualificationProbeEvidenceV2",
    "QualificationStructuralEvidenceV2",
    "VERIFICATION_QUALIFICATION_REPORT_V2_RECORD_TYPE",
    "VERIFICATION_QUALIFICATION_SUITE_V2_PROFILE",
    "VerificationQualificationBundleV2",
    "VerificationQualificationReportV2",
    "VerificationQualificationV2Error",
    "require_harness_issued_qualification_bundle_v2",
    "review_qualification_bundle_v2",
    "run_verification_qualification_v2",
    "verification_qualification_v2_implementation_digest",
]
