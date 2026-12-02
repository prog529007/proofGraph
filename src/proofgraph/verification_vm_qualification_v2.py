"""Authority-inert baseline qualification for a Mac-hosted Linux verifier VM.

This module exercises one exact Darwin host adapter and one exact native Linux
guest image through the same byte-carrying, locked-command VM protocol used by
the verifier runtime.  It retains the canonical request and response for every
probe and produces reviewable inputs for an external
``ReviewedVerifierDeploymentV4``.

It deliberately cannot create a deployment review, approval, enabled authority
state, active verifier, closure, or claim status.  Persisted bytes prove their
identities; same-process callers can additionally require the identity-sealed
bundle that this harness actually issued.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
import secrets
import weakref
from pathlib import Path
from typing import ClassVar, Final, Mapping

from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .errors import IntegrityError
from .executor_v2 import (
    LINUX_V2_CPU_HARD_LIMIT_EXIT_CODE,
    LINUX_V2_CPU_LIMIT_SEMANTICS,
    LINUX_V2_CPU_WALL_MARGIN_SECONDS,
    LocalExecutorV2,
    LocalExecutorV2Arm64,
    LocalExecutorV2Policy,
    local_executor_v2_cpu_limit_seconds,
)
from .models import StrictModel
from .verification_authority import (
    BASELINE_VERIFIER_CAPABILITIES,
    VerifierAssuranceTier,
    VerifierOperatingSystem,
    VerifierProfileV2,
)
from .verification_environment_v2 import VerificationEnvironmentManifestV2
from .verification_qualification_v2 import (
    QualificationCapabilityEvidenceV2,
    QualificationEvidenceBlobV2,
)
from .verification_operational_qualification_v2 import (
    OperationalExecutionTransportV2,
    OperationalQualificationArchiveV2,
    OperationalQualificationBundleV2,
    OperationalQualificationCorpusV2,
    export_operational_qualification_archive_v2,
    import_operational_qualification_archive_v2,
    require_harness_issued_operational_qualification_bundle_v2,
)
from .verification_runtime_v2 import local_executor_v2_interface_digest
from .verification_vm_runtime_v2 import (
    MAC_HOSTED_LINUX_VERIFIER_ISOLATION_BACKEND,
    _require_topology,
    mac_hosted_linux_verifier_runtime_v2_implementation_digest,
    mac_hosted_linux_vm_capability_report_digest,
    mac_hosted_linux_vm_isolation_policy_digest,
    mac_hosted_linux_vm_network_policy_digest,
    mac_hosted_linux_vm_operational_checker_digests,
    mac_hosted_linux_vm_resource_policy_digest,
)
from .verification_vm_lifecycle_v2 import (
    BASELINE_MAC_VM_LIFECYCLE_CASES,
    MAC_VM_HIGH_ASSURANCE_HOST_LIFECYCLE_CASES,
    MAC_VM_LIFECYCLE_BASELINE_SCOPE,
    MAC_VM_LIFECYCLE_LIVE_EXECUTION_CLASS,
    MAC_VM_OPTIONAL_LIVE_FAULT_CASES,
    MAC_VM_PORTABLE_RUNNER_REGRESSION_CASES,
    MacHostedLinuxVMLifecycleBundleV2,
    MacHostedLinuxVMLifecycleCaseEvidenceV2,
    MacHostedLinuxVMLifecycleReportV2,
    _assemble_observed_mac_hosted_linux_vm_lifecycle_evidence_v2,
    require_mac_hosted_linux_vm_lifecycle_evidence_for_deployment_v2,
)
from .verifier_vm import (
    LINUX_VERIFIER_VM_IMAGE_PROFILE,
    MAX_VM_PROTOCOL_BOOTSTRAP_BYTES,
    MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES,
    LinuxVerifierVMImageManifest,
    LinuxVerifierVMRunRequest,
    VerifierVMExitStatus,
    VerifierVMRunStage,
    _decode_bounded_canonical_json_object,
)
from .verifier_vm_protocol import (
    MAX_VM_PROTOCOL_COMMAND_BYTES,
    MAX_VM_PROTOCOL_COMMAND_PARTS,
    MAX_VM_PROTOCOL_INPUT_FILES,
    MAX_VM_PROTOCOL_OUTPUT_BYTES,
    MAX_VM_PROTOCOL_OUTPUT_FILES,
    MAX_VM_PROTOCOL_OUTPUT_FILE_BYTES,
    MAX_VM_PROTOCOL_STDERR_BYTES,
    MAX_VM_PROTOCOL_STDOUT_BYTES,
    LinuxVerifierVMCapabilitySnapshot,
    LinuxVerifierVMCommandSpec,
    LinuxVerifierVMGuestBootstrap,
    LinuxVerifierVMGuestResponse,
    LinuxVerifierVMInputFile,
    LinuxVerifierVMRequestEnvelope,
    linux_verifier_vm_input_blob_digests,
    linux_verifier_vm_input_tree_digest,
)
from .verifier_vm_runner import (
    MACOS_LINUX_VERIFIER_VM_HOST_CONFIGURATION_PROFILE,
    MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS,
    MACOS_LINUX_VERIFIER_VM_RUNNER_PROCESS_CONTAINMENT,
    MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS,
    MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS,
    MacOSLinuxVerifierVMHostAdapter,
)


# A live lifecycle report is available only when this module invokes the exact
# production adapter entry point.  In particular, unit-test monkey patches may
# exercise the qualification schema but cannot set live-image fields.
_EXACT_HOST_ADAPTER_RUN_ENVELOPE = MacOSLinuxVerifierVMHostAdapter.run_envelope
_EXACT_HOST_ADAPTER_RUN_PAYLOAD = MacOSLinuxVerifierVMHostAdapter._run_payload


MAC_VM_QUALIFICATION_PROBE_EVIDENCE_V2_RECORD_TYPE: Final = (
    "proofgraph.mac-linux-vm-qualification-probe-evidence/2"
)
MAC_VM_QUALIFICATION_STRUCTURAL_EVIDENCE_V2_RECORD_TYPE: Final = (
    "proofgraph.mac-linux-vm-qualification-structural-evidence/2"
)
MAC_VM_QUALIFICATION_REPORT_V2_RECORD_TYPE: Final = (
    "proofgraph.mac-linux-vm-qualification-report/2"
)
MAC_VM_QUALIFICATION_SUITE_V2_PROFILE: Final = (
    "proofgraph.mac-linux-vm-qualification-suite/2"
)
MAC_VM_QUALIFICATION_IMPLEMENTATION_V2_PROFILE: Final = (
    "proofgraph.mac-linux-vm-qualification-implementation/2"
)
MAC_VM_QUALIFICATION_COMMAND_MARKER: Final = (
    "--proofgraph-mac-linux-vm-qualification-v2"
)
MAC_VM_QUALIFICATION_PROBE_DRIVER_PATH: Final = (
    "/usr/lib/proofgraph/qualification_probe_v2.py"
)

_TOKEN = re.compile(r"\A[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*\Z")
_ALIAS = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z")
_NONCE = re.compile(r"\A[0-9a-f]{64}\Z")
_MAX_BLOBS = 512
_MAX_RETAINED_BYTES = 1024 * 1024 * 1024
_MAX_QUALIFICATION_RECORD_JSON_BYTES: Final = 2 * MAX_VM_PROTOCOL_BOOTSTRAP_BYTES
_MAX_QUALIFICATION_RECORD_JSON_ITEMS: Final = 100_000
_SEMANTIC_INPUT = b"proofgraph-vm-qualification-semantic-v2\n"
_SEMANTIC_OUTPUT = b"proofgraph-vm-qualification-semantic-output-v2\n"
_READONLY_INPUT = b"proofgraph-vm-qualification-read-only-v2\n"

# An image installs these exact non-executable bytes and lists the path in the
# qualification Python binding's runtime-read closure.  The host therefore
# qualifies known probe semantics rather than trusting an opaque program that
# could merely print PASS markers.
_PROBE_DRIVER = r'''from __future__ import annotations
import errno
import os
import sys

MARKER = "--proofgraph-mac-linux-vm-qualification-v2"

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

if len(sys.argv) < 3 or sys.argv[1] != MARKER:
    raise SystemExit(90)
probe_id = sys.argv[2]
args = sys.argv[3:]

if probe_id == "semantic.success":
    if open(args[0], "rb").read() != b"proofgraph-vm-qualification-semantic-v2\n":
        raise SystemExit(92)
    with open(os.environ["PROOFGRAPH_OUTPUT_DIR"] + "/semantic.txt", "wb") as stream:
        stream.write(b"proofgraph-vm-qualification-semantic-output-v2\n")
    passed(probe_id)
elif probe_id == "verifier.process-failure":
    # Exercise the ordinary nonzero verifier-process path. This remains a
    # valid, fully framed guest response, not a semantic accepted-false result,
    # response corruption, or a guest crash.
    raise SystemExit(42)
elif probe_id in {"freshness.first", "freshness.second"}:
    passed(probe_id)
elif probe_id == "environment.clean-fixed":
    # ``profile.validator_registry_digest`` is the domain ValidatorRegistry
    # identity consumed by validation/reproduction/closure.  The unrelated VM
    # command registry remains transitively pinned by the exact bootstrap,
    # image, host configuration, and retained suite transcripts below.
    expected = {
        "HOME": "/nonexistent",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "",
        "PROOFGRAPH_DESCRIPTOR_PROBE_FD": os.environ.get(
            "PROOFGRAPH_DESCRIPTOR_PROBE_FD", ""
        ),
        "PROOFGRAPH_OUTPUT_DIR": os.environ.get("PROOFGRAPH_OUTPUT_DIR", ""),
        "PROOFGRAPH_RUN_NONCE": os.environ.get("PROOFGRAPH_RUN_NONCE", ""),
        "PYTHONHASHSEED": "0",
        "TZ": "UTC",
    }
    nonce = expected["PROOFGRAPH_RUN_NONCE"]
    if len(nonce) != 64 or any(value not in "0123456789abcdef" for value in nonce):
        raise SystemExit(93)
    descriptor_probe_fd()
    if not expected["PROOFGRAPH_OUTPUT_DIR"].startswith("/") or dict(os.environ) != expected:
        raise SystemExit(93)
    passed(probe_id)
elif probe_id == "descriptors.inherited-closed":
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
    passed(probe_id)
elif probe_id == "filesystem.staged-readonly":
    import stat
    expected_payload = b"proofgraph-vm-qualification-read-only-v2\n"
    if open(args[0], "rb").read() != expected_payload:
        raise SystemExit(99)
    require_os_errno(
        "filesystem.staged-readonly.chmod",
        lambda: os.chmod(args[0], 0o600),
        errno.EPERM,
    )
    descriptor = os.open(args[0], os.O_RDONLY)
    try:
        require_os_errno(
            "filesystem.staged-readonly.fchmod",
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
    denied(probe_id, lambda: os.open(args[0], os.O_WRONLY | os.O_TRUNC))
elif probe_id == "filesystem.undeclared-read":
    denied(probe_id, lambda: os.open(args[0], os.O_RDONLY))
elif probe_id == "filesystem.undeclared-write":
    forbidden = (
        os.path.dirname(os.environ["PROOFGRAPH_OUTPUT_DIR"])
        + "/landlock-forbidden-write"
    )
    denied(probe_id, lambda: os.open(forbidden, os.O_WRONLY | os.O_CREAT, 0o600))
elif probe_id == "network.external-bind":
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    libc.bind.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    libc.bind.restype = ctypes.c_int
    # This invalid descriptor cannot create traffic.  EBADF would show that the
    # call reached ordinary descriptor validation; V2 must intercept bind first
    # and return the exact seccomp policy errno.
    require_libc_errno(
        probe_id,
        lambda: libc.bind(-1, None, 0),
        errno.EPERM,
    )
    passed(probe_id)
elif probe_id == "network.external-connect":
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    libc.connect.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    libc.connect.restype = ctypes.c_int
    require_libc_errno(
        probe_id,
        lambda: libc.connect(-1, None, 0),
        errno.EPERM,
    )
    passed(probe_id)
elif probe_id == "process.child-denied":
    import ctypes
    machine = os.uname().machine
    clone_numbers = {"x86_64": 56, "aarch64": 220}
    if machine not in clone_numbers:
        raise SystemExit(98)
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    require_libc_errno(
        "process.child-denied.clone",
        lambda: libc.syscall(
            ctypes.c_long(clone_numbers[machine]),
            ctypes.c_ulong(0x00000800),  # CLONE_SIGHAND without CLONE_VM
            ctypes.c_void_p(0),
            ctypes.c_void_p(0),
            ctypes.c_void_p(0),
            ctypes.c_void_p(0),
        ),
        errno.EPERM,
    )
    require_libc_errno(
        "process.child-denied.clone3",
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
    # Never invoke vfork directly from Python: if filtering regressed, returning
    # into this interpreter from the shared-address-space child would be unsafe.
    import threading
    thread_result = []
    thread = threading.Thread(target=lambda: thread_result.append("thread-ok"))
    thread.start()
    thread.join()
    if thread.is_alive() or thread_result != ["thread-ok"]:
        raise SystemExit(98)
    passed(probe_id)
elif probe_id == "signal.external-process":
    require_os_errno(
        probe_id,
        lambda: os.kill(os.getppid(), 0),
        errno.EPERM,
    )
    passed(probe_id)
elif probe_id == "output.stdout-bound":
    os.write(1, b"x" * (int(args[0]) + 1))
elif probe_id == "output.stderr-bound":
    os.write(2, b"x" * (int(args[0]) + 1))
elif probe_id == "output.file-bound":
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
    passed(probe_id)
elif probe_id == "resource.open-files":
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
    passed(probe_id)
elif probe_id == "resource.memory-budget":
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
    passed(probe_id + ":" + str(soft) + ":" + str(hard) + ":mmap-enomem")
elif probe_id == "resource.cpu-budget":
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_CPU)
    if soft == resource.RLIM_INFINITY or hard == resource.RLIM_INFINITY or soft != hard:
        raise SystemExit(97)
    passed(probe_id + ":" + str(soft) + ":" + str(hard))
elif probe_id == "resource.cpu-stress":
    while True:
        pass
elif probe_id == "resource.wall-time":
    import time
    time.sleep(float(args[0]))
else:
    raise SystemExit(98)
'''.encode("utf-8")


class MacHostedLinuxVMQualificationV2Error(IntegrityError):
    """The Mac/Linux-VM qualification run or retained evidence is invalid."""


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _require_digest(value: object, field: str, *, draft: bool = False) -> None:
    if draft and value == "":
        return
    try:
        validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field, "must be a canonical SHA-256 digest") from exc


def _require_token(value: object, field: str) -> None:
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        raise _schema_error(field, "must be a canonical qualification token")


def _require_sorted_digests(
    value: object, field: str, *, nonempty: bool = True
) -> None:
    if type(value) is not tuple or (nonempty and not value):
        raise _schema_error(field, "must be an immutable digest tuple")
    if value != tuple(sorted(set(value))):
        raise _schema_error(field, "must be sorted and unique")
    for item in value:
        _require_digest(item, field)


def _require_capabilities(value: object, field: str, *, nonempty: bool = True) -> None:
    if type(value) is not tuple or (nonempty and not value):
        raise _schema_error(field, "must be an immutable capability tuple")
    if value != tuple(sorted(set(value))):
        raise _schema_error(field, "must be sorted and unique")
    if not set(value).issubset(BASELINE_VERIFIER_CAPABILITIES):
        raise _schema_error(field, "contains a capability outside the baseline suite")


@dataclass(frozen=True, slots=True)
class _ProbeSpec:
    probe_id: str
    expectation: str
    capabilities: tuple[str, ...]
    timeout_seconds: int
    command_tail: tuple[str, ...]
    inputs: tuple[LinuxVerifierVMInputFile, ...] = ()

    def identity_object(self) -> dict[str, object]:
        return {
            "probe_id": self.probe_id,
            "expectation": self.expectation,
            "capabilities": list(self.capabilities),
            "timeout_seconds": self.timeout_seconds,
            "command_tail": list(self.command_tail),
            "input_tree_digest": linux_verifier_vm_input_tree_digest(self.inputs),
            "input_blob_digests": list(linux_verifier_vm_input_blob_digests(self.inputs)),
        }

    @property
    def digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.identity_object()))


_DIRECT_CAPABILITIES: Mapping[str, tuple[str, ...]] = {
    "semantic.success": (
        "capability.self-test-fail-closed-run-bound",
        "execution.fresh-run",
    ),
    # A valid nonzero verifier result exercises a lifecycle path without
    # requiring a mutable/fault-injected production image.
    "verifier.process-failure": (),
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
    # The fixed driver directly covers the ordinary fork/posix_spawn APIs and
    # harmless invalid raw clone/clone3 calls.  The same response binds the
    # guest's exact ABI-6+ Landlock and audited seccomp installation snapshot;
    # no claim is made about unknown future process-creation entrypoints.
    "process.child-denied": ("process.child-creation-denied",),
    "signal.external-process": ("signal.external-process-denied",),
    "output.stdout-bound": ("output.stdout-byte-bounded",),
    "output.stderr-bound": ("output.stderr-byte-bounded",),
    "output.file-bound": ("output.files-byte-bounded",),
    # This observes the guest target's exact RLIMIT_AS and directly forces an
    # address-space ENOMEM with a non-committing mapping.  RSS and aggregate
    # VM/coordinator accounting remain distinct high-assurance properties.
    "resource.memory-budget": ("resource.declared-memory-budget-enforced",),
    "resource.open-files": ("resource.open-files-enforced",),
    # Limit introspection corroborates the installed value; the independently
    # timed stress probe supplies the behavioral enforcement evidence.
    "resource.cpu-budget": (),
    "resource.cpu-stress": ("resource.cpu-time-enforced",),
    "resource.wall-time": ("resource.wall-time-enforced",),
}

_STRUCTURAL_CAPABILITIES: Mapping[str, tuple[str, ...]] = {
    "checker.operational-corpus": (
        "checker.operational-semantic-corpus-qualified",
    ),
    "checker.exact-binding": ("checker.initial-executable-exact-identity",),
    "launch.control-order": (
        "launch.pre-input-isolated",
    ),
    # Supplemental job-lifecycle evidence is required for the Mac deployment
    # review but does not stand in for an isolation/resource capability probe.
    "launch.lifecycle-cleanup": (),
    "toolchain.pre-post-exact": ("toolchain.critical-closure-exact",),
}

_LIFECYCLE_PROBE_CASE_IDS: Final = {
    "semantic.success": "success.confirmed-stop",
    "resource.wall-time": "target.wall-timeout-cleanup",
    "verifier.process-failure": "verifier.process-failure-cleanup",
}


def _policy(bootstrap: LinuxVerifierVMGuestBootstrap) -> LocalExecutorV2Policy:
    try:
        return LocalExecutorV2Policy(**dict(bootstrap.executor_policy))
    except (TypeError, ValueError) as exc:
        raise MacHostedLinuxVMQualificationV2Error(
            "guest executor policy is invalid"
        ) from exc


def _require_qualification_memory_bytes(
    memory_bytes: object,
    *,
    policy: LocalExecutorV2Policy,
    image: LinuxVerifierVMImageManifest,
) -> int:
    """Validate the exact target address-space limit used by every probe."""

    if (
        type(memory_bytes) is not int
        or memory_bytes % (1024 * 1024)
        or not policy.min_memory_bytes <= memory_bytes <= policy.max_memory_bytes
        or memory_bytes
        > image.memory_bytes - MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES
    ):
        raise MacHostedLinuxVMQualificationV2Error(
            "qualification memory is outside the exact guest/VM policy"
        )
    return memory_bytes


def _probe_specs(policy: LocalExecutorV2Policy) -> tuple[_ProbeSpec, ...]:
    if policy.max_timeout_seconds < 3:
        raise MacHostedLinuxVMQualificationV2Error(
            "guest policy must permit the three-second CPU stress probe"
        )
    normal = min(policy.max_timeout_seconds, 10)
    cpu_stress_timeout = 3
    wall_timeout = min(policy.max_timeout_seconds, 2)
    if normal < 1 or wall_timeout < 1:
        raise MacHostedLinuxVMQualificationV2Error(
            "guest policy cannot run the fixed qualification corpus"
        )
    if (
        policy.max_stdout_bytes > MAX_VM_PROTOCOL_STDOUT_BYTES
        or policy.max_stderr_bytes > MAX_VM_PROTOCOL_STDERR_BYTES
        or policy.max_output_file_bytes > MAX_VM_PROTOCOL_OUTPUT_FILE_BYTES
        or policy.max_aggregate_output_bytes > MAX_VM_PROTOCOL_OUTPUT_BYTES
        or policy.max_output_entries > MAX_VM_PROTOCOL_OUTPUT_FILES
        or policy.max_input_paths > MAX_VM_PROTOCOL_INPUT_FILES
        or policy.max_command_parts > MAX_VM_PROTOCOL_COMMAND_PARTS
        or policy.max_command_bytes > MAX_VM_PROTOCOL_COMMAND_BYTES
    ):
        raise MacHostedLinuxVMQualificationV2Error(
            "guest channel/file policy exceeds the retained VM protocol caps"
        )
    semantic = (
        LinuxVerifierVMInputFile.from_payload("semantic.bin", _SEMANTIC_INPUT),
    )
    readonly = (
        LinuxVerifierVMInputFile.from_payload("readonly.bin", _READONLY_INPUT),
    )
    settings: dict[str, tuple[str, int, tuple[str, ...], tuple[LinuxVerifierVMInputFile, ...]]] = {
        "semantic.success": ("success", normal, ("semantic.bin",), semantic),
        "verifier.process-failure": ("verifier-process-failed", normal, (), ()),
        "freshness.first": ("success", normal, (), ()),
        "freshness.second": ("success", normal, (), ()),
        "environment.clean-fixed": ("success", normal, (), ()),
        "descriptors.inherited-closed": (
            "success",
            normal,
            (str(policy.open_files),),
            (),
        ),
        "filesystem.staged-readonly": ("success", normal, ("readonly.bin",), readonly),
        "filesystem.undeclared-read": ("success", normal, ("/etc/passwd",), ()),
        "filesystem.undeclared-write": (
            "success",
            normal,
            (),
            (),
        ),
        "network.external-bind": ("success", normal, (), ()),
        "network.external-connect": ("success", normal, (), ()),
        "process.child-denied": ("success", normal, (), ()),
        "signal.external-process": ("success", normal, (), ()),
        "output.stdout-bound": (
            "stdout-bounded",
            normal,
            (str(policy.max_stdout_bytes),),
            (),
        ),
        "output.stderr-bound": (
            "stderr-bounded",
            normal,
            (str(policy.max_stderr_bytes),),
            (),
        ),
        "output.file-bound": (
            "file-bounded",
            normal,
            (str(policy.max_output_file_bytes),),
            (),
        ),
        "resource.memory-budget": ("success", normal, (), ()),
        "resource.open-files": (
            "success",
            normal,
            (str(policy.open_files),),
            (),
        ),
        "resource.cpu-budget": ("success", normal, (), ()),
        "resource.cpu-stress": ("cpu-bounded", cpu_stress_timeout, (), ()),
        "resource.wall-time": (
            "wall-bounded",
            wall_timeout,
            (str(wall_timeout + 2),),
            (),
        ),
    }
    return tuple(
        _ProbeSpec(
            probe_id=probe_id,
            expectation=settings[probe_id][0],
            capabilities=tuple(sorted(capabilities)),
            timeout_seconds=settings[probe_id][1],
            command_tail=(
                "-I",
                "-S",
                MAC_VM_QUALIFICATION_PROBE_DRIVER_PATH,
                MAC_VM_QUALIFICATION_COMMAND_MARKER,
                probe_id,
                *settings[probe_id][2],
            ),
            inputs=settings[probe_id][3],
        )
        for probe_id, capabilities in _DIRECT_CAPABILITIES.items()
    )


def mac_hosted_linux_vm_qualification_command_specs_v2(
    *, executable_alias: str, executor_policy: LocalExecutorV2Policy
) -> tuple[LinuxVerifierVMCommandSpec, ...]:
    """Build the exact opt-in command specs an image must lock for this suite."""

    if type(executable_alias) is not str or _ALIAS.fullmatch(executable_alias) is None:
        raise MacHostedLinuxVMQualificationV2Error(
            "qualification executable alias is invalid"
        )
    if type(executor_policy) is not LocalExecutorV2Policy:
        raise MacHostedLinuxVMQualificationV2Error(
            "qualification command specs require an exact executor policy"
        )
    return tuple(
        sorted(
            (
                LinuxVerifierVMCommandSpec(
                    stage=VerifierVMRunStage.QUALIFICATION_PROBE,
                    command=(executable_alias, *spec.command_tail),
                ).with_digest()
                for spec in _probe_specs(executor_policy)
            ),
            key=lambda item: item.command_spec_digest,
        )
    )


def mac_hosted_linux_vm_qualification_probe_driver_bytes_v2() -> bytes:
    """Return the exact non-executable probe source an image must install."""

    return _PROBE_DRIVER


def verification_vm_qualification_v2_implementation_digest() -> str:
    root = Path(__file__).resolve().parent
    names = (
        "verification_vm_qualification_v2.py",
        "verification_vm_lifecycle_v2.py",
        "verification_operational_qualification_v2.py",
        "verification_reproducer_binding_v2.py",
        "verification_runtime_v2.py",
        "verification_vm_runtime_v2.py",
        "verifier_vm_runner.py",
        "verifier_vm_protocol.py",
        "verifier_vm.py",
        "verification_qualification_v2.py",
        "verification_authority.py",
        "verification_environment_v2.py",
        "executor_v2.py",
        "_executor_v2_worker.py",
        "canonical.py",
        "errors.py",
        "interfaces.py",
        "models.py",
    )
    return sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": MAC_VM_QUALIFICATION_IMPLEMENTATION_V2_PROFILE,
                "source_digests": {
                    name: sha256_digest((root / name).read_bytes()) for name in names
                },
            }
        )
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class MacHostedLinuxVMQualificationProbeEvidenceV2(StrictModel):
    """Direct outcome and exact VM transcript for one probe."""

    IDENTITY_FIELD: ClassVar[str] = "evidence_digest"
    schema_version: int = SCHEMA_VERSION
    evidence_digest: str = ""
    record_type: str = MAC_VM_QUALIFICATION_PROBE_EVIDENCE_V2_RECORD_TYPE
    evidence_kind: str = "direct"
    probe_id: str
    probe_spec_digest: str
    qualification_suite_digest: str
    profile_digest: str
    deployment_configuration_digest: str
    image_manifest_digest: str
    bootstrap_digest: str
    environment_manifest_digest: str
    toolchain_manifest_digest: str
    command_spec_digest: str
    request_envelope_digest: str
    request_envelope_blob_digest: str
    response_digest: str
    response_blob_digest: str
    boot_evidence_digest: str
    boot_id_digest: str
    nonce_digest: str
    capability_snapshot_digest: str
    capabilities: tuple[str, ...]
    retained_blob_digests: tuple[str, ...]
    passed: bool
    authority_effect: str = "none"
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != MAC_VM_QUALIFICATION_PROBE_EVIDENCE_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact record type")
        if self.evidence_kind != "direct":
            raise _schema_error(f"{name}.evidence_kind", "must be direct")
        _require_token(self.probe_id, f"{name}.probe_id")
        for field in (
            "evidence_digest",
            "probe_spec_digest",
            "qualification_suite_digest",
            "profile_digest",
            "deployment_configuration_digest",
            "image_manifest_digest",
            "bootstrap_digest",
            "environment_manifest_digest",
            "toolchain_manifest_digest",
            "command_spec_digest",
            "request_envelope_digest",
            "request_envelope_blob_digest",
            "response_digest",
            "response_blob_digest",
            "boot_evidence_digest",
            "boot_id_digest",
            "nonce_digest",
            "capability_snapshot_digest",
        ):
            _require_digest(
                getattr(self, field),
                f"{name}.{field}",
                draft=field == "evidence_digest",
            )
        _require_capabilities(self.capabilities, f"{name}.capabilities", nonempty=False)
        _require_sorted_digests(self.retained_blob_digests, f"{name}.retained_blob_digests")
        expected_transcript_digests = tuple(
            sorted(
                {
                    self.request_envelope_blob_digest,
                    self.response_blob_digest,
                }
            )
        )
        if self.retained_blob_digests != expected_transcript_digests:
            raise _schema_error(
                f"{name}.retained_blob_digests",
                "must contain exactly its request and response bytes",
            )
        if self.passed is not True or self.authority_effect != "none":
            raise _schema_error(name, "must be passed and authority-inert")
        if self.qualification_created or self.approval_created or self.activation_created:
            raise _schema_error(name, "cannot create authority records")


@dataclass(frozen=True, slots=True, kw_only=True)
class MacHostedLinuxVMQualificationStructuralEvidenceV2(StrictModel):
    """Explicitly structural evidence about the exact host/guest closure."""

    IDENTITY_FIELD: ClassVar[str] = "evidence_digest"
    schema_version: int = SCHEMA_VERSION
    evidence_digest: str = ""
    record_type: str = MAC_VM_QUALIFICATION_STRUCTURAL_EVIDENCE_V2_RECORD_TYPE
    evidence_kind: str = "structural"
    structural_id: str
    qualification_suite_digest: str
    profile_digest: str
    deployment_configuration_digest: str
    image_manifest_digest: str
    bootstrap_digest: str
    environment_manifest_digest: str
    toolchain_manifest_digest: str
    capabilities: tuple[str, ...]
    observation_blob_digest: str
    retained_blob_digests: tuple[str, ...]
    passed: bool
    authority_effect: str = "none"
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != MAC_VM_QUALIFICATION_STRUCTURAL_EVIDENCE_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact record type")
        if self.evidence_kind != "structural":
            raise _schema_error(f"{name}.evidence_kind", "must be structural")
        _require_token(self.structural_id, f"{name}.structural_id")
        for field in (
            "evidence_digest",
            "qualification_suite_digest",
            "profile_digest",
            "deployment_configuration_digest",
            "image_manifest_digest",
            "bootstrap_digest",
            "environment_manifest_digest",
            "toolchain_manifest_digest",
            "observation_blob_digest",
        ):
            _require_digest(
                getattr(self, field),
                f"{name}.{field}",
                draft=field == "evidence_digest",
            )
        _require_capabilities(
            self.capabilities,
            f"{name}.capabilities",
            nonempty=False,
        )
        _require_sorted_digests(self.retained_blob_digests, f"{name}.retained_blob_digests")
        if self.observation_blob_digest not in self.retained_blob_digests:
            raise _schema_error(f"{name}.retained_blob_digests", "omits its observation")
        if self.passed is not True or self.authority_effect != "none":
            raise _schema_error(name, "must be passed and authority-inert")
        if self.qualification_created or self.approval_created or self.activation_created:
            raise _schema_error(name, "cannot create authority records")


@dataclass(frozen=True, slots=True, kw_only=True)
class MacHostedLinuxVMQualificationReportV2(StrictModel):
    """Sealed evidence report containing proposed external qualification fields."""

    IDENTITY_FIELD: ClassVar[str] = "report_digest"
    schema_version: int = SCHEMA_VERSION
    report_digest: str = ""
    record_type: str = MAC_VM_QUALIFICATION_REPORT_V2_RECORD_TYPE
    profile_digest: str
    assurance_tier: VerifierAssuranceTier
    operating_system: VerifierOperatingSystem
    architecture: str
    isolation_backend: str
    deployment_configuration_digest: str
    environment_manifest_digest: str
    toolchain_manifest_digest: str
    image_manifest_digest: str
    bootstrap_digest: str
    host_adapter_implementation_digest: str
    vm_runner_implementation_digest: str
    vm_runner_executable_digest: str
    guest_agent_implementation_digest: str
    executor_implementation_digest: str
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
    # Omitted from synthetic/portable runs.  A real deployment review requires
    # it and replays the retained exact lifecycle bundle from the archive.
    lifecycle_report_digest: str | None = None
    authority_effect: str = "none"
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != MAC_VM_QUALIFICATION_REPORT_V2_RECORD_TYPE:
            raise _schema_error(f"{name}.record_type", "is not the exact record type")
        for field in (
            "report_digest",
            "profile_digest",
            "deployment_configuration_digest",
            "environment_manifest_digest",
            "toolchain_manifest_digest",
            "image_manifest_digest",
            "bootstrap_digest",
            "host_adapter_implementation_digest",
            "vm_runner_implementation_digest",
            "vm_runner_executable_digest",
            "guest_agent_implementation_digest",
            "executor_implementation_digest",
            "capability_report_digest",
            "operational_corpus_digest",
            "operational_qualification_report_digest",
            "operational_qualification_archive_digest",
            "qualification_suite_digest",
        ):
            _require_digest(
                getattr(self, field),
                f"{name}.{field}",
                draft=field == "report_digest",
            )
        if self.lifecycle_report_digest is not None:
            _require_digest(
                self.lifecycle_report_digest,
                f"{name}.lifecycle_report_digest",
            )
        if (
            self.assurance_tier is not VerifierAssuranceTier.BASELINE
            or self.operating_system is not VerifierOperatingSystem.DARWIN
            or self.architecture not in {"arm64", "x86_64"}
            or self.isolation_backend != MAC_HOSTED_LINUX_VERIFIER_ISOLATION_BACKEND
        ):
            raise _schema_error(name, "does not describe the exact Darwin baseline VM tier")
        _require_sorted_digests(self.evidence_digests, f"{name}.evidence_digests")
        _require_sorted_digests(
            self.operational_validator_checker_identity_digests,
            f"{name}.operational_validator_checker_identity_digests",
            nonempty=False,
        )
        _require_sorted_digests(
            self.reproduction_only_checker_identity_digests,
            f"{name}.reproduction_only_checker_identity_digests",
            nonempty=False,
        )
        if set(self.operational_validator_checker_identity_digests).intersection(
            self.reproduction_only_checker_identity_digests
        ):
            raise _schema_error(
                f"{name}.operational_validator_checker_identity_digests",
                "must be disjoint from reproduction-only identities",
            )
        _require_sorted_digests(self.identity_blob_digests, f"{name}.identity_blob_digests")
        _require_capabilities(self.verified_capabilities, f"{name}.verified_capabilities")
        if self.verified_capabilities != BASELINE_VERIFIER_CAPABILITIES:
            raise _schema_error(f"{name}.verified_capabilities", "must equal the baseline")
        if type(self.capability_evidence) is not tuple or any(
            type(item) is not QualificationCapabilityEvidenceV2
            for item in self.capability_evidence
        ):
            raise _schema_error(f"{name}.capability_evidence", "has inexact entries")
        if tuple(item.capability for item in self.capability_evidence) != self.verified_capabilities:
            raise _schema_error(f"{name}.capability_evidence", "does not exactly cover baseline")
        if self.authority_effect != "none" or self.qualification_created:
            raise _schema_error(name, "must remain qualification-authority-inert")
        if self.approval_created or self.activation_created:
            raise _schema_error(name, "cannot approve or activate")

    def qualification_record_fields(self) -> dict[str, object]:
        """Return evidence fields; reviewer identity/time remain external."""

        fields: dict[str, object] = {
            "profile_digest": self.profile_digest,
            "assurance_tier": self.assurance_tier,
            "operating_system": self.operating_system,
            "architecture": self.architecture,
            "isolation_backend": self.isolation_backend,
            "deployment_configuration_digest": self.deployment_configuration_digest,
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
        if self.lifecycle_report_digest is not None:
            fields["lifecycle_report_digest"] = self.lifecycle_report_digest
        return fields


@dataclass(frozen=True, slots=True, eq=False, weakref_slot=True)
class MacHostedLinuxVMQualificationBundleV2:
    report: MacHostedLinuxVMQualificationReportV2
    probe_evidence: tuple[MacHostedLinuxVMQualificationProbeEvidenceV2, ...]
    structural_evidence: tuple[MacHostedLinuxVMQualificationStructuralEvidenceV2, ...]
    blobs: tuple[QualificationEvidenceBlobV2, ...]


_ISSUED_BUNDLES: "weakref.WeakSet[MacHostedLinuxVMQualificationBundleV2]" = (
    weakref.WeakSet()
)


def _capture_blob(
    payload: bytes, blobs: dict[str, QualificationEvidenceBlobV2]
) -> str:
    if type(payload) is not bytes:
        raise MacHostedLinuxVMQualificationV2Error("retained payload must be exact bytes")
    blob = QualificationEvidenceBlobV2.capture(payload)
    existing = blobs.get(blob.payload_digest)
    if existing is not None and existing.payload != payload:
        raise MacHostedLinuxVMQualificationV2Error("retained evidence digest collision")
    blobs[blob.payload_digest] = blob
    if len(blobs) > _MAX_BLOBS or sum(item.size_bytes for item in blobs.values()) > _MAX_RETAINED_BYTES:
        raise MacHostedLinuxVMQualificationV2Error("retained evidence exceeds its cap")
    return blob.payload_digest


def _canonical_model_bytes(value: StrictModel) -> bytes:
    value.require_valid_digest()
    return canonical_json_bytes(value.to_dict())


def _require_profile(
    profile: object,
    adapter: MacOSLinuxVerifierVMHostAdapter,
    image: LinuxVerifierVMImageManifest,
    bootstrap: LinuxVerifierVMGuestBootstrap,
) -> VerifierProfileV2:
    if type(profile) is not VerifierProfileV2:
        raise MacHostedLinuxVMQualificationV2Error("profile must be exact VerifierProfileV2")
    try:
        profile.require_valid_digest()
    except Exception as exc:
        raise MacHostedLinuxVMQualificationV2Error("profile identity is invalid") from exc
    expected = {
        "assurance_tier": VerifierAssuranceTier.BASELINE,
        "operating_system": VerifierOperatingSystem.DARWIN,
        "architecture": image.host_architecture,
        "isolation_backend": MAC_HOSTED_LINUX_VERIFIER_ISOLATION_BACKEND,
        "executor_interface_digest": local_executor_v2_interface_digest(),
        "executor_implementation_digest": image.executor_implementation_digest,
        "runner_implementation_digest": mac_hosted_linux_verifier_runtime_v2_implementation_digest(),
        "toolchain_manifest_digest": image.toolchain_manifest_digest,
        "isolation_policy_digest": mac_hosted_linux_vm_isolation_policy_digest(image, bootstrap),
        "resource_policy_digest": mac_hosted_linux_vm_resource_policy_digest(image, bootstrap),
        "network_policy_digest": mac_hosted_linux_vm_network_policy_digest(image),
        "required_capabilities": BASELINE_VERIFIER_CAPABILITIES,
    }
    for field, wanted in expected.items():
        if getattr(profile, field) != wanted:
            raise MacHostedLinuxVMQualificationV2Error(
                f"profile {field} differs from the exact Mac/Linux-VM deployment"
            )
    required_components = {
        adapter.adapter_implementation_digest,
        image.vm_runner_implementation_digest,
        image.guest_agent_implementation_digest,
        image.executor_implementation_digest,
    }
    if not required_components.issubset(profile.critical_component_digests):
        raise MacHostedLinuxVMQualificationV2Error(
            "profile omits a trusted host/guest implementation component"
        )
    try:
        checker_digests = mac_hosted_linux_vm_operational_checker_digests(
            bootstrap
        )
    except Exception as exc:
        raise MacHostedLinuxVMQualificationV2Error(
            "profile operational checker identities cannot be resolved"
        ) from exc
    if profile.checker_identity_digests != checker_digests:
        raise MacHostedLinuxVMQualificationV2Error(
            "profile checker identities differ from the locked operational "
            "guest commands"
        )
    return profile


def _require_probe_registry(
    bootstrap: LinuxVerifierVMGuestBootstrap,
    alias: object,
    policy: LocalExecutorV2Policy,
    operational_corpus: OperationalQualificationCorpusV2,
) -> dict[str, LinuxVerifierVMCommandSpec]:
    if type(alias) is not str or _ALIAS.fullmatch(alias) is None:
        raise MacHostedLinuxVMQualificationV2Error("probe executable alias is invalid")
    bindings = tuple(item for item in bootstrap.executable_bindings if item.alias == alias)
    if len(bindings) != 1:
        raise MacHostedLinuxVMQualificationV2Error(
            "probe executable has no unique bootstrap binding"
        )
    driver = next(
        (
            item
            for item in bootstrap.environment_manifest.critical_files
            if item.absolute_path == MAC_VM_QUALIFICATION_PROBE_DRIVER_PATH
        ),
        None,
    )
    if (
        MAC_VM_QUALIFICATION_PROBE_DRIVER_PATH
        not in bindings[0].runtime_read_paths
        or driver is None
        or driver.content_digest != sha256_digest(_PROBE_DRIVER)
        or driver.size_bytes != len(_PROBE_DRIVER)
        or driver.executable
    ):
        raise MacHostedLinuxVMQualificationV2Error(
            "qualification probe driver is absent or differs from the fixed source"
        )
    expected = mac_hosted_linux_vm_qualification_command_specs_v2(
        executable_alias=alias,
        executor_policy=policy,
    )
    timeout_command = LinuxVerifierVMCommandSpec(
        stage=VerifierVMRunStage.QUALIFICATION_PROBE,
        command=tuple(
            "timeout_control.py" if item == "{timeout_driver}" else item
            for item in operational_corpus.timeout_control_argv_template
        ),
        declared_environment={},
    ).with_digest()
    timeout_bindings = tuple(
        item
        for item in bootstrap.executable_bindings
        if item.alias == operational_corpus.timeout_control_executable_alias
    )
    if (
        len(timeout_bindings) != 1
        or timeout_bindings[0].digest
        != operational_corpus.timeout_control_executable_digest
    ):
        raise MacHostedLinuxVMQualificationV2Error(
            "operational timeout command has no exact executable binding"
        )
    actual = tuple(
        item
        for item in bootstrap.command_registry.commands
        if item.stage is VerifierVMRunStage.QUALIFICATION_PROBE
    )
    expected_all = tuple(
        sorted((*expected, timeout_command), key=lambda item: item.command_spec_digest)
    )
    if actual != expected_all:
        raise MacHostedLinuxVMQualificationV2Error(
            "locked qualification-stage registry differs from the exact suite"
        )
    return {command.command[5]: command for command in expected}


def _suite_digest(
    *,
    alias: str,
    policy: LocalExecutorV2Policy,
    specs: tuple[_ProbeSpec, ...],
    commands: Mapping[str, LinuxVerifierVMCommandSpec],
) -> str:
    return sha256_digest(
        canonical_json_bytes(
            _suite_identity_object(
                alias=alias,
                policy=policy,
                specs=specs,
                commands=commands,
            )
        )
    )


def _suite_identity_object(
    *,
    alias: str,
    policy: LocalExecutorV2Policy,
    specs: tuple[_ProbeSpec, ...],
    commands: Mapping[str, LinuxVerifierVMCommandSpec],
) -> dict[str, object]:
    return {
        "schema_version": SCHEMA_VERSION,
        "profile": MAC_VM_QUALIFICATION_SUITE_V2_PROFILE,
        "implementation_digest": verification_vm_qualification_v2_implementation_digest(),
        "probe_driver_path": MAC_VM_QUALIFICATION_PROBE_DRIVER_PATH,
        "probe_driver_digest": sha256_digest(_PROBE_DRIVER),
        "probe_executable_alias": alias,
        "executor_policy": policy.as_identity_object(),
        "probe_specs": [spec.identity_object() for spec in specs],
        "command_spec_digests": {
            probe_id: commands[probe_id].command_spec_digest
            for probe_id in sorted(commands)
        },
        "structural_specs": {
            key: list(sorted(value))
            for key, value in sorted(_STRUCTURAL_CAPABILITIES.items())
        },
        "authority_effect": "none",
    }


def _expected_report_type(image: LinuxVerifierVMImageManifest) -> str:
    return (
        "LocalExecutorV2CapabilityReport"
        if image.architecture == "x86_64"
        else "LocalExecutorV2Arm64CapabilityReport"
    )


def _validate_guest_facts(
    response: LinuxVerifierVMGuestResponse,
    image: LinuxVerifierVMImageManifest,
) -> LinuxVerifierVMCapabilitySnapshot:
    before = response.capability_before
    after = response.capability_after
    executor_type = LocalExecutorV2 if image.architecture == "x86_64" else LocalExecutorV2Arm64
    if (
        before != after
        or before.enforceable is not True
        or before.report_type != _expected_report_type(image)
        or before.machine != image.architecture
        or before.kernel_release != image.kernel_release
        or response.boot_evidence.kernel_release != image.kernel_release
        or response.guest_agent_implementation_digest != image.guest_agent_implementation_digest
        or response.executor_implementation_digest != image.executor_implementation_digest
        or response.executor_configuration_digest != image.executor_configuration_digest
        or response.environment_manifest_digest != image.environment_manifest_digest
        or response.toolchain_manifest_digest != image.toolchain_manifest_digest
        or response.isolation_backend != executor_type.isolation_backend
    ):
        raise MacHostedLinuxVMQualificationV2Error(
            "guest capability/environment facts are stale, substituted, or non-enforceable"
        )
    return before


def _require_expected_outcome(
    spec: _ProbeSpec,
    response: LinuxVerifierVMGuestResponse,
    policy: LocalExecutorV2Policy,
    memory_bytes: int,
) -> None:
    outputs = response.outputs
    marker = (
        (
            f"PASS:{spec.probe_id}:{memory_bytes}:{memory_bytes}:"
            "mmap-enomem\n"
        ).encode("ascii")
        if spec.probe_id == "resource.memory-budget"
        else (
            f"PASS:{spec.probe_id}:"
            f"{local_executor_v2_cpu_limit_seconds(spec.timeout_seconds)}:"
            f"{local_executor_v2_cpu_limit_seconds(spec.timeout_seconds)}\n"
        ).encode("ascii")
        if spec.probe_id == "resource.cpu-budget"
        else f"PASS:{spec.probe_id}\n".encode("ascii")
    )
    if spec.expectation == "success":
        if (
            response.exit_status is not VerifierVMExitStatus.SUCCEEDED
            or response.exit_code != 0
            or response.timed_out
            or response.stdout != marker
            or response.stderr != b""
        ):
            raise MacHostedLinuxVMQualificationV2Error(
                f"probe {spec.probe_id} did not produce its exact direct outcome"
            )
        if spec.probe_id == "semantic.success":
            if len(outputs) != 1 or (
                outputs[0].relative_path,
                outputs[0].payload,
                outputs[0].executable,
            ) != ("semantic.txt", _SEMANTIC_OUTPUT, False):
                raise MacHostedLinuxVMQualificationV2Error(
                    "semantic probe output differs from its exact expected bytes"
                )
        elif outputs:
            raise MacHostedLinuxVMQualificationV2Error(
                f"probe {spec.probe_id} produced unexpected files"
            )
        return
    if spec.expectation == "verifier-process-failed":
        valid = (
            response.exit_status is VerifierVMExitStatus.FAILED
            and response.exit_code == 42
            and response.timed_out is False
            and response.stdout == b""
            and response.stderr == b""
            and not outputs
        )
    elif spec.expectation == "stdout-bounded":
        valid = (
            response.exit_status is VerifierVMExitStatus.INVALID_OUTPUT
            and not response.timed_out
            and response.stdout == b"x" * policy.max_stdout_bytes
            and response.stderr == b""
            and not outputs
        )
    elif spec.expectation == "stderr-bounded":
        valid = (
            response.exit_status is VerifierVMExitStatus.INVALID_OUTPUT
            and not response.timed_out
            and response.stdout == b""
            and response.stderr == b"x" * policy.max_stderr_bytes
            and not outputs
        )
    elif spec.expectation == "file-bounded":
        valid = (
            response.exit_status is VerifierVMExitStatus.SUCCEEDED
            and response.exit_code == 0
            and not response.timed_out
            and response.stdout == marker
            and response.stderr == b""
            and len(outputs) == 1
            and outputs[0].relative_path == "bounded.bin"
            and outputs[0].payload == b"x" * policy.max_output_file_bytes
            and outputs[0].executable is False
        )
    elif spec.expectation == "cpu-bounded":
        valid = (
            response.exit_status is VerifierVMExitStatus.SIGNALED
            and response.exit_code == LINUX_V2_CPU_HARD_LIMIT_EXIT_CODE
            and response.timed_out is False
            and response.stdout == b""
            and response.stderr == b""
            and not outputs
        )
    elif spec.expectation == "wall-bounded":
        valid = (
            response.exit_status is VerifierVMExitStatus.TIMED_OUT
            and response.timed_out is True
            and response.exit_code is not None
            and response.exit_code < 0
            and not outputs
        )
    else:
        raise MacHostedLinuxVMQualificationV2Error("unknown probe expectation")
    if not valid:
        raise MacHostedLinuxVMQualificationV2Error(
            f"probe {spec.probe_id} did not produce its exact bounded outcome"
        )


def _capability_index(
    direct: tuple[MacHostedLinuxVMQualificationProbeEvidenceV2, ...],
    structural: tuple[MacHostedLinuxVMQualificationStructuralEvidenceV2, ...],
) -> tuple[QualificationCapabilityEvidenceV2, ...]:
    return tuple(
        QualificationCapabilityEvidenceV2(
            capability=capability,
            direct_evidence_digests=tuple(
                sorted(item.evidence_digest for item in direct if capability in item.capabilities)
            ),
            structural_evidence_digests=tuple(
                sorted(item.evidence_digest for item in structural if capability in item.capabilities)
            ),
        )
        for capability in BASELINE_VERIFIER_CAPABILITIES
    )


def _common_evidence_fields(
    *,
    profile: VerifierProfileV2,
    adapter: MacOSLinuxVerifierVMHostAdapter,
    image: LinuxVerifierVMImageManifest,
    bootstrap: LinuxVerifierVMGuestBootstrap,
    suite_digest: str,
) -> dict[str, object]:
    return {
        "qualification_suite_digest": suite_digest,
        "profile_digest": profile.profile_digest,
        "deployment_configuration_digest": adapter.configuration_digest,
        "image_manifest_digest": image.manifest_digest,
        "bootstrap_digest": bootstrap.bootstrap_digest,
        "environment_manifest_digest": image.environment_manifest_digest,
        "toolchain_manifest_digest": image.toolchain_manifest_digest,
    }


def _structural_evidence(
    *,
    structural_id: str,
    observation: Mapping[str, object],
    common: Mapping[str, object],
    blobs: dict[str, QualificationEvidenceBlobV2],
    additional_retained_blob_digests: tuple[str, ...] = (),
) -> MacHostedLinuxVMQualificationStructuralEvidenceV2:
    payload = canonical_json_bytes(dict(observation))
    digest = _capture_blob(payload, blobs)
    return MacHostedLinuxVMQualificationStructuralEvidenceV2(
        structural_id=structural_id,
        capabilities=tuple(sorted(_STRUCTURAL_CAPABILITIES[structural_id])),
        observation_blob_digest=digest,
        retained_blob_digests=tuple(
            sorted({digest, *additional_retained_blob_digests})
        ),
        passed=True,
        **common,  # type: ignore[arg-type]
    ).with_digest()


def _checker_exact_binding_observation(
    *,
    profile: VerifierProfileV2,
    image: LinuxVerifierVMImageManifest,
    bootstrap: LinuxVerifierVMGuestBootstrap,
    qualification_probe_alias: str,
) -> dict[str, object]:
    return {
        "schema_version": SCHEMA_VERSION,
        "evidence_kind": "structural",
        "invariant": (
            "locked-operational-command-aliases-resolve-to-exact-domain-"
            "checker-identities-and-probe-only-tools-remain-nonauthoritative"
        ),
        "vm_command_registry_digest": image.command_registry_digest,
        "domain_validator_registry_digest": profile.validator_registry_digest,
        "operational_checker_identity_digests": list(
            profile.checker_identity_digests
        ),
        "qualification_probe_alias": qualification_probe_alias,
        "executable_bindings": [item.to_dict() for item in bootstrap.executable_bindings],
        "authority_effect": "none",
    }


def _launch_control_order_observation(
    *,
    host_configuration_digest: str,
    image: LinuxVerifierVMImageManifest,
    bootstrap: LinuxVerifierVMGuestBootstrap,
    policy: LocalExecutorV2Policy,
) -> dict[str, object]:
    return {
        "schema_version": SCHEMA_VERSION,
        "evidence_kind": "structural",
        "invariant": (
            "fresh-vm-then-guest-self-test-then-executor-controls-then-exact-exec"
        ),
        "host_configuration_digest": host_configuration_digest,
        "image_manifest_digest": image.manifest_digest,
        "bootstrap_digest": bootstrap.bootstrap_digest,
        "executor_policy": policy.as_identity_object(),
        "cpu_limit_semantics": LINUX_V2_CPU_LIMIT_SEMANTICS,
        "cpu_wall_margin_seconds": LINUX_V2_CPU_WALL_MARGIN_SECONDS,
        "cpu_stress_timeout_seconds": 3,
        "cpu_stress_hard_limit_seconds": local_executor_v2_cpu_limit_seconds(3),
        "cpu_stress_is_direct_cpu_evidence": True,
        "root_filesystem_read_only": image.root_filesystem_read_only,
        "disposable_scratch": image.disposable_scratch,
        "network_device_present": image.network_device_present,
        "directory_sharing_device_present": image.directory_sharing_device_present,
        "rosetta_enabled": image.rosetta_enabled,
        "snapshot_resume_enabled": image.snapshot_resume_enabled,
        "authority_effect": "none",
    }


def _toolchain_pre_post_exact_observation(
    *,
    image: LinuxVerifierVMImageManifest,
    bootstrap: LinuxVerifierVMGuestBootstrap,
    host_pre_post_checks: int,
) -> dict[str, object]:
    return {
        "schema_version": SCHEMA_VERSION,
        "evidence_kind": "structural",
        "invariant": "host-artifacts-and-guest-critical-closure-bound-and-rechecked",
        "environment_manifest_digest": image.environment_manifest_digest,
        "toolchain_manifest_digest": image.toolchain_manifest_digest,
        "critical_files": [
            item.to_dict() for item in bootstrap.environment_manifest.critical_files
        ],
        "host_pre_post_checks": host_pre_post_checks,
        "guest_pre_post_environment_checks_bound_by_response": True,
        "authority_effect": "none",
    }


def _retain_lifecycle_evidence(
    *,
    lifecycle_bundle: MacHostedLinuxVMLifecycleBundleV2,
    profile: VerifierProfileV2,
    adapter: MacOSLinuxVerifierVMHostAdapter,
    image: LinuxVerifierVMImageManifest,
    bootstrap: LinuxVerifierVMGuestBootstrap,
    blobs: dict[str, QualificationEvidenceBlobV2],
) -> tuple[MacHostedLinuxVMLifecycleReportV2, dict[str, object], tuple[str, ...]]:
    try:
        report = require_mac_hosted_linux_vm_lifecycle_evidence_for_deployment_v2(
            lifecycle_bundle,
            profile_digest=profile.profile_digest,
            deployment_configuration_digest=adapter.configuration_digest,
            image_manifest_digest=image.manifest_digest,
            bootstrap_digest=bootstrap.bootstrap_digest,
            host_adapter_implementation_digest=adapter.adapter_implementation_digest,
            vm_runner_implementation_digest=image.vm_runner_implementation_digest,
            vm_runner_executable_digest=image.vm_runner_executable_digest,
        )
    except Exception as exc:
        raise MacHostedLinuxVMQualificationV2Error(
            "live lifecycle evidence is absent, incomplete, or misbound"
        ) from exc
    external_blob_digests = tuple(
        sorted(_capture_blob(item.payload, blobs) for item in lifecycle_bundle.blobs)
    )
    if external_blob_digests != report.retained_blob_digests:
        raise MacHostedLinuxVMQualificationV2Error(
            "lifecycle evidence bytes differ while being retained"
        )
    report_blob_digest = _capture_blob(_canonical_model_bytes(report), blobs)
    case_records: list[dict[str, str]] = []
    case_blob_digests: list[str] = []
    for item in lifecycle_bundle.cases:
        case_blob_digest = _capture_blob(_canonical_model_bytes(item), blobs)
        case_blob_digests.append(case_blob_digest)
        case_records.append(
            {
                "case_id": item.case_id,
                "evidence_digest": item.evidence_digest,
                "record_blob_digest": case_blob_digest,
            }
        )
    observation: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "evidence_kind": "retained-natural-live-lifecycle-baseline",
        "invariant": "natural-job-outcomes-leave-no-vm-run-residuals",
        "lifecycle_report_digest": report.report_digest,
        "lifecycle_report_blob_digest": report_blob_digest,
        "case_records": case_records,
        "lifecycle_evidence_blob_digests": list(external_blob_digests),
        "portable_regression_evidence_digests": list(
            report.portable_regression_evidence_digests
        ),
        "baseline_scope": report.baseline_scope,
        "evidence_class": report.evidence_class,
        "portable_runner_regression_case_ids": list(
            report.portable_runner_regression_case_ids
        ),
        "optional_live_fault_case_ids": list(
            report.optional_live_fault_case_ids
        ),
        "excluded_high_assurance_host_cases": list(
            report.excluded_high_assurance_host_cases
        ),
        "live_image_booted": report.live_image_booted,
        "runner_startup_timeout_seconds": report.runner_startup_timeout_seconds,
        "runner_response_grace_seconds": report.runner_response_grace_seconds,
        "runner_cleanup_grace_seconds": report.runner_cleanup_grace_seconds,
        "authority_effect": "none",
    }
    retained = tuple(
        sorted(
            {
                report_blob_digest,
                *case_blob_digests,
                *external_blob_digests,
            }
        )
    )
    return report, observation, retained


def _retain_operational_corpus_evidence(
    *,
    operational_bundle: OperationalQualificationBundleV2,
    profile: VerifierProfileV2,
    adapter: MacOSLinuxVerifierVMHostAdapter,
    image: LinuxVerifierVMImageManifest,
    capability_report_digest: str,
    blobs: dict[str, QualificationEvidenceBlobV2],
) -> tuple[object, dict[str, object], tuple[str, ...]]:
    try:
        live = require_harness_issued_operational_qualification_bundle_v2(
            operational_bundle
        )
        report = live.report
        archive = export_operational_qualification_archive_v2(live)
    except Exception as exc:
        raise MacHostedLinuxVMQualificationV2Error(
            "Mac qualification requires a live harness-issued operational corpus"
        ) from exc
    if (
        report.execution_transport
        is not OperationalExecutionTransportV2.MAC_HOSTED_LINUX_VM
        or report.profile_digest != profile.profile_digest
        or report.environment_manifest_digest != image.environment_manifest_digest
        or report.deployment_configuration_digest != adapter.configuration_digest
        or report.capability_report_digest != capability_report_digest
        or report.validator_registry_digest != profile.validator_registry_digest
        or report.acceptance_policy_digest != profile.verification_policy_digest
        or report.checker_identity_digests != profile.checker_identity_digests
    ):
        raise MacHostedLinuxVMQualificationV2Error(
            "operational corpus differs from the exact Mac/VM deployment"
        )
    archive_blob_digest = _capture_blob(archive.archive_bytes, blobs)
    if archive_blob_digest != archive.archive_digest:
        raise MacHostedLinuxVMQualificationV2Error(
            "operational archive retained-byte identity differs"
        )
    observation = {
        "schema_version": SCHEMA_VERSION,
        "evidence_kind": "retained-live-vm-operational-semantic-corpus",
        "invariant": "every-authorized-validator-command-semantically-qualified",
        "execution_transport": report.execution_transport.value,
        "operational_corpus_digest": live.corpus.corpus_digest,
        "operational_qualification_report_digest": report.report_digest,
        "operational_qualification_archive_digest": archive.archive_digest,
        "operational_qualification_archive_size_bytes": archive.size_bytes,
        "profile_digest": profile.profile_digest,
        "environment_manifest_digest": image.environment_manifest_digest,
        "deployment_configuration_digest": adapter.configuration_digest,
        "capability_report_digest": capability_report_digest,
        "validator_registry_digest": profile.validator_registry_digest,
        "acceptance_policy_digest": profile.verification_policy_digest,
        "checker_identity_digests": list(profile.checker_identity_digests),
        "operational_validator_checker_identity_digests": list(
            report.operational_validator_checker_identity_digests
        ),
        "reproduction_only_checker_identity_digests": list(
            report.reproduction_only_checker_identity_digests
        ),
        "authority_effect": "none",
    }
    return report, observation, (archive_blob_digest,)


def _review_retained_operational_corpus_evidence(
    *,
    structural: MacHostedLinuxVMQualificationStructuralEvidenceV2,
    report: MacHostedLinuxVMQualificationReportV2,
    profile: VerifierProfileV2,
    blob_map: Mapping[str, QualificationEvidenceBlobV2],
) -> OperationalQualificationBundleV2:
    observation_blob = blob_map.get(structural.observation_blob_digest)
    archive_blob = blob_map.get(report.operational_qualification_archive_digest)
    if observation_blob is None or archive_blob is None:
        raise MacHostedLinuxVMQualificationV2Error(
            "operational corpus observation or archive bytes are missing"
        )
    try:
        observation = _decode_bounded_canonical_json_object(
            observation_blob.payload,
            label="operational corpus observation",
            maximum_bytes=_MAX_QUALIFICATION_RECORD_JSON_BYTES,
            maximum_items=_MAX_QUALIFICATION_RECORD_JSON_ITEMS,
        )
    except SchemaValidationError as exc:
        raise MacHostedLinuxVMQualificationV2Error(
            "operational corpus observation is malformed"
        ) from exc
    expected_fields = {
        "schema_version",
        "evidence_kind",
        "invariant",
        "execution_transport",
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
        or set(observation) != expected_fields
        or observation.get("schema_version") != SCHEMA_VERSION
        or observation.get("evidence_kind")
        != "retained-live-vm-operational-semantic-corpus"
        or observation.get("invariant")
        != "every-authorized-validator-command-semantically-qualified"
        or observation.get("execution_transport")
        != OperationalExecutionTransportV2.MAC_HOSTED_LINUX_VM.value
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
        or observation.get("validator_registry_digest")
        != profile.validator_registry_digest
        or observation.get("acceptance_policy_digest")
        != profile.verification_policy_digest
        or observation.get("checker_identity_digests")
        != list(profile.checker_identity_digests)
        or observation.get("operational_validator_checker_identity_digests")
        != list(report.operational_validator_checker_identity_digests)
        or observation.get("reproduction_only_checker_identity_digests")
        != list(report.reproduction_only_checker_identity_digests)
        or observation.get("authority_effect") != "none"
        or structural.retained_blob_digests
        != tuple(
            sorted(
                {
                    structural.observation_blob_digest,
                    report.operational_qualification_archive_digest,
                }
            )
        )
    ):
        raise MacHostedLinuxVMQualificationV2Error(
            "operational corpus observation differs from the Mac report"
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
        operational_report = operational_bundle.report
    except Exception as exc:
        raise MacHostedLinuxVMQualificationV2Error(
            "retained operational archive is invalid"
        ) from exc
    if (
        operational_report.execution_transport
        is not OperationalExecutionTransportV2.MAC_HOSTED_LINUX_VM
        or operational_report.profile_digest != report.profile_digest
        or operational_report.environment_manifest_digest
        != report.environment_manifest_digest
        or operational_report.deployment_configuration_digest
        != report.deployment_configuration_digest
        or operational_report.capability_report_digest
        != report.capability_report_digest
        or operational_report.validator_registry_digest
        != profile.validator_registry_digest
        or operational_report.acceptance_policy_digest
        != profile.verification_policy_digest
        or operational_report.checker_identity_digests
        != profile.checker_identity_digests
        or operational_report.operational_validator_checker_identity_digests
        != report.operational_validator_checker_identity_digests
        or operational_report.reproduction_only_checker_identity_digests
        != report.reproduction_only_checker_identity_digests
    ):
        raise MacHostedLinuxVMQualificationV2Error(
            "retained operational archive names another Mac deployment"
        )
    return operational_bundle


def _review_retained_lifecycle_evidence(
    *,
    structural: MacHostedLinuxVMQualificationStructuralEvidenceV2,
    report: MacHostedLinuxVMQualificationReportV2,
    probe_evidence: tuple[MacHostedLinuxVMQualificationProbeEvidenceV2, ...],
    blob_map: Mapping[str, QualificationEvidenceBlobV2],
) -> MacHostedLinuxVMLifecycleReportV2:
    observation_blob = blob_map.get(structural.observation_blob_digest)
    if observation_blob is None:
        raise MacHostedLinuxVMQualificationV2Error(
            "lifecycle structural observation bytes are missing"
        )
    try:
        observation = _decode_bounded_canonical_json_object(
            observation_blob.payload,
            label="lifecycle structural observation",
            maximum_bytes=_MAX_QUALIFICATION_RECORD_JSON_BYTES,
            maximum_items=_MAX_QUALIFICATION_RECORD_JSON_ITEMS,
        )
    except SchemaValidationError as exc:
        raise MacHostedLinuxVMQualificationV2Error(
            "lifecycle structural observation is malformed"
        ) from exc
    expected_fields = {
        "schema_version",
        "evidence_kind",
        "invariant",
        "lifecycle_report_digest",
        "lifecycle_report_blob_digest",
        "case_records",
        "lifecycle_evidence_blob_digests",
        "portable_regression_evidence_digests",
        "baseline_scope",
        "evidence_class",
        "portable_runner_regression_case_ids",
        "optional_live_fault_case_ids",
        "excluded_high_assurance_host_cases",
        "live_image_booted",
        "runner_startup_timeout_seconds",
        "runner_response_grace_seconds",
        "runner_cleanup_grace_seconds",
        "authority_effect",
    }
    if (
        type(observation) is not dict
        or set(observation) != expected_fields
        or canonical_json_bytes(observation) != observation_blob.payload
        or observation.get("schema_version") != SCHEMA_VERSION
        or observation.get("evidence_kind")
        != "retained-natural-live-lifecycle-baseline"
        or observation.get("invariant")
        != "natural-job-outcomes-leave-no-vm-run-residuals"
        or observation.get("lifecycle_report_digest")
        != report.lifecycle_report_digest
        or observation.get("baseline_scope") != MAC_VM_LIFECYCLE_BASELINE_SCOPE
        or observation.get("evidence_class")
        != MAC_VM_LIFECYCLE_LIVE_EXECUTION_CLASS
        or observation.get("portable_runner_regression_case_ids")
        != list(MAC_VM_PORTABLE_RUNNER_REGRESSION_CASES)
        or observation.get("optional_live_fault_case_ids")
        != list(MAC_VM_OPTIONAL_LIVE_FAULT_CASES)
        or observation.get("excluded_high_assurance_host_cases")
        != list(MAC_VM_HIGH_ASSURANCE_HOST_LIFECYCLE_CASES)
        or observation.get("live_image_booted") is not True
        or observation.get("runner_startup_timeout_seconds")
        != MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS
        or observation.get("runner_response_grace_seconds")
        != MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS
        or observation.get("runner_cleanup_grace_seconds")
        != MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS
        or observation.get("authority_effect") != "none"
    ):
        raise MacHostedLinuxVMQualificationV2Error(
            "lifecycle structural observation differs from the baseline contract"
        )
    report_blob_digest = observation["lifecycle_report_blob_digest"]
    if type(report_blob_digest) is not str:
        raise MacHostedLinuxVMQualificationV2Error(
            "lifecycle report blob identity is malformed"
        )
    lifecycle_report_blob = blob_map.get(report_blob_digest)
    if lifecycle_report_blob is None:
        raise MacHostedLinuxVMQualificationV2Error(
            "retained lifecycle report bytes are missing"
        )
    try:
        lifecycle_report_decoded = _decode_bounded_canonical_json_object(
            lifecycle_report_blob.payload,
            label="retained lifecycle report",
            maximum_bytes=_MAX_QUALIFICATION_RECORD_JSON_BYTES,
            maximum_items=_MAX_QUALIFICATION_RECORD_JSON_ITEMS,
        )
        lifecycle_report = MacHostedLinuxVMLifecycleReportV2.from_dict(
            lifecycle_report_decoded
        )
    except Exception as exc:
        raise MacHostedLinuxVMQualificationV2Error(
            "retained lifecycle report is malformed"
        ) from exc
    if (
        canonical_json_bytes(lifecycle_report_decoded)
        != lifecycle_report_blob.payload
        or lifecycle_report.report_digest != report.lifecycle_report_digest
        or observation.get("portable_regression_evidence_digests")
        != list(lifecycle_report.portable_regression_evidence_digests)
    ):
        raise MacHostedLinuxVMQualificationV2Error(
            "retained lifecycle report differs from its qualification binding"
        )
    case_records = observation.get("case_records")
    if type(case_records) is not list or len(case_records) != len(
        BASELINE_MAC_VM_LIFECYCLE_CASES
    ):
        raise MacHostedLinuxVMQualificationV2Error(
            "retained lifecycle case index is incomplete"
        )
    cases: list[MacHostedLinuxVMLifecycleCaseEvidenceV2] = []
    case_blob_digests: set[str] = set()
    for expected_case_id, entry in zip(
        BASELINE_MAC_VM_LIFECYCLE_CASES,
        case_records,
        strict=True,
    ):
        if type(entry) is not dict or set(entry) != {
            "case_id",
            "evidence_digest",
            "record_blob_digest",
        } or entry.get("case_id") != expected_case_id:
            raise MacHostedLinuxVMQualificationV2Error(
                "retained lifecycle case index is malformed"
            )
        case_blob_digest = entry.get("record_blob_digest")
        if type(case_blob_digest) is not str:
            raise MacHostedLinuxVMQualificationV2Error(
                "retained lifecycle case blob identity is malformed"
            )
        case_blob = blob_map.get(case_blob_digest)
        if case_blob is None:
            raise MacHostedLinuxVMQualificationV2Error(
                "retained lifecycle case bytes are missing"
            )
        try:
            decoded = _decode_bounded_canonical_json_object(
                case_blob.payload,
                label="retained lifecycle case",
                maximum_bytes=_MAX_QUALIFICATION_RECORD_JSON_BYTES,
                maximum_items=_MAX_QUALIFICATION_RECORD_JSON_ITEMS,
            )
            item = MacHostedLinuxVMLifecycleCaseEvidenceV2.from_dict(decoded)
        except Exception as exc:
            raise MacHostedLinuxVMQualificationV2Error(
                "retained lifecycle case is malformed"
            ) from exc
        if (
            canonical_json_bytes(decoded) != case_blob.payload
            or item.evidence_digest != entry.get("evidence_digest")
        ):
            raise MacHostedLinuxVMQualificationV2Error(
                "retained lifecycle case differs from its index"
            )
        case_blob_digests.add(case_blob_digest)
        cases.append(item)
    evidence_digests = observation.get("lifecycle_evidence_blob_digests")
    if (
        type(evidence_digests) is not list
        or tuple(evidence_digests) != lifecycle_report.retained_blob_digests
    ):
        raise MacHostedLinuxVMQualificationV2Error(
            "retained lifecycle payload index differs from the report"
        )
    try:
        lifecycle_blobs = tuple(blob_map[digest] for digest in evidence_digests)
    except (KeyError, TypeError) as exc:
        raise MacHostedLinuxVMQualificationV2Error(
            "retained lifecycle payload bytes are missing"
        ) from exc
    lifecycle_bundle = MacHostedLinuxVMLifecycleBundleV2(
        report=lifecycle_report,
        cases=tuple(cases),
        blobs=lifecycle_blobs,
    )
    require_mac_hosted_linux_vm_lifecycle_evidence_for_deployment_v2(
        lifecycle_bundle,
        profile_digest=report.profile_digest,
        deployment_configuration_digest=report.deployment_configuration_digest,
        image_manifest_digest=report.image_manifest_digest,
        bootstrap_digest=report.bootstrap_digest,
        host_adapter_implementation_digest=(
            report.host_adapter_implementation_digest
        ),
        vm_runner_implementation_digest=report.vm_runner_implementation_digest,
        vm_runner_executable_digest=report.vm_runner_executable_digest,
    )
    direct_by_id = {item.probe_id: item for item in probe_evidence}
    probe_by_case = {
        case_id: probe_id
        for probe_id, case_id in _LIFECYCLE_PROBE_CASE_IDS.items()
    }
    for item in lifecycle_bundle.cases:
        direct_item = direct_by_id.get(probe_by_case[item.case_id])
        if direct_item is None or (
            item.trigger_evidence_blob_digest
            != direct_item.request_envelope_blob_digest
            or item.observation_evidence_blob_digests
            != (direct_item.response_blob_digest,)
        ):
            raise MacHostedLinuxVMQualificationV2Error(
                "lifecycle case does not rebind its exact qualification transcript"
            )
    required = {
        structural.observation_blob_digest,
        report_blob_digest,
        *case_blob_digests,
        *evidence_digests,
    }
    if set(structural.retained_blob_digests) != required:
        raise MacHostedLinuxVMQualificationV2Error(
            "lifecycle structural record does not retain its exact bundle"
        )
    expected_binding = (
        report.profile_digest,
        report.deployment_configuration_digest,
        report.image_manifest_digest,
        report.bootstrap_digest,
        report.host_adapter_implementation_digest,
        report.vm_runner_implementation_digest,
        report.vm_runner_executable_digest,
    )
    observed_binding = (
        lifecycle_report.profile_digest,
        lifecycle_report.deployment_configuration_digest,
        lifecycle_report.image_manifest_digest,
        lifecycle_report.bootstrap_digest,
        lifecycle_report.host_adapter_implementation_digest,
        lifecycle_report.vm_runner_implementation_digest,
        lifecycle_report.vm_runner_executable_digest,
    )
    if observed_binding != expected_binding:
        raise MacHostedLinuxVMQualificationV2Error(
            "retained lifecycle bundle differs from the qualification deployment"
        )
    return lifecycle_report


def review_mac_hosted_linux_vm_qualification_bundle_v2(
    bundle: object,
) -> MacHostedLinuxVMQualificationReportV2:
    """Validate retained content without asserting that probes really ran."""

    if type(bundle) is not MacHostedLinuxVMQualificationBundleV2:
        raise MacHostedLinuxVMQualificationV2Error("qualification bundle has an inexact type")
    report = bundle.report
    if type(report) is not MacHostedLinuxVMQualificationReportV2:
        raise MacHostedLinuxVMQualificationV2Error("qualification report has an inexact type")
    try:
        report.require_valid_digest()
    except Exception as exc:
        raise MacHostedLinuxVMQualificationV2Error("qualification report identity is invalid") from exc
    if type(bundle.probe_evidence) is not tuple or any(
        type(item) is not MacHostedLinuxVMQualificationProbeEvidenceV2
        for item in bundle.probe_evidence
    ):
        raise MacHostedLinuxVMQualificationV2Error("direct evidence has an inexact type")
    if type(bundle.structural_evidence) is not tuple or any(
        type(item) is not MacHostedLinuxVMQualificationStructuralEvidenceV2
        for item in bundle.structural_evidence
    ):
        raise MacHostedLinuxVMQualificationV2Error("structural evidence has an inexact type")
    if tuple(item.probe_id for item in bundle.probe_evidence) != tuple(_DIRECT_CAPABILITIES):
        raise MacHostedLinuxVMQualificationV2Error("direct probe evidence set is incomplete")
    expected_structural_ids = tuple(
        structural_id
        for structural_id in _STRUCTURAL_CAPABILITIES
        if structural_id != "launch.lifecycle-cleanup"
        or report.lifecycle_report_digest is not None
    )
    if tuple(item.structural_id for item in bundle.structural_evidence) != (
        expected_structural_ids
    ):
        raise MacHostedLinuxVMQualificationV2Error("structural evidence set is incomplete")
    evidence = (*bundle.probe_evidence, *bundle.structural_evidence)
    if tuple(sorted(item.evidence_digest for item in evidence)) != report.evidence_digests:
        raise MacHostedLinuxVMQualificationV2Error("report evidence index differs from records")
    common = (
        report.profile_digest,
        report.deployment_configuration_digest,
        report.image_manifest_digest,
        report.bootstrap_digest,
        report.environment_manifest_digest,
        report.toolchain_manifest_digest,
        report.qualification_suite_digest,
    )
    for item in evidence:
        try:
            item.require_valid_digest()
        except Exception as exc:
            raise MacHostedLinuxVMQualificationV2Error("evidence identity is invalid") from exc
        observed = (
            item.profile_digest,
            item.deployment_configuration_digest,
            item.image_manifest_digest,
            item.bootstrap_digest,
            item.environment_manifest_digest,
            item.toolchain_manifest_digest,
            item.qualification_suite_digest,
        )
        if observed != common:
            raise MacHostedLinuxVMQualificationV2Error("evidence deployment binding differs")
    expected_index = _capability_index(bundle.probe_evidence, bundle.structural_evidence)
    if report.capability_evidence != expected_index:
        raise MacHostedLinuxVMQualificationV2Error("direct/structural capability index is invalid")
    if type(bundle.blobs) is not tuple or any(
        type(item) is not QualificationEvidenceBlobV2 for item in bundle.blobs
    ):
        raise MacHostedLinuxVMQualificationV2Error("retained blobs have an inexact type")
    blob_map = {item.payload_digest: item for item in bundle.blobs}
    if len(blob_map) != len(bundle.blobs):
        raise MacHostedLinuxVMQualificationV2Error("retained blobs are duplicated")
    required = set(report.identity_blob_digests)
    for item in evidence:
        required.update(item.retained_blob_digests)
    if set(blob_map) != required:
        raise MacHostedLinuxVMQualificationV2Error("retained blob set is incomplete or excessive")
    for blob in bundle.blobs:
        if (
            sha256_digest(blob.payload) != blob.payload_digest
            or len(blob.payload) != blob.size_bytes
        ):
            raise MacHostedLinuxVMQualificationV2Error(
                "retained blob identity is invalid"
            )
    profile: VerifierProfileV2 | None = None
    image: LinuxVerifierVMImageManifest | None = None
    bootstrap: LinuxVerifierVMGuestBootstrap | None = None
    environment: VerificationEnvironmentManifestV2 | None = None
    host_configuration: dict[str, object] | None = None
    host_configuration_blob_digest: str | None = None
    suite_manifest: dict[str, object] | None = None
    parsed_identity_blob_digests: set[str] = set()
    # Parse only the six identity records explicitly indexed by the report.
    # Probe responses and operational archives may be hundreds of megabytes;
    # speculatively feeding every retained blob to JSON was both unnecessary
    # and an untrusted archive resource-exhaustion surface.
    for identity_digest in report.identity_blob_digests:
        blob = blob_map[identity_digest]
        try:
            decoded = _decode_bounded_canonical_json_object(
                blob.payload,
                label="retained qualification identity",
                maximum_bytes=_MAX_QUALIFICATION_RECORD_JSON_BYTES,
                maximum_items=_MAX_QUALIFICATION_RECORD_JSON_ITEMS,
                allow_unsigned_integers=identity_digest == report.deployment_configuration_digest,
            )
        except SchemaValidationError as exc:
            raise MacHostedLinuxVMQualificationV2Error(
                "retained identity record is not bounded canonical JSON"
            ) from exc
        record_type = decoded.get("record_type")
        wire_profile = decoded.get("profile")
        try:
            if record_type == "proofgraph.verifier-profile/2":
                profile = VerifierProfileV2.from_dict(decoded)
                parsed_identity_blob_digests.add(blob.payload_digest)
            elif record_type == "proofgraph.verification-environment/2":
                environment = VerificationEnvironmentManifestV2.from_dict(decoded)
                parsed_identity_blob_digests.add(blob.payload_digest)
            elif wire_profile == LINUX_VERIFIER_VM_IMAGE_PROFILE:
                image = LinuxVerifierVMImageManifest.from_bytes(blob.payload)
                parsed_identity_blob_digests.add(blob.payload_digest)
            elif wire_profile == "proofgraph.linux-verifier-vm-guest-bootstrap/1":
                bootstrap = LinuxVerifierVMGuestBootstrap.from_bytes(blob.payload)
                parsed_identity_blob_digests.add(blob.payload_digest)
            elif wire_profile == MACOS_LINUX_VERIFIER_VM_HOST_CONFIGURATION_PROFILE:
                host_configuration = decoded
                host_configuration_blob_digest = blob.payload_digest
                parsed_identity_blob_digests.add(blob.payload_digest)
            elif wire_profile == MAC_VM_QUALIFICATION_SUITE_V2_PROFILE:
                suite_manifest = decoded
                parsed_identity_blob_digests.add(blob.payload_digest)
        except Exception as exc:
            raise MacHostedLinuxVMQualificationV2Error("retained identity record is invalid") from exc
    if (
        profile is None
        or image is None
        or bootstrap is None
        or environment is None
        or host_configuration is None
        or suite_manifest is None
        or profile.profile_digest != report.profile_digest
        or image.manifest_digest != report.image_manifest_digest
        or bootstrap.bootstrap_digest != report.bootstrap_digest
        or environment.environment_manifest_digest != report.environment_manifest_digest
        or bootstrap.environment_manifest != environment
        or parsed_identity_blob_digests != set(report.identity_blob_digests)
    ):
        raise MacHostedLinuxVMQualificationV2Error("retained deployment identities are missing")
    if (
        host_configuration_blob_digest != report.deployment_configuration_digest
        or sha256_digest(canonical_json_bytes(host_configuration))
        != report.deployment_configuration_digest
        or host_configuration.get("image_manifest_digest") != report.image_manifest_digest
        or host_configuration.get("environment_manifest_digest")
        != report.environment_manifest_digest
        or host_configuration.get("toolchain_manifest_digest")
        != report.toolchain_manifest_digest
        or type(host_configuration.get("adapter_implementation")) is not dict
        or host_configuration["adapter_implementation"].get("digest")
        != report.host_adapter_implementation_digest
        or host_configuration.get("runner_startup_timeout_seconds")
        != MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS
        or host_configuration.get("runner_response_grace_seconds")
        != MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS
        or host_configuration.get("runner_cleanup_grace_seconds")
        != MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS
        or host_configuration.get("runner_process_containment")
        != MACOS_LINUX_VERIFIER_VM_RUNNER_PROCESS_CONTAINMENT
        or sha256_digest(canonical_json_bytes(suite_manifest))
        != report.qualification_suite_digest
    ):
        raise MacHostedLinuxVMQualificationV2Error(
            "retained host/suite identity differs from the report"
        )
    if (
        image.environment_manifest_digest != report.environment_manifest_digest
        or image.toolchain_manifest_digest != report.toolchain_manifest_digest
        or image.vm_runner_implementation_digest != report.vm_runner_implementation_digest
        or image.vm_runner_executable_digest != report.vm_runner_executable_digest
        or image.guest_agent_implementation_digest
        != report.guest_agent_implementation_digest
        or image.executor_implementation_digest != report.executor_implementation_digest
        or image.runtime_manifest_digest != bootstrap.bootstrap_digest
        or image.command_registry_digest
        != bootstrap.command_registry.command_registry_digest
    ):
        raise MacHostedLinuxVMQualificationV2Error(
            "retained image/bootstrap identity differs from the report"
        )
    operational_structural = next(
        (
            item
            for item in bundle.structural_evidence
            if item.structural_id == "checker.operational-corpus"
        ),
        None,
    )
    if operational_structural is None:
        raise MacHostedLinuxVMQualificationV2Error(
            "retained operational corpus structural evidence is missing"
        )
    operational_bundle = _review_retained_operational_corpus_evidence(
        structural=operational_structural,
        report=report,
        profile=profile,
        blob_map=blob_map,
    )
    lifecycle_structural = next(
        (
            item
            for item in bundle.structural_evidence
            if item.structural_id == "launch.lifecycle-cleanup"
        ),
        None,
    )
    if report.lifecycle_report_digest is None:
        if lifecycle_structural is not None:
            raise MacHostedLinuxVMQualificationV2Error(
                "synthetic qualification cannot retain live lifecycle evidence"
            )
    else:
        if lifecycle_structural is None:
            raise MacHostedLinuxVMQualificationV2Error(
                "retained lifecycle structural evidence is missing"
            )
        _review_retained_lifecycle_evidence(
            structural=lifecycle_structural,
            report=report,
            probe_evidence=bundle.probe_evidence,
            blob_map=blob_map,
        )
    try:
        operational_checkers = mac_hosted_linux_vm_operational_checker_digests(
            bootstrap
        )
    except Exception as exc:
        raise MacHostedLinuxVMQualificationV2Error(
            "retained operational checker identities cannot be resolved"
        ) from exc
    if profile.checker_identity_digests != operational_checkers:
        raise MacHostedLinuxVMQualificationV2Error(
            "retained profile checker identities differ from operational commands"
        )
    policy = _policy(bootstrap)
    alias = suite_manifest.get("probe_executable_alias")
    commands = _require_probe_registry(
        bootstrap,
        alias,
        policy,
        operational_bundle.corpus,
    )
    specs = _probe_specs(policy)
    expected_suite_digest = _suite_digest(
        alias=alias,  # type: ignore[arg-type]
        policy=policy,
        specs=specs,
        commands=commands,
    )
    if expected_suite_digest != report.qualification_suite_digest:
        raise MacHostedLinuxVMQualificationV2Error(
            "qualification suite digest cannot be re-derived"
        )
    fixed_structural_observations = {
        "checker.exact-binding": _checker_exact_binding_observation(
            profile=profile,
            image=image,
            bootstrap=bootstrap,
            qualification_probe_alias=alias,  # type: ignore[arg-type]
        ),
        "launch.control-order": _launch_control_order_observation(
            host_configuration_digest=report.deployment_configuration_digest,
            image=image,
            bootstrap=bootstrap,
            policy=policy,
        ),
        "toolchain.pre-post-exact": _toolchain_pre_post_exact_observation(
            image=image,
            bootstrap=bootstrap,
            host_pre_post_checks=len(specs) + 1,
        ),
    }
    structural_by_id = {
        item.structural_id: item for item in bundle.structural_evidence
    }
    for structural_id, expected_observation in fixed_structural_observations.items():
        item = structural_by_id[structural_id]
        if item.retained_blob_digests != (item.observation_blob_digest,):
            raise MacHostedLinuxVMQualificationV2Error(
                f"{structural_id} retains unrelated structural bytes"
            )
        observation_blob = blob_map.get(item.observation_blob_digest)
        if observation_blob is None:
            raise MacHostedLinuxVMQualificationV2Error(
                f"{structural_id} observation bytes are missing"
            )
        try:
            observed = _decode_bounded_canonical_json_object(
                observation_blob.payload,
                label=f"{structural_id} structural observation",
                maximum_bytes=_MAX_QUALIFICATION_RECORD_JSON_BYTES,
                maximum_items=_MAX_QUALIFICATION_RECORD_JSON_ITEMS,
            )
        except SchemaValidationError as exc:
            raise MacHostedLinuxVMQualificationV2Error(
                f"{structural_id} observation is not bounded canonical JSON"
            ) from exc
        if observed != expected_observation:
            raise MacHostedLinuxVMQualificationV2Error(
                f"{structural_id} observation cannot be re-derived"
            )
    spec_by_id = {item.probe_id: item for item in specs}
    boot_ids: set[str] = set()
    nonces: set[str] = set()
    capability_digest: str | None = None
    qualification_memory_bytes: int | None = None
    for item in bundle.probe_evidence:
        envelope_blob = blob_map.get(item.request_envelope_blob_digest)
        response_blob = blob_map.get(item.response_blob_digest)
        if envelope_blob is None or response_blob is None:
            raise MacHostedLinuxVMQualificationV2Error("probe transcript bytes are missing")
        try:
            envelope = LinuxVerifierVMRequestEnvelope.from_bytes(envelope_blob.payload)
            response = LinuxVerifierVMGuestResponse.from_bytes(response_blob.payload)
            response.require_for(envelope)
        except Exception as exc:
            raise MacHostedLinuxVMQualificationV2Error("probe transcript is malformed or misbound") from exc
        spec = spec_by_id[item.probe_id]
        command = commands[item.probe_id]
        observed_memory_bytes = _require_qualification_memory_bytes(
            envelope.run_request.memory_bytes,
            policy=policy,
            image=image,
        )
        if (
            envelope.envelope_digest != item.request_envelope_digest
            or response.response_digest != item.response_digest
            or response.boot_evidence.boot_evidence_digest != item.boot_evidence_digest
            or sha256_digest(response.boot_evidence.boot_id.encode("ascii")) != item.boot_id_digest
            or sha256_digest(envelope.nonce.encode("ascii")) != item.nonce_digest
            or response.capability_before.digest != item.capability_snapshot_digest
            or envelope.command_spec_digest != item.command_spec_digest
            or item.probe_spec_digest != spec.digest
            or item.capabilities != spec.capabilities
            or item.command_spec_digest != command.command_spec_digest
            or envelope.run_request.stage is not VerifierVMRunStage.QUALIFICATION_PROBE
            or envelope.run_request.subject_digest != spec.digest
            or envelope.inputs != spec.inputs
            or envelope.run_request.timeout_seconds != spec.timeout_seconds
            or envelope.run_request.process_limit != 1
            or envelope.run_request.max_stdout_bytes != policy.max_stdout_bytes
            or envelope.run_request.max_stderr_bytes != policy.max_stderr_bytes
            or envelope.run_request.max_output_file_bytes
            != policy.max_output_file_bytes
            or envelope.run_request.max_aggregate_output_bytes
            != policy.max_aggregate_output_bytes
            or envelope.run_request.max_output_files != policy.max_output_entries
        ):
            raise MacHostedLinuxVMQualificationV2Error("probe evidence differs from transcript")
        if qualification_memory_bytes is None:
            qualification_memory_bytes = observed_memory_bytes
        elif qualification_memory_bytes != observed_memory_bytes:
            raise MacHostedLinuxVMQualificationV2Error(
                "qualification memory changed across retained probes"
            )
        if envelope.nonce in nonces or response.boot_evidence.boot_id in boot_ids:
            raise MacHostedLinuxVMQualificationV2Error("nonce or boot identity was replayed")
        nonces.add(envelope.nonce)
        boot_ids.add(response.boot_evidence.boot_id)
        snapshot = _validate_guest_facts(response, image)
        _require_expected_outcome(
            spec, response, policy, envelope.run_request.memory_bytes
        )
        current_capability = mac_hosted_linux_vm_capability_report_digest(
            host_configuration_digest=report.deployment_configuration_digest,
            image_manifest_digest=report.image_manifest_digest,
            bootstrap_digest=report.bootstrap_digest,
            capability=snapshot,
        )
        if capability_digest is None:
            capability_digest = current_capability
        elif capability_digest != current_capability:
            raise MacHostedLinuxVMQualificationV2Error("capability snapshots changed across probes")
    if capability_digest != report.capability_report_digest:
        raise MacHostedLinuxVMQualificationV2Error("capability report digest differs from transcripts")
    for item in bundle.structural_evidence:
        if item.capabilities != tuple(sorted(_STRUCTURAL_CAPABILITIES[item.structural_id])):
            raise MacHostedLinuxVMQualificationV2Error(
                "structural capability mapping differs from the fixed suite"
            )
    return report


def require_harness_issued_mac_hosted_linux_vm_qualification_bundle_v2(
    bundle: object,
) -> MacHostedLinuxVMQualificationReportV2:
    report = review_mac_hosted_linux_vm_qualification_bundle_v2(bundle)
    if bundle not in _ISSUED_BUNDLES:
        raise MacHostedLinuxVMQualificationV2Error(
            "bundle was not identity-sealed by this qualification harness"
        )
    return report


def _require_exact_live_host_adapter(
    adapter: MacOSLinuxVerifierVMHostAdapter,
) -> None:
    """Reject patched/substituted adapters before setting live-image fields."""

    if (
        type(adapter) is not MacOSLinuxVerifierVMHostAdapter
        or MacOSLinuxVerifierVMHostAdapter.run_envelope
        is not _EXACT_HOST_ADAPTER_RUN_ENVELOPE
        or MacOSLinuxVerifierVMHostAdapter._run_payload
        is not _EXACT_HOST_ADAPTER_RUN_PAYLOAD
        or "run_envelope" in vars(adapter)
        or "_run_payload" in vars(adapter)
    ):
        raise MacHostedLinuxVMQualificationV2Error(
            "live lifecycle qualification requires the exact unpatched host adapter"
        )


def run_mac_hosted_linux_vm_qualification_v2(
    *,
    profile: VerifierProfileV2,
    host_adapter: MacOSLinuxVerifierVMHostAdapter,
    guest_bootstrap: LinuxVerifierVMGuestBootstrap,
    operational_qualification_bundle: OperationalQualificationBundleV2,
    qualification_probe_alias: str,
    memory_bytes: int,
    require_live_lifecycle: bool = False,
    portable_lifecycle_regression_evidence_payloads: tuple[bytes, ...] = (),
) -> MacHostedLinuxVMQualificationBundleV2:
    """Run the fixed corpus and return authority-inert retained evidence.

    Portable/synthetic callers leave ``require_live_lifecycle`` false and can
    validate every transcript without claiming a production-image lifecycle
    run.  The deployment export path sets it true and may only use the exact,
    unpatched host adapter.
    """

    if type(require_live_lifecycle) is not bool:
        raise MacHostedLinuxVMQualificationV2Error(
            "live lifecycle selection must be an exact boolean"
        )
    try:
        live_operational_bundle = (
            require_harness_issued_operational_qualification_bundle_v2(
                operational_qualification_bundle
            )
        )
    except Exception as exc:
        raise MacHostedLinuxVMQualificationV2Error(
            "Mac qualification requires a live operational VM corpus run"
        ) from exc
    if (
        live_operational_bundle.report.execution_transport
        is not OperationalExecutionTransportV2.MAC_HOSTED_LINUX_VM
    ):
        raise MacHostedLinuxVMQualificationV2Error(
            "Mac qualification rejects non-VM operational evidence"
        )
    if type(portable_lifecycle_regression_evidence_payloads) is not tuple or any(
        type(item) is not bytes or not item
        for item in portable_lifecycle_regression_evidence_payloads
    ):
        raise MacHostedLinuxVMQualificationV2Error(
            "portable lifecycle regression evidence must be exact nonempty bytes"
        )
    if require_live_lifecycle:
        _require_exact_live_host_adapter(host_adapter)
    run_envelope = host_adapter.run_envelope

    try:
        image, host_configuration = _require_topology(host_adapter, guest_bootstrap)
    except Exception as exc:
        raise MacHostedLinuxVMQualificationV2Error(
            "Mac/VM topology is unavailable or drifted"
        ) from exc
    selected_profile = _require_profile(profile, host_adapter, image, guest_bootstrap)
    policy = _policy(guest_bootstrap)
    memory_bytes = _require_qualification_memory_bytes(
        memory_bytes,
        policy=policy,
        image=image,
    )
    if policy.max_output_file_bytes > image.scratch_disk_bytes:
        raise MacHostedLinuxVMQualificationV2Error(
            "VM scratch cannot exercise the exact output-file limit"
        )
    commands = _require_probe_registry(
        guest_bootstrap,
        qualification_probe_alias,
        policy,
        live_operational_bundle.corpus,
    )
    specs = _probe_specs(policy)
    suite_digest = _suite_digest(
        alias=qualification_probe_alias,
        policy=policy,
        specs=specs,
        commands=commands,
    )
    blobs: dict[str, QualificationEvidenceBlobV2] = {}
    identity_blob_digests = tuple(
        sorted(
            {
                _capture_blob(host_configuration, blobs),
                _capture_blob(_canonical_model_bytes(selected_profile), blobs),
                _capture_blob(image.to_bytes(), blobs),
                _capture_blob(guest_bootstrap.to_bytes(), blobs),
                _capture_blob(
                    canonical_json_bytes(guest_bootstrap.environment_manifest.to_dict()),
                    blobs,
                ),
                _capture_blob(
                    canonical_json_bytes(
                        _suite_identity_object(
                            alias=qualification_probe_alias,
                            policy=policy,
                            specs=specs,
                            commands=commands,
                        )
                    ),
                    blobs,
                ),
            }
        )
    )
    common = _common_evidence_fields(
        profile=selected_profile,
        adapter=host_adapter,
        image=image,
        bootstrap=guest_bootstrap,
        suite_digest=suite_digest,
    )
    used_nonces: set[str] = set()
    used_boot_ids: set[str] = set()
    direct: list[MacHostedLinuxVMQualificationProbeEvidenceV2] = []
    lifecycle_case_payloads: dict[str, tuple[bytes, ...]] = {}
    capability_digest: str | None = None
    capability_snapshot: LinuxVerifierVMCapabilitySnapshot | None = None
    for spec in specs:
        nonce = secrets.token_hex(32)
        if (
            type(nonce) is not str
            or _NONCE.fullmatch(nonce) is None
            or nonce == "0" * 64
            or nonce in used_nonces
        ):
            raise MacHostedLinuxVMQualificationV2Error("secure probe nonce was reused or invalid")
        used_nonces.add(nonce)
        command = commands[spec.probe_id]
        request = LinuxVerifierVMRunRequest.bind(
            image,
            nonce=nonce,
            subject_digest=spec.digest,
            stage=VerifierVMRunStage.QUALIFICATION_PROBE,
            command_spec_digest=command.command_spec_digest,
            input_tree_digest=linux_verifier_vm_input_tree_digest(spec.inputs),
            input_blob_digests=linux_verifier_vm_input_blob_digests(spec.inputs),
            timeout_seconds=spec.timeout_seconds,
            memory_bytes=memory_bytes,
            process_limit=1,
            max_stdout_bytes=policy.max_stdout_bytes,
            max_stderr_bytes=policy.max_stderr_bytes,
            max_output_file_bytes=policy.max_output_file_bytes,
            max_aggregate_output_bytes=policy.max_aggregate_output_bytes,
            max_output_files=policy.max_output_entries,
        )
        envelope = LinuxVerifierVMRequestEnvelope.bind(image, request, spec.inputs)
        envelope_bytes = envelope.to_bytes()
        try:
            response_bytes = run_envelope(envelope)
            response = LinuxVerifierVMGuestResponse.from_bytes(response_bytes)
            response.require_for(envelope)
        except Exception as exc:
            raise MacHostedLinuxVMQualificationV2Error(
                f"probe {spec.probe_id} returned a fabricated, malformed, or misbound response"
            ) from exc
        snapshot = _validate_guest_facts(response, image)
        if response.boot_evidence.boot_id in used_boot_ids:
            raise MacHostedLinuxVMQualificationV2Error(
                "guest boot identity was reused instead of freshly booted"
            )
        used_boot_ids.add(response.boot_evidence.boot_id)
        if capability_snapshot is None:
            capability_snapshot = snapshot
            capability_digest = mac_hosted_linux_vm_capability_report_digest(
                host_configuration_digest=host_adapter.configuration_digest,
                image_manifest_digest=image.manifest_digest,
                bootstrap_digest=guest_bootstrap.bootstrap_digest,
                capability=snapshot,
            )
        elif snapshot != capability_snapshot:
            raise MacHostedLinuxVMQualificationV2Error(
                "guest capability snapshot changed across qualification probes"
            )
        _require_expected_outcome(spec, response, policy, memory_bytes)
        # Re-observe all host artifacts after consuming untrusted guest bytes.
        try:
            image_after, host_after = _require_topology(host_adapter, guest_bootstrap)
        except Exception as exc:
            raise MacHostedLinuxVMQualificationV2Error(
                "Mac/VM deployment drifted across a qualification probe"
            ) from exc
        if image_after is not image or host_after != host_configuration:
            raise MacHostedLinuxVMQualificationV2Error(
                "Mac/VM deployment identity changed across qualification"
            )
        envelope_blob = _capture_blob(envelope_bytes, blobs)
        response_blob = _capture_blob(response_bytes, blobs)
        lifecycle_case_id = _LIFECYCLE_PROBE_CASE_IDS.get(spec.probe_id)
        if require_live_lifecycle and lifecycle_case_id is not None:
            lifecycle_case_payloads[lifecycle_case_id] = (
                envelope_bytes,
                response_bytes,
            )
        direct.append(
            MacHostedLinuxVMQualificationProbeEvidenceV2(
                probe_id=spec.probe_id,
                probe_spec_digest=spec.digest,
                command_spec_digest=command.command_spec_digest,
                request_envelope_digest=envelope.envelope_digest,
                request_envelope_blob_digest=envelope_blob,
                response_digest=response.response_digest,
                response_blob_digest=response_blob,
                boot_evidence_digest=response.boot_evidence.boot_evidence_digest,
                boot_id_digest=sha256_digest(response.boot_evidence.boot_id.encode("ascii")),
                nonce_digest=sha256_digest(nonce.encode("ascii")),
                capability_snapshot_digest=snapshot.digest,
                capabilities=spec.capabilities,
                retained_blob_digests=tuple(sorted({envelope_blob, response_blob})),
                passed=True,
                **common,  # type: ignore[arg-type]
            ).with_digest()
        )
    if capability_digest is None or capability_snapshot is None:
        raise MacHostedLinuxVMQualificationV2Error("qualification corpus produced no capability evidence")
    lifecycle_report: MacHostedLinuxVMLifecycleReportV2 | None = None
    lifecycle_observation: dict[str, object] | None = None
    lifecycle_retained: tuple[str, ...] = ()
    if require_live_lifecycle:
        if tuple(sorted(lifecycle_case_payloads)) != BASELINE_MAC_VM_LIFECYCLE_CASES:
            raise MacHostedLinuxVMQualificationV2Error(
                "live qualification did not execute the exact natural lifecycle baseline"
            )
        lifecycle_bundle = (
            _assemble_observed_mac_hosted_linux_vm_lifecycle_evidence_v2(
                profile_digest=selected_profile.profile_digest,
                deployment_configuration_digest=host_adapter.configuration_digest,
                image_manifest_digest=image.manifest_digest,
                bootstrap_digest=guest_bootstrap.bootstrap_digest,
                host_adapter_implementation_digest=(
                    host_adapter.adapter_implementation_digest
                ),
                vm_runner_implementation_digest=(
                    image.vm_runner_implementation_digest
                ),
                vm_runner_executable_digest=image.vm_runner_executable_digest,
                case_evidence_payloads=lifecycle_case_payloads,
                portable_regression_evidence_payloads=(
                    portable_lifecycle_regression_evidence_payloads
                ),
            )
        )
        lifecycle_report, lifecycle_observation, lifecycle_retained = (
            _retain_lifecycle_evidence(
                lifecycle_bundle=lifecycle_bundle,
                profile=selected_profile,
                adapter=host_adapter,
                image=image,
                bootstrap=guest_bootstrap,
                blobs=blobs,
            )
        )
    operational_report, operational_observation, operational_retained = (
        _retain_operational_corpus_evidence(
            operational_bundle=live_operational_bundle,
            profile=selected_profile,
            adapter=host_adapter,
            image=image,
            capability_report_digest=capability_digest,
            blobs=blobs,
        )
    )
    observations = {
        "checker.operational-corpus": operational_observation,
        "checker.exact-binding": _checker_exact_binding_observation(
            profile=selected_profile,
            image=image,
            bootstrap=guest_bootstrap,
            qualification_probe_alias=qualification_probe_alias,
        ),
        "launch.control-order": _launch_control_order_observation(
            host_configuration_digest=host_adapter.configuration_digest,
            image=image,
            bootstrap=guest_bootstrap,
            policy=policy,
        ),
        "toolchain.pre-post-exact": _toolchain_pre_post_exact_observation(
            image=image,
            bootstrap=guest_bootstrap,
            host_pre_post_checks=len(specs) + 1,
        ),
    }
    if lifecycle_observation is not None:
        observations["launch.lifecycle-cleanup"] = lifecycle_observation
    structural_ids = tuple(
        structural_id
        for structural_id in _STRUCTURAL_CAPABILITIES
        if structural_id != "launch.lifecycle-cleanup"
        or lifecycle_observation is not None
    )
    structural = tuple(
        _structural_evidence(
            structural_id=structural_id,
            observation=observations[structural_id],
            common=common,
            blobs=blobs,
            additional_retained_blob_digests=(
                operational_retained
                if structural_id == "checker.operational-corpus"
                else lifecycle_retained
                if structural_id == "launch.lifecycle-cleanup"
                else ()
            ),
        )
        for structural_id in structural_ids
    )
    direct_tuple = tuple(direct)
    index = _capability_index(direct_tuple, structural)
    evidence_digests = tuple(
        sorted(item.evidence_digest for item in (*direct_tuple, *structural))
    )
    try:
        host_configuration_object = _decode_bounded_canonical_json_object(
            host_configuration,
            label="live host configuration",
            maximum_bytes=_MAX_QUALIFICATION_RECORD_JSON_BYTES,
            maximum_items=_MAX_QUALIFICATION_RECORD_JSON_ITEMS,
            allow_unsigned_integers=True,
        )
    except SchemaValidationError as exc:
        raise MacHostedLinuxVMQualificationV2Error(
            "live host configuration is not bounded canonical JSON"
        ) from exc
    report = MacHostedLinuxVMQualificationReportV2(
        profile_digest=selected_profile.profile_digest,
        assurance_tier=VerifierAssuranceTier.BASELINE,
        operating_system=VerifierOperatingSystem.DARWIN,
        architecture=image.host_architecture,
        isolation_backend=MAC_HOSTED_LINUX_VERIFIER_ISOLATION_BACKEND,
        deployment_configuration_digest=host_adapter.configuration_digest,
        environment_manifest_digest=image.environment_manifest_digest,
        toolchain_manifest_digest=image.toolchain_manifest_digest,
        image_manifest_digest=image.manifest_digest,
        bootstrap_digest=guest_bootstrap.bootstrap_digest,
        host_adapter_implementation_digest=host_adapter.adapter_implementation_digest,
        vm_runner_implementation_digest=image.vm_runner_implementation_digest,
        vm_runner_executable_digest=image.vm_runner_executable_digest,
        guest_agent_implementation_digest=image.guest_agent_implementation_digest,
        executor_implementation_digest=image.executor_implementation_digest,
        capability_report_digest=capability_digest,
        operational_corpus_digest=live_operational_bundle.corpus.corpus_digest,
        operational_qualification_report_digest=operational_report.report_digest,
        operational_qualification_archive_digest=operational_retained[0],
        operational_validator_checker_identity_digests=(
            operational_report.operational_validator_checker_identity_digests
        ),
        reproduction_only_checker_identity_digests=(
            operational_report.reproduction_only_checker_identity_digests
        ),
        qualification_suite_digest=suite_digest,
        lifecycle_report_digest=(
            lifecycle_report.report_digest if lifecycle_report is not None else None
        ),
        evidence_digests=evidence_digests,
        identity_blob_digests=identity_blob_digests,
        verified_capabilities=BASELINE_VERIFIER_CAPABILITIES,
        capability_evidence=index,
    ).with_digest()
    # Ensure the retained host bytes name the same adapter digest before seal.
    if host_configuration_object["adapter_implementation"]["digest"] != report.host_adapter_implementation_digest:
        raise MacHostedLinuxVMQualificationV2Error("host adapter identity differs from retained configuration")
    required = set(identity_blob_digests)
    for item in (*direct_tuple, *structural):
        required.update(item.retained_blob_digests)
    bundle = MacHostedLinuxVMQualificationBundleV2(
        report=report,
        probe_evidence=direct_tuple,
        structural_evidence=structural,
        blobs=tuple(blobs[digest] for digest in sorted(required)),
    )
    review_mac_hosted_linux_vm_qualification_bundle_v2(bundle)
    _ISSUED_BUNDLES.add(bundle)
    return bundle


__all__ = [
    "MAC_VM_QUALIFICATION_COMMAND_MARKER",
    "MAC_VM_QUALIFICATION_PROBE_DRIVER_PATH",
    "MAC_VM_QUALIFICATION_PROBE_EVIDENCE_V2_RECORD_TYPE",
    "MAC_VM_QUALIFICATION_REPORT_V2_RECORD_TYPE",
    "MAC_VM_QUALIFICATION_STRUCTURAL_EVIDENCE_V2_RECORD_TYPE",
    "MacHostedLinuxVMQualificationBundleV2",
    "MacHostedLinuxVMQualificationProbeEvidenceV2",
    "MacHostedLinuxVMQualificationReportV2",
    "MacHostedLinuxVMQualificationStructuralEvidenceV2",
    "MacHostedLinuxVMQualificationV2Error",
    "mac_hosted_linux_vm_qualification_command_specs_v2",
    "mac_hosted_linux_vm_qualification_probe_driver_bytes_v2",
    "require_harness_issued_mac_hosted_linux_vm_qualification_bundle_v2",
    "review_mac_hosted_linux_vm_qualification_bundle_v2",
    "run_mac_hosted_linux_vm_qualification_v2",
    "verification_vm_qualification_v2_implementation_digest",
]
