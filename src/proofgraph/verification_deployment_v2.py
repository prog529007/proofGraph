"""Authority-inert operator composition for baseline V2 verifier candidates.

This module closes the gap between the low-level executor/VM primitives and a
deployable qualification workflow.  It deterministically constructs an exact
``VerifierProfileV2`` from a live deployment, retains the semantic policy and
registry used to construct that profile, and can run and durably export the
existing qualification corpus.

Nothing here creates a deployment review, approval, enabled authority-state
entry, active verifier, closure, or claim status.  A successful run
produces only the already authority-inert qualification evidence archive.  An
independent reviewer must still issue a deployment review, and an authority
owner must separately issue and enable an approval before resolution.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, ClassVar, Final

from .canonical import (
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from ._verification_filesystem_safety_v2 import (
    require_no_extended_darwin_acl_v2,
)
from ._verification_mode_gated_publication_v2 import (
    ModeGatedPublicationV2Error,
    publish_mode_gated_file_v2,
)
from .errors import IntegrityError
from .executor_v2 import (
    ExecutableBindingV2,
    ExecutorCriticalFileV2,
    LocalExecutorV2,
    LocalExecutorV2Arm64,
    LocalExecutorV2Policy,
)
from .models import (
    AcceptancePolicy,
    StrictModel,
    ValidatorRegistry,
)
from .verification_reproducer_binding_v2 import (
    ReproducerExecutableBindingV2,
    require_reproducer_executable_bindings_v2,
)
from .reproduction_v3 import reproduction_v3_issuer_implementation_digest
from .verification_authority import (
    BASELINE_VERIFIER_CAPABILITIES,
    VerifierAssuranceTier,
    VerifierOperatingSystem,
    VerifierProfileV2,
)
from .verification_environment_v2 import (
    VerificationEnvironmentManifestV2,
    VerificationEnvironmentV2Error,
    capture_verification_environment_v2,
    require_current_verification_environment_v2,
)
from .verification_execution_v2 import (
    verification_execution_v2_implementation_digest,
)
from .verification_operational_qualification_v2 import (
    OperationalQualificationCorpusBundleV2,
    review_operational_qualification_corpus_v2,
    run_mac_hosted_linux_vm_operational_qualification_v2,
    run_operational_qualification_v2,
)
from .verification_qualification_archive_v2 import (
    QualificationBundleArchiveV2,
    export_qualification_bundle_archive_v2,
    write_qualification_bundle_archive_v2,
)
from .verification_qualification_v2 import run_verification_qualification_v2
from .verification_runtime_v2 import (
    LOCAL_LINUX_V2_ISOLATION_POLICY_PROFILE,
    LOCAL_LINUX_V2_NETWORK_POLICY_PROFILE,
    local_executor_v2_interface_digest,
    local_linux_v2_isolation_policy_digest,
    local_linux_v2_network_policy_digest,
    local_linux_v2_required_profile_component_digests,
    local_linux_v2_resource_policy_digest,
    verification_runtime_v2_implementation_digest,
)
from .verification_vm_qualification_v2 import (
    mac_hosted_linux_vm_qualification_command_specs_v2,
    run_mac_hosted_linux_vm_qualification_v2,
)
from .verification_vm_runtime_v2 import (
    MAC_HOSTED_LINUX_VERIFIER_ISOLATION_BACKEND,
    MacHostedLinuxVerifierRuntimeV2,
    mac_hosted_linux_verifier_runtime_v2_implementation_digest,
    mac_hosted_linux_vm_isolation_policy_digest,
    mac_hosted_linux_vm_network_policy_digest,
    mac_hosted_linux_vm_operational_checker_digests,
    mac_hosted_linux_vm_resource_policy_digest,
)
from .verifier_vm import (
    MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES,
    MAX_VM_PROTOCOL_RESPONSE_BYTES,
    LinuxVerifierVMImageManifest,
    VerifierVMRunStage,
)
from .verifier_vm_image_build_v2 import LinuxVerifierVMBuildReviewBundleV2
from .verifier_vm_protocol import (
    LinuxVerifierVMCommandSpec,
    LinuxVerifierVMGuestBootstrap,
)
from .verifier_vm_runner import (
    MACOS_LINUX_VERIFIER_VM_ARTIFACT_CUSTODY_POLICY,
    MACOS_LINUX_VERIFIER_VM_FILESYSTEM_IDENTITY_SOURCE,
    MACOS_LINUX_VERIFIER_VM_HOST_CONTAINMENT_PROFILE,
    MACOS_LINUX_VERIFIER_VM_HOST_CONFIGURATION_PROFILE,
    MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS,
    MACOS_LINUX_VERIFIER_VM_RUNNER_PROCESS_CONTAINMENT,
    MACOS_LINUX_VERIFIER_VM_RUNNER_PROFILE,
    MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS,
    MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS,
    MACOS_LINUX_VERIFIER_VM_SAME_UID_PROCESS_POLICY,
    MACOS_LINUX_VERIFIER_VM_TEMPORARY_PARENT_POLICY,
    MacOSLinuxVerifierVMHostAdapter,
)


NATIVE_LINUX_VERIFIER_CANDIDATE_V2_RECORD_TYPE: Final = (
    "proofgraph.native-linux-verifier-candidate/2"
)
NATIVE_LINUX_EXECUTOR_DEPLOYMENT_CONFIGURATION_V2_RECORD_TYPE: Final = (
    "proofgraph.native-linux-executor-deployment-configuration/2"
)
MAC_HOSTED_LINUX_VM_VERIFIER_CANDIDATE_V2_RECORD_TYPE: Final = (
    "proofgraph.mac-hosted-linux-vm-verifier-candidate/2"
)
VERIFIER_CANDIDATE_V2_AUTHORITY_EFFECT: Final = "none"
MAX_VERIFIER_CANDIDATE_V2_BYTES: Final = 64 * 1024 * 1024

_ALIAS_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z")
_PROFILE_ID_RE = re.compile(r"\A[a-z0-9][a-z0-9._+-]{0,127}(?:/[1-9][0-9]*)?\Z")
_READ_CHUNK_BYTES: Final = 1024 * 1024
_MAX_JSON_DEPTH: Final = 128
_MAX_JSON_ITEMS: Final = 250_000


class VerificationDeploymentV2Error(IntegrityError):
    """A baseline candidate cannot be composed, persisted, or qualified."""


def _schema_error(field: str, message: str) -> SchemaValidationError:
    return SchemaValidationError(f"{field} {message}")


def _require_digest(value: object, *, field: str, draft: bool = False) -> None:
    if draft and value == "":
        return
    try:
        validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise _schema_error(field, "must be a canonical SHA-256 digest") from exc


def _require_digest_tuple(
    value: object,
    *,
    field: str,
    nonempty: bool = True,
) -> tuple[str, ...]:
    if type(value) is not tuple or (nonempty and not value):
        requirement = "nonempty " if nonempty else ""
        raise _schema_error(field, f"must be a {requirement}immutable digest array")
    if value != tuple(sorted(set(value))):
        raise _schema_error(field, "must be sorted and contain no duplicates")
    for item in value:
        _require_digest(item, field=field)
    return value


def _require_alias(value: object, *, field: str) -> str:
    if type(value) is not str or _ALIAS_RE.fullmatch(value) is None:
        raise _schema_error(field, "must be one canonical executable alias")
    return value


def _require_aliases(value: object, *, field: str) -> tuple[str, ...]:
    if type(value) is not tuple or not value:
        raise _schema_error(field, "must be a nonempty immutable alias array")
    if value != tuple(sorted(set(value))):
        raise _schema_error(field, "must be sorted and contain no duplicates")
    for item in value:
        _require_alias(item, field=field)
    return value


def _require_exact_record(value: object, expected: type[StrictModel], label: str):
    if type(value) is not expected:
        raise VerificationDeploymentV2Error(
            f"{label} must be an exact {expected.__name__}"
        )
    try:
        value.require_valid_digest()  # type: ignore[union-attr]
    except (AttributeError, TypeError, ValueError) as exc:
        raise VerificationDeploymentV2Error(
            f"{label} has an invalid content identity"
        ) from exc
    return value


def _require_policy_registry(
    policy: object,
    registry: object,
) -> tuple[AcceptancePolicy, ValidatorRegistry]:
    selected_policy = _require_exact_record(policy, AcceptancePolicy, "acceptance policy")
    selected_registry = _require_exact_record(
        registry, ValidatorRegistry, "validator registry"
    )
    if selected_policy.validator_registry_digest != selected_registry.digest:
        raise VerificationDeploymentV2Error(
            "acceptance policy does not bind the supplied validator registry"
        )
    return selected_policy, selected_registry


def _require_operational_corpus_for_candidate(
    *,
    corpus_bundle: object,
    registry: ValidatorRegistry,
    policy: AcceptancePolicy,
    checker_identity_digests: tuple[str, ...],
):
    try:
        corpus = review_operational_qualification_corpus_v2(corpus_bundle)
    except Exception as exc:
        raise VerificationDeploymentV2Error(
            "candidate requires one complete exact operational corpus"
        ) from exc
    if (
        type(corpus_bundle) is not OperationalQualificationCorpusBundleV2
        or corpus.validator_registry != registry
        or corpus.acceptance_policy != policy
    ):
        raise VerificationDeploymentV2Error(
            "operational corpus differs from the candidate registry or policy"
        )
    operational = tuple(
        sorted({item.executable_digest for item in corpus.command_specs})
    )
    reproduction_only = tuple(
        sorted(set(corpus.reproduction_only_checker_bindings.values()))
    )
    if (
        set(operational).intersection(reproduction_only)
        or tuple(sorted({*operational, *reproduction_only}))
        != checker_identity_digests
    ):
        raise VerificationDeploymentV2Error(
            "operational/reproduction-only checker partition differs from the candidate"
        )
    return corpus, operational, reproduction_only


def _operational_command(spec: object) -> tuple[str, ...]:
    """Expand one validator command against its image-relative input layout."""

    return tuple(
        spec.input_layout[item[1:-1]]  # type: ignore[union-attr]
        if item.startswith("{") and item.endswith("}")
        else item
        for item in spec.argv_template  # type: ignore[union-attr]
    )


def _require_mac_operational_registry(
    *,
    corpus: object,
    guest_bootstrap: LinuxVerifierVMGuestBootstrap,
) -> None:
    """Require exact domain-contract links in the image-owned VM registry."""

    commands = guest_bootstrap.command_registry.commands
    linked = {
        item.validator_command_spec_digest: item
        for item in commands
        if item.validator_command_spec_digest is not None
    }
    if len(linked) != sum(
        item.validator_command_spec_digest is not None for item in commands
    ):
        raise VerificationDeploymentV2Error(
            "guest registry links more than one command to a validator contract"
        )
    expected_digests = {item.digest for item in corpus.command_specs}
    if set(linked) != expected_digests:
        raise VerificationDeploymentV2Error(
            "guest registry does not link every exact operational validator contract"
        )
    bindings = {item.alias: item.digest for item in guest_bootstrap.executable_bindings}
    if bindings.get(corpus.timeout_control_executable_alias) != (
        corpus.timeout_control_executable_digest
    ):
        raise VerificationDeploymentV2Error(
            "guest timeout-control alias differs from the operational corpus"
        )
    for spec in corpus.command_specs:
        command = linked[spec.digest]
        if (
            command.stage
            not in {VerifierVMRunStage.VALIDATION, VerifierVMRunStage.AUDIT}
            or command.command != _operational_command(spec)
            or dict(command.declared_environment) != dict(spec.environment)
            or bindings.get(spec.executable_alias) != spec.executable_digest
        ):
            raise VerificationDeploymentV2Error(
                "guest operational command differs from its validator contract"
            )


def _mac_operational_timeout_command(
    corpus: object,
) -> object:
    command = tuple(
        "timeout_control.py" if item == "{timeout_driver}" else item
        for item in corpus.timeout_control_argv_template
    )
    return LinuxVerifierVMCommandSpec(
        stage=VerifierVMRunStage.QUALIFICATION_PROBE,
        command=command,
        declared_environment={},
    ).with_digest()


def _registry_component_digests(registry: ValidatorRegistry) -> set[str]:
    return {
        *(entry.implementation_digest for entry in registry.validator_entries),
        *(entry.implementation_digest for entry in registry.reproducer_entries),
    }


def _framework_issuer_digests(registry: ValidatorRegistry) -> set[str]:
    result: set[str] = set()
    if registry.validator_entries:
        result.add(verification_execution_v2_implementation_digest())
    if registry.reproducer_entries:
        result.add(reproduction_v3_issuer_implementation_digest())
    return result


def _component_partition(
    *,
    runtime_components: set[str],
    checker_digests: tuple[str, ...],
    registry: ValidatorRegistry,
    additional_component_digests: object,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    if type(additional_component_digests) is not tuple:
        raise VerificationDeploymentV2Error(
            "additional_component_digests must be an exact immutable tuple"
        )
    supplied = _require_digest_tuple(
        additional_component_digests,
        field="additional_component_digests",
        nonempty=False,
    )
    core = {*runtime_components, *_framework_issuer_digests(registry)}
    domain = {
        *checker_digests,
        *_registry_component_digests(registry),
        *supplied,
    }.difference(core)
    return tuple(sorted(core)), tuple(sorted(domain))


def _require_inert_fields(value: object, *, label: str) -> None:
    expected = {
        "authority_effect": VERIFIER_CANDIDATE_V2_AUTHORITY_EFFECT,
        "qualification_created": False,
        "approval_created": False,
        "activation_created": False,
        "trust_allowlist_modified": False,
    }
    for field, wanted in expected.items():
        if getattr(value, field, None) != wanted:
            raise _schema_error(label, f"must keep {field} exactly {wanted!r}")


def _require_common_candidate(
    *,
    candidate: object,
    profile: VerifierProfileV2,
    registry: ValidatorRegistry,
    policy: AcceptancePolicy,
    core_component_digests: tuple[str, ...],
    domain_component_digests: tuple[str, ...],
) -> None:
    _require_inert_fields(candidate, label=type(candidate).__name__)
    profile.require_valid_digest()
    registry.require_valid_digest()
    policy.require_valid_digest()
    _require_digest_tuple(
        core_component_digests,
        field=f"{type(candidate).__name__}.core_component_digests",
    )
    _require_digest_tuple(
        domain_component_digests,
        field=f"{type(candidate).__name__}.domain_component_digests",
        nonempty=False,
    )
    if set(core_component_digests).intersection(domain_component_digests):
        raise _schema_error(
            type(candidate).__name__, "component partitions must be disjoint"
        )
    if profile.critical_component_digests != tuple(
        sorted({*core_component_digests, *domain_component_digests})
    ):
        raise _schema_error(
            f"{type(candidate).__name__}.profile",
            "critical components differ from the exact candidate partition",
        )
    if not {
        profile.executor_implementation_digest,
        profile.runner_implementation_digest,
    }.issubset(core_component_digests):
        raise _schema_error(
            f"{type(candidate).__name__}.core_component_digests",
            "omits the named executor or coordinator runtime implementation",
        )
    if not set(profile.checker_identity_digests).issubset(
        domain_component_digests
    ):
        raise _schema_error(
            f"{type(candidate).__name__}.domain_component_digests",
            "omits an operational checker identity",
        )
    if (
        profile.assurance_tier is not VerifierAssuranceTier.BASELINE
        or profile.required_capabilities != BASELINE_VERIFIER_CAPABILITIES
    ):
        raise _schema_error(
            f"{type(candidate).__name__}.profile",
            "must select the exact complete baseline capability contract",
        )
    if policy.validator_registry_digest != registry.digest:
        raise _schema_error(
            f"{type(candidate).__name__}.acceptance_policy",
            "does not bind the retained validator registry",
        )
    if (
        profile.validator_registry_digest != registry.digest
        or profile.verification_policy_digest != policy.digest
    ):
        raise _schema_error(
            f"{type(candidate).__name__}.profile",
            "does not bind the retained registry and acceptance policy",
        )
    required_domain = _registry_component_digests(registry)
    if not required_domain.issubset(profile.critical_component_digests):
        raise _schema_error(
            f"{type(candidate).__name__}.profile",
            "omits an implementation selected by the validator registry",
        )


def _configuration_sequence(
    value: object,
    *,
    field: str,
) -> tuple[Mapping[str, Any], ...]:
    if type(value) is not tuple or any(not isinstance(item, Mapping) for item in value):
        raise _schema_error(field, "must be an immutable array of identity objects")
    return value


def _configuration_path_identity(
    value: object,
    *,
    field: str,
    regular_file: bool,
) -> str:
    if not isinstance(value, Mapping):
        raise _schema_error(field, "must be one exact path identity object")
    required = (
        {
            "path",
            "digest",
            "device",
            "inode",
            "mode",
            "size",
            "uid",
            "gid",
            "nlink",
            "mtime_ns",
            "ctime_ns",
        }
        if regular_file
        else {"path", "device", "inode", "mode", "uid", "gid"}
    )
    if set(value) != required:
        raise _schema_error(field, "has an inexact identity field set")
    path = value.get("path")
    if (
        type(path) is not str
        or not path.startswith("/")
        or path == "/"
        or "\x00" in path
        or Path(path).as_posix() != path
        or any(part in {"", ".", ".."} for part in Path(path).parts[1:])
    ):
        raise _schema_error(field, "contains a noncanonical absolute path")
    numeric = ["device", "inode", "mode", "uid", "gid"]
    if regular_file:
        numeric.extend(("size", "nlink", "mtime_ns", "ctime_ns"))
    for name in numeric:
        observed = value.get(name)
        if type(observed) is not int or observed < 0:
            raise _schema_error(field, f"contains an invalid {name}")
    if value.get("inode") == 0:
        raise _schema_error(field, "contains a zero inode")
    if regular_file:
        _require_digest(value.get("digest"), field=f"{field}.digest")
        if value.get("nlink") == 0:
            raise _schema_error(field, "contains a zero link count")
        if not stat.S_ISREG(value["mode"]):
            raise _schema_error(field, "does not describe a regular file")
    elif not stat.S_ISDIR(value["mode"]):
        raise _schema_error(field, "does not describe a directory")
    return path


def _native_profile_bindings(
    executor_type: type[LocalExecutorV2] | type[LocalExecutorV2Arm64],
    policy: LocalExecutorV2Policy,
) -> dict[str, str]:
    """Derive persisted native policy identities without reopening live paths."""

    implementation = executor_type.implementation_digest()
    isolation = sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": LOCAL_LINUX_V2_ISOLATION_POLICY_PROFILE,
                "architecture": executor_type.native_machine,
                "executor_interface_digest": local_executor_v2_interface_digest(),
                "executor_implementation_digest": implementation,
                "isolation_backend": executor_type.isolation_backend,
                "memory_semantics": executor_type.memory_semantics,
                "landlock_minimum_abi": 6,
                "descriptor_bound_initial_exec": True,
                "no_new_privileges_before_exec": True,
                "request_process_limit": 1,
            }
        )
    )
    network = sha256_digest(
        canonical_json_bytes(
            {
                "schema_version": SCHEMA_VERSION,
                "profile": LOCAL_LINUX_V2_NETWORK_POLICY_PROFILE,
                "architecture": executor_type.native_machine,
                "executor_implementation_digest": implementation,
                "request_network_policy": "disabled",
                "landlock_tcp_bind_connect": "denied",
                "seccomp_network_and_local_socket_ipc": "denied",
            }
        )
    )
    return {
        "isolation_policy_digest": isolation,
        "resource_policy_digest": policy.digest,
        "network_policy_digest": network,
    }


def _require_exact_mapping(
    value: object,
    *,
    field: str,
    fields: set[str],
) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise _schema_error(field, "has an inexact field set")
    return value


def _require_host_file_identity(
    value: object,
    *,
    field: str,
    trusted_uid: int,
    expected_digest: str | None = None,
) -> Mapping[str, Any]:
    identity = _require_exact_mapping(
        value,
        field=field,
        fields={
            "path",
            "digest",
            "device",
            "inode",
            "mode",
            "owner",
            "group",
            "link_count",
            "size",
            "mtime_ns",
            "ctime_ns",
            "filesystem_id",
            "parent_chain",
        },
    )
    path = identity.get("path")
    if (
        type(path) is not str
        or not path.startswith("/")
        or path == "/"
        or "\x00" in path
        or Path(path).as_posix() != path
        or any(part in {"", ".", ".."} for part in Path(path).parts[1:])
    ):
        raise _schema_error(field, "contains a noncanonical absolute path")
    _require_digest(identity.get("digest"), field=f"{field}.digest")
    for name in (
        "device",
        "inode",
        "mode",
        "owner",
        "group",
        "link_count",
        "size",
        "mtime_ns",
        "ctime_ns",
        "filesystem_id",
    ):
        observed = identity.get(name)
        if type(observed) is not int or observed < 0:
            raise _schema_error(field, f"contains an invalid {name}")
    if identity.get("inode") == 0:
        raise _schema_error(field, "contains a zero inode")
    if not stat.S_ISREG(identity["mode"]):
        raise _schema_error(field, "does not describe a regular file")
    if identity.get("owner") not in {0, trusted_uid}:
        raise _schema_error(field, "has an owner outside root/current EUID custody")
    if identity["mode"] & (stat.S_IWGRP | stat.S_IWOTH):
        raise _schema_error(field, "is group/world writable")
    if identity.get("link_count") != 1:
        raise _schema_error(field, "does not have exactly one filesystem link")
    if expected_digest is not None and identity.get("digest") != expected_digest:
        raise _schema_error(field, "digest differs from the exact VM image artifact")
    parent_chain = _require_host_parent_chain(
        identity.get("parent_chain"),
        path=Path(path),
        field=f"{field}.parent_chain",
        trusted_uid=trusted_uid,
    )
    if parent_chain[-1]["filesystem_id"] != identity["filesystem_id"]:
        raise _schema_error(
            field,
            "filesystem identity differs from the direct parent custody",
        )
    return identity


def _require_host_directory_identity(
    value: object,
    *,
    field: str,
    allow_root: bool = False,
) -> Mapping[str, Any]:
    identity = _require_exact_mapping(
        value,
        field=field,
        fields={
            "path",
            "device",
            "inode",
            "mode",
            "owner",
            "group",
            "filesystem_id",
        },
    )
    path = identity.get("path")
    if (
        type(path) is not str
        or not path.startswith("/")
        or (path == "/" and not allow_root)
        or "\x00" in path
        or Path(path).as_posix() != path
        or any(part in {"", ".", ".."} for part in Path(path).parts[1:])
    ):
        raise _schema_error(field, "contains a noncanonical absolute path")
    for name in ("device", "inode", "mode", "owner", "group", "filesystem_id"):
        observed = identity.get(name)
        if type(observed) is not int or observed < 0:
            raise _schema_error(field, f"contains an invalid {name}")
    if identity.get("inode") == 0:
        raise _schema_error(field, "contains a zero inode")
    if not stat.S_ISDIR(identity["mode"]):
        raise _schema_error(field, "does not describe a directory")
    return identity


def _expected_parent_paths(path: Path) -> tuple[str, ...]:
    parent = path.parent
    values: list[str] = []
    while True:
        values.append(parent.as_posix())
        if parent == parent.parent:
            break
        parent = parent.parent
    return tuple(reversed(values))


def _require_host_parent_chain(
    value: object,
    *,
    path: Path,
    field: str,
    trusted_uid: int,
) -> tuple[Mapping[str, Any], ...]:
    if (
        type(value) not in {list, tuple}
        or not value
        or len(value) > 256
    ):
        raise _schema_error(field, "must be one bounded exact directory chain")
    chain = tuple(
        _require_host_directory_identity(
            item,
            field=f"{field}[{index}]",
            allow_root=index == 0,
        )
        for index, item in enumerate(value)
    )
    if tuple(item["path"] for item in chain) != _expected_parent_paths(path):
        raise _schema_error(field, "does not name the exact ordered parent chain")
    for item in chain:
        if item["owner"] not in {0, trusted_uid}:
            raise _schema_error(field, "contains a directory with an untrusted owner")
        if item["mode"] & (stat.S_IWGRP | stat.S_IWOTH):
            raise _schema_error(field, "contains a group/world-writable directory")
    return chain


def _require_host_temporary_parent_binding(
    value: object,
    *,
    field: str,
    trusted_uid: int,
) -> Mapping[str, Any]:
    binding = _require_exact_mapping(
        value,
        field=field,
        fields={
            "path",
            "device",
            "inode",
            "mode",
            "owner",
            "group",
            "filesystem_id",
            "parent_chain",
        },
    )
    directory = _require_host_directory_identity(
        {name: binding[name] for name in (
            "path",
            "device",
            "inode",
            "mode",
            "owner",
            "group",
            "filesystem_id",
        )},
        field=field,
    )
    if directory["owner"] != trusted_uid:
        raise _schema_error(field, "must be owned by the bound effective UID")
    if stat.S_IMODE(directory["mode"]) != 0o700:
        raise _schema_error(field, "must have mode exactly 0700")
    _require_host_parent_chain(
        binding["parent_chain"],
        path=Path(directory["path"]),
        field=f"{field}.parent_chain",
        trusted_uid=trusted_uid,
    )
    return binding


def _require_host_credential_identity(
    value: object,
    *,
    field: str,
) -> Mapping[str, Any]:
    identity = _require_exact_mapping(
        value,
        field=field,
        fields={"real_uid", "effective_uid", "real_gid", "effective_gid"},
    )
    for name in ("real_uid", "effective_uid", "real_gid", "effective_gid"):
        observed = identity.get(name)
        if type(observed) is not int or not 0 <= observed <= 0xFFFFFFFE:
            raise _schema_error(field, f"contains an invalid {name}")
    if (
        identity["real_uid"] == 0
        or identity["effective_uid"] == 0
        or identity["real_uid"] != identity["effective_uid"]
    ):
        raise _schema_error(field, "does not bind one matching non-root UID")
    if identity["real_gid"] != identity["effective_gid"]:
        raise _schema_error(field, "does not bind one matching GID")
    return identity


def _require_mac_host_artifact_bindings(
    *,
    host: Mapping[str, Any],
    image: LinuxVerifierVMImageManifest,
    field: str,
) -> Mapping[str, Any]:
    """Validate the containment-hardened Mac candidate host bindings."""

    containment = _require_exact_mapping(
        host.get("host_containment"),
        field=f"{field}.host_containment",
        fields={
            "profile",
            "credential_identity",
            "filesystem_identity_source",
            "temporary_parent_policy",
            "artifact_custody_policy",
            "same_uid_process_policy",
            "dedicated_account_credential_custody",
            "adapter_package_custody",
        },
    )
    containment_expected = {
        "profile": MACOS_LINUX_VERIFIER_VM_HOST_CONTAINMENT_PROFILE,
        "filesystem_identity_source": (
            MACOS_LINUX_VERIFIER_VM_FILESYSTEM_IDENTITY_SOURCE
        ),
        "temporary_parent_policy": (
            MACOS_LINUX_VERIFIER_VM_TEMPORARY_PARENT_POLICY
        ),
        "artifact_custody_policy": MACOS_LINUX_VERIFIER_VM_ARTIFACT_CUSTODY_POLICY,
        "same_uid_process_policy": MACOS_LINUX_VERIFIER_VM_SAME_UID_PROCESS_POLICY,
        "dedicated_account_credential_custody": "external-evidence-required",
        "adapter_package_custody": "external-evidence-required",
    }
    for containment_field, wanted in containment_expected.items():
        if containment.get(containment_field) != wanted:
            raise _schema_error(
                f"{field}.host_containment.{containment_field}",
                "differs from the exact baseline host-containment policy",
            )
    credential = _require_host_credential_identity(
        containment.get("credential_identity"),
        field=f"{field}.host_containment.credential_identity",
    )
    trusted_uid = credential["effective_uid"]
    adapter_identity = _require_host_file_identity(
        host.get("adapter_implementation"),
        field=f"{field}.adapter_implementation",
        trusted_uid=trusted_uid,
    )
    for role, expected_digest in (
        ("runner", image.vm_runner_executable_digest),
        ("kernel", image.kernel_image_digest),
        ("initial_ramdisk", image.initial_ramdisk_digest),
        ("root_filesystem", image.root_filesystem_digest),
    ):
        _require_host_file_identity(
            host.get(role),
            field=f"{field}.{role}",
            trusted_uid=trusted_uid,
            expected_digest=expected_digest,
        )
    _require_host_temporary_parent_binding(
        host.get("temporary_parent"),
        field=f"{field}.temporary_parent",
        trusted_uid=trusted_uid,
    )
    return adapter_identity


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeLinuxExecutorDeploymentConfigurationV2(StrictModel):
    """Exact inert constructor configuration retained for review/restart."""

    IDENTITY_FIELD: ClassVar[str] = "configuration_record_digest"

    schema_version: int = SCHEMA_VERSION
    configuration_record_digest: str = ""
    record_type: str = (
        NATIVE_LINUX_EXECUTOR_DEPLOYMENT_CONFIGURATION_V2_RECORD_TYPE
    )
    executor_configuration_digest: str
    configuration: Mapping[str, Any]
    authority_effect: str = VERIFIER_CANDIDATE_V2_AUTHORITY_EFFECT
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False
    trust_allowlist_modified: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if (
            self.record_type
            != NATIVE_LINUX_EXECUTOR_DEPLOYMENT_CONFIGURATION_V2_RECORD_TYPE
        ):
            raise _schema_error(
                f"{name}.record_type",
                "must be the exact native Linux deployment-configuration type",
            )
        _require_digest(
            self.configuration_record_digest,
            field=f"{name}.configuration_record_digest",
            draft=True,
        )
        _require_digest(
            self.executor_configuration_digest,
            field=f"{name}.executor_configuration_digest",
        )
        _require_inert_fields(self, label=name)
        payload = canonical_json_bytes(dict(self.configuration))
        if not payload or len(payload) > MAX_VERIFIER_CANDIDATE_V2_BYTES:
            raise _schema_error(
                f"{name}.configuration", "exceeds its canonical byte boundary"
            )
        if sha256_digest(payload) != self.executor_configuration_digest:
            raise _schema_error(
                f"{name}.executor_configuration_digest",
                "differs from the exact retained constructor configuration",
            )
        expected_fields = {
            "schema_version",
            "profile",
            "architecture",
            "implementation_digest",
            "interface_version",
            "isolation_backend",
            "memory_semantics",
            "policy",
            "policy_digest",
            "launcher_python",
            "worker",
            "system_read_paths",
            "execution_roots",
            "executable_bindings",
        }
        if set(self.configuration) != expected_fields:
            raise _schema_error(
                f"{name}.configuration", "has an inexact top-level field set"
            )
        architecture = self.configuration.get("architecture")
        executor_type = {
            "x86_64": LocalExecutorV2,
            "aarch64": LocalExecutorV2Arm64,
        }.get(architecture)
        if executor_type is None:
            raise _schema_error(
                f"{name}.configuration.architecture", "is unsupported"
            )
        scalar_expected = {
            "schema_version": SCHEMA_VERSION,
            "profile": executor_type.configuration_profile,
            "implementation_digest": executor_type.implementation_digest(),
            "interface_version": executor_type.interface_version,
            "isolation_backend": executor_type.isolation_backend,
            "memory_semantics": executor_type.memory_semantics,
        }
        for field, wanted in scalar_expected.items():
            if self.configuration.get(field) != wanted:
                raise _schema_error(
                    f"{name}.configuration.{field}",
                    "differs from its exact executor implementation",
                )
        policy = self.configuration.get("policy")
        if not isinstance(policy, Mapping):
            raise _schema_error(f"{name}.configuration.policy", "must be an object")
        try:
            exact_policy = LocalExecutorV2Policy(**dict(policy))
        except (TypeError, ValueError) as exc:
            raise _schema_error(
                f"{name}.configuration.policy", "is not an exact valid V2 policy"
            ) from exc
        if self.configuration.get("policy_digest") != exact_policy.digest:
            raise _schema_error(
                f"{name}.configuration.policy_digest",
                "differs from the retained exact policy",
            )
        _configuration_path_identity(
            self.configuration.get("launcher_python"),
            field=f"{name}.configuration.launcher_python",
            regular_file=True,
        )
        _configuration_path_identity(
            self.configuration.get("worker"),
            field=f"{name}.configuration.worker",
            regular_file=True,
        )
        system_reads = _configuration_sequence(
            self.configuration.get("system_read_paths"),
            field=f"{name}.configuration.system_read_paths",
        )
        execution_roots = _configuration_sequence(
            self.configuration.get("execution_roots"),
            field=f"{name}.configuration.execution_roots",
        )
        if not execution_roots:
            raise _schema_error(
                f"{name}.configuration.execution_roots", "must not be empty"
            )
        for index, item in enumerate(system_reads):
            _configuration_path_identity(
                item,
                field=f"{name}.configuration.system_read_paths[{index}]",
                regular_file=True,
            )
        for index, item in enumerate(execution_roots):
            _configuration_path_identity(
                item,
                field=f"{name}.configuration.execution_roots[{index}]",
                regular_file=False,
            )
        bindings = self.configuration.get("executable_bindings")
        if not isinstance(bindings, Mapping) or not bindings:
            raise _schema_error(
                f"{name}.configuration.executable_bindings",
                "must be a nonempty exact object",
            )
        if tuple(bindings) != tuple(sorted(bindings)):
            raise _schema_error(
                f"{name}.configuration.executable_bindings",
                "must be alias-sorted",
            )
        for alias, raw_binding in bindings.items():
            _require_alias(
                alias, field=f"{name}.configuration.executable_bindings"
            )
            if not isinstance(raw_binding, Mapping) or set(raw_binding) != {
                "declared_digest",
                "executable",
                "runtime_read_paths",
                "runtime_list_paths",
                "runtime_execute_paths",
            }:
                raise _schema_error(
                    f"{name}.configuration.executable_bindings.{alias}",
                    "has an inexact binding shape",
                )
            _require_digest(
                raw_binding.get("declared_digest"),
                field=f"{name}.configuration.executable_bindings.{alias}.declared_digest",
            )
            executable = raw_binding.get("executable")
            _configuration_path_identity(
                executable,
                field=f"{name}.configuration.executable_bindings.{alias}.executable",
                regular_file=True,
            )
            if executable.get("digest") != raw_binding.get("declared_digest"):
                raise _schema_error(
                    f"{name}.configuration.executable_bindings.{alias}",
                    "declared digest differs from the executable identity",
                )
            for collection in (
                "runtime_read_paths", "runtime_execute_paths", "runtime_list_paths"
            ):
                values = _configuration_sequence(
                    raw_binding.get(collection),
                    field=(
                        f"{name}.configuration.executable_bindings."
                        f"{alias}.{collection}"
                    ),
                )
                for index, item in enumerate(values):
                    _configuration_path_identity(
                        item,
                        field=(
                            f"{name}.configuration.executable_bindings."
                            f"{alias}.{collection}[{index}]"
                        ),
                        regular_file=collection != "runtime_list_paths",
                    )


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeLinuxVerifierCandidateV2(StrictModel):
    """Frozen baseline candidate for one exact native Linux deployment."""

    IDENTITY_FIELD: ClassVar[str] = "candidate_digest"

    schema_version: int = SCHEMA_VERSION
    candidate_digest: str = ""
    record_type: str = NATIVE_LINUX_VERIFIER_CANDIDATE_V2_RECORD_TYPE
    profile: VerifierProfileV2
    environment_manifest: VerificationEnvironmentManifestV2
    deployment_configuration: NativeLinuxExecutorDeploymentConfigurationV2
    validator_registry: ValidatorRegistry
    acceptance_policy: AcceptancePolicy
    operational_corpus_digest: str
    operational_validator_checker_identity_digests: tuple[str, ...]
    reproduction_only_checker_identity_digests: tuple[str, ...]
    reproducer_executable_bindings: (
        tuple[ReproducerExecutableBindingV2, ...] | None
    ) = None
    checker_executable_aliases: tuple[str, ...]
    qualification_probe_alias: str
    deployment_configuration_digest: str
    core_component_digests: tuple[str, ...]
    domain_component_digests: tuple[str, ...]
    authority_effect: str = VERIFIER_CANDIDATE_V2_AUTHORITY_EFFECT
    critical_closure_inventory_source: str = (
        "caller-declared-and-executor-exposed"
    )
    critical_closure_completeness_proven: bool = False
    critical_closure_review_required: bool = True
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False
    trust_allowlist_modified: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != NATIVE_LINUX_VERIFIER_CANDIDATE_V2_RECORD_TYPE:
            raise _schema_error(
                f"{name}.record_type",
                f"must be exactly {NATIVE_LINUX_VERIFIER_CANDIDATE_V2_RECORD_TYPE!r}",
            )
        _require_digest(self.candidate_digest, field=f"{name}.candidate_digest", draft=True)
        _require_common_candidate(
            candidate=self,
            profile=self.profile,
            registry=self.validator_registry,
            policy=self.acceptance_policy,
            core_component_digests=self.core_component_digests,
            domain_component_digests=self.domain_component_digests,
        )
        if (
            self.critical_closure_inventory_source
            != "caller-declared-and-executor-exposed"
            or self.critical_closure_completeness_proven is not False
            or self.critical_closure_review_required is not True
        ):
            raise _schema_error(
                name,
                "must disclose that critical-closure completeness still needs review",
            )
        self.environment_manifest.require_valid_digest()
        self.deployment_configuration.require_valid_digest()
        _require_digest(
            self.operational_corpus_digest,
            field=f"{name}.operational_corpus_digest",
        )
        operational = _require_digest_tuple(
            self.operational_validator_checker_identity_digests,
            field=f"{name}.operational_validator_checker_identity_digests",
            nonempty=False,
        )
        reproduction_only = _require_digest_tuple(
            self.reproduction_only_checker_identity_digests,
            field=f"{name}.reproduction_only_checker_identity_digests",
            nonempty=False,
        )
        if (
            set(operational).intersection(reproduction_only)
            or tuple(sorted({*operational, *reproduction_only}))
            != self.profile.checker_identity_digests
        ):
            raise _schema_error(
                f"{name}.operational_validator_checker_identity_digests",
                "does not form the exact disjoint profile checker partition",
            )
        _require_aliases(
            self.checker_executable_aliases,
            field=f"{name}.checker_executable_aliases",
        )
        _require_alias(
            self.qualification_probe_alias,
            field=f"{name}.qualification_probe_alias",
        )
        _require_digest(
            self.deployment_configuration_digest,
            field=f"{name}.deployment_configuration_digest",
        )
        configuration = self.deployment_configuration.configuration
        configuration_expected = {
            "architecture": self.environment_manifest.architecture,
            "isolation_backend": self.environment_manifest.isolation_backend,
            "implementation_digest": (
                self.environment_manifest.executor_implementation_digest
            ),
            "interface_version": LocalExecutorV2.interface_version,
        }
        for field, wanted in configuration_expected.items():
            if configuration.get(field) != wanted:
                raise _schema_error(
                    f"{name}.deployment_configuration.configuration.{field}",
                    "differs from the exact environment",
                )
        bindings = configuration["executable_bindings"]
        required_aliases = {*self.checker_executable_aliases, self.qualification_probe_alias}
        if not required_aliases.issubset(bindings):
            raise _schema_error(
                f"{name}.deployment_configuration.configuration.executable_bindings",
                "omits a checker or qualification-probe alias",
            )
        checker_digests = tuple(
            sorted(
                {
                    bindings[alias]["declared_digest"]
                    for alias in self.checker_executable_aliases
                }
            )
        )
        if checker_digests != self.profile.checker_identity_digests:
            raise _schema_error(
                f"{name}.profile.checker_identity_digests",
                "differs from the retained executable bindings",
            )
        require_reproducer_executable_bindings_v2(
            registry=self.validator_registry,
            bindings=self.reproducer_executable_bindings,
            operational_executable_digests=operational,
            reproduction_only_executable_digests=reproduction_only,
            available_executable_aliases={
                alias: item["declared_digest"] for alias, item in bindings.items()
            },
            field=f"{name}.reproducer_executable_bindings",
        )
        declared_files = {
            item.absolute_path: item for item in self.environment_manifest.critical_files
        }
        configured_files: list[Mapping[str, Any]] = [
            configuration["launcher_python"],
            configuration["worker"],
            *configuration["system_read_paths"],
        ]
        for binding in bindings.values():
            configured_files.extend(
                (
                    binding["executable"],
                    *binding["runtime_read_paths"],
                    *binding["runtime_execute_paths"],
                )
            )
        for configured in configured_files:
            retained = declared_files.get(configured["path"])
            if (
                retained is None
                or retained.content_digest != configured["digest"]
                or retained.executable != bool(configured["mode"] & 0o111)
            ):
                raise _schema_error(
                    f"{name}.environment_manifest.critical_files",
                    "does not cover an exact configured runtime file",
                )
        expected = {
            "operating_system": VerifierOperatingSystem.LINUX,
            "architecture": self.environment_manifest.architecture,
            "isolation_backend": self.environment_manifest.isolation_backend,
            "executor_interface_digest": (
                self.environment_manifest.executor_interface_digest
            ),
            "executor_implementation_digest": (
                self.environment_manifest.executor_implementation_digest
            ),
            "runner_implementation_digest": (
                self.environment_manifest.coordinator_runtime_implementation_digest
            ),
            "toolchain_manifest_digest": (
                self.environment_manifest.toolchain_manifest_digest
            ),
        }
        executor_type = {
            "x86_64": LocalExecutorV2,
            "aarch64": LocalExecutorV2Arm64,
        }[configuration["architecture"]]
        exact_policy = LocalExecutorV2Policy(**dict(configuration["policy"]))
        expected.update(_native_profile_bindings(executor_type, exact_policy))
        for field, wanted in expected.items():
            if getattr(self.profile, field) != wanted:
                raise _schema_error(
                    f"{name}.profile.{field}",
                    "differs from the exact deployment environment",
                )
        expected_core = tuple(
            sorted(
                {
                    executor_type.implementation_digest(),
                    verification_runtime_v2_implementation_digest(),
                    *_framework_issuer_digests(self.validator_registry),
                }
            )
        )
        if self.core_component_digests != expected_core:
            raise _schema_error(
                f"{name}.core_component_digests",
                "differs from the exact mandatory native runtime components",
            )
        if (
            self.deployment_configuration_digest
            != self.environment_manifest.executor_configuration_digest
            or self.deployment_configuration_digest
            != self.deployment_configuration.executor_configuration_digest
        ):
            raise _schema_error(
                f"{name}.deployment_configuration_digest",
                "differs from the environment manifest",
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class MacHostedLinuxVMVerifierCandidateV2(StrictModel):
    """Frozen baseline candidate for a Darwin-hosted native Linux VM."""

    IDENTITY_FIELD: ClassVar[str] = "candidate_digest"

    schema_version: int = SCHEMA_VERSION
    candidate_digest: str = ""
    record_type: str = MAC_HOSTED_LINUX_VM_VERIFIER_CANDIDATE_V2_RECORD_TYPE
    profile: VerifierProfileV2
    image_manifest: LinuxVerifierVMImageManifest
    guest_bootstrap: LinuxVerifierVMGuestBootstrap
    host_configuration: Mapping[str, Any]
    host_configuration_digest: str
    build_review_bundle_digest: str
    validator_registry: ValidatorRegistry
    acceptance_policy: AcceptancePolicy
    operational_corpus_digest: str
    operational_validator_checker_identity_digests: tuple[str, ...]
    reproduction_only_checker_identity_digests: tuple[str, ...]
    reproducer_executable_bindings: (
        tuple[ReproducerExecutableBindingV2, ...] | None
    ) = None
    operational_timeout_command_spec_digest: str
    operational_timeout_executable_alias: str
    operational_timeout_seconds: int
    operational_timeout_memory_bytes: int
    qualification_probe_alias: str
    qualification_memory_bytes: int
    core_component_digests: tuple[str, ...]
    domain_component_digests: tuple[str, ...]
    authority_effect: str = VERIFIER_CANDIDATE_V2_AUTHORITY_EFFECT
    critical_closure_inventory_source: str = (
        "image-declared-and-bootstrap-exposed"
    )
    critical_closure_completeness_proven: bool = False
    critical_closure_review_required: bool = True
    qualification_created: bool = False
    approval_created: bool = False
    activation_created: bool = False
    trust_allowlist_modified: bool = False

    def __post_init__(self) -> None:
        super().__post_init__()
        name = type(self).__name__
        if self.record_type != MAC_HOSTED_LINUX_VM_VERIFIER_CANDIDATE_V2_RECORD_TYPE:
            raise _schema_error(
                f"{name}.record_type",
                "must be the exact Mac-hosted Linux VM candidate type",
            )
        _require_digest(self.candidate_digest, field=f"{name}.candidate_digest", draft=True)
        _require_common_candidate(
            candidate=self,
            profile=self.profile,
            registry=self.validator_registry,
            policy=self.acceptance_policy,
            core_component_digests=self.core_component_digests,
            domain_component_digests=self.domain_component_digests,
        )
        if (
            self.critical_closure_inventory_source
            != "image-declared-and-bootstrap-exposed"
            or self.critical_closure_completeness_proven is not False
            or self.critical_closure_review_required is not True
        ):
            raise _schema_error(
                name,
                "must disclose that critical-closure completeness still needs review",
            )
        self.image_manifest.require_valid_digest()
        self.guest_bootstrap.require_valid_digest()
        _require_digest(
            self.operational_corpus_digest,
            field=f"{name}.operational_corpus_digest",
        )
        _require_digest(
            self.operational_timeout_command_spec_digest,
            field=f"{name}.operational_timeout_command_spec_digest",
        )
        timeout_alias = _require_alias(
            self.operational_timeout_executable_alias,
            field=f"{name}.operational_timeout_executable_alias",
        )
        operational = _require_digest_tuple(
            self.operational_validator_checker_identity_digests,
            field=f"{name}.operational_validator_checker_identity_digests",
            nonempty=False,
        )
        reproduction_only = _require_digest_tuple(
            self.reproduction_only_checker_identity_digests,
            field=f"{name}.reproduction_only_checker_identity_digests",
            nonempty=False,
        )
        if (
            set(operational).intersection(reproduction_only)
            or tuple(sorted({*operational, *reproduction_only}))
            != self.profile.checker_identity_digests
        ):
            raise _schema_error(
                f"{name}.operational_validator_checker_identity_digests",
                "does not form the exact disjoint profile checker partition",
            )
        _require_digest(
            self.host_configuration_digest,
            field=f"{name}.host_configuration_digest",
        )
        _require_digest(
            self.build_review_bundle_digest,
            field=f"{name}.build_review_bundle_digest",
        )
        if sha256_digest(canonical_json_bytes(dict(self.host_configuration))) != (
            self.host_configuration_digest
        ):
            raise _schema_error(
                f"{name}.host_configuration_digest",
                "differs from the retained exact host configuration",
            )
        host = _require_exact_mapping(
            self.host_configuration,
            field=f"{name}.host_configuration",
            fields={
                "schema_version",
                "profile",
                "authority_effect",
                "qualification_created",
                "closure_created",
                "authoritative_status_created",
                "image_manifest_digest",
                "environment_manifest_digest",
                "toolchain_manifest_digest",
                "darwin_host_identity",
                "host_containment",
                "adapter_implementation",
                "runner",
                "kernel",
                "initial_ramdisk",
                "root_filesystem",
                "temporary_parent",
                "guest_port",
                "kernel_command_line",
                "vm_memory_bytes",
                "maximum_response_bytes",
                "runner_startup_timeout_seconds",
                "runner_response_grace_seconds",
                "runner_cleanup_grace_seconds",
                "runner_process_containment",
                "runner_profile",
            },
        )
        host_expected = {
            "schema_version": SCHEMA_VERSION,
            "profile": MACOS_LINUX_VERIFIER_VM_HOST_CONFIGURATION_PROFILE,
            "authority_effect": "none",
            "qualification_created": False,
            "closure_created": False,
            "authoritative_status_created": False,
            "image_manifest_digest": self.image_manifest.manifest_digest,
            "environment_manifest_digest": (
                self.image_manifest.environment_manifest_digest
            ),
            "toolchain_manifest_digest": self.image_manifest.toolchain_manifest_digest,
            "guest_port": self.image_manifest.guest_port,
            "kernel_command_line": self.image_manifest.kernel_command_line,
            "vm_memory_bytes": self.image_manifest.memory_bytes,
            "runner_startup_timeout_seconds": (
                MACOS_LINUX_VERIFIER_VM_RUNNER_STARTUP_TIMEOUT_SECONDS
            ),
            "runner_response_grace_seconds": (
                MACOS_LINUX_VERIFIER_VM_RUNNER_RESPONSE_GRACE_SECONDS
            ),
            "runner_cleanup_grace_seconds": (
                MACOS_LINUX_VERIFIER_VM_RUNNER_CLEANUP_GRACE_SECONDS
            ),
            "runner_process_containment": (
                MACOS_LINUX_VERIFIER_VM_RUNNER_PROCESS_CONTAINMENT
            ),
            "runner_profile": MACOS_LINUX_VERIFIER_VM_RUNNER_PROFILE,
        }
        for field, wanted in host_expected.items():
            if self.host_configuration.get(field) != wanted:
                raise _schema_error(
                    f"{name}.host_configuration.{field}",
                    "differs from the authority-inert image deployment",
                )
        maximum_response = host.get("maximum_response_bytes")
        if (
            type(maximum_response) is not int
            or not 1 <= maximum_response <= MAX_VM_PROTOCOL_RESPONSE_BYTES
        ):
            raise _schema_error(
                f"{name}.host_configuration.maximum_response_bytes",
                "is outside the exact protocol bound",
            )
        darwin = _require_exact_mapping(
            host.get("darwin_host_identity"),
            field=f"{name}.host_configuration.darwin_host_identity",
            fields={
                "operating_system",
                "architecture",
                "kernel_release",
                "product_version",
                "build_version",
            },
        )
        if (
            darwin.get("operating_system") != "darwin"
            or darwin.get("architecture") != self.image_manifest.host_architecture
            or any(
                type(darwin.get(field)) is not str or not darwin.get(field)
                for field in ("kernel_release", "product_version", "build_version")
            )
        ):
            raise _schema_error(
                f"{name}.host_configuration.darwin_host_identity",
                "does not identify the exact supported Darwin host",
            )
        adapter_identity = _require_mac_host_artifact_bindings(
            host=host,
            image=self.image_manifest,
            field=f"{name}.host_configuration",
        )
        _require_alias(
            self.qualification_probe_alias,
            field=f"{name}.qualification_probe_alias",
        )
        if (
            type(self.qualification_memory_bytes) is not int
            or self.qualification_memory_bytes <= 0
            or self.qualification_memory_bytes % (1024 * 1024)
            or self.qualification_memory_bytes
            > self.image_manifest.memory_bytes
            - MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES
        ):
            raise _schema_error(
                f"{name}.qualification_memory_bytes",
                "must be a positive MiB-aligned integer within the VM target "
                "memory ceiling after fixed guest protocol overhead",
            )
        image = self.image_manifest
        bootstrap = self.guest_bootstrap
        environment = bootstrap.environment_manifest
        try:
            guest_policy = LocalExecutorV2Policy(
                **dict(bootstrap.executor_policy)
            )
        except (TypeError, ValueError) as exc:
            raise _schema_error(
                f"{name}.guest_bootstrap.executor_policy",
                "is not the exact bounded guest policy",
            ) from exc
        if (
            type(self.operational_timeout_seconds) is not int
            or not 1
            <= self.operational_timeout_seconds
            <= guest_policy.max_timeout_seconds
        ):
            raise _schema_error(
                f"{name}.operational_timeout_seconds",
                "is outside the exact guest timeout policy",
            )
        if (
            type(self.operational_timeout_memory_bytes) is not int
            or self.operational_timeout_memory_bytes % (1024 * 1024)
            or not guest_policy.min_memory_bytes
            <= self.operational_timeout_memory_bytes
            <= guest_policy.max_memory_bytes
            or self.operational_timeout_memory_bytes
            > image.memory_bytes - MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES
        ):
            raise _schema_error(
                f"{name}.operational_timeout_memory_bytes",
                "is outside the exact guest and VM memory policy",
            )
        timeout_commands = tuple(
            item
            for item in bootstrap.command_registry.commands
            if item.command_spec_digest
            == self.operational_timeout_command_spec_digest
        )
        bindings = {item.alias: item.digest for item in bootstrap.executable_bindings}
        require_reproducer_executable_bindings_v2(
            registry=self.validator_registry,
            bindings=self.reproducer_executable_bindings,
            operational_executable_digests=operational,
            reproduction_only_executable_digests=reproduction_only,
            available_executable_aliases=bindings,
            field=f"{name}.reproducer_executable_bindings",
        )
        if (
            len(timeout_commands) != 1
            or timeout_commands[0].stage
            is not VerifierVMRunStage.QUALIFICATION_PROBE
            or timeout_commands[0].validator_command_spec_digest is not None
            or dict(timeout_commands[0].declared_environment) != {}
            or timeout_commands[0].command.count("timeout_control.py") != 1
            or not timeout_commands[0].command
            or timeout_commands[0].command[0] != timeout_alias
            or bindings.get(timeout_alias)
            not in self.profile.checker_identity_digests
        ):
            raise _schema_error(
                f"{name}.operational_timeout_command_spec_digest",
                "does not identify the exact authority-inert timeout control",
            )
        guest_executor_type = {
            "x86_64": LocalExecutorV2,
            "aarch64": LocalExecutorV2Arm64,
        }.get(image.architecture)
        if guest_executor_type is None:
            raise _schema_error(f"{name}.image_manifest.architecture", "is unsupported")
        guest_environment_expected = {
            "operating_system": "linux",
            "architecture": image.architecture,
            "isolation_backend": guest_executor_type.isolation_backend,
            "executor_interface_digest": local_executor_v2_interface_digest(),
            "executor_implementation_digest": image.executor_implementation_digest,
            "coordinator_runtime_implementation_digest": (
                image.guest_agent_implementation_digest
            ),
        }
        for field, wanted in guest_environment_expected.items():
            if getattr(environment, field) != wanted:
                raise _schema_error(
                    f"{name}.guest_bootstrap.environment_manifest.{field}",
                    "differs from the exact guest implementation",
                )
        exact_links = {
            "runtime_manifest_digest": bootstrap.bootstrap_digest,
            "environment_manifest_digest": environment.environment_manifest_digest,
            "toolchain_manifest_digest": environment.toolchain_manifest_digest,
            "command_registry_digest": bootstrap.command_registry.command_registry_digest,
            "executor_configuration_digest": (
                bootstrap.expected_executor_configuration_digest
            ),
            "guest_agent_implementation_digest": (
                environment.coordinator_runtime_implementation_digest
            ),
            "executor_implementation_digest": environment.executor_implementation_digest,
        }
        for field, wanted in exact_links.items():
            if getattr(image, field) != wanted:
                raise _schema_error(
                    f"{name}.image_manifest.{field}",
                    "differs from the exact guest bootstrap/environment",
                )
        if (
            bootstrap.architecture != image.architecture
            or bootstrap.guest_port != image.guest_port
            or environment.kernel_release != image.kernel_release
        ):
            raise _schema_error(
                name, "guest platform, port, or kernel differs from its image"
            )
        expected_profile = {
            "operating_system": VerifierOperatingSystem.DARWIN,
            "architecture": image.host_architecture,
            "isolation_backend": MAC_HOSTED_LINUX_VERIFIER_ISOLATION_BACKEND,
            "executor_interface_digest": local_executor_v2_interface_digest(),
            "executor_implementation_digest": image.executor_implementation_digest,
            "runner_implementation_digest": (
                mac_hosted_linux_verifier_runtime_v2_implementation_digest()
            ),
            "toolchain_manifest_digest": image.toolchain_manifest_digest,
            "checker_identity_digests": (
                mac_hosted_linux_vm_operational_checker_digests(bootstrap)
            ),
            "isolation_policy_digest": mac_hosted_linux_vm_isolation_policy_digest(
                image, bootstrap
            ),
            "resource_policy_digest": mac_hosted_linux_vm_resource_policy_digest(
                image, bootstrap
            ),
            "network_policy_digest": mac_hosted_linux_vm_network_policy_digest(image),
        }
        for field, wanted in expected_profile.items():
            if getattr(self.profile, field) != wanted:
                raise _schema_error(
                    f"{name}.profile.{field}",
                    "differs from the exact Mac-hosted Linux VM deployment",
                )
        expected_core = tuple(
            sorted(
                {
                    adapter_identity["digest"],
                    image.vm_runner_implementation_digest,
                    image.guest_agent_implementation_digest,
                    image.executor_implementation_digest,
                    mac_hosted_linux_verifier_runtime_v2_implementation_digest(),
                    *_framework_issuer_digests(self.validator_registry),
                }
            )
        )
        if self.core_component_digests != expected_core:
            raise _schema_error(
                f"{name}.core_component_digests",
                "differs from the exact mandatory Mac/VM runtime components",
            )


VerifierCandidateV2 = (
    NativeLinuxVerifierCandidateV2 | MacHostedLinuxVMVerifierCandidateV2
)


def _exact_executor(value: object) -> LocalExecutorV2 | LocalExecutorV2Arm64:
    if type(value) not in (LocalExecutorV2, LocalExecutorV2Arm64):
        raise VerificationDeploymentV2Error(
            "native candidate requires an exact LocalExecutorV2 or "
            "LocalExecutorV2Arm64"
        )
    return value


def _deployment_configuration_from_executor(
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
) -> NativeLinuxExecutorDeploymentConfigurationV2:
    try:
        payload = executor.configuration_bytes
    except Exception as exc:
        raise VerificationDeploymentV2Error(
            "native executor configuration bytes are unavailable or drifted"
        ) from exc
    if (
        type(payload) is not bytes
        or not payload
        or len(payload) > MAX_VERIFIER_CANDIDATE_V2_BYTES
    ):
        raise VerificationDeploymentV2Error(
            "native executor configuration bytes are absent or excessive"
        )
    try:
        decoded = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise VerificationDeploymentV2Error(
            "native executor configuration is not strict JSON"
        ) from exc
    _require_json_bounds(decoded)
    if type(decoded) is not dict or canonical_json_bytes(decoded) != payload:
        raise VerificationDeploymentV2Error(
            "native executor configuration is not one canonical JSON object"
        )
    if sha256_digest(payload) != executor.configuration_digest:
        raise VerificationDeploymentV2Error(
            "native executor configuration digest differs from its bytes"
        )
    return NativeLinuxExecutorDeploymentConfigurationV2(
        executor_configuration_digest=executor.configuration_digest,
        configuration=decoded,
    ).with_digest()


def _native_checker_and_inventory(
    *,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
    manifest: VerificationEnvironmentManifestV2,
    checker_executable_aliases: object,
    qualification_probe_alias: object,
) -> tuple[tuple[str, ...], tuple[str, ...], str]:
    aliases = _require_aliases(
        checker_executable_aliases,
        field="checker_executable_aliases",
    )
    probe_alias = _require_alias(
        qualification_probe_alias,
        field="qualification_probe_alias",
    )
    declared = {item.absolute_path: item for item in manifest.critical_files}
    checker_digests: set[str] = set()
    for alias in tuple(sorted({*aliases, probe_alias})):
        try:
            binding = executor.executable_binding(alias)
            inventory = executor.critical_file_inventory(alias)
        except Exception as exc:
            raise VerificationDeploymentV2Error(
                f"executor alias {alias!r} has no stable critical-file inventory"
            ) from exc
        if type(binding) is not ExecutableBindingV2:
            raise VerificationDeploymentV2Error(
                f"executor alias {alias!r} has an inexact executable binding"
            )
        if (
            type(inventory) is not tuple
            or not inventory
            or any(type(item) is not ExecutorCriticalFileV2 for item in inventory)
            or inventory
            != tuple(sorted(inventory, key=lambda item: item.path.as_posix()))
        ):
            raise VerificationDeploymentV2Error(
                f"executor alias {alias!r} has an inexact critical-file inventory"
            )
        for critical in inventory:
            retained = declared.get(critical.path.as_posix())
            if (
                retained is None
                or retained.content_digest != critical.digest
                or retained.executable != critical.executable
            ):
                raise VerificationDeploymentV2Error(
                    "environment manifest does not cover every executor-visible "
                    f"critical file for alias {alias!r}"
                )
        if alias in aliases:
            checker_digests.add(binding.digest)
    return aliases, tuple(sorted(checker_digests)), probe_alias


def compose_native_linux_verifier_candidate_v2(
    *,
    profile_id: str,
    profile_version: int,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
    environment_manifest: VerificationEnvironmentManifestV2,
    checker_executable_aliases: tuple[str, ...],
    qualification_probe_alias: str,
    validator_registry: ValidatorRegistry,
    acceptance_policy: AcceptancePolicy,
    operational_corpus_bundle: OperationalQualificationCorpusBundleV2,
    additional_component_digests: tuple[str, ...] = (),
) -> NativeLinuxVerifierCandidateV2:
    """Compose one exact current native-Linux candidate without authority."""

    if type(profile_id) is not str or _PROFILE_ID_RE.fullmatch(profile_id) is None:
        raise VerificationDeploymentV2Error("profile_id is not canonical")
    if type(profile_version) is not int or profile_version < 1:
        raise VerificationDeploymentV2Error("profile_version must be positive")
    selected_executor = _exact_executor(executor)
    deployment_configuration = _deployment_configuration_from_executor(
        selected_executor
    )
    selected_policy, selected_registry = _require_policy_registry(
        acceptance_policy, validator_registry
    )
    try:
        manifest = require_current_verification_environment_v2(environment_manifest)
    except (VerificationEnvironmentV2Error, TypeError, ValueError) as exc:
        raise VerificationDeploymentV2Error(
            "native Linux environment is unavailable or drifted"
        ) from exc
    if (
        type(manifest) is not VerificationEnvironmentManifestV2
        or manifest is not environment_manifest
    ):
        raise VerificationDeploymentV2Error("environment manifest type was substituted")
    executor_type = type(selected_executor)
    expected_environment = {
        "architecture": executor_type.native_machine,
        "isolation_backend": executor_type.isolation_backend,
        "executor_interface_digest": local_executor_v2_interface_digest(),
        "executor_implementation_digest": executor_type.implementation_digest(),
        "executor_configuration_digest": selected_executor.configuration_digest,
        "coordinator_runtime_implementation_digest": (
            verification_runtime_v2_implementation_digest()
        ),
    }
    for field, wanted in expected_environment.items():
        if getattr(manifest, field) != wanted:
            raise VerificationDeploymentV2Error(
                f"environment manifest {field} differs from the live executor"
            )
    aliases, checker_digests, probe_alias = _native_checker_and_inventory(
        executor=selected_executor,
        manifest=manifest,
        checker_executable_aliases=checker_executable_aliases,
        qualification_probe_alias=qualification_probe_alias,
    )
    operational_corpus, operational_checkers, reproduction_only_checkers = (
        _require_operational_corpus_for_candidate(
            corpus_bundle=operational_corpus_bundle,
            registry=selected_registry,
            policy=selected_policy,
            checker_identity_digests=checker_digests,
        )
    )
    core, domain = _component_partition(
        runtime_components=set(
            local_linux_v2_required_profile_component_digests(selected_executor)
        ),
        checker_digests=checker_digests,
        registry=selected_registry,
        additional_component_digests=additional_component_digests,
    )
    profile = VerifierProfileV2(
        profile_id=profile_id,
        profile_version=profile_version,
        assurance_tier=VerifierAssuranceTier.BASELINE,
        operating_system=VerifierOperatingSystem.LINUX,
        architecture=executor_type.native_machine,
        isolation_backend=executor_type.isolation_backend,
        executor_interface_digest=local_executor_v2_interface_digest(),
        executor_implementation_digest=executor_type.implementation_digest(),
        runner_implementation_digest=verification_runtime_v2_implementation_digest(),
        critical_component_digests=tuple(sorted({*core, *domain})),
        toolchain_manifest_digest=manifest.toolchain_manifest_digest,
        checker_identity_digests=checker_digests,
        validator_registry_digest=selected_registry.digest,
        verification_policy_digest=selected_policy.digest,
        isolation_policy_digest=local_linux_v2_isolation_policy_digest(
            selected_executor
        ),
        resource_policy_digest=local_linux_v2_resource_policy_digest(
            selected_executor
        ),
        network_policy_digest=local_linux_v2_network_policy_digest(selected_executor),
        required_capabilities=BASELINE_VERIFIER_CAPABILITIES,
    ).with_digest()
    return NativeLinuxVerifierCandidateV2(
        profile=profile,
        environment_manifest=manifest,
        deployment_configuration=deployment_configuration,
        validator_registry=selected_registry,
        acceptance_policy=selected_policy,
        operational_corpus_digest=operational_corpus.corpus_digest,
        operational_validator_checker_identity_digests=operational_checkers,
        reproduction_only_checker_identity_digests=reproduction_only_checkers,
        reproducer_executable_bindings=(
            operational_corpus.reproducer_executable_bindings
        ),
        checker_executable_aliases=aliases,
        qualification_probe_alias=probe_alias,
        deployment_configuration_digest=selected_executor.configuration_digest,
        core_component_digests=core,
        domain_component_digests=domain,
    ).with_digest()


def capture_native_linux_verifier_candidate_v2(
    *,
    profile_id: str,
    profile_version: int,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
    critical_files: tuple[tuple[str, Path], ...],
    checker_executable_aliases: tuple[str, ...],
    qualification_probe_alias: str,
    validator_registry: ValidatorRegistry,
    acceptance_policy: AcceptancePolicy,
    operational_corpus_bundle: OperationalQualificationCorpusBundleV2,
    additional_component_digests: tuple[str, ...] = (),
) -> NativeLinuxVerifierCandidateV2:
    """Capture the declared closure and compose a native-Linux candidate."""

    selected_executor = _exact_executor(executor)
    executor_type = type(selected_executor)
    manifest = capture_verification_environment_v2(
        critical_files=critical_files,
        isolation_backend=executor_type.isolation_backend,
        executor_interface_digest=local_executor_v2_interface_digest(),
        executor_implementation_digest=executor_type.implementation_digest(),
        executor_configuration_digest=selected_executor.configuration_digest,
        coordinator_runtime_implementation_digest=(
            verification_runtime_v2_implementation_digest()
        ),
    )
    return compose_native_linux_verifier_candidate_v2(
        profile_id=profile_id,
        profile_version=profile_version,
        executor=selected_executor,
        environment_manifest=manifest,
        checker_executable_aliases=checker_executable_aliases,
        qualification_probe_alias=qualification_probe_alias,
        validator_registry=validator_registry,
        acceptance_policy=acceptance_policy,
        operational_corpus_bundle=operational_corpus_bundle,
        additional_component_digests=additional_component_digests,
    )


def reconstruct_native_linux_executor_v2(
    deployment_configuration: NativeLinuxExecutorDeploymentConfigurationV2,
) -> LocalExecutorV2 | LocalExecutorV2Arm64:
    """Reconstruct and exactly recheck a persisted native executor config.

    Checker, runtime, system-read, and execution-root paths come from the
    supplied canonical record.  The normal executor constructor necessarily
    binds the current process's launcher Python and installed worker module;
    this function accepts those ambient package identities only when the
    resulting complete configuration bytes exactly equal the retained record.
    It performs no dependency discovery or path search.
    """

    selected = _require_exact_record(
        deployment_configuration,
        NativeLinuxExecutorDeploymentConfigurationV2,
        "native Linux deployment configuration",
    )
    configuration = selected.configuration
    architecture = configuration["architecture"]
    executor_type = (
        LocalExecutorV2 if architecture == "x86_64" else LocalExecutorV2Arm64
    )
    policy = LocalExecutorV2Policy(**dict(configuration["policy"]))
    bindings: dict[str, ExecutableBindingV2] = {}
    raw_bindings = configuration["executable_bindings"]
    for alias, raw in raw_bindings.items():
        executable = raw["executable"]
        runtime_reads = raw["runtime_read_paths"]
        runtime_executables = raw["runtime_execute_paths"]
        bindings[alias] = ExecutableBindingV2(
            path=Path(executable["path"]),
            digest=raw["declared_digest"],
            runtime_read_paths=tuple(Path(item["path"]) for item in runtime_reads),
            runtime_execute_paths=tuple(
                Path(item["path"]) for item in runtime_executables
            ),
            runtime_list_paths=tuple(
                Path(item["path"]) for item in raw["runtime_list_paths"]
            ),
        )
    try:
        executor = executor_type(
            executable_bindings=bindings,
            system_read_paths=tuple(
                Path(item["path"])
                for item in configuration["system_read_paths"]
            ),
            execution_roots=tuple(
                Path(item["path"]) for item in configuration["execution_roots"]
            ),
            policy=policy,
        )
        current_configuration = _deployment_configuration_from_executor(executor)
    except Exception as exc:
        raise VerificationDeploymentV2Error(
            "native executor cannot be reconstructed from the exact deployment record"
        ) from exc
    if current_configuration != selected:
        raise VerificationDeploymentV2Error(
            "reconstructed native executor differs from the retained deployment config"
        )
    return executor


def _decode_host_configuration(payload: bytes) -> dict[str, Any]:
    if type(payload) is not bytes or not payload or len(payload) > MAX_VERIFIER_CANDIDATE_V2_BYTES:
        raise VerificationDeploymentV2Error(
            "host adapter configuration bytes are absent or excessive"
        )
    try:
        decoded = json.loads(payload.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise VerificationDeploymentV2Error(
            "host adapter configuration is not strict JSON"
        ) from exc
    if type(decoded) is not dict or canonical_json_bytes(decoded) != payload:
        raise VerificationDeploymentV2Error(
            "host adapter configuration is not one canonical JSON object"
        )
    _require_json_bounds(decoded)
    return decoded


def _require_build_review_bundle(
    value: object,
    *,
    image_manifest: LinuxVerifierVMImageManifest,
) -> LinuxVerifierVMBuildReviewBundleV2:
    if type(value) is not LinuxVerifierVMBuildReviewBundleV2:
        raise VerificationDeploymentV2Error(
            "Mac candidate requires an exact LinuxVerifierVMBuildReviewBundleV2"
        )
    try:
        value.require_valid_digest()
        encoded = value.to_bytes()
        reparsed = LinuxVerifierVMBuildReviewBundleV2.from_bytes(encoded)
    except Exception as exc:
        raise VerificationDeploymentV2Error(
            "VM build-review bundle is malformed or internally inconsistent"
        ) from exc
    if reparsed != value:
        raise VerificationDeploymentV2Error(
            "VM build-review bundle is not its canonical exact record"
        )
    if value.image_manifest_digest != image_manifest.manifest_digest:
        raise VerificationDeploymentV2Error(
            "VM build-review bundle names a different final image manifest"
        )
    return value


def compose_mac_hosted_linux_vm_verifier_candidate_v2(
    *,
    profile_id: str,
    profile_version: int,
    host_adapter: MacOSLinuxVerifierVMHostAdapter,
    guest_bootstrap: LinuxVerifierVMGuestBootstrap,
    build_review_bundle: LinuxVerifierVMBuildReviewBundleV2,
    qualification_probe_alias: str,
    qualification_memory_bytes: int,
    validator_registry: ValidatorRegistry,
    acceptance_policy: AcceptancePolicy,
    operational_corpus_bundle: OperationalQualificationCorpusBundleV2,
    additional_component_digests: tuple[str, ...] = (),
) -> MacHostedLinuxVMVerifierCandidateV2:
    """Compose one exact current Darwin-host/Linux-guest candidate."""

    if type(profile_id) is not str or _PROFILE_ID_RE.fullmatch(profile_id) is None:
        raise VerificationDeploymentV2Error("profile_id is not canonical")
    if type(profile_version) is not int or profile_version < 1:
        raise VerificationDeploymentV2Error("profile_version must be positive")
    if type(host_adapter) is not MacOSLinuxVerifierVMHostAdapter:
        raise VerificationDeploymentV2Error(
            "Mac candidate requires an exact MacOSLinuxVerifierVMHostAdapter"
        )
    if type(guest_bootstrap) is not LinuxVerifierVMGuestBootstrap:
        raise VerificationDeploymentV2Error(
            "Mac candidate requires an exact LinuxVerifierVMGuestBootstrap"
        )
    reviewed_build = _require_build_review_bundle(
        build_review_bundle,
        image_manifest=host_adapter.image_manifest,
    )
    selected_policy, selected_registry = _require_policy_registry(
        acceptance_policy, validator_registry
    )
    probe_alias = _require_alias(
        qualification_probe_alias, field="qualification_probe_alias"
    )
    try:
        runtime = MacHostedLinuxVerifierRuntimeV2(
            host_adapter=host_adapter,
            guest_bootstrap=guest_bootstrap,
        )
    except Exception as exc:
        raise VerificationDeploymentV2Error(
            "Mac-hosted Linux VM topology is unavailable or drifted"
        ) from exc
    image = runtime.image_manifest
    if (
        type(host_adapter.image_manifest) is not LinuxVerifierVMImageManifest
        or image is not host_adapter.image_manifest
    ):
        raise VerificationDeploymentV2Error("host adapter image identity was substituted")
    try:
        exact_policy = LocalExecutorV2Policy(**dict(guest_bootstrap.executor_policy))
    except (TypeError, ValueError) as exc:
        raise VerificationDeploymentV2Error("guest executor policy is invalid") from exc
    if (
        type(qualification_memory_bytes) is not int
        or qualification_memory_bytes % (1024 * 1024)
        or not exact_policy.min_memory_bytes
        <= qualification_memory_bytes
        <= exact_policy.max_memory_bytes
        or qualification_memory_bytes
        > image.memory_bytes - MAX_VM_PROTOCOL_GUEST_OVERHEAD_BYTES
    ):
        raise VerificationDeploymentV2Error(
            "qualification memory is outside the exact guest and VM policy"
        )
    checker_digests = mac_hosted_linux_vm_operational_checker_digests(
        guest_bootstrap
    )
    operational_corpus, operational_checkers, reproduction_only_checkers = (
        _require_operational_corpus_for_candidate(
            corpus_bundle=operational_corpus_bundle,
            registry=selected_registry,
            policy=selected_policy,
            checker_identity_digests=checker_digests,
        )
    )
    _require_mac_operational_registry(
        corpus=operational_corpus,
        guest_bootstrap=guest_bootstrap,
    )
    expected_probe_commands = mac_hosted_linux_vm_qualification_command_specs_v2(
        executable_alias=probe_alias,
        executor_policy=exact_policy,
    )
    timeout_command = _mac_operational_timeout_command(operational_corpus)
    expected_probe_commands = tuple(
        sorted(
            (*expected_probe_commands, timeout_command),
            key=lambda item: item.command_spec_digest,
        )
    )
    observed_probe_commands = tuple(
        command
        for command in guest_bootstrap.command_registry.commands
        if command.stage is VerifierVMRunStage.QUALIFICATION_PROBE
    )
    if observed_probe_commands != expected_probe_commands:
        raise VerificationDeploymentV2Error(
            "guest qualification command registry differs from the fixed corpus"
        )
    core, domain = _component_partition(
        runtime_components={
            *runtime.required_profile_component_digests,
            mac_hosted_linux_verifier_runtime_v2_implementation_digest(),
        },
        checker_digests=checker_digests,
        registry=selected_registry,
        additional_component_digests=additional_component_digests,
    )
    profile = VerifierProfileV2(
        profile_id=profile_id,
        profile_version=profile_version,
        assurance_tier=VerifierAssuranceTier.BASELINE,
        operating_system=VerifierOperatingSystem.DARWIN,
        architecture=image.host_architecture,
        isolation_backend=MAC_HOSTED_LINUX_VERIFIER_ISOLATION_BACKEND,
        executor_interface_digest=local_executor_v2_interface_digest(),
        executor_implementation_digest=image.executor_implementation_digest,
        runner_implementation_digest=(
            mac_hosted_linux_verifier_runtime_v2_implementation_digest()
        ),
        critical_component_digests=tuple(sorted({*core, *domain})),
        toolchain_manifest_digest=image.toolchain_manifest_digest,
        checker_identity_digests=checker_digests,
        validator_registry_digest=selected_registry.digest,
        verification_policy_digest=selected_policy.digest,
        isolation_policy_digest=mac_hosted_linux_vm_isolation_policy_digest(
            image, guest_bootstrap
        ),
        resource_policy_digest=mac_hosted_linux_vm_resource_policy_digest(
            image, guest_bootstrap
        ),
        network_policy_digest=mac_hosted_linux_vm_network_policy_digest(image),
        required_capabilities=BASELINE_VERIFIER_CAPABILITIES,
    ).with_digest()
    host_configuration = _decode_host_configuration(host_adapter.configuration_bytes)
    return MacHostedLinuxVMVerifierCandidateV2(
        profile=profile,
        image_manifest=image,
        guest_bootstrap=guest_bootstrap,
        host_configuration=host_configuration,
        host_configuration_digest=host_adapter.configuration_digest,
        build_review_bundle_digest=reviewed_build.bundle_digest,
        validator_registry=selected_registry,
        acceptance_policy=selected_policy,
        operational_corpus_digest=operational_corpus.corpus_digest,
        operational_validator_checker_identity_digests=operational_checkers,
        reproduction_only_checker_identity_digests=reproduction_only_checkers,
        reproducer_executable_bindings=(
            operational_corpus.reproducer_executable_bindings
        ),
        operational_timeout_command_spec_digest=(
            timeout_command.command_spec_digest
        ),
        operational_timeout_executable_alias=(
            operational_corpus.timeout_control_executable_alias
        ),
        operational_timeout_seconds=operational_corpus.timeout_control_seconds,
        operational_timeout_memory_bytes=(
            operational_corpus.timeout_control_memory_bytes
        ),
        qualification_probe_alias=probe_alias,
        qualification_memory_bytes=qualification_memory_bytes,
        core_component_digests=core,
        domain_component_digests=domain,
    ).with_digest()


def _require_exact_candidate(value: object, expected: type[StrictModel]):
    if type(value) is not expected:
        raise VerificationDeploymentV2Error(
            f"candidate must be an exact {expected.__name__}"
        )
    try:
        value.require_valid_digest()  # type: ignore[union-attr]
    except (AttributeError, TypeError, ValueError) as exc:
        raise VerificationDeploymentV2Error(
            "candidate content identity is invalid"
        ) from exc
    return value


def _recompose_native_candidate(
    candidate: NativeLinuxVerifierCandidateV2,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64,
    operational_corpus_bundle: OperationalQualificationCorpusBundleV2,
) -> NativeLinuxVerifierCandidateV2:
    return compose_native_linux_verifier_candidate_v2(
        profile_id=candidate.profile.profile_id,
        profile_version=candidate.profile.profile_version,
        executor=executor,
        environment_manifest=candidate.environment_manifest,
        checker_executable_aliases=candidate.checker_executable_aliases,
        qualification_probe_alias=candidate.qualification_probe_alias,
        validator_registry=candidate.validator_registry,
        acceptance_policy=candidate.acceptance_policy,
        operational_corpus_bundle=operational_corpus_bundle,
        additional_component_digests=candidate.domain_component_digests,
    )


def run_and_export_native_linux_qualification_evidence_v2(
    *,
    candidate: NativeLinuxVerifierCandidateV2,
    executor: LocalExecutorV2 | LocalExecutorV2Arm64 | None = None,
    qualification_root: Path,
    operational_corpus_bundle: OperationalQualificationCorpusBundleV2,
    archive_path: Path | None = None,
) -> QualificationBundleArchiveV2:
    """Run and optionally persist evidence; never issue a deployment review."""

    selected = _require_exact_candidate(candidate, NativeLinuxVerifierCandidateV2)
    selected_executor = (
        reconstruct_native_linux_executor_v2(selected.deployment_configuration)
        if executor is None
        else _exact_executor(executor)
    )
    current_configuration = _deployment_configuration_from_executor(
        selected_executor
    )
    if current_configuration != selected.deployment_configuration:
        raise VerificationDeploymentV2Error(
            "live native executor differs from the retained deployment config"
        )
    operational_corpus = _require_operational_corpus_for_candidate(
        corpus_bundle=operational_corpus_bundle,
        registry=selected.validator_registry,
        policy=selected.acceptance_policy,
        checker_identity_digests=selected.profile.checker_identity_digests,
    )[0]
    if operational_corpus.corpus_digest != selected.operational_corpus_digest:
        raise VerificationDeploymentV2Error(
            "live operational corpus differs from the frozen native candidate"
        )
    recomposed = _recompose_native_candidate(
        selected,
        selected_executor,
        operational_corpus_bundle,
    )
    if recomposed != selected:
        raise VerificationDeploymentV2Error(
            "live native deployment differs from the frozen candidate"
        )
    try:
        operational_bundle = run_operational_qualification_v2(
            corpus_bundle=operational_corpus_bundle,
            profile=selected.profile,
            environment_manifest=selected.environment_manifest,
            executor=selected_executor,
            qualification_root=qualification_root,
        )
        bundle = run_verification_qualification_v2(
            profile=selected.profile,
            environment_manifest=selected.environment_manifest,
            executor=selected_executor,
            qualification_root=qualification_root,
            checker_executable_aliases=selected.checker_executable_aliases,
            probe_executable_alias=selected.qualification_probe_alias,
            operational_qualification_bundle=operational_bundle,
        )
        archive = export_qualification_bundle_archive_v2(bundle)
        if archive_path is not None:
            write_qualification_bundle_archive_v2(archive_path, archive)
    except Exception as exc:
        if isinstance(exc, VerificationDeploymentV2Error):
            raise
        raise VerificationDeploymentV2Error(
            "native Linux qualification evidence run or export failed"
        ) from exc
    return archive


def _recompose_mac_candidate(
    candidate: MacHostedLinuxVMVerifierCandidateV2,
    adapter: MacOSLinuxVerifierVMHostAdapter,
    build_review_bundle: LinuxVerifierVMBuildReviewBundleV2,
    operational_corpus_bundle: OperationalQualificationCorpusBundleV2,
) -> MacHostedLinuxVMVerifierCandidateV2:
    return compose_mac_hosted_linux_vm_verifier_candidate_v2(
        profile_id=candidate.profile.profile_id,
        profile_version=candidate.profile.profile_version,
        host_adapter=adapter,
        guest_bootstrap=candidate.guest_bootstrap,
        build_review_bundle=build_review_bundle,
        qualification_probe_alias=candidate.qualification_probe_alias,
        qualification_memory_bytes=candidate.qualification_memory_bytes,
        validator_registry=candidate.validator_registry,
        acceptance_policy=candidate.acceptance_policy,
        operational_corpus_bundle=operational_corpus_bundle,
        additional_component_digests=candidate.domain_component_digests,
    )


def run_and_export_mac_hosted_linux_vm_qualification_evidence_v2(
    *,
    candidate: MacHostedLinuxVMVerifierCandidateV2,
    host_adapter: MacOSLinuxVerifierVMHostAdapter,
    build_review_bundle: LinuxVerifierVMBuildReviewBundleV2,
    operational_corpus_bundle: OperationalQualificationCorpusBundleV2,
    portable_lifecycle_regression_evidence_payloads: tuple[bytes, ...] = (),
    archive_path: Path | None = None,
) -> QualificationBundleArchiveV2:
    """Run and optionally persist Mac/Linux-VM evidence without authority."""

    selected = _require_exact_candidate(
        candidate, MacHostedLinuxVMVerifierCandidateV2
    )
    recomposed = _recompose_mac_candidate(
        selected,
        host_adapter,
        build_review_bundle,
        operational_corpus_bundle,
    )
    if recomposed != selected:
        raise VerificationDeploymentV2Error(
            "live Mac-hosted Linux VM deployment differs from the frozen candidate"
        )
    try:
        operational_bundle = (
            run_mac_hosted_linux_vm_operational_qualification_v2(
                corpus_bundle=operational_corpus_bundle,
                profile=selected.profile,
                host_adapter=host_adapter,
                guest_bootstrap=selected.guest_bootstrap,
            )
        )
        bundle = run_mac_hosted_linux_vm_qualification_v2(
            profile=selected.profile,
            host_adapter=host_adapter,
            guest_bootstrap=selected.guest_bootstrap,
            operational_qualification_bundle=operational_bundle,
            qualification_probe_alias=selected.qualification_probe_alias,
            memory_bytes=selected.qualification_memory_bytes,
            require_live_lifecycle=True,
            portable_lifecycle_regression_evidence_payloads=(
                portable_lifecycle_regression_evidence_payloads
            ),
        )
        archive = export_qualification_bundle_archive_v2(bundle)
        if archive_path is not None:
            write_qualification_bundle_archive_v2(archive_path, archive)
    except Exception as exc:
        if isinstance(exc, VerificationDeploymentV2Error):
            raise
        raise VerificationDeploymentV2Error(
            "Mac-hosted Linux VM qualification evidence run or export failed"
        ) from exc
    return archive


def verifier_candidate_v2_bytes(candidate: VerifierCandidateV2) -> bytes:
    """Return one candidate's exact canonical bytes after full validation."""

    if type(candidate) not in (
        NativeLinuxVerifierCandidateV2,
        MacHostedLinuxVMVerifierCandidateV2,
    ):
        raise VerificationDeploymentV2Error(
            "candidate serialization requires one exact supported V2 type"
        )
    try:
        candidate.require_valid_digest()
        decoded = candidate.to_dict()
        _require_json_bounds(decoded)
        payload = canonical_json_bytes(decoded)
    except Exception as exc:
        raise VerificationDeploymentV2Error(
            "candidate cannot be serialized safely"
        ) from exc
    if not payload or len(payload) > MAX_VERIFIER_CANDIDATE_V2_BYTES:
        raise VerificationDeploymentV2Error(
            "candidate serialization exceeds its byte boundary"
        )
    return payload


def _unique_object(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate verifier-candidate JSON key")
        result[key] = value
    return result


def _bounded_int(value: str) -> int:
    if len(value) > 32:
        raise ValueError("verifier-candidate integer exceeds its boundary")
    return int(value)


def _reject_float(value: str) -> float:
    raise ValueError(f"verifier-candidate JSON cannot contain float {value!r}")


def _reject_constant(value: str) -> None:
    raise ValueError(f"verifier-candidate JSON constant is invalid: {value!r}")


def _require_json_bounds(value: object) -> None:
    items = 0

    def visit(current: object, depth: int) -> None:
        nonlocal items
        if depth > _MAX_JSON_DEPTH:
            raise VerificationDeploymentV2Error(
                "verifier-candidate JSON exceeds its depth boundary"
            )
        items += 1
        if items > _MAX_JSON_ITEMS:
            raise VerificationDeploymentV2Error(
                "verifier-candidate JSON exceeds its item boundary"
            )
        if type(current) is dict:
            for key, item in current.items():
                if type(key) is not str:
                    raise VerificationDeploymentV2Error(
                        "verifier-candidate JSON has a non-string key"
                    )
                visit(item, depth + 1)
        elif type(current) is list:
            for item in current:
                visit(item, depth + 1)
        elif current is not None and type(current) not in (str, int, bool):
            raise VerificationDeploymentV2Error(
                "verifier-candidate JSON contains an unsupported scalar"
            )

    visit(value, 0)


def _require_raw_json_bounds(payload: bytes) -> None:
    """Reject excessive structure before the recursive stdlib decoder runs."""

    depth = 0
    structural_tokens = 0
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
            structural_tokens += 1
            if depth > _MAX_JSON_DEPTH + 1:
                raise VerificationDeploymentV2Error(
                    "verifier-candidate JSON exceeds its depth boundary"
                )
        elif byte in (0x7D, 0x5D):  # } ]
            depth -= 1
            if depth < 0:
                return  # The strict decoder will report malformed JSON.
        elif byte in (0x3A, 0x2C):  # : ,
            structural_tokens += 1
        if structural_tokens > 2 * _MAX_JSON_ITEMS:
            raise VerificationDeploymentV2Error(
                "verifier-candidate JSON exceeds its structural boundary"
            )


def parse_verifier_candidate_v2(payload: bytes) -> VerifierCandidateV2:
    """Strictly parse one canonical authority-inert candidate record."""

    if (
        type(payload) is not bytes
        or not payload
        or len(payload) > MAX_VERIFIER_CANDIDATE_V2_BYTES
    ):
        raise VerificationDeploymentV2Error(
            "verifier-candidate payload is absent or excessive"
        )
    _require_raw_json_bounds(payload)
    try:
        decoded = json.loads(
            payload.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_int=_bounded_int,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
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
        raise VerificationDeploymentV2Error(
            "verifier-candidate payload is not strict UTF-8 JSON"
        ) from exc
    _require_json_bounds(decoded)
    if type(decoded) is not dict or canonical_json_bytes(decoded) != payload:
        raise VerificationDeploymentV2Error(
            "verifier-candidate payload is not one canonical JSON object"
        )
    record_type = decoded.get("record_type")
    record_class: type[NativeLinuxVerifierCandidateV2] | type[
        MacHostedLinuxVMVerifierCandidateV2
    ]
    if record_type == NATIVE_LINUX_VERIFIER_CANDIDATE_V2_RECORD_TYPE:
        record_class = NativeLinuxVerifierCandidateV2
    elif record_type == MAC_HOSTED_LINUX_VM_VERIFIER_CANDIDATE_V2_RECORD_TYPE:
        record_class = MacHostedLinuxVMVerifierCandidateV2
    else:
        raise VerificationDeploymentV2Error(
            "verifier-candidate record type is unsupported"
        )
    try:
        candidate = record_class.from_dict(decoded)
    except Exception as exc:
        raise VerificationDeploymentV2Error(
            "verifier-candidate record is malformed or misbound"
        ) from exc
    if type(candidate) is not record_class:
        raise VerificationDeploymentV2Error(
            "verifier-candidate parser returned an inexact type"
        )
    return candidate


def _candidate_path(path: object) -> tuple[Path, str, os.stat_result]:
    if (
        type(path) is not type(Path())
        or not path.is_absolute()
        or path.as_posix().startswith("//")
        or path.name in {"", ".", ".."}
    ):
        raise VerificationDeploymentV2Error(
            "verifier-candidate path must be one exact absolute pathlib.Path"
        )
    try:
        parent = path.parent.resolve(strict=True)
        metadata = parent.stat(follow_symlinks=False)
    except OSError as exc:
        raise VerificationDeploymentV2Error(
            "verifier-candidate parent directory is unavailable"
        ) from exc
    if not stat.S_ISDIR(metadata.st_mode):
        raise VerificationDeploymentV2Error(
            "verifier-candidate parent is not a directory"
        )
    return parent, path.name, metadata


def _candidate_parent_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_uid,
        metadata.st_gid,
    )


def _require_safe_candidate_parent(
    metadata: os.stat_result,
    *,
    require_current_owner: bool,
) -> None:
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid not in {0, os.geteuid()}
        or metadata.st_mode & 0o022
        or (require_current_owner and metadata.st_uid != os.geteuid())
    ):
        owner = "current-user-owned and " if require_current_owner else "trusted and "
        raise VerificationDeploymentV2Error(
            f"verifier-candidate parent must be {owner}not shared-writable"
        )


def _open_parent(
    path: object,
    *,
    require_current_owner: bool = False,
) -> tuple[Path, str, int, tuple[int, ...]]:
    parent, name, expected = _candidate_path(path)
    _require_safe_candidate_parent(
        expected,
        require_current_owner=require_current_owner,
    )
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(parent, flags)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="verifier-candidate parent",
        )
        observed = os.fstat(descriptor)
        _require_safe_candidate_parent(
            observed,
            require_current_owner=require_current_owner,
        )
        if _candidate_parent_identity(observed) != _candidate_parent_identity(
            expected
        ):
            raise VerificationDeploymentV2Error(
                "verifier-candidate parent identity changed while it was opened"
            )
    except VerificationDeploymentV2Error:
        if descriptor is not None:
            os.close(descriptor)
        raise
    except OSError as exc:
        if descriptor is not None:
            os.close(descriptor)
        raise VerificationDeploymentV2Error(
            "verifier-candidate parent cannot be opened safely"
        ) from exc
    return parent, name, descriptor, _candidate_parent_identity(observed)


def _require_candidate_parent_stable(
    parent: Path,
    descriptor: int,
    expected_identity: tuple[int, ...],
    *,
    require_current_owner: bool,
) -> None:
    try:
        by_path = parent.stat(follow_symlinks=False)
        by_descriptor = os.fstat(descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="verifier-candidate parent",
        )
    except OSError as exc:
        raise VerificationDeploymentV2Error(
            "verifier-candidate parent identity became unavailable"
        ) from exc
    _require_safe_candidate_parent(
        by_path,
        require_current_owner=require_current_owner,
    )
    _require_safe_candidate_parent(
        by_descriptor,
        require_current_owner=require_current_owner,
    )
    if (
        _candidate_parent_identity(by_path) != expected_identity
        or _candidate_parent_identity(by_descriptor) != expected_identity
    ):
        raise VerificationDeploymentV2Error(
            "verifier-candidate parent path was substituted"
        )


def _stable_identity(metadata: os.stat_result) -> tuple[int, ...]:
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_nlink,
        metadata.st_uid,
        metadata.st_gid,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _require_safe_candidate_file(metadata: os.stat_result) -> None:
    if (
        not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid not in {0, os.geteuid()}
        or metadata.st_nlink != 1
        or stat.S_IMODE(metadata.st_mode) != 0o400
        or not 0 < metadata.st_size <= MAX_VERIFIER_CANDIDATE_V2_BYTES
    ):
        raise VerificationDeploymentV2Error(
            "verifier-candidate file must be one trusted-owner mode-0400 "
            "single-link regular inode within bounds"
        )


def write_verifier_candidate_v2(path: Path, candidate: VerifierCandidateV2) -> Path:
    """Commit one candidate through a non-destructive mode-0400 gate."""

    payload = verifier_candidate_v2_bytes(candidate)
    parent, name, parent_fd, parent_identity = _open_parent(
        path,
        require_current_owner=True,
    )
    try:
        publish_mode_gated_file_v2(
            parent_descriptor=parent_fd,
            name=name,
            payload=payload,
            maximum_bytes=MAX_VERIFIER_CANDIDATE_V2_BYTES,
            label="verifier-candidate",
            require_parent_stable=lambda: _require_candidate_parent_stable(
                parent,
                parent_fd,
                parent_identity,
                require_current_owner=True,
            ),
        )
    except ModeGatedPublicationV2Error as exc:
        if isinstance(exc.__cause__, FileExistsError):
            raise VerificationDeploymentV2Error(
                "verifier-candidate target already exists"
            ) from exc
        if exc.commit_may_be_visible:
            raise VerificationDeploymentV2Error(
                "verifier-candidate commit outcome is ambiguous; the final "
                "target was preserved and requires independent verification"
            ) from exc
        if exc.target_created:
            raise VerificationDeploymentV2Error(
                "verifier-candidate publication failed before commit; its "
                "mode-0600 incomplete target was preserved"
            ) from exc
        if isinstance(exc.__cause__, VerificationDeploymentV2Error):
            raise exc.__cause__ from exc
        raise VerificationDeploymentV2Error(
            "verifier-candidate target could not be written safely"
        ) from exc
    finally:
        try:
            os.close(parent_fd)
        except OSError:
            # Publication has either committed or retained an explicit
            # incomplete/ambiguous final name.  Closing this read-only parent
            # capability cannot safely change that outcome.
            pass
    return parent / name


def read_verifier_candidate_v2(path: Path) -> VerifierCandidateV2:
    """Read one committed, trusted-owner candidate under pinned custody."""

    parent, name, parent_fd, parent_identity = _open_parent(path)
    descriptor: int | None = None
    try:
        try:
            named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        except OSError as exc:
            raise VerificationDeploymentV2Error(
                "verifier-candidate file is unavailable"
            ) from exc
        _require_safe_candidate_file(named)
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        descriptor = os.open(name, flags, dir_fd=parent_fd)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="verifier candidate",
        )
        before = os.fstat(descriptor)
        _require_safe_candidate_file(before)
        if (
            (before.st_dev, before.st_ino) != (named.st_dev, named.st_ino)
        ):
            raise VerificationDeploymentV2Error(
                "verifier-candidate path changed while opening"
            )
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, _READ_CHUNK_BYTES))
            if not chunk:
                raise VerificationDeploymentV2Error(
                    "verifier-candidate file ended early"
                )
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise VerificationDeploymentV2Error(
                "verifier-candidate file grew while being read"
            )
        after = os.fstat(descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="verifier candidate",
        )
        if _stable_identity(before) != _stable_identity(after):
            raise VerificationDeploymentV2Error(
                "verifier-candidate file changed while being read"
            )
        candidate = parse_verifier_candidate_v2(b"".join(chunks))
        final_descriptor = os.fstat(descriptor)
        require_no_extended_darwin_acl_v2(
            descriptor,
            label="verifier candidate",
        )
        final_named = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        _require_safe_candidate_file(final_named)
        if (
            _stable_identity(final_descriptor) != _stable_identity(after)
            or _stable_identity(final_named) != _stable_identity(final_descriptor)
        ):
            raise VerificationDeploymentV2Error(
                "verifier-candidate path changed while being parsed"
            )
        _require_candidate_parent_stable(
            parent,
            parent_fd,
            parent_identity,
            require_current_owner=False,
        )
        return candidate
    except VerificationDeploymentV2Error:
        raise
    except OSError as exc:
        raise VerificationDeploymentV2Error(
            "verifier-candidate file cannot be read safely"
        ) from exc
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                # Both capabilities are read-only. A cleanup-only close error
                # must not replace the established parse/custody result.
                pass
        try:
            os.close(parent_fd)
        except OSError:
            pass


__all__ = [
    "MAC_HOSTED_LINUX_VM_VERIFIER_CANDIDATE_V2_RECORD_TYPE",
    "MAX_VERIFIER_CANDIDATE_V2_BYTES",
    "MacHostedLinuxVMVerifierCandidateV2",
    "NATIVE_LINUX_VERIFIER_CANDIDATE_V2_RECORD_TYPE",
    "NATIVE_LINUX_EXECUTOR_DEPLOYMENT_CONFIGURATION_V2_RECORD_TYPE",
    "NativeLinuxExecutorDeploymentConfigurationV2",
    "NativeLinuxVerifierCandidateV2",
    "VERIFIER_CANDIDATE_V2_AUTHORITY_EFFECT",
    "VerificationDeploymentV2Error",
    "capture_native_linux_verifier_candidate_v2",
    "compose_mac_hosted_linux_vm_verifier_candidate_v2",
    "compose_native_linux_verifier_candidate_v2",
    "parse_verifier_candidate_v2",
    "read_verifier_candidate_v2",
    "reconstruct_native_linux_executor_v2",
    "run_and_export_mac_hosted_linux_vm_qualification_evidence_v2",
    "run_and_export_native_linux_qualification_evidence_v2",
    "verifier_candidate_v2_bytes",
    "write_verifier_candidate_v2",
]
