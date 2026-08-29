"""Coordinator-only bootstrap for one exact production verifier deployment.

This module composes the already strict authority, deployment, and runtime
boundaries.  It does not author reviews, approvals, revocations, or authority
state.  In particular, authenticated state key bytes are accepted only for one
verification operation and are not retained by the returned bootstrap object.

The detached checkpoint digest supplied to bootstrap/refresh is expected to
come from a rollback-independent newest-head mechanism.  Comparing it here is
what prevents a caller from accidentally accepting an older, internally
authentic snapshot/checkpoint pair.  Establishing and durably advancing that
external head remains the authority controller's responsibility.
"""

from __future__ import annotations

from dataclasses import dataclass
import hmac
from pathlib import Path
import threading
from types import MappingProxyType
from typing import Iterable, Mapping, TypeAlias
import weakref

from .canonical import canonical_json_bytes, validate_digest
from .errors import IntegrityError
from .verification_authority import (
    ActiveVerifierV2,
    VerifierApprovalV3,
    VerifierAuthorityResolverV2,
    VerifierProfileV2,
    VerifierRevocationV3,
)
from .verification_authority_ingestion_v2 import (
    VerifierAuthorityRecordV2,
    assemble_verifier_authority_resolver_v2,
    verifier_authority_record_v2_bytes,
)
from .verification_authority_state_v2 import (
    TrustedVerifierAuthorityStateStoreV3,
    create_trusted_verifier_authority_state_store_v3,
    parse_verifier_authority_state_checkpoint_v3,
    require_trusted_verifier_authority_state_store_v3,
    verify_verifier_authority_state_v3,
)
from .verification_deployment_review_v2 import ReviewedVerifierDeploymentV4
from .verification_native_darwin_deployment_v2 import (
    NativeDarwinVerifierCandidateV2,
    ReviewedNativeDarwinVerifierDeploymentV1,
    reconstruct_native_darwin_executor_v2,
)
from .verification_deployment_v2 import (
    MacHostedLinuxVMVerifierCandidateV2,
    NativeLinuxVerifierCandidateV2,
    reconstruct_native_linux_executor_v2,
)
from .verification_runtime_v2 import (
    ProductionVerifierRuntimeV2,
    RawVerifierExecutionV2,
    VerifierRunConfigurationV2,
)
from .verification_vm_runtime_v2 import MacHostedLinuxVerifierRuntimeV2
from .verifier_vm import VerifierVMRunStage
from .verifier_vm_runner import (
    LinuxVerifierVMHostPaths,
    MacOSLinuxVerifierVMHostAdapter,
)


class VerificationProductionBootstrapV2Error(IntegrityError):
    """Persisted authority or deployment inputs cannot form a live runtime."""


ReviewedVerifierDeploymentV2: TypeAlias = (
    ReviewedVerifierDeploymentV4 | ReviewedNativeDarwinVerifierDeploymentV1
)


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise VerificationProductionBootstrapV2Error(
            f"{label} must be one canonical SHA-256 digest"
        ) from exc


def _materialize_exact(
    values: object,
    *,
    label: str,
    maximum: int,
) -> tuple[object, ...]:
    if isinstance(values, (str, bytes, Mapping)):
        raise VerificationProductionBootstrapV2Error(
            f"{label} must be a bounded iterable"
        )
    try:
        iterator = iter(values)  # type: ignore[arg-type]
    except TypeError as exc:
        raise VerificationProductionBootstrapV2Error(
            f"{label} must be a bounded iterable"
        ) from exc
    result: list[object] = []
    try:
        for value in iterator:
            if len(result) >= maximum:
                raise VerificationProductionBootstrapV2Error(
                    f"{label} exceeds its input-count boundary"
                )
            result.append(value)
    except VerificationProductionBootstrapV2Error:
        raise
    except Exception as exc:
        raise VerificationProductionBootstrapV2Error(
            f"{label} could not be materialized safely"
        ) from exc
    return tuple(result)


def _exact_records(
    values: Iterable[VerifierAuthorityRecordV2],
) -> tuple[VerifierAuthorityRecordV2, ...]:
    raw = _materialize_exact(values, label="authority records", maximum=20_000)
    result: list[VerifierAuthorityRecordV2] = []
    seen: set[str] = set()
    for value in raw:
        try:
            payload = verifier_authority_record_v2_bytes(
                value  # type: ignore[arg-type]
            )
            digest = getattr(value, type(value).IDENTITY_FIELD)
        except Exception as exc:
            raise VerificationProductionBootstrapV2Error(
                "authority records contain a malformed or mutated record"
            ) from exc
        if type(payload) is not bytes or digest in seen:
            raise VerificationProductionBootstrapV2Error(
                "authority records contain a duplicate identity"
            )
        seen.add(digest)
        result.append(value)  # type: ignore[arg-type]
    return tuple(result)


def _exact_reviews(
    values: Iterable[ReviewedVerifierDeploymentV2],
) -> tuple[ReviewedVerifierDeploymentV2, ...]:
    raw = _materialize_exact(values, label="deployment reviews", maximum=4096)
    result: list[ReviewedVerifierDeploymentV2] = []
    seen: set[str] = set()
    for value in raw:
        review_type = type(value)
        if review_type not in (
            ReviewedVerifierDeploymentV4,
            ReviewedNativeDarwinVerifierDeploymentV1,
        ):
            raise VerificationProductionBootstrapV2Error(
                "deployment reviews contain an inexact generation"
            )
        try:
            value.require_valid_digest()
            rebuilt = review_type.from_dict(value.to_dict())
        except Exception as exc:
            raise VerificationProductionBootstrapV2Error(
                "deployment reviews contain a malformed or mutated record"
            ) from exc
        if (
            type(rebuilt) is not review_type
            or rebuilt != value
            or value.deployment_review_digest in seen
        ):
            raise VerificationProductionBootstrapV2Error(
                "deployment reviews contain a duplicate or noncanonical identity"
            )
        seen.add(value.deployment_review_digest)
        result.append(value)  # type: ignore[arg-type]
    return tuple(result)


def _rebuild_exact_run_configuration(
    run: VerifierRunConfigurationV2,
) -> VerifierRunConfigurationV2:
    """Rebuild an exact run policy to detect hostile field mutation."""

    if type(run) is not VerifierRunConfigurationV2:
        raise VerificationProductionBootstrapV2Error(
            "prepared execution carries an inexact run configuration"
        )
    try:
        rebuilt = VerifierRunConfigurationV2(
            command=run.command,
            timeout_seconds=run.timeout_seconds,
            memory_bytes=run.memory_bytes,
            process_limit=run.process_limit,
            network_policy=run.network_policy,
            max_stdout_bytes=run.max_stdout_bytes,
            max_stderr_bytes=run.max_stderr_bytes,
            max_output_file_bytes=run.max_output_file_bytes,
            max_aggregate_output_bytes=run.max_aggregate_output_bytes,
            max_output_entries=run.max_output_entries,
            request_environment=run.request_environment,
            cache_policy=run.cache_policy,
            fresh_nonce_required=run.fresh_nonce_required,
        )
    except Exception as exc:
        raise VerificationProductionBootstrapV2Error(
            "prepared run configuration is malformed or mutated"
        ) from exc
    if rebuilt != run:
        raise VerificationProductionBootstrapV2Error(
            "prepared run configuration is not its exact canonical value"
        )
    return rebuilt


def _exact_prepared_run_configuration(
    active: ActiveVerifierV2,
    run: VerifierRunConfigurationV2,
) -> VerifierRunConfigurationV2:
    """Rebuild and rebind the run policy immediately before execution."""

    if type(active) is not ActiveVerifierV2:
        raise VerificationProductionBootstrapV2Error(
            "prepared execution carries an inexact authority capability"
        )
    rebuilt = _rebuild_exact_run_configuration(run)
    try:
        expected = _digest(
            active.approval.run_configuration_digest,
            "active verifier run_configuration_digest",
        )
    except (AttributeError, TypeError, ValueError) as exc:
        raise VerificationProductionBootstrapV2Error(
            "prepared authority capability is malformed or mutated"
        ) from exc
    if not hmac.compare_digest(rebuilt.digest, expected):
        raise VerificationProductionBootstrapV2Error(
            "prepared run configuration differs from the resolved approval"
        )
    return rebuilt


@dataclass(frozen=True, slots=True)
class ProductionVerifierExecutionResultV2:
    """One live runtime result and the exact finalized authority capability."""

    raw_execution: RawVerifierExecutionV2
    active_verifier: ActiveVerifierV2


@dataclass(frozen=True, slots=True)
class PreparedNativeVerifierExecutionV2:
    """A one-use native Linux or Darwin run with a resolved approval."""

    runtime: ProductionVerifierRuntimeV2
    active_verifier: ActiveVerifierV2
    run_configuration: VerifierRunConfigurationV2

    def execute(
        self,
        *,
        subject_digest: str,
        stage: str,
        inputs: tuple[tuple[str, bytes, str], ...],
    ) -> ProductionVerifierExecutionResultV2:
        run = _exact_prepared_run_configuration(
            self.active_verifier,
            self.run_configuration,
        )
        raw = self.runtime.execute(
            self.active_verifier,
            subject_digest=subject_digest,
            stage=stage,
            command=run.command,
            inputs=inputs,
            timeout_seconds=run.timeout_seconds,
            memory_bytes=run.memory_bytes,
            request_environment=dict(run.request_environment),
        )
        return ProductionVerifierExecutionResultV2(
            raw_execution=raw,
            active_verifier=self.active_verifier,
        )


@dataclass(frozen=True, slots=True)
class PreparedMacOSVMVerifierExecutionV2:
    """A one-use Mac-hosted VM run with an already resolved approval."""

    runtime: MacHostedLinuxVerifierRuntimeV2
    active_verifier: ActiveVerifierV2
    run_configuration: VerifierRunConfigurationV2
    vm_stage: VerifierVMRunStage
    command_spec_digest: str

    def execute(
        self,
        *,
        subject_digest: str,
        stage: str,
        inputs: tuple[tuple[str, bytes, str], ...],
    ) -> ProductionVerifierExecutionResultV2:
        run = _exact_prepared_run_configuration(
            self.active_verifier,
            self.run_configuration,
        )
        raw = self.runtime.execute(
            self.active_verifier,
            subject_digest=subject_digest,
            stage=stage,
            vm_stage=self.vm_stage,
            command_spec_digest=self.command_spec_digest,
            inputs=inputs,
            timeout_seconds=run.timeout_seconds,
            memory_bytes=run.memory_bytes,
        )
        return ProductionVerifierExecutionResultV2(
            raw_execution=raw,
            active_verifier=self.active_verifier,
        )


_PRODUCTION_BOOTSTRAP_FACTORY_TOKEN = object()


@dataclass(slots=True)
class _ProductionBootstrapIdentitySealV2:
    reference: weakref.ReferenceType[object]
    fields: tuple[tuple[str, object], ...]
    authority_id: str
    resolver: VerifierAuthorityResolverV2
    state_store: TrustedVerifierAuthorityStateStoreV3


_PRODUCTION_BOOTSTRAP_LOCK = threading.RLock()
_PRODUCTION_BOOTSTRAPS: dict[int, _ProductionBootstrapIdentitySealV2] = {}
_PRODUCTION_BOOTSTRAP_SEALED_FIELDS = (
    "_approval_by_digest",
    "_approval_digests",
    "_authority_id",
    "_profile_by_digest",
    "_record_digests",
    "_resolver",
    "_revocation_by_digest",
    "_revocation_digests",
    "_review_by_digest",
    "_state_store",
)


def _register_production_bootstrap_v2(
    bootstrap: ProductionVerifierAuthorityBootstrapV2,
) -> None:
    identity = id(bootstrap)

    def discard(reference: weakref.ReferenceType[object]) -> None:
        with _PRODUCTION_BOOTSTRAP_LOCK:
            current = _PRODUCTION_BOOTSTRAPS.get(identity)
            if current is not None and current.reference is reference:
                del _PRODUCTION_BOOTSTRAPS[identity]

    reference = weakref.ref(bootstrap, discard)
    seal = _ProductionBootstrapIdentitySealV2(
        reference=reference,
        fields=tuple(
            (field, getattr(bootstrap, field))
            for field in _PRODUCTION_BOOTSTRAP_SEALED_FIELDS
        ),
        authority_id=bootstrap._authority_id,
        resolver=bootstrap._resolver,
        state_store=bootstrap._state_store,
    )
    with _PRODUCTION_BOOTSTRAP_LOCK:
        existing = _PRODUCTION_BOOTSTRAPS.get(identity)
        if existing is not None and existing.reference() is not None:
            raise AssertionError("live production-bootstrap identity collision")
        _PRODUCTION_BOOTSTRAPS[identity] = seal


def _require_production_bootstrap_integrity_v2(
    value: object,
) -> ProductionVerifierAuthorityBootstrapV2:
    if type(value) is not ProductionVerifierAuthorityBootstrapV2:
        raise VerificationProductionBootstrapV2Error(
            "production bootstrap has an inexact type"
        )
    with _PRODUCTION_BOOTSTRAP_LOCK:
        seal = _PRODUCTION_BOOTSTRAPS.get(id(value))
        if seal is None or seal.reference() is not value:
            raise VerificationProductionBootstrapV2Error(
                "production bootstrap was not created by authenticated bootstrap"
            )
        for field, expected in seal.fields:
            observed = getattr(value, field, None)
            if field == "_authority_id":
                valid = type(observed) is str and observed == expected
            else:
                valid = observed is expected
            if not valid:
                raise VerificationProductionBootstrapV2Error(
                    f"production bootstrap {field.removeprefix('_')} was substituted"
                )
        try:
            seal.resolver._require_authority_state_store_identity(seal.state_store)
            if seal.state_store.authority_id != seal.authority_id:
                raise VerificationProductionBootstrapV2Error(
                    "production bootstrap authority domain was substituted"
                )
        except VerificationProductionBootstrapV2Error:
            raise
        except Exception as exc:
            raise VerificationProductionBootstrapV2Error(
                "production bootstrap resolver/state-store binding is invalid"
            ) from exc
        return value


class ProductionVerifierAuthorityBootstrapV2:
    """Authenticated authority state plus exact materialized deployment inputs."""

    __slots__ = (
        "_approval_by_digest",
        "_approval_digests",
        "_authority_id",
        "_profile_by_digest",
        "_record_digests",
        "_resolver",
        "_revocation_by_digest",
        "_revocation_digests",
        "_review_by_digest",
        "_state_store",
        "__weakref__",
    )

    def __init__(
        self,
        *,
        records: tuple[VerifierAuthorityRecordV2, ...],
        reviews: tuple[ReviewedVerifierDeploymentV2, ...],
        state_store: TrustedVerifierAuthorityStateStoreV3,
        resolver: VerifierAuthorityResolverV2,
        _factory_token: object | None = None,
    ) -> None:
        if _factory_token is not _PRODUCTION_BOOTSTRAP_FACTORY_TOKEN:
            raise TypeError(
                "ProductionVerifierAuthorityBootstrapV2 requires authenticated "
                "factory construction"
            )
        try:
            store = require_trusted_verifier_authority_state_store_v3(state_store)
            current = store.current_state
        except Exception as exc:
            raise VerificationProductionBootstrapV2Error(
                "bootstrap requires an exact authenticated authority-state store"
            ) from exc
        if type(resolver) is not VerifierAuthorityResolverV2:
            raise VerificationProductionBootstrapV2Error(
                "bootstrap requires an exact authority resolver"
            )
        try:
            resolver._require_authority_state_store_identity(store)
        except Exception as exc:
            raise VerificationProductionBootstrapV2Error(
                "bootstrap resolver is not bound to its authority-state store"
            ) from exc
        self._state_store = store
        self._resolver = resolver
        self._authority_id = current.authority_id
        self._record_digests = frozenset(
            getattr(record, type(record).IDENTITY_FIELD) for record in records
        )
        self._profile_by_digest = MappingProxyType(
            {
                record.profile_digest: record
                for record in records
                if type(record) is VerifierProfileV2
            }
        )
        self._approval_by_digest = MappingProxyType(
            {
                record.approval_digest: record
                for record in records
                if type(record) is VerifierApprovalV3
            }
        )
        self._approval_digests = frozenset(self._approval_by_digest)
        self._revocation_by_digest = MappingProxyType(
            {
                record.revocation_digest: record
                for record in records
                if type(record) is VerifierRevocationV3
            }
        )
        self._revocation_digests = frozenset(self._revocation_by_digest)
        self._review_by_digest = MappingProxyType(
            {review.deployment_review_digest: review for review in reviews}
        )
        self._require_materialized_selected_chains(current)
        _register_production_bootstrap_v2(self)

    def _require_materialized_selected_chains(self, state: object) -> None:
        """Require every authority-selected record's transitive input chain."""

        try:
            approval_digests = {
                lifecycle.approval_digest
                for lifecycle in state.approval_lifecycles
            }
            revocation_digests = state.trusted_revocation_digests

            for digest in revocation_digests:
                revocation = self._revocation_by_digest[digest]
                approval_digests.add(revocation.approval_digest)

            for digest in approval_digests:
                approval = self._approval_by_digest[digest]
                self._profile_by_digest[approval.profile_digest]
                self._review_by_digest[approval.deployment_review_digest]
        except (AttributeError, KeyError, TypeError) as exc:
            raise VerificationProductionBootstrapV2Error(
                "authority-selected record chain is not fully materialized"
            ) from exc

    @property
    def authority_id(self) -> str:
        checked = _require_production_bootstrap_integrity_v2(self)
        return checked._authority_id

    @property
    def current_sequence(self) -> int:
        checked = _require_production_bootstrap_integrity_v2(self)
        return checked._state_store.current_state.sequence

    def _selected_review(
        self, approval_digest: str
    ) -> tuple[VerifierApprovalV3, ReviewedVerifierDeploymentV2]:
        _require_production_bootstrap_integrity_v2(self)
        selected = _digest(approval_digest, "approval_digest")
        try:
            approval = self._approval_by_digest[selected]
            review = self._review_by_digest[approval.deployment_review_digest]
        except KeyError as exc:
            raise VerificationProductionBootstrapV2Error(
                "approval or reviewed deployment is not materialized"
            ) from exc
        return approval, review

    def _resolve(
        self,
        approval: VerifierApprovalV3,
        review: ReviewedVerifierDeploymentV2,
        run: VerifierRunConfigurationV2,
    ) -> ActiveVerifierV2:
        _require_production_bootstrap_integrity_v2(self)
        try:
            active = self._resolver.resolve_for_issuance(
                approval.approval_digest,
                minimum_assurance_tier=review.assurance_tier,
                certification_scope_digest=approval.certification_scope_digest,
                operating_system=review.operating_system,
                architecture=review.architecture,
                isolation_backend=review.isolation_backend,
                deployment_configuration_digest=(
                    review.deployment_configuration_digest
                ),
                environment_manifest_digest=review.environment_manifest_digest,
                run_configuration_digest=run.digest,
            )
            _require_production_bootstrap_integrity_v2(self)
            return active
        except Exception as exc:
            raise VerificationProductionBootstrapV2Error(
                "the exact approval cannot resolve against current live authority"
            ) from exc

    def prepare_native_execution(
        self,
        approval_digest: str,
        *,
        authority_root: Path,
        command: tuple[str, ...],
        timeout_seconds: int,
        memory_bytes: int,
        request_environment: Mapping[str, str] | None = None,
    ) -> PreparedNativeVerifierExecutionV2:
        approval, review = self._selected_review(approval_digest)
        candidate = review.candidate
        if type(candidate) is not NativeLinuxVerifierCandidateV2:
            raise VerificationProductionBootstrapV2Error(
                "selected approval is not a native Linux deployment"
            )
        try:
            executor = reconstruct_native_linux_executor_v2(
                candidate.deployment_configuration
            )
            runtime = ProductionVerifierRuntimeV2(
                authority_root=authority_root,
                executor=executor,
                environment_manifest=candidate.environment_manifest,
            )
            run = VerifierRunConfigurationV2.for_executor(
                executor,
                command=command,
                timeout_seconds=timeout_seconds,
                memory_bytes=memory_bytes,
                request_environment=request_environment,
            )
            active = self._resolve(approval, review, run)
        except VerificationProductionBootstrapV2Error:
            raise
        except Exception as exc:
            raise VerificationProductionBootstrapV2Error(
                "native Linux production runtime cannot be reconstructed exactly"
            ) from exc
        return PreparedNativeVerifierExecutionV2(
            runtime=runtime,
            active_verifier=active,
            run_configuration=run,
        )

    def prepare_native_darwin_execution(
        self,
        approval_digest: str,
        *,
        authority_root: Path,
        command: tuple[str, ...],
        timeout_seconds: int,
        memory_bytes: int,
        request_environment: Mapping[str, str] | None = None,
    ) -> PreparedNativeVerifierExecutionV2:
        """Reconstruct one reviewed native-Darwin runtime and resolve authority."""

        approval, review = self._selected_review(approval_digest)
        candidate = review.candidate
        if type(candidate) is not NativeDarwinVerifierCandidateV2:
            raise VerificationProductionBootstrapV2Error(
                "selected approval is not a native Darwin deployment"
            )
        try:
            executor = reconstruct_native_darwin_executor_v2(
                candidate.deployment_configuration
            )
            runtime = ProductionVerifierRuntimeV2(
                authority_root=authority_root,
                executor=executor,
                environment_manifest=candidate.environment_manifest,
            )
            run = VerifierRunConfigurationV2.for_executor(
                executor,
                command=command,
                timeout_seconds=timeout_seconds,
                memory_bytes=memory_bytes,
                request_environment=request_environment,
            )
            active = self._resolve(approval, review, run)
        except VerificationProductionBootstrapV2Error:
            raise
        except Exception as exc:
            raise VerificationProductionBootstrapV2Error(
                "native Darwin production runtime cannot be reconstructed exactly"
            ) from exc
        return PreparedNativeVerifierExecutionV2(
            runtime=runtime,
            active_verifier=active,
            run_configuration=run,
        )

    def prepare_macos_vm_execution(
        self,
        approval_digest: str,
        *,
        vm_stage: VerifierVMRunStage,
        command_spec_digest: str,
        timeout_seconds: int,
        memory_bytes: int,
    ) -> PreparedMacOSVMVerifierExecutionV2:
        if type(vm_stage) is not VerifierVMRunStage:
            raise VerificationProductionBootstrapV2Error(
                "vm_stage must be one exact VerifierVMRunStage"
            )
        selected_command_spec_digest = _digest(
            command_spec_digest,
            "command_spec_digest",
        )
        approval, review = self._selected_review(approval_digest)
        candidate = review.candidate
        if type(candidate) is not MacHostedLinuxVMVerifierCandidateV2:
            raise VerificationProductionBootstrapV2Error(
                "selected approval is not a Mac-hosted Linux VM deployment"
            )
        host = candidate.host_configuration
        try:
            adapter = MacOSLinuxVerifierVMHostAdapter(
                candidate.image_manifest,
                paths=LinuxVerifierVMHostPaths(
                    runner=Path(host["runner"]["path"]),
                    kernel=Path(host["kernel"]["path"]),
                    initial_ramdisk=Path(host["initial_ramdisk"]["path"]),
                    root_filesystem=Path(host["root_filesystem"]["path"]),
                ),
                maximum_response_bytes=host["maximum_response_bytes"],
                temporary_parent=Path(host["temporary_parent"]["path"]),
            )
            if (
                adapter.configuration_digest != candidate.host_configuration_digest
                or adapter.configuration_bytes
                != canonical_json_bytes(dict(candidate.host_configuration))
            ):
                raise VerificationProductionBootstrapV2Error(
                    "live Mac host configuration differs from the exact candidate"
                )
            runtime = MacHostedLinuxVerifierRuntimeV2(
                host_adapter=adapter,
                guest_bootstrap=candidate.guest_bootstrap,
            )
            run = runtime.run_configuration_for(
                command_spec_digest=selected_command_spec_digest,
                vm_stage=vm_stage,
                timeout_seconds=timeout_seconds,
                memory_bytes=memory_bytes,
            )
            run = _rebuild_exact_run_configuration(run)
            active = self._resolve(approval, review, run)
        except VerificationProductionBootstrapV2Error:
            raise
        except Exception as exc:
            raise VerificationProductionBootstrapV2Error(
                "Mac-hosted Linux VM production runtime cannot be reconstructed exactly"
            ) from exc
        return PreparedMacOSVMVerifierExecutionV2(
            runtime=runtime,
            active_verifier=active,
            run_configuration=run,
            vm_stage=vm_stage,
            command_spec_digest=selected_command_spec_digest,
        )

    def refresh_authority_state(
        self,
        snapshot_bytes: bytes,
        checkpoint_bytes: bytes,
        *,
        authentication_key: bytes,
        expected_newest_checkpoint_digest: str,
    ) -> int:
        """Verify and atomically advance one explicitly newest successor state."""

        _require_production_bootstrap_integrity_v2(self)
        expected = _digest(
            expected_newest_checkpoint_digest,
            "expected_newest_checkpoint_digest",
        )
        try:
            checkpoint = parse_verifier_authority_state_checkpoint_v3(
                checkpoint_bytes,
                authentication_key=authentication_key,
            )
            if not hmac.compare_digest(checkpoint.checkpoint_digest, expected):
                raise VerificationProductionBootstrapV2Error(
                    "checkpoint differs from the rollback-independent newest head"
                )
            state = verify_verifier_authority_state_v3(
                snapshot_bytes,
                authentication_key=authentication_key,
                trusted_checkpoint=checkpoint,
            )
            if state.authority_id != self._authority_id:
                raise VerificationProductionBootstrapV2Error(
                    "authority-state refresh names another authority domain"
                )
            lifecycle_approvals = {
                lifecycle.approval_digest
                for lifecycle in state.approval_lifecycles
            }
            if not lifecycle_approvals.issubset(self._approval_digests):
                raise VerificationProductionBootstrapV2Error(
                    "authority-state refresh selects an unavailable approval"
                )
            if not set(state.trusted_revocation_digests).issubset(
                self._revocation_digests
            ):
                raise VerificationProductionBootstrapV2Error(
                    "authority-state refresh selects an unavailable revocation"
                )
            self._require_materialized_selected_chains(state)
            self._state_store.advance(state)
            _require_production_bootstrap_integrity_v2(self)
            return state.sequence
        except VerificationProductionBootstrapV2Error:
            raise
        except Exception as exc:
            raise VerificationProductionBootstrapV2Error(
                "authority-state refresh failed closed"
            ) from exc


def bootstrap_production_verifier_authority_v2(
    *,
    records: Iterable[VerifierAuthorityRecordV2],
    deployment_reviews: Iterable[ReviewedVerifierDeploymentV2],
    snapshot_bytes: bytes,
    checkpoint_bytes: bytes,
    authentication_key: bytes,
    expected_newest_checkpoint_digest: str,
) -> ProductionVerifierAuthorityBootstrapV2:
    """Authenticate newest state and assemble one coordinator-only resolver."""

    expected = _digest(
        expected_newest_checkpoint_digest,
        "expected_newest_checkpoint_digest",
    )
    exact_records = _exact_records(records)
    exact_reviews = _exact_reviews(deployment_reviews)
    try:
        checkpoint = parse_verifier_authority_state_checkpoint_v3(
            checkpoint_bytes,
            authentication_key=authentication_key,
        )
        if not hmac.compare_digest(checkpoint.checkpoint_digest, expected):
            raise VerificationProductionBootstrapV2Error(
                "checkpoint differs from the rollback-independent newest head"
            )
        state = verify_verifier_authority_state_v3(
            snapshot_bytes,
            authentication_key=authentication_key,
            trusted_checkpoint=checkpoint,
        )
        store = create_trusted_verifier_authority_state_store_v3(state)
        resolver = assemble_verifier_authority_resolver_v2(
            records=exact_records,
            deployment_reviews=exact_reviews,
            authority_state_store=store,
        )
        return ProductionVerifierAuthorityBootstrapV2(
            records=exact_records,
            reviews=exact_reviews,
            state_store=store,
            resolver=resolver,
            _factory_token=_PRODUCTION_BOOTSTRAP_FACTORY_TOKEN,
        )
    except VerificationProductionBootstrapV2Error:
        raise
    except Exception as exc:
        raise VerificationProductionBootstrapV2Error(
            "production verifier authority bootstrap failed closed"
        ) from exc


__all__ = [
    "PreparedMacOSVMVerifierExecutionV2",
    "PreparedNativeVerifierExecutionV2",
    "ProductionVerifierAuthorityBootstrapV2",
    "ProductionVerifierExecutionResultV2",
    "VerificationProductionBootstrapV2Error",
    "bootstrap_production_verifier_authority_v2",
]
