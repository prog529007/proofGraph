"""Runtime binding for one pre-enrolled private static fleet.

``distributed_static`` contains only secret-free canonical identities.  This
module is the deliberately small operator seam that checks those identities
against local TLS files and separately supplied bearer secrets before creating
the coordinator server or a worker client.  Secrets are never serialized,
hashed into topology identity, or returned in observation records.

This is a POC launcher boundary, not a secret distributor, certificate issuer,
service manager, or attestation system.  The operator still installs files and
starts processes on the intended managed hosts.
"""

from __future__ import annotations

from pathlib import Path
import ssl
import stat
import urllib.parse

from proofgraph.canonical import sha256_digest, validate_digest

from .distributed_activity import DistributedActivityRecorder
from .distributed_backends import (
    DistributedLeaseBrokerBackend,
    DistributedObjectService,
)
from .distributed_control import (
    DistributedControlError,
    ExperimentalDistributedControlPlane,
)
from .distributed_http import (
    DistributedHTTPClient,
    FencedBrokerService,
    create_distributed_server,
    create_mtls_client_context,
    create_mtls_server_context,
)
from .distributed_runtime import CoordinatorFence
from .distributed_static import (
    StaticDistributedTopology,
    StaticWorkerEnrollment,
)


MAX_TLS_PUBLIC_FILE_BYTES = 4 * 1024 * 1024


class StaticDistributedRuntimeError(ValueError):
    """Installed runtime material differs from the frozen static topology."""


def _regular_file(path: str | Path, label: str) -> Path:
    configured = Path(path)
    try:
        metadata = configured.stat(follow_symlinks=False)
    except OSError as exc:
        raise StaticDistributedRuntimeError(f"{label} is unavailable") from exc
    if configured.is_symlink() or not stat.S_ISREG(metadata.st_mode):
        raise StaticDistributedRuntimeError(
            f"{label} must be a regular non-symlink file"
        )
    return configured.resolve(strict=True)


def _certificate_digest(path: str | Path, label: str) -> str:
    certificate = _regular_file(path, label)
    try:
        payload = certificate.read_bytes()
    except OSError as exc:
        raise StaticDistributedRuntimeError(f"{label} cannot be read") from exc
    if not 0 < len(payload) <= MAX_TLS_PUBLIC_FILE_BYTES:
        raise StaticDistributedRuntimeError(f"{label} is outside its byte bound")
    try:
        der = ssl.PEM_cert_to_DER_cert(payload.decode("ascii", errors="strict"))
    except (UnicodeError, ValueError, ssl.SSLError) as exc:
        raise StaticDistributedRuntimeError(f"{label} is not a PEM certificate") from exc
    if type(der) is str:  # pragma: no cover - compatibility with older Python
        der = der.encode("latin1")
    if type(der) is not bytes or not der:
        raise StaticDistributedRuntimeError(f"{label} has no DER leaf identity")
    return sha256_digest(der)


def _topology(value: object) -> StaticDistributedTopology:
    if type(value) is not StaticDistributedTopology:
        raise TypeError("static runtime requires an exact frozen topology")
    value.__post_init__()
    return value


def _enrollment(
    topology: StaticDistributedTopology,
    principal_id: str,
) -> StaticWorkerEnrollment:
    matching = tuple(
        item for item in topology.workers if item.principal_id == principal_id
    )
    if len(matching) != 1:
        raise StaticDistributedRuntimeError(
            "worker principal is not uniquely pre-enrolled"
        )
    return matching[0]


def _reconcile_control_plane(
    topology: StaticDistributedTopology,
    control_plane: ExperimentalDistributedControlPlane,
    fence: CoordinatorFence,
    token_by_principal: dict[str, str],
) -> None:
    """Bind operational admission to the same frozen coordinator lifetime."""

    if control_plane.fence is not fence:
        raise StaticDistributedRuntimeError(
            "control plane is bound to a different coordinator fence"
        )
    snapshot = control_plane.snapshot(audit_limit=0)
    if (
        snapshot.coordinator_id != topology.coordinator.coordinator_id
        or snapshot.coordinator_epoch != fence.epoch.epoch
        or tuple(item.campaign_digest for item in snapshot.campaigns)
        != topology.campaign_digests
    ):
        raise StaticDistributedRuntimeError(
            "control coordinator or campaign scope differs from the frozen topology"
        )
    views = {item.principal_id: item for item in snapshot.workers}
    frozen_static_ids = tuple(item.principal_id for item in topology.workers)
    control_static_ids = tuple(
        sorted(
            item.principal_id
            for item in snapshot.workers
            if item.enrollment_source == "static"
        )
    )
    if control_static_ids != frozen_static_ids:
        raise StaticDistributedRuntimeError(
            "control static worker set differs from the frozen topology"
        )
    for enrollment in topology.workers:
        view = views.get(enrollment.principal_id)
        expected_capabilities = enrollment.capabilities
        observed_capabilities = (
            ()
            if view is None
            else tuple(
                (
                    item.worker_identity_digest,
                    item.checker_identity_digest,
                )
                for item in view.capabilities
            )
        )
        if (
            view is None
            or view.enrollment_source != "static"
            or view.enrollment_digest != enrollment.enrollment_digest
            or view.bootstrap_manifest_digest
            != enrollment.bootstrap_manifest_digest
            or view.client_certificate_digest
            != enrollment.client_certificate_digest
            or observed_capabilities != expected_capabilities
        ):
            raise StaticDistributedRuntimeError(
                "control static enrollment differs from the frozen topology"
            )
        try:
            # Membership lifecycle is durable: a coordinator restart must be
            # able to reconcile a static worker that was already draining or
            # drained, without silently reactivating it.  Status authenticates
            # every retained state; claim admission remains active-only.
            authenticated = control_plane.worker_control_status(
                token_by_principal[enrollment.principal_id]
            )
        except DistributedControlError as exc:
            raise StaticDistributedRuntimeError(
                "control worker credential or active state differs from the topology"
            ) from exc
        if authenticated.worker.principal_id != enrollment.principal_id:
            raise StaticDistributedRuntimeError(
                "control worker credential resolves to another principal"
            )


def build_static_worker_client(
    topology: StaticDistributedTopology,
    *,
    principal_id: str,
    bearer_token: str,
    bootstrap_manifest_digest: str,
    server_ca_file: str | Path,
    certificate_file: str | Path,
    private_key_file: str | Path,
    timeout_seconds: float = 30.0,
) -> DistributedHTTPClient:
    """Bind one worker process to its topology entry and installed mTLS key."""

    frozen = _topology(topology)
    enrolled = _enrollment(frozen, principal_id)
    try:
        bootstrap = validate_digest(bootstrap_manifest_digest)
    except (TypeError, ValueError) as exc:
        raise StaticDistributedRuntimeError(
            "worker bootstrap identity is invalid"
        ) from exc
    if bootstrap != enrolled.bootstrap_manifest_digest:
        raise StaticDistributedRuntimeError(
            "worker bootstrap differs from its pre-enrollment"
        )
    if _certificate_digest(certificate_file, "worker certificate") != (
        enrolled.client_certificate_digest
    ):
        raise StaticDistributedRuntimeError(
            "installed worker certificate differs from its pre-enrollment"
        )
    ca = _regular_file(server_ca_file, "server CA file")
    certificate = _regular_file(certificate_file, "worker certificate")
    private_key = _regular_file(private_key_file, "worker private key")
    context = create_mtls_client_context(
        server_ca_file=str(ca),
        certificate_file=str(certificate),
        private_key_file=str(private_key),
    )
    # Construction validates the bearer format without retaining it anywhere
    # except the process-local authenticated client.
    enrolled.authorize(bearer_token)
    return DistributedHTTPClient(
        frozen.coordinator,
        bearer_token,
        timeout_seconds=timeout_seconds,
        tls_context=context,
    )


def create_static_coordinator_server(
    topology: StaticDistributedTopology,
    *,
    bind_host: str,
    broker: DistributedLeaseBrokerBackend,
    fence: CoordinatorFence,
    object_service: DistributedObjectService | None,
    broker_backend_identity_digest: str,
    object_service_identity_digest: str,
    campaign_digests: tuple[str, ...],
    bearer_tokens: tuple[tuple[str, str], ...],
    certificate_file: str | Path,
    private_key_file: str | Path,
    client_ca_file: str | Path,
    activity_recorder: DistributedActivityRecorder | None = None,
    control_plane: ExperimentalDistributedControlPlane | None = None,
):
    """Create the pinned HTTPS service after exact topology reconciliation.

    Backend identity digests are deployment configuration identities supplied
    by the operator.  This function checks equality; it does not remotely
    attest a database, object service, binary, or host.
    """

    frozen = _topology(topology)
    try:
        broker_identity = validate_digest(broker_backend_identity_digest)
        object_identity = validate_digest(object_service_identity_digest)
        campaigns = tuple(validate_digest(item) for item in campaign_digests)
    except (TypeError, ValueError) as exc:
        raise StaticDistributedRuntimeError(
            "installed backend or campaign identity is invalid"
        ) from exc
    if (
        broker_identity != frozen.broker_backend_identity_digest
        or object_identity != frozen.object_service_identity_digest
        or campaigns != frozen.campaign_digests
    ):
        raise StaticDistributedRuntimeError(
            "installed backend/campaign scope differs from the frozen topology"
        )
    if bearer_tokens != tuple(sorted(bearer_tokens)):
        raise StaticDistributedRuntimeError(
            "coordinator bearer secrets must be principal-sorted"
        )
    expected_principals = tuple(item.principal_id for item in frozen.workers)
    supplied_principals = tuple(item[0] for item in bearer_tokens)
    if supplied_principals != expected_principals or len(
        set(supplied_principals)
    ) != len(supplied_principals):
        raise StaticDistributedRuntimeError(
            "coordinator bearer secrets do not exactly cover pre-enrollment"
        )
    if _certificate_digest(certificate_file, "coordinator certificate") != (
        frozen.coordinator.server_certificate_digest
    ):
        raise StaticDistributedRuntimeError(
            "installed coordinator certificate differs from the endpoint pin"
        )
    certificate = _regular_file(certificate_file, "coordinator certificate")
    private_key = _regular_file(private_key_file, "coordinator private key")
    client_ca = _regular_file(client_ca_file, "client CA file")
    context = create_mtls_server_context(
        certificate_file=str(certificate),
        private_key_file=str(private_key),
        client_ca_file=str(client_ca),
    )
    token_by_principal = dict(bearer_tokens)
    if control_plane is not None:
        _reconcile_control_plane(
            frozen,
            control_plane,
            fence,
            token_by_principal,
        )
    principals = tuple(
        enrollment.authorize(token_by_principal[enrollment.principal_id])
        for enrollment in frozen.workers
    )
    parsed = urllib.parse.urlsplit(frozen.coordinator.base_url)
    advertised_port = parsed.port or 443
    service = FencedBrokerService(
        broker,
        fence,
        object_service=object_service,
        activity_recorder=activity_recorder,
        control_plane=control_plane,
    )
    return create_distributed_server(
        bind_host,
        advertised_port,
        service,
        principals,
        tls_context=context,
    )


__all__ = [
    "MAX_TLS_PUBLIC_FILE_BYTES",
    "StaticDistributedRuntimeError",
    "build_static_worker_client",
    "create_static_coordinator_server",
]
