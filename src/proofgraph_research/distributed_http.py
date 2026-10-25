"""Authenticated transport for the process-split distributed POC.

This service is intentionally small: it exposes the durable broker through
bounded canonical requests while one fenced coordinator process remains the
only owner of SQLite, CAS, and journal mutation objects.  Plain HTTP is allowed
only on loopback for same-host logical workers.  The static remote-worker path
requires a frozen endpoint, mutual TLS, an exact server-certificate pin, and
application credentials bound to the client certificate and enrollment.
Public or untrusted deployment remains out of scope.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hmac
from http import HTTPStatus
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import re
import ssl
import threading
import time
from typing import Callable, ClassVar
import urllib.error
import urllib.parse
import urllib.request

from proofgraph.canonical import (
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)

from ._experimental_sqlite_broker import (
    ExperimentalBrokerAdmissionDenied,
    ExperimentalBrokerConflict,
    ExperimentalBrokerError,
    ExperimentalBrokerLeaseLost,
)
from .distributed_backends import (
    MAX_CONTROLLED_CLAIM_CAMPAIGNS,
    DistributedControlledClaimBrokerBackend,
    DistributedDrainAwareBrokerBackend,
    DistributedDurableControlBrokerBackend,
    DistributedLeaseBrokerBackend,
    DistributedObjectService,
    require_distributed_object_service,
)
from .distributed_activity import (
    DistributedActivityConflict,
    DistributedActivityError,
    DistributedActivityRecorder,
)
from .distributed_control import (
    DistributedControlApplication,
    DistributedControlConflict,
    DistributedControlError,
    DistributedControlReplayRejected,
    DistributedControlReceipt,
    DistributedControlUnauthorized,
    DistributedWorkerActivationRequest,
    DistributedWorkerControlStatus,
    DistributedWorkerDrainAcknowledgement,
    ExperimentalDistributedControlPlane,
)
from .distributed_runtime import CoordinatorFence, CoordinatorFenceLost, CoordinatorTermFence
from .distributed_static import (
    DISTRIBUTED_PRINCIPAL_PATTERN,
    StaticCoordinatorEndpoint,
)
from .runtime_activity import (
    MAX_RUNTIME_ACTIVITY_BYTES,
    ResearchRuntimeActivityError,
    ResearchRuntimeActivityRecord,
)
from .distributed_wire import (
    MAX_COMPLETION_BUNDLE_BYTES,
    MAX_WORK_BUNDLE_BYTES,
    CompletionBundle,
    DistributedWireError,
    WorkBundle,
    _decode_canonical_object,
)


CLAIM_REQUEST_PROFILE = "proofgraph.research.distributed-claim-request/1"
CLAIM_RESPONSE_PROFILE = "proofgraph.research.distributed-claim-response/1"
INPUT_REQUEST_PROFILE = "proofgraph.research.distributed-input-request/1"
HEARTBEAT_REQUEST_PROFILE = "proofgraph.research.distributed-heartbeat-request/1"
HEARTBEAT_RESPONSE_PROFILE = "proofgraph.research.distributed-heartbeat-response/1"
COMPLETION_REQUEST_PROFILE = "proofgraph.research.distributed-completion-request/1"
COMPLETION_RECEIPT_PROFILE = "proofgraph.research.distributed-completion-receipt/1"
ACTIVITY_REQUEST_PROFILE = "proofgraph.research.distributed-activity-request/1"
ACTIVITY_RECEIPT_PROFILE = "proofgraph.research.distributed-activity-receipt/1"
WORKER_CONTROL_RECEIPT_PROFILE = (
    "proofgraph.research.distributed-worker-control-receipt/1"
)
WORKER_CONTROL_STATUS_REQUEST_PROFILE = (
    "proofgraph.research.distributed-worker-control-status-request/1"
)
ERROR_RESPONSE_PROFILE = "proofgraph.research.distributed-error/1"

MAX_CONTROL_REQUEST_BYTES = 16 * 1024
MAX_COMPLETION_REQUEST_BYTES = (MAX_COMPLETION_BUNDLE_BYTES * 4 // 3) + 64 * 1024
MAX_ACTIVITY_REQUEST_BYTES = (MAX_RUNTIME_ACTIVITY_BYTES * 4 // 3) + 32 * 1024
MAX_CLAIM_RESPONSE_BYTES = (MAX_WORK_BUNDLE_BYTES * 4 // 3) + 64 * 1024
CLAIM_TIMEOUT_HEADER = "X-ProofGraph-Claim-Timeout-Ms"
DEFAULT_CLAIM_TIMEOUT_MS = 30_000
MAX_CLAIM_TIMEOUT_MS = 300_000
_LABEL = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.:@+-]{0,127}\Z")
# Principal and worker-chosen labels are joined with one literal colon before
# entering the broker.  Keeping the components delimiter-free makes that
# binding unambiguous and bounds the combined broker consumer label.
_ROUTING_LABEL = re.compile(DISTRIBUTED_PRINCIPAL_PATTERN)
_TOKEN = re.compile(r"\A[A-Za-z0-9_.~+-]{32,256}\Z")


class DistributedHTTPError(RuntimeError):
    """A transport request failed without granting mathematical authority."""

    def __init__(self, status: int, reason_code: str) -> None:
        super().__init__(f"distributed transport failed: {status} {reason_code}")
        self.status = status
        self.reason_code = reason_code


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Return redirects as errors so bearer credentials never change origin."""

    def redirect_request(
        self,
        request,  # type: ignore[no-untyped-def]
        response,  # type: ignore[no-untyped-def]
        code: int,
        message: str,
        headers,  # type: ignore[no-untyped-def]
        new_url: str,
    ) -> None:
        del request, response, code, message, headers, new_url
        return None


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Normal verified HTTPS plus an exact DER certificate identity pin."""

    def __init__(
        self,
        host: str,
        *,
        expected_certificate_digest: str,
        **kwargs,  # type: ignore[no-untyped-def]
    ) -> None:
        self._expected_certificate_digest = _digest(
            expected_certificate_digest,
            "server_certificate_digest",
        )
        super().__init__(host, **kwargs)

    def connect(self) -> None:
        super().connect()
        certificate = (
            None
            if self.sock is None
            else self.sock.getpeercert(binary_form=True)
        )
        if (
            type(certificate) is not bytes
            or sha256_digest(certificate) != self._expected_certificate_digest
        ):
            self.close()
            raise ssl.SSLCertVerificationError(
                "coordinator TLS certificate differs from its pinned identity"
            )


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """urllib handler installing the certificate-pinning connection."""

    def __init__(
        self,
        *,
        context: ssl.SSLContext,
        expected_certificate_digest: str,
    ) -> None:
        super().__init__(context=context)
        self._expected_certificate_digest = expected_certificate_digest

    def https_open(self, request):  # type: ignore[no-untyped-def]
        def connection(host: str, **kwargs):  # type: ignore[no-untyped-def]
            return _PinnedHTTPSConnection(
                host,
                expected_certificate_digest=self._expected_certificate_digest,
                **kwargs,
            )

        return self.do_open(connection, request, context=self._context)


def _label(value: object, name: str) -> str:
    if type(value) is not str or _LABEL.fullmatch(value) is None:
        raise DistributedHTTPError(400, f"invalid_{name}")
    return value


def _routing_label(value: object, name: str) -> str:
    if type(value) is not str or _ROUTING_LABEL.fullmatch(value) is None:
        raise DistributedHTTPError(400, f"invalid_{name}")
    return value


def _digest(value: object, name: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise DistributedHTTPError(400, f"invalid_{name}") from exc


def _positive(value: object, name: str) -> int:
    if type(value) is not int or not 1 <= value <= (1 << 63) - 1:
        raise DistributedHTTPError(400, f"invalid_{name}")
    return value


def _exact(raw: object, fields: frozenset[str], name: str) -> dict[str, object]:
    if type(raw) is not dict or frozenset(raw) != fields:
        raise DistributedHTTPError(400, f"invalid_{name}")
    return raw


def _base64_bytes(value: object, name: str, maximum: int) -> bytes:
    if type(value) is not str or len(value) > ((maximum + 2) // 3) * 4:
        raise DistributedHTTPError(400, f"invalid_{name}")
    try:
        payload = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise DistributedHTTPError(400, f"invalid_{name}") from exc
    if len(payload) > maximum or base64.b64encode(payload).decode("ascii") != value:
        raise DistributedHTTPError(400, f"invalid_{name}")
    return payload


@dataclass(frozen=True, slots=True)
class DistributedWorkerPrincipal:
    """Server-owned authorization for one managed worker bootstrap."""

    principal_id: str
    bearer_token: str
    bootstrap_manifest_digest: str
    capabilities: tuple[tuple[str, str], ...]
    client_certificate_digest: str | None = None

    def __post_init__(self) -> None:
        _routing_label(self.principal_id, "principal_id")
        if type(self.bearer_token) is not str or _TOKEN.fullmatch(self.bearer_token) is None:
            raise DistributedHTTPError(400, "invalid_bearer_token")
        _digest(self.bootstrap_manifest_digest, "bootstrap_manifest_digest")
        if type(self.capabilities) is not tuple or not self.capabilities:
            raise DistributedHTTPError(400, "invalid_capabilities")
        validated: list[tuple[str, str]] = []
        for item in self.capabilities:
            if type(item) is not tuple or len(item) != 2:
                raise DistributedHTTPError(400, "invalid_capabilities")
            validated.append(
                (_digest(item[0], "worker_identity"), _digest(item[1], "checker_identity"))
            )
        if tuple(validated) != tuple(sorted(set(validated))):
            raise DistributedHTTPError(400, "invalid_capabilities")
        if self.client_certificate_digest is not None:
            _digest(self.client_certificate_digest, "client_certificate_digest")

    def permits(self, worker: str, checker: str) -> bool:
        return (worker, checker) in self.capabilities

    def authenticate_client_certificate(self, certificate_der: object) -> None:
        """Require the configured TLS workload identity, when present.

        TLS chain validation is performed by the injected server context.  The
        additional digest pin prevents one certificate trusted by that context
        from impersonating another pre-enrolled principal.
        """

        if self.client_certificate_digest is None:
            return
        if (
            type(certificate_der) is not bytes
            or sha256_digest(certificate_der) != self.client_certificate_digest
        ):
            raise DistributedHTTPError(401, "workload_identity_failed")


@dataclass(frozen=True, slots=True)
class DistributedLeaseCredential:
    """Opaque broker lease capability bound to one coordinator epoch."""

    coordinator_epoch: int
    consumer_id: str
    generation: int
    lease_token: str
    work_digest: str

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "consumer_id",
            "coordinator_epoch",
            "generation",
            "lease_token",
            "work_digest",
        }
    )

    def __post_init__(self) -> None:
        _positive(self.coordinator_epoch, "coordinator_epoch")
        _label(self.consumer_id, "consumer_id")
        _positive(self.generation, "generation")
        if type(self.lease_token) is not str or not 32 <= len(self.lease_token) <= 128:
            raise DistributedHTTPError(400, "invalid_lease_token")
        _digest(self.work_digest, "work_digest")

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "consumer_id": self.consumer_id,
            "coordinator_epoch": self.coordinator_epoch,
            "generation": self.generation,
            "lease_token": self.lease_token,
            "work_digest": self.work_digest,
        }

    @classmethod
    def from_dict(cls, value: object) -> "DistributedLeaseCredential":
        raw = _exact(value, cls._FIELDS, "lease_credential")
        return cls(
            coordinator_epoch=raw["coordinator_epoch"],  # type: ignore[arg-type]
            consumer_id=raw["consumer_id"],  # type: ignore[arg-type]
            generation=raw["generation"],  # type: ignore[arg-type]
            lease_token=raw["lease_token"],  # type: ignore[arg-type]
            work_digest=raw["work_digest"],  # type: ignore[arg-type]
        )


@dataclass(frozen=True, slots=True)
class DistributedLeaseGrant:
    credential: DistributedLeaseCredential
    lease_expires_ns: int
    work_bundle: WorkBundle

    def __post_init__(self) -> None:
        if type(self.credential) is not DistributedLeaseCredential:
            raise DistributedHTTPError(400, "invalid_lease_credential")
        _positive(self.lease_expires_ns, "lease_expiry")
        if type(self.work_bundle) is not WorkBundle:
            raise DistributedHTTPError(400, "invalid_work_bundle")
        self.work_bundle.__post_init__()
        if self.credential.work_digest != self.work_bundle.work_order.work_digest:
            raise DistributedHTTPError(400, "work_credential_mismatch")


class FencedBrokerService:
    """The only broker surface exposed to request-handler threads."""

    def __init__(
        self,
        broker: DistributedLeaseBrokerBackend,
        fence: CoordinatorFence,
        *,
        object_service: DistributedObjectService | None = None,
        activity_recorder: DistributedActivityRecorder | None = None,
        control_plane: ExperimentalDistributedControlPlane | None = None,
        claim_admission_open: Callable[[], bool] | None = None,
        claim_campaign_priorities: Callable[[], tuple[tuple[str, int], ...] | None] | None = None,
        worker_admission_check: Callable[[str, str], None] | None = None,
        resume_prior_term_leases: bool = False,
        discovery_updates: Callable | None = None,
    ) -> None:
        if not isinstance(broker, DistributedLeaseBrokerBackend):
            raise TypeError("distributed service requires a lease broker backend")
        if not isinstance(fence, CoordinatorTermFence):
            raise TypeError("distributed service requires a coordinator term fence")
        selected_objects = (
            getattr(broker, "store", None)
            if object_service is None
            else object_service
        )
        objects = require_distributed_object_service(selected_objects)
        if activity_recorder is not None and not isinstance(
            activity_recorder, DistributedActivityRecorder
        ):
            raise TypeError("distributed activity recorder has an invalid interface")
        if control_plane is not None and type(
            control_plane
        ) is not ExperimentalDistributedControlPlane:
            raise TypeError("distributed control plane has the wrong type")
        if claim_admission_open is not None and not callable(
            claim_admission_open
        ):
            raise TypeError("distributed claim admission predicate is not callable")
        if control_plane is not None and control_plane.fence is not fence:
            raise DistributedHTTPError(400, "control_fence_mismatch")
        if control_plane is not None and not isinstance(
            broker,
            DistributedControlledClaimBrokerBackend,
        ):
            raise DistributedHTTPError(400, "controlled_claim_backend_required")
        if control_plane is not None and not isinstance(
            broker,
            DistributedDrainAwareBrokerBackend,
        ):
            raise DistributedHTTPError(400, "drain_aware_backend_required")
        if control_plane is not None and control_plane.is_durable:
            if not isinstance(broker, DistributedDurableControlBrokerBackend):
                raise DistributedHTTPError(
                    400,
                    "durable_control_broker_required",
                )
            control_path = control_plane.durable_database_path
            if (
                control_path is None
                or broker.durable_control_database_path != str(control_path)
            ):
                raise DistributedHTTPError(
                    400,
                    "durable_control_database_mismatch",
                )
        fence.require_current()
        self._broker = broker
        self._objects = objects
        self._activity_recorder = activity_recorder
        self.control_plane = control_plane
        self._claim_admission_open = claim_admission_open
        if claim_campaign_priorities is not None and control_plane is not None:
            raise ValueError("campaign selection must not bypass durable control")
        self._claim_campaign_priorities = claim_campaign_priorities
        if worker_admission_check is not None and not callable(worker_admission_check):
            raise TypeError("worker admission check is not callable")
        self._worker_admission_check = worker_admission_check
        if type(resume_prior_term_leases) is not bool:
            raise TypeError("prior-term lease policy must be boolean")
        self._resume_prior_term_leases = resume_prior_term_leases
        self._fence = fence
        self._discovery_updates = discovery_updates

    def require_worker_admission(self, principal_id: str, certificate_digest: str) -> None:
        if self._worker_admission_check is not None:
            self._worker_admission_check(principal_id, certificate_digest)

    def worker_control_status(self, bearer_token: str) -> DistributedWorkerControlStatus:
        control = self.control_plane
        if control is None:
            raise DistributedHTTPError(404, "control_not_configured")
        with self._fence.guard():
            return control.worker_control_status(bearer_token)

    def acknowledge_worker_drained(
        self,
        acknowledgement: DistributedWorkerDrainAcknowledgement,
        *,
        worker_credential_token: str,
    ) -> DistributedControlApplication:
        """Accept a drain acknowledgement only after every lease is settled."""

        control = self.control_plane
        if control is None:
            raise DistributedHTTPError(404, "control_not_configured")
        if not isinstance(self._broker, DistributedDrainAwareBrokerBackend):
            raise DistributedHTTPError(503, "drain_aware_backend_required")
        with self._fence.guard():
            if self._broker.has_active_lease_for_principal(
                acknowledgement.worker_principal_id
            ):
                raise DistributedHTTPError(409, "worker_has_active_lease")
            return control.acknowledge_worker_drained(
                acknowledgement,
                worker_credential_token=worker_credential_token,
            )

    def resolve_transport_principal(
        self,
        bearer_token: str,
    ) -> DistributedWorkerPrincipal:
        """Resolve dynamic membership without retaining a fixed plaintext map."""

        control = self.control_plane
        if control is None:
            raise DistributedHTTPError(401, "authentication_failed")
        try:
            worker = control.resolve_worker_for_transport(bearer_token)
        except DistributedControlUnauthorized as exc:
            raise DistributedHTTPError(401, "authentication_failed") from exc
        self.require_worker_admission(worker.principal_id, worker.client_certificate_digest)
        return DistributedWorkerPrincipal(
            principal_id=worker.principal_id,
            bearer_token=bearer_token,
            bootstrap_manifest_digest=worker.bootstrap_manifest_digest,
            capabilities=tuple(
                (
                    item.worker_identity_digest,
                    item.checker_identity_digest,
                )
                for item in worker.capabilities
            ),
            client_certificate_digest=worker.client_certificate_digest,
        )

    def _resolved_inputs(self, lease) -> dict[str, bytes]:  # type: ignore[no-untyped-def]
        """Resolve and rehash the lease's exact ordinary-object references."""

        resolved: dict[str, bytes] = {}
        for payload_digest in lease.work.input_blob_digests:
            payload = self._objects.get(payload_digest)
            if type(payload) is not bytes or sha256_digest(payload) != payload_digest:
                raise DistributedHTTPError(500, "object_integrity_failure")
            resolved[payload_digest] = payload
        return resolved

    def claim(
        self,
        principal: DistributedWorkerPrincipal,
        consumer_id: str,
        worker_identity: str,
        checker_identity: str,
        *,
        request_deadline: float | None = None,
    ) -> DistributedLeaseGrant | None:
        # This is a server-local monotonic deadline, not a client wall clock or
        # the research budget. A caller may time out while waiting for the
        # coordinator fence. Never consume a delivery for that departed caller.
        def require_live_request() -> None:
            if request_deadline is not None and time.monotonic() >= request_deadline:
                raise DistributedHTTPError(503, "claim_request_expired")

        require_live_request()
        consumer = _routing_label(consumer_id, "consumer_id")
        broker_consumer = _label(
            f"{principal.principal_id}:{consumer}",
            "principal_consumer_id",
        )
        worker = _digest(worker_identity, "worker_identity")
        checker = _digest(checker_identity, "checker_identity")
        if not principal.permits(worker, checker):
            raise DistributedHTTPError(403, "capability_not_authorized")
        with self._fence.guard() as epoch:
            require_live_request()
            admission_open = self._claim_admission_open
            if admission_open is not None:
                try:
                    admitted = admission_open()
                except Exception as exc:
                    raise DistributedHTTPError(
                        503,
                        "claim_admission_check_failed",
                    ) from exc
                if type(admitted) is not bool:
                    raise DistributedHTTPError(
                        503,
                        "claim_admission_check_failed",
                    )
                if not admitted:
                    # This check runs under the same coordinator fence as the
                    # broker mutation, closing the client check/request race.
                    raise DistributedHTTPError(409, "claim_admission_closed")
            control = self.control_plane
            if control is None:
                priorities = (None if self._claim_campaign_priorities is None
                              else self._claim_campaign_priorities())
                require_live_request()
                if priorities is None:
                    lease = self._broker.claim(broker_consumer, worker, checker)
                else:
                    if not isinstance(self._broker, DistributedControlledClaimBrokerBackend):
                        raise DistributedHTTPError(503, "controlled_claim_backend_required")
                    lease = self._broker.claim_controlled(
                        broker_consumer, worker, checker,
                        active_campaign_priorities=priorities,
                    )
            else:
                if not control.worker_may_claim(principal.principal_id):
                    raise DistributedHTTPError(403, "worker_not_active")
                if not isinstance(
                    self._broker,
                    DistributedControlledClaimBrokerBackend,
                ):
                    raise DistributedHTTPError(
                        503,
                        "controlled_claim_backend_required",
                    )
                if control.is_durable:
                    if not isinstance(
                        self._broker,
                        DistributedDurableControlBrokerBackend,
                    ):
                        raise DistributedHTTPError(
                            503,
                            "durable_control_broker_required",
                        )
                    try:
                        require_live_request()
                        lease = self._broker.claim_durable_controlled(
                            principal.principal_id,
                            broker_consumer,
                            worker,
                            checker,
                            coordinator_id=control.coordinator_id,
                            coordinator_epoch=epoch.epoch,
                        )
                    except ExperimentalBrokerAdmissionDenied as exc:
                        raise DistributedHTTPError(
                            403,
                            "worker_not_active",
                        ) from exc
                else:
                    policy = control.active_campaign_priority_view()
                    priorities = tuple(
                        (item.campaign_digest, item.priority)
                        for item in policy.active_campaigns
                    )
                    # The non-durable SQLite backend deliberately bounds one
                    # VALUES policy input.  Dynamic adaptive registration can
                    # retain more historical campaigns than that bound, so
                    # scan canonical priority pages until the best page with
                    # claimable work is found.  A page later in this sequence
                    # can never outrank an earlier page.
                    pages = (
                        ((),)
                        if not priorities
                        else (
                            priorities[offset : offset + MAX_CONTROLLED_CLAIM_CAMPAIGNS]
                            for offset in range(
                                0,
                                len(priorities),
                                MAX_CONTROLLED_CLAIM_CAMPAIGNS,
                            )
                        )
                    )
                    lease = None
                    for page in pages:
                        require_live_request()
                        lease = self._broker.claim_controlled(
                            broker_consumer,
                            worker,
                            checker,
                            page,
                        )
                        if lease is not None:
                            break
            if lease is None:
                return None
            bundle = WorkBundle.bind(
                lease.work,
                lease.action,
                self._resolved_inputs(lease),
            )
            return DistributedLeaseGrant(
                DistributedLeaseCredential(
                    epoch.epoch,
                    lease.consumer_id,
                    lease.generation,
                    lease.lease_token,
                    lease.work.work_digest,
                ),
                lease.lease_expires_ns,
                bundle,
            )

    def _resume(
        self,
        credential: DistributedLeaseCredential,
        coordinator_epoch: int,
        *,
        allow_completed: bool = False,
        reference_only: bool = False,
    ):
        # A recovered shared broker may retain the same lease across terms.
        # The serving coordinator is still fenced for every operation, and
        # resume_lease independently verifies generation, token, owner and
        # expiry against durable state. Never admit a future-term credential.
        if credential.coordinator_epoch > coordinator_epoch or (
            credential.coordinator_epoch != coordinator_epoch
            and not self._resume_prior_term_leases
        ):
            raise CoordinatorFenceLost("worker lease belongs to another epoch")
        resume = self._broker.resume_lease
        if reference_only:
            resume = getattr(self._broker, "resume_lease_reference", resume)
        return resume(
            credential.consumer_id,
            credential.generation,
            credential.lease_token,
            credential.work_digest,
            allow_completed=allow_completed,
        )

    def input_blob(
        self,
        principal: DistributedWorkerPrincipal,
        credential: DistributedLeaseCredential,
        payload_digest: str,
    ) -> bytes:
        digest = _digest(payload_digest, "payload_digest")
        with self._fence.lease_guard() as epoch:
            lease = self._resume(credential, epoch.epoch, reference_only=True)
            if not lease.consumer_id.startswith(
                f"{principal.principal_id}:"
            ) or not principal.permits(
                lease.work.worker_identity_digest,
                lease.work.checker_identity_digest,
            ):
                raise DistributedHTTPError(403, "capability_not_authorized")
            if digest in lease.work.input_blob_digests:
                authorized = True
            else:
                authorized = False
        if not authorized:
            raise DistributedHTTPError(404, "input_not_in_lease")
        # Immutable object reads must not queue every worker's heartbeat.
        payload = self._objects.get(digest)
        if type(payload) is not bytes or sha256_digest(payload) != digest:
            raise DistributedHTTPError(500, "object_integrity_failure")
        with self._fence.lease_guard() as epoch:
            self._resume(credential, epoch.epoch, reference_only=True)
        return payload

    def heartbeat(
        self,
        principal: DistributedWorkerPrincipal,
        credential: DistributedLeaseCredential,
    ) -> int:
        with self._fence.lease_guard() as epoch:
            lease = self._resume(credential, epoch.epoch, reference_only=True)
            if not lease.consumer_id.startswith(
                f"{principal.principal_id}:"
            ) or not principal.permits(
                lease.work.worker_identity_digest,
                lease.work.checker_identity_digest,
            ):
                raise DistributedHTTPError(403, "capability_not_authorized")
            return self._broker.heartbeat(lease).lease_expires_ns

    def discovery_updates(self, principal, credential, after):
        from .discovery_updates import UPDATE_PROFILE
        if type(after) is not int or not 0 <= after <= 1000000:
            raise DistributedHTTPError(400, "invalid_discovery_cursor")
        with self._fence.lease_guard() as epoch:
            lease = self._resume(credential, epoch.epoch, reference_only=True)
            if not lease.consumer_id.startswith(f"{principal.principal_id}:") or not principal.permits(
                    lease.work.worker_identity_digest, lease.work.checker_identity_digest):
                raise DistributedHTTPError(403, "capability_not_authorized")
            if self._discovery_updates is None:
                return {"profile": UPDATE_PROFILE, "cursor": after, "available": False}
            envelope = lease.action.envelope
        # A discovery snapshot can replay a large DAG and package certificates.
        # It is advisory, so never hold the common lease lock while building it.
        # The callback reads the same append-only journals/CAS it used before;
        # revalidation below fences a takeover or stale generation mid-build.
        response = self._discovery_updates(envelope, after)
        with self._fence.lease_guard() as epoch:
            self._resume(credential, epoch.epoch, reference_only=True)
        return response

    def complete(
        self,
        principal: DistributedWorkerPrincipal,
        credential: DistributedLeaseCredential,
        completion_payload: bytes,
    ) -> tuple[str, str]:
        with self._fence.lease_guard() as epoch:
            lease = self._resume(
                credential,
                epoch.epoch,
                allow_completed=True,
                reference_only=True,
            )
            if not lease.consumer_id.startswith(
                f"{principal.principal_id}:"
            ) or not principal.permits(
                lease.work.worker_identity_digest,
                lease.work.checker_identity_digest,
            ):
                raise DistributedHTTPError(403, "capability_not_authorized")
            epoch_number = epoch.epoch
        # Full input validation and decoding are bounded, but potentially much
        # slower than a heartbeat when the evidence corpus grows. Keep them
        # outside the shared lease lock and revalidate before any mutation.
        lease = self._resume(credential, epoch_number, allow_completed=True)
        work_bundle = WorkBundle.bind(
            lease.work, lease.action, self._resolved_inputs(lease),
        )
        completion_bundle = CompletionBundle.from_bytes(completion_payload, work_bundle)
        attempt = completion_bundle.checked_attempt(work_bundle)
        with self._fence.lease_guard() as epoch:
            self._resume(credential, epoch.epoch, allow_completed=True, reference_only=True)
            completion = self._broker.complete(lease, attempt)
            if completion != completion_bundle.completion:
                raise DistributedHTTPError(409, "completion_receipt_mismatch")
            return completion.work_digest, completion.completion_digest

    def record_activity(
        self,
        principal: DistributedWorkerPrincipal,
        credential: DistributedLeaseCredential,
        activity: ResearchRuntimeActivityRecord,
    ) -> str:
        """Correlate one disposable report to its authenticated exact lease."""

        if self._activity_recorder is None:
            raise DistributedHTTPError(404, "activity_not_configured")
        if type(activity) is not ResearchRuntimeActivityRecord:
            raise DistributedHTTPError(400, "invalid_activity")
        activity.__post_init__()
        with self._fence.lease_guard() as epoch:
            lease = self._resume(
                credential,
                epoch.epoch,
                allow_completed=True,
                reference_only=True,
            )
            if not lease.consumer_id.startswith(
                f"{principal.principal_id}:"
            ) or not principal.permits(
                lease.work.worker_identity_digest,
                lease.work.checker_identity_digest,
            ):
                raise DistributedHTTPError(403, "capability_not_authorized")
            if (
                activity.campaign_digest != lease.work.campaign_digest
                or activity.action_digest != lease.work.action_digest
                or activity.node_envelope_digest
                != lease.work.node_envelope_digest
                or credential.work_digest != lease.work.work_digest
                or credential.generation != lease.generation
            ):
                raise DistributedHTTPError(409, "activity_lease_mismatch")
            return self._activity_recorder.record(
                principal_id=principal.principal_id,
                consumer_id=lease.consumer_id,
                work_digest=lease.work.work_digest,
                generation=lease.generation,
                activity=activity,
            )


class _DistributedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        service: FencedBrokerService,
        principals: tuple[DistributedWorkerPrincipal, ...],
    ) -> None:
        self.service = service
        self.principals = principals
        super().__init__(address, _DistributedRequestHandler)


class _DistributedRequestHandler(BaseHTTPRequestHandler):
    server: _DistributedHTTPServer
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        return

    def _bearer_token(self) -> str:
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            raise DistributedHTTPError(401, "authentication_required")
        token = header[7:]
        if _TOKEN.fullmatch(token) is None:
            raise DistributedHTTPError(401, "authentication_failed")
        return token

    def _peer_certificate(self) -> bytes | None:
        if isinstance(self.connection, ssl.SSLSocket):
            certificate = self.connection.getpeercert(binary_form=True)
            return certificate if type(certificate) is bytes else None
        return None

    def _principal(self) -> DistributedWorkerPrincipal:
        token = self._bearer_token()
        if self.server.service.control_plane is not None:
            matched = self.server.service.resolve_transport_principal(token)
            matched.authenticate_client_certificate(self._peer_certificate())
            return matched
        matched: DistributedWorkerPrincipal | None = None
        for principal in self.server.principals:
            if hmac.compare_digest(token, principal.bearer_token):
                matched = principal
        if matched is None:
            raise DistributedHTTPError(401, "authentication_failed")
        matched.authenticate_client_certificate(self._peer_certificate())
        return matched

    def _worker_control_receipt(self, application) -> None:  # type: ignore[no-untyped-def]
        self._json(
            HTTPStatus.OK,
            {
                "profile": WORKER_CONTROL_RECEIPT_PROFILE,
                "receipt": application.receipt.to_dict(),
                "replayed": application.replayed,
            },
        )

    def _control_worker_view(
        self,
        *,
        principal_id: str,
        enrollment_digest: str,
        allowed_states: frozenset[str],
    ):  # type: ignore[no-untyped-def]
        control = self.server.service.control_plane
        if control is None:
            raise DistributedHTTPError(404, "control_not_configured")
        matching = tuple(
            worker
            for worker in control.snapshot(audit_limit=0).workers
            if worker.principal_id == principal_id
            and worker.enrollment_digest == enrollment_digest
        )
        if len(matching) != 1 or matching[0].state not in allowed_states:
            raise DistributedHTTPError(409, "worker_control_conflict")
        self.server.service.require_worker_admission(principal_id, matching[0].client_certificate_digest)
        certificate = self._peer_certificate()
        if (
            type(certificate) is not bytes
            or sha256_digest(certificate) != matching[0].client_certificate_digest
        ):
            raise DistributedHTTPError(401, "workload_identity_failed")
        return control, matching[0]

    def _activate_worker(self) -> None:
        request = DistributedWorkerActivationRequest.from_bytes(
            self._body(MAX_CONTROL_REQUEST_BYTES)
        )
        control, _worker = self._control_worker_view(
            principal_id=request.worker_principal_id,
            enrollment_digest=request.enrollment_digest,
            # Authentication must not suppress an exact idempotent replay
            # after a later lifecycle transition.  The control plane checks
            # replay before applying the pending -> active state rule.
            allowed_states=frozenset(
                {"pending", "active", "drain_requested", "drained"}
            ),
        )
        application = control.activate_worker(
            request,
            worker_credential_token=self._bearer_token(),
        )
        self._worker_control_receipt(application)

    def _worker_control_status(self) -> None:
        raw = _decode_canonical_object(
            self._body(MAX_CONTROL_REQUEST_BYTES),
            label="worker control status request",
            maximum=MAX_CONTROL_REQUEST_BYTES,
        )
        body = _exact(
            raw,
            frozenset(
                {
                    "enrollment_digest",
                    "profile",
                    "worker_principal_id",
                }
            ),
            "worker_control_status_request",
        )
        if body["profile"] != WORKER_CONTROL_STATUS_REQUEST_PROFILE:
            raise DistributedHTTPError(400, "worker_control_status_profile_mismatch")
        principal_id = _routing_label(
            body["worker_principal_id"],
            "worker_principal_id",
        )
        enrollment_digest = _digest(
            body["enrollment_digest"],
            "enrollment_digest",
        )
        self._control_worker_view(
            principal_id=principal_id,
            enrollment_digest=enrollment_digest,
            allowed_states=frozenset(
                {"pending", "active", "drain_requested", "drained"}
            ),
        )
        status = self.server.service.worker_control_status(self._bearer_token())
        if (
            status.worker.principal_id != principal_id
            or status.worker.enrollment_digest != enrollment_digest
        ):
            raise DistributedHTTPError(409, "worker_control_status_mismatch")
        self._json(HTTPStatus.OK, status.to_dict())

    def _acknowledge_drained(self) -> None:
        acknowledgement = DistributedWorkerDrainAcknowledgement.from_bytes(
            self._body(MAX_CONTROL_REQUEST_BYTES)
        )
        _control, _worker = self._control_worker_view(
            principal_id=acknowledgement.worker_principal_id,
            enrollment_digest=acknowledgement.enrollment_digest,
            allowed_states=frozenset({"drain_requested", "drained"}),
        )
        application = self.server.service.acknowledge_worker_drained(
            acknowledgement,
            worker_credential_token=self._bearer_token(),
        )
        self._worker_control_receipt(application)

    def _body(self, maximum: int) -> bytes:
        if self.headers.get("Transfer-Encoding") is not None:
            raise DistributedHTTPError(400, "transfer_encoding_forbidden")
        raw_length = self.headers.get("Content-Length")
        try:
            length = int(raw_length) if raw_length is not None else -1
        except ValueError as exc:
            raise DistributedHTTPError(400, "invalid_content_length") from exc
        if length < 0:
            raise DistributedHTTPError(411, "content_length_required")
        if length > maximum:
            raise DistributedHTTPError(413, "request_too_large")
        payload = self.rfile.read(length)
        if len(payload) != length:
            raise DistributedHTTPError(400, "truncated_request")
        return payload

    def _json(self, status: int, value: dict[str, object]) -> None:
        payload = canonical_json_bytes(value)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def _raw(self, payload: bytes) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)

    def _error(self, error: DistributedHTTPError) -> None:
        try:
            self._json(
                error.status,
                {"profile": ERROR_RESPONSE_PROFILE, "reason_code": error.reason_code},
            )
        except (BrokenPipeError, ConnectionResetError):
            # Expired claims commonly have no caller left to read the error.
            self.close_connection = True

    def do_POST(self) -> None:
        self._handle_post(request_started=time.monotonic())

    def _handle_post(self, *, request_started: float) -> None:
        try:
            if self.path == "/v1/activate":
                self._activate_worker()
                return
            if self.path == "/v1/control-state":
                self._worker_control_status()
                return
            if self.path == "/v1/drain-ack":
                self._acknowledge_drained()
                return
            principal = self._principal()
            if self.path == "/v1/discovery-updates":
                raw = _decode_canonical_object(self._body(MAX_CONTROL_REQUEST_BYTES),
                    label="discovery update request", maximum=MAX_CONTROL_REQUEST_BYTES)
                body = _exact(raw, frozenset({"credential", "after"}), "discovery_update_request")
                self._json(HTTPStatus.OK, self.server.service.discovery_updates(principal,
                    DistributedLeaseCredential.from_dict(body["credential"]), body["after"]))
                return
            if self.path == "/v1/claim":
                timeouts = self.headers.get_all(CLAIM_TIMEOUT_HEADER, [])
                if not timeouts:
                    timeout_ms = DEFAULT_CLAIM_TIMEOUT_MS
                elif (len(timeouts) == 1 and re.fullmatch(r"[0-9]{1,6}", timeouts[0])
                      and 1 <= int(timeouts[0]) <= MAX_CLAIM_TIMEOUT_MS):
                    timeout_ms = int(timeouts[0])
                else:
                    raise DistributedHTTPError(400, "invalid_claim_timeout")
                # Reserve time for lease serialization and the response. Old
                # clients keep the existing 30-second transport default.
                request_deadline = request_started + 0.8 * timeout_ms / 1000
                raw = _decode_canonical_object(
                    self._body(MAX_CONTROL_REQUEST_BYTES),
                    label="claim request",
                    maximum=MAX_CONTROL_REQUEST_BYTES,
                )
                body = _exact(
                    raw,
                    frozenset(
                        {
                            "checker_identity_digest",
                            "consumer_id",
                            "profile",
                            "worker_identity_digest",
                        }
                    ),
                    "claim_request",
                )
                if body["profile"] != CLAIM_REQUEST_PROFILE:
                    raise DistributedHTTPError(400, "claim_profile_mismatch")
                grant = self.server.service.claim(
                    principal,
                    body["consumer_id"],  # type: ignore[arg-type]
                    body["worker_identity_digest"],  # type: ignore[arg-type]
                    body["checker_identity_digest"],  # type: ignore[arg-type]
                    request_deadline=request_deadline,
                )
                if grant is None:
                    self.send_response(HTTPStatus.NO_CONTENT)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                self._json(
                    HTTPStatus.OK,
                    {
                        "credential": grant.credential.to_dict(),
                        "lease_expires_ns": grant.lease_expires_ns,
                        "profile": CLAIM_RESPONSE_PROFILE,
                        "work_bundle_base64": base64.b64encode(
                            grant.work_bundle.to_bytes()
                        ).decode("ascii"),
                    },
                )
                return

            if self.path == "/v1/input":
                raw = _decode_canonical_object(
                    self._body(MAX_CONTROL_REQUEST_BYTES),
                    label="input request",
                    maximum=MAX_CONTROL_REQUEST_BYTES,
                )
                body = _exact(
                    raw,
                    frozenset({"credential", "payload_digest", "profile"}),
                    "input_request",
                )
                if body["profile"] != INPUT_REQUEST_PROFILE:
                    raise DistributedHTTPError(400, "input_profile_mismatch")
                self._raw(
                    self.server.service.input_blob(
                        principal,
                        DistributedLeaseCredential.from_dict(body["credential"]),
                        body["payload_digest"],  # type: ignore[arg-type]
                    )
                )
                return

            if self.path == "/v1/heartbeat":
                raw = _decode_canonical_object(
                    self._body(MAX_CONTROL_REQUEST_BYTES),
                    label="heartbeat request",
                    maximum=MAX_CONTROL_REQUEST_BYTES,
                )
                body = _exact(
                    raw,
                    frozenset({"credential", "profile"}),
                    "heartbeat_request",
                )
                if body["profile"] != HEARTBEAT_REQUEST_PROFILE:
                    raise DistributedHTTPError(400, "heartbeat_profile_mismatch")
                expiry = self.server.service.heartbeat(
                    principal,
                    DistributedLeaseCredential.from_dict(body["credential"]),
                )
                self._json(
                    HTTPStatus.OK,
                    {
                        "lease_expires_ns": expiry,
                        "profile": HEARTBEAT_RESPONSE_PROFILE,
                    },
                )
                return

            if self.path == "/v1/activity":
                raw = _decode_canonical_object(
                    self._body(MAX_ACTIVITY_REQUEST_BYTES),
                    label="activity request",
                    maximum=MAX_ACTIVITY_REQUEST_BYTES,
                )
                body = _exact(
                    raw,
                    frozenset({"activity_base64", "credential", "profile"}),
                    "activity_request",
                )
                if body["profile"] != ACTIVITY_REQUEST_PROFILE:
                    raise DistributedHTTPError(400, "activity_profile_mismatch")
                activity_payload = _base64_bytes(
                    body["activity_base64"],
                    "activity",
                    MAX_RUNTIME_ACTIVITY_BYTES,
                )
                status = self.server.service.record_activity(
                    principal,
                    DistributedLeaseCredential.from_dict(body["credential"]),
                    ResearchRuntimeActivityRecord.from_bytes(activity_payload),
                )
                self._json(
                    HTTPStatus.OK,
                    {
                        "profile": ACTIVITY_RECEIPT_PROFILE,
                        "status": status,
                    },
                )
                return

            if self.path == "/v1/complete":
                raw = _decode_canonical_object(
                    self._body(MAX_COMPLETION_REQUEST_BYTES),
                    label="completion request",
                    maximum=MAX_COMPLETION_REQUEST_BYTES,
                )
                body = _exact(
                    raw,
                    frozenset(
                        {"completion_bundle_base64", "credential", "profile"}
                    ),
                    "completion_request",
                )
                if body["profile"] != COMPLETION_REQUEST_PROFILE:
                    raise DistributedHTTPError(400, "completion_profile_mismatch")
                completion_payload = _base64_bytes(
                    body["completion_bundle_base64"],
                    "completion_bundle",
                    MAX_COMPLETION_BUNDLE_BYTES,
                )
                work_digest, completion_digest = self.server.service.complete(
                    principal,
                    DistributedLeaseCredential.from_dict(body["credential"]),
                    completion_payload,
                )
                self._json(
                    HTTPStatus.OK,
                    {
                        "completion_digest": completion_digest,
                        "profile": COMPLETION_RECEIPT_PROFILE,
                        "status": "durably_completed",
                        "work_digest": work_digest,
                    },
                )
                return
            raise DistributedHTTPError(404, "route_not_found")
        except DistributedHTTPError as exc:
            self._error(exc)
        except DistributedControlUnauthorized as exc:
            del exc
            self._error(DistributedHTTPError(401, "control_authentication_failed"))
        except (DistributedControlConflict, DistributedControlReplayRejected) as exc:
            del exc
            self._error(DistributedHTTPError(409, "control_conflict"))
        except (DistributedControlError, SchemaValidationError) as exc:
            del exc
            self._error(DistributedHTTPError(400, "control_request_rejected"))
        except DistributedActivityConflict as exc:
            del exc
            self._error(DistributedHTTPError(409, "activity_conflict"))
        except (DistributedWireError, ExperimentalBrokerConflict) as exc:
            del exc
            self._error(DistributedHTTPError(409, "completion_conflict"))
        except (ExperimentalBrokerLeaseLost, CoordinatorFenceLost) as exc:
            del exc
            self._error(DistributedHTTPError(409, "lease_lost"))
        except ExperimentalBrokerError as exc:
            del exc
            self._error(DistributedHTTPError(400, "broker_request_rejected"))
        except (DistributedActivityError, ResearchRuntimeActivityError) as exc:
            del exc
            self._error(DistributedHTTPError(400, "activity_request_rejected"))
        except (BrokenPipeError, ConnectionResetError):
            # The request may already be committed. Do not attempt a second
            # response on a dead socket; the client's durable outbox retries
            # the same completion identity through the normal idempotent path.
            self.close_connection = True
        except Exception as exc:  # fail closed without reflecting internals
            del exc
            self._error(DistributedHTTPError(500, "internal_error"))

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._json(
                HTTPStatus.OK,
                {
                    "authority_effect": "none",
                    "profile": "proofgraph.research.distributed-health/1",
                    "status": "ok",
                },
            )
            return
        self._error(DistributedHTTPError(405, "method_not_allowed"))

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_PUT(self) -> None:
        self._error(DistributedHTTPError(405, "method_not_allowed"))

    def do_DELETE(self) -> None:
        self._error(DistributedHTTPError(405, "method_not_allowed"))

    def do_PATCH(self) -> None:
        self._error(DistributedHTTPError(405, "method_not_allowed"))


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def create_distributed_server(
    host: str,
    port: int,
    service: FencedBrokerService,
    principals: tuple[DistributedWorkerPrincipal, ...],
    *,
    tls_context: ssl.SSLContext | None = None,
) -> ThreadingHTTPServer:
    if type(host) is not str or type(port) is not int or not 0 <= port <= 65535:
        raise DistributedHTTPError(400, "invalid_bind_address")
    if type(service) is not FencedBrokerService:
        raise TypeError("server requires an exact fenced broker service")
    if type(principals) is not tuple or (
        not principals and service.control_plane is None
    ):
        raise DistributedHTTPError(400, "invalid_principals")
    if any(type(item) is not DistributedWorkerPrincipal for item in principals):
        raise DistributedHTTPError(400, "invalid_principals")
    if len({item.principal_id for item in principals}) != len(principals) or len(
        {item.bearer_token for item in principals}
    ) != len(principals):
        raise DistributedHTTPError(400, "duplicate_principal")
    certificate_bound = service.control_plane is not None or any(
        item.client_certificate_digest is not None for item in principals
    )
    if certificate_bound and tls_context is None:
        raise DistributedHTTPError(400, "tls_required_for_workload_identity")
    if (
        certificate_bound
        and tls_context is not None
        and tls_context.verify_mode == ssl.CERT_NONE
    ):
        raise DistributedHTTPError(
            400,
            "client_certificate_verification_required",
        )
    if tls_context is None and not _loopback(host):
        raise DistributedHTTPError(400, "tls_required_for_non_loopback")
    server = _DistributedHTTPServer((host, port), service, principals)
    if tls_context is not None:
        server.socket = tls_context.wrap_socket(server.socket, server_side=True)
    return server


def create_mtls_server_context(
    *,
    certificate_file: str,
    private_key_file: str,
    client_ca_file: str,
) -> ssl.SSLContext:
    """Build a strict server context for pre-enrolled worker certificates."""

    for value, label in (
        (certificate_file, "certificate_file"),
        (private_key_file, "private_key_file"),
        (client_ca_file, "client_ca_file"),
    ):
        if type(value) is not str or not value or value.strip() != value:
            raise DistributedHTTPError(400, f"invalid_{label}")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.load_cert_chain(certificate_file, private_key_file)
        context.load_verify_locations(cafile=client_ca_file)
    except (OSError, ssl.SSLError) as exc:
        raise DistributedHTTPError(400, "invalid_server_tls_material") from exc
    context.verify_mode = ssl.CERT_REQUIRED
    return context


def create_mtls_client_context(
    *,
    server_ca_file: str,
    certificate_file: str,
    private_key_file: str,
) -> ssl.SSLContext:
    """Build a hostname-verifying client context with one worker identity."""

    for value, label in (
        (server_ca_file, "server_ca_file"),
        (certificate_file, "certificate_file"),
        (private_key_file, "private_key_file"),
    ):
        if type(value) is not str or not value or value.strip() != value:
            raise DistributedHTTPError(400, f"invalid_{label}")
    try:
        context = ssl.create_default_context(
            purpose=ssl.Purpose.SERVER_AUTH,
            cafile=server_ca_file,
        )
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certificate_file, private_key_file)
    except (OSError, ssl.SSLError) as exc:
        raise DistributedHTTPError(400, "invalid_client_tls_material") from exc
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


class DistributedHTTPClient:
    """Small canonical client used by pinned worker agents."""

    def __init__(
        self,
        base_url: str | StaticCoordinatorEndpoint,
        bearer_token: str,
        *,
        timeout_seconds: float = 30.0,
        tls_context: ssl.SSLContext | None = None,
        alternate_endpoints: tuple[StaticCoordinatorEndpoint, ...] = (),
    ) -> None:
        endpoint: StaticCoordinatorEndpoint | None = None
        if type(base_url) is StaticCoordinatorEndpoint:
            endpoint = base_url
            endpoint.__post_init__()
            configured_url = endpoint.base_url
        else:
            configured_url = base_url
        if (
            type(configured_url) is not str
            or not configured_url
            or configured_url.strip() != configured_url
        ):
            raise DistributedHTTPError(400, "invalid_base_url")
        try:
            parsed = urllib.parse.urlsplit(configured_url)
            port = parsed.port
        except ValueError as exc:
            raise DistributedHTTPError(400, "invalid_base_url") from exc
        if (
            parsed.scheme not in ("http", "https")
            or parsed.hostname is None
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
            or (port is not None and not 1 <= port <= 65535)
        ):
            raise DistributedHTTPError(400, "invalid_base_url")
        if parsed.scheme == "http" and not _loopback(parsed.hostname):
            raise DistributedHTTPError(400, "plaintext_requires_loopback")
        if type(bearer_token) is not str or _TOKEN.fullmatch(bearer_token) is None:
            raise DistributedHTTPError(400, "invalid_bearer_token")
        if type(timeout_seconds) not in (int, float) or timeout_seconds <= 0:
            raise DistributedHTTPError(400, "invalid_timeout")
        if tls_context is not None and not isinstance(tls_context, ssl.SSLContext):
            raise DistributedHTTPError(400, "invalid_tls_context")
        if endpoint is not None and tls_context is None:
            raise DistributedHTTPError(400, "mtls_context_required")
        if (
            endpoint is not None
            and tls_context is not None
            and (
                tls_context.verify_mode != ssl.CERT_REQUIRED
                or not tls_context.check_hostname
            )
        ):
            raise DistributedHTTPError(400, "server_verification_required")
        self.base_url = configured_url.rstrip("/")
        self.endpoint = endpoint
        self.coordinator_origin = (
            self.base_url if endpoint is None else endpoint.endpoint_digest
        )
        self.bearer_token = bearer_token
        self.timeout_seconds = float(timeout_seconds)
        self.tls_context = tls_context
        if type(alternate_endpoints) is not tuple or len(alternate_endpoints) > 7:
            raise DistributedHTTPError(400, "invalid_alternate_endpoints")
        for alternate in alternate_endpoints:
            if endpoint is None or type(alternate) is not StaticCoordinatorEndpoint:
                raise DistributedHTTPError(400, "pinned_endpoint_required")
            alternate.__post_init__()
            if (alternate.coordinator_id != endpoint.coordinator_id
                or alternate.coordinator_identity_digest != endpoint.coordinator_identity_digest
                or alternate.server_certificate_digest != endpoint.server_certificate_digest):
                raise DistributedHTTPError(400, "alternate_coordinator_identity_mismatch")
        self._origins = (self.base_url,) + tuple(item.base_url for item in alternate_endpoints)
        if len(set(self._origins)) != len(self._origins):
            raise DistributedHTTPError(400, "duplicate_coordinator_origin")
        self._origin_index = 0
        self._origin_lock = threading.Lock()
        handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
        if endpoint is not None:
            if tls_context is None:  # pragma: no cover - guarded above
                raise DistributedHTTPError(400, "mtls_context_required")
            handlers.append(
                _PinnedHTTPSHandler(
                    context=tls_context,
                    expected_certificate_digest=(
                        endpoint.server_certificate_digest
                    ),
                )
            )
        elif tls_context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=tls_context))
        self._opener = urllib.request.build_opener(*handlers)

    @staticmethod
    def _bounded_response_body(
        response,  # type: ignore[no-untyped-def]
        maximum: int,
    ) -> bytes:
        if type(maximum) is not int or maximum < 0:
            raise DistributedHTTPError(500, "invalid_response_cap")
        declared_raw = response.headers.get("Content-Length")
        declared: int | None = None
        if declared_raw is not None:
            try:
                declared = int(declared_raw)
            except ValueError as exc:
                raise DistributedHTTPError(
                    502,
                    "invalid_response_length",
                ) from exc
            if declared < 0:
                raise DistributedHTTPError(502, "invalid_response_length")
            if declared > maximum:
                raise DistributedHTTPError(502, "response_too_large")
        try:
            payload = response.read(maximum + 1)
        except (OSError, http.client.HTTPException) as exc:
            raise DistributedHTTPError(502, "response_read_failed") from exc
        if len(payload) > maximum:
            raise DistributedHTTPError(502, "response_too_large")
        if declared is not None and declared != len(payload):
            raise DistributedHTTPError(502, "response_length_mismatch")
        return payload

    def _request(
        self,
        path: str,
        value: dict[str, object],
        *,
        maximum_response_bytes: int,
    ) -> bytes | None:
        return self._request_bytes(
            path,
            canonical_json_bytes(value),
            maximum_response_bytes=maximum_response_bytes,
        )

    def _request_bytes(
        self,
        path: str,
        payload: bytes,
        *,
        maximum_response_bytes: int,
    ) -> bytes | None:
        if type(payload) is not bytes:
            raise DistributedHTTPError(400, "invalid_request_payload")
        with self._origin_lock:
            origin = self._origins[self._origin_index]
        headers = {
            "Authorization": f"Bearer {self.bearer_token}",
            "Content-Type": "application/json",
        }
        if path == "/v1/claim":
            headers[CLAIM_TIMEOUT_HEADER] = str(max(1, min(
                MAX_CLAIM_TIMEOUT_MS, int(self.timeout_seconds * 1000),
            )))
        request = urllib.request.Request(
            origin + path,
            data=payload,
            method="POST",
            headers=headers,
        )
        try:
            with self._opener.open(
                request,
                timeout=self.timeout_seconds,
            ) as response:
                if response.status not in (HTTPStatus.OK, HTTPStatus.NO_CONTENT):
                    raise DistributedHTTPError(502, "unexpected_response_status")
                if response.status == HTTPStatus.NO_CONTENT:
                    if self._bounded_response_body(response, 0):
                        raise DistributedHTTPError(502, "no_content_response_body")
                    return None
                return self._bounded_response_body(
                    response,
                    maximum_response_bytes,
                )
        except urllib.error.HTTPError as exc:
            reason = "http_error"
            try:
                body = _decode_canonical_object(
                    self._bounded_response_body(exc, MAX_CONTROL_REQUEST_BYTES),
                    label="error response",
                    maximum=MAX_CONTROL_REQUEST_BYTES,
                )
                if body.get("profile") == ERROR_RESPONSE_PROFILE and type(
                    body.get("reason_code")
                ) is str:
                    reason = body["reason_code"]
            except Exception:
                pass
            finally:
                exc.close()
            if exc.code in (502, 503, 504) or (exc.code == 409 and reason == "lease_lost"):
                self._advance_origin(origin)
            raise DistributedHTTPError(exc.code, reason) from exc
        except DistributedHTTPError as exc:
            if exc.status in (502, 503, 504):
                self._advance_origin(origin)
            raise
        except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
            self._advance_origin(origin)
            raise DistributedHTTPError(503, "transport_unavailable") from exc

    def _advance_origin(self, failed_origin: str) -> None:
        # Do not replay a POST here: the worker's existing outbox/retry policy
        # owns ambiguous completions. Keep its logical coordinator binding.
        with self._origin_lock:
            if self._origins[self._origin_index] == failed_origin:
                self._origin_index = (self._origin_index + 1) % len(self._origins)

    @staticmethod
    def _worker_control_application(payload: bytes) -> DistributedControlApplication:
        raw = _decode_canonical_object(
            payload,
            label="worker control receipt",
            maximum=MAX_CONTROL_REQUEST_BYTES,
        )
        body = _exact(
            raw,
            frozenset({"profile", "receipt", "replayed"}),
            "worker_control_receipt",
        )
        if (
            body["profile"] != WORKER_CONTROL_RECEIPT_PROFILE
            or type(body["replayed"]) is not bool
        ):
            raise DistributedHTTPError(502, "worker_control_receipt_mismatch")
        try:
            receipt = DistributedControlReceipt.from_dict(body["receipt"])
            receipt.require_valid_digest()
        except (SchemaValidationError, TypeError, ValueError) as exc:
            raise DistributedHTTPError(
                502,
                "worker_control_receipt_mismatch",
            ) from exc
        return DistributedControlApplication(
            receipt=receipt,
            replayed=body["replayed"],  # type: ignore[arg-type]
        )

    @staticmethod
    def _require_worker_control_binding(
        application: DistributedControlApplication,
        request: (
            DistributedWorkerActivationRequest
            | DistributedWorkerDrainAcknowledgement
        ),
        *,
        command_kind: str,
        prior_state: str,
        new_state: str,
    ) -> DistributedControlApplication:
        """Reject a valid receipt that belongs to another worker request."""

        receipt = application.receipt
        if (
            receipt.request_digest != request.request_digest
            or receipt.coordinator_id != request.coordinator_id
            or receipt.coordinator_epoch != request.coordinator_epoch
            or receipt.idempotency_key != request.idempotency_key
            or receipt.actor_principal_id != request.worker_principal_id
            or receipt.command_kind != command_kind
            or receipt.target_kind != "worker"
            or receipt.target_id != request.worker_principal_id
            or receipt.prior_state != prior_state
            or receipt.new_state != new_state
            or receipt.prior_revision != request.expected_revision
            or receipt.new_revision != request.expected_revision + 1
        ):
            raise DistributedHTTPError(502, "worker_control_receipt_mismatch")
        return application

    def activate_worker(
        self,
        request: DistributedWorkerActivationRequest,
    ) -> DistributedControlApplication:
        """Activate one pending, credential- and certificate-bound worker."""

        if type(request) is not DistributedWorkerActivationRequest:
            raise DistributedHTTPError(400, "invalid_worker_activation")
        response = self._request_bytes(
            "/v1/activate",
            request.to_bytes(),
            maximum_response_bytes=MAX_CONTROL_REQUEST_BYTES,
        )
        if response is None:
            raise DistributedHTTPError(502, "worker_control_response_missing")
        return self._require_worker_control_binding(
            self._worker_control_application(response),
            request,
            command_kind="activate",
            prior_state="pending",
            new_state="active",
        )

    def worker_control_status(
        self,
        *,
        worker_principal_id: str,
        enrollment_digest: str,
    ) -> DistributedWorkerControlStatus:
        """Read this certificate- and bearer-bound worker's lifecycle state."""

        principal = _routing_label(worker_principal_id, "worker_principal_id")
        enrollment = _digest(enrollment_digest, "enrollment_digest")
        response = self._request(
            "/v1/control-state",
            {
                "enrollment_digest": enrollment,
                "profile": WORKER_CONTROL_STATUS_REQUEST_PROFILE,
                "worker_principal_id": principal,
            },
            maximum_response_bytes=MAX_CONTROL_REQUEST_BYTES,
        )
        if response is None:
            raise DistributedHTTPError(502, "worker_control_status_missing")
        try:
            status = DistributedWorkerControlStatus.from_bytes(response)
        except (SchemaValidationError, TypeError, ValueError) as exc:
            raise DistributedHTTPError(
                502,
                "worker_control_status_mismatch",
            ) from exc
        if (
            status.worker.principal_id != principal
            or status.worker.enrollment_digest != enrollment
            or (
                self.endpoint is not None
                and status.coordinator_id != self.endpoint.coordinator_id
            )
        ):
            raise DistributedHTTPError(502, "worker_control_status_mismatch")
        return status

    def acknowledge_drained(
        self,
        acknowledgement: DistributedWorkerDrainAcknowledgement,
    ) -> DistributedControlApplication:
        """Acknowledge that this authenticated draining worker has stopped."""

        if type(acknowledgement) is not DistributedWorkerDrainAcknowledgement:
            raise DistributedHTTPError(400, "invalid_worker_drain_ack")
        response = self._request_bytes(
            "/v1/drain-ack",
            acknowledgement.to_bytes(),
            maximum_response_bytes=MAX_CONTROL_REQUEST_BYTES,
        )
        if response is None:
            raise DistributedHTTPError(502, "worker_control_response_missing")
        return self._require_worker_control_binding(
            self._worker_control_application(response),
            acknowledgement,
            command_kind="drain_ack",
            prior_state="drain_requested",
            new_state="drained",
        )

    def claim(
        self,
        consumer_id: str,
        worker_identity_digest: str,
        checker_identity_digest: str,
    ) -> DistributedLeaseGrant | None:
        payload = self._request(
            "/v1/claim",
            {
                "checker_identity_digest": checker_identity_digest,
                "consumer_id": consumer_id,
                "profile": CLAIM_REQUEST_PROFILE,
                "worker_identity_digest": worker_identity_digest,
            },
            maximum_response_bytes=MAX_CLAIM_RESPONSE_BYTES,
        )
        if payload is None:
            return None
        raw = _decode_canonical_object(
            payload,
            label="claim response",
            maximum=MAX_CLAIM_RESPONSE_BYTES,
        )
        body = _exact(
            raw,
            frozenset(
                {"credential", "lease_expires_ns", "profile", "work_bundle_base64"}
            ),
            "claim_response",
        )
        if body["profile"] != CLAIM_RESPONSE_PROFILE:
            raise DistributedHTTPError(502, "claim_response_profile_mismatch")
        bundle_payload = _base64_bytes(
            body["work_bundle_base64"], "work_bundle", MAX_WORK_BUNDLE_BYTES
        )
        return DistributedLeaseGrant(
            DistributedLeaseCredential.from_dict(body["credential"]),
            _positive(body["lease_expires_ns"], "lease_expiry"),
            WorkBundle.from_bytes(bundle_payload),
        )

    def input_blob(
        self,
        grant: DistributedLeaseGrant,
        payload_digest: str,
    ) -> bytes:
        manifest = {
            item.payload_digest: item for item in grant.work_bundle.input_manifest
        }
        if payload_digest not in manifest:
            raise DistributedHTTPError(400, "input_not_in_bundle")
        payload = self._request(
            "/v1/input",
            {
                "credential": grant.credential.to_dict(),
                "payload_digest": payload_digest,
                "profile": INPUT_REQUEST_PROFILE,
            },
            maximum_response_bytes=manifest[payload_digest].size_bytes,
        )
        if payload is None:
            raise DistributedHTTPError(502, "missing_input_response")
        try:
            manifest[payload_digest].require_payload(payload)
        except DistributedWireError as exc:
            raise DistributedHTTPError(502, "input_digest_mismatch") from exc
        return payload

    def heartbeat(self, grant: DistributedLeaseGrant) -> DistributedLeaseGrant:
        payload = self._request(
            "/v1/heartbeat",
            {
                "credential": grant.credential.to_dict(),
                "profile": HEARTBEAT_REQUEST_PROFILE,
            },
            maximum_response_bytes=MAX_CONTROL_REQUEST_BYTES,
        )
        if payload is None:
            raise DistributedHTTPError(502, "missing_heartbeat_response")
        raw = _decode_canonical_object(
            payload, label="heartbeat response", maximum=MAX_CONTROL_REQUEST_BYTES
        )
        body = _exact(
            raw,
            frozenset({"lease_expires_ns", "profile"}),
            "heartbeat_response",
        )
        if body["profile"] != HEARTBEAT_RESPONSE_PROFILE:
            raise DistributedHTTPError(502, "heartbeat_response_profile_mismatch")
        return DistributedLeaseGrant(
            grant.credential,
            _positive(body["lease_expires_ns"], "lease_expiry"),
            grant.work_bundle,
        )

    def discovery_updates(self, grant: DistributedLeaseGrant, after: int):
        from .discovery_updates import MAX_UPDATE_BYTES
        payload = self._request("/v1/discovery-updates",
            {"credential": grant.credential.to_dict(), "after": after}, maximum_response_bytes=MAX_UPDATE_BYTES)
        if payload is None:
            raise DistributedHTTPError(502, "missing_discovery_response")
        return _decode_canonical_object(payload, label="discovery updates", maximum=MAX_UPDATE_BYTES)

    def report_activity(
        self,
        grant: DistributedLeaseGrant,
        activity: ResearchRuntimeActivityRecord,
    ) -> str:
        """Publish one authority-inert heartbeat bound to the current grant."""

        if type(grant) is not DistributedLeaseGrant:
            raise DistributedHTTPError(400, "invalid_lease_grant")
        grant.__post_init__()
        if type(activity) is not ResearchRuntimeActivityRecord:
            raise DistributedHTTPError(400, "invalid_activity")
        activity.__post_init__()
        work = grant.work_bundle.work_order
        if (
            activity.campaign_digest != work.campaign_digest
            or activity.action_digest != work.action_digest
            or activity.node_envelope_digest != work.node_envelope_digest
        ):
            raise DistributedHTTPError(400, "activity_grant_mismatch")
        response = self._request(
            "/v1/activity",
            {
                "activity_base64": base64.b64encode(activity.to_bytes()).decode(
                    "ascii"
                ),
                "credential": grant.credential.to_dict(),
                "profile": ACTIVITY_REQUEST_PROFILE,
            },
            maximum_response_bytes=MAX_CONTROL_REQUEST_BYTES,
        )
        if response is None:
            raise DistributedHTTPError(502, "missing_activity_response")
        raw = _decode_canonical_object(
            response,
            label="activity receipt",
            maximum=MAX_CONTROL_REQUEST_BYTES,
        )
        body = _exact(
            raw,
            frozenset({"profile", "status"}),
            "activity_receipt",
        )
        if (
            body["profile"] != ACTIVITY_RECEIPT_PROFILE
            or body["status"] not in {"recorded", "duplicate", "outdated"}
        ):
            raise DistributedHTTPError(502, "activity_receipt_mismatch")
        return body["status"]  # type: ignore[return-value]

    def complete(
        self,
        grant: DistributedLeaseGrant,
        completion_bundle: CompletionBundle | bytes,
    ) -> str:
        payload = (
            completion_bundle.to_bytes()
            if type(completion_bundle) is CompletionBundle
            else completion_bundle
        )
        if type(payload) is not bytes:
            raise DistributedHTTPError(400, "invalid_completion_bundle")
        response = self._request(
            "/v1/complete",
            {
                "completion_bundle_base64": base64.b64encode(payload).decode("ascii"),
                "credential": grant.credential.to_dict(),
                "profile": COMPLETION_REQUEST_PROFILE,
            },
            maximum_response_bytes=MAX_CONTROL_REQUEST_BYTES,
        )
        if response is None:
            raise DistributedHTTPError(502, "missing_completion_response")
        raw = _decode_canonical_object(
            response,
            label="completion receipt",
            maximum=MAX_CONTROL_REQUEST_BYTES,
        )
        body = _exact(
            raw,
            frozenset({"completion_digest", "profile", "status", "work_digest"}),
            "completion_receipt",
        )
        if (
            body["profile"] != COMPLETION_RECEIPT_PROFILE
            or body["status"] != "durably_completed"
            or body["work_digest"] != grant.credential.work_digest
        ):
            raise DistributedHTTPError(502, "completion_receipt_mismatch")
        return _digest(body["completion_digest"], "completion_digest")


def serve_in_thread(server: ThreadingHTTPServer) -> tuple[threading.Thread, str]:
    """Start a disposable server for tests/local orchestration."""

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    scheme = "https" if isinstance(server.socket, ssl.SSLSocket) else "http"
    return thread, f"{scheme}://{host}:{port}"


__all__ = [
    "ACTIVITY_RECEIPT_PROFILE",
    "ACTIVITY_REQUEST_PROFILE",
    "CLAIM_REQUEST_PROFILE",
    "CLAIM_RESPONSE_PROFILE",
    "COMPLETION_RECEIPT_PROFILE",
    "COMPLETION_REQUEST_PROFILE",
    "DistributedHTTPClient",
    "DistributedHTTPError",
    "DistributedLeaseCredential",
    "DistributedLeaseGrant",
    "DistributedWorkerPrincipal",
    "FencedBrokerService",
    "HEARTBEAT_REQUEST_PROFILE",
    "HEARTBEAT_RESPONSE_PROFILE",
    "INPUT_REQUEST_PROFILE",
    "MAX_ACTIVITY_REQUEST_BYTES",
    "WORKER_CONTROL_RECEIPT_PROFILE",
    "WORKER_CONTROL_STATUS_REQUEST_PROFILE",
    "create_mtls_client_context",
    "create_mtls_server_context",
    "create_distributed_server",
    "serve_in_thread",
]
