"""Authenticated loopback transport for the first process-split POC.

This service is intentionally small: it exposes the durable broker through
bounded canonical requests while one fenced coordinator process remains the
only owner of SQLite, CAS, and journal mutation objects.  Plain HTTP is allowed
only on loopback for same-host logical workers.  A non-loopback bind requires
an injected TLS context; public or untrusted deployment remains out of scope.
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
from typing import ClassVar
import urllib.error
import urllib.parse
import urllib.request

from proofgraph.canonical import canonical_json_bytes, validate_digest

from ._experimental_sqlite_broker import (
    ExperimentalBrokerConflict,
    ExperimentalBrokerError,
    ExperimentalBrokerLeaseLost,
    ExperimentalSQLiteResearchBroker,
)
from .distributed_runtime import CoordinatorFence, CoordinatorFenceLost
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
ERROR_RESPONSE_PROFILE = "proofgraph.research.distributed-error/1"

MAX_CONTROL_REQUEST_BYTES = 16 * 1024
MAX_COMPLETION_REQUEST_BYTES = (MAX_COMPLETION_BUNDLE_BYTES * 4 // 3) + 64 * 1024
MAX_CLAIM_RESPONSE_BYTES = (MAX_WORK_BUNDLE_BYTES * 4 // 3) + 64 * 1024
_LABEL = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.:@+-]{0,127}\Z")
# Principal and worker-chosen labels are joined with one literal colon before
# entering the broker.  Keeping the components delimiter-free makes that
# binding unambiguous and bounds the combined broker consumer label.
_ROUTING_LABEL = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.@+-]{0,62}\Z")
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

    def permits(self, worker: str, checker: str) -> bool:
        return (worker, checker) in self.capabilities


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
        broker: ExperimentalSQLiteResearchBroker,
        fence: CoordinatorFence,
    ) -> None:
        if type(broker) is not ExperimentalSQLiteResearchBroker:
            raise TypeError("distributed service requires the exact SQLite broker")
        if type(fence) is not CoordinatorFence:
            raise TypeError("distributed service requires an exact coordinator fence")
        fence.require_current()
        self._broker = broker
        self._fence = fence

    def claim(
        self,
        principal: DistributedWorkerPrincipal,
        consumer_id: str,
        worker_identity: str,
        checker_identity: str,
    ) -> DistributedLeaseGrant | None:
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
            lease = self._broker.claim(broker_consumer, worker, checker)
            if lease is None:
                return None
            bundle = WorkBundle.bind(
                lease.work,
                lease.action,
                lease.resolved_inputs(),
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
        *,
        allow_completed: bool = False,
    ):
        epoch = self._fence.require_current()
        if credential.coordinator_epoch != epoch.epoch:
            raise CoordinatorFenceLost("worker lease belongs to another epoch")
        return self._broker.resume_lease(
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
        with self._fence.guard():
            lease = self._resume(credential)
            if not lease.consumer_id.startswith(
                f"{principal.principal_id}:"
            ) or not principal.permits(
                lease.work.worker_identity_digest,
                lease.work.checker_identity_digest,
            ):
                raise DistributedHTTPError(403, "capability_not_authorized")
            for candidate, payload in lease.input_blobs:
                if candidate == digest:
                    return payload
        raise DistributedHTTPError(404, "input_not_in_lease")

    def heartbeat(
        self,
        principal: DistributedWorkerPrincipal,
        credential: DistributedLeaseCredential,
    ) -> int:
        with self._fence.guard():
            lease = self._resume(credential)
            if not lease.consumer_id.startswith(
                f"{principal.principal_id}:"
            ) or not principal.permits(
                lease.work.worker_identity_digest,
                lease.work.checker_identity_digest,
            ):
                raise DistributedHTTPError(403, "capability_not_authorized")
            return self._broker.heartbeat(lease).lease_expires_ns

    def complete(
        self,
        principal: DistributedWorkerPrincipal,
        credential: DistributedLeaseCredential,
        completion_payload: bytes,
    ) -> tuple[str, str]:
        with self._fence.guard():
            lease = self._resume(credential, allow_completed=True)
            if not lease.consumer_id.startswith(
                f"{principal.principal_id}:"
            ) or not principal.permits(
                lease.work.worker_identity_digest,
                lease.work.checker_identity_digest,
            ):
                raise DistributedHTTPError(403, "capability_not_authorized")
            work_bundle = WorkBundle.bind(
                lease.work,
                lease.action,
                lease.resolved_inputs(),
            )
            completion_bundle = CompletionBundle.from_bytes(
                completion_payload,
                work_bundle,
            )
            attempt = completion_bundle.checked_attempt(work_bundle)
            completion = self._broker.complete(lease, attempt)
            if completion != completion_bundle.completion:
                raise DistributedHTTPError(409, "completion_receipt_mismatch")
            return completion.work_digest, completion.completion_digest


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

    def _principal(self) -> DistributedWorkerPrincipal:
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            raise DistributedHTTPError(401, "authentication_required")
        token = header[7:]
        matched: DistributedWorkerPrincipal | None = None
        for principal in self.server.principals:
            if hmac.compare_digest(token, principal.bearer_token):
                matched = principal
        if matched is None:
            raise DistributedHTTPError(401, "authentication_failed")
        return matched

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
        self._json(
            error.status,
            {"profile": ERROR_RESPONSE_PROFILE, "reason_code": error.reason_code},
        )

    def do_POST(self) -> None:
        try:
            principal = self._principal()
            if self.path == "/v1/claim":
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
        except (DistributedWireError, ExperimentalBrokerConflict) as exc:
            del exc
            self._error(DistributedHTTPError(409, "completion_conflict"))
        except (ExperimentalBrokerLeaseLost, CoordinatorFenceLost) as exc:
            del exc
            self._error(DistributedHTTPError(409, "lease_lost"))
        except ExperimentalBrokerError as exc:
            del exc
            self._error(DistributedHTTPError(400, "broker_request_rejected"))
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
    if type(principals) is not tuple or not principals:
        raise DistributedHTTPError(400, "invalid_principals")
    if any(type(item) is not DistributedWorkerPrincipal for item in principals):
        raise DistributedHTTPError(400, "invalid_principals")
    if len({item.principal_id for item in principals}) != len(principals) or len(
        {item.bearer_token for item in principals}
    ) != len(principals):
        raise DistributedHTTPError(400, "duplicate_principal")
    if tls_context is None and not _loopback(host):
        raise DistributedHTTPError(400, "tls_required_for_non_loopback")
    server = _DistributedHTTPServer((host, port), service, principals)
    if tls_context is not None:
        server.socket = tls_context.wrap_socket(server.socket, server_side=True)
    return server


class DistributedHTTPClient:
    """Small canonical client used by pinned worker agents."""

    def __init__(
        self,
        base_url: str,
        bearer_token: str,
        *,
        timeout_seconds: float = 30.0,
        tls_context: ssl.SSLContext | None = None,
    ) -> None:
        if (
            type(base_url) is not str
            or not base_url
            or base_url.strip() != base_url
        ):
            raise DistributedHTTPError(400, "invalid_base_url")
        try:
            parsed = urllib.parse.urlsplit(base_url)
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
        self.base_url = base_url.rstrip("/")
        self.bearer_token = bearer_token
        self.timeout_seconds = float(timeout_seconds)
        self.tls_context = tls_context
        handlers: list[urllib.request.BaseHandler] = [_NoRedirectHandler()]
        if tls_context is not None:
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
        payload = canonical_json_bytes(value)
        request = urllib.request.Request(
            self.base_url + path,
            data=payload,
            method="POST",
            headers={
                "Authorization": f"Bearer {self.bearer_token}",
                "Content-Type": "application/json",
            },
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
            raise DistributedHTTPError(exc.code, reason) from exc
        except urllib.error.URLError as exc:
            raise DistributedHTTPError(503, "transport_unavailable") from exc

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
        assert payload is not None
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
        assert response is not None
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
    "create_distributed_server",
    "serve_in_thread",
]
