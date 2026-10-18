"""HTTPS enrollment and commit-before-response worker transport.

Use separate listening ports: server-authenticated bootstrap/operator API and
client-certificate-required worker API. No forwarding proxy headers are trusted.
"""

from __future__ import annotations

import base64
import io
from http.server import ThreadingHTTPServer
import ssl
import threading
import time

from proofgraph.canonical import canonical_json_bytes
from .adaptive_network import AdaptiveNetworkHost, AdaptiveNetworkWorkerBootstrap
from .adaptive_steering import AdaptiveNodeSteeringProposal
from .distributed_control import DistributedControlRequest
from .distributed_enrollment import DistributedWorkerEnrollmentInvitation, DistributedWorkerEnrollmentRequest, DistributedEnrollmentUnauthorized
from .distributed_http import DistributedHTTPClient, DistributedHTTPError, _DistributedRequestHandler
from .distributed_runtime import CoordinatorFenceLost
from .network_runtime import canonical_object
from .network_store import NetworkStoreError


MAX_NETWORK_REQUEST_BYTES = 16 * 1024 * 1024
MAX_NETWORK_RESPONSE_BYTES = 32 * 1024 * 1024


class _BoundedResponse(io.BytesIO):
    def write(self, payload):
        if self.tell() + len(payload) > MAX_NETWORK_RESPONSE_BYTES:
            raise DistributedHTTPError(503, "response_capacity_exceeded")
        return super().write(payload)


class NetworkHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 16

    def __init__(self, address, runtime, tls_context: ssl.SSLContext, *, operator_api=False):
        if not isinstance(tls_context, ssl.SSLContext) or tls_context.protocol != ssl.PROTOCOL_TLS_SERVER:
            raise ValueError("network listener requires a server TLS context")
        if not operator_api and tls_context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("worker listener requires verified client certificates")
        self.runtime, self.tls_context, self.operator_api = runtime, tls_context, operator_api
        self._local = threading.local()
        self._slots = threading.BoundedSemaphore(16)
        self.principals = ()
        super().__init__(address, _NetworkHandler)

    @property
    def service(self):
        return self._local.service

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            request.settimeout(5.0)
            with self.tls_context.wrap_socket(request, server_side=True) as secure:
                super().process_request_thread(secure, client_address)
        except (OSError, ssl.SSLError):
            self.shutdown_request(request)
        finally:
            self._slots.release()

    def handle_error(self, request, client_address):
        # A connection failure must not print credentials, payloads or paths.
        pass


class _NetworkHandler(_DistributedRequestHandler):
    _buffering = False

    def _error(self, error):
        if self._buffering:
            raise error  # Roll back any partial mutation, including legacy errors.
        super()._error(error)

    def do_POST(self):
        request_started = time.monotonic()
        destination, source = self.wfile, self.rfile
        try:
            if len(self.headers.get_all("Content-Length", [])) != 1 or len(self.headers.get_all("Authorization", [])) != 1:
                raise DistributedHTTPError(400, "ambiguous_request_headers")
            if self.headers.get("Content-Type") != "application/json":
                raise DistributedHTTPError(400, "json_required")
            # Do all network reads before acquiring the shared deployment lock.
            payload = self._body(1024 * 1024 if self.server.operator_api else MAX_NETWORK_REQUEST_BYTES)
            self.rfile = io.BytesIO(payload)
            self.wfile = _BoundedResponse()
            self._buffering = True
            if self.server.operator_api and self.path != "/network/enroll":
                self.server.runtime.authenticate_operator(self._bearer_token())
            with self.server.runtime.session() as composition:
                if self.server.operator_api:
                    self._operator_request(composition, canonical_object(payload))
                else:
                    self.server._local.service = composition.worker_service()
                    # Include time waiting for the shared transaction in the
                    # claim budget; it is not a fresh request after that wait.
                    super()._handle_post(request_started=request_started)
            # The context above exits only after synchronous PostgreSQL COMMIT.
            response = self.wfile.getvalue()
            self._buffering = False
            self.wfile = destination
            destination.write(response)
        except (CoordinatorFenceLost, NetworkStoreError):
            self._send_failure(destination, DistributedHTTPError(503, "shared_coordinator_unavailable"))
        except DistributedHTTPError as exc:
            self._send_failure(destination, exc)
        except DistributedEnrollmentUnauthorized:
            self._send_failure(destination, DistributedHTTPError(401, "enrollment_authentication_failed"))
        except (ValueError, TypeError, KeyError):
            self._send_failure(destination, DistributedHTTPError(400, "network_request_rejected"))
        except (OSError, TimeoutError):
            self.close_connection = True
        except Exception:
            self._send_failure(destination, DistributedHTTPError(500, "network_internal_error"))
        finally:
            self._buffering = False
            self.wfile, self.rfile = destination, source
            self.server._local.service = None
            self.close_connection = True

    def _send_failure(self, destination, error):
        self._buffering = False
        self.wfile = destination
        self._headers_buffer = []
        super()._error(error)

    def _operator_request(self, composition, value):
        if self.path == "/network/status" and value == {}:
            result = composition.status()
        elif self.path == "/network/invite" and set(value) == {"invitation", "host", "bootstrap", "label", "capacity"}:
            composition.invite(DistributedWorkerEnrollmentInvitation.from_dict(value["invitation"]),
                AdaptiveNetworkHost.from_bytes(canonical_json_bytes(value["host"])),
                AdaptiveNetworkWorkerBootstrap.from_bytes(canonical_json_bytes(value["bootstrap"])),
                label=value["label"], capacity=value["capacity"])
            result = {"registered": True}
        elif self.path == "/network/enroll" and set(value) == {"request", "csr_base64"}:
            result = composition.enroll(DistributedWorkerEnrollmentRequest.from_dict(value["request"]),
                invitation_secret=self._bearer_token(), csr=base64.b64decode(value["csr_base64"], validate=True))
        elif self.path == "/network/revoke":
            result = composition.revoke(DistributedControlRequest.from_dict(value))
        elif self.path == "/network/steer":
            proposal = AdaptiveNodeSteeringProposal.from_dict(value)
            if proposal.exploration_digest != composition.manifest.exploration_digest:
                raise DistributedHTTPError(409, "steering_deployment_mismatch")
            application = composition.steering.apply(proposal, bearer_token=self._bearer_token())
            result = {"decision": application.decision.to_dict(), "replayed": application.replayed}
        else:
            raise DistributedHTTPError(404, "route_not_found")
        self._json(200, result)

    def do_GET(self):
        # No unauthenticated journal, host, configuration or liveness disclosure.
        self._error(DistributedHTTPError(405, "use_authenticated_status"))


class NetworkOperatorClient:
    """Also used with an invitation token before a worker has a certificate."""

    def __init__(self, endpoint, token, *, server_ca_file, alternate_endpoints=(), timeout_seconds=5):
        context = ssl.create_default_context(cafile=str(server_ca_file))
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.transport = DistributedHTTPClient(endpoint, token, tls_context=context,
            alternate_endpoints=alternate_endpoints, timeout_seconds=timeout_seconds)

    def call(self, path, value):
        if path not in {"/network/status", "/network/invite", "/network/enroll", "/network/revoke", "/network/steer"}:
            raise ValueError("unsupported network operator route")
        payload = self.transport._request(path, value, maximum_response_bytes=MAX_NETWORK_RESPONSE_BYTES)
        return canonical_object(payload, maximum=MAX_NETWORK_RESPONSE_BYTES)
