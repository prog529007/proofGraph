"""Set up a shared coordinator, enroll workers, and inspect network campaigns."""

from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
from dataclasses import replace
import fcntl
import json
import os
from pathlib import Path
import plistlib
import secrets
import signal
import ssl
import subprocess
import sys
import threading
import time
import uuid

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from .adaptive import AdaptiveJournal
from .adaptive_local import (
    AdaptiveLocalComponentContext, AdaptiveLocalLaunchConfig, AdaptiveRunDeadline,
    _parser as live_parser, default_live_component_builder,
)
from .adaptive_network import AdaptiveNetworkDeployment, AdaptiveNetworkHost, AdaptiveNetworkWorkerBootstrap, AdaptiveNetworkWorkerFactory
from .distributed_control import ControlWorkerCapability
from .distributed_enrollment import DistributedWorkerEnrollmentInvitation, DistributedWorkerEnrollmentRequest, DistributedWorkerEnrollmentReceipt
from .distributed_http import DistributedHTTPError, create_mtls_server_context
from .distributed_runtime import CoordinatorFenceLost
from .distributed_static import StaticCoordinatorEndpoint
from .distributed_worker import DistributedWorkerRetryableError
from .journal import ResearchJournal
from .network_http import NetworkHTTPServer, NetworkOperatorClient
from .network_pki import Ed25519WorkerCertificateIssuer, create_private_pki, private_file, public_key_digest, write_private_new
from .network_runtime import NetworkCoordinator, NetworkExecutionProfile, NetworkRunConfiguration, canonical_object, implementation_digest
from .network_store import NetworkStoreError, PostgresRuntimeStore
from .network_ui import NetworkUIServer
from .network_placement import NetworkRoutingPlan


def _read(path):
    return private_file(Path(path), maximum=1024 * 1024)


def _write(path, value):
    write_private_new(Path(path), canonical_json_bytes(value))


def _private_directory(path, *, fresh=False):
    path = Path(path).absolute()
    path.mkdir(mode=0o700, parents=False, exist_ok=not fresh)
    info = path.stat(follow_symlinks=False)
    if path.is_symlink() or not path.is_dir() or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("state directory must be private, owned and not a symlink")
    return path


def _worker_platform(builder):
    """Use the qualified backend, rather than a different backend's CLI default."""
    from .adaptive_darwin import AdaptiveDarwinComponentBuilder
    from .adaptive_local import AdaptiveLocalLiveComponentBuilder

    if type(builder) is AdaptiveDarwinComponentBuilder:
        platform = builder.platform
        if platform in ("darwin-arm64", "darwin-x86_64") and sys.platform == "darwin":
            return platform
    elif type(builder) is AdaptiveLocalLiveComponentBuilder:
        platform = builder.linux_profile or "linux-x86_64"
        if platform in ("linux-arm64", "linux-x86_64") and sys.platform == "linux":
            return platform
    raise ValueError("network worker requires a qualified native Linux or macOS backend")


def _host_identity_digest(platform):
    """Bind worker processes on the same machine to one stable host identity."""
    if platform in ("linux-arm64", "linux-x86_64") and sys.platform == "linux":
        machine_id = Path("/etc/machine-id").read_bytes().strip()
        if len(machine_id) != 32 or any(byte not in b"0123456789abcdef" for byte in machine_id):
            raise ValueError("qualified Linux worker requires a machine identity")
        # Preserve the identity of existing Linux deployments exactly.
        return sha256_digest(b"proofgraph-network-host/1:" + machine_id)
    if platform in ("darwin-arm64", "darwin-x86_64") and sys.platform == "darwin":
        try:
            payload = subprocess.check_output(
                ("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice", "-a"), timeout=10)
            devices = plistlib.loads(payload)
            if type(devices) is not list or len(devices) != 1 or type(devices[0]) is not dict:
                raise ValueError("missing platform device")
            value = devices[0].get("IOPlatformUUID")
            if type(value) is not str or len(value) != 36:
                raise ValueError("missing hardware UUID")
            identity = uuid.UUID(value)
            if not identity.int or str(identity) != value.lower():
                raise ValueError("invalid hardware UUID")
        except (OSError, ValueError, TypeError, plistlib.InvalidFileException,
                subprocess.SubprocessError) as exc:
            raise ValueError("qualified macOS worker requires its hardware UUID") from exc
        return sha256_digest(b"proofgraph-network-host/darwin/1:" + str(identity).encode("ascii"))
    raise ValueError("network worker host and selected platform differ or are unsupported")


@contextmanager
def _live_components(state_root, options_file, *, deadline_unix_ms, node_budget=None):
    options = json.loads(_read(options_file))
    if type(options) is not list or not all(type(item) is str for item in options) or len(options) > 128:
        raise ValueError("live options must be a bounded JSON string array")
    forbidden = ("--run-root", "--resume", "--problem", "--preflight-only")
    if any(item.split("=", 1)[0] in forbidden for item in options):
        raise ValueError("live options cannot change network state or run mode")
    args = live_parser().parse_args(["--run-root", str(state_root), *options])
    if (
        args.run_root != state_root
        or args.resume
        or args.problem is not None
        or args.preflight_only
    ):
        raise ValueError("live options cannot change network state or run mode")
    if args.claude_live_preflight:
        raise ValueError("run Claude live preflight separately with proofgraph-adaptive --preflight-only")
    if args.large_evidence_file_bytes or args.large_evidence_total_bytes:
        raise ValueError("large evidence retention is local-only; network workers cannot upload its CAS chunks")
    if args.workers != 1:
        raise ValueError("one worker process owns each private state directory")
    if args.research_network != "open":
        raise ValueError("network campaigns currently require --research-network open")
    builder = default_live_component_builder(args)
    platform = _worker_platform(builder)
    host_identity_digest = _host_identity_digest(platform)
    (state_root / "scratch").mkdir(mode=0o700, exist_ok=True)
    launch = AdaptiveLocalLaunchConfig(run_root=state_root, problem_path=None, max_nodes=3,
        node_wall_time_ms=args.node_wall_time_ms, node_tool_calls=args.node_tool_calls,
        node_search_events=args.node_search_events, node_output_bytes=args.node_output_bytes)
    cache = FilesystemContentAddressedStore(state_root / "cache")
    with SQLiteLedger(state_root / "worker-local.sqlite3") as ledger:
        research, adaptive = ResearchJournal(ledger, cache), AdaptiveJournal(ledger)
        components = builder(AdaptiveLocalComponentContext(adaptive_journal=adaptive, research_journal=research,
            store=cache, scratch_root=state_root / "scratch", run_deadline=AdaptiveRunDeadline(deadline_unix_ms)),
            launch.node_budget if node_budget is None else node_budget)
        profile = {"execution": NetworkExecutionProfile.from_factory(components.campaign_factory, platform=platform).to_dict(),
            "host_identity_digest": host_identity_digest,
            "runtime_identity_digest": components.worker_identity_digest}
        yield components, cache, profile


def profile_command(args):
    root = _private_directory(args.state_root)
    with _live_components(root, args.live_options, deadline_unix_ms=time.time_ns() // 1_000_000 + 300_000) as (_, _, profile):
        _write(args.output, profile)
    return {"profile_written": str(args.output), "model_calls": 0}


def _execution_selection(default_path, additional_paths, node_profile_specs):
    from .adaptive import AdaptiveNodeKind
    from .network_routing import NetworkNodeRoute

    def read_profile(path):
        return NetworkExecutionProfile.from_dict(canonical_object(_read(path))["execution"])

    execution = read_profile(default_path)
    approved = {execution.route: execution}
    routes = {}

    def approve(path):
        profile = read_profile(path)
        if profile.route in approved and approved[profile.route] != profile:
            raise ValueError("worker profile declarations disagree for the same route")
        approved[profile.route] = profile
        return profile

    for path in additional_paths:
        approve(path)
    for assignment in node_profile_specs:
        kind, separator, path = assignment.partition("=")
        if not separator or not path:
            raise ValueError("node worker profile must be KIND=PROFILE_PATH")
        route = NetworkNodeRoute(AdaptiveNodeKind(kind), *approve(Path(path)).route)
        if route.kind in routes:
            raise ValueError("node worker profile kind was specified more than once")
        routes[route.kind] = route
    return (execution, tuple(approved[key] for key in sorted(approved) if key != execution.route),
            tuple(routes[key] for key in sorted(routes, key=lambda item: item.value)))


def create_owner(args):
    execution, additional_executions, node_routes = _execution_selection(
        args.worker_profile, args.additional_worker_profile, args.node_worker_profile)
    pki = Path(args.pki_root)
    issuer = Ed25519WorkerCertificateIssuer(_read(pki / "ca.pem"), _read(pki / "ca.key"))
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    certificate = x509.load_pem_x509_certificate(_read(pki / "server.pem"))
    token, seed = secrets.token_hex(32), secrets.token_bytes(32)
    root = Path(args.owner_root).absolute()
    launch = AdaptiveLocalLaunchConfig(run_root=root, problem_path=args.problem, max_nodes=args.max_nodes,
        max_depth=args.max_depth, max_concurrent_nodes=args.max_concurrent, max_children_per_node=args.max_children,
        node_wall_time_ms=args.node_wall_time_ms, node_tool_calls=args.node_tool_calls,
        node_search_events=args.node_search_events, node_output_bytes=args.node_output_bytes)
    now = time.time_ns() // 1_000_000
    config = NetworkRunConfiguration(
        coordinator=StaticCoordinatorEndpoint(coordinator_id=args.coordinator_id, base_url=args.worker_url,
            coordinator_identity_digest=sha256_digest(secrets.token_bytes(32)),
            server_certificate_digest=sha256_digest(certificate.public_bytes(serialization.Encoding.DER))),
        execution=execution, node_budget=launch.node_budget, exploration_budget=launch.exploration_budget,
        problem=_read(args.problem), operator_id="network-operator", operator_token_digest=sha256_digest(token.encode()),
        enrollment_seed_digest=sha256_digest(seed), issuer_certificate_digest=issuer.certificate_digest,
        implementation_digest=implementation_digest(), created_at_unix_ms=now, deadline_unix_ms=now + args.run_wall_time_ms,
        additional_executions=additional_executions, node_routes=node_routes,
        routing_plan=None if args.routing_plan is None else NetworkRoutingPlan.from_dict(canonical_object(_read(args.routing_plan))))
    root = _private_directory(root, fresh=True)
    write_private_new(root / "configuration.json", config.to_bytes())
    write_private_new(root / "operator-token", token.encode())
    write_private_new(root / "enrollment-seed", seed)
    for name in ("ca.pem", "ca.key", "server.pem", "server.key"):
        write_private_new(root / name, _read(pki / name))
    write_private_new(root / "postgres-dsn", _read(args.dsn_file))
    _write(root / "namespace.json", {"namespace": args.namespace})
    _write(root / "operator-endpoint.json", replace(config.coordinator, base_url=args.operator_url).to_dict())
    store = PostgresRuntimeStore(_read(root / "postgres-dsn").decode().strip(), args.namespace,
        config.configuration_digest, allow_insecure_loopback=args.allow_loopback_database)
    store.initialize()
    return {"owner_root": str(root), "configuration_digest": config.configuration_digest, "deadline_unix_ms": config.deadline_unix_ms}


def load_runtime(root, *, allow_loopback_database=False, lease_ms=30_000):
    root = Path(root)
    config = NetworkRunConfiguration.from_bytes(_read(root / "configuration.json"))
    store = PostgresRuntimeStore(_read(root / "postgres-dsn").decode().strip(), canonical_object(_read(root / "namespace.json"))["namespace"],
        config.configuration_digest, allow_insecure_loopback=allow_loopback_database)
    return NetworkCoordinator(store, config, operator_token=_read(root / "operator-token").decode(),
        enrollment_seed=_read(root / "enrollment-seed"), certificate_issuer=Ed25519WorkerCertificateIssuer(
            _read(root / "ca.pem"), _read(root / "ca.key")), lease_ms=lease_ms)


def serve(args):
    from .network_status import NetworkStatusRecorder
    if not 0.05 <= args.poll_seconds <= min(5, args.lease_ms / 4000):
        raise ValueError("supervisor poll interval must fit within a quarter lease")
    root = Path(args.owner_root)
    runtime = load_runtime(root, allow_loopback_database=args.allow_loopback_database, lease_ms=args.lease_ms)
    recorder = NetworkStatusRecorder(root, runtime)
    worker_tls = create_mtls_server_context(certificate_file=str(root / "server.pem"), private_key_file=str(root / "server.key"), client_ca_file=str(root / "ca.pem"))
    operator_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    operator_tls.minimum_version = ssl.TLSVersion.TLSv1_2
    operator_tls.load_cert_chain(str(root / "server.pem"), str(root / "server.key"))
    servers = []
    stop = threading.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda _signum, _frame: stop.set())
    try:
        if args.ui_port is not None:
            ui = NetworkUIServer(args.ui_port, runtime)
            servers.append(ui)
            threading.Thread(target=ui.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        for port, context, operator in ((args.worker_port, worker_tls, False), (args.operator_port, operator_tls, True)):
            server = NetworkHTTPServer((args.bind_host, port), runtime, context, operator_api=operator)
            servers.append(server)
            threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        previous = None
        next_observation = 0.0
        previous_campaign = None
        while not stop.is_set():
            try:
                status = runtime.step()
            except (NetworkStoreError, CoordinatorFenceLost):
                status = "shared_state_unavailable"
            if status != previous:
                print(json.dumps({"status": status, "epoch": None if runtime.lease is None else runtime.lease.epoch.epoch}), flush=True)
                previous = status
                next_observation = 0.0
            if time.monotonic() >= next_observation:
                observed = recorder.record(status)
                next_observation = time.monotonic() + 10
                if observed is not None:
                    campaign = observed["status"], observed["reason"]
                    if campaign != previous_campaign:
                        print(json.dumps({"campaign_status": campaign[0], "reason": campaign[1],
                            "observed_at_unix_ms": observed["observed_at_unix_ms"]}), flush=True)
                        previous_campaign = campaign
            stop.wait(args.poll_seconds)
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        try:
            recorder.record("stopped")
        finally:
            runtime.close()
    return {"status": "stopped"}


def operator_client(args):
    root = Path(args.owner_root)
    endpoint = StaticCoordinatorEndpoint.from_dict(canonical_object(_read(args.endpoint_file or root / "operator-endpoint.json")))
    return NetworkOperatorClient(endpoint, _read(root / "operator-token").decode(), server_ca_file=root / "ca.pem",
        alternate_endpoints=tuple(StaticCoordinatorEndpoint.from_dict(canonical_object(_read(path))) for path in args.alternate_endpoint))


def status_command(args):
    if args.offline:
        from .network_status import read_status_snapshot
        return read_status_snapshot(args.owner_root)
    return operator_client(args).call("/network/status", {})


def invite(args):
    client = operator_client(args)
    root = Path(args.owner_root)
    config = NetworkRunConfiguration.from_bytes(_read(root / "configuration.json"))
    deployment = AdaptiveNetworkDeployment.from_bytes(canonical_json_bytes(client.call("/network/status", {})["deployment"]))
    profile = canonical_object(_read(args.worker_profile))
    execution = NetworkExecutionProfile.from_dict(profile["execution"])
    if (execution != config.execution_for_route(execution.route)
        or deployment.routes != tuple(item.route for item in config.execution_profiles)):
        raise ValueError("worker profile differs from this deployment")
    host = AdaptiveNetworkHost(deployment_digest=deployment.deployment_digest, host_id=args.host_id,
        host_identity_digest=profile["host_identity_digest"], runtime_identity_digest=profile["runtime_identity_digest"])
    bootstrap = AdaptiveNetworkWorkerBootstrap(deployment_digest=deployment.deployment_digest, host_digest=host.host_digest,
        host_id=host.host_id, worker_principal_id=args.principal_id, consumer_id=args.principal_id,
        worker_identity_digest=execution.worker_identity_digest, checker_identity_digest=execution.checker_identity_digest)
    now, secret = time.time_ns() // 1_000_000, secrets.token_hex(32)
    invitation = DistributedWorkerEnrollmentInvitation.bind(coordinator_id=config.coordinator.coordinator_id,
        invitation_id="invite-" + secrets.token_hex(16), issuer_principal_id=config.operator_id,
        worker_principal_id=bootstrap.worker_principal_id, host_id=host.host_id,
        bootstrap_manifest_digest=bootstrap.bootstrap_manifest_digest,
        capability_ceiling=(ControlWorkerCapability(worker_identity_digest=execution.worker_identity_digest, checker_identity_digest=execution.checker_identity_digest),),
        invitation_secret=secret, issued_at_unix_ms=now, expires_at_unix_ms=min(now + 600_000, deployment.deadline_unix_ms))
    body = {"invitation": invitation.to_dict(), "host": host.to_dict(), "bootstrap": bootstrap.to_dict(), "label": args.host_label, "capacity": args.capacity}
    bundle = _private_directory(args.bundle, fresh=True)
    _write(bundle / "registration.json", body)
    _write(bundle / "deployment.json", deployment.to_dict())
    _write(bundle / "execution.json", execution.to_dict())
    _write(bundle / "node-budget.json", config.node_budget.to_dict())
    _write(bundle / "operator-endpoint.json", client.transport.endpoint.to_dict())
    _write(bundle / "operator-alternates.json", [canonical_object(_read(path)) for path in args.alternate_endpoint])
    _write(bundle / "worker-alternates.json", [canonical_object(_read(path)) for path in args.worker_alternate_endpoint])
    write_private_new(bundle / "ca.pem", _read(root / "ca.pem"))
    write_private_new(bundle / "invitation-token", secret.encode())
    # Persist the exact replay material before making the ambiguous POST.
    client.call("/network/invite", body)
    return {"bundle": str(bundle), "principal_id": args.principal_id, "expires_at_unix_ms": invitation.expires_at_unix_ms}


def enroll(args):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.x509.oid import NameOID
    bundle, state = Path(args.bundle), _private_directory(args.state_root)
    body = canonical_object(_read(bundle / "registration.json"))
    invitation = DistributedWorkerEnrollmentInvitation.from_dict(body["invitation"])
    request_path = state / "enrollment-request.json"
    if not request_path.exists():
        if (state / "worker.key").exists():
            key = serialization.load_pem_private_key(_read(state / "worker.key"), password=None)
        else:
            key = Ed25519PrivateKey.generate()
            write_private_new(state / "worker.key", key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, invitation.worker_principal_id)])).sign(key, algorithm=None).public_bytes(serialization.Encoding.DER)
        now = time.time_ns() // 1_000_000
        request = DistributedWorkerEnrollmentRequest.bind(coordinator_id=invitation.coordinator_id, invitation_id=invitation.invitation_id,
            invitation_digest=invitation.invitation_digest, worker_principal_id=invitation.worker_principal_id, host_id=invitation.host_id,
            bootstrap_manifest_digest=invitation.bootstrap_manifest_digest, requested_capabilities=invitation.capability_ceiling,
            certificate_signing_request_der=csr, subject_public_key_digest=public_key_digest(key.public_key()),
            idempotency_key="enroll-" + secrets.token_hex(16), issued_at_unix_ms=now,
            expires_at_unix_ms=min(now + 300_000, invitation.expires_at_unix_ms))
        _write(request_path, {"request": request.to_dict(), "csr_base64": base64.b64encode(csr).decode()})
    request_body = canonical_object(_read(request_path))
    request = DistributedWorkerEnrollmentRequest.from_dict(request_body["request"])
    if request.invitation_digest != invitation.invitation_digest:
        raise ValueError("worker state belongs to another invitation")
    client = NetworkOperatorClient(StaticCoordinatorEndpoint.from_dict(canonical_object(_read(bundle / "operator-endpoint.json"))),
        _read(bundle / "invitation-token").decode(), server_ca_file=bundle / "ca.pem",
        alternate_endpoints=tuple(StaticCoordinatorEndpoint.from_dict(item) for item in json.loads(_read(bundle / "operator-alternates.json"))))
    result = client.call("/network/enroll", request_body)
    receipt = DistributedWorkerEnrollmentReceipt.from_dict(result["receipt"])
    key = serialization.load_pem_private_key(_read(state / "worker.key"), password=None)
    certificate_der = base64.b64decode(result["certificate_base64"], validate=True)
    certificate = x509.load_der_x509_certificate(certificate_der)
    certificate.verify_directly_issued_by(x509.load_pem_x509_certificate(_read(bundle / "ca.pem")))
    if (receipt.request_digest != request.request_digest or receipt.client_certificate_digest != sha256_digest(certificate_der)
        or public_key_digest(certificate.public_key()) != public_key_digest(key.public_key())):
        raise ValueError("enrollment response differs from the retained worker request")
    for path, payload in ((state / "worker.pem", certificate.public_bytes(serialization.Encoding.PEM)),
                          (state / "credentials.json", canonical_json_bytes({key: result[key] for key in ("receipt", "bearer_token")}))):
        if path.exists():
            if _read(path) != payload:
                raise ValueError("retained worker credential differs")
        else:
            write_private_new(path, payload)
    return {"enrolled": receipt.worker_principal_id, "replayed": result["replayed"]}


def _run_worker_loop(network_worker, stop, max_completed, on_completed):
    """Keep the finite campaign window authoritative, then drain exact outbox data."""
    if type(max_completed) is not int or not 0 <= max_completed <= 100_000:
        raise ValueError("worker completion bound must be 0 (deadline only) or 1..100000")
    completed = 0
    while (not stop.is_set() and not network_worker.deadline_expired
           and (max_completed == 0 or completed < max_completed)):
        try:
            result = network_worker.run_once()
        except DistributedWorkerRetryableError:
            stop.wait(1)
            continue
        if result.status == "completed":
            completed += 1
            on_completed(completed)
        else:
            stop.wait(1)
    # A closed window may still acknowledge already durable outbox data.
    for _ in range(3):
        try:
            network_worker.run_once(admission_open=lambda: False)
            break
        except DistributedWorkerRetryableError:
            stop.wait(1)
    reason = ("operator_stop" if stop.is_set() else "campaign_deadline"
              if network_worker.deadline_expired else "completion_cap")
    return {"status": "stopped", "reason": reason, "completed": completed, "outbox_retained": True}


def worker(args):
    if type(args.max_completed) is not int or not 0 <= args.max_completed <= 100_000:
        raise ValueError("worker completion bound must be 0 (deadline only) or 1..100000")
    from .adaptive import AdaptiveNodeBudget
    bundle, state = Path(args.bundle), _private_directory(args.state_root)
    deployment = AdaptiveNetworkDeployment.from_bytes(_read(bundle / "deployment.json"))
    body = canonical_object(_read(bundle / "registration.json"))
    host = AdaptiveNetworkHost.from_bytes(canonical_json_bytes(body["host"]))
    bootstrap = AdaptiveNetworkWorkerBootstrap.from_bytes(canonical_json_bytes(body["bootstrap"]))
    credentials = canonical_object(_read(state / "credentials.json"))
    receipt = DistributedWorkerEnrollmentReceipt.from_dict(credentials["receipt"])
    lock = os.open(state / "worker.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        budget = AdaptiveNodeBudget.from_dict(canonical_object(_read(bundle / "node-budget.json")))
        with _live_components(state, args.live_options, deadline_unix_ms=deployment.deadline_unix_ms, node_budget=budget) as (components, cache, profile):
            if profile["execution"] != canonical_object(_read(bundle / "execution.json")):
                raise ValueError("installed worker execution profile has drifted")
            network_worker = AdaptiveNetworkWorkerFactory(deployment, host, bootstrap, receipt.control_join_command,
                installed_host_identity_digest=profile["host_identity_digest"], installed_runtime_identity_digest=profile["runtime_identity_digest"]).build(
                bearer_token=credentials["bearer_token"], server_ca_file=bundle / "ca.pem", certificate_file=state / "worker.pem",
                private_key_file=state / "worker.key", attempt_executor=components.attempt_executor, cache=cache, spool_directory=state / "outbox",
                alternate_endpoints=tuple(StaticCoordinatorEndpoint.from_dict(item) for item in json.loads(_read(bundle / "worker-alternates.json"))),
                timeout_seconds=5, heartbeat_interval_seconds=10)
            stop = threading.Event()
            for signum in (signal.SIGINT, signal.SIGTERM):
                signal.signal(signum, lambda _signum, _frame: stop.set())
            return _run_worker_loop(network_worker, stop, args.max_completed,
                lambda completed: print(json.dumps({"worker": bootstrap.worker_principal_id,
                                                    "completed": completed}), flush=True))
    finally:
        os.close(lock)


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    sub = result.add_subparsers(dest="command", required=True)
    pki = sub.add_parser("pki", help="create a fresh short-lived development CA and server certificate")
    pki.add_argument("--directory", type=Path, required=True)
    pki.add_argument("--server-name", action="append", required=True)
    pki.set_defaults(run=lambda args: create_private_pki(args.directory, tuple(args.server_name)))
    profile = sub.add_parser("profile", help="qualify a Linux worker; export public identities without a model call")
    profile.add_argument("--state-root", type=Path, required=True)
    profile.add_argument("--live-options", type=Path, required=True)
    profile.add_argument("--output", type=Path, required=True)
    profile.set_defaults(run=profile_command)
    init = sub.add_parser("create-owner", help="create a new bounded deployment, never resume/migrate local runs")
    for name in ("owner-root", "worker-profile", "problem", "pki-root", "dsn-file"):
        init.add_argument("--" + name, type=Path, required=True)
    init.add_argument("--additional-worker-profile", type=Path, action="append", default=[],
        help="approve another exact execution profile (repeatable; at most eight total)")
    init.add_argument("--node-worker-profile", action="append", default=[], metavar="KIND=PROFILE_PATH",
        help="approve a profile and assign a successor kind to it; unmapped kinds inherit their source")
    init.add_argument("--routing-plan", type=Path,
        help="private JSON with approved profile pools, checkpoint contracts and bounded retry policy")
    for name in ("worker-url", "operator-url", "namespace", "coordinator-id"):
        init.add_argument("--" + name, required=True)
    for name, default in (("max-nodes", 3), ("max-depth", 2), ("max-concurrent", 1), ("max-children", 2),
                          ("node-wall-time-ms", 300_000), ("node-tool-calls", 256), ("node-search-events", 64),
                          ("node-output-bytes", 4 * 1024 * 1024), ("run-wall-time-ms", 1_800_000)):
        init.add_argument("--" + name, type=int, default=default)
    init.add_argument("--allow-loopback-database", action="store_true")
    init.set_defaults(run=create_owner)
    coordinator = sub.add_parser("serve", help="serve HTTPS and acquire/recover automatically as active or standby")
    coordinator.add_argument("--owner-root", type=Path, required=True)
    coordinator.add_argument("--bind-host", default="127.0.0.1")
    coordinator.add_argument("--worker-port", type=int, default=8443)
    coordinator.add_argument("--operator-port", type=int, default=8444)
    coordinator.add_argument("--ui-port", type=int, help="optional loopback-only collaboration and steering UI")
    coordinator.add_argument("--lease-ms", type=int, default=30_000)
    coordinator.add_argument("--poll-seconds", type=float, default=1)
    coordinator.add_argument("--allow-loopback-database", action="store_true")
    coordinator.set_defaults(run=serve)
    initialize = sub.add_parser("initialize-store", help="retry only shared schema/namespace creation after an interrupted create-owner")
    initialize.add_argument("--owner-root", type=Path, required=True)
    initialize.add_argument("--allow-loopback-database", action="store_true")
    initialize.set_defaults(run=lambda args: load_runtime(args.owner_root,
        allow_loopback_database=args.allow_loopback_database).store.initialize())
    for command in ("status", "invite", "register-invite", "request"):
        operation = sub.add_parser(command)
        operation.add_argument("--owner-root", type=Path, required=True)
        operation.add_argument("--endpoint-file", type=Path)
        operation.add_argument("--alternate-endpoint", type=Path, action="append", default=[])
        if command == "status":
            operation.add_argument("--offline", action="store_true",
                help="read the last private owner/status.json observation, explicitly marked stale; no network request")
            operation.set_defaults(run=status_command)
        elif command == "request":
            operation.add_argument("--action", choices=("steer", "revoke"), required=True)
            operation.add_argument("--request-file", type=Path, required=True)
            operation.set_defaults(run=lambda args: operator_client(args).call("/network/" + args.action, canonical_object(_read(args.request_file))))
        else:
            operation.add_argument("--bundle", type=Path, required=True)
            if command == "register-invite":
                operation.set_defaults(run=lambda args: operator_client(args).call("/network/invite", canonical_object(_read(args.bundle / "registration.json"))))
            else:
                operation.add_argument("--worker-profile", type=Path, required=True)
                for name in ("host-id", "host-label", "principal-id"):
                    operation.add_argument("--" + name, required=True)
                operation.add_argument("--capacity", type=int, default=1)
                operation.add_argument("--worker-alternate-endpoint", type=Path, action="append", default=[])
                operation.set_defaults(run=invite)
    for command in ("enroll", "worker"):
        operation = sub.add_parser(command)
        operation.add_argument("--bundle", type=Path, required=True)
        operation.add_argument("--state-root", type=Path, required=True)
        if command == "worker":
            operation.add_argument("--live-options", type=Path, required=True)
            operation.add_argument("--max-completed", type=int, default=0,
                help="optional completed-action cap; 0 (default) runs until the campaign deadline or stop")
        operation.set_defaults(run=enroll if command == "enroll" else worker)
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        value = args.run(args)
    except (ValueError, OSError, RuntimeError) as exc:
        # Never print exception arguments: drivers and tools can include secrets.
        print(json.dumps({"status": "failed", "error_type": type(exc).__name__}), file=sys.stderr)
        return 1
    print(json.dumps(value if value is not None else {"status": "ok"}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
