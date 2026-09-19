from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import socket
import subprocess
import sys
import time
import unittest

from proofgraph.canonical import canonical_json_bytes
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.adaptive_packet import AdaptiveResearchPacketChecker
from proofgraph_research.codex_executor import CodexCliResearchExecutor
from proofgraph_research.distributed_enrollment import DistributedWorkerEnrollmentReceipt
from proofgraph_research.distributed_http import DistributedHTTPError
from proofgraph_research.distributed_worker import DistributedWorkerAgent, DistributedWorkerRetryableError
from proofgraph_research.network_pki import write_private_new
from tests import test_research_network_runtime as runtime_tests
from tests import test_research_network_http as http_tests
from tests.network_runtime_fixture import CheckedPacketFixture


def available_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


@unittest.skipUnless(runtime_tests.DEPENDENCIES and runtime_tests.DSN_FILE, "real PostgreSQL and network optional dependencies required")
class NetworkProcessTests(unittest.TestCase):
    setUp = runtime_tests.NetworkRuntimeTests.setUp
    open_store = runtime_tests.NetworkRuntimeTests.open_store
    runtime = runtime_tests.NetworkRuntimeTests.runtime
    cleanup_database = runtime_tests.NetworkRuntimeTests.cleanup_database
    client = http_tests.NetworkHTTPTests.client
    invitation = http_tests.NetworkHTTPTests.invitation
    enroll = http_tests.NetworkHTTPTests.enroll
    worker_client = http_tests.NetworkHTTPTests.worker_client

    def write_owner(self):
        root = self.root / "owner"
        root.mkdir(mode=0o700)
        for name in ("ca.pem", "ca.key", "server.pem", "server.key"):
            write_private_new(root / name, (self.root / "pki" / name).read_bytes())
        write_private_new(root / "configuration.json", self.config.to_bytes())
        write_private_new(root / "namespace.json", canonical_json_bytes({"namespace": self.namespace}))
        write_private_new(root / "postgres-dsn", Path(runtime_tests.DSN_FILE).read_bytes())
        write_private_new(root / "operator-token", self.token.encode())
        write_private_new(root / "enrollment-seed", self.seed)
        return root

    def process(self, owner):
        worker_port, operator_port = available_port(), available_port()
        process = subprocess.Popen([sys.executable, "-B", "-m", "proofgraph_research.network_cli", "serve",
            "--owner-root", str(owner), "--allow-loopback-database", "--worker-port", str(worker_port),
            "--operator-port", str(operator_port), "--lease-ms", "2000", "--poll-seconds", "0.1"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        def stop():
            if process.poll() is None:
                process.terminate()
            try:
                process.communicate(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate(timeout=5)
        self.addCleanup(stop)
        return process, replace(self.config.coordinator, base_url="https://localhost:" + str(operator_port)), replace(
            self.config.coordinator, base_url="https://localhost:" + str(worker_port))

    def wait_ready(self, process, endpoint, epoch):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if process.poll() is not None:
                # No credentials are passed in process args or its output.
                self.fail("coordinator process exited: " + process.communicate()[1])
            try:
                status = self.client(endpoint).call("/network/status", {})
            except DistributedHTTPError:
                time.sleep(0.1)
                continue
            if status["ready"] and status["control"]["coordinator_epoch"] == epoch:
                return status
            time.sleep(0.1)
        self.fail("coordinator did not recover within its bound")

    def test_sigkill_active_during_execution_replays_one_durable_completion_on_standby(self):
        owner = self.write_owner()
        active, active_api, active_workers = self.process(owner)
        self.wait_ready(active, active_api, 1)
        standby, standby_api, standby_workers = self.process(owner)
        invitation = self.invitation(self.client(active_api))
        enrolled = self.enroll(active_api, invitation)
        receipt = DistributedWorkerEnrollmentReceipt.from_dict(enrolled["receipt"])
        client = self.worker_client(active_workers, enrolled, invitation[3], alternate_endpoints=(standby_workers,))
        cache = FilesystemContentAddressedStore(self.root / "worker-cache")
        def crash():
            active.kill()
            active.wait(timeout=5)
        boundary = CheckedPacketFixture(on_execute=crash)
        profile = self.config.execution
        checker = AdaptiveResearchPacketChecker(implementation_identity_digest=profile.checker_implementation_identity_digest,
            expected_worker_identity_digest=profile.worker_identity_digest)
        executor = CodexCliResearchExecutor(boundary, worker_identity_digest=profile.worker_identity_digest, store=cache,
            checkers={profile.checker_identity_digest: checker}, peak_memory_resolver=lambda _result: 1024 * 1024)
        spool = self.root / "outbox"
        def agent():
            return DistributedWorkerAgent(client, consumer_id="consumer-one", capabilities=((profile.worker_identity_digest, profile.checker_identity_digest),),
                attempt_executor=executor, cache=cache, spool_directory=spool,
                control_principal_id=receipt.worker_principal_id, control_enrollment_digest=receipt.control_join_command.enrollment_digest,
                completion_attempts=1, heartbeat_interval_seconds=0.25)
        with self.assertRaises(DistributedWorkerRetryableError):
            agent().run_once()
        self.assertEqual(boundary.executions, 1)
        self.assertTrue(tuple((spool / "pending").glob("*.completion-outbox.json")))
        self.wait_ready(standby, standby_api, 2)
        result = None
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            try:
                result = agent().run_once(admission_open=lambda: False)
                break
            except DistributedWorkerRetryableError:
                time.sleep(0.1)
        self.assertIsNotNone(result)
        self.assertEqual(result.status, "completed")
        self.assertEqual(boundary.executions, 1, "completion replay must not rerun the executor")
        self.assertFalse(tuple((spool / "pending").glob("*.completion-outbox.json")))
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            status = self.client(standby_api).call("/network/status", {})
            if status["terminals"] == 1:
                break
            time.sleep(0.1)
        self.assertEqual(status["terminals"], 1)
        self.assertEqual(status["activations"], 1)
        self.assertEqual(status["host_bindings"][0]["host_id"], "host-one")
        self.assertEqual(status["status"], "settled")
        self.assertFalse(status["closure_created"])
        # A graceful service stop retains the final view after transport closes.
        standby.terminate()
        standby.communicate(timeout=8)
        self.assertEqual(standby.returncode, 0)
        from proofgraph_research.network_status import read_status_snapshot
        retained = read_status_snapshot(owner)
        self.assertEqual(retained["status"], "settled")
        self.assertEqual(retained["runtime_status"], "stopped")
        self.assertTrue(retained["stale"])
