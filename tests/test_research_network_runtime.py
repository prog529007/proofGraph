from __future__ import annotations

from dataclasses import replace
import importlib.util
import os
from pathlib import Path
import tempfile
import time
import unittest
import uuid

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.adaptive_codex import AdaptiveCodexToolBinding, AdaptiveCodexToolchain, AdaptiveDeclaredToolchain
from proofgraph_research.adaptive_local import AdaptiveLocalLaunchConfig
from proofgraph_research.adaptive_packet import adaptive_research_packet_checker_identity
from proofgraph_research.distributed_static import StaticCoordinatorEndpoint
from proofgraph_research.network_pki import Ed25519WorkerCertificateIssuer, create_private_pki
from proofgraph_research.network_runtime import NetworkCoordinator, NetworkExecutionProfile, NetworkRunConfiguration, implementation_digest
from proofgraph_research.network_store import PostgresRuntimeStore


DSN_FILE = os.environ.get("PROOFGRAPH_NETWORK_TEST_DSN_FILE")
DEPENDENCIES = all(importlib.util.find_spec(name) is not None for name in ("psycopg", "cryptography"))


def execution_profile(label="fixture"):
    worker, checker = sha256_digest((label + "-worker").encode()), sha256_digest((label + "-checker").encode())
    declared = AdaptiveDeclaredToolchain(tuple(AdaptiveCodexToolBinding(
        name, Path("/uninstalled-proofgraph-runtime/bin") / name, sha256_digest(name.encode()), 10,
    ) for name in ("cadical", "lean", "python", "shell")), (Path("/uninstalled-proofgraph-runtime"),))
    return NetworkExecutionProfile(declared, worker,
        adaptive_research_packet_checker_identity(implementation_identity_digest=checker, expected_worker_identity_digest=worker),
        checker, sha256_digest(b"sandbox"), sha256_digest(b"execution"), 1024 ** 3)


class NetworkDeclarationTests(unittest.TestCase):
    def test_missing_remote_paths_can_be_declared_but_not_installed(self):
        profile = execution_profile()
        self.assertEqual(NetworkExecutionProfile.from_dict(profile.to_dict()), profile)
        with self.assertRaises(ValueError):
            AdaptiveCodexToolchain(profile.toolchain.tools, profile.toolchain.read_only_runtime_roots)

    def test_extra_tool_or_profile_fields_are_rejected(self):
        value = execution_profile().to_dict()
        value["tools"][0]["untrusted"] = True
        with self.assertRaises(ValueError):
            NetworkExecutionProfile.from_dict(value)


@unittest.skipUnless(DEPENDENCIES and DSN_FILE, "real PostgreSQL and network optional dependencies required")
class NetworkRuntimeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        create_private_pki(self.root / "pki", server_names=("localhost", "127.0.0.1"))
        self.issuer = Ed25519WorkerCertificateIssuer((self.root / "pki/ca.pem").read_bytes(), (self.root / "pki/ca.key").read_bytes())
        self.token, self.seed = "operator-" + "a" * 48, b"s" * 32
        budget = AdaptiveLocalLaunchConfig(run_root=self.root, problem_path=None, max_nodes=3, max_depth=2,
            node_wall_time_ms=1000, node_tool_calls=10, node_search_events=5, node_output_bytes=1024 * 1024)
        now = time.time_ns() // 1_000_000
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        cert = x509.load_pem_x509_certificate((self.root / "pki/server.pem").read_bytes())
        self.config = NetworkRunConfiguration(
            StaticCoordinatorEndpoint(coordinator_id="test-coordinator", base_url="https://localhost:8443",
                coordinator_identity_digest=sha256_digest(b"coordinator"), server_certificate_digest=sha256_digest(cert.public_bytes(serialization.Encoding.DER))),
            execution_profile(), budget.node_budget, budget.exploration_budget, b"Resolve the bounded fixture question.",
            "operator", sha256_digest(self.token.encode()), sha256_digest(self.seed), self.issuer.certificate_digest,
            implementation_digest(), now, now + 300_000)
        self.namespace = "runtime-test-" + uuid.uuid4().hex
        self.store = self.open_store()
        self.store.initialize()
        self.runtimes = []
        self.addCleanup(self.cleanup_database)

    def open_store(self):
        return PostgresRuntimeStore(Path(DSN_FILE).read_text().strip(), self.namespace,
            self.config.configuration_digest, allow_insecure_loopback=True)

    def runtime(self, **kwargs):
        runtime = NetworkCoordinator(self.open_store(), self.config, operator_token=self.token,
            enrollment_seed=self.seed, certificate_issuer=self.issuer, **kwargs)
        self.runtimes.append(runtime)
        return runtime

    def cleanup_database(self):
        for runtime in reversed(self.runtimes):
            runtime.close()
        with self.store._connection() as connection:
            for table in ("proofgraph_network_objects_v1", "proofgraph_network_images_v1", "proofgraph_network_runtime_v1"):
                connection.execute("DELETE FROM " + table + " WHERE namespace=%s", (self.namespace,))

    def test_configuration_round_trip_and_unknown_fields(self):
        self.assertEqual(NetworkRunConfiguration.from_bytes(self.config.to_bytes()), self.config)
        value = self.config.to_dict()
        value["unexpected"] = "field"
        with self.assertRaises(ValueError):
            NetworkRunConfiguration.from_bytes(canonical_json_bytes(value))

    def test_coordinator_initializes_recovers_and_replays_without_worker_tools(self):
        first, second = self.runtime(), self.runtime()
        self.assertEqual(first.step(), "active")
        with first.session() as composition:
            before = composition.status()
            self.assertTrue(before["ready"])
            self.assertEqual(before["status"], "waiting")
            self.assertEqual(before["reason"], "awaiting_eligible_worker_claim")
            self.assertFalse(before["quiescent"])
            self.assertEqual(before["unfinished_nodes"], 1)
            self.assertEqual(before["deployment"]["object_service_identity_digest"], composition.state.objects.backend_identity_digest)
            self.assertEqual(before["activations"], 1)
            self.assertEqual(before["control"]["coordinator_epoch"], 1)
        self.assertEqual(second.step(), "standby")
        first.close()
        self.assertEqual(second.step(), "active")
        with second.session() as composition:
            after = composition.status()
            self.assertTrue(after["ready"])
            self.assertEqual(after["deployment"], before["deployment"])
            self.assertEqual(after["activations"], 1)
            self.assertEqual(after["control"]["coordinator_epoch"], 2)

    def test_wrong_implementation_and_operator_secret_fail_before_acquisition(self):
        with self.assertRaisesRegex(ValueError, "operator credential"):
            NetworkCoordinator(self.store, self.config, operator_token="wrong-" + "b" * 48,
                enrollment_seed=self.seed, certificate_issuer=self.issuer)
        config = replace(self.config, implementation_digest=sha256_digest(b"changed"))
        store = PostgresRuntimeStore(Path(DSN_FILE).read_text().strip(), self.namespace,
            config.configuration_digest, allow_insecure_loopback=True)
        with self.assertRaisesRegex(ValueError, "implementation changed"):
            NetworkCoordinator(store, config, operator_token=self.token, enrollment_seed=self.seed, certificate_issuer=self.issuer)
