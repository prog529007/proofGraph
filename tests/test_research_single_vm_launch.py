from __future__ import annotations

from collections import namedtuple
import os
from pathlib import Path
import shutil
import socket
import stat
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import sha256_digest
from proofgraph_research import single_vm_launch as launch_module
from proofgraph_research.distributed_static import (
    StaticCoordinatorEndpoint,
    StaticDistributedTopology,
    StaticWorkerEnrollment,
)
from proofgraph_research.distributed_runtime import CoordinatorFence
from proofgraph_research.single_vm_launch import (
    PINNED_COORDINATOR_PORT,
    PINNED_CPU_ROLE_BINDINGS,
    PINNED_REQUIRED_BINARIES,
    PINNED_UI_PORT,
    PINNED_WORKER_COUNT,
    PinnedSingleVMLaunchError,
    PinnedSingleVMLaunchManifest,
    PinnedSingleVMLaunchRequest,
    PinnedSingleVMPathLayout,
    PinnedSingleVMPreflightError,
    PinnedSingleVMPreflightReport,
    PinnedSingleVMRuntimeSecrets,
    PreparedPinnedSingleVMLaunch,
    apply_pinned_single_vm_cpu_affinity,
    cpu_affinity_for_single_vm_role,
    load_pinned_single_vm_launch,
    preflight_pinned_single_vm_launch,
    provision_pinned_single_vm_launch,
    worker_principal_id,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class PinnedSingleVMManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.campaigns = tuple(sorted((digest("campaign-a"), digest("campaign-b"))))
        self.routes = tuple(
            sorted(
                (
                    (digest("worker-a"), digest("checker-a")),
                    (digest("worker-b"), digest("checker-b")),
                )
            )
        )
        self.request = PinnedSingleVMLaunchRequest.uniform_routes(
            run_id="theorem-campaign-a",
            coordinator_identity_digest=digest("coordinator"),
            bootstrap_manifest_digest=digest("bootstrap"),
            campaign_digests=self.campaigns,
            route_inventory=self.routes,
        )

    def _topology(self) -> StaticDistributedTopology:
        return StaticDistributedTopology(
            coordinator=StaticCoordinatorEndpoint(
                coordinator_id="proofgraph-coordinator",
                base_url=f"https://127.0.0.1:{PINNED_COORDINATOR_PORT}",
                coordinator_identity_digest=self.request.coordinator_identity_digest,
                server_certificate_digest=digest("server-certificate"),
            ),
            broker_backend_identity_digest=digest("broker"),
            object_service_identity_digest=digest("objects"),
            campaign_digests=self.campaigns,
            workers=tuple(
                StaticWorkerEnrollment(
                    principal_id=worker_principal_id(slot),
                    bootstrap_manifest_digest=self.request.bootstrap_manifest_digest,
                    client_certificate_digest=digest(f"client-certificate-{slot}"),
                    capabilities=self.request.worker_route_assignments[slot],
                )
                for slot in range(PINNED_WORKER_COUNT)
            ),
        )

    def _manifest(self) -> PinnedSingleVMLaunchManifest:
        topology = self._topology()
        return PinnedSingleVMLaunchManifest(
            run_id=self.request.run_id,
            topology_digest=topology.topology_digest,
            coordinator_identity_digest=self.request.coordinator_identity_digest,
            bootstrap_manifest_digest=self.request.bootstrap_manifest_digest,
            campaign_digests=self.campaigns,
            route_inventory=self.routes,
            worker_route_assignments=self.request.worker_route_assignments,
            binary_bindings=tuple(
                (name, f"/opt/proofgraph/bin/{name}")
                for name in PINNED_REQUIRED_BINARIES
            ),
            paths=PinnedSingleVMPathLayout(run_id=self.request.run_id),
        )

    def test_manifest_is_canonical_secret_free_and_fully_pinned(self) -> None:
        manifest = self._manifest()
        payload = manifest.to_bytes()
        self.assertEqual(PinnedSingleVMLaunchManifest.from_bytes(payload), manifest)
        self.assertEqual(manifest.payload_digest, sha256_digest(payload))
        self.assertIn(b'"worker_count":4', payload)
        self.assertIn(f'"port":{PINNED_COORDINATOR_PORT}'.encode(), payload)
        self.assertIn(f'"port":{PINNED_UI_PORT}'.encode(), payload)
        self.assertIn(b'"model_command_network":"enabled-unrestricted"', payload)
        self.assertIn(b'"hosted_web_search":"live"', payload)
        self.assertNotIn(b"bearer_token", payload)
        self.assertNotIn(b"auth.json\"}", payload)
        self.assertEqual(
            manifest.paths.control_database_path,
            manifest.paths.broker_database_path,
        )
        self.assertEqual(
            dict(PINNED_CPU_ROLE_BINDINGS)["coordinator"],
            (4, 5),
        )
        self.assertEqual(dict(PINNED_CPU_ROLE_BINDINGS)["reserve"], (7,))

    def test_manifest_rejects_network_or_port_drift(self) -> None:
        payload = self._manifest().to_bytes()
        changed_network = payload.replace(
            b'"hosted_web_search":"live"',
            b'"hosted_web_search":"none"',
        )
        with self.assertRaises(PinnedSingleVMLaunchError):
            PinnedSingleVMLaunchManifest.from_bytes(changed_network)
        changed_port = payload.replace(b'"port":8443', b'"port":8444')
        with self.assertRaises(PinnedSingleVMLaunchError):
            PinnedSingleVMLaunchManifest.from_bytes(changed_port)

    def test_request_requires_four_route_assignments_covering_inventory(self) -> None:
        with self.assertRaises(PinnedSingleVMLaunchError):
            PinnedSingleVMLaunchRequest(
                run_id="bad-routes",
                coordinator_identity_digest=digest("coordinator"),
                bootstrap_manifest_digest=digest("bootstrap"),
                campaign_digests=(digest("campaign"),),
                route_inventory=self.routes,
                worker_route_assignments=(self.routes[:1],) * PINNED_WORKER_COUNT,
            )
        with self.assertRaises(PinnedSingleVMLaunchError):
            PinnedSingleVMLaunchRequest.uniform_routes(
                run_id="../outside",
                coordinator_identity_digest=digest("coordinator"),
                bootstrap_manifest_digest=digest("bootstrap"),
                campaign_digests=(digest("campaign"),),
                route_inventory=self.routes,
            )

    def test_runtime_secret_roundtrip_is_owner_file_payload_not_public_identity(self) -> None:
        secrets = PinnedSingleVMRuntimeSecrets.generate()
        payload = secrets.to_bytes()
        self.assertEqual(PinnedSingleVMRuntimeSecrets.from_bytes(payload), secrets)
        self.assertEqual(len(secrets.worker_bearer_tokens), PINNED_WORKER_COUNT)
        self.assertEqual(
            tuple(item[0] for item in secrets.worker_bearer_tokens),
            tuple(worker_principal_id(i) for i in range(PINNED_WORKER_COUNT)),
        )
        public = self._manifest().to_bytes()
        for _principal, token in secrets.worker_bearer_tokens:
            self.assertNotIn(token.encode("ascii"), public)
        self.assertNotIn(secrets.operator_bearer_token.encode("ascii"), public)


class PinnedSingleVMPreflightTests(unittest.TestCase):
    def _request(self) -> PinnedSingleVMLaunchRequest:
        route = ((digest("worker"), digest("checker")),)
        return PinnedSingleVMLaunchRequest.uniform_routes(
            run_id="preflight-unit",
            coordinator_identity_digest=digest("coordinator"),
            bootstrap_manifest_digest=digest("bootstrap"),
            campaign_digests=(digest("campaign"),),
            route_inventory=route,
        )

    def test_preflight_measures_resources_binaries_auth_and_fixed_ports(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            runs = root / "runs"
            repository = root / "repository"
            codex_home = runs / "auth-only"
            runs.mkdir()
            repository.mkdir()
            codex_home.mkdir(mode=0o700)
            (repository / "pyproject.toml").write_text("[project]\n", encoding="utf-8")
            auth = codex_home / "auth.json"
            auth.write_text("{}\n", encoding="utf-8")
            auth.chmod(0o600)
            executable = root / "binary"
            executable.write_text("#!/bin/sh\nexit 0\n", encoding="ascii")
            executable.chmod(0o755)
            disk_usage = namedtuple("usage", "total used free")
            with (
                mock.patch.object(launch_module, "PINNED_RUNS_ROOT", runs),
                mock.patch.object(launch_module, "PINNED_REPOSITORY_ROOT", repository),
                mock.patch.object(launch_module, "PINNED_CODEX_AUTH_FILE", auth),
                mock.patch.object(launch_module, "_available_memory_bytes", return_value=20 * 1024**3),
                mock.patch.object(launch_module.os, "cpu_count", return_value=8),
                mock.patch.object(launch_module.os, "sched_getaffinity", return_value=set(range(8))),
                mock.patch.object(launch_module.shutil, "disk_usage", return_value=disk_usage(100, 20, 80 * 1024**3)),
                mock.patch.object(launch_module.shutil, "which", return_value=str(executable)),
                mock.patch.object(launch_module, "_port_available", return_value=True),
            ):
                report = preflight_pinned_single_vm_launch(self._request())
                self.assertEqual(report.cpu_count, 8)
                self.assertEqual(report.allowed_cpu_ids, tuple(range(8)))
                self.assertEqual(
                    tuple(name for name, _path in report.binary_bindings),
                    PINNED_REQUIRED_BINARIES,
                )
                self.assertTrue(report.coordinator_port_available)
                self.assertTrue(report.ui_port_available)

    def test_preflight_fails_closed_on_occupied_port_and_existing_run(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            runs = root / "runs"
            repository = root / "repository"
            codex_home = runs / "auth-only"
            runs.mkdir()
            repository.mkdir()
            codex_home.mkdir(mode=0o700)
            (repository / "pyproject.toml").write_text("[project]\n", encoding="utf-8")
            auth = codex_home / "auth.json"
            auth.write_text("{}\n", encoding="utf-8")
            auth.chmod(0o600)
            (runs / "preflight-unit").mkdir()
            executable = root / "binary"
            executable.write_text("x", encoding="ascii")
            executable.chmod(0o755)
            disk_usage = namedtuple("usage", "total used free")
            with (
                mock.patch.object(launch_module, "PINNED_RUNS_ROOT", runs),
                mock.patch.object(launch_module, "PINNED_REPOSITORY_ROOT", repository),
                mock.patch.object(launch_module, "PINNED_CODEX_AUTH_FILE", auth),
                mock.patch.object(launch_module, "_available_memory_bytes", return_value=20 * 1024**3),
                mock.patch.object(launch_module.os, "cpu_count", return_value=8),
                mock.patch.object(launch_module.os, "sched_getaffinity", return_value=set(range(8))),
                mock.patch.object(launch_module.shutil, "disk_usage", return_value=disk_usage(100, 20, 80 * 1024**3)),
                mock.patch.object(launch_module.shutil, "which", return_value=str(executable)),
                mock.patch.object(launch_module, "_port_available", side_effect=(True, False)),
            ):
                with self.assertRaises(PinnedSingleVMPreflightError) as raised:
                    preflight_pinned_single_vm_launch(self._request())
            self.assertIn("pinned UI port", str(raised.exception))
            self.assertIn("run root already exists", str(raised.exception))

    def test_port_probe_detects_an_actual_listener(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            self.assertFalse(launch_module._port_available("127.0.0.1", port))

    def test_cpu_affinity_helper_pins_and_verifies_exact_role(self) -> None:
        current = {"value": set(range(8))}

        def set_affinity(pid: int, cpus: set[int]) -> None:
            self.assertEqual(pid, 123)
            current["value"] = set(cpus)

        with (
            mock.patch.object(
                launch_module.os,
                "sched_getaffinity",
                side_effect=lambda _pid: set(current["value"]),
            ),
            mock.patch.object(
                launch_module.os,
                "sched_setaffinity",
                side_effect=set_affinity,
            ),
        ):
            self.assertEqual(
                apply_pinned_single_vm_cpu_affinity("worker-002", pid=123),
                (2,),
            )
        self.assertEqual(cpu_affinity_for_single_vm_role("ui"), (6,))
        with self.assertRaises(PinnedSingleVMLaunchError):
            cpu_affinity_for_single_vm_role("reserve")


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL CLI is unavailable")
class PinnedSingleVMProvisioningTests(unittest.TestCase):
    def test_real_mtls_provision_load_clients_and_ui_composition(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            runs = root / "runs"
            repository = root / "repository"
            codex_home = runs / "auth-only"
            runs.mkdir()
            repository.mkdir()
            codex_home.mkdir(mode=0o700)
            (repository / "pyproject.toml").write_text("[project]\n", encoding="utf-8")
            auth = codex_home / "auth.json"
            auth.write_text("{}\n", encoding="utf-8")
            auth.chmod(0o600)
            campaigns = tuple(sorted((digest("campaign-a"), digest("campaign-b"))))
            route = ((digest("worker"), digest("checker")),)
            request = PinnedSingleVMLaunchRequest.uniform_routes(
                run_id="provisioned-theorem",
                coordinator_identity_digest=digest("coordinator"),
                bootstrap_manifest_digest=digest("bootstrap"),
                campaign_digests=campaigns,
                route_inventory=route,
            )
            openssl = str(Path(shutil.which("openssl") or "openssl").resolve())
            report = PinnedSingleVMPreflightReport(
                cpu_count=8,
                allowed_cpu_ids=tuple(range(8)),
                available_memory_bytes=20 * 1024**3,
                free_disk_bytes=80 * 1024**3,
                binary_bindings=tuple(
                    (name, openssl if name == "openssl" else "/usr/bin/true")
                    for name in PINNED_REQUIRED_BINARIES
                ),
                coordinator_port_available=True,
                ui_port_available=True,
            )
            with (
                mock.patch.object(launch_module, "PINNED_RUNS_ROOT", runs),
                mock.patch.object(launch_module, "PINNED_REPOSITORY_ROOT", repository),
                mock.patch.object(launch_module, "PINNED_CODEX_AUTH_FILE", auth),
                mock.patch.object(
                    launch_module,
                    "preflight_pinned_single_vm_launch",
                    return_value=report,
                ),
            ):
                prepared = provision_pinned_single_vm_launch(request)
                self.assertIsInstance(prepared, PreparedPinnedSingleVMLaunch)
                self.assertEqual(
                    load_pinned_single_vm_launch(prepared.paths.run_root),
                    prepared,
                )
                self.assertEqual(
                    stat.S_IMODE(prepared.paths.run_root.stat().st_mode), 0o700
                )
                for candidate in prepared.paths.secrets_root.rglob("*"):
                    if candidate.is_file():
                        self.assertEqual(stat.S_IMODE(candidate.stat().st_mode), 0o600)
                for public_path in (
                    prepared.paths.launch_manifest_path,
                    prepared.paths.topology_path,
                ):
                    self.assertEqual(stat.S_IMODE(public_path.stat().st_mode), 0o600)
                    payload = public_path.read_bytes()
                    for _principal, token in prepared.runtime_secrets.worker_bearer_tokens:
                        self.assertNotIn(token.encode("ascii"), payload)

                client = prepared.worker_client(0)
                self.assertEqual(
                    client.base_url,
                    f"https://127.0.0.1:{PINNED_COORDINATOR_PORT}",
                )
                argv = prepared.web_ui_argv(campaigns[0])
                self.assertIn("--portfolio-campaign", argv)
                self.assertEqual(argv[argv.index("--port") + 1], str(PINNED_UI_PORT))
                self.assertEqual(
                    prepared.web_ui_kwargs(campaigns[0])["distributed_state_path"],
                    prepared.paths.broker_database_path,
                )

                fence = CoordinatorFence.acquire(prepared.paths.fence_root)
                try:
                    control = prepared.durable_control_plane(fence=fence)
                    try:
                        self.assertTrue(control.is_durable)
                        self.assertEqual(
                            control.durable_database_path,
                            prepared.paths.broker_database_path,
                        )
                        control.check_durable_integrity()
                    finally:
                        control.close()
                finally:
                    fence.close()

                prepared.paths.launch_manifest_path.chmod(0o644)
                with self.assertRaises(PinnedSingleVMLaunchError):
                    load_pinned_single_vm_launch(prepared.paths.run_root)

    def test_coordinator_constructor_delegates_exact_static_runtime_inputs(self) -> None:
        request = PinnedSingleVMLaunchRequest.uniform_routes(
            run_id="delegation-unit",
            coordinator_identity_digest=digest("coordinator"),
            bootstrap_manifest_digest=digest("bootstrap"),
            campaign_digests=(digest("campaign"),),
            route_inventory=((digest("worker"), digest("checker")),),
        )
        topology = StaticDistributedTopology(
            coordinator=StaticCoordinatorEndpoint(
                coordinator_id="proofgraph-coordinator",
                base_url=f"https://127.0.0.1:{PINNED_COORDINATOR_PORT}",
                coordinator_identity_digest=request.coordinator_identity_digest,
                server_certificate_digest=digest("server-cert"),
            ),
            broker_backend_identity_digest=digest("broker"),
            object_service_identity_digest=digest("objects"),
            campaign_digests=request.campaign_digests,
            workers=tuple(
                StaticWorkerEnrollment(
                    principal_id=worker_principal_id(slot),
                    bootstrap_manifest_digest=request.bootstrap_manifest_digest,
                    client_certificate_digest=digest(f"client-{slot}"),
                    capabilities=request.worker_route_assignments[slot],
                )
                for slot in range(PINNED_WORKER_COUNT)
            ),
        )
        manifest = PinnedSingleVMLaunchManifest(
            run_id=request.run_id,
            topology_digest=topology.topology_digest,
            coordinator_identity_digest=request.coordinator_identity_digest,
            bootstrap_manifest_digest=request.bootstrap_manifest_digest,
            campaign_digests=request.campaign_digests,
            route_inventory=request.route_inventory,
            worker_route_assignments=request.worker_route_assignments,
            binary_bindings=tuple(
                (name, f"/opt/bin/{name}") for name in PINNED_REQUIRED_BINARIES
            ),
            paths=PinnedSingleVMPathLayout(run_id=request.run_id),
        )
        prepared = PreparedPinnedSingleVMLaunch(
            manifest=manifest,
            topology=topology,
            runtime_secrets=PinnedSingleVMRuntimeSecrets.generate(),
        )
        sentinel = object()
        with mock.patch.object(
            launch_module,
            "create_static_coordinator_server",
            return_value=sentinel,
        ) as constructor:
            result = prepared.coordinator_server(
                broker=mock.sentinel.broker,
                fence=mock.sentinel.fence,
                object_service=mock.sentinel.objects,
            )
        self.assertIs(result, sentinel)
        kwargs = constructor.call_args.kwargs
        self.assertEqual(kwargs["bind_host"], "127.0.0.1")
        self.assertEqual(kwargs["bearer_tokens"], prepared.runtime_secrets.worker_bearer_tokens)
        self.assertEqual(kwargs["campaign_digests"], request.campaign_digests)
        self.assertEqual(
            kwargs["broker_backend_identity_digest"],
            topology.broker_backend_identity_digest,
        )


if __name__ == "__main__":
    unittest.main()
