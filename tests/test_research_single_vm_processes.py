from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import stat
import sys
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import sha256_digest
from proofgraph_research import single_vm_launch as launch_module
from proofgraph_research import single_vm_processes as process_module
from proofgraph_research.distributed_static import (
    StaticCoordinatorEndpoint,
    StaticDistributedTopology,
    StaticWorkerEnrollment,
)
from proofgraph_research.single_vm_launch import (
    PINNED_REQUIRED_BINARIES,
    PINNED_WORKER_COUNT,
    PinnedSingleVMLaunchManifest,
    PinnedSingleVMLaunchRequest,
    PinnedSingleVMPathLayout,
    PinnedSingleVMRuntimeSecrets,
    PreparedPinnedSingleVMLaunch,
    worker_principal_id,
)
from proofgraph_research.single_vm_processes import (
    PINNED_PROCESS_STOP_ORDER,
    PinnedSingleVMProcessCommands,
    PinnedSingleVMProcessError,
    PinnedSingleVMProcessSupervisor,
    read_pinned_process_events,
)


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


def reserve_two_ports() -> tuple[int, int]:
    first = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    second = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        first.bind(("127.0.0.1", 0))
        second.bind(("127.0.0.1", 0))
        return first.getsockname()[1], second.getsockname()[1]
    finally:
        first.close()
        second.close()


class PinnedSingleVMProcessCanaryTests(unittest.TestCase):
    def _prepared(
        self,
        *,
        run_id: str,
        coordinator_port: int,
    ) -> PreparedPinnedSingleVMLaunch:
        route = ((digest("worker"), digest("checker")),)
        request = PinnedSingleVMLaunchRequest.uniform_routes(
            run_id=run_id,
            coordinator_identity_digest=digest("coordinator"),
            bootstrap_manifest_digest=digest("bootstrap"),
            campaign_digests=(digest("campaign"),),
            route_inventory=route,
        )
        topology = StaticDistributedTopology(
            coordinator=StaticCoordinatorEndpoint(
                coordinator_id="proofgraph-coordinator",
                base_url=f"https://127.0.0.1:{coordinator_port}",
                coordinator_identity_digest=request.coordinator_identity_digest,
                server_certificate_digest=digest("server-certificate"),
            ),
            broker_backend_identity_digest=digest("broker"),
            object_service_identity_digest=digest("objects"),
            campaign_digests=request.campaign_digests,
            workers=tuple(
                StaticWorkerEnrollment(
                    principal_id=worker_principal_id(slot),
                    bootstrap_manifest_digest=request.bootstrap_manifest_digest,
                    client_certificate_digest=digest(f"worker-certificate-{slot}"),
                    capabilities=route,
                )
                for slot in range(PINNED_WORKER_COUNT)
            ),
        )
        manifest = PinnedSingleVMLaunchManifest(
            run_id=run_id,
            topology_digest=topology.topology_digest,
            coordinator_identity_digest=request.coordinator_identity_digest,
            bootstrap_manifest_digest=request.bootstrap_manifest_digest,
            campaign_digests=request.campaign_digests,
            route_inventory=route,
            worker_route_assignments=request.worker_route_assignments,
            binary_bindings=tuple(
                (name, Path(sys.executable).resolve().as_posix())
                for name in PINNED_REQUIRED_BINARIES
            ),
            paths=PinnedSingleVMPathLayout(run_id=run_id),
        )
        return PreparedPinnedSingleVMLaunch(
            manifest=manifest,
            topology=topology,
            runtime_secrets=PinnedSingleVMRuntimeSecrets.generate(),
        )

    def _commands(
        self,
        *,
        coordinator_port: int,
        ui_port: int,
        coordinator_exit_after_ms: int | None = None,
    ) -> PinnedSingleVMProcessCommands:
        fixture = (Path(__file__).parent / "_single_vm_process_fixture.py").resolve()

        def command(role: str, port: int | None = None) -> tuple[str, ...]:
            result = [sys.executable, fixture.as_posix(), "--role", role]
            if port is not None:
                result.extend(("--host", "127.0.0.1", "--port", str(port)))
            if role == "coordinator" and coordinator_exit_after_ms is not None:
                result.extend(("--exit-after-ms", str(coordinator_exit_after_ms)))
            return tuple(result)

        return PinnedSingleVMProcessCommands(
            coordinator_argv=command("coordinator", coordinator_port),
            worker_argvs=tuple(
                command(f"worker-{slot:03d}")
                for slot in range(PINNED_WORKER_COUNT)
            ),
            ui_argv=command("ui", ui_port),
        )

    def test_real_process_fleet_affinity_teardown_restart_and_evidence(self) -> None:
        coordinator_port, ui_port = reserve_two_ports()
        repository = Path(__file__).parents[1].resolve()
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            runs = root / "runs"
            runs.mkdir(mode=0o700)
            auth = runs / "auth" / "auth.json"
            auth.parent.mkdir(mode=0o700)
            auth.write_text("{}\n", encoding="utf-8")
            auth.chmod(0o600)
            with (
                mock.patch.object(launch_module, "PINNED_RUNS_ROOT", runs),
                mock.patch.object(launch_module, "PINNED_REPOSITORY_ROOT", repository),
                mock.patch.object(launch_module, "PINNED_CODEX_AUTH_FILE", auth),
                mock.patch.object(launch_module, "PINNED_COORDINATOR_PORT", coordinator_port),
                mock.patch.object(launch_module, "PINNED_UI_PORT", ui_port),
                mock.patch.object(process_module, "PINNED_REPOSITORY_ROOT", repository),
                mock.patch.object(process_module, "PINNED_COORDINATOR_PORT", coordinator_port),
                mock.patch.object(process_module, "PINNED_UI_PORT", ui_port),
            ):
                prepared = self._prepared(
                    run_id="process-canary",
                    coordinator_port=coordinator_port,
                )
                prepared.paths.run_root.mkdir(mode=0o700)
                prepared.paths.ui_root.mkdir(mode=0o700)
                commands = self._commands(
                    coordinator_port=coordinator_port,
                    ui_port=ui_port,
                )
                supervisor = PinnedSingleVMProcessSupervisor(prepared, commands)
                supervisor.start()
                self.assertEqual(supervisor.generation, 1)
                expected_affinity = {
                    "coordinator": (4, 5),
                    "worker-000": (0,),
                    "worker-001": (1,),
                    "worker-002": (2,),
                    "worker-003": (3,),
                    "ui": (6,),
                }
                for role, pid in supervisor.process_ids():
                    self.assertEqual(
                        tuple(sorted(os.sched_getaffinity(pid))),
                        expected_affinity[role],
                    )
                first = supervisor.stop()
                self.assertFalse(supervisor.active)
                self.assertEqual(first.generation, 1)
                self.assertFalse(first.forced_roles)
                self.assertFalse(first.completed_successfully)
                self.assertEqual(
                    stat.S_IMODE(
                        (first.generation_root / "command-plan.json").stat().st_mode
                    ),
                    0o600,
                )
                command_payload = (
                    first.generation_root / "command-plan.json"
                ).read_bytes()
                for _principal, token in prepared.runtime_secrets.worker_bearer_tokens:
                    self.assertNotIn(token.encode("ascii"), command_payload)

                events = read_pinned_process_events(first.lifecycle_path)
                termination_roles = tuple(
                    event["role"]
                    for event in events
                    if event["event"] == "terminate-sent"
                )
                self.assertEqual(termination_roles, PINNED_PROCESS_STOP_ORDER)
                self.assertEqual(
                    tuple(event["sequence"] for event in events),
                    tuple(range(1, len(events) + 1)),
                )
                for role in expected_affinity:
                    record = json.loads(
                        (first.generation_root / f"{role}.log")
                        .read_text(encoding="utf-8")
                        .splitlines()[0]
                    )
                    self.assertEqual(tuple(record["affinity"]), expected_affinity[role])

                supervisor.restart()
                self.assertEqual(supervisor.generation, 2)
                second = supervisor.stop()
                self.assertEqual(second.generation, 2)
                self.assertTrue((second.generation_root / "lifecycle.jsonl").is_file())
                self.assertEqual(
                    sorted(path.name for path in second.generation_root.parent.iterdir()),
                    ["generation-0001", "generation-0002"],
                )

    def test_monitor_completes_when_coordinator_exits_and_stops_dependents(self) -> None:
        coordinator_port, ui_port = reserve_two_ports()
        repository = Path(__file__).parents[1].resolve()
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            runs = root / "runs"
            runs.mkdir(mode=0o700)
            auth = runs / "auth" / "auth.json"
            auth.parent.mkdir(mode=0o700)
            auth.write_text("{}\n", encoding="utf-8")
            auth.chmod(0o600)
            with (
                mock.patch.object(launch_module, "PINNED_RUNS_ROOT", runs),
                mock.patch.object(launch_module, "PINNED_REPOSITORY_ROOT", repository),
                mock.patch.object(launch_module, "PINNED_CODEX_AUTH_FILE", auth),
                mock.patch.object(launch_module, "PINNED_COORDINATOR_PORT", coordinator_port),
                mock.patch.object(launch_module, "PINNED_UI_PORT", ui_port),
                mock.patch.object(process_module, "PINNED_REPOSITORY_ROOT", repository),
                mock.patch.object(process_module, "PINNED_COORDINATOR_PORT", coordinator_port),
                mock.patch.object(process_module, "PINNED_UI_PORT", ui_port),
            ):
                prepared = self._prepared(
                    run_id="process-completion-canary",
                    coordinator_port=coordinator_port,
                )
                prepared.paths.run_root.mkdir(mode=0o700)
                prepared.paths.ui_root.mkdir(mode=0o700)
                supervisor = PinnedSingleVMProcessSupervisor(
                    prepared,
                    self._commands(
                        coordinator_port=coordinator_port,
                        ui_port=ui_port,
                        coordinator_exit_after_ms=750,
                    ),
                )
                supervisor.start()
                result = supervisor.wait_for_coordinator_exit(timeout_seconds=5)
                self.assertTrue(result.completed_successfully)
                self.assertEqual(result.coordinator_exit_code, 0)
                self.assertFalse(supervisor.active)
                self.assertFalse(supervisor.process_ids())

    def test_supervisor_fails_before_spawning_when_fixed_port_is_occupied(self) -> None:
        coordinator_port, ui_port = reserve_two_ports()
        repository = Path(__file__).parents[1].resolve()
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            runs = root / "runs"
            runs.mkdir(mode=0o700)
            auth = runs / "auth" / "auth.json"
            auth.parent.mkdir(mode=0o700)
            auth.write_text("{}\n", encoding="utf-8")
            auth.chmod(0o600)
            with (
                mock.patch.object(launch_module, "PINNED_RUNS_ROOT", runs),
                mock.patch.object(launch_module, "PINNED_REPOSITORY_ROOT", repository),
                mock.patch.object(launch_module, "PINNED_CODEX_AUTH_FILE", auth),
                mock.patch.object(launch_module, "PINNED_COORDINATOR_PORT", coordinator_port),
                mock.patch.object(launch_module, "PINNED_UI_PORT", ui_port),
                mock.patch.object(process_module, "PINNED_REPOSITORY_ROOT", repository),
                mock.patch.object(process_module, "PINNED_COORDINATOR_PORT", coordinator_port),
                mock.patch.object(process_module, "PINNED_UI_PORT", ui_port),
            ):
                prepared = self._prepared(
                    run_id="process-port-canary",
                    coordinator_port=coordinator_port,
                )
                prepared.paths.run_root.mkdir(mode=0o700)
                prepared.paths.ui_root.mkdir(mode=0o700)
                supervisor = PinnedSingleVMProcessSupervisor(
                    prepared,
                    self._commands(
                        coordinator_port=coordinator_port,
                        ui_port=ui_port,
                    ),
                )
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                    listener.bind(("127.0.0.1", coordinator_port))
                    listener.listen(1)
                    with self.assertRaises(PinnedSingleVMProcessError):
                        supervisor.start()
                self.assertFalse(supervisor.process_ids())
                self.assertFalse((prepared.paths.ui_root / "processes").exists())


if __name__ == "__main__":
    unittest.main()
