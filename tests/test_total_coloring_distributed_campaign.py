from __future__ import annotations

from contextlib import ExitStack, redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import signal
import socket
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.storage import FilesystemContentAddressedStore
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
from proofgraph_research import single_vm_launch as launch_module
from proofgraph_research import single_vm_processes as process_module
from proofgraph_research.single_vm_processes import (
    PinnedSingleVMProcessCommands,
    read_pinned_process_events,
)
from proofgraph_target_pilots import distributed_campaign as campaign_module
from proofgraph_target_pilots.distributed_campaign import (
    DEFAULT_TOTAL_COLORING_NATIVE_CODEX,
    PreparedTotalColoringDistributedCampaign,
    TOTAL_COLORING_CAUSAL_STAGES,
    TOTAL_COLORING_DISTRIBUTED_BOOTSTRAP_PROFILE,
    TOTAL_COLORING_FIXTURE_REPORT_FILENAME,
    build_total_coloring_live_boundary_config,
    fixture_total_coloring_certificates,
    run_spawned_total_coloring_distributed_fixture,
    total_coloring_distributed_graphs,
    total_coloring_distributed_process_commands,
    total_coloring_worker_route_assignments,
)
from proofgraph_target_pilots.independent import verify_total_coloring_independent
from proofgraph_target_pilots.predicates import verify_total_coloring


REPOSITORY = Path(__file__).resolve().parent.parent
AUTH_HOME = Path("/root/proofgraph-runs/codex-auth-only-20260828-v2")


def _port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


class TotalColoringDistributedCampaignTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-total-distributed-test-"
        )
        cls.root = Path(cls.temporary.name)
        scratch = cls.root / "live-scratch"
        cls.boundary_config = build_total_coloring_live_boundary_config(
            model_scratch_root=scratch
        )
        cls.boundary = cls.boundary_config.manifest()
        cls.target = (
            REPOSITORY / "problems/total_coloring_delta6_pilot/target.json"
        ).read_bytes()[:-1]

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def _bootstrap(self, *, live: bool):  # type: ignore[no-untyped-def]
        store = FilesystemContentAddressedStore(
            self.root / ("live-objects" if live else "fixture-objects")
        )
        return campaign_module._build_bootstrap(
            model=self.boundary.model,
            boundary_manifest=self.boundary,
            target_snapshot_payload=self.target,
            store=store,
            live=live,
        )[0]

    def _deployment(
        self, *, coordinator_port: int = 8443
    ) -> PreparedTotalColoringDistributedCampaign:
        bootstrap = self._bootstrap(live=True)
        request = PinnedSingleVMLaunchRequest(
            run_id="total-coloring-driver-test",
            coordinator_identity_digest=bootstrap.coordinator_identity_digest,
            bootstrap_manifest_digest=bootstrap.payload_digest,
            campaign_digests=bootstrap.campaign_digests,
            route_inventory=bootstrap.route_inventory,
            worker_route_assignments=total_coloring_worker_route_assignments(
                bootstrap
            ),
        )
        topology = StaticDistributedTopology(
            coordinator=StaticCoordinatorEndpoint(
                coordinator_id="proofgraph-coordinator",
                base_url=f"https://127.0.0.1:{coordinator_port}",
                coordinator_identity_digest=bootstrap.coordinator_identity_digest,
                server_certificate_digest=sha256_digest(b"server-certificate"),
            ),
            broker_backend_identity_digest=sha256_digest(b"broker"),
            object_service_identity_digest=sha256_digest(b"objects"),
            campaign_digests=bootstrap.campaign_digests,
            workers=tuple(
                StaticWorkerEnrollment(
                    principal_id=worker_principal_id(slot),
                    bootstrap_manifest_digest=bootstrap.payload_digest,
                    client_certificate_digest=sha256_digest(
                        f"certificate-{slot}".encode("ascii")
                    ),
                    capabilities=total_coloring_worker_route_assignments(
                        bootstrap
                    )[slot],
                )
                for slot in range(PINNED_WORKER_COUNT)
            ),
        )
        manifest = PinnedSingleVMLaunchManifest(
            run_id=request.run_id,
            topology_digest=topology.topology_digest,
            coordinator_identity_digest=bootstrap.coordinator_identity_digest,
            bootstrap_manifest_digest=bootstrap.payload_digest,
            campaign_digests=bootstrap.campaign_digests,
            route_inventory=bootstrap.route_inventory,
            worker_route_assignments=request.worker_route_assignments,
            binary_bindings=tuple(
                (name, Path(sys.executable).resolve().as_posix())
                for name in PINNED_REQUIRED_BINARIES
            ),
            paths=PinnedSingleVMPathLayout(run_id=request.run_id),
        )
        return PreparedTotalColoringDistributedCampaign(
            launch=PreparedPinnedSingleVMLaunch(
                manifest=manifest,
                topology=topology,
                runtime_secrets=PinnedSingleVMRuntimeSecrets.generate(),
            ),
            bootstrap=bootstrap,
            boundary_manifest=self.boundary,
        )

    @staticmethod
    def _lifecycle_commands(
        *, coordinator_port: int, ui_port: int
    ) -> PinnedSingleVMProcessCommands:
        fixture = (REPOSITORY / "tests/_single_vm_process_fixture.py").resolve()

        def command(role: str, port: int | None = None) -> tuple[str, ...]:
            result = [sys.executable, fixture.as_posix(), "--role", role]
            if port is not None:
                result.extend(("--host", "127.0.0.1", "--port", str(port)))
            return tuple(result)

        return PinnedSingleVMProcessCommands(
            coordinator_argv=command("coordinator", coordinator_port),
            worker_argvs=tuple(
                command(f"worker-{slot:03d}")
                for slot in range(PINNED_WORKER_COUNT)
            ),
            ui_argv=command("ui", ui_port),
        )

    def _lifecycle_patches(
        self,
        *,
        runs: Path,
        auth: Path,
        coordinator_port: int,
        ui_port: int,
        deployment: PreparedTotalColoringDistributedCampaign,
        commands: PinnedSingleVMProcessCommands,
    ):
        return (
            mock.patch.object(launch_module, "PINNED_RUNS_ROOT", runs),
            mock.patch.object(
                launch_module, "PINNED_REPOSITORY_ROOT", REPOSITORY
            ),
            mock.patch.object(launch_module, "PINNED_CODEX_AUTH_FILE", auth),
            mock.patch.object(
                launch_module, "PINNED_COORDINATOR_PORT", coordinator_port
            ),
            mock.patch.object(launch_module, "PINNED_UI_PORT", ui_port),
            mock.patch.object(
                process_module, "PINNED_REPOSITORY_ROOT", REPOSITORY
            ),
            mock.patch.object(
                process_module, "PINNED_COORDINATOR_PORT", coordinator_port
            ),
            mock.patch.object(process_module, "PINNED_UI_PORT", ui_port),
            mock.patch.object(
                campaign_module,
                "load_total_coloring_distributed_campaign",
                return_value=deployment,
            ),
            mock.patch.object(
                campaign_module,
                "verify_total_coloring_distributed_live_launch",
            ),
            mock.patch.object(
                campaign_module,
                "total_coloring_distributed_process_commands",
                return_value=commands,
            ),
        )

    def _run_lifecycle_cli(
        self, *, request_signal: bool, timeout_seconds: float
    ) -> tuple[int, str, str, tuple[dict[str, object], ...], tuple[int, ...]]:
        coordinator_port = _port()
        ui_port = _port()
        while ui_port == coordinator_port:
            ui_port = _port()
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-total-distributed-lifecycle-"
        ) as raw:
            root = Path(raw).resolve()
            runs = root / "runs"
            runs.mkdir(mode=0o700)
            auth = root / "auth/auth.json"
            auth.parent.mkdir(mode=0o700)
            auth.write_text("{}\n", encoding="utf-8")
            auth.chmod(0o600)
            with mock.patch.object(
                launch_module, "PINNED_COORDINATOR_PORT", coordinator_port
            ):
                deployment = self._deployment(
                    coordinator_port=coordinator_port
                )
            commands = self._lifecycle_commands(
                coordinator_port=coordinator_port, ui_port=ui_port
            )
            with ExitStack() as stack:
                for selected in self._lifecycle_patches(
                    runs=runs,
                    auth=auth,
                    coordinator_port=coordinator_port,
                    ui_port=ui_port,
                    deployment=deployment,
                    commands=commands,
                ):
                    stack.enter_context(selected)
                run_root = deployment.launch.paths.run_root
                run_root.mkdir(mode=0o700)
                deployment.launch.paths.ui_root.mkdir(mode=0o700)
                lifecycle = (
                    deployment.launch.paths.ui_root
                    / "processes/generation-0001/lifecycle.jsonl"
                )
                trigger_errors: list[str] = []

                def request_stop_after_ready() -> None:
                    deadline = time.monotonic() + 20
                    while time.monotonic() < deadline:
                        if lifecycle.exists():
                            try:
                                events = read_pinned_process_events(lifecycle)
                            except (OSError, TypeError, ValueError, RuntimeError):
                                events = ()
                            if any(
                                item["event"] == "fleet-ready" for item in events
                            ):
                                os.kill(os.getpid(), signal.SIGTERM)
                                return
                        time.sleep(0.02)
                    trigger_errors.append("fleet-ready was not observed")

                trigger = None
                if request_signal:
                    trigger = threading.Thread(target=request_stop_after_ready)
                    trigger.start()
                stdout = io.StringIO()
                stderr = io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    code = campaign_module.main(
                        (
                            "run",
                            "--run-root",
                            run_root.as_posix(),
                            "--timeout-seconds",
                            str(timeout_seconds),
                            "--live-launch-permit-digest",
                            sha256_digest(b"lifecycle-permit"),
                            "--live-readiness-report-digest",
                            sha256_digest(b"lifecycle-readiness"),
                        )
                    )
                if trigger is not None:
                    trigger.join(timeout=5)
                    self.assertFalse(trigger.is_alive())
                self.assertFalse(trigger_errors)
                events = read_pinned_process_events(lifecycle)
                spawned_pids = tuple(
                    item["pid"]
                    for item in events
                    if item["event"] == "spawned"
                )
                self.assertTrue(all(type(pid) is int for pid in spawned_pids))
                alive = tuple(
                    pid
                    for pid in spawned_pids
                    if Path(f"/proc/{pid}").exists()
                )
                return (
                    code,
                    stdout.getvalue(),
                    stderr.getvalue(),
                    events,
                    alive,
                )

    def test_native_boundary_and_secret_free_exact_launch_plan(self) -> None:
        self.assertEqual(
            self.boundary_config.codex_executable,
            DEFAULT_TOTAL_COLORING_NATIVE_CODEX,
        )
        self.assertEqual(self.boundary.model, "gpt-5.6-sol")
        self.assertNotIn(b"tokens", self.boundary.to_bytes())
        deployment = self._deployment()
        bootstrap = deployment.bootstrap
        self.assertEqual(bootstrap.profile, TOTAL_COLORING_DISTRIBUTED_BOOTSTRAP_PROFILE)
        self.assertEqual(len(bootstrap.children), 4)
        self.assertEqual(len(bootstrap.route_inventory), 4)
        self.assertEqual(len(bootstrap.candidate_strategy_ids), 2)
        self.assertEqual(len(bootstrap.lemma_strategy_ids), 2)
        self.assertEqual(len(bootstrap.skeptic_strategy_ids), 2)
        self.assertEqual(bootstrap.maximum_attempt_wall_time_ms, 45 * 60 * 1000)
        self.assertEqual(bootstrap.maximum_model_tool_calls_per_attempt, 64)
        self.assertEqual(bootstrap.maximum_model_network_requests_per_attempt, 64)
        self.assertFalse(bootstrap.negative_claims_enabled)
        self.assertFalse(bootstrap.mathematical_authority)
        self.assertEqual(
            bootstrap,
            type(bootstrap).from_bytes(bootstrap.to_bytes()),
        )

        permit_digest = sha256_digest(b"fixture-live-launch-permit")
        readiness_digest = sha256_digest(b"fixture-live-readiness-report")
        commands = total_coloring_distributed_process_commands(
            deployment,
            expected_live_launch_permit_digest=permit_digest,
            expected_live_readiness_report_digest=readiness_digest,
        )
        plan = commands.to_dict()
        self.assertEqual(plan["working_directory"], "/root/proofgraph")
        self.assertEqual(len(commands.worker_argvs), 4)
        self.assertEqual(
            deployment.launch.manifest.worker_route_assignments,
            total_coloring_worker_route_assignments(bootstrap),
        )
        self.assertNotEqual(
            deployment.launch.manifest.worker_route_assignments[0],
            deployment.launch.manifest.worker_route_assignments[2],
        )
        secret_values = tuple(
            token for _principal, token in deployment.launch.runtime_secrets.worker_bearer_tokens
        ) + (deployment.launch.runtime_secrets.operator_bearer_token,)
        for role in ("coordinator", "worker-000", "worker-001", "worker-002", "worker-003", "ui"):
            argv = commands.for_role(role)
            self.assertTrue(Path(argv[0]).is_absolute())
            self.assertEqual(argv[1], "PYTHONPATH=src")
            self.assertIn("proofgraph_target_pilots.distributed_campaign", argv)
            self.assertIn(permit_digest, argv)
            self.assertIn(readiness_digest, argv)
            joined = "\0".join(argv)
            self.assertNotIn(AUTH_HOME.as_posix(), joined)
            for token in secret_values:
                self.assertNotIn(token, joined)

    def test_four_frozen_positive_graphs_pass_two_independent_replays(self) -> None:
        certificates = fixture_total_coloring_certificates()
        self.assertEqual(set(certificates), {label for label, _graph in total_coloring_distributed_graphs()})
        for label, graph in total_coloring_distributed_graphs():
            degrees = [0] * graph.vertex_count
            for left, right in graph.edges:
                degrees[left] += 1
                degrees[right] += 1
            self.assertLessEqual(max(degrees, default=0), 6)
            self.assertTrue(verify_total_coloring(graph, certificates[label]))
            self.assertTrue(
                verify_total_coloring_independent(graph, certificates[label])
            )

    def test_spawned_four_worker_rehearsal_is_concurrent_causal_and_restart_safe(self) -> None:
        root = self.root / "spawned-rehearsal"
        coordinator_port = _port()
        ui_port = _port()
        while ui_port == coordinator_port:
            ui_port = _port()
        report = run_spawned_total_coloring_distributed_fixture(
            root,
            repository_root=REPOSITORY,
            coordinator_port=coordinator_port,
            ui_port=ui_port,
            boundary_manifest=self.boundary,
            target_snapshot_payload=self.target,
            timeout_seconds=30,
        )
        self.assertGreaterEqual(report["candidate_lease_barrier_participants"], 2)
        self.assertTrue(report["overlapping_candidate_leases_observed"])
        self.assertTrue(report["restart_reopen_passed"])
        self.assertTrue(report["clean_teardown_passed"])
        self.assertEqual(report["process_count"], 6)
        self.assertEqual(len(report["campaigns"]), 4)
        for row in report["campaigns"]:
            self.assertEqual(tuple(row["action_kinds_in_order"]), TOTAL_COLORING_CAUSAL_STAGES)
            self.assertEqual(row["completed_steps"], 4)
            self.assertEqual(row["failed_steps"], 0)
            self.assertEqual(row["stop_reason"], "no_actions")
            self.assertTrue(row["cross_principal_handoffs_observed"])
            self.assertEqual(len(row["execution_principals_in_order"]), 4)
            self.assertNotEqual(
                row["execution_principals_in_order"][0],
                row["execution_principals_in_order"][1],
            )
            self.assertNotEqual(
                row["execution_principals_in_order"][2],
                row["execution_principals_in_order"][3],
            )
        report_path = root / TOTAL_COLORING_FIXTURE_REPORT_FILENAME
        payload = report_path.read_bytes()
        self.assertEqual(payload, canonical_json_bytes(json.loads(payload)))
        self.assertEqual(stat.S_IMODE(report_path.stat().st_mode), 0o600)

    def test_parent_sigterm_reaps_the_real_six_process_fleet(self) -> None:
        code, stdout, stderr, events, alive = self._run_lifecycle_cli(
            request_signal=True,
            timeout_seconds=30,
        )
        self.assertEqual(code, 2)
        self.assertEqual(stderr, "")
        self.assertEqual(json.loads(stdout)["completed"], False)
        self.assertEqual(events[-1]["event"], "fleet-stopped")
        self.assertNotIn("kill-sent", {item["event"] for item in events})
        self.assertEqual(
            len(tuple(item for item in events if item["event"] == "spawned")),
            6,
        )
        self.assertFalse(alive)

    def test_parent_timeout_reaps_the_real_six_process_fleet_and_returns_two(
        self,
    ) -> None:
        code, stdout, stderr, events, alive = self._run_lifecycle_cli(
            request_signal=False,
            timeout_seconds=0.2,
        )
        self.assertEqual(code, 2)
        self.assertEqual(stdout, "")
        self.assertIn("coordinator exceeded its pinned process wait timeout", stderr)
        self.assertEqual(events[-1]["event"], "fleet-stopped")
        self.assertNotIn("kill-sent", {item["event"] for item in events})
        self.assertEqual(
            len(tuple(item for item in events if item["event"] == "spawned")),
            6,
        )
        self.assertFalse(alive)


if __name__ == "__main__":
    unittest.main()
