from __future__ import annotations

from contextlib import ExitStack, redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from proofgraph.canonical import sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research import single_vm_launch as launch_module
from proofgraph_research.campaign import ResearchCampaignRunner
from proofgraph_research.journal import ResearchJournal
from proofgraph_research.single_vm_launch import (
    PINNED_CODEX_AUTH_FILE,
    PINNED_REQUIRED_BINARIES,
    PINNED_REPOSITORY_ROOT,
    PINNED_RUNS_ROOT,
    PinnedSingleVMPreflightReport,
)
from proofgraph_research.single_vm_processes import (
    PinnedSingleVMProcessError,
    read_pinned_process_events,
)
from proofgraph_target_pilots import theorem_scale_distributed as distributed
from proofgraph_target_pilots.theorem_scale_distributed import (
    TotalColoringTheoremScaleDistributedError,
    create_total_coloring_theorem_scale_fixture_launch_evidence,
    load_total_coloring_theorem_scale_wave,
    provision_total_coloring_theorem_scale_wave,
    reopen_total_coloring_theorem_scale_wave,
    run_spawned_total_coloring_theorem_scale_fixture,
    run_total_coloring_theorem_scale_wave,
    total_coloring_theorem_scale_process_commands,
    verify_total_coloring_theorem_scale_launch,
)
from proofgraph_target_pilots.theorem_scale_plan import WAVE_A, WAVE_B, WAVE_C
from proofgraph_target_pilots.theorem_scale_runner import (
    TotalColoringTheoremScaleWaveReport,
    run_total_coloring_theorem_scale_fixture_wave,
)


REPOSITORY = Path(__file__).resolve().parent.parent


def _target() -> bytes:
    return (
        REPOSITORY / "problems/total_coloring_delta6_pilot/target.json"
    ).read_bytes().removesuffix(b"\n")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def _pinned_rehearsal_available() -> bool:
    try:
        if os.cpu_count() != 8 or tuple(sorted(os.sched_getaffinity(0))) != tuple(
            range(8)
        ):
            return False
        for path in (
            PINNED_RUNS_ROOT,
            PINNED_REPOSITORY_ROOT,
            PINNED_CODEX_AUTH_FILE,
        ):
            if not path.exists() or path.is_symlink():
                return False
        if any(shutil.which(name) is None for name in PINNED_REQUIRED_BINARIES):
            return False
        return True
    except (AttributeError, OSError):
        return False


def _wait_for_pinned_listener_release(*, timeout_seconds: float = 70.0) -> None:
    """Bound repeated spawned regressions by Linux listener/TIME_WAIT release."""

    deadline = time.monotonic() + timeout_seconds
    while True:
        if launch_module._port_available(  # type: ignore[attr-defined]
            launch_module.PINNED_COORDINATOR_HOST,
            launch_module.PINNED_COORDINATOR_PORT,
        ) and launch_module._port_available(  # type: ignore[attr-defined]
            launch_module.PINNED_UI_HOST,
            launch_module.PINNED_UI_PORT,
        ):
            return
        if time.monotonic() >= deadline:
            raise RuntimeError("pinned theorem-scale listeners did not become reusable")
        time.sleep(0.05)


def _force_stop_test_process_tree(
    process: subprocess.Popen[str], run_root: Path
) -> None:
    """Best-effort test cleanup limited to this exact retained run root."""

    process_ids = {process.pid}
    lifecycle = run_root / "ui/processes/generation-0001/lifecycle.jsonl"
    if lifecycle.exists():
        try:
            process_ids.update(
                item["pid"]
                for item in read_pinned_process_events(lifecycle)
                if item["event"] == "spawned" and type(item["pid"]) is int
            )
        except (OSError, TypeError, ValueError, RuntimeError):
            pass
    run_root_bytes = run_root.as_posix().encode("utf-8")
    for process_id in process_ids:
        try:
            command_line = Path(f"/proc/{process_id}/cmdline").read_bytes()
            if run_root_bytes not in command_line:
                continue
            os.killpg(process_id, signal.SIGKILL)
        except (FileNotFoundError, ProcessLookupError):
            continue
        except OSError:
            continue
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


class TotalColoringTheoremScaleDistributedTests(unittest.TestCase):
    def _patched_launch(self, root: Path) -> ExitStack:
        runs = root / "runs"
        repository = root / "repository"
        auth_root = runs / "auth-only"
        runs.mkdir(mode=0o700)
        repository.mkdir(mode=0o700)
        auth_root.mkdir(mode=0o700)
        (repository / "pyproject.toml").write_text(
            "[project]\nname='fixture'\n", encoding="utf-8"
        )
        auth = auth_root / "auth.json"
        auth.write_text("{}\n", encoding="utf-8")
        auth.chmod(0o600)
        openssl = str(Path(shutil.which("openssl") or "openssl").resolve())
        preflight = PinnedSingleVMPreflightReport(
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
        stack = ExitStack()
        stack.enter_context(mock.patch.object(launch_module, "PINNED_RUNS_ROOT", runs))
        stack.enter_context(
            mock.patch.object(launch_module, "PINNED_REPOSITORY_ROOT", repository)
        )
        stack.enter_context(
            mock.patch.object(launch_module, "PINNED_CODEX_AUTH_FILE", auth)
        )
        stack.enter_context(
            mock.patch.object(launch_module, "PINNED_COORDINATOR_PORT", _free_port())
        )
        stack.enter_context(
            mock.patch.object(launch_module, "PINNED_UI_PORT", _free_port())
        )
        stack.enter_context(
            mock.patch.object(
                launch_module,
                "preflight_pinned_single_vm_launch",
                return_value=preflight,
            )
        )
        return stack

    @staticmethod
    def _run_fixture(deployment):  # type: ignore[no-untyped-def]
        ledger = SQLiteLedger(deployment.launch.paths.authority_ledger_path)
        try:
            return run_total_coloring_theorem_scale_fixture_wave(
                deployment.wave,
                ResearchJournal(
                    ledger,
                    FilesystemContentAddressedStore(
                        deployment.launch.paths.authority_store_root
                    ),
                ),
            )[0]
        finally:
            ledger.close()

    def test_cli_wave_aliases_normalize_before_main_provision(self) -> None:
        for alias, expected in (("A", WAVE_A), ("B", WAVE_B), ("C", WAVE_C)):
            parsed = distributed._parser().parse_args(
                ["provision", "--run-id", "alias-check", "--wave-id", alias]
            )
            self.assertEqual(parsed.wave_id, expected)
        canonical = distributed._parser().parse_args(
            ["provision", "--run-id", "alias-check", "--wave-id", WAVE_C]
        )
        self.assertEqual(canonical.wave_id, WAVE_C)

        prepared = mock.Mock()
        prepared.wave.bootstrap_manifest_digest = sha256_digest(b"alias-bootstrap")
        prepared.wave.slots = (object(),)
        prepared.wave.fixture = False
        prepared.wave.wave_id = WAVE_A
        prepared.run_root = Path("/tmp/proofgraph-alias-run")
        prepared.readiness_root = Path("/tmp/proofgraph-alias-readiness")
        output = io.StringIO()
        with mock.patch.object(
            distributed,
            "provision_total_coloring_theorem_scale_wave",
            return_value=prepared,
        ) as provision, redirect_stdout(output):
            self.assertEqual(
                distributed.main(
                    ["provision", "--run-id", "alias-main", "--wave-id", "A"]
                ),
                0,
            )
        self.assertEqual(provision.call_args.kwargs["wave_id"], WAVE_A)

    def test_exact_launch_plan_is_full_capability_secret_free_and_crosswire_safe(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-theorem-scale-distributed-unit-"
        ) as raw:
            root = Path(raw)
            with self._patched_launch(root):
                deployment = provision_total_coloring_theorem_scale_wave(
                    run_id="theorem-scale-wave-a-unit",
                    fixture=True,
                    target_snapshot_payload=_target(),
                )
                replayed = load_total_coloring_theorem_scale_wave(
                    deployment.run_root
                )
                self.assertEqual(replayed.wave.wave_id, WAVE_A)
                self.assertEqual(len(replayed.wave.slots), 12)
                self.assertEqual(len(replayed.wave.worker_capability_partition), 4)
                self.assertTrue(
                    all(
                        routes == replayed.wave.route_inventory
                        for _slot, routes in replayed.wave.worker_capability_partition
                    )
                )
                for descriptor in replayed.wave.route_descriptors:
                    if not descriptor.deterministic:
                        specs = distributed._codex_output_role_specs(descriptor)
                        self.assertEqual(
                            descriptor.output_roles,
                            tuple(
                                (spec.role, spec.media_types[0]) for spec in specs
                            ),
                        )

                permit, readiness = (
                    create_total_coloring_theorem_scale_fixture_launch_evidence(
                        replayed
                    )
                )
                commands = total_coloring_theorem_scale_process_commands(
                    replayed,
                    expected_live_launch_permit_digest=permit,
                    expected_live_readiness_report_digest=readiness,
                )
                secrets = tuple(
                    token
                    for _principal, token in (
                        replayed.launch.runtime_secrets.worker_bearer_tokens
                    )
                ) + (replayed.launch.runtime_secrets.operator_bearer_token,)
                for role in (
                    "coordinator",
                    "worker-000",
                    "worker-001",
                    "worker-002",
                    "worker-003",
                    "ui",
                ):
                    argv = commands.for_role(role)
                    self.assertIn(replayed.wave.bootstrap_manifest_digest, argv)
                    self.assertIn(permit, argv)
                    self.assertIn(readiness, argv)
                    joined = "\0".join(argv)
                    for secret in secrets:
                        self.assertNotIn(secret, joined)

                verify_total_coloring_theorem_scale_launch(
                    replayed,
                    expected_bootstrap_manifest_digest=(
                        replayed.wave.bootstrap_manifest_digest
                    ),
                    expected_live_launch_permit_digest=permit,
                    expected_live_readiness_report_digest=readiness,
                    role=None,
                )
                with self.assertRaises(TotalColoringTheoremScaleDistributedError):
                    verify_total_coloring_theorem_scale_launch(
                        replayed,
                        expected_bootstrap_manifest_digest=sha256_digest(
                            b"crosswired-bootstrap"
                        ),
                        expected_live_launch_permit_digest=permit,
                        expected_live_readiness_report_digest=readiness,
                        role=None,
                    )
                with self.assertRaisesRegex(
                    TotalColoringTheoremScaleDistributedError,
                    "at most 42 ASCII characters",
                ):
                    provision_total_coloring_theorem_scale_wave(
                        run_id="x" * 43,
                        fixture=True,
                        target_snapshot_payload=_target(),
                    )

                ledger = SQLiteLedger(
                    replayed.launch.paths.authority_ledger_path
                )
                try:
                    journal = ResearchJournal(
                        ledger,
                        FilesystemContentAddressedStore(
                            replayed.launch.paths.authority_store_root
                        ),
                    )
                    for campaign_slot in replayed.wave.slots:
                        journal.persist_initial_graph(
                            campaign_slot.initial_graph
                        )
                        journal.append_campaign(campaign_slot.spec)
                    slot = replayed.wave.slots[0]
                    result = ResearchCampaignRunner(
                        journal, replayed.wave.fixture_executor_router()
                    ).run(slot.spec, slot.initial_graph, slot.adapter)
                    second = replayed.wave.slots[1]
                    router = replayed.wave.fixture_executor_router()
                    partial_runner = ResearchCampaignRunner(journal, router)
                    decision = partial_runner.advance_to_open_decision(
                        second.spec, second.initial_graph, second.adapter
                    )
                    action = journal.load_proposed_action(
                        decision.selected_action_digest
                    )
                    resolved = {
                        digest: journal.store.get(digest)
                        for digest in {
                            action.envelope.target_digest,
                            *action.envelope.context_digests,
                        }
                    }
                    attempt = router.execute(action, resolved)
                    partial_runner.accept_checked_attempt(
                        second.campaign_digest, second.adapter, attempt
                    )
                    next_step = partial_runner.advance_to_open_decision(
                        second.spec, second.initial_graph, second.adapter
                    )
                    model_workers = {
                        descriptor.worker_identity_digest
                        for descriptor in replayed.wave.route_descriptors
                        if not descriptor.deterministic
                    }
                    for _step in range(3):
                        next_action = journal.load_proposed_action(
                            next_step.selected_action_digest
                        )
                        if (
                            next_action.binding.worker_identity_digest
                            in model_workers
                        ):
                            break
                        next_inputs = {
                            digest: journal.store.get(digest)
                            for digest in {
                                next_action.envelope.target_digest,
                                *next_action.envelope.context_digests,
                            }
                        }
                        next_attempt = router.execute(
                            next_action, next_inputs
                        )
                        partial_runner.accept_checked_attempt(
                            second.campaign_digest,
                            second.adapter,
                            next_attempt,
                        )
                        next_step = partial_runner.advance_to_open_decision(
                            second.spec, second.initial_graph, second.adapter
                        )
                    else:
                        self.fail("fixture did not reach a committed model decision")
                    self.assertEqual(
                        distributed._model_action_count(replayed, journal), 3
                    )
                    partial = distributed._finalize(
                        replayed,
                        replayed.wave,
                        (result,),
                        started_at_ms=time.time_ns() // 1_000_000,
                        maximum_overlap=1,
                        observed_model_actions=3,
                        failure_reasons=("wave-wall-time-exceeded",),
                    )
                finally:
                    ledger.close()
                self.assertEqual(partial.outcome, "partial")
                self.assertEqual(len(partial.campaign_rows), 1)
                self.assertEqual(len(partial.output_index), 4)
                self.assertEqual(partial.model_actions, 3)
                self.assertEqual(partial.aggregate_model_actions, 3)
                reopened_partial = reopen_total_coloring_theorem_scale_wave(
                    replayed.run_root
                )
                self.assertEqual(reopened_partial["outcome"], "partial")
                self.assertEqual(
                    reopened_partial["report_digest"], partial.payload_digest
                )

    def test_wave_b_and_c_provision_from_promoted_report_and_exact_source_cas(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-theorem-scale-distributed-chain-"
        ) as raw:
            root = Path(raw)
            with self._patched_launch(root):
                wave_a = provision_total_coloring_theorem_scale_wave(
                    run_id="theorem-scale-chain-a",
                    fixture=True,
                    target_snapshot_payload=_target(),
                )
                report_a = self._run_fixture(wave_a)
                self.assertTrue(report_a.promotion_passed)
                store_a = FilesystemContentAddressedStore(
                    wave_a.launch.paths.authority_store_root
                )

                wave_b = provision_total_coloring_theorem_scale_wave(
                    run_id="theorem-scale-chain-b",
                    fixture=True,
                    target_snapshot_payload=_target(),
                    wave_id=WAVE_B,
                    prior_wave_report_payload=report_a.to_bytes(),
                    prior_source_store=store_a,
                )
                replayed_b = load_total_coloring_theorem_scale_wave(
                    wave_b.run_root
                )
                self.assertEqual(replayed_b.wave.wave_id, WAVE_B)
                self.assertEqual(replayed_b.wave.prior_model_actions, 24)
                self.assertEqual(len(replayed_b.wave.slots), 3)
                store_b = FilesystemContentAddressedStore(
                    replayed_b.launch.paths.authority_store_root
                )
                for _wave, _campaign, _role, _media, digest in (
                    replayed_b.resolution.bindings
                ):
                    self.assertEqual(store_b.get(digest), store_a.get(digest))

                report_b = self._run_fixture(replayed_b)
                self.assertTrue(report_b.promotion_passed)
                self.assertEqual(report_b.aggregate_model_actions, 36)
                wave_c = provision_total_coloring_theorem_scale_wave(
                    run_id="theorem-scale-chain-c",
                    fixture=True,
                    target_snapshot_payload=_target(),
                    wave_id=WAVE_C,
                    prior_wave_report_payload=report_b.to_bytes(),
                    prior_source_store=store_b,
                )
                replayed_c = load_total_coloring_theorem_scale_wave(
                    wave_c.run_root
                )
                self.assertEqual(replayed_c.wave.wave_id, WAVE_C)
                self.assertEqual(replayed_c.wave.prior_model_actions, 36)
                self.assertEqual(len(replayed_c.wave.slots), 1)
                with self.assertRaises(TotalColoringTheoremScaleDistributedError):
                    provision_total_coloring_theorem_scale_wave(
                        run_id="theorem-scale-chain-crosswire",
                        fixture=True,
                        target_snapshot_payload=_target(),
                        wave_id=WAVE_C,
                        prior_wave_report_payload=report_a.to_bytes(),
                        prior_source_store=store_a,
                    )

    @unittest.skipUnless(
        _pinned_rehearsal_available(),
        "requires the exact pinned eight-vCPU theorem-scale VM",
    )
    def test_real_spawned_no_model_coordinator_four_workers_ui_and_reopen(
        self,
    ) -> None:
        _wait_for_pinned_listener_release()
        run_id = f"tsr-{os.getpid()}-{time.time_ns() % 10_000_000_000}"
        run_root = PINNED_RUNS_ROOT / run_id
        self.addCleanup(shutil.rmtree, run_root, True)
        result = run_spawned_total_coloring_theorem_scale_fixture(
            run_id=run_id,
            target_snapshot_payload=_target(),
            timeout_seconds=90,
        )
        self.assertEqual(result["campaign_count"], 12)
        self.assertEqual(result["portfolio_campaign_count"], 12)
        self.assertEqual(len(result["portfolio_campaign_labels"]), 12)
        self.assertEqual(result["output_count"], 48)
        self.assertGreaterEqual(
            result["maximum_overlapping_distinct_campaign_leases"], 2
        )
        self.assertEqual(
            result["verified_process_roles"],
            [
                "coordinator",
                "ui",
                "worker-000",
                "worker-001",
                "worker-002",
                "worker-003",
            ],
        )
        self.assertTrue(result["clean_teardown_passed"])
        self.assertEqual(result["reopen_report_digest"], result["report_digest"])
        self.assertEqual(stat.S_IMODE(run_root.stat().st_mode), 0o700)

    @unittest.skipUnless(
        _pinned_rehearsal_available(),
        "requires the exact pinned eight-vCPU theorem-scale VM",
    )
    def test_parent_sigterm_gracefully_stops_and_reaps_entire_fleet(self) -> None:
        _wait_for_pinned_listener_release()
        run_id = f"tsp-{os.getpid()}-{time.time_ns() % 10_000_000_000}"
        run_root = PINNED_RUNS_ROOT / run_id
        self.addCleanup(shutil.rmtree, run_root, True)
        deployment = provision_total_coloring_theorem_scale_wave(
            run_id=run_id,
            fixture=True,
            target_snapshot_payload=_target(),
        )
        permit, readiness = create_total_coloring_theorem_scale_fixture_launch_evidence(
            deployment
        )
        environment = os.environ.copy()
        environment["PYTHONPATH"] = (REPOSITORY / "src").as_posix()
        process = subprocess.Popen(
            (
                sys.executable,
                "-m",
                "proofgraph_target_pilots.theorem_scale_distributed",
                "run",
                "--run-root",
                run_root.as_posix(),
                "--timeout-seconds",
                "90",
                "--bootstrap-manifest-digest",
                deployment.wave.bootstrap_manifest_digest,
                "--live-launch-permit-digest",
                permit,
                "--live-readiness-report-digest",
                readiness,
            ),
            cwd=REPOSITORY,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        self.addCleanup(_force_stop_test_process_tree, process, run_root)
        lifecycle = run_root / "ui/processes/generation-0001/lifecycle.jsonl"
        deadline = time.monotonic() + 40
        events = ()
        while time.monotonic() < deadline:
            if process.poll() is not None:
                stdout, stderr = process.communicate()
                self.fail(
                    "parent run process exited before fleet-ready: "
                    f"stdout={stdout!r}, stderr={stderr!r}"
                )
            if lifecycle.exists():
                try:
                    events = read_pinned_process_events(lifecycle)
                except (OSError, TypeError, ValueError, RuntimeError):
                    events = ()
                if any(item["event"] == "fleet-ready" for item in events):
                    break
            time.sleep(0.05)
        else:
            self.fail("parent run process did not retain fleet-ready evidence")

        process.send_signal(signal.SIGTERM)
        stdout, stderr = process.communicate(timeout=30)
        self.assertEqual(process.returncode, 2)
        self.assertEqual(stderr, "")
        self.assertEqual(
            json.loads(stdout),
            {"completed": False, "generation": 1},
        )

        report = TotalColoringTheoremScaleWaveReport.from_bytes(
            deployment.report_path.read_bytes()
        )
        self.assertEqual(report.outcome, "partial")
        self.assertIn(
            distributed.THEOREM_SCALE_GRACEFUL_STOP_FAILURE_REASON,
            report.failure_reasons,
        )
        reopened = reopen_total_coloring_theorem_scale_wave(run_root)
        self.assertEqual(reopened["outcome"], "partial")
        self.assertEqual(reopened["report_digest"], report.payload_digest)

        events = read_pinned_process_events(lifecycle)
        self.assertEqual(events[-1]["event"], "fleet-stopped")
        self.assertNotIn("kill-sent", {item["event"] for item in events})
        spawned = tuple(item for item in events if item["event"] == "spawned")
        self.assertEqual(len(spawned), 6)
        self.assertEqual(
            {item["role"] for item in spawned},
            {
                "coordinator",
                "ui",
                "worker-000",
                "worker-001",
                "worker-002",
                "worker-003",
            },
        )
        self.assertTrue(
            all(not Path(f"/proc/{item['pid']}").exists() for item in spawned)
        )
        coordinator_exits = tuple(
            item
            for item in events
            if item["event"] == "exited" and item["role"] == "coordinator"
        )
        self.assertEqual(len(coordinator_exits), 1)
        self.assertEqual(coordinator_exits[0]["exit_code"], 2)

    @unittest.skipUnless(
        _pinned_rehearsal_available(),
        "requires the exact pinned eight-vCPU theorem-scale VM",
    )
    def test_spawned_timeout_retains_reopenable_partial_and_clean_lifecycle(
        self,
    ) -> None:
        _wait_for_pinned_listener_release()
        run_id = f"tss-{os.getpid()}-{time.time_ns() % 10_000_000_000}"
        run_root = PINNED_RUNS_ROOT / run_id
        self.addCleanup(shutil.rmtree, run_root, True)
        deployment = provision_total_coloring_theorem_scale_wave(
            run_id=run_id,
            fixture=True,
            target_snapshot_payload=_target(),
        )
        permit, readiness = create_total_coloring_theorem_scale_fixture_launch_evidence(
            deployment
        )
        with self.assertRaisesRegex(
            PinnedSingleVMProcessError,
            "coordinator exceeded its pinned process wait timeout",
        ):
            run_total_coloring_theorem_scale_wave(
                run_root,
                timeout_seconds=1e-9,
                expected_bootstrap_manifest_digest=(
                    deployment.wave.bootstrap_manifest_digest
                ),
                expected_live_launch_permit_digest=permit,
                expected_live_readiness_report_digest=readiness,
            )

        report = TotalColoringTheoremScaleWaveReport.from_bytes(
            deployment.report_path.read_bytes()
        )
        self.assertEqual(report.outcome, "partial")
        self.assertIn(
            distributed.THEOREM_SCALE_GRACEFUL_STOP_FAILURE_REASON,
            report.failure_reasons,
        )
        reopened = reopen_total_coloring_theorem_scale_wave(run_root)
        self.assertEqual(reopened["outcome"], "partial")
        self.assertEqual(reopened["report_digest"], report.payload_digest)

        events = read_pinned_process_events(
            run_root / "ui/processes/generation-0001/lifecycle.jsonl"
        )
        self.assertEqual(events[-1]["event"], "fleet-stopped")
        self.assertNotIn("kill-sent", {item["event"] for item in events})
        coordinator_exits = tuple(
            item
            for item in events
            if item["event"] == "exited" and item["role"] == "coordinator"
        )
        self.assertEqual(len(coordinator_exits), 1)
        self.assertEqual(coordinator_exits[0]["exit_code"], 2)


if __name__ == "__main__":
    unittest.main()
