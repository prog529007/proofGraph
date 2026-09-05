from __future__ import annotations

from dataclasses import replace
import sqlite3
import tempfile
import threading
from pathlib import Path
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph_research.distributed_recovery import (
    CoordinatorRecoveryConflict,
    CoordinatorRecoveryError,
    CoordinatorRecoveryFailed,
    CoordinatorRecoveryGate,
    CoordinatorRecoveryManager,
    CoordinatorRecoveryRecord,
    CoordinatorRecoverySnapshot,
    SQLiteCoordinatorRecoveryRegistry,
    coordinator_recovery_plan_digest,
)
from proofgraph_research.distributed_runtime import CoordinatorFence


def plan_digest(
    integrity_steps: tuple[str, ...] = (),
    reconciliation_steps: tuple[str, ...] = (),
) -> str:
    return coordinator_recovery_plan_digest(
        integrity_steps=integrity_steps,
        reconciliation_steps=reconciliation_steps,
    )


class _BlockingRecoveryFence:
    def __init__(self, delegate: CoordinatorFence) -> None:
        self.delegate = delegate
        self.block = False
        self.entered = threading.Event()
        self.release = threading.Event()

    @property
    def epoch(self):  # type: ignore[no-untyped-def]
        return self.delegate.epoch

    @property
    def domain_identity_digest(self) -> str:
        return self.delegate.domain_identity_digest

    def require_current(self):  # type: ignore[no-untyped-def]
        if self.block:
            self.entered.set()
            if not self.release.wait(timeout=10):
                raise AssertionError("blocked recovery fence was not released")
        return self.delegate.require_current()

    def guard(self):  # type: ignore[no-untyped-def]
        return self.delegate.guard()


class CoordinatorRecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="proofgraph-recovery-")
        self.root = Path(self.temporary.name)
        self.configuration_digest = sha256_digest(b"exact recovery configuration")
        self.fence = CoordinatorFence.acquire(
            self.root / "fence",
            clock_ns=lambda: 1_000_000,
            token_source=lambda: b"r" * 32,
        )
        self.registry = SQLiteCoordinatorRecoveryRegistry(
            self.root / "recovery.sqlite3",
            coordinator_id="coordinator-a",
            configuration_digest=self.configuration_digest,
            fence_domain_identity_digest=self.fence.domain_identity_digest,
        )
        ticks = iter(range(10_000_000, 100_000_000, 1_000_000))
        self.manager = CoordinatorRecoveryManager(
            coordinator_id="coordinator-a",
            configuration_digest=self.configuration_digest,
            fence=self.fence,
            registry=self.registry,
            clock_ns=lambda: next(ticks),
        )

    def tearDown(self) -> None:
        self.registry.close()
        self.fence.close()
        self.temporary.cleanup()

    def test_record_and_snapshot_are_canonical_and_authority_inert(self) -> None:
        record = CoordinatorRecoveryRecord(
            coordinator_id="coordinator-a",
            fence_domain_identity_digest=self.fence.domain_identity_digest,
            coordinator_epoch=1,
            coordinator_instance_id=sha256_digest(b"instance"),
            configuration_digest=self.configuration_digest,
            recovery_id=sha256_digest(b"recovery"),
            recovery_plan_digest=plan_digest(),
            planned_integrity_checks=(),
            planned_reconciliations=(),
            sequence=0,
            previous_record_digest=None,
            phase="started",
            trigger_reason="startup",
            started_at_unix_ms=10,
            completed_at_unix_ms=None,
            integrity_checks=(),
            reconciliations=(),
            failed_step=None,
        ).with_digest()
        self.assertEqual(CoordinatorRecoveryRecord.from_bytes(record.to_bytes()), record)
        self.assertFalse(record.closure_created)
        self.assertFalse(record.authoritative_status_created)
        self.assertEqual(record.authority_effect, "none")

        hostile = record.to_dict()
        hostile["authority_effect"] = "proof"
        hostile.pop("record_digest")
        with self.assertRaises(ValueError):
            CoordinatorRecoveryRecord.from_dict(hostile)

        incomplete = record.to_dict()
        incomplete["phase"] = "ready"
        incomplete.pop("record_digest")
        with self.assertRaises(ValueError):
            CoordinatorRecoveryRecord.from_dict(incomplete)

    def test_registry_append_rejects_forged_terminal_plan_outcomes(self) -> None:
        checks = ("broker.integrity", "ledger.integrity")
        repairs = ("completion.import", "adaptive.repair")
        epoch = self.fence.epoch
        instance_id = self.manager._instance_id(epoch)
        recovery_id = sha256_digest(b"terminal plan validation")
        recovery_plan = plan_digest(checks, repairs)
        started = CoordinatorRecoveryRecord(
            coordinator_id="coordinator-a",
            fence_domain_identity_digest=self.fence.domain_identity_digest,
            coordinator_epoch=epoch.epoch,
            coordinator_instance_id=instance_id,
            configuration_digest=self.configuration_digest,
            recovery_id=recovery_id,
            recovery_plan_digest=recovery_plan,
            planned_integrity_checks=checks,
            planned_reconciliations=repairs,
            sequence=0,
            previous_record_digest=None,
            phase="started",
            trigger_reason="startup",
            started_at_unix_ms=5,
            completed_at_unix_ms=None,
            integrity_checks=(),
            reconciliations=(),
            failed_step=None,
        ).with_digest()
        self.registry.append(started)

        ready = CoordinatorRecoveryRecord(
            coordinator_id="coordinator-a",
            fence_domain_identity_digest=self.fence.domain_identity_digest,
            coordinator_epoch=epoch.epoch,
            coordinator_instance_id=instance_id,
            configuration_digest=self.configuration_digest,
            recovery_id=recovery_id,
            recovery_plan_digest=recovery_plan,
            planned_integrity_checks=(),
            planned_reconciliations=(),
            sequence=1,
            previous_record_digest=started.record_digest,
            phase="ready",
            trigger_reason="startup",
            started_at_unix_ms=5,
            completed_at_unix_ms=6,
            integrity_checks=checks,
            reconciliations=repairs,
            failed_step=None,
        ).with_digest()
        forged_ready = (
            replace(ready, record_digest="", integrity_checks=checks[:1]).with_digest(),
            replace(
                ready,
                record_digest="",
                reconciliations=tuple(reversed(repairs)),
            ).with_digest(),
        )
        for record in forged_ready:
            with self.subTest(phase="ready", digest=record.record_digest):
                with self.assertRaisesRegex(
                    CoordinatorRecoveryConflict,
                    "exact callback plan",
                ):
                    self.registry.append(record)

        failed = replace(
            ready,
            record_digest="",
            phase="failed",
            integrity_checks=checks[:1],
            reconciliations=(),
            failed_step=checks[1],
        ).with_digest()
        forged_failed = (
            replace(failed, record_digest="", integrity_checks=()).with_digest(),
            replace(
                failed,
                record_digest="",
                integrity_checks=checks,
                failed_step=repairs[1],
            ).with_digest(),
            replace(
                failed,
                record_digest="",
                integrity_checks=checks,
                failed_step="unknown.step",
            ).with_digest(),
        )
        for record in forged_failed:
            with self.subTest(phase="failed", digest=record.record_digest):
                with self.assertRaises(CoordinatorRecoveryConflict):
                    self.registry.append(record)
        self.assertEqual(self.registry.records(), (started,))

    def test_snapshot_requires_the_exact_contiguous_tail_and_state(self) -> None:
        snapshot = self.manager.recover(
            trigger_reason="startup",
            integrity_checks=(),
            reconciliations=(),
        )
        newest = snapshot.recent_records[0]
        forged_sequence = replace(
            newest,
            record_digest="",
            sequence=100,
        ).with_digest()
        with self.assertRaises(ValueError):
            replace(snapshot, recent_records=(forged_sequence,))
        with self.assertRaises(ValueError):
            replace(
                snapshot,
                state="recovering",
                claim_admission_open=False,
            )
        with self.assertRaises(ValueError):
            replace(
                snapshot,
                record_count=16_385,
                record_limit=0,
                records_truncated=True,
                recent_records=(),
            )
        with self.assertRaises(ValueError):
            CoordinatorRecoverySnapshot(
                coordinator_id=snapshot.coordinator_id,
                fence_domain_identity_digest=(
                    snapshot.fence_domain_identity_digest
                ),
                coordinator_epoch=snapshot.coordinator_epoch,
                coordinator_instance_id=snapshot.coordinator_instance_id,
                configuration_digest=snapshot.configuration_digest,
                observed_at_unix_ms=snapshot.observed_at_unix_ms,
                state="ready",
                claim_admission_open=True,
                record_count=0,
                record_limit=0,
                records_truncated=False,
                recent_records=(),
            )

    def test_maximal_step_snapshot_round_trips_above_old_decode_cap(self) -> None:
        checks = tuple(f"i{index:03d}" + "x" * 92 for index in range(128))
        repairs = tuple(f"r{index:03d}" + "x" * 92 for index in range(128))
        records: list[CoordinatorRecoveryRecord] = []
        previous: str | None = None
        for epoch in range(1, 25):
            instance = sha256_digest(f"instance-{epoch}".encode("ascii"))
            recovery = sha256_digest(f"recovery-{epoch}".encode("ascii"))
            started = CoordinatorRecoveryRecord(
                coordinator_id="coordinator-a",
                fence_domain_identity_digest=self.fence.domain_identity_digest,
                coordinator_epoch=epoch,
                coordinator_instance_id=instance,
                configuration_digest=self.configuration_digest,
                recovery_id=recovery,
                recovery_plan_digest=plan_digest(checks, repairs),
                planned_integrity_checks=checks,
                planned_reconciliations=repairs,
                sequence=len(records),
                previous_record_digest=previous,
                phase="started",
                trigger_reason="coordinator_restart",
                started_at_unix_ms=epoch,
                completed_at_unix_ms=None,
                integrity_checks=(),
                reconciliations=(),
                failed_step=None,
            ).with_digest()
            records.append(started)
            ready = CoordinatorRecoveryRecord(
                coordinator_id="coordinator-a",
                fence_domain_identity_digest=self.fence.domain_identity_digest,
                coordinator_epoch=epoch,
                coordinator_instance_id=instance,
                configuration_digest=self.configuration_digest,
                recovery_id=recovery,
                recovery_plan_digest=plan_digest(checks, repairs),
                planned_integrity_checks=(),
                planned_reconciliations=(),
                sequence=len(records),
                previous_record_digest=started.record_digest,
                phase="ready",
                trigger_reason="coordinator_restart",
                started_at_unix_ms=epoch,
                completed_at_unix_ms=epoch,
                integrity_checks=checks,
                reconciliations=repairs,
                failed_step=None,
            ).with_digest()
            records.append(ready)
            previous = ready.record_digest
        newest = records[-1]
        snapshot = CoordinatorRecoverySnapshot(
            coordinator_id="coordinator-a",
            fence_domain_identity_digest=self.fence.domain_identity_digest,
            coordinator_epoch=newest.coordinator_epoch,
            coordinator_instance_id=newest.coordinator_instance_id,
            configuration_digest=self.configuration_digest,
            observed_at_unix_ms=100,
            state="ready",
            claim_admission_open=True,
            record_count=len(records),
            record_limit=len(records),
            records_truncated=False,
            recent_records=tuple(reversed(records)),
        )
        payload = snapshot.to_bytes()
        self.assertGreater(len(payload), 2 * 256 * 1024)
        self.assertEqual(CoordinatorRecoverySnapshot.from_bytes(payload), snapshot)

    def test_success_orders_steps_and_opens_gate_only_after_ready_record(self) -> None:
        calls: list[str] = []

        def step(name: str):  # type: ignore[no-untyped-def]
            def run() -> None:
                self.assertFalse(self.manager.gate())
                calls.append(name)

            return run

        snapshot = self.manager.recover(
            trigger_reason="startup",
            integrity_checks=(
                ("broker.integrity", step("broker.integrity")),
                ("ledger.integrity", step("ledger.integrity")),
            ),
            reconciliations=(
                ("completion.import", step("completion.import")),
                ("adaptive.repair", step("adaptive.repair")),
            ),
        )
        self.assertEqual(
            calls,
            [
                "broker.integrity",
                "ledger.integrity",
                "completion.import",
                "adaptive.repair",
            ],
        )
        self.assertTrue(self.manager.gate())
        self.assertEqual(snapshot.state, "ready")
        self.assertTrue(snapshot.claim_admission_open)
        records = self.registry.records()
        self.assertEqual([item.phase for item in records], ["started", "ready"])
        self.assertEqual(records[1].previous_record_digest, records[0].record_digest)
        self.assertEqual(
            records[0].planned_integrity_checks,
            ("broker.integrity", "ledger.integrity"),
        )
        self.assertEqual(
            records[0].planned_reconciliations,
            ("completion.import", "adaptive.repair"),
        )
        self.assertEqual(
            records[1].recovery_plan_digest,
            records[0].recovery_plan_digest,
        )
        self.assertEqual(
            records[1].integrity_checks,
            ("broker.integrity", "ledger.integrity"),
        )
        self.assertEqual(
            records[1].reconciliations,
            ("completion.import", "adaptive.repair"),
        )
        self.assertEqual(CoordinatorRecoverySnapshot.from_bytes(snapshot.to_bytes()), snapshot)

        # A second call in the same fenced lifetime is an exact readiness
        # replay.  It does not rerun repairs or append another record.
        replay = self.manager.recover(
            trigger_reason="startup",
            integrity_checks=(
                ("broker.integrity", lambda: calls.append("bad")),
                ("ledger.integrity", lambda: calls.append("bad")),
            ),
            reconciliations=(
                ("completion.import", lambda: calls.append("bad")),
                ("adaptive.repair", lambda: calls.append("bad")),
            ),
        )
        self.assertEqual(replay.record_count, 2)
        self.assertNotIn("bad", calls)

        with self.assertRaisesRegex(CoordinatorRecoveryConflict, "plan differs"):
            self.manager.recover(
                trigger_reason="startup",
                integrity_checks=(("must.not.run", lambda: calls.append("bad")),),
                reconciliations=(),
            )
        self.assertEqual(len(self.registry.records()), 2)
        self.assertFalse(self.manager.gate())
        self.assertNotIn("bad", calls)

    def test_failure_is_audited_and_admission_remains_closed(self) -> None:
        calls: list[str] = []

        def passes() -> None:
            calls.append("pass")

        def fails() -> bool:
            calls.append("fail")
            return False

        with self.assertRaises(CoordinatorRecoveryFailed):
            self.manager.recover(
                trigger_reason="coordinator_restart",
                integrity_checks=(("broker.integrity", passes),),
                reconciliations=(("adaptive.repair", fails),),
            )
        self.assertEqual(calls, ["pass", "fail"])
        self.assertFalse(self.manager.gate())
        records = self.registry.records()
        self.assertEqual([item.phase for item in records], ["started", "failed"])
        self.assertEqual(records[-1].integrity_checks, ("broker.integrity",))
        self.assertEqual(records[-1].failed_step, "adaptive.repair")
        snapshot = self.manager.snapshot()
        self.assertEqual(snapshot.state, "failed")
        self.assertFalse(snapshot.claim_admission_open)

    def test_deferred_callback_results_fail_closed_without_running_bodies(self) -> None:
        calls: list[str] = []

        async def coroutine_callback() -> None:
            calls.append("coroutine")

        def generator_callback():  # type: ignore[no-untyped-def]
            calls.append("generator")
            yield None

        async def async_generator_callback():  # type: ignore[no-untyped-def]
            calls.append("async-generator")
            yield None

        cases = (
            ("coroutine", coroutine_callback),
            ("generator", generator_callback),
            ("async-generator", async_generator_callback),
        )
        for label, callback in cases:
            with self.subTest(kind=label):
                registry = SQLiteCoordinatorRecoveryRegistry(
                    self.root / f"lazy-{label}.sqlite3",
                    coordinator_id="coordinator-a",
                    configuration_digest=self.configuration_digest,
                    fence_domain_identity_digest=self.fence.domain_identity_digest,
                )
                manager = CoordinatorRecoveryManager(
                    coordinator_id="coordinator-a",
                    configuration_digest=self.configuration_digest,
                    fence=self.fence,
                    registry=registry,
                    clock_ns=lambda: 50_000_000,
                )
                try:
                    with self.assertRaisesRegex(
                        CoordinatorRecoveryFailed,
                        "returned deferred work",
                    ):
                        manager.recover(
                            trigger_reason="startup",
                            integrity_checks=(("lazy.check", callback),),
                            reconciliations=(),
                        )
                    records = registry.records()
                    self.assertEqual(
                        [item.phase for item in records],
                        ["started", "failed"],
                    )
                    self.assertEqual(records[-1].failed_step, "lazy.check")
                    self.assertFalse(manager.gate())
                finally:
                    manager.gate.close()
                    registry.close()
        self.assertEqual(calls, [])

    def test_retained_start_rejects_reduced_or_reordered_plan_before_callbacks(
        self,
    ) -> None:
        epoch = self.fence.epoch
        checks = ("broker.integrity", "ledger.integrity")
        repairs = ("completion.import", "adaptive.repair")
        started = CoordinatorRecoveryRecord(
            coordinator_id="coordinator-a",
            fence_domain_identity_digest=self.fence.domain_identity_digest,
            coordinator_epoch=epoch.epoch,
            coordinator_instance_id=self.manager._instance_id(epoch),
            configuration_digest=self.configuration_digest,
            recovery_id=sha256_digest(b"plan-bound interrupted recovery"),
            recovery_plan_digest=plan_digest(checks, repairs),
            planned_integrity_checks=checks,
            planned_reconciliations=repairs,
            sequence=0,
            previous_record_digest=None,
            phase="started",
            trigger_reason="startup",
            started_at_unix_ms=5,
            completed_at_unix_ms=None,
            integrity_checks=(),
            reconciliations=(),
            failed_step=None,
        ).with_digest()
        self.registry.append(started)
        calls: list[str] = []

        incompatible_plans = (
            (
                (("broker.integrity", lambda: calls.append("reduced")),),
                (),
            ),
            (
                tuple(
                    (name, lambda name=name: calls.append(name))
                    for name in reversed(checks)
                ),
                tuple(
                    (name, lambda name=name: calls.append(name))
                    for name in repairs
                ),
            ),
        )
        for supplied_checks, supplied_repairs in incompatible_plans:
            with self.subTest(
                checks=tuple(name for name, _callback in supplied_checks)
            ):
                with self.assertRaisesRegex(
                    CoordinatorRecoveryConflict,
                    "retained recovery plan differs",
                ):
                    self.manager.recover(
                        trigger_reason="coordinator_restart",
                        integrity_checks=supplied_checks,
                        reconciliations=supplied_repairs,
                    )
        self.assertEqual(calls, [])
        self.assertEqual(self.registry.records(), (started,))
        self.assertFalse(self.manager.gate())

    def test_failed_same_term_retry_requires_the_exact_plan(self) -> None:
        calls: list[str] = []

        def first_check() -> None:
            calls.append("first-check")

        def failing_repair() -> bool:
            calls.append("failed-repair")
            return False

        with self.assertRaises(CoordinatorRecoveryFailed):
            self.manager.recover(
                trigger_reason="startup",
                integrity_checks=(("ledger.integrity", first_check),),
                reconciliations=(("adaptive.repair", failing_repair),),
            )
        retained = self.registry.records()
        self.assertEqual([item.phase for item in retained], ["started", "failed"])

        with self.assertRaisesRegex(
            CoordinatorRecoveryConflict,
            "retry changed its callback plan",
        ):
            self.manager.recover(
                trigger_reason="retry",
                integrity_checks=(),
                reconciliations=(),
            )
        self.assertEqual(self.registry.records(), retained)
        self.assertEqual(calls, ["first-check", "failed-repair"])
        self.assertFalse(self.manager.gate())

        recovered = self.manager.recover(
            trigger_reason="retry",
            integrity_checks=(
                ("ledger.integrity", lambda: calls.append("retry-check")),
            ),
            reconciliations=(
                ("adaptive.repair", lambda: calls.append("retry-repair")),
            ),
        )
        self.assertTrue(recovered.claim_admission_open)
        self.assertEqual(
            [item.phase for item in self.registry.records()],
            ["started", "failed", "started", "ready"],
        )
        self.assertEqual(
            calls,
            ["first-check", "failed-repair", "retry-check", "retry-repair"],
        )

    def test_started_attempt_is_replayed_after_process_seam(self) -> None:
        epoch = self.fence.epoch
        instance_id = self.manager._instance_id(epoch)
        recovery_id = sha256_digest(b"interrupted recovery")
        started = CoordinatorRecoveryRecord(
            coordinator_id="coordinator-a",
            fence_domain_identity_digest=self.fence.domain_identity_digest,
            coordinator_epoch=epoch.epoch,
            coordinator_instance_id=instance_id,
            configuration_digest=self.configuration_digest,
            recovery_id=recovery_id,
            recovery_plan_digest=plan_digest(
                ("ledger.integrity",),
                ("adaptive.repair",),
            ),
            planned_integrity_checks=("ledger.integrity",),
            planned_reconciliations=("adaptive.repair",),
            sequence=0,
            previous_record_digest=None,
            phase="started",
            trigger_reason="startup",
            started_at_unix_ms=5,
            completed_at_unix_ms=None,
            integrity_checks=(),
            reconciliations=(),
            failed_step=None,
        ).with_digest()
        self.registry.append(started)
        calls: list[str] = []
        snapshot = self.manager.recover(
            trigger_reason="coordinator_restart",
            integrity_checks=(("ledger.integrity", lambda: calls.append("check")),),
            reconciliations=(("adaptive.repair", lambda: calls.append("repair")),),
        )
        self.assertEqual(calls, ["check", "repair"])
        self.assertEqual(snapshot.state, "ready")
        records = self.registry.records()
        self.assertEqual(len(records), 2)
        self.assertEqual(records[-1].recovery_id, recovery_id)
        self.assertEqual(records[-1].trigger_reason, "startup")

    def test_new_term_supersedes_an_unresolved_prior_start(self) -> None:
        epoch = self.fence.epoch
        started = CoordinatorRecoveryRecord(
            coordinator_id="coordinator-a",
            fence_domain_identity_digest=self.fence.domain_identity_digest,
            coordinator_epoch=epoch.epoch,
            coordinator_instance_id=self.manager._instance_id(epoch),
            configuration_digest=self.configuration_digest,
            recovery_id=sha256_digest(b"crashed recovery"),
            recovery_plan_digest=plan_digest(),
            planned_integrity_checks=(),
            planned_reconciliations=(),
            sequence=0,
            previous_record_digest=None,
            phase="started",
            trigger_reason="startup",
            started_at_unix_ms=5,
            completed_at_unix_ms=None,
            integrity_checks=(),
            reconciliations=(),
            failed_step=None,
        ).with_digest()
        self.registry.append(started)
        self.fence.close()

        successor_fence = CoordinatorFence.acquire(
            self.root / "fence",
            clock_ns=lambda: 2_000_000,
            token_source=lambda: b"s" * 32,
        )
        self.addCleanup(successor_fence.close)
        ticks = iter(range(20_000_000, 30_000_000, 1_000_000))
        successor = CoordinatorRecoveryManager(
            coordinator_id="coordinator-a",
            configuration_digest=self.configuration_digest,
            fence=successor_fence,
            registry=self.registry,
            clock_ns=lambda: next(ticks),
        )
        snapshot = successor.recover(
            trigger_reason="coordinator_restart",
            integrity_checks=(),
            reconciliations=(),
        )

        records = self.registry.records()
        self.assertEqual(
            [(item.coordinator_epoch, item.phase) for item in records],
            [(1, "started"), (2, "started"), (2, "ready")],
        )
        self.assertTrue(snapshot.claim_admission_open)

    def test_snapshot_failure_closes_gate_after_durable_ready(self) -> None:
        ticks = iter((10_000_000, 11_000_000, -1))
        manager = CoordinatorRecoveryManager(
            coordinator_id="coordinator-a",
            configuration_digest=self.configuration_digest,
            fence=self.fence,
            registry=self.registry,
            clock_ns=lambda: next(ticks),
        )
        with self.assertRaises(CoordinatorRecoveryError):
            manager.recover(
                trigger_reason="startup",
                integrity_checks=(),
                reconciliations=(),
            )
        self.assertEqual(self.registry.records()[-1].phase, "ready")
        self.assertFalse(manager.gate())

    def test_later_snapshot_integrity_failure_closes_open_gate(self) -> None:
        self.manager.recover(
            trigger_reason="startup",
            integrity_checks=(),
            reconciliations=(),
        )
        self.assertTrue(self.manager.gate())
        self.registry.close()

        with self.assertRaisesRegex(CoordinatorRecoveryError, "closed"):
            self.manager.snapshot()

        self.assertFalse(self.manager.gate())

    def test_registry_reopen_rejects_configuration_drift_and_tampering(self) -> None:
        self.manager.recover(
            trigger_reason="startup",
            integrity_checks=(),
            reconciliations=(),
        )
        self.registry.close()
        reopened = SQLiteCoordinatorRecoveryRegistry(
            self.root / "recovery.sqlite3",
            coordinator_id="coordinator-a",
            configuration_digest=self.configuration_digest,
            fence_domain_identity_digest=self.fence.domain_identity_digest,
        )
        reopened.check_integrity()
        reopened.close()
        with self.assertRaises(CoordinatorRecoveryConflict):
            SQLiteCoordinatorRecoveryRegistry(
                self.root / "recovery.sqlite3",
                coordinator_id="coordinator-a",
                configuration_digest=sha256_digest(b"changed"),
                fence_domain_identity_digest=self.fence.domain_identity_digest,
            )

        connection = sqlite3.connect(self.root / "recovery.sqlite3")
        try:
            row = connection.execute(
                "SELECT record_payload FROM coordinator_recovery_records "
                "WHERE sequence = 0"
            ).fetchone()
            assert row is not None
            hostile = bytearray(row[0])
            hostile[-2] = ord("0") if hostile[-2] != ord("0") else ord("1")
            connection.execute(
                "UPDATE coordinator_recovery_records SET record_payload = ? "
                "WHERE sequence = 0",
                (bytes(hostile),),
            )
            connection.commit()
        finally:
            connection.close()
        with self.assertRaises(Exception):
            SQLiteCoordinatorRecoveryRegistry(
                self.root / "recovery.sqlite3",
                coordinator_id="coordinator-a",
                configuration_digest=self.configuration_digest,
                fence_domain_identity_digest=self.fence.domain_identity_digest,
            )

    def test_registry_anchor_rejects_record_and_metadata_erasure(self) -> None:
        for erasure in ("all_records", "tail_record", "metadata_and_records"):
            with self.subTest(erasure=erasure):
                path = self.root / f"recovery-{erasure}.sqlite3"
                registry = SQLiteCoordinatorRecoveryRegistry(
                    path,
                    coordinator_id="coordinator-a",
                    configuration_digest=self.configuration_digest,
                    fence_domain_identity_digest=self.fence.domain_identity_digest,
                )
                manager = CoordinatorRecoveryManager(
                    coordinator_id="coordinator-a",
                    configuration_digest=self.configuration_digest,
                    fence=self.fence,
                    registry=registry,
                    clock_ns=lambda: 50_000_000,
                )
                try:
                    manager.recover(
                        trigger_reason="startup",
                        integrity_checks=(),
                        reconciliations=(),
                    )
                    records = registry.records()
                    self.assertEqual(len(records), 2)
                    connection = sqlite3.connect(path)
                    try:
                        anchor = connection.execute(
                            "SELECT record_count, head_record_digest "
                            "FROM coordinator_recovery_metadata WHERE singleton = 1"
                        ).fetchone()
                    finally:
                        connection.close()
                    self.assertEqual(anchor, (2, records[-1].record_digest))

                    # Exact append replay is idempotent and cannot move the
                    # retained count/head anchor.
                    self.assertEqual(registry.append(records[-1]), records[-1])

                    connection = sqlite3.connect(path)
                    try:
                        if erasure == "all_records":
                            connection.execute(
                                "DELETE FROM coordinator_recovery_records"
                            )
                        elif erasure == "tail_record":
                            connection.execute(
                                "DELETE FROM coordinator_recovery_records "
                                "WHERE sequence = ("
                                "SELECT MAX(sequence) "
                                "FROM coordinator_recovery_records)"
                            )
                        else:
                            connection.execute(
                                "DELETE FROM coordinator_recovery_records"
                            )
                            connection.execute(
                                "DELETE FROM coordinator_recovery_metadata"
                            )
                        connection.commit()
                    finally:
                        connection.close()

                    with self.assertRaises(CoordinatorRecoveryError):
                        registry.records()
                    with self.assertRaises(CoordinatorRecoveryError):
                        registry.append(records[-1])
                finally:
                    manager.gate.close()
                    registry.close()

                with self.assertRaises(CoordinatorRecoveryError):
                    SQLiteCoordinatorRecoveryRegistry(
                        path,
                        coordinator_id="coordinator-a",
                        configuration_digest=self.configuration_digest,
                        fence_domain_identity_digest=(
                            self.fence.domain_identity_digest
                        ),
                    )

    def test_registry_rejects_unexpected_schema_objects(self) -> None:
        self.registry.close()
        connection = sqlite3.connect(self.root / "recovery.sqlite3")
        try:
            connection.execute(
                "CREATE TRIGGER delete_recovery_tail "
                "AFTER INSERT ON coordinator_recovery_records BEGIN "
                "DELETE FROM coordinator_recovery_records "
                "WHERE sequence = NEW.sequence; END"
            )
            connection.commit()
        finally:
            connection.close()
        with self.assertRaisesRegex(CoordinatorRecoveryError, "schema differs"):
            SQLiteCoordinatorRecoveryRegistry(
                self.root / "recovery.sqlite3",
                coordinator_id="coordinator-a",
                configuration_digest=self.configuration_digest,
                fence_domain_identity_digest=self.fence.domain_identity_digest,
            )

    def test_closed_or_superseded_fence_closes_admission(self) -> None:
        self.manager.recover(
            trigger_reason="startup",
            integrity_checks=(),
            reconciliations=(),
        )
        self.assertTrue(self.manager.gate())
        self.fence.close()
        self.assertFalse(self.manager.gate())

    def test_malformed_recovery_attempt_closes_prior_admission(self) -> None:
        self.manager.recover(
            trigger_reason="startup",
            integrity_checks=(),
            reconciliations=(),
        )
        self.assertTrue(self.manager.gate())
        before = self.registry.records()

        with self.assertRaises(CoordinatorRecoveryError):
            self.manager.recover(
                trigger_reason="retry",
                integrity_checks=(("invalid",),),  # type: ignore[arg-type]
                reconciliations=(),
            )

        self.assertFalse(self.manager.gate())
        self.assertEqual(self.registry.records(), before)

    def test_concurrent_close_cannot_be_crossed_by_stale_gate_check(self) -> None:
        blocking_fence = _BlockingRecoveryFence(self.fence)
        gate = CoordinatorRecoveryGate(blocking_fence)
        epoch = blocking_fence.epoch
        gate.open(
            coordinator_epoch=epoch.epoch,
            coordinator_instance_id=self.manager._instance_id(epoch),
        )
        blocking_fence.block = True
        outcomes: list[bool] = []
        checking = threading.Thread(target=lambda: outcomes.append(gate()))
        checking.start()
        self.assertTrue(blocking_fence.entered.wait(timeout=10))

        # The check has captured the open generation but has not yet sampled
        # the fence. Closing must invalidate that generation before it can
        # report admission open.
        gate.close()
        blocking_fence.release.set()
        checking.join(timeout=10)

        self.assertFalse(checking.is_alive())
        self.assertEqual(outcomes, [False])
        self.assertIsNone(gate.instance_id)

    def test_wrong_fence_domain_cannot_regress_a_retained_epoch(self) -> None:
        self.manager.recover(
            trigger_reason="startup",
            integrity_checks=(),
            reconciliations=(),
        )
        self.fence.close()

        second_fence = CoordinatorFence.acquire(
            self.root / "fence",
            clock_ns=lambda: 2_000_000,
            token_source=lambda: b"s" * 32,
        )
        self.addCleanup(second_fence.close)
        second_ticks = iter(range(20_000_000, 30_000_000, 1_000_000))
        second_manager = CoordinatorRecoveryManager(
            coordinator_id="coordinator-a",
            configuration_digest=self.configuration_digest,
            fence=second_fence,
            registry=self.registry,
            clock_ns=lambda: next(second_ticks),
        )
        second_manager.recover(
            trigger_reason="coordinator_restart",
            integrity_checks=(),
            reconciliations=(),
        )
        self.assertEqual(self.registry.records()[-1].coordinator_epoch, 2)
        second_fence.close()

        wrong_fence = CoordinatorFence.acquire(
            self.root / "wrong-fence-domain",
            clock_ns=lambda: 3_000_000,
            token_source=lambda: b"w" * 32,
        )
        self.addCleanup(wrong_fence.close)
        before = self.registry.records()
        with self.assertRaises(CoordinatorRecoveryConflict):
            CoordinatorRecoveryManager(
                coordinator_id="coordinator-a",
                configuration_digest=self.configuration_digest,
                fence=wrong_fence,
                registry=self.registry,
                clock_ns=lambda: 30_000_000,
            )
        self.assertEqual(self.registry.records(), before)

    def test_higher_epoch_from_an_unrelated_fence_domain_is_rejected(self) -> None:
        self.manager.recover(
            trigger_reason="startup",
            integrity_checks=(),
            reconciliations=(),
        )
        wrong_path = self.root / "independent-fence"
        for index in range(3):
            wrong_fence = CoordinatorFence.acquire(
                wrong_path,
                clock_ns=lambda: 4_000_000,
                token_source=lambda index=index: bytes([index + 1]) * 32,
            )
            wrong_fence.close()
        wrong_fence = CoordinatorFence.acquire(
            wrong_path,
            clock_ns=lambda: 5_000_000,
            token_source=lambda: b"z" * 32,
        )
        self.addCleanup(wrong_fence.close)
        self.assertGreater(wrong_fence.epoch.epoch, self.fence.epoch.epoch)
        self.assertNotEqual(
            wrong_fence.domain_identity_digest,
            self.fence.domain_identity_digest,
        )
        before = self.registry.records()
        with self.assertRaises(CoordinatorRecoveryConflict):
            CoordinatorRecoveryManager(
                coordinator_id="coordinator-a",
                configuration_digest=self.configuration_digest,
                fence=wrong_fence,
                registry=self.registry,
            )
        self.assertEqual(self.registry.records(), before)


if __name__ == "__main__":
    unittest.main()
