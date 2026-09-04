from __future__ import annotations

import os
import multiprocessing
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest import mock

from proofgraph_research.distributed_runtime import (
    COORDINATOR_STATE_FILENAME,
    CoordinatorAlreadyRunning,
    CoordinatorFence,
    CoordinatorFenceLost,
    DistributedRuntimeError,
)


def _try_acquire_fence(path: str, results) -> None:  # type: ignore[no-untyped-def]
    try:
        fence = CoordinatorFence.acquire(path)
    except BaseException as exc:
        results.put({"error": type(exc).__name__})
        return
    try:
        results.put({"epoch": fence.epoch.epoch})
    finally:
        fence.close()


class CoordinatorFenceTests(unittest.TestCase):
    def test_exclusive_lock_and_durable_epoch_advance(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = CoordinatorFence.acquire(
                root,
                clock_ns=lambda: 100,
                token_source=lambda: b"a" * 32,
            )
            self.assertEqual(first.epoch.epoch, 1)
            self.assertEqual(first.require_current(), first.epoch)
            with self.assertRaises(CoordinatorAlreadyRunning):
                CoordinatorFence.acquire(root)
            first.close()

            second = CoordinatorFence.acquire(
                root,
                clock_ns=lambda: 200,
                token_source=lambda: b"b" * 32,
            )
            self.assertEqual(second.epoch.epoch, 2)
            self.assertEqual(second.epoch.acquired_ns, 200)
            second.close()

    def test_closed_forked_and_superseded_handles_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fence = CoordinatorFence.acquire(root)
            with mock.patch(
                "proofgraph_research.distributed_runtime.os.getpid",
                return_value=os.getpid() + 1,
            ):
                with self.assertRaises(CoordinatorFenceLost):
                    fence.require_current()

            database = root / COORDINATOR_STATE_FILENAME
            connection = sqlite3.connect(database)
            connection.execute(
                "UPDATE coordinator_fence SET epoch = epoch + 1 WHERE singleton = 1"
            )
            connection.commit()
            connection.close()
            with self.assertRaises(CoordinatorFenceLost):
                fence.require_current()
            fence.close()
            with self.assertRaises(CoordinatorFenceLost):
                fence.require_current()

    def test_invalid_clock_and_token_do_not_leave_lock_held(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaises(DistributedRuntimeError):
                CoordinatorFence.acquire(root, clock_ns=lambda: -1)
            with self.assertRaises(DistributedRuntimeError):
                CoordinatorFence.acquire(root, token_source=lambda: b"short")
            fence = CoordinatorFence.acquire(root)
            fence.close()

    def test_lock_excludes_an_independent_spawned_process(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fence = CoordinatorFence.acquire(root)
            context = multiprocessing.get_context("spawn")
            results = context.Queue()
            blocked = context.Process(
                target=_try_acquire_fence,
                args=(str(root), results),
            )
            blocked.start()
            blocked.join(timeout=10)
            self.assertEqual(blocked.exitcode, 0)
            self.assertEqual(
                results.get(timeout=3),
                {"error": "CoordinatorAlreadyRunning"},
            )
            fence.close()

            successor = context.Process(
                target=_try_acquire_fence,
                args=(str(root), results),
            )
            successor.start()
            successor.join(timeout=10)
            self.assertEqual(successor.exitcode, 0)
            self.assertEqual(results.get(timeout=3), {"epoch": 2})

    def test_existing_lease_guard_is_not_starved_by_coordinator_guard(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fence = CoordinatorFence.acquire(Path(temporary))
            coordinator_entered = threading.Event()
            coordinator_release = threading.Event()

            def hold_coordinator_guard() -> None:
                with fence.guard():
                    coordinator_entered.set()
                    coordinator_release.wait(timeout=5)

            thread = threading.Thread(target=hold_coordinator_guard)
            thread.start()
            self.assertTrue(coordinator_entered.wait(timeout=2))

            started = time.monotonic()
            with fence.lease_guard() as epoch:
                self.assertEqual(epoch, fence.epoch)
            self.assertLess(time.monotonic() - started, 1.0)

            coordinator_release.set()
            thread.join(timeout=2)
            self.assertFalse(thread.is_alive())
            fence.close()

    def test_close_waits_for_an_active_existing_lease_guard(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fence = CoordinatorFence.acquire(Path(temporary))
            lease_entered = threading.Event()
            lease_release = threading.Event()
            close_finished = threading.Event()

            def hold_lease_guard() -> None:
                with fence.lease_guard():
                    lease_entered.set()
                    lease_release.wait(timeout=5)

            lease_thread = threading.Thread(target=hold_lease_guard)
            lease_thread.start()
            self.assertTrue(lease_entered.wait(timeout=2))
            close_thread = threading.Thread(
                target=lambda: (fence.close(), close_finished.set())
            )
            close_thread.start()
            self.assertFalse(close_finished.wait(timeout=0.1))

            lease_release.set()
            lease_thread.join(timeout=2)
            close_thread.join(timeout=2)
            self.assertFalse(lease_thread.is_alive())
            self.assertFalse(close_thread.is_alive())
            self.assertTrue(close_finished.is_set())
            with self.assertRaises(CoordinatorFenceLost):
                fence.require_current()


if __name__ == "__main__":
    unittest.main()
