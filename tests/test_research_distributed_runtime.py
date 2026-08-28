from __future__ import annotations

import os
import multiprocessing
from pathlib import Path
import sqlite3
import tempfile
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


if __name__ == "__main__":
    unittest.main()
