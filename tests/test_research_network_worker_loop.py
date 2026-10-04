from types import SimpleNamespace
import threading
import unittest
from unittest.mock import patch

from proofgraph_research.distributed_worker import DistributedWorkerRetryableError
from proofgraph_research.network_cli import _run_worker_loop, parser


class FakeWorker:
    def __init__(self, deadline_after):
        self.deadline_after = deadline_after
        self.executed = 0
        self.drained = 0
        self.retry_drain = False

    @property
    def deadline_expired(self):
        return self.executed >= self.deadline_after

    def run_once(self, *, admission_open=None):
        if admission_open is not None:
            assert admission_open() is False
            self.drained += 1
            if self.retry_drain and self.drained == 1:
                raise DistributedWorkerRetryableError("completion acknowledgement ambiguous")
            return SimpleNamespace(status="idle")
        self.executed += 1
        return SimpleNamespace(status="completed")


class NetworkWorkerLoopTests(unittest.TestCase):
    def test_default_worker_continues_past_100_actions_until_deadline_and_drains(self):
        args = parser().parse_args(["worker", "--bundle", "/bundle", "--state-root", "/state",
                                   "--live-options", "/options"])
        self.assertEqual(args.max_completed, 0)
        worker = FakeWorker(deadline_after=151)
        completions = []
        result = _run_worker_loop(worker, threading.Event(), args.max_completed, completions.append)
        self.assertEqual(result["completed"], 151)
        self.assertEqual(result["reason"], "campaign_deadline")
        self.assertEqual(completions, list(range(1, 152)))
        self.assertEqual(worker.drained, 1)

    def test_explicit_cap_is_preserved_and_completion_replay_retries_after_stop(self):
        worker = FakeWorker(deadline_after=151)
        worker.retry_drain = True
        stop = threading.Event()
        with patch.object(stop, "wait"):
            result = _run_worker_loop(worker, stop, 3, lambda completed: None)
        self.assertEqual((result["completed"], result["reason"]), (3, "completion_cap"))
        self.assertEqual(worker.executed, 3)
        self.assertEqual(worker.drained, 2)

    def test_operator_stop_does_not_admit_another_action(self):
        worker = FakeWorker(deadline_after=151)
        stop = threading.Event()
        result = _run_worker_loop(worker, stop, 0, lambda completed: stop.set())
        self.assertEqual((result["completed"], result["reason"]), (1, "operator_stop"))
        self.assertEqual(worker.drained, 1)

    def test_invalid_caps_fail_before_any_research(self):
        for cap in (-1, True, 100001):
            worker = FakeWorker(deadline_after=1)
            with self.assertRaises(ValueError):
                _run_worker_loop(worker, threading.Event(), cap, lambda completed: None)
            self.assertEqual(worker.executed, 0)


if __name__ == "__main__":
    unittest.main()
