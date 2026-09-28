"""Model-free checks of direct/adaptive benchmark allocation semantics."""

from pathlib import Path
import unittest

from proofgraph_research.experiment_adapters import allocation, producer_argv
from proofgraph_research.experiment_spec import ExperimentError


class ExperimentBaselineAllocationTests(unittest.TestCase):
    def arm(self, *, adapter="adaptive", workers=2, options=()):
        return {
            "adapter": adapter,
            "workers": workers,
            "node_limit": 16 if adapter == "adaptive" else 1,
            "command": {"argv": ["/usr/bin/python3", "-m", "proofgraph_research.adaptive_local"]},
            "options": list(options),
        }

    def argv(self, arm, duration, **request_fields):
        return producer_argv(arm, {"problem": "problem.md"}, Path("request.json"), {
            "inputs": "/inputs", "artifacts": "/artifacts", "network": "open",
            "output_bytes": 4 * 1024 * 1024,
            "allocation": {"instance_wall_time_ms": duration},
            **request_fields,
        })

    def test_native_deadline_is_absolute_with_export_time_inside_allocation(self):
        for adapter in ("adaptive", "adaptive-stream", "adaptive-single", "adaptive-independent"):
            with self.subTest(adapter=adapter):
                argv = self.argv(self.arm(adapter=adapter), 60_000,
                                 deadline_unix_ms=1_900_000_060_000,
                                 native_export_headroom_ms=5_000)
                self.assertEqual(argv.count("--deadline-unix-ms"), 1)
                self.assertEqual(argv[argv.index("--deadline-unix-ms") + 1], "1900000055000")
                self.assertEqual(argv[argv.index("--run-wall-time-ms") + 1], "60000")
        # Direct adapter callers and old requests keep their previous interface.
        self.assertNotIn("--deadline-unix-ms", self.argv(self.arm(), 60_000))

    def test_deadline_is_runner_owned_and_invalid_headroom_is_rejected(self):
        with self.assertRaises(ExperimentError):
            self.argv(self.arm(options=("--deadline-unix-ms", "1900000000000")), 1000)
        for headroom in (-1, 1000, True, "10"):
            with self.subTest(headroom=headroom), self.assertRaises(ExperimentError):
                self.argv(self.arm(), 1000, deadline_unix_ms=1_900_000_000_000,
                          native_export_headroom_ms=headroom)

    def test_node_cap_is_distinct_from_enclosing_trial_and_emitted_once(self):
        arm = self.arm(options=("--node-wall-time-ms", "900000", "--node-tool-calls", "512"))
        argv = self.argv(arm, 3_600_000)
        self.assertEqual(argv.count("--node-wall-time-ms"), 1)
        self.assertEqual(argv[argv.index("--node-wall-time-ms") + 1], "900000")
        self.assertEqual(argv[argv.index("--run-wall-time-ms") + 1], "3600000")
        self.assertEqual(argv[argv.index("--node-tool-calls") + 1], "512")
        self.assertEqual(argv[argv.index("--research-network") + 1], "open")

    def test_node_cap_cannot_extend_trial_or_native_ninety_minute_bound(self):
        arm = self.arm(options=("--node-wall-time-ms", "10800000"))
        for duration, expected in ((1_800_000, "1800000"), (10_800_000, "5400000")):
            with self.subTest(duration=duration):
                argv = self.argv(arm, duration)
                self.assertEqual(argv[argv.index("--node-wall-time-ms") + 1], expected)

    def test_four_arm_allocation_retains_equal_reserved_worker_time(self):
        budget = {"wall_time_ms": 3_600_000, "worker_time_ms": 3_600_000}
        for adapter, workers in (("adaptive-single", 1), ("adaptive-independent", 2),
                                 ("adaptive", 1), ("adaptive", 2)):
            with self.subTest(adapter=adapter, workers=workers):
                options = ("--node-wall-time-ms", "900000") if adapter == "adaptive" else ()
                arm = self.arm(adapter=adapter, workers=workers, options=options)
                plan = allocation(arm, budget)
                self.assertEqual(plan["reserved_worker_time_ms"], 3_600_000)
                argv = self.argv(arm, plan["instance_wall_time_ms"])
                node_cap = 900_000 if adapter == "adaptive" else plan["instance_wall_time_ms"]
                self.assertEqual(argv[argv.index("--node-wall-time-ms") + 1], str(node_cap))
                self.assertEqual(argv[argv.index("--max-depth") + 1],
                                 "16" if adapter == "adaptive" else "0")

    def test_invalid_or_duplicate_node_cap_is_rejected(self):
        for options in (("--node-wall-time-ms", "0"), ("--node-wall-time-ms", "-1"),
                        ("--node-wall-time-ms", "1.5"), ("--node-wall-time-ms", " 10"),
                        ("--node-wall-time-ms", "100", "--node-wall-time-ms", "200"),
                        ("--run-wall-time-ms", "100000")):
            with self.subTest(options=options), self.assertRaises(ExperimentError):
                self.argv(self.arm(options=options), 1000)

    def test_systemd_slice_adapter_option_is_validated_and_forwarded(self):
        arm = self.arm(options=("--systemd-slice", "proofgraph-benchmark-adaptive.slice"))
        argv = self.argv(arm, 1000)
        self.assertEqual(argv.count("--systemd-slice"), 1)
        self.assertEqual(argv[argv.index("--systemd-slice") + 1],
                         "proofgraph-benchmark-adaptive.slice")
        for options in (("--systemd-slice", "../other.slice"),
                        ("--systemd-slice", "x.service"),
                        ("--systemd-slice", "a.slice", "--systemd-slice", "b.slice")):
            with self.subTest(options=options), self.assertRaises(ExperimentError):
                self.argv(self.arm(options=options), 1000)


if __name__ == "__main__":
    unittest.main()
