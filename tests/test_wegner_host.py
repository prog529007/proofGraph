from __future__ import annotations

import importlib.util
from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "benchmarks/wegner_delta4_2026_10_04"


def load(name):
    spec = importlib.util.spec_from_file_location("test_wegner_" + name, PACKAGE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


host = load("host")
probe = load("tool_probe")


def topology(nodes=1):
    return [{"cpu": cpu, "core": cpu % 16, "socket": 0,
             "node": (cpu % 16) * nodes // 16, "online": "yes"}
            for cpu in range(32)]


class WegnerHostTests(unittest.TestCase):
    def test_safe_path_accepts_native_scoped_npm_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            native = root / "@openai" / "codex" / "bin" / "codex"
            native.parent.mkdir(parents=True)
            native.touch()
            self.assertEqual(host.safe_path(native), native)
            compiler = root / "x86_64-linux-gnu-g++-15"
            compiler.touch()
            self.assertEqual(host.safe_path(compiler), compiler)
            for name in ("space here", "percent%", "dollar$", "semi;", "line\nbreak"):
                unsafe = root / name
                unsafe.touch()
                with self.assertRaises(ValueError):
                    host.safe_path(unsafe)

    def launch_fixture(self, directory):
        parts = host.partition_topology(topology())
        launch = {"service": "proofgraph-wegner-test.service", "slices": {
            "control": "proofgraph-wegner-test-control.slice", "adaptive": "proofgraph-wegner-test-adaptive.slice"}}
        manifest = {"partitions": parts}
        manifest_bytes = json.dumps(manifest).encode()
        (directory / "launch.json").write_text(json.dumps(launch))
        (directory / "host-manifest.json").write_bytes(manifest_bytes)
        (directory / "resource-enforcement.json").write_text(json.dumps({
            "status": "passed", "host_manifest_digest": host.sha256_digest(manifest_bytes)}))
        digest = "sha256:" + "0" * 64
        (directory / "model-canary.json").write_text(json.dumps({
            "profile": "proofgraph.wegner.model-canary/1", "status": "passed",
            "launch_directory": str(directory), "experiment_digest": digest,
            "all_five_slots_used": True, "five_lease_overlap_ms": 1}))
        frozen = {"digest": digest, "spec": {"tasks": [{"checker": {}}], "arms": [
            {"workers": 1, "options": ["--codex-auth-pool", "/private/control"], "command": {}},
            {"workers": 4, "options": ["--codex-auth-pool", "/private/adaptive"], "command": {}}]}}
        def command(*argv, **kwargs):
            if "show" in argv:
                arm = "control" if "-control.slice" in argv[2] else "adaptive"
                mask = host.cpu_mask(parts[arm])
                return f"EffectiveCPUs={mask}\nAllowedCPUs={mask}\nMemoryMax={48 * host.GIB}\nMemorySwapMax=0"
            if argv[0] == "/usr/bin/busctl":
                return "t 100000000000"
            return "active"
        return launch, frozen, command

    def test_explicit_start_revalidates_gates_and_holds_all_idle_slots(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary).resolve()
            launch, frozen, command = self.launch_fixture(directory)
            held, seen = [], []
            @contextmanager
            def lease(pool, *, deadline):
                held.append(pool)
                seen.append(pool)
                try:
                    yield pool
                finally:
                    held.remove(pool)
            def observed_command(*argv, **kwargs):
                if "start" in argv:
                    self.assertEqual(len(held), 5)
                return command(*argv, **kwargs)
            with patch("proofgraph_research.experiment_spec.load", return_value=frozen), \
                    patch("proofgraph_research.experiment_spec.verify_command"), \
                    patch.object(host.os, "geteuid", return_value=0), \
                    patch.object(host, "memory_inventory", return_value={"MemAvailable_bytes": 120 * host.GIB}), \
                    patch.object(host.time, "monotonic", return_value=0), \
                    patch.object(host, "validate_auth_pools"), \
                    patch.object(host, "lease_codex_auth", side_effect=lease), \
                    patch.object(host, "command", side_effect=observed_command) as calls:
                self.assertTrue(host.start_benchmark(directory)["research_started"])
            self.assertEqual(len(seen), 5)
            self.assertEqual(held, [])
            self.assertIn(unittest.mock.call("/usr/bin/systemctl", "start", launch["service"]), calls.call_args_list)

    def test_start_refuses_wrong_canary_changed_slices_or_early_stop(self):
        for fault in ("canary", "slice", "stop"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as temporary:
                directory = Path(temporary).resolve()
                _, frozen, command = self.launch_fixture(directory)
                if fault == "canary":
                    path = directory / "model-canary.json"
                    value = json.loads(path.read_text())
                    value["all_five_slots_used"] = False
                    path.write_text(json.dumps(value))
                def observed_command(*argv, **kwargs):
                    if fault == "slice" and "show" in argv:
                        return command(*argv, **kwargs).replace("MemorySwapMax=0", "MemorySwapMax=1")
                    if fault == "stop" and argv[0] == "/usr/bin/busctl":
                        return "t 1000000"
                    return command(*argv, **kwargs)
                with patch("proofgraph_research.experiment_spec.load", return_value=frozen), \
                        patch("proofgraph_research.experiment_spec.verify_command"), \
                        patch.object(host.os, "geteuid", return_value=0), \
                        patch.object(host, "memory_inventory", return_value={"MemAvailable_bytes": 120 * host.GIB}), \
                        patch.object(host.time, "monotonic", return_value=0), \
                        patch.object(host, "command", side_effect=observed_command) as calls:
                    with self.assertRaises(ValueError):
                        host.start_benchmark(directory)
                self.assertFalse(any("start" in call.args for call in calls.call_args_list))

    def test_whole_core_equal_partitions_cover_host(self):
        for nodes in (1, 2, 4):
            with self.subTest(nodes=nodes):
                result = host.partition_topology(topology(nodes))
                arms = [set(result[name]) for name in ("control", "adaptive", "coordinator")]
                self.assertEqual(list(map(len, arms)), [14, 14, 4])
                self.assertEqual(set.union(*arms), set(range(32)))
                self.assertFalse(arms[0] & arms[1] or arms[0] & arms[2] or arms[1] & arms[2])
                for row in result["physical_cores"]:
                    self.assertEqual(sum(set(row["cpus"]) <= arm for arm in arms), 1)

    def test_numa_not_segregated_and_reserved_siblings_stay_together(self):
        result = host.partition_topology(topology(2))
        for arm in ("control", "adaptive"):
            node_counts = [sum((cpu % 16) // 8 == node for cpu in result[arm]) for node in (0, 1)]
            self.assertEqual(sorted(node_counts), [6, 8])
        self.assertEqual(result["coordinator"], [7, 15, 23, 31])

    def test_topology_rejects_wrong_compute_and_duplicate_cpu(self):
        for rows in (topology()[:-1], topology() + [topology()[0]], topology()[::2]):
            with self.assertRaises(ValueError):
                host.partition_topology(rows)

    def test_cpu_masks_roundtrip_with_systemd_spaces(self):
        for cpus in ([0], [0, 1, 2, 4, 7, 8], range(32)):
            rendered = host.cpu_mask(cpus)
            self.assertEqual(host.parse_cpu_set(rendered), set(cpus))
            self.assertEqual(host.parse_cpu_set(rendered.replace(",", " ")), set(cpus))
        for malformed in ("a", "3-1", "1-99999", "0,2x"):
            with self.assertRaises(ValueError):
                host.parse_cpu_set(malformed)

    def test_units_are_unique_bounded_and_not_restarted(self):
        parts = host.partition_topology(topology())
        units, slices, service = host.unit_files(run_name="wegner-24h-20261005", repository=Path("/srv/source"),
                                               experiment=Path("/srv/runs/pair"), runtime={"python": Path("/usr/bin/python3.14")},
                                               partitions=parts)
        self.assertEqual(set(units), {service, *slices.values()})
        self.assertIn("RuntimeMaxSec=25h", units[service])
        self.assertIn("Restart=no", units[service])
        self.assertIn("ExecStopPost=/usr/bin/systemctl stop", units[service])
        for name in slices.values():
            self.assertIn("MemoryMax=51539607552", units[name])
            self.assertIn("MemorySwapMax=0", units[name])
        self.assertNotIn("auth.json", "\n".join(units.values()))

    def test_unit_name_rejects_escape_or_other_campaign(self):
        for name in ("stahl-test", "wegner-a/b", "wegner-x\nRestart=always", "wegner-" + "x" * 100):
            with self.assertRaises(ValueError):
                host.unit_files(run_name=name, repository=ROOT, experiment=ROOT, runtime={}, partitions={})

    def test_auth_pools_must_be_five_distinct_private_grants(self):
        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary).resolve()
            pools = [parent / name for name in ("control", "adaptive")]
            for pool, count in zip(pools, (1, 4)):
                pool.mkdir(mode=0o700)
                for number in range(count):
                    slot = pool / f"slot-{number:02d}"
                    slot.mkdir(mode=0o700)
                    auth = slot / "auth.json"
                    auth.write_text(json.dumps({"tokens": {"access_token": "test-only", "refresh_token": pool.name + str(number)}}))
                    auth.chmod(0o600)
            accepted, home = host.validate_auth_pools(*pools)
            self.assertEqual(accepted, pools)
            self.assertEqual(home, pools[0] / "slot-00")
            other = pools[1] / "slot-00/auth.json"
            other.write_bytes((pools[0] / "slot-00/auth.json").read_bytes())
            with self.assertRaises(ValueError):
                host.validate_auth_pools(*pools)

    def test_tool_probe_composition_no_auth_or_model_invocation(self):
        compile(probe.PROBE, "math-probe.py", "exec")
        success = subprocess.CompletedProcess([], 0, b'{"status":"passed","model_calls":0,"proc_denied":true}\n', b"")
        with patch.object(probe.subprocess, "run", return_value=success) as run:
            receipt = probe.probe(codex=Path(sys.executable), python=Path(sys.executable), bubblewrap=Path(sys.executable))
        argv = run.call_args.args[0]
        self.assertIn("sandbox", argv)
        self.assertNotIn("exec", argv)
        self.assertIn("--share-net", argv)
        self.assertNotIn("auth.json", " ".join(argv))
        self.assertNotIn("OPENAI_API_KEY", run.call_args.kwargs["env"])
        self.assertTrue(receipt["proc_denied"])
        if Path("/etc/alternatives").is_dir():
            self.assertEqual(receipt["runtime_link_roots"], ["/etc/alternatives"])
            index = argv.index("/etc/alternatives")
            self.assertEqual(argv[index - 1:index + 2],
                             ["--ro-bind", "/etc/alternatives", "/etc/alternatives"])
            policy = next(value for value in argv if value.startswith("permissions.proofgraph_worker.filesystem="))
            self.assertIn('"/etc/alternatives"="read"', policy)
        self.assertNotIn("/etc", argv)

    def test_tool_probe_rejects_unqualified_receipt(self):
        incomplete = subprocess.CompletedProcess([], 0, b'{"status":"passed","model_calls":0}\n', b"")
        with patch.object(probe.subprocess, "run", return_value=incomplete):
            with self.assertRaises(ValueError):
                probe.probe(codex=Path(sys.executable), python=Path(sys.executable), bubblewrap=Path(sys.executable))


if __name__ == "__main__":
    unittest.main()
