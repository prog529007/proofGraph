"""Offline bootstrap safety tests: no package installation or cloud calls."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "benchmarks/wegner_delta4_2026_10_04/provision_host.sh"


class WegnerProvisionTests(unittest.TestCase):
    def test_shell_syntax(self):
        subprocess.run(["/bin/bash", "-n", str(SCRIPT)], check=True)

    def test_embedded_math_probe_python_syntax(self):
        content = SCRIPT.read_text(encoding="utf-8")
        python = content.split("<<'PYTHON'\n", 1)[1].split("\nPYTHON\n", 1)[0]
        compile(python, "wegner-provision-math-probe", "exec")

    def check_plan(self, plan):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "plan.txt"
            path.write_text(plan, encoding="utf-8")
            return subprocess.run(["/bin/bash", str(SCRIPT), "--check-removal-plan", str(path)],
                                  capture_output=True, text=True)

    def test_only_expected_metapackage_and_selector_removals_are_allowed(self):
        for plan in (
            "0 upgraded, 0 newly installed, 0 to remove\n",
            "Remv build-essential [12.12ubuntu1]\nRemv coreutils-from-uutils [1]\n",
            "Remv build-essential:amd64 [1]\nRemv coreutils-from-uutils:amd64 [1]\n",
        ):
            with self.subTest(plan=plan):
                self.assertEqual(self.check_plan(plan).returncode, 0)

    def test_compiler_libraries_and_unexpected_architectures_cannot_be_removed(self):
        for package in ("gcc", "g++", "make", "libc6-dev", "gnu-coreutils", "coreutils",
                        "python3.14", "openssh-server", "build-essential:i386", ""):
            with self.subTest(package=package):
                result = self.check_plan(f"Remv {package}\n")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Refusing unexpected", result.stderr)

    def run_selector(self, plan, *, simulation_exit=0):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            events = directory / "events.jsonl"
            fake = directory / "apt-get"
            fake.write_text(
                "#!/usr/bin/python3\n"
                "import json, os, sys\n"
                "with open(os.environ['PG_TEST_EVENTS'], 'a') as f:\n"
                " f.write(json.dumps([os.path.basename(sys.argv[0]), *sys.argv[1:]])+'\\n')\n"
                "if '-s' in sys.argv:\n"
                " print(os.environ['PG_TEST_PLAN'])\n"
                " raise SystemExit(int(os.environ['PG_TEST_SIMULATION_EXIT']))\n",
                encoding="utf-8")
            fake.chmod(0o755)
            mark = directory / "apt-mark"
            mark.symlink_to(fake)
            environment = {**os.environ, "PATH": f"{directory}:/usr/bin:/bin",
                           "PG_TEST_EVENTS": str(events), "PG_TEST_PLAN": plan,
                           "PG_TEST_SIMULATION_EXIT": str(simulation_exit)}
            command = ['source "$1"; wegner_select_gnu_coreutils', "selector-test", str(SCRIPT)]
            result = subprocess.run(["/bin/bash", "-c", *command], env=environment,
                                    capture_output=True, text=True)
            rows = [json.loads(line) for line in events.read_text().splitlines()]
            return result, rows

    def test_simulation_precedes_real_swap_and_compilers_are_manual(self):
        result, rows = self.run_selector("Remv build-essential [1]\nRemv coreutils-from-uutils [1]")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(rows), 4)
        self.assertEqual(rows[0], ["apt-mark", "manual", "gcc", "g++", "make", "libc6-dev", "gnu-coreutils"])
        self.assertEqual(rows[3], rows[0])
        self.assertEqual(rows[1][0:2], ["apt-get", "-s"])
        self.assertEqual(rows[2], ["apt-get", *rows[1][2:]])
        for row in rows:
            self.assertNotIn("autoremove", row)
        self.assertIn("--allow-remove-essential", rows[1])

    def test_unexpected_simulated_removal_blocks_actual_install(self):
        result, rows = self.run_selector("Remv coreutils-from-uutils [1]\nRemv gcc [1]")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[-1][0:2], ["apt-get", "-s"])

    def test_failed_simulation_blocks_actual_install(self):
        result, rows = self.run_selector("Remv coreutils-from-uutils [1]", simulation_exit=100)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(rows), 2)

    def test_distro_math_environment_and_honest_probe_boundary(self):
        content = SCRIPT.read_text(encoding="utf-8")
        for package in ("python3-numpy", "python3-scipy", "python3-cvxopt", "python3-igraph",
                        "python3-networkx", "python3-sympy", "python3-z3"):
            self.assertIn(package, content)
        self.assertNotIn("python3-cvxpy", content)
        self.assertNotIn("pip install", content)
        self.assertIn('"sandbox_qualified": False', content)
        self.assertIn('"upstream_author_program_reproduced": False', content)
        self.assertIn('"model_calls": 0', content)


if __name__ == "__main__":
    unittest.main()
