from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "problems" / "graph_c5_calibration"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from proofgraph.executor import LocalExecutor  # noqa: E402
from tools.campaign_runtime_support import (  # noqa: E402
    make_execution_request,
    resolve_pinned_lean,
)
from tools.lock_graph_c5_package import (  # noqa: E402
    build_outputs,
    flattened_audit_bytes,
    flattened_verification_bytes,
)


THEOREM_NAME = "ProofGraphC5Calibration.not_target"
THEOREM_TYPE = "¬ProofGraphC5Calibration.Target"
EXPECTED_AUDIT_OUTPUT = (
    f"{THEOREM_NAME} : {THEOREM_TYPE}\n"
    f"'{THEOREM_NAME}' does not depend on any axioms\n"
).encode("utf-8")


class GraphC5TrustedLeanWorkflowTests(unittest.TestCase):
    def test_flattened_model_is_exact_self_contained_and_silent(self) -> None:
        verification = PACKAGE / "reproduction" / "Verification.lean"
        audit = PACKAGE / "reproduction" / "Audit.lean"
        source = verification.read_bytes()
        self.assertEqual(source, flattened_verification_bytes(ROOT))
        self.assertEqual(audit.read_bytes(), flattened_audit_bytes())
        self.assertIn(b"structure FiniteSimpleGraph where", source)
        self.assertIn("theorem not_target : ¬ Target :=".encode(), source)
        self.assertNotIn(b"import ProofGraphGraphs", source)
        self.assertIsNone(
            re.search(
                rb"(?m)^\s*(?:#(?:check|print|eval|reduce|synth)\b|run_cmd\b|"
                rb"set_option\s+trace\.)",
                source,
            )
        )
        self.assertEqual(
            audit.read_bytes(),
            b"import Verification\n\n"
            b"#check ProofGraphC5Calibration.not_target\n"
            b"#print axioms ProofGraphC5Calibration.not_target\n",
        )

    def test_generated_lock_uses_build_audit_bind_three_stage_chain(self) -> None:
        outputs = build_outputs(ROOT)
        lock_path = (
            Path("problems")
            / "graph_c5_calibration"
            / "validator_implementations.lock.json"
        )
        lock = json.loads(outputs[lock_path])
        commands = {item["digest"]: item for item in lock["command_specs"]}
        workflows = [
            [commands[digest] for digest in item["command_spec_digests"]]
            for item in lock["workflow_specs"]
        ]
        lean = next(items for items in workflows if items[0]["stage"] == "lean_build")
        self.assertEqual(
            [item["stage"] for item in lean],
            ["lean_build", "lean_audit", "artifact_binding"],
        )

        build, audit, binder = lean
        self.assertEqual(
            build["argv_template"],
            [
                "lean",
                "-j",
                "1",
                "-o",
                "../output/Verification.olean",
                "{locked_spec}",
            ],
        )
        self.assertEqual(build["result_channel"], "output")
        self.assertEqual(build["required_upstream_bindings"], {})
        self.assertEqual(
            audit["required_upstream_bindings"],
            {"compiled_spec": {"channel": "result", "stage": "lean_build"}},
        )
        self.assertEqual(audit["passive_input_roles"], ["compiled_spec"])
        self.assertEqual(audit["result_channel"], "stdout")
        self.assertEqual(
            binder["required_upstream_bindings"],
            {"build_output": {"channel": "result", "stage": "lean_audit"}},
        )

    def test_compile_is_silent_and_only_fixed_audit_reports(self) -> None:
        lean = resolve_pinned_lean(PACKAGE / "lean-toolchain")
        executor = LocalExecutor(executable_overrides={"lean": lean})
        with tempfile.TemporaryDirectory(prefix="proofgraph-c5-lean-workflow-") as raw:
            temporary = Path(raw)
            build = make_execution_request(
                temporary / "build",
                (
                    "lean",
                    "-j",
                    "1",
                    "-o",
                    "../output/Verification.olean",
                    "Verification.lean",
                ),
                environment={"LEAN_NUM_THREADS": "1"},
            )
            (build.working_directory / "Verification.lean").write_bytes(
                flattened_verification_bytes(ROOT)
            )
            compiled = executor.execute(build)
            self.assertEqual(compiled.exit_status, "succeeded")
            self.assertEqual(compiled.exit_code, 0)
            self.assertEqual(compiled.stdout, b"")
            self.assertEqual(compiled.stderr, b"")
            compiled_spec = build.output_directory / "Verification.olean"
            self.assertEqual(compiled.output_paths, (compiled_spec,))

            audit = make_execution_request(
                temporary / "audit",
                ("lean", "-j", "1", "Audit.lean"),
                environment={"LEAN_NUM_THREADS": "1", "LEAN_PATH": "."},
            )
            (audit.working_directory / "Verification.olean").write_bytes(
                compiled_spec.read_bytes()
            )
            (audit.working_directory / "Audit.lean").write_bytes(
                flattened_audit_bytes()
            )
            audited = executor.execute(audit)
        self.assertEqual(audited.exit_status, "succeeded")
        self.assertEqual(audited.exit_code, 0)
        self.assertEqual(audited.stdout, EXPECTED_AUDIT_OUTPUT)
        self.assertEqual(audited.stderr, b"")

    def test_fixed_audit_does_not_replay_source_stdout_spoof(self) -> None:
        lean = resolve_pinned_lean(PACKAGE / "lean-toolchain")
        fake = b"C5-SOURCE-STDOUT-SPOOF"
        with tempfile.TemporaryDirectory(prefix="proofgraph-c5-lean-spoof-") as raw:
            work = Path(raw)
            (work / "Verification.lean").write_bytes(
                flattened_verification_bytes(ROOT)
                + b'\n#eval IO.println "C5-SOURCE-STDOUT-SPOOF"\n'
            )
            (work / "Audit.lean").write_bytes(flattened_audit_bytes())
            compiled = subprocess.run(
                [
                    str(lean),
                    "-j",
                    "1",
                    "-o",
                    "Verification.olean",
                    "Verification.lean",
                ],
                cwd=work,
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            self.assertIn(fake, compiled.stdout)

            environment = dict(os.environ)
            environment["LEAN_PATH"] = "."
            audited = subprocess.run(
                [str(lean), "-j", "1", "Audit.lean"],
                cwd=work,
                env=environment,
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        self.assertEqual(audited.returncode, 0, audited.stderr)
        self.assertEqual(audited.stdout, EXPECTED_AUDIT_OUTPUT)
        self.assertNotIn(fake, audited.stdout)
        self.assertEqual(audited.stderr, b"")


if __name__ == "__main__":
    unittest.main()
