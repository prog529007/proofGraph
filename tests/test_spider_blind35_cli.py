from __future__ import annotations

import ast
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, sentinel

from proofgraph.canonical import canonical_json_bytes


ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "run_spider_blind35.py"
SPEC = importlib.util.spec_from_file_location("run_spider_blind35", TOOL)
if SPEC is None or SPEC.loader is None:
    raise AssertionError("blind-35 CLI could not be imported")
CLI = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CLI)


class _CapturedStdout:
    def __init__(self) -> None:
        self.buffer = io.BytesIO()

    def write(self, value: str) -> int:
        return self.buffer.write(value.encode("utf-8"))

    def flush(self) -> None:
        return None


def _invoke(argv: list[str]) -> tuple[int, bytes, str]:
    stdout = _CapturedStdout()
    stderr = io.StringIO()
    with (
        patch.object(CLI.sys, "stdout", stdout),
        patch.object(CLI.sys, "stderr", stderr),
    ):
        return_code = CLI.main(argv)
    return return_code, stdout.buffer.getvalue(), stderr.getvalue()


class SpiderBlind35CliTests(unittest.TestCase):
    def test_all_normal_outcomes_succeed_without_executing_target(self) -> None:
        for outcome in ("found", "node_limit", "exhausted"):
            with self.subTest(outcome=outcome), tempfile.TemporaryDirectory(
                prefix="proofgraph-blind35-cli-"
            ) as temporary:
                runtime = Path(temporary) / "fresh-runtime"
                report = {
                    "outcome": outcome,
                    "protocol_completed": True,
                    "worker_call_count": 1,
                }
                with (
                    patch.object(
                        CLI,
                        "run_blind35",
                        return_value=sentinel.blind35_run,
                    ) as run,
                    patch.object(
                        CLI,
                        "build_blind35_report",
                        return_value=report,
                    ) as build,
                    patch(
                        "proofgraph_spider_research.single_experiment."
                        "search_graceful_spider",
                        side_effect=AssertionError(
                            "the CLI unit test must not search the blind target"
                        ),
                    ) as search,
                ):
                    return_code, stdout, stderr = _invoke(
                        ["--runtime-root", str(runtime)]
                    )

                self.assertEqual(return_code, 0)
                self.assertEqual(stdout, canonical_json_bytes(report) + b"\n")
                self.assertEqual(stderr, "")
                run.assert_called_once_with(runtime)
                build.assert_called_once_with(sentinel.blind35_run, runtime)
                search.assert_not_called()

    def test_incomplete_or_abnormal_report_returns_two(self) -> None:
        cases = (
            (False, "found", 1),
            (True, "execution_error", 1),
            (True, "found", 0),
            (1, "found", 1),
        )
        for protocol_completed, outcome, worker_call_count in cases:
            with (
                self.subTest(
                    protocol_completed=protocol_completed,
                    outcome=outcome,
                    worker_call_count=worker_call_count,
                ),
                tempfile.TemporaryDirectory(
                    prefix="proofgraph-blind35-cli-incomplete-"
                ) as temporary,
            ):
                runtime = Path(temporary) / "fresh-runtime"
                report = {
                    "outcome": outcome,
                    "protocol_completed": protocol_completed,
                    "worker_call_count": worker_call_count,
                }
                with (
                    patch.object(
                        CLI,
                        "run_blind35",
                        return_value=sentinel.blind35_run,
                    ),
                    patch.object(
                        CLI,
                        "build_blind35_report",
                        return_value=report,
                    ),
                    patch(
                        "proofgraph_spider_research.single_experiment."
                        "search_graceful_spider",
                        side_effect=AssertionError(
                            "the CLI unit test must not search the blind target"
                        ),
                    ) as search,
                ):
                    return_code, stdout, stderr = _invoke(
                        ["--runtime-root", str(runtime)]
                    )

                self.assertEqual(return_code, 2)
                self.assertEqual(stdout, canonical_json_bytes(report) + b"\n")
                self.assertEqual(stderr, "")
                search.assert_not_called()

    def test_existing_or_symlink_runtime_is_rejected_before_runner(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-blind35-cli-existing-"
        ) as temporary:
            parent = Path(temporary)
            existing = parent / "existing-runtime"
            existing.mkdir()
            symlink = parent / "runtime-symlink"
            symlink.symlink_to(parent / "missing-target", target_is_directory=True)

            for runtime in (existing, symlink):
                with self.subTest(runtime=runtime.name):
                    with (
                        patch.object(CLI, "run_blind35") as run,
                        patch.object(CLI, "build_blind35_report") as build,
                    ):
                        return_code, stdout, stderr = _invoke(
                            ["--runtime-root", str(runtime)]
                        )

                    self.assertEqual(return_code, 2)
                    self.assertEqual(stdout, b"")
                    self.assertEqual(
                        stderr,
                        (
                            "error: --runtime-root must be a fresh, previously "
                            "nonexistent path outside the repository\n"
                        ),
                    )
                    run.assert_not_called()
                    build.assert_not_called()

    def test_runner_preflight_error_is_concise_and_nonexecuting(self) -> None:
        runtime = ROOT / "tests" / "__blind35_cli_nonexistent_runtime__"
        self.assertFalse(runtime.exists() or runtime.is_symlink())
        with (
            patch.object(
                CLI,
                "run_blind35",
                side_effect=CLI.Blind35ExperimentError(
                    "blind-35 runtime must be separate from the repository"
                ),
            ) as run,
            patch.object(CLI, "build_blind35_report") as build,
            patch(
                "proofgraph_spider_research.single_experiment."
                "search_graceful_spider",
                side_effect=AssertionError(
                    "runner preflight test must not search the blind target"
                ),
            ) as search,
        ):
            return_code, stdout, stderr = _invoke(
                ["--runtime-root", str(runtime)]
            )

        self.assertEqual(return_code, 2)
        self.assertEqual(stdout, b"")
        self.assertEqual(
            stderr,
            "error: blind-35 runtime must be separate from the repository\n",
        )
        run.assert_called_once_with(runtime)
        build.assert_not_called()
        search.assert_not_called()
        self.assertFalse(runtime.exists() or runtime.is_symlink())

    def test_runner_and_report_errors_leave_failed_runtime_intact(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-blind35-cli-error-"
        ) as temporary:
            parent = Path(temporary)
            for stage in ("runner", "report"):
                with self.subTest(stage=stage):
                    runtime = parent / f"{stage}-runtime"

                    def create_runtime(_runtime: Path) -> object:
                        self.assertEqual(_runtime, runtime)
                        runtime.mkdir()
                        if stage == "runner":
                            raise CLI.Blind35ExperimentError(
                                "simulated runner failure"
                            )
                        return sentinel.blind35_run

                    report_effect = (
                        CLI.Blind35ExperimentError("simulated report failure")
                        if stage == "report"
                        else None
                    )
                    with (
                        patch.object(
                            CLI,
                            "run_blind35",
                            side_effect=create_runtime,
                        ) as run,
                        patch.object(
                            CLI,
                            "build_blind35_report",
                            side_effect=report_effect,
                        ) as build,
                        patch(
                            "proofgraph_spider_research.single_experiment."
                            "search_graceful_spider",
                            side_effect=AssertionError(
                                "error handling must not search the blind target"
                            ),
                        ) as search,
                    ):
                        return_code, stdout, stderr = _invoke(
                            ["--runtime-root", str(runtime)]
                        )

                    self.assertEqual(return_code, 2)
                    self.assertEqual(stdout, b"")
                    self.assertEqual(
                        stderr,
                        f"error: simulated {stage} failure\n",
                    )
                    run.assert_called_once_with(runtime)
                    if stage == "runner":
                        build.assert_not_called()
                    else:
                        build.assert_called_once_with(
                            sentinel.blind35_run,
                            runtime,
                        )
                    search.assert_not_called()
                    self.assertTrue(runtime.is_dir())

    def test_only_runtime_root_is_exposed_and_abbreviations_are_rejected(self) -> None:
        tree = ast.parse(TOOL.read_text(encoding="utf-8"), filename=str(TOOL))
        option_strings = {
            value.value
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "add_argument"
            for value in node.args
            if isinstance(value, ast.Constant)
            and isinstance(value.value, str)
            and value.value.startswith("-")
        }
        self.assertEqual(option_strings, {"--runtime-root"})

        stdout = _CapturedStdout()
        stderr = io.StringIO()
        with (
            patch.object(CLI.sys, "stdout", stdout),
            patch.object(CLI.sys, "stderr", stderr),
            patch.object(CLI, "run_blind35") as run,
            self.assertRaises(SystemExit) as raised,
        ):
            CLI.main(["--help"])
        help_text = stdout.buffer.getvalue().decode("utf-8")
        self.assertEqual(raised.exception.code, 0)
        self.assertEqual(stderr.getvalue(), "")
        self.assertIn("fresh", help_text)
        self.assertIn("outside the repository", help_text)
        self.assertIn("Never reuse", help_text)
        self.assertIn("ambiguous crash", help_text)
        run.assert_not_called()

        with tempfile.TemporaryDirectory(
            prefix="proofgraph-blind35-cli-args-"
        ) as temporary:
            runtime = Path(temporary) / "fresh-runtime"
            invalid_argv = (
                [],
                ["--runtime", str(runtime)],
                ["--runtime-root", str(runtime), "--profile", "override"],
                ["--runtime-root", str(runtime), "--node-limit", "1"],
                ["--runtime-root", str(runtime), "--config", "other.json"],
            )
            for argv in invalid_argv:
                with self.subTest(argv=argv), patch.object(
                    CLI, "run_blind35"
                ) as run:
                    stdout = _CapturedStdout()
                    stderr = io.StringIO()
                    with (
                        patch.object(CLI.sys, "stdout", stdout),
                        patch.object(CLI.sys, "stderr", stderr),
                        self.assertRaises(SystemExit) as raised,
                    ):
                        CLI.main(argv)

                self.assertEqual(raised.exception.code, 2)
                self.assertEqual(stdout.buffer.getvalue(), b"")
                self.assertNotEqual(stderr.getvalue(), "")
                run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
