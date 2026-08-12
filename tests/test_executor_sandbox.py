from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import tempfile
import unittest

from proofgraph.errors import IsolationError
from proofgraph.executor import LocalExecutor
from proofgraph.interfaces import ExecutionRequest
from proofgraph.sandbox import sandbox_capabilities


class LocalExecutorTests(unittest.TestCase):
    def setUp(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")

    @staticmethod
    def request(
        *,
        root: Path,
        code: str | None = None,
        command: tuple[str, ...] | None = None,
        process_limit: int | None = 1,
        memory_bytes: int | None = 256 * 1024 * 1024,
        timeout_seconds: float = 5,
    ) -> ExecutionRequest:
        if (code is None) == (command is None):
            raise ValueError("supply exactly one of code or command")
        work = root / "work"
        output = root / "output"
        work.mkdir()
        output.mkdir()
        return ExecutionRequest(
            attempt_id="attempt-1",
            node_spec_digest="sha256:" + "0" * 64,
            command=("python3", "-c", code) if command is None else command,
            input_paths=(),
            output_directory=output,
            working_directory=work,
            timeout_seconds=timeout_seconds,
            memory_bytes=memory_bytes,
            process_limit=process_limit,
            network_policy="disabled",
        )

    def test_allows_declared_output_and_captures_it(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            request = self.request(
                root=root,
                code=(
                    "import os,pathlib; "
                    "p=pathlib.Path(os.environ['PROOFGRAPH_OUTPUT_DIR'])/'answer.txt'; "
                    "p.write_text('42'); print('ok')"
                ),
            )
            result = LocalExecutor().execute(request)
            self.assertEqual(result.exit_status, "succeeded", result.stderr)
            self.assertEqual(result.stdout, b"ok\n")
            self.assertEqual(len(result.output_paths), 1)
            self.assertEqual(result.output_paths[0].read_text(), "42")

    def test_denies_undeclared_filesystem_read(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            secret = root / "secret.txt"
            secret.write_text("not visible")
            request = self.request(
                root=root,
                code=(
                    "from pathlib import Path; "
                    f"Path({str(secret)!r}).read_text()"
                ),
            )
            result = LocalExecutor().execute(request)
            self.assertEqual(result.exit_status, "failed")
            self.assertIn(b"PermissionError", result.stderr)

    def test_denies_network_syscalls(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            request = self.request(
                root=Path(directory),
                code="import socket; socket.socket()",
            )
            result = LocalExecutor().execute(request)
            self.assertEqual(result.exit_status, "failed")
            self.assertIn(b"PermissionError", result.stderr)

    def test_denies_process_creation_when_limit_is_one(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            request = self.request(
                root=Path(directory),
                code="import subprocess; subprocess.run(['/bin/true'], check=True)",
            )
            result = LocalExecutor().execute(request)
            self.assertEqual(result.exit_status, "failed")
            self.assertIn(b"Operation not permitted", result.stderr)

    def test_allows_threads_when_process_limit_is_one(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            request = self.request(
                root=Path(directory),
                code=(
                    "import threading; values=[]; "
                    "thread=threading.Thread(target=lambda: values.append(42)); "
                    "thread.start(); thread.join(); print(values)"
                ),
            )
            result = LocalExecutor().execute(request)
            self.assertEqual(result.exit_status, "succeeded", result.stderr)
            self.assertEqual(result.stdout, b"[42]\n")

    def test_pinned_direct_lean_allows_threads_but_not_processes(self) -> None:
        repository_root = Path(__file__).resolve().parents[1]
        toolchain_file = repository_root / "lean-toolchain"
        if not toolchain_file.is_file():
            self.skipTest("the pinned Lean toolchain declaration is unavailable")
        toolchain = toolchain_file.read_text(encoding="utf-8").strip()
        encoded_toolchain = toolchain.replace("/", "--").replace(":", "---")
        elan_home = Path(os.environ.get("ELAN_HOME", "/root/.elan"))
        lean = elan_home / "toolchains" / encoded_toolchain / "bin" / "lean"
        if not lean.is_file():
            self.skipTest(f"pinned direct Lean binary is not installed: {lean}")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "output" / "Main.olean"
            request = self.request(
                root=root,
                command=("lean", "Main.lean", "-o", str(output)),
                # Lean reserves a large virtual address space for its runtime;
                # this test isolates the process/thread limit from RLIMIT_AS.
                memory_bytes=None,
                timeout_seconds=10,
            )
            (request.working_directory / "Main.lean").write_text(
                "theorem sandboxThreadSmoke : True := by\n  trivial\n",
                encoding="utf-8",
            )
            result = LocalExecutor(
                executable_overrides={"lean": lean}
            ).execute(request)
            self.assertEqual(result.exit_status, "succeeded", result.stderr)
            self.assertEqual(result.exit_code, 0)
            self.assertIn(output, result.output_paths)
            self.assertGreater(output.stat().st_size, 0)

    def test_executable_override_is_explicit_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "missing"
            with self.assertRaisesRegex(Exception, "does not resolve"):
                LocalExecutor(executable_overrides={"lean": missing})
            with self.assertRaisesRegex(Exception, "unsafe executable alias"):
                LocalExecutor(executable_overrides={"../lean": Path("/bin/true")})

    def test_additional_read_paths_are_explicit_and_narrow(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            allowed = root / "allowed"
            allowed.mkdir()
            (allowed / "value.txt").write_text("42", encoding="utf-8")
            request = self.request(
                root=root,
                code=(
                    "from pathlib import Path; "
                    f"print(Path({str(allowed / 'value.txt')!r}).read_text())"
                ),
            )
            result = LocalExecutor(
                additional_read_paths=(allowed,)
            ).execute(request)
            self.assertEqual(result.exit_status, "succeeded", result.stderr)
            self.assertEqual(result.stdout, b"42\n")
        with self.assertRaisesRegex(Exception, "broad additional read path"):
            LocalExecutor(additional_read_paths=(Path("/"),))

    def test_refuses_network_enablement(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            request = self.request(root=Path(directory), code="print('no')")
            request = replace(request, network_policy="enabled")
            with self.assertRaises(IsolationError):
                LocalExecutor().execute(request)


if __name__ == "__main__":
    unittest.main()
