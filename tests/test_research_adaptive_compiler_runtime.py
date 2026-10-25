from __future__ import annotations

import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research import adaptive_compiler_runtime as compiler_runtime
from proofgraph_research.adaptive_compiler_runtime import (
    ADAPTIVE_STANDARD_C_CXX_RUNTIME_AARCH64_PROFILE,
    ADAPTIVE_STANDARD_C_CXX_RUNTIME_PROFILE,
    AdaptiveCompilerRuntimeError,
    AdaptiveStandardCCxxRuntime,
)


def _elf64(architecture: str, elf_type: int) -> bytes:
    machine = {"x86_64": 62, "aarch64": 183}[architecture]
    payload = bytearray(64)
    payload[:4] = b"\x7fELF"
    payload[4:7] = bytes((2, 1, 1))
    payload[16:18] = elf_type.to_bytes(2, "little")
    payload[18:20] = machine.to_bytes(2, "little")
    payload[20:24] = (1).to_bytes(4, "little")
    payload[52:54] = (64).to_bytes(2, "little")
    return bytes(payload)


def _archive(*members: tuple[str, bytes]) -> bytes:
    payload = bytearray(b"!<arch>\n")
    for name, member in members:
        header = (
            f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{0o644:<8o}"
            f"{len(member):<10}`\n"
        ).encode("ascii")
        if len(header) != 60:
            raise AssertionError("test ar header has the wrong size")
        payload.extend(header)
        payload.extend(member)
        if len(member) % 2:
            payload.extend(b"\n")
    return bytes(payload)


class AdaptiveCompilerRuntimeTests(unittest.TestCase):
    def require_host_gcc(self) -> str:
        if any(
            shutil.which(name) is None
            for name in ("c++", "cc", "g++", "gcc", "ldd")
        ):
            self.skipTest("host GCC/G++ runtime is unavailable")
        architecture = {"x86_64": "x86_64", "aarch64": "aarch64"}.get(
            os.uname().machine
        )
        if architecture is None:
            self.skipTest("host GCC architecture is unsupported")
        return architecture

    def test_architecture_profiles_are_explicit_distinct_and_strict(self) -> None:
        self.assertEqual(
            compiler_runtime._runtime_profile("x86_64"),
            ADAPTIVE_STANDARD_C_CXX_RUNTIME_PROFILE,
        )
        self.assertEqual(
            compiler_runtime._runtime_profile("aarch64"),
            ADAPTIVE_STANDARD_C_CXX_RUNTIME_AARCH64_PROFILE,
        )
        self.assertNotEqual(
            ADAPTIVE_STANDARD_C_CXX_RUNTIME_PROFILE,
            ADAPTIVE_STANDARD_C_CXX_RUNTIME_AARCH64_PROFILE,
        )
        for invalid in ("arm64", "amd64", "x86-64", "", True, None):
            with (
                self.subTest(invalid=invalid),
                self.assertRaisesRegex(
                    AdaptiveCompilerRuntimeError,
                    "architecture",
                ),
            ):
                compiler_runtime._architecture_profile(invalid)  # type: ignore[arg-type]
        with (
            mock.patch.object(compiler_runtime, "_capture") as capture,
            self.assertRaisesRegex(
                AdaptiveCompilerRuntimeError,
                "unsupported.*architecture",
            ),
        ):
            AdaptiveStandardCCxxRuntime.capture(
                c_compiler=Path("/compiler/gcc"),
                cxx_compiler=Path("/compiler/g++"),
                architecture="arm64",
            )
        capture.assert_not_called()

    def test_default_capture_and_recheck_keep_two_argument_compatibility(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-gcc-default-api-") as root:
            directory = Path(root).resolve(strict=True)
            c_compiler = directory / "gcc"
            cxx_compiler = directory / "g++"
            for compiler in (c_compiler, cxx_compiler):
                compiler.write_bytes(_elf64("x86_64", 2))
                compiler.chmod(0o755)
            identity = sha256_digest(b"default-x86-runtime")

            def capture(first: Path, second: Path):
                self.assertEqual((first, second), (c_compiler, cxx_compiler))
                return (directory,), identity

            with mock.patch.object(compiler_runtime, "_capture", new=capture):
                runtime = AdaptiveStandardCCxxRuntime.capture(
                    c_compiler=c_compiler,
                    cxx_compiler=cxx_compiler,
                )
                runtime.require_current_identity()

            self.assertEqual(runtime.architecture, "x86_64")
            self.assertEqual(runtime.profile, ADAPTIVE_STANDARD_C_CXX_RUNTIME_PROFILE)

    def test_aarch64_capture_and_recheck_retain_architecture(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-gcc-arm-api-") as root:
            directory = Path(root).resolve(strict=True)
            c_compiler = directory / "gcc"
            cxx_compiler = directory / "g++"
            for compiler in (c_compiler, cxx_compiler):
                compiler.write_bytes(_elf64("aarch64", 2))
                compiler.chmod(0o755)
            identity = sha256_digest(b"aarch64-runtime")
            with mock.patch.object(
                compiler_runtime,
                "_capture",
                return_value=((directory,), identity),
            ) as capture:
                runtime = AdaptiveStandardCCxxRuntime.capture(
                    c_compiler=c_compiler,
                    cxx_compiler=cxx_compiler,
                    architecture="aarch64",
                )
                runtime.require_current_identity()

            self.assertEqual(runtime.architecture, "aarch64")
            self.assertEqual(
                runtime.profile,
                ADAPTIVE_STANDARD_C_CXX_RUNTIME_AARCH64_PROFILE,
            )
            self.assertEqual(
                capture.call_args_list,
                [
                    mock.call(
                        c_compiler,
                        cxx_compiler,
                        architecture="aarch64",
                    ),
                    mock.call(
                        c_compiler,
                        cxx_compiler,
                        architecture="aarch64",
                    ),
                ],
            )

    def test_compiler_targets_must_be_known_consistent_and_selected(self) -> None:
        compiler = Path("/compiler/gcc")
        with mock.patch.object(
            compiler_runtime,
            "_probe",
            return_value=mock.Mock(stdout=b"aarch64-linux-gnu\n"),
        ):
            self.assertEqual(
                compiler_runtime._reported_compiler_target(compiler),
                ("aarch64-linux-gnu", "aarch64"),
            )
        for target in (b"arm64-linux-gnu\n", b"riscv64-linux-gnu\n", b"aarch64\n"):
            with (
                self.subTest(target=target),
                mock.patch.object(
                    compiler_runtime,
                    "_probe",
                    return_value=mock.Mock(stdout=target),
                ),
                self.assertRaisesRegex(
                    AdaptiveCompilerRuntimeError,
                    "unsupported target",
                ),
            ):
                compiler_runtime._reported_compiler_target(compiler)

        with (
            mock.patch.object(
                compiler_runtime,
                "_reported_compiler_target",
                side_effect=(
                    ("x86_64-linux-gnu", "x86_64"),
                    ("aarch64-linux-gnu", "aarch64"),
                ),
            ),
            self.assertRaisesRegex(
                AdaptiveCompilerRuntimeError,
                "different target triples",
            ),
        ):
            compiler_runtime._require_compiler_target_and_output(
                compiler,
                Path("/compiler/g++"),
                architecture="aarch64",
            )
        with (
            mock.patch.object(
                compiler_runtime,
                "_reported_compiler_target",
                side_effect=(
                    ("x86_64-linux-gnu", "x86_64"),
                    ("x86_64-linux-gnu", "x86_64"),
                ),
            ),
            self.assertRaisesRegex(
                AdaptiveCompilerRuntimeError,
                "differs from the selected",
            ),
        ):
            compiler_runtime._require_compiler_target_and_output(
                compiler,
                Path("/compiler/g++"),
                architecture="aarch64",
            )

    def test_compiler_output_and_archives_reject_mixed_architecture(self) -> None:
        with mock.patch.object(
            compiler_runtime,
            "_reported_compiler_target",
            return_value=("aarch64-linux-gnu", "aarch64"),
        ):

            def wrong_output(
                _compiler: Path,
                arguments: tuple[str, ...],
                *,
                input_bytes: bytes | None = None,
            ) -> mock.Mock:
                del input_bytes
                output = Path(arguments[-1])
                output.write_bytes(_elf64("x86_64", 3))
                output.chmod(0o755)
                return mock.Mock(stdout=b"")

            with (
                mock.patch.object(
                    compiler_runtime,
                    "_probe",
                    side_effect=wrong_output,
                ),
                self.assertRaisesRegex(
                    AdaptiveCompilerRuntimeError,
                    "architecture",
                ),
            ):
                compiler_runtime._require_compiler_target_and_output(
                    Path("/compiler/gcc"),
                    Path("/compiler/g++"),
                    architecture="aarch64",
                )

        matching = _archive(
            ("first.o", _elf64("aarch64", 1)),
            ("second.o", _elf64("aarch64", 1)),
        )
        compiler_runtime._require_archive_payload(
            matching,
            architecture="aarch64",
            label="matching archive",
        )
        mixed = _archive(
            ("first.o", _elf64("aarch64", 1)),
            ("second.o", _elf64("x86_64", 1)),
        )
        with self.assertRaisesRegex(
            AdaptiveCompilerRuntimeError,
            "architecture",
        ):
            compiler_runtime._require_archive_payload(
                mixed,
                architecture="aarch64",
                label="mixed archive",
            )

    def test_architecture_validation_preserves_file_identity_shape(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-gcc-identity-") as root:
            executable = Path(root).resolve(strict=True) / "compiler"
            executable.write_bytes(_elf64("x86_64", 2))
            executable.chmod(0o755)
            original = compiler_runtime._file_identity(executable)
            validated = compiler_runtime._file_identity(
                executable,
                architecture="x86_64",
                allowed_elf_types=(2, 3),
            )
            self.assertEqual(validated, original)

    def test_architecture_specific_loader_and_optional_arm_libmvec(self) -> None:
        c_compiler = Path("/runtime/gcc")
        cxx_compiler = Path("/runtime/g++")

        def reported(_compiler: Path, option: str, **_kwargs: object):
            name = option.removeprefix("-print-file-name=")
            return f"/runtime/{name}", Path(f"/runtime/{name}")

        with (
            mock.patch.object(
                compiler_runtime,
                "_probe",
                return_value=mock.Mock(stdout=b"libmvec.so.1\n"),
            ),
            mock.patch.object(
                compiler_runtime,
                "_reported_path",
                side_effect=reported,
            ),
            mock.patch.object(
                compiler_runtime,
                "_require_path_architecture",
            ),
            mock.patch.object(
                compiler_runtime,
                "_file_identity",
                return_value={"captured": True},
            ),
        ):
            identities, _paths = compiler_runtime._captured_link_inputs(
                c_compiler,
                cxx_compiler,
                architecture="aarch64",
            )
        names = [item["name"] for item in identities]
        self.assertIn("ld-linux-aarch64.so.1", names)
        self.assertNotIn("ld-linux-x86-64.so.2", names)
        self.assertNotIn("libmvec.so.1", names)

        with (
            mock.patch.object(
                compiler_runtime,
                "_probe",
                return_value=mock.Mock(
                    stdout=b"/usr/lib/aarch64-linux-gnu/libmvec.so.1\n"
                ),
            ),
            mock.patch.object(
                compiler_runtime,
                "_reported_path",
                side_effect=reported,
            ),
            mock.patch.object(
                compiler_runtime,
                "_require_path_architecture",
            ),
            mock.patch.object(
                compiler_runtime,
                "_file_identity",
                return_value={"captured": True},
            ),
        ):
            identities, _paths = compiler_runtime._captured_link_inputs(
                c_compiler,
                cxx_compiler,
                architecture="aarch64",
            )
        self.assertIn("libmvec.so.1", [item["name"] for item in identities])

    def test_x86_nested_canary_supports_a_relocated_private_codex(self) -> None:
        runtime = mock.Mock(architecture="x86_64")
        shell = mock.Mock()
        shell.name, shell.executable_path = "shell", Path("/runtime/bin/sh")
        toolchain = mock.Mock(command_search_paths=(Path("/runtime/bin"),), tools=(shell,))
        permission_key = f"permissions.{compiler_runtime.CODEX_BUBBLEWRAP_PERMISSION_PROFILE}.filesystem"
        config = mock.Mock(effective_config=((permission_key, '"read-only"'),))
        codex = Path("/opt/private-client/bin/codex")
        worker = mock.Mock()
        worker.build_argv.return_value = ("outer-sandbox", codex.as_posix())
        with (
            mock.patch.object(compiler_runtime, "CodexFilesystemIsolation") as isolation,
            mock.patch.object(compiler_runtime, "adaptive_codex_worker_config", return_value=config),
            mock.patch.object(compiler_runtime, "CodexCliResearchWorker", return_value=worker),
            mock.patch.object(compiler_runtime.subprocess, "run", return_value=mock.Mock(
                returncode=0, stdout=b"c:42\ncxx:7\n", stderr=b"")) as run,
        ):
            compiler_runtime.verify_nested_standard_c_cxx_runtime(runtime=runtime,
                codex_executable=codex, bubblewrap_executable=Path("/runtime/bin/bwrap"),
                codex_home=Path("/private/auth"), toolchain=toolchain,
                isolation_read_only_paths=(Path("/runtime"), codex.parent))
        self.assertIs(isolation.call_args.kwargs["bind_codex_runtime_executable"], True)
        argv = run.call_args.args[0]
        self.assertEqual(argv[1:3], (codex.as_posix(), "sandbox"))
        self.assertNotIn("exec", argv)

    def test_aarch64_nested_canary_checks_python_lean_lake_and_private_auth(self) -> None:
        runtime = mock.Mock()
        runtime.architecture = "aarch64"
        shell = mock.Mock()
        shell.name = "shell"
        shell.executable_path = Path("/runtime/bin/sh")
        python = mock.Mock()
        python.name = "python"
        python.executable_path = Path("/runtime/custom python/bin/python3")
        cadical = mock.Mock()
        cadical.name = "cadical"
        cadical.executable_path = Path("/runtime/custom solver/bin/cadical")
        toolchain = mock.Mock()
        toolchain.command_search_paths = (Path("/runtime/bin"),)
        toolchain.tools = (shell, python, cadical)
        permission_key = (
            "permissions."
            f"{compiler_runtime.CODEX_BUBBLEWRAP_PERMISSION_PROFILE}.filesystem"
        )
        config = mock.Mock(effective_config=((permission_key, '"read-only"'),))
        codex = Path("/runtime/bin/codex")
        worker = mock.Mock()
        worker.build_argv.return_value = ("outer-sandbox", codex.as_posix())
        completed = mock.Mock(
            returncode=0,
            stdout=b"c:42\ncxx:7\npython:ok\n",
            stderr=b"",
        )

        def run_canary(*args: object, **kwargs: object) -> object:
            self.assertEqual(
                (kwargs["cwd"] / "canary.cnf").read_bytes(), b"p cnf 1 1\n1 0\n",
            )
            return completed

        with tempfile.TemporaryDirectory(
            prefix="proofgraph private credentials "
        ) as private:
            codex_home = Path(private).resolve(strict=True) / "codex home"
            codex_home.mkdir()
            (codex_home / "auth.json").write_bytes(b"test credential")
            with (
                mock.patch.object(compiler_runtime, "CodexFilesystemIsolation") as isolation,
                mock.patch.object(
                    compiler_runtime,
                    "adaptive_codex_worker_config",
                    return_value=config,
                ),
                mock.patch.object(
                    compiler_runtime,
                    "CodexCliResearchWorker",
                    return_value=worker,
                ),
                mock.patch.object(
                    compiler_runtime.subprocess,
                    "run",
                    side_effect=run_canary,
                ) as run,
            ):
                compiler_runtime.verify_nested_standard_c_cxx_runtime(
                    runtime=runtime,
                    codex_executable=codex,
                    bubblewrap_executable=Path("/runtime/bin/bwrap"),
                    codex_home=codex_home,
                    toolchain=toolchain,
                    isolation_read_only_paths=(Path("/runtime"),),
                )

        runtime.require_current_identity.assert_called_once_with()
        self.assertIs(isolation.call_args.kwargs["bind_codex_runtime_executable"], True)
        runtime.require_worker_program_selection.assert_called_once_with(
            toolchain.command_search_paths
        )
        argv = run.call_args.args[0]
        command = argv[argv.index("-c") + 1]
        self.assertIn("test ! -r /proc/self/status", command)
        self.assertIn("proofgraph_canary_phase=proc-denial", command)
        self.assertIn("proofgraph-arm64-canary:", command)
        self.assertIn(
            "test ! -r /proofgraph-state/auth.json",
            command,
        )
        self.assertIn(
            "test ! -r " + shlex.quote((codex_home / "auth.json").as_posix()),
            command,
        )
        self.assertNotIn("cat ", command)
        self.assertIn(
            shlex.quote(python.executable_path.as_posix())
            + " -I -S -B /workspace/canary.py", command,
        )
        self.assertIn("lean /workspace/canary.lean", command)
        self.assertIn(
            shlex.quote(cadical.executable_path.as_posix())
            + " -q /workspace/canary.cnf > /workspace/cadical-output.txt", command,
        )
        self.assertIn('test "$proofgraph_cadical_exit" -eq 10', command)
        self.assertIn("grep -Fqx 's SATISFIABLE' /workspace/cadical-output.txt", command)
        self.assertIn("lake --version > /workspace/lake-version.txt", command)
        self.assertIn("test -s /workspace/lake-version.txt", command)
        # Exercise the exact generated diagnostic trap with a silent failing
        # command. It reports static phase/exit facts and no auth-file content.
        shell = shutil.which("sh")
        self.assertIsNotNone(shell)
        diagnostic_command = "\n".join((
            *command.splitlines()[:3],
            "proofgraph_canary_phase=python-stdlib",
            "false",
        ))
        failed = subprocess.run(
            (shell, "-c", diagnostic_command),
            check=False, capture_output=True, timeout=10,
        )
        self.assertEqual(failed.returncode, 1)
        self.assertEqual(failed.stdout, b"")
        self.assertEqual(failed.stderr, b"proofgraph-arm64-canary:python-stdlib:exit=1\n")

    def test_arm64_python_canary_runs_real_stdlib_and_native_extensions(self) -> None:
        completed = subprocess.run(
            (sys.executable, "-I", "-S", "-B", "-c",
             compiler_runtime._ARM64_PYTHON_CANARY_SOURCE),
            check=False, capture_output=True, timeout=10,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, b"python:ok\n")
        self.assertEqual(completed.stderr, b"")

    def test_host_gcc_identity_is_stable_narrow_and_content_bound(self) -> None:
        architecture = self.require_host_gcc()
        runtime = AdaptiveStandardCCxxRuntime.capture_host_gcc(
            architecture=architecture
        )
        runtime.require_current_identity()

        self.assertIn(Path("/etc/alternatives"), runtime.model_read_only_roots)
        self.assertIn(Path("/usr/include"), runtime.model_read_only_roots)
        _reported, c_frontend = compiler_runtime._reported_path(
            runtime.c_compiler,
            "-print-prog-name=cc1",
            bare_program_name="cc1",
        )
        self.assertTrue(
            any(
                c_frontend.parent == root or root in c_frontend.parent.parents
                for root in runtime.model_read_only_roots
            )
        )
        self.assertTrue(
            any("/lib/gcc/" in path.as_posix() for path in runtime.model_read_only_roots)
        )
        self.assertNotIn(Path("/usr"), runtime.model_read_only_roots)
        self.assertNotIn(Path("/usr/lib"), runtime.model_read_only_roots)
        self.assertTrue(runtime.identity_digest.startswith("sha256:"))
        self.assertEqual(runtime.architecture, architecture)
        self.assertEqual(
            ADAPTIVE_STANDARD_C_CXX_RUNTIME_PROFILE,
            "proofgraph.research.adaptive-standard-c-cxx-runtime/1",
        )

    def test_runtime_recheck_rejects_same_paths_with_changed_content_identity(self) -> None:
        architecture = self.require_host_gcc()
        runtime = AdaptiveStandardCCxxRuntime.capture_host_gcc(
            architecture=architecture
        )
        changed = sha256_digest(b"changed-standard-compiler-runtime")
        with mock.patch.object(
            compiler_runtime,
            "_capture",
            return_value=(runtime.model_read_only_roots, changed),
        ):
            with self.assertRaisesRegex(
                AdaptiveCompilerRuntimeError,
                "changed after discovery",
            ):
                runtime.require_current_identity()

    def test_bare_gcc_program_name_uses_only_the_controlled_probe_path(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-gcc-program-") as root:
            assembler = Path(root) / "as"
            assembler.write_bytes(b"captured assembler")
            assembler.chmod(0o755)
            completed = mock.Mock(stdout=b"as\n")
            with (
                mock.patch.object(
                    compiler_runtime,
                    "_probe",
                    return_value=completed,
                ),
                mock.patch.object(
                    compiler_runtime.shutil,
                    "which",
                    return_value=assembler.as_posix(),
                ) as selected,
            ):
                reported, resolved = compiler_runtime._reported_path(
                    Path("/usr/bin/gcc"),
                    "-print-prog-name=as",
                    bare_program_name="as",
                )

            self.assertEqual(reported, "as")
            self.assertEqual(resolved, assembler.resolve(strict=True))
            selected.assert_called_once_with("as", path="/usr/bin:/bin")
            identity = compiler_runtime._file_identity(resolved)
            self.assertEqual(identity["resolved_path"], resolved.as_posix())
            self.assertEqual(
                identity["payload_digest"],
                sha256_digest(b"captured assembler"),
            )

    def test_bare_gcc_program_name_rejects_relative_or_changed_names(self) -> None:
        for reported in (b"../as\n", b"./as\n", b"bin/as\n", b"ld\n"):
            with self.subTest(reported=reported):
                with (
                    mock.patch.object(
                        compiler_runtime,
                        "_probe",
                        return_value=mock.Mock(stdout=reported),
                    ),
                    mock.patch.object(
                        compiler_runtime.shutil,
                        "which",
                    ) as selected,
                    self.assertRaisesRegex(
                        AdaptiveCompilerRuntimeError,
                        "absolute path",
                    ),
                ):
                    compiler_runtime._reported_path(
                        Path("/usr/bin/gcc"),
                        "-print-prog-name=as",
                        bare_program_name="as",
                    )
                selected.assert_not_called()

    def test_file_name_probe_does_not_use_bare_program_fallback(self) -> None:
        with (
            mock.patch.object(
                compiler_runtime,
                "_probe",
                return_value=mock.Mock(stdout=b"libmissing.so\n"),
            ),
            mock.patch.object(compiler_runtime.shutil, "which") as selected,
            self.assertRaisesRegex(
                AdaptiveCompilerRuntimeError,
                "absolute path",
            ),
        ):
            compiler_runtime._reported_path(
                Path("/usr/bin/gcc"),
                "-print-file-name=libmissing.so",
            )
        selected.assert_not_called()

    def test_gcc_frontend_root_accepts_only_canonical_helper_layouts(self) -> None:
        for path in (
            Path("/usr/lib/gcc/x86_64-linux-gnu/12/cc1"),
            Path("/opt/gcc/libexec/gcc/x86_64-linux-gnu/14/cc1plus"),
        ):
            with self.subTest(path=path):
                self.assertEqual(compiler_runtime._gcc_helper_root(path), path.parent)

        for path in (
            Path("/usr/lib/gcc-malicious/x86_64-linux-gnu/12/cc1"),
            Path("/usr/libexec/not-gcc/x86_64-linux-gnu/12/cc1"),
            Path("/tmp/libexec/cc1"),
        ):
            with (
                self.subTest(path=path),
                self.assertRaisesRegex(
                    AdaptiveCompilerRuntimeError,
                    "recognized GCC helper layout",
                ),
            ):
                compiler_runtime._gcc_helper_root(path)

    def test_compiler_tree_inventory_exceeds_only_the_unchanged_spider_cap(
        self,
    ) -> None:
        spider_live = compiler_runtime._spider_live
        self.assertEqual(spider_live._MAX_RUNTIME_ROOT_ENTRIES, 4096)
        self.assertEqual(spider_live._MAX_RUNTIME_ROOT_BYTES, 128 * 1024 * 1024)
        self.assertEqual(
            compiler_runtime._MAX_STANDARD_COMPILER_RUNTIME_ROOT_ENTRIES,
            65_536,
        )
        self.assertEqual(
            compiler_runtime._MAX_STANDARD_COMPILER_RUNTIME_ROOT_BYTES,
            1 << 30,
        )

        with tempfile.TemporaryDirectory(prefix="proofgraph-gcc-tree-") as root:
            tree = Path(root).resolve(strict=True)
            for index in range(spider_live._MAX_RUNTIME_ROOT_ENTRIES + 1):
                (tree / f"header-{index:05d}.h").touch()

            with self.assertRaisesRegex(ValueError, "entry bound"):
                spider_live._runtime_root_identity(tree)
            identity = compiler_runtime._runtime_tree_identities((tree,))[0]

            self.assertEqual(identity["entry_count"], 4097)
            before = identity["payload_digest"]
            (tree / "header-04096.h").write_bytes(b"changed")
            after = compiler_runtime._runtime_tree_identities((tree,))[0]
            self.assertNotEqual(before, after["payload_digest"])

    def test_bounded_tree_scanner_enforces_exact_caps_and_matches_spider(
        self,
    ) -> None:
        spider_live = compiler_runtime._spider_live
        with tempfile.TemporaryDirectory(prefix="proofgraph-gcc-bounds-") as root:
            tree = Path(root).resolve(strict=True)
            nested = tree / "nested"
            nested.mkdir()
            (nested / "first.h").write_bytes(b"abc")
            (tree / "second.h").write_bytes(b"de")
            options = {
                "max_directory_entries": 3,
                "max_directory_bytes": 5,
                "max_identity_bytes": 4096,
            }

            raw = spider_live._bounded_runtime_root_identity_dict(tree, **options)
            uncapped = spider_live._bounded_runtime_root_identity_dict(
                tree,
                **{**options, "max_identity_bytes": None},
            )
            default = spider_live._runtime_root_identity(tree).to_dict()
            self.assertEqual(raw, uncapped)
            self.assertEqual(raw, default)
            self.assertEqual(raw["entry_count"], 3)
            self.assertEqual(raw["total_bytes"], 5)
            expected_entries = [
                {
                    "kind": "directory",
                    "mode": stat.S_IMODE(nested.lstat().st_mode),
                    "path": "nested",
                },
                {
                    "kind": "file",
                    "mode": stat.S_IMODE((tree / "second.h").lstat().st_mode),
                    "path": "second.h",
                    "payload_digest": sha256_digest(b"de"),
                    "size_bytes": 2,
                },
                {
                    "kind": "file",
                    "mode": stat.S_IMODE((nested / "first.h").lstat().st_mode),
                    "path": "nested/first.h",
                    "payload_digest": sha256_digest(b"abc"),
                    "size_bytes": 3,
                },
            ]
            self.assertEqual(
                raw["payload_digest"],
                sha256_digest(canonical_json_bytes(expected_entries)),
            )

            with self.assertRaisesRegex(ValueError, "entry bound"):
                spider_live._bounded_runtime_root_identity_dict(
                    tree,
                    **{**options, "max_directory_entries": 2},
                )
            with self.assertRaisesRegex(ValueError, "byte bound"):
                spider_live._bounded_runtime_root_identity_dict(
                    tree,
                    **{**options, "max_directory_bytes": 4},
                )
            with (
                mock.patch.object(
                    spider_live,
                    "canonical_json_bytes",
                    return_value=b"12345",
                ),
                self.assertRaisesRegex(ValueError, "identity.*byte bound"),
            ):
                spider_live._bounded_runtime_root_identity_dict(
                    tree,
                    **{**options, "max_identity_bytes": 4},
                )
            for bound_name in options:
                for invalid in (0, -1, True, 1.5):
                    with (
                        self.subTest(bound_name=bound_name, invalid=invalid),
                        self.assertRaisesRegex(ValueError, "bounds are invalid"),
                    ):
                        spider_live._bounded_runtime_root_identity_dict(
                            tree,
                            **{**options, bound_name: invalid},
                        )

    def test_tree_scanner_binds_symlinks_and_rejects_nonregular_entries(
        self,
    ) -> None:
        spider_live = compiler_runtime._spider_live
        with tempfile.TemporaryDirectory(prefix="proofgraph-gcc-tree-types-") as root:
            tree = Path(root).resolve(strict=True)
            (tree / "first.h").write_bytes(b"same")
            (tree / "second.h").write_bytes(b"same")
            selected = tree / "selected.h"
            try:
                selected.symlink_to("first.h")
            except (NotImplementedError, OSError) as exc:
                self.skipTest(f"symbolic links are unavailable: {exc}")

            first = compiler_runtime._runtime_tree_identities((tree,))[0]
            selected.unlink()
            selected.symlink_to("second.h")
            second = compiler_runtime._runtime_tree_identities((tree,))[0]
            self.assertNotEqual(first["payload_digest"], second["payload_digest"])

            if not hasattr(os, "mkfifo"):
                self.skipTest("FIFO creation is unavailable")
            os.mkfifo(tree / "unsafe.fifo")
            with self.assertRaisesRegex(
                AdaptiveCompilerRuntimeError,
                f"{tree}.*unsafe file entry",
            ):
                compiler_runtime._runtime_tree_identities((tree,))

    def test_compiler_tree_inventory_enforces_aggregate_bounds(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-gcc-aggregate-") as root:
            parent = Path(root).resolve(strict=True)
            trees = tuple(parent / name for name in ("first", "second", "third"))
            for tree in trees:
                tree.mkdir()
                (tree / "entry.h").write_bytes(b"x")

            with (
                mock.patch.object(
                    compiler_runtime,
                    "_MAX_STANDARD_COMPILER_RUNTIME_TOTAL_ENTRIES",
                    2,
                ),
                mock.patch.object(
                    compiler_runtime,
                    "_MAX_STANDARD_COMPILER_RUNTIME_TOTAL_BYTES",
                    2,
                ),
            ):
                self.assertEqual(
                    len(compiler_runtime._runtime_tree_identities(trees[:2])),
                    2,
                )
                with self.assertRaisesRegex(
                    AdaptiveCompilerRuntimeError,
                    "roots=3, entries=3, bytes=3",
                ):
                    compiler_runtime._runtime_tree_identities(trees)

            with (
                mock.patch.object(
                    compiler_runtime,
                    "_MAX_STANDARD_COMPILER_RUNTIME_ROOTS",
                    2,
                ),
                self.assertRaisesRegex(
                    AdaptiveCompilerRuntimeError,
                    "root count exceeds its bound: 3 > 2",
                ),
            ):
                compiler_runtime._runtime_tree_identities(trees)

    def test_worker_path_cannot_shadow_a_bare_gcc_program(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-gcc-shadow-") as root:
            runtime_bin = Path(root) / "runtime-bin"
            shadow_bin = Path(root) / "shadow-bin"
            runtime_bin.mkdir()
            shadow_bin.mkdir()
            captured = runtime_bin / "as"
            shadow = shadow_bin / "as"
            captured.write_bytes(b"captured assembler")
            shadow.write_bytes(b"shadow assembler")
            captured.chmod(0o755)
            shadow.chmod(0o755)
            reports = {
                "-print-prog-name=as": ("as", captured),
                "-print-prog-name=cc1": ("/gcc/cc1", Path("/gcc/cc1")),
                "-print-prog-name=cc1plus": (
                    "/gcc/cc1plus",
                    Path("/gcc/cc1plus"),
                ),
                "-print-prog-name=ld": ("/usr/bin/ld", Path("/usr/bin/ld")),
            }
            with (
                mock.patch.object(
                    compiler_runtime,
                    "_reported_path",
                    side_effect=lambda _compiler, option, **_kwargs: reports[option],
                ),
                mock.patch.object(
                    compiler_runtime.shutil,
                    "which",
                    return_value=shadow.as_posix(),
                ) as selected,
                self.assertRaisesRegex(
                    AdaptiveCompilerRuntimeError,
                    "shadows bound GCC program 'as'",
                ),
            ):
                compiler_runtime._require_worker_program_selection(
                    c_compiler=Path("/usr/bin/gcc"),
                    cxx_compiler=Path("/usr/bin/g++"),
                    command_search_paths=(shadow_bin, runtime_bin),
                )
            selected.assert_called_once_with(
                "as",
                path=f"{shadow_bin.as_posix()}:{runtime_bin.as_posix()}",
            )

    def test_host_gcc_default_pie_startfile_is_a_captured_link_input(self) -> None:
        architecture = self.require_host_gcc()
        c_compiler = Path(shutil.which("gcc") or "").resolve(strict=True)
        cxx_compiler = Path(shutil.which("g++") or "").resolve(strict=True)

        default_startfile = compiler_runtime._default_pie_startfile(c_compiler)
        identities, paths = compiler_runtime._captured_link_inputs(
            c_compiler,
            cxx_compiler,
            architecture=architecture,
        )

        self.assertEqual(default_startfile.name, "Scrt1.o")
        self.assertEqual(paths["Scrt1.o"], default_startfile)
        captured = next(
            item for item in identities if item["name"] == "Scrt1.o"
        )
        identity = captured["identity"]
        self.assertIsInstance(identity, dict)
        self.assertEqual(
            identity["resolved_path"],
            default_startfile.as_posix(),
        )


if __name__ == "__main__":
    unittest.main()
