from __future__ import annotations

from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import sha256_digest
from proofgraph_research import adaptive_compiler_runtime as compiler_runtime
from proofgraph_research.adaptive_compiler_runtime import (
    ADAPTIVE_STANDARD_C_CXX_RUNTIME_PROFILE,
    AdaptiveCompilerRuntimeError,
    AdaptiveStandardCCxxRuntime,
)


class AdaptiveCompilerRuntimeTests(unittest.TestCase):
    def require_host_gcc(self) -> None:
        if any(
            shutil.which(name) is None
            for name in ("c++", "cc", "g++", "gcc", "ldd")
        ):
            self.skipTest("host GCC/G++ runtime is unavailable")

    def test_host_gcc_identity_is_stable_narrow_and_content_bound(self) -> None:
        self.require_host_gcc()
        runtime = AdaptiveStandardCCxxRuntime.capture_host_gcc()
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
        self.assertEqual(
            ADAPTIVE_STANDARD_C_CXX_RUNTIME_PROFILE,
            "proofgraph.research.adaptive-standard-c-cxx-runtime/1",
        )

    def test_runtime_recheck_rejects_same_paths_with_changed_content_identity(self) -> None:
        self.require_host_gcc()
        runtime = AdaptiveStandardCCxxRuntime.capture_host_gcc()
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
        self.require_host_gcc()
        c_compiler = Path(shutil.which("gcc") or "").resolve(strict=True)
        cxx_compiler = Path(shutil.which("g++") or "").resolve(strict=True)

        default_startfile = compiler_runtime._default_pie_startfile(c_compiler)
        identities, paths = compiler_runtime._captured_link_inputs(
            c_compiler,
            cxx_compiler,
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
