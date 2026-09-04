from __future__ import annotations

from pathlib import Path
import shutil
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
        self.assertTrue(
            any("/libexec/gcc/" in path.as_posix() for path in runtime.model_read_only_roots)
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
