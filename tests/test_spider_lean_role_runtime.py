from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_spider_research.lean_role_runtime import (
    LEAN_ROLE_RUNTIME_COMPILE_ARGV,
    LEAN_ROLE_RUNTIME_PROFILE,
    LEAN_ROLE_RUNTIME_SOURCE,
    LeanRoleRuntimeError,
    ensure_lean_role_runtime,
    inspect_lean_role_runtime,
)


LEAN_ROLE_RUNTIME_COMPILER_ENV = "PROOFGRAPH_LEAN_ROLE_RUNTIME_COMPILER"


def _resolved_test_compiler() -> Path:
    configured = os.environ.get(LEAN_ROLE_RUNTIME_COMPILER_ENV)
    selected = (
        configured
        if configured is not None
        else shutil.which("gcc") or shutil.which("cc")
    )
    if selected is None:
        raise RuntimeError("Lean-role runtime tests require a C compiler")
    candidate = Path(selected)
    resolved = candidate.resolve(strict=True)
    if configured is not None and candidate != resolved:
        raise RuntimeError(
            f"{LEAN_ROLE_RUNTIME_COMPILER_ENV} must name the exact resolved compiler"
        )
    if not resolved.is_file() or not os.access(resolved, os.X_OK):
        raise RuntimeError("Lean-role runtime test compiler is not executable")
    return resolved


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux launcher runtime")
class LeanRoleRuntimeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = Path(tempfile.mkdtemp(prefix="proofgraph-lean-launcher-test-"))
        self.root = self.temporary.resolve(strict=True)
        self.toolchain = self.root / "toolchain"
        (self.toolchain / "bin").mkdir(parents=True)
        (self.toolchain / "lib" / "lean").mkdir(parents=True)
        for command in ("lake", "lean"):
            path = self.toolchain / "bin" / command
            path.write_bytes(b"#!/bin/sh\nexit 0\n")
            path.chmod(0o755)
        self.runtime = self.root / "launcher"
        self.compiler = _resolved_test_compiler()
        self.toolchain_digest = sha256_digest(b"fixture Lean toolchain")
        self.toolchain_profile = "proofgraph.spiders.research.fixture-lean-toolchain-runtime/1"

    def tearDown(self) -> None:
        for current, directory_names, file_names in os.walk(
            self.root, topdown=False
        ):
            current_path = Path(current)
            current_path.chmod(0o700)
            for name in directory_names:
                (current_path / name).chmod(0o700)
            for name in file_names:
                (current_path / name).chmod(0o600)
        shutil.rmtree(self.root)

    def _ensure(self) -> tuple[str, str]:
        return ensure_lean_role_runtime(
            self.runtime,
            toolchain_root=self.toolchain,
            toolchain_digest=self.toolchain_digest,
            toolchain_identity_profile=self.toolchain_profile,
            compiler=self.compiler,
        )

    def test_runtime_is_reproducible_closed_and_identity_bound(self) -> None:
        first = self._ensure()
        second = self._ensure()
        inspected = inspect_lean_role_runtime(
            self.runtime,
            toolchain_root=self.toolchain,
            toolchain_digest=self.toolchain_digest,
            toolchain_identity_profile=self.toolchain_profile,
            compiler=self.compiler,
        )
        self.assertEqual(first, second)
        self.assertEqual(first, inspected)
        self.assertEqual(first[0], LEAN_ROLE_RUNTIME_PROFILE)
        manifest_bytes = (self.runtime / "manifest.json").read_bytes()
        manifest = json.loads(manifest_bytes)
        self.assertEqual(canonical_json_bytes(manifest), manifest_bytes)
        self.assertEqual(
            manifest["compiler"]["path"],
            self.compiler.as_posix(),
        )
        self.assertEqual(
            manifest["compiler"]["payload_digest"],
            sha256_digest(self.compiler.read_bytes()),
        )
        self.assertEqual(
            manifest["compile_argv"],
            [self.compiler.as_posix(), *LEAN_ROLE_RUNTIME_COMPILE_ARGV[1:]],
        )
        self.assertEqual(
            manifest["source"]["payload_digest"],
            sha256_digest(LEAN_ROLE_RUNTIME_SOURCE),
        )
        self.assertEqual(manifest["proc_policy"], (
            "deny-with-own-executable-query-interposed"
        ))

    def test_wrapper_or_manifest_tamper_is_rejected(self) -> None:
        self._ensure()
        (self.runtime / "bin").chmod(0o755)
        wrapper = self.runtime / "bin" / "lean"
        wrapper.chmod(0o644)
        wrapper.write_bytes(wrapper.read_bytes() + b"# changed\n")
        with self.assertRaises(LeanRoleRuntimeError):
            inspect_lean_role_runtime(
                self.runtime,
                toolchain_root=self.toolchain,
                toolchain_digest=self.toolchain_digest,
                toolchain_identity_profile=self.toolchain_profile,
                compiler=self.compiler,
            )

    def test_external_hardlink_is_rejected(self) -> None:
        self._ensure()
        (self.runtime / "src").chmod(0o755)
        source = self.runtime / "src" / "lean-app-path.c"
        source.unlink()
        external = self.root / "external.c"
        external.write_bytes(LEAN_ROLE_RUNTIME_SOURCE)
        os.link(external, source)
        source.chmod(0o444)
        with self.assertRaises(LeanRoleRuntimeError):
            inspect_lean_role_runtime(
                self.runtime,
                toolchain_root=self.toolchain,
                toolchain_digest=self.toolchain_digest,
                toolchain_identity_profile=self.toolchain_profile,
                compiler=self.compiler,
            )

    def test_interposer_delegates_nonmatching_process_and_paths(self) -> None:
        self._ensure()
        target = self.root / "target"
        target.write_bytes(b"target")
        link = self.root / "link"
        link.symlink_to(target.name)
        environment = {
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "LD_PRELOAD": (
                self.runtime / "lib" / "lean-app-path.so"
            ).as_posix(),
            "PROOFGRAPH_LEAN_SYSROOT": self.toolchain.as_posix(),
            "PATH": "/usr/bin:/bin",
        }
        completed = subprocess.run(
            (
                Path(sys.executable).resolve(strict=True).as_posix(),
                "-I",
                "-S",
                "-c",
                (
                    "import json, os, sys; "
                    "print(json.dumps([os.readlink(sys.argv[1]), "
                    "os.readlink(f'/proc/{os.getpid()}/exe')]))"
                ),
                link.as_posix(),
            ),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            check=False,
            env=environment,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stderr, b"")
        observed = json.loads(completed.stdout)
        self.assertEqual(observed[0], target.name)
        self.assertEqual(
            Path(observed[1]).resolve(strict=True),
            Path(sys.executable).resolve(strict=True),
        )

    def test_shared_object_tamper_is_rejected(self) -> None:
        self._ensure()
        (self.runtime / "lib").chmod(0o755)
        library = self.runtime / "lib" / "lean-app-path.so"
        library.chmod(0o644)
        library.write_bytes(library.read_bytes() + b"changed")
        with self.assertRaises(LeanRoleRuntimeError):
            inspect_lean_role_runtime(
                self.runtime,
                toolchain_root=self.toolchain,
                toolchain_digest=self.toolchain_digest,
                toolchain_identity_profile=self.toolchain_profile,
                compiler=self.compiler,
            )

    def test_alternate_compiler_path_is_executed_and_bound(self) -> None:
        compiler = self.root / "compiler"
        compiler.write_text(
            "#!/bin/sh\nexec "
            + self.compiler.as_posix()
            + " \"$@\"\n",
            encoding="utf-8",
        )
        compiler.chmod(0o700)
        runtime = self.root / "alternate-launcher"
        ensure_lean_role_runtime(
            runtime,
            toolchain_root=self.toolchain,
            toolchain_digest=self.toolchain_digest,
            toolchain_identity_profile=self.toolchain_profile,
            compiler=compiler,
        )
        manifest = json.loads((runtime / "manifest.json").read_bytes())
        self.assertEqual(manifest["compiler"]["path"], compiler.as_posix())
        self.assertEqual(manifest["compile_argv"][0], compiler.as_posix())

    def test_group_or_world_writable_compiler_is_rejected(self) -> None:
        compiler = self.root / "unsafe-compiler"
        compiler.write_bytes(self.compiler.read_bytes())
        compiler.chmod(0o722)
        with self.assertRaisesRegex(
            LeanRoleRuntimeError,
            "compiler ownership or mode is unsafe",
        ):
            ensure_lean_role_runtime(
                self.root / "unsafe-launcher",
                toolchain_root=self.toolchain,
                toolchain_digest=self.toolchain_digest,
                toolchain_identity_profile=self.toolchain_profile,
                compiler=compiler,
            )


if __name__ == "__main__":
    unittest.main()
