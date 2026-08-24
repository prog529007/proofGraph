from __future__ import annotations

import __future__
import encodings
import hashlib
import json
from pathlib import Path
import pathlib
import sysconfig
import tempfile
import unittest
from unittest import mock

from tests import _live_runtime_support
from tests._live_runtime_support import (
    _python_runtime_module_files,
    _shared_library_dependencies,
    minimal_python_runtime_roots,
    resolved_python_executable,
)


class LiveRuntimeSupportTests(unittest.TestCase):
    def test_module_inventory_contains_only_the_exercised_files(self) -> None:
        module_files = _python_runtime_module_files()
        stdlib = Path(sysconfig.get_path("stdlib")).resolve(strict=True)
        expected = {
            Path(module.__file__).resolve(strict=True)
            for module in (__future__, encodings, hashlib, json, pathlib)
        }

        self.assertTrue(expected.issubset(module_files))
        self.assertNotIn(stdlib, module_files)
        self.assertTrue(all(path.is_file() for path in module_files))
        self.assertLess(len(module_files), 256)
        self.assertLess(
            sum(path.stat().st_size for path in module_files),
            128 * 1024 * 1024,
        )

    def test_runtime_roots_exclude_the_ambient_stdlib_tree(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(strict=True)
            fake_codex = root / "codex"
            fake_codex.write_bytes(b"#!/bin/false\n")
            dependency = root / "libfixture.so"
            dependency.write_bytes(b"fixture dependency")
            with mock.patch.object(
                _live_runtime_support,
                "_shared_library_dependencies",
                return_value=(dependency,),
            ) as shared_dependencies:
                roots = minimal_python_runtime_roots(fake_codex)
                self.assertTrue(all(path.is_file() for path in roots))

        stdlib = Path(sysconfig.get_path("stdlib")).resolve(strict=True)
        self.assertEqual(
            roots,
            tuple(sorted(set(roots), key=lambda item: item.as_posix())),
        )
        self.assertIn(fake_codex, roots)
        self.assertIn(resolved_python_executable(), roots)
        self.assertIn(dependency, roots)
        self.assertNotIn(stdlib, roots)
        inspected = shared_dependencies.call_args.args[0]
        self.assertIn(resolved_python_executable(), inspected)
        self.assertTrue(any(path.suffix == ".so" for path in inspected))

    def test_shared_library_inventory_preserves_loader_visible_alias(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(strict=True)
            binary = root / "python"
            binary.write_bytes(b"fixture executable")
            target = root / "ld-real.so"
            target.write_bytes(b"fixture loader")
            alias = root / "ld.so"
            alias.symlink_to(target.name)
            completed = mock.Mock(
                stdout=f"\t{alias.as_posix()} (0x00000000)\n".encode("utf-8")
            )
            with mock.patch.object(
                _live_runtime_support.subprocess,
                "run",
                return_value=completed,
            ):
                dependencies = _shared_library_dependencies((binary,))

        self.assertEqual(dependencies, (alias,))
        self.assertNotEqual(dependencies, (target,))


if __name__ == "__main__":
    unittest.main()
