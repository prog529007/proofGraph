from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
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
