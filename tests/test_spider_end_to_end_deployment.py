from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.codex_worker import (
    CODEX_BUBBLEWRAP_AUTH_MOUNT,
    CODEX_BUBBLEWRAP_FILESYSTEM_POLICY,
    CODEX_BUBBLEWRAP_PERMISSION_PROFILE,
    CODEX_BUBBLEWRAP_STATE_MOUNT,
)
from proofgraph_spider_research import end_to_end_deployment as deployment
from proofgraph_spider_research.end_to_end_deployment import (
    SPIDER_LIVE_CODEX_INITIALIZATION_PROBE_PROFILE,
    SPIDER_LIVE_CODEX_SANDBOX_PROBE_PROFILE,
    SpiderLiveCodexDeploymentError,
    SpiderNativeCodexRuntime,
    build_spider_live_codex_boundary_config,
    discover_spider_native_codex_runtime,
    run_spider_live_codex_initialization_probe,
    run_spider_live_codex_lean_role_probe,
    run_spider_live_codex_sandbox_probe,
)
from proofgraph_spider_research.end_to_end_live import (
    SPIDER_LIVE_CODEX_EFFECTIVE_CONFIG,
    SpiderLiveCodexBoundaryConfig,
)
from proofgraph_spider_research.end_to_end_sources import (
    build_spider_lean_base_project,
)
from proofgraph_spider_research.lean_role_runtime import (
    SPIDER_LEAN_ROLE_RUNTIME_ROOT,
)


_NATIVE_CODEX = Path(
    "/usr/local/lib/node_modules/@openai/codex/node_modules/"
    "@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex"
)
_NATIVE_OUTER_BWRAP = (
    _NATIVE_CODEX.parent.parent / "codex-resources" / "bwrap"
)
_NATIVE_RG = _NATIVE_CODEX.parent.parent / "codex-path" / "rg"
_REPOSITORY_ROOT = Path(__file__).resolve().parents[1]


def _native_assets_available() -> bool:
    required = (
        _NATIVE_CODEX,
        _NATIVE_OUTER_BWRAP,
        _NATIVE_RG,
        Path("/usr/bin/bwrap"),
        Path("/usr/bin/ldd"),
        Path("/usr/bin/python3"),
        Path("/usr/bin/tar"),
        Path("/usr/bin/test"),
        Path("/usr/bin/printf"),
        Path("/usr/lib/x86_64-linux-gnu/libstdc++.so.6"),
    )
    return all(path.exists() for path in required)


def _write_executable(path: Path, payload: bytes = b"fixture\n") -> Path:
    path.write_bytes(payload)
    path.chmod(0o700)
    return path


class SpiderDeploymentUnitTests(unittest.TestCase):
    def test_ldd_parser_accepts_static_and_exact_absolute_dependencies(self) -> None:
        static = deployment._BoundedProcessResult(
            exit_code=0,
            stdout=b"\tstatically linked\n",
            stderr=b"",
            wall_time_ms=1,
            timed_out=False,
            limit_exceeded=False,
        )
        self.assertEqual(
            deployment._parse_ldd_result(static, label="fixture"),
            ((), True),
        )

        dynamic = deployment._BoundedProcessResult(
            exit_code=0,
            stdout=(
                b"\tlinux-vdso.so.1 (0x0000000000000001)\n"
                b"\tlibc.so.6 => /usr/lib/x86_64-linux-gnu/libc.so.6 "
                b"(0x0000000000000002)\n"
                b"\t/lib64/ld-linux-x86-64.so.2 (0x0000000000000003)\n"
            ),
            stderr=b"",
            wall_time_ms=1,
            timed_out=False,
            limit_exceeded=False,
        )
        dependencies, is_static = deployment._parse_ldd_result(
            dynamic,
            label="fixture",
        )
        self.assertFalse(is_static)
        self.assertEqual(
            dependencies,
            (
                Path("/lib64/ld-linux-x86-64.so.2"),
                Path("/usr/lib/x86_64-linux-gnu/libc.so.6"),
            ),
        )

    def test_ldd_parser_rejects_unresolved_and_unrecognized_output(self) -> None:
        for output in (
            b"\tlibmissing.so => not found\n",
            b"the deployment unexpectedly changed\n",
        ):
            with self.subTest(output=output):
                result = deployment._BoundedProcessResult(
                    exit_code=0,
                    stdout=output,
                    stderr=b"",
                    wall_time_ms=1,
                    timed_out=False,
                    limit_exceeded=False,
                )
                with self.assertRaises(SpiderLiveCodexDeploymentError):
                    deployment._parse_ldd_result(result, label="fixture")

    def test_root_normalization_is_sorted_and_removes_covered_children(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(strict=True)
            tree = root / "tree"
            tree.mkdir(mode=0o700)
            child = tree / "child"
            child.write_bytes(b"child")
            child.chmod(0o600)
            sibling = root / "sibling"
            sibling.write_bytes(b"sibling")
            sibling.chmod(0o600)

            self.assertEqual(
                deployment._normalize_runtime_roots({child, sibling, tree}),
                tuple(sorted((sibling, tree), key=lambda item: item.as_posix())),
            )

    def test_runtime_value_uses_fake_exact_nonoverlapping_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(strict=True)
            codex = _write_executable(root / "codex")
            outer = _write_executable(root / "outer-bwrap")
            inner = _write_executable(root / "inner-bwrap")
            rg = _write_executable(root / "rg")
            python = _write_executable(root / "python3")
            roots = tuple(
                sorted((codex, inner, python, rg), key=lambda p: p.as_posix())
            )

            runtime = SpiderNativeCodexRuntime(
                codex_executable=codex,
                outer_bubblewrap_executable=outer,
                inner_bubblewrap_executable=inner,
                ripgrep_executable=rg,
                python_executable=python,
                python_commands=(python,),
                read_only_runtime_roots=roots,
            )
            self.assertEqual(runtime.read_only_runtime_roots, roots)

            with self.assertRaises(SpiderLiveCodexDeploymentError):
                SpiderNativeCodexRuntime(
                    codex_executable=codex,
                    outer_bubblewrap_executable=codex,
                    inner_bubblewrap_executable=inner,
                    ripgrep_executable=rg,
                    python_executable=python,
                    python_commands=(python,),
                    read_only_runtime_roots=roots,
                )

    def test_bounded_runner_stops_an_output_flood(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            cwd = Path(temporary).resolve(strict=True)
            result = deployment._run_bounded_process(
                (
                    Path(sys.executable).resolve(strict=True).as_posix(),
                    "-I",
                    "-S",
                    "-c",
                    "import os; os.write(1, b'x' * 1048576)",
                ),
                cwd=cwd,
                environment=dict(deployment._SEALED_DISCOVERY_ENVIRONMENT),
                timeout_ms=5_000,
                stdout_cap=1024,
                stderr_cap=1024,
            )
            self.assertTrue(result.limit_exceeded)
            self.assertLessEqual(len(result.stdout), 1024)
            self.assertFalse(result.timed_out)

    def test_probe_source_never_reads_or_prints_protected_bytes(self) -> None:
        self.assertNotIn(b"os.read", deployment._PROBE_SOURCE)
        self.assertNotIn(b".read(", deployment._PROBE_SOURCE)
        self.assertNotIn(b"cat ", deployment._PROBE_SOURCE)
        self.assertIn(b"os.open", deployment._PROBE_SOURCE)
        self.assertIn(CODEX_BUBBLEWRAP_AUTH_MOUNT.encode(), deployment._PROBE_SOURCE)
        self.assertIn(CODEX_BUBBLEWRAP_STATE_MOUNT.encode(), deployment._PROBE_SOURCE)
        self.assertIn(
            b'ctypes.CDLL("/usr/lib/x86_64-linux-gnu/libstdc++.so.6")',
            deployment._PROBE_SOURCE,
        )
        self.assertEqual(deployment._PROBE_SOURCE.count(b"sys.stdout.write"), 1)

    def test_feature_parser_requires_every_runner_disabled_feature(self) -> None:
        payload = b"".join(
            f"{name} stable false\n".encode("ascii")
            for name in deployment._codex_worker.CODEX_DISABLED_HOSTED_FEATURES
        )
        states = deployment._parse_feature_states(payload)
        self.assertTrue(states)
        changed = payload.replace(b"apps stable false", b"apps stable true")
        with self.assertRaises(SpiderLiveCodexDeploymentError):
            deployment._parse_feature_states(changed)


@unittest.skipUnless(
    _native_assets_available(),
    "the exact installed native-Codex deployment assets are unavailable",
)
class SpiderDeploymentHostTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.runtime = discover_spider_native_codex_runtime(_NATIVE_CODEX)

    def _deployment_directories(
        self,
        root: Path,
    ) -> tuple[Path, Path]:
        codex_home = root / "codex-home"
        codex_home.mkdir(mode=0o700)
        auth = codex_home / "auth.json"
        auth.write_bytes(
            b'{"auth_mode":"synthetic-audit-placeholder",'
            b'"token":"not-a-credential"}\n'
        )
        auth.chmod(0o600)
        scratch = root / "scratch"
        scratch.mkdir(mode=0o700)
        return codex_home, scratch

    def test_real_discovery_is_explicit_sorted_and_complete(self) -> None:
        runtime = self.runtime
        self.assertEqual(runtime.codex_executable, _NATIVE_CODEX)
        self.assertEqual(runtime.outer_bubblewrap_executable, _NATIVE_OUTER_BWRAP)
        self.assertEqual(runtime.inner_bubblewrap_executable, Path("/usr/bin/bwrap"))
        self.assertEqual(runtime.ripgrep_executable, _NATIVE_RG)
        self.assertEqual(
            runtime.read_only_runtime_roots,
            tuple(
                sorted(
                    set(runtime.read_only_runtime_roots),
                    key=lambda item: item.as_posix(),
                )
            ),
        )
        required = {
            _NATIVE_CODEX,
            _NATIVE_RG,
            Path("/bin/bash"),
            Path("/usr/bin/bwrap"),
            Path("/usr/bin/curl"),
            Path("/usr/bin/python3"),
            Path("/usr/bin/printf"),
            Path("/usr/bin/tar"),
            Path("/usr/bin/test"),
            Path("/usr/bin/wget"),
            Path("/etc/resolv.conf"),
            Path("/etc/ssl/certs/ca-certificates.crt"),
            Path("/usr/lib/x86_64-linux-gnu/libstdc++.so.6"),
        }
        self.assertTrue(required.issubset(runtime.read_only_runtime_roots))
        self.assertNotIn(_NATIVE_OUTER_BWRAP, runtime.read_only_runtime_roots)
        self.assertEqual(
            runtime.lean_launcher_root,
            SPIDER_LEAN_ROLE_RUNTIME_ROOT,
        )
        for index, first in enumerate(runtime.read_only_runtime_roots):
            for second in runtime.read_only_runtime_roots[index + 1 :]:
                self.assertFalse(deployment._paths_overlap(first, second))

    def test_builder_uses_bundled_outer_and_current_live_policy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(strict=True)
            codex_home, scratch = self._deployment_directories(root)
            config = build_spider_live_codex_boundary_config(
                model="gpt-5.6-sol",
                codex_executable=_NATIVE_CODEX,
                codex_home=codex_home,
                scratch_root=scratch,
            )
            self.assertIs(type(config), SpiderLiveCodexBoundaryConfig)
            self.assertEqual(config.bubblewrap_executable, _NATIVE_OUTER_BWRAP)
            self.assertEqual(config.ripgrep_executable, _NATIVE_RG)
            self.assertEqual(
                config.read_only_runtime_roots,
                self.runtime.read_only_runtime_roots,
            )
            effective = dict(SPIDER_LIVE_CODEX_EFFECTIVE_CONFIG)
            self.assertEqual(
                effective["default_permissions"],
                f'"{CODEX_BUBBLEWRAP_PERMISSION_PROFILE}"',
            )
            self.assertEqual(
                effective[
                    f"permissions.{CODEX_BUBBLEWRAP_PERMISSION_PROFILE}.filesystem"
                ],
                CODEX_BUBBLEWRAP_FILESYSTEM_POLICY,
            )
            self.assertEqual(
                effective[
                    f"permissions.{CODEX_BUBBLEWRAP_PERMISSION_PROFILE}.network.enabled"
                ],
                "true",
            )
            self.assertEqual(effective["web_search"], '"live"')
            manifest = config.manifest()
            self.assertEqual(
                manifest.read_only_runtime_roots,
                tuple(path.as_posix() for path in config.read_only_runtime_roots),
            )
            self.assertEqual(
                tuple(
                    item.path
                    for item in manifest.read_only_runtime_root_identities
                ),
                manifest.read_only_runtime_roots,
            )
            reopened = type(manifest).from_bytes(manifest.to_bytes())
            self.assertEqual(reopened, manifest)
            lean_runtime = manifest.to_dict()["lean_role_runtime"]
            self.assertIs(type(lean_runtime), dict)
            assert isinstance(lean_runtime, dict)
            self.assertEqual(lean_runtime["proc_access"], "denied")
            self.assertEqual(
                lean_runtime["launcher_root"],
                SPIDER_LEAN_ROLE_RUNTIME_ROOT.as_posix(),
            )
            self.assertFalse(
                any(
                    item["key"].endswith("LD_PRELOAD")
                    or item["key"].endswith("LD_LIBRARY_PATH")
                    for item in lean_runtime["runner_effective_config"]
                )
            )
            constructor = config.worker_config_for_role("constructor")
            formalizer = config.worker_config_for_role("formalizer")
            repair = config.worker_config_for_role("repair")
            self.assertNotIn(
                SPIDER_LEAN_ROLE_RUNTIME_ROOT,
                constructor.filesystem_isolation.read_only_paths,
            )
            self.assertEqual(
                formalizer.filesystem_isolation,
                repair.filesystem_isolation,
            )
            self.assertEqual(
                formalizer.command_search_paths,
                repair.command_search_paths,
            )
            self.assertEqual(
                formalizer.command_search_paths[0],
                SPIDER_LEAN_ROLE_RUNTIME_ROOT / "bin",
            )
            changed = manifest.to_dict()
            assert isinstance(changed["lean_role_runtime"], dict)
            changed["lean_role_runtime"]["launcher_identity_profile"] = (
                "proofgraph.spiders.research.lean-role-launcher-runtime/999"
            )
            with self.assertRaises(ValueError):
                type(manifest).from_bytes(canonical_json_bytes(changed))

            probe_scratch = scratch / "argv-probe"
            probe_scratch.mkdir(mode=0o700)
            (probe_scratch / "home").mkdir(mode=0o700)
            (probe_scratch / "tmp").mkdir(mode=0o700)
            argv = deployment._build_probe_argv(
                config,
                self.runtime,
                probe_scratch,
            )
            triples = tuple(zip(argv, argv[1:], argv[2:]))
            self.assertIn(
                (
                    "--ro-bind",
                    (codex_home / "auth.json").as_posix(),
                    CODEX_BUBBLEWRAP_AUTH_MOUNT,
                ),
                triples,
            )
            self.assertIn(
                ("--ro-bind", _NATIVE_RG.as_posix(), "/usr/local/bin/rg"),
                triples,
            )
            self.assertIn(
                ("--setenv", "CODEX_HOME", CODEX_BUBBLEWRAP_STATE_MOUNT),
                triples,
            )
            self.assertNotIn(
                ("--ro-bind", codex_home.as_posix()),
                tuple(zip(argv, argv[1:])),
            )
            outer_separator = argv.index("--", argv.index("--chdir"))
            inner = argv[outer_separator + 1 :]
            self.assertEqual(inner[:2], (_NATIVE_CODEX.as_posix(), "sandbox"))
            self.assertNotIn("exec", inner)
            self.assertIn("--permission-profile", inner)
            self.assertEqual(
                inner[inner.index("--permission-profile") + 1],
                CODEX_BUBBLEWRAP_PERMISSION_PROFILE,
            )

    def test_no_model_probe_enforces_the_exact_permission_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(strict=True)
            codex_home, scratch = self._deployment_directories(root)
            config = build_spider_live_codex_boundary_config(
                model="gpt-5.6-sol",
                codex_executable=_NATIVE_CODEX,
                codex_home=codex_home,
                scratch_root=scratch,
            )
            result = run_spider_live_codex_sandbox_probe(config)
            self.assertEqual(
                result.profile,
                SPIDER_LIVE_CODEX_SANDBOX_PROBE_PROFILE,
            )
            self.assertEqual(
                result.boundary_profile,
                config.manifest().boundary_profile,
            )
            self.assertTrue(result.auth_file_unreadable)
            self.assertTrue(result.state_directory_unreadable)
            self.assertTrue(result.proc_environ_unreadable)
            self.assertTrue(result.workspace_writable)
            self.assertTrue(result.state_directory_unwritable)
            self.assertTrue(result.socket_creation_allowed)
            self.assertTrue(result.ripgrep_available)
            self.assertTrue(result.cpp_runtime_available)
            self.assertEqual(
                result.stdout_digest,
                sha256_digest(deployment._PROBE_OK),
            )
            self.assertEqual(
                result.stderr_digest,
                sha256_digest(deployment._PROBE_EXPECTED_STDERR),
            )
            self.assertEqual(tuple(scratch.iterdir()), ())

    def test_no_network_native_exec_initializes_writable_ephemeral_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(strict=True)
            codex_home, scratch = self._deployment_directories(root)
            config = build_spider_live_codex_boundary_config(
                model="gpt-5.6-sol",
                codex_executable=_NATIVE_CODEX,
                codex_home=codex_home,
                scratch_root=scratch,
            )
            result = run_spider_live_codex_initialization_probe(config)
            self.assertEqual(
                result.profile,
                SPIDER_LIVE_CODEX_INITIALIZATION_PROBE_PROFILE,
            )
            self.assertTrue(result.app_server_initialized)
            self.assertTrue(result.disabled_features_verified)
            self.assertTrue(result.host_network_namespace_unshared)
            self.assertTrue(result.prompt_surface_restricted)
            self.assertFalse(result.state_retained)
            self.assertEqual(tuple(scratch.iterdir()), ())

    def test_lean_roles_build_exact_spider_project_with_proc_denied(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve(strict=True)
            codex_home, scratch = self._deployment_directories(root)
            config = build_spider_live_codex_boundary_config(
                model="gpt-5.6-sol",
                codex_executable=_NATIVE_CODEX,
                codex_home=codex_home,
                scratch_root=scratch,
            )
            archive = build_spider_lean_base_project(_REPOSITORY_ROOT)
            result = run_spider_live_codex_lean_role_probe(
                config,
                base_project_archive=archive,
                expected_base_project_payload_digest=sha256_digest(archive),
            )
            manifest = config.manifest()
            self.assertEqual(result.boundary_profile, manifest.boundary_profile)
            self.assertEqual(result.toolchain_digest, manifest.lean_toolchain_digest)
            self.assertEqual(
                result.launcher_manifest_digest,
                manifest.lean_launcher_manifest_digest,
            )
            self.assertEqual(
                result.base_project_payload_digest,
                sha256_digest(archive),
            )
            self.assertTrue(result.constructor_tooling_absent)
            self.assertTrue(result.formalizer_tooling_available)
            self.assertTrue(result.repair_runtime_matches_formalizer)
            self.assertTrue(result.protected_state_unreadable)
            self.assertEqual(tuple(scratch.iterdir()), ())


if __name__ == "__main__":
    unittest.main()
