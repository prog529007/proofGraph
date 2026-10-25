from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from proofgraph.canonical import sha256_digest
from proofgraph_research import adaptive_local as local
from proofgraph_research.adaptive_linux_platform import (
    AdaptiveLinuxPlatformError,
    AdaptiveLinuxPlatformProfile,
    resolve_adaptive_linux_profile,
)


class AdaptiveLinuxLauncherTests(unittest.TestCase):
    def test_auth_pool_selects_canary_home_and_requires_enough_slots(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            pool = Path(directory).resolve()
            args = local._parser().parse_args(("--run-root", "/unused", "--workers", "2", "--max-concurrent", "2",
                                               "--codex-auth-pool", str(pool)))
            with patch("proofgraph_research.codex_worker.codex_auth_pool_slots",
                       return_value=(pool / "slot-00",)):
                with self.assertRaisesRegex(local.AdaptiveLocalLaunchError, "one independent login"):
                    local.default_live_component_builder(args)
            slots = (pool / "slot-00", pool / "slot-01")
            with (patch("proofgraph_research.codex_worker.codex_auth_pool_slots", return_value=slots),
                  patch.object(local, "resolve_adaptive_linux_profile",
                               side_effect=AdaptiveLinuxPlatformError("qualification sentinel"))):
                with self.assertRaisesRegex(local.AdaptiveLocalLaunchError, "qualification sentinel"):
                    local.default_live_component_builder(args)
            self.assertEqual(args.codex_home, slots[0])
            self.assertEqual(args.codex_auth_pool, pool)

    def test_arm64_is_explicit_and_preflight_is_not_a_campaign(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            run_root = Path(directory) / "uncreated-run"
            base = ("--run-root", str(run_root))
            self.assertEqual(local._parser().parse_args(base).linux_profile, "linux-x86_64")
            args = (*base, "--linux-profile", "linux-arm64", "--preflight-only")
            profile = resolve_adaptive_linux_profile("linux-arm64")
            builder = SimpleNamespace(
                standard_c_cxx_runtime=SimpleNamespace(identity_digest=sha256_digest(b"gcc")),
                runtime_identities=((profile.profile, profile.identity_digest),),
            )
            with (
                patch.object(local, "default_live_component_builder", return_value=builder) as build,
                patch.object(local, "open_adaptive_local_runtime") as opened,
                redirect_stdout(io.StringIO()) as output,
            ):
                self.assertEqual(local.main(args), 0)
            opened.assert_not_called()
            self.assertEqual(build.call_args.args[0].linux_profile, "linux-arm64")
            report = json.loads(output.getvalue())
            self.assertFalse(report["campaign_started"])
            self.assertEqual(report["authority_effect"], "none")
            self.assertEqual(report["linux_profile"], "linux-arm64")
            self.assertFalse(run_root.exists())

    def test_native_rejection_precedes_tool_discovery_and_runtime_writes(self) -> None:
        args = local._parser().parse_args(("--run-root", "/unused", "--linux-profile", "linux-arm64"))
        with (
            patch.object(AdaptiveLinuxPlatformProfile, "require_current_host", side_effect=AdaptiveLinuxPlatformError("wrong native machine")),
            patch.object(local, "_default_codex") as codex,
            patch.object(local, "_prepare_lean_runtime") as prepare,
        ):
            with self.assertRaisesRegex(local.AdaptiveLocalLaunchError, "wrong native machine"):
                local.default_live_component_builder(args)
        codex.assert_not_called()
        prepare.assert_not_called()

    def test_arm64_lean_interposer_uses_exact_native_compiler_and_separate_root(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            toolchain = root / "toolchain"
            (toolchain / "bin").mkdir(parents=True)
            lean = toolchain / "bin" / "lean"
            lean.write_bytes(b"fixture-native-lean")
            compiler = root / "aarch64-gcc"
            compiler.write_bytes(b"fixture-native-gcc")
            digest = sha256_digest(b"arm64-toolchain")
            runtime_parent = root / "runtime"
            expected = runtime_parent / "adaptive-lean-role-runtimes-arm64" / digest.removeprefix("sha256:")
            (expected / "bin").mkdir(parents=True)
            (expected / "bin" / "lean").write_bytes(b"fixture-reviewed-wrapper")
            with (
                patch.object(local, "SPIDER_LEAN_ROLE_RUNTIME_ROOT", runtime_parent / "legacy-x86"),
                patch.object(local._spider_live, "_lean_toolchain_identity", return_value=("lean-tree", digest)),
                patch.object(local, "ensure_lean_role_runtime", return_value=("lean-launcher", sha256_digest(b"launcher"))) as ensure,
            ):
                launcher, captured_root, launcher_root, _identities = local._prepare_lean_runtime(
                    lean, compiler=compiler, linux_profile="linux-arm64",
                )
            self.assertEqual(captured_root, toolchain)
            self.assertEqual(launcher_root, expected)
            self.assertEqual(launcher, expected / "bin" / "lean")
            self.assertEqual(ensure.call_args.kwargs["compiler"], compiler)
            self.assertEqual(ensure.call_args.args[0], expected)

    def test_default_arm64_builder_composes_native_compiler_roots_and_identities(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()

            def executable(relative: str) -> Path:
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(f"fixture-{relative}".encode("utf-8"))
                path.chmod(path.stat().st_mode | stat.S_IXUSR)
                return path

            client_root = root / "client"
            codex = executable("client/codex")
            bwrap = executable("client/bwrap")
            systemd_run = executable("client/systemd-run")
            systemctl = executable("client/systemctl")
            python = executable("tools/bin/python3")
            shell = executable("tools/bin/bash")
            cadical = executable("tools/bin/cadical")
            lean_root = root / "lean-toolchain"
            lean = executable("lean-toolchain/bin/lean")
            lake = executable("lean-toolchain/bin/lake")
            launcher_root = root / "lean-launcher"
            launcher = executable("lean-launcher/bin/lean")
            compiler_root = root / "compiler-runtime"
            c_compiler = executable("compiler-runtime/bin/gcc")
            cxx_compiler = executable("compiler-runtime/bin/g++")
            codex_home = root / "codex-home"
            codex_home.mkdir()

            runtime = local.AdaptiveStandardCCxxRuntime(
                c_compiler=c_compiler,
                cxx_compiler=cxx_compiler,
                model_read_only_roots=(compiler_root,),
                identity_digest=sha256_digest(b"arm64-compiler-runtime"),
                architecture="aarch64",
            )
            lean_identities = tuple(sorted((
                ("fixture.lean-toolchain/1", sha256_digest(b"lean-toolchain")),
                ("fixture.lean-launcher/1", sha256_digest(b"lean-launcher")),
            )))
            profile = resolve_adaptive_linux_profile("linux-arm64")
            expected_identities = tuple(sorted((
                (profile.profile, profile.identity_digest),
                *lean_identities,
                (runtime.profile, runtime.identity_digest),
            )))
            args = local._parser().parse_args((
                "--run-root", str(root / "unused-run"),
                "--linux-profile", "linux-arm64",
                "--codex", str(codex),
                "--bubblewrap", str(bwrap),
                "--python", str(python),
                "--shell", str(shell),
                "--lean", str(lean),
                "--cadical", str(cadical),
                "--codex-home", str(codex_home),
            ))
            selected = object()
            system_tools = {
                "systemd-run": systemd_run,
                "systemctl": systemctl,
            }
            with (
                patch.object(AdaptiveLinuxPlatformProfile, "require_current_host") as host,
                patch.object(AdaptiveLinuxPlatformProfile, "require_executable") as native,
                patch.object(local, "_which", side_effect=lambda name: system_tools[name]),
                patch("proofgraph_research.model_client.qualify_codex_cli", return_value=("0.160.0", True)),
                patch.object(local, "_require_scope_host_capacity"),
                patch.object(
                    local.AdaptiveStandardCCxxRuntime,
                    "capture_host_gcc",
                    return_value=runtime,
                ) as capture,
                patch.object(
                    local,
                    "_prepare_lean_runtime",
                    return_value=(launcher, lean_root, launcher_root, lean_identities),
                ) as prepare,
                patch.object(
                    local,
                    "AdaptiveLocalLiveComponentBuilder",
                    return_value=selected,
                ) as construct,
                patch.object(local, "verify_nested_standard_c_cxx_runtime") as nested,
            ):
                self.assertIs(local.default_live_component_builder(args), selected)

            host.assert_called_once_with()
            capture.assert_called_once_with(architecture="aarch64")
            prepare.assert_called_once_with(
                lean,
                compiler=c_compiler,
                linux_profile="linux-arm64",
            )
            self.assertEqual(
                {item.args[0] for item in native.call_args_list},
                {
                    codex,
                    bwrap,
                    python,
                    shell,
                    lean,
                    lake,
                    cadical,
                    c_compiler,
                    systemd_run,
                    systemctl,
                },
            )
            built = construct.call_args.kwargs
            self.assertEqual(built["linux_profile"], "linux-arm64")
            self.assertEqual(built["lean_runtime_compiler"], c_compiler)
            self.assertIs(built["standard_c_cxx_runtime"], runtime)
            self.assertEqual(built["runtime_identities"], expected_identities)
            self.assertIn(
                compiler_root,
                built["toolchain"].read_only_runtime_roots,
            )
            for runtime_root in built["toolchain"].read_only_runtime_roots:
                self.assertTrue(any(
                    runtime_root == outer or outer in runtime_root.parents
                    for outer in built["isolation_read_only_paths"]
                ))
            self.assertIs(nested.call_args.kwargs["runtime"], runtime)
            self.assertEqual(
                nested.call_args.kwargs["isolation_read_only_paths"],
                built["isolation_read_only_paths"],
            )
            self.assertEqual(codex.parent, client_root)

    def test_live_builder_binds_codex_runtime_executable_on_both_linux_architectures(self) -> None:
        class IsolationCaptured(RuntimeError):
            pass

        fixture_root = Path("/not-accessed-by-builder-wiring-test")
        codex = fixture_root / "codex"
        bubblewrap = fixture_root / "bwrap"
        codex_home = fixture_root / "codex-home"
        read_only_paths = (fixture_root / "runtime",)
        deadline = local.AdaptiveRunDeadline(
            1,
            wall_clock_ms=lambda: 0,
            monotonic_ns=lambda: 0,
        )
        context = local.AdaptiveLocalComponentContext(
            adaptive_journal=SimpleNamespace(),
            research_journal=SimpleNamespace(),
            store=SimpleNamespace(),
            scratch_root=fixture_root / "scratch",
            run_deadline=deadline,
        )

        for architecture, expected_bind in (
            ("x86_64", True),
            ("aarch64", True),
        ):
            with (
                self.subTest(architecture=architecture),
                patch.object(local.AdaptiveLocalLiveComponentBuilder, "__post_init__"),
            ):
                builder = local.AdaptiveLocalLiveComponentBuilder(
                    codex_executable=codex,
                    bubblewrap_executable=bubblewrap,
                    codex_home=codex_home,
                    toolchain=SimpleNamespace(),
                    isolation_read_only_paths=read_only_paths,
                    lean_toolchain_root=fixture_root / "lean-toolchain",
                    lean_launcher_root=fixture_root / "lean-launcher",
                    standard_c_cxx_runtime=SimpleNamespace(
                        architecture=architecture,
                    ),
                    runtime_identities=(),
                    process_scope=SimpleNamespace(),
                    maximum_parallel_nodes=1,
                    host_memory_reserve_bytes=512 * 1024 * 1024,
                )
                with patch.object(
                    local,
                    "CodexFilesystemIsolation",
                    side_effect=IsolationCaptured,
                ) as isolation:
                    with self.assertRaises(IsolationCaptured):
                        builder(context, SimpleNamespace())

                isolation.assert_called_once_with(
                    mode="bubblewrap",
                    bubblewrap_executable=bubblewrap,
                    read_only_paths=read_only_paths,
                    codex_home=codex_home,
                    auth_pool=None,
                    bind_codex_runtime_executable=expected_bind,
                    model_client="codex",
                )

    def test_legacy_builder_cannot_silently_construct_an_arm64_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()

            def executable(name: str) -> Path:
                path = root / name
                path.write_bytes(name.encode("ascii"))
                path.chmod(path.stat().st_mode | stat.S_IXUSR)
                return path

            runtime = local.AdaptiveStandardCCxxRuntime(
                c_compiler=executable("gcc"),
                cxx_compiler=executable("g++"),
                model_read_only_roots=(root,),
                identity_digest=sha256_digest(b"legacy-arm64-runtime"),
                architecture="aarch64",
            )
            scope = local.CodexSystemdScopeConfig(
                systemd_run_executable=executable("systemd-run"),
                systemctl_executable=executable("systemctl"),
                memory_high_bytes=64 * 1024 * 1024,
                memory_max_bytes=64 * 1024 * 1024,
                memory_swap_max_bytes=0,
                tasks_max=16,
            )
            with (
                patch.object(
                    AdaptiveLinuxPlatformProfile,
                    "require_current_host",
                ),
                self.assertRaisesRegex(
                    local.AdaptiveLocalLaunchError,
                    "compiler and worker architectures differ",
                ),
            ):
                local.AdaptiveLocalLiveComponentBuilder(
                    codex_executable=executable("codex"),
                    bubblewrap_executable=executable("bwrap"),
                    codex_home=root,
                    toolchain=SimpleNamespace(),
                    isolation_read_only_paths=(root,),
                    lean_toolchain_root=root,
                    lean_launcher_root=root,
                    standard_c_cxx_runtime=runtime,
                    runtime_identities=(),
                    process_scope=scope,
                    maximum_parallel_nodes=1,
                    host_memory_reserve_bytes=512 * 1024 * 1024,
                )

    def test_unprofiled_builder_rejects_an_arm_host_before_native_tools(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()

            def executable(name: str) -> Path:
                path = root / name
                path.write_bytes(name.encode("ascii"))
                path.chmod(path.stat().st_mode | stat.S_IXUSR)
                return path

            runtime = local.AdaptiveStandardCCxxRuntime(
                c_compiler=executable("gcc"),
                cxx_compiler=executable("g++"),
                model_read_only_roots=(root,),
                identity_digest=sha256_digest(b"legacy-x86-runtime"),
            )
            scope = local.CodexSystemdScopeConfig(
                systemd_run_executable=executable("systemd-run"),
                systemctl_executable=executable("systemctl"),
                memory_high_bytes=64 * 1024 * 1024,
                memory_max_bytes=64 * 1024 * 1024,
                memory_swap_max_bytes=0,
                tasks_max=16,
            )
            with (
                patch.object(
                    AdaptiveLinuxPlatformProfile,
                    "require_current_host",
                    side_effect=AdaptiveLinuxPlatformError(
                        "Linux kernel architecture differs from the x86 profile"
                    ),
                ),
                patch.object(
                    AdaptiveLinuxPlatformProfile,
                    "require_executable",
                ) as native,
                self.assertRaisesRegex(
                    local.AdaptiveLocalLaunchError,
                    "kernel architecture differs",
                ),
            ):
                local.AdaptiveLocalLiveComponentBuilder(
                    codex_executable=executable("codex"),
                    bubblewrap_executable=executable("bwrap"),
                    codex_home=root,
                    toolchain=SimpleNamespace(),
                    isolation_read_only_paths=(root,),
                    lean_toolchain_root=root,
                    lean_launcher_root=root,
                    standard_c_cxx_runtime=runtime,
                    runtime_identities=(),
                    process_scope=scope,
                    maximum_parallel_nodes=1,
                    host_memory_reserve_bytes=512 * 1024 * 1024,
                )
            native.assert_not_called()


if __name__ == "__main__":
    unittest.main()
