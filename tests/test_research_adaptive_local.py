from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
import io
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import urllib.request

from proofgraph.canonical import sha256_digest
from proofgraph.research import MAX_TOTAL_OUTPUT_BYTES
from proofgraph_research.adaptive import AdaptiveJournal, AdaptiveNodeKind
from proofgraph_research.adaptive_attempt_guard import (
    AdaptiveCompilerRuntimeGuardedAttemptExecutor,
)
from proofgraph_research.adaptive_codex import (
    ADAPTIVE_CODEX_MAX_WALL_TIME_MS,
    AdaptiveCodexToolchain,
)
from proofgraph_research.adaptive_compiler_runtime import (
    ADAPTIVE_STANDARD_C_CXX_RUNTIME_PROFILE,
    AdaptiveCompilerRuntimeError,
    AdaptiveStandardCCxxRuntime,
)
from proofgraph_research.adaptive_local import (
    AdaptiveLocalComponentContext,
    AdaptiveLocalComponents,
    AdaptiveLocalLiveComponentBuilder,
    AdaptiveLocalLaunchConfig,
    AdaptiveLocalLaunchError,
    AdaptiveLocalRuntime,
    AdaptiveLocalRunManifest,
    AdaptiveRunDeadline,
    _default_codex,
    _default_outer_bubblewrap,
    _parser,
    _require_scope_host_capacity,
    default_live_component_builder,
    main,
    open_adaptive_local_runtime,
)
from proofgraph_research.adaptive_node_campaign import (
    AdaptiveCodexNodeCampaignFactory,
    AdaptivePacketOutcomeProjector,
    _node_resource_budget,
)
from proofgraph_research.adaptive_runtime import (
    ADAPTIVE_CAUSAL_HANDOFF_RESERVE_ALLOCATION_PROFILE,
    AdaptiveExplorationCoordinator,
)
from proofgraph_research.adaptive_packet import (
    ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE,
    AdaptiveExecutionBinding,
    AdaptiveIntentBudgetHint,
    AdaptivePacketStatus,
    AdaptiveProgressClaim,
    AdaptiveResearchPacket,
    AdaptiveSuccessorIntent,
    AdaptiveSuccessorIntentKind,
)
from proofgraph_research.codex_executor import CodexCliResearchExecutor
from proofgraph_research.codex_worker import (
    CodexSystemdScopeConfig,
    CodexWorkerResult,
    CodexWorkerTelemetry,
)
from proofgraph_research.distributed_http import (
    DistributedHTTPClient,
    DistributedHTTPError,
)
from proofgraph_research.distributed_recovery import CoordinatorRecoveryManager
from proofgraph_research.distributed_runtime import CoordinatorFence


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class _DynamicPacketBoundary:
    def __init__(
        self,
        adaptive_journal: AdaptiveJournal,
        *,
        block_started: threading.Event | None = None,
        block_release: threading.Event | None = None,
        worker_failure: bool = False,
    ) -> None:
        self.adaptive_journal = adaptive_journal
        self.executed: list[str] = []
        self.block_started = block_started
        self.block_release = block_release
        self.worker_failure = worker_failure

    def run(self, envelope, resolved_inputs):  # type: ignore[no-untyped-def]
        bindings = []
        for payload in resolved_inputs.values():
            try:
                bindings.append(AdaptiveExecutionBinding.from_bytes(payload))
            except Exception:
                pass
        if len(bindings) != 1:
            raise AssertionError("fake adaptive boundary needs one binding")
        binding = bindings[0]
        node = self.adaptive_journal.load_node(binding.node_digest)
        self.executed.append(node.node_digest)
        if self.block_started is not None:
            self.block_started.set()
            if self.block_release is None or not self.block_release.wait(timeout=10):
                raise AssertionError("blocking adaptive test boundary was not released")
        if self.worker_failure:
            return CodexWorkerResult(
                outputs=(),
                retained_artifacts=(),
                telemetry=CodexWorkerTelemetry(
                    status="process_failed",
                    diagnostic="synthetic-launch-failure",
                    exit_code=1,
                    wall_time_ms=10,
                    timed_out=False,
                    limit_exceeded=None,
                    stdout_bytes=0,
                    stderr_bytes=10,
                    event_count=0,
                    tool_calls=0,
                    network_requests=0,
                    output_files=0,
                    output_bytes=0,
                ),
                invocation_argv=("fake-adaptive-codex",),
            )
        successors = ()
        if node.kind is AdaptiveNodeKind.ROOT:
            successors = (
                AdaptiveSuccessorIntent(
                    local_id="deepen_once",
                    kind=AdaptiveSuccessorIntentKind.DEEPEN,
                    objective="Deepen the concrete reduction found at the root.",
                    expected_output="Return a checked deeper argument.",
                    rationale="The root exposed one exact unresolved implication.",
                    priority_hint=900,
                    budget_hint=AdaptiveIntentBudgetHint(
                        max_wall_time_ms=30_000,
                        max_tool_calls=8,
                        max_search_events=4,
                        max_output_bytes=1024 * 1024,
                    ),
                ),
            )
        packet = AdaptiveResearchPacket(
            exploration_digest=binding.exploration_digest,
            node_digest=binding.node_digest,
            child_campaign_digest=binding.child_campaign_digest,
            node_envelope_digest=envelope.payload_digest,
            target_input_digest=envelope.target_digest,
            context_input_digests=envelope.context_digests,
            status=AdaptivePacketStatus.PROGRESS,
            summary=f"Completed {node.kind.value} fake research.",
            progress_claims=(
                AdaptiveProgressClaim(
                    claim_id="concrete_progress",
                    statement="One concrete inference was checked at this node.",
                    basis="The exact target and digest-bound context were inspected.",
                    related_input_digests=(envelope.target_digest,),
                ),
            ),
            blockers=(),
            citations=(),
            workspace_checkpoint_output_digest=None,
            successor_intents=successors,
        )
        payload = packet.to_bytes()
        return CodexWorkerResult(
            outputs=((ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE, payload),),
            retained_artifacts=(),
            telemetry=CodexWorkerTelemetry(
                status="succeeded",
                diagnostic="",
                exit_code=0,
                wall_time_ms=10,
                timed_out=False,
                limit_exceeded=None,
                stdout_bytes=10,
                stderr_bytes=0,
                event_count=2,
                tool_calls=1,
                network_requests=1,
                output_files=1,
                output_bytes=len(payload),
            ),
            invocation_argv=("fake-adaptive-codex",),
        )


class _FakeComponentBuilder:
    def __init__(
        self,
        toolchain: AdaptiveCodexToolchain,
        *,
        block_started: threading.Event | None = None,
        block_release: threading.Event | None = None,
        worker_failure: bool = False,
        worker_identity_label: str = "adaptive-local-fake-worker-v1",
    ) -> None:
        self.toolchain = toolchain
        self.boundaries: list[_DynamicPacketBoundary] = []
        self.block_started = block_started
        self.block_release = block_release
        self.worker_failure = worker_failure
        self.worker_identity_label = worker_identity_label

    def __call__(self, context: AdaptiveLocalComponentContext, node_budget):  # type: ignore[no-untyped-def]
        worker_identity = digest(self.worker_identity_label)
        checker_implementation = digest("adaptive-local-fake-checker-v1")
        factory = AdaptiveCodexNodeCampaignFactory(
            adaptive_journal=context.adaptive_journal,
            research_journal=context.research_journal,
            toolchain=self.toolchain,
            worker_identity_digest=worker_identity,
            checker_implementation_identity_digest=checker_implementation,
            sandbox_policy_digest=digest("adaptive-local-fake-sandbox-v1"),
            execution_implementation_identity_digest=digest(
                "adaptive-local-fake-execution-v1"
            ),
            research_mode=context.research_mode,
        )
        projector = AdaptivePacketOutcomeProjector(
            adaptive_journal=context.adaptive_journal,
            research_journal=context.research_journal,
            checker_identity_digest=factory.checker_identity_digest,
            successor_budget=node_budget,
        )
        boundary = _DynamicPacketBoundary(
            context.adaptive_journal,
            block_started=self.block_started,
            block_release=self.block_release,
            worker_failure=self.worker_failure,
        )
        # Only the first opened process lifetime blocks.  A resumed runtime
        # gets a fresh, ordinary fake boundary.
        self.block_started = None
        self.block_release = None
        self.boundaries.append(boundary)
        executor = CodexCliResearchExecutor(
            boundary,
            worker_identity_digest=worker_identity,
            store=context.store,
            checkers={factory.checker_identity_digest: factory.checker},
            peak_memory_resolver=lambda _result: 1024,
        )
        return AdaptiveLocalComponents(
            campaign_factory=factory,
            outcome_projector=projector,
            attempt_executor=executor,
            worker_identity_digest=worker_identity,
            checker_identity_digest=factory.checker_identity_digest,
        )


class _CompilerGuardedFakeComponentBuilder(_FakeComponentBuilder):
    def __init__(
        self,
        toolchain: AdaptiveCodexToolchain,
        runtime: AdaptiveStandardCCxxRuntime,
        *,
        block_started: threading.Event | None = None,
        block_release: threading.Event | None = None,
    ) -> None:
        super().__init__(
            toolchain,
            block_started=block_started,
            block_release=block_release,
        )
        self.runtime = runtime

    def __call__(self, context, node_budget):  # type: ignore[no-untyped-def]
        components = super().__call__(context, node_budget)
        return replace(
            components,
            attempt_executor=AdaptiveCompilerRuntimeGuardedAttemptExecutor(
                delegate=components.attempt_executor,
                runtime=self.runtime,
            ),
        )


class AdaptiveLocalLauncherTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="proofgraph-adaptive-local-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.problem = self.root / "problem.txt"
        self.problem.write_text(
            "Open finite graph problem: prove the specified decomposition.\n",
            encoding="utf-8",
        )
        runtime = self.root / "tools"
        runtime.mkdir()
        tools = {}
        for name in ("python", "shell", "lean", "cadical"):
            path = runtime / name
            path.write_bytes(f"synthetic-{name}".encode("ascii"))
            path.chmod(path.stat().st_mode | stat.S_IXUSR)
            tools[name] = path
        self.toolchain = AdaptiveCodexToolchain.capture(
            python_executable=tools["python"],
            shell_executable=tools["shell"],
            lean_executable=tools["lean"],
            cadical_executable=tools["cadical"],
            read_only_runtime_roots=(runtime,),
        )
        self.run_root = self.root / "run"

    def test_default_codex_resolves_project_local_npm_install(self) -> None:
        scope = self.root / "node_modules" / "@openai"
        package = scope / "codex"
        wrapper = package / "bin" / "codex.js"
        wrapper.parent.mkdir(parents=True)
        wrapper.touch()
        relative = Path("codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex")
        hoisted = scope / relative
        hoisted.parent.mkdir(parents=True)
        hoisted.touch()
        with patch("proofgraph_research.adaptive_local.shutil.which", return_value=str(wrapper)):
            self.assertEqual(_default_codex(), hoisted)

            # If npm installed an exact dependency inside the package, use it.
            nested = package / "node_modules" / "@openai" / relative
            nested.parent.mkdir(parents=True)
            nested.touch()
            self.assertEqual(_default_codex(), nested)

    def test_default_outer_bubblewrap_requires_exact_bundled_static_helper(
        self,
    ) -> None:
        package = self.root / "native-package"
        codex = package / "bin" / "codex"
        helper = package / "codex-resources" / "bwrap"
        codex.parent.mkdir(parents=True)
        helper.parent.mkdir(parents=True)
        codex.write_bytes(b"codex")
        helper.write_bytes(b"bwrap")
        codex.chmod(0o755)
        helper.chmod(0o755)
        self.assertEqual(_default_outer_bubblewrap(codex), helper)

        helper.chmod(0o644)
        with self.assertRaisesRegex(AdaptiveLocalLaunchError, "bundled outer"):
            _default_outer_bubblewrap(codex)

        helper.unlink()
        helper.mkdir()
        with self.assertRaisesRegex(AdaptiveLocalLaunchError, "bundled outer"):
            _default_outer_bubblewrap(codex)
        helper.rmdir()
        target = self.root / "other-bwrap"
        target.write_bytes(b"other")
        target.chmod(0o755)
        helper.symlink_to(target)
        with self.assertRaisesRegex(AdaptiveLocalLaunchError, "bundled outer"):
            _default_outer_bubblewrap(codex)

    def test_scope_admission_multiplies_ram_and_swap_by_parallel_nodes(self) -> None:
        systemd_run = shutil.which("systemd-run")
        systemctl = shutil.which("systemctl")
        controllers_path = Path("/sys/fs/cgroup/cgroup.controllers")
        if (
            systemd_run is None
            or systemctl is None
            or not Path("/run/systemd/system").is_dir()
            or not controllers_path.is_file()
            or not {"memory", "pids"}.issubset(
                controllers_path.read_text(encoding="ascii").split()
            )
        ):
            self.skipTest("systemd cgroup-v2 admission boundary is unavailable")
        gib = 1024**3
        scope = CodexSystemdScopeConfig(
            systemd_run_executable=Path(systemd_run).resolve(strict=True),
            systemctl_executable=Path(systemctl).resolve(strict=True),
            memory_high_bytes=3 * gib,
            memory_max_bytes=4 * gib,
            memory_swap_max_bytes=2 * gib,
            tasks_max=64,
        )
        with (
            patch("proofgraph_research.adaptive_local.os.geteuid", return_value=1000),
            self.assertRaisesRegex(AdaptiveLocalLaunchError, "root system manager"),
        ):
            _require_scope_host_capacity(
                scope,
                maximum_parallel_nodes=2,
                host_memory_reserve_bytes=gib,
            )
        root_euid = patch(
            "proofgraph_research.adaptive_local.os.geteuid",
            return_value=0,
        )
        root_euid.start()
        self.addCleanup(root_euid.stop)
        exact = {
            "MemTotal": 9 * gib,
            "MemAvailable": 9 * gib,
            "SwapTotal": 4 * gib,
            "SwapFree": 4 * gib,
        }
        with patch(
            "proofgraph_research.adaptive_local._linux_memory_info",
            return_value=exact,
        ):
            _require_scope_host_capacity(
                scope,
                maximum_parallel_nodes=2,
                host_memory_reserve_bytes=gib,
            )
        for field, message in (
            ("MemAvailable", "MemAvailable"),
            ("SwapTotal", "host swap"),
            ("SwapFree", "SwapFree"),
        ):
            insufficient = dict(exact)
            insufficient[field] -= 1
            with self.subTest(field=field):
                with (
                    patch(
                        "proofgraph_research.adaptive_local._linux_memory_info",
                        return_value=insufficient,
                    ),
                    self.assertRaisesRegex(AdaptiveLocalLaunchError, message),
                ):
                    _require_scope_host_capacity(
                        scope,
                        maximum_parallel_nodes=2,
                        host_memory_reserve_bytes=gib,
                    )

    def test_default_builder_uses_captured_native_gcc_for_lean_on_both_architectures(
        self,
    ) -> None:
        native_root = self.root / "tools"
        compiler = native_root / "gcc-13"
        cxx_compiler = native_root / "g++-13"
        for executable in (compiler, cxx_compiler):
            executable.write_bytes(b"synthetic-native-gcc-13")
            executable.chmod(0o755)
        args = _parser().parse_args(("--run-root", str(self.run_root)))
        args.worker_platform = "linux"
        args.systemd_slice = "proofgraph-benchmark-baseline.slice"
        for name in ("codex", "bubblewrap", "python", "shell", "lean", "cadical"):
            setattr(args, name, native_root / "python")
        args.codex_home = self.root

        for linux_profile, architecture in (
            ("linux-x86_64", "x86_64"),
            ("linux-arm64", "aarch64"),
        ):
            with self.subTest(linux_profile=linux_profile):
                args.linux_profile = linux_profile
                compiler_runtime = AdaptiveStandardCCxxRuntime(
                    c_compiler=compiler,
                    cxx_compiler=cxx_compiler,
                    model_read_only_roots=(native_root,),
                    identity_digest=digest(f"native-gcc-13-{architecture}"),
                    architecture=architecture,
                )
                with (
                    patch("proofgraph_research.adaptive_local._which", return_value=args.python),
                    patch("proofgraph_research.model_client.qualify_codex_cli", return_value=("0.160.0", True)),
                    patch("proofgraph_research.adaptive_local._require_scope_host_capacity"),
                    patch(
                        "proofgraph_research.adaptive_linux_platform."
                        "AdaptiveLinuxPlatformProfile.require_current_host"
                    ),
                    patch(
                        "proofgraph_research.adaptive_linux_platform."
                        "AdaptiveLinuxPlatformProfile.require_executable"
                    ) as qualify,
                    patch.object(
                        AdaptiveStandardCCxxRuntime,
                        "capture_host_gcc",
                        return_value=compiler_runtime,
                    ) as capture,
                    patch(
                        "proofgraph_research.adaptive_local._prepare_lean_runtime",
                        return_value=(native_root / "lean", native_root, native_root, ()),
                    ) as prepare,
                    patch(
                        "proofgraph_research.adaptive_local.AdaptiveLocalLiveComponentBuilder"
                    ) as construct,
                    patch(
                        "proofgraph_research.adaptive_local.verify_nested_standard_c_cxx_runtime"
                    ) as verify,
                ):
                    builder = default_live_component_builder(args)

                self.assertIs(builder, construct.return_value)
                capture.assert_called_once_with(architecture=architecture)
                qualify.assert_any_call(compiler)
                prepare.assert_called_once_with(
                    args.lean, compiler=compiler, linux_profile=linux_profile,
                )
                self.assertEqual(construct.call_args.kwargs["lean_runtime_compiler"], compiler)
                self.assertEqual(
                    construct.call_args.kwargs["process_scope"].systemd_slice,
                    "proofgraph-benchmark-baseline.slice",
                )
                self.assertIs(
                    construct.call_args.kwargs["standard_c_cxx_runtime"], compiler_runtime,
                )
                self.assertIn(
                    (compiler_runtime.profile, compiler_runtime.identity_digest),
                    construct.call_args.kwargs["runtime_identities"],
                )
                verify.assert_called_once()
                self.assertIs(verify.call_args.kwargs["runtime"], compiler_runtime)

    def test_host_default_builder_binds_safe_nested_sandbox_and_lean_launcher(
        self,
    ) -> None:
        if any(
            shutil.which(command) is None
            for command in (
                "bash",
                "bwrap",
                "cadical",
                "c++",
                "cc",
                "codex",
                "elan",
                "g++",
                "gcc",
                "ldd",
                "python3",
            )
        ):
            self.skipTest("live adaptive toolchain is unavailable on this host")
        args = _parser().parse_args(
            (
                "--run-root", (self.root / "unused-live-run").as_posix(),
                # Inspect host bindings without claiming a newly installed CLI
                # version is qualified to start a paid campaign.
                "--preflight-only",
                "--node-memory-high-bytes", str(1024**3),
                "--node-memory-bytes", str(2 * 1024**3),
                "--node-swap-bytes", "0",
                "--host-memory-reserve-bytes", str(1024**3),
                "--linux-profile",
                "linux-arm64" if os.uname().machine in ("aarch64", "arm64") else "linux-x86_64",
            )
        )
        builder = default_live_component_builder(args)
        lean = next(tool for tool in builder.toolchain.tools if tool.name == "lean")
        self.assertEqual(
            lean.executable_path,
            builder.lean_launcher_root / "bin" / "lean",
        )
        self.assertEqual(
            builder.toolchain.command_search_paths[0],
            builder.lean_launcher_root / "bin",
        )
        self.assertIn(
            builder.lean_launcher_root,
            builder.toolchain.read_only_runtime_roots,
        )
        self.assertIn(
            builder.lean_toolchain_root,
            builder.toolchain.read_only_runtime_roots,
        )
        self.assertIn(Path("/bin"), builder.isolation_read_only_paths)
        self.assertIn(Path("/lib"), builder.isolation_read_only_paths)
        compiler_runtime = builder.standard_c_cxx_runtime
        self.assertIn(Path("/usr/include"), compiler_runtime.model_read_only_roots)
        self.assertTrue(
            any(
                "/libexec/gcc/" in root.as_posix()
                for root in compiler_runtime.model_read_only_roots
            )
        )
        for root in compiler_runtime.model_read_only_roots:
            self.assertIn(root, builder.toolchain.read_only_runtime_roots)
            self.assertTrue(
                any(
                    root == outer or outer in root.parents
                    for outer in builder.isolation_read_only_paths
                )
            )
        system_bwrap = Path(shutil.which("bwrap") or "").resolve(strict=True)
        self.assertTrue(
            any(
                system_bwrap == root or root in system_bwrap.parents
                for root in builder.isolation_read_only_paths
            )
        )
        self.assertFalse(
            any(
                builder.bubblewrap_executable == root
                or root in builder.bubblewrap_executable.parents
                for root in builder.isolation_read_only_paths
            )
        )
        profiles = {profile for profile, _digest in builder.runtime_identities}
        self.assertIn(ADAPTIVE_STANDARD_C_CXX_RUNTIME_PROFILE, profiles)
        self.assertIn(
            "proofgraph.spiders.research.lean-role-launcher-runtime/1",
            profiles,
        )
        self.assertIn(
            "proofgraph.spiders.research.pinned-lean-toolchain-runtime/1",
            profiles,
        )

    def test_real_live_component_builder_wires_outer_runtime_guard(self) -> None:
        live_root = self.root / "synthetic-live-builder"
        model_root = live_root / "model-runtime"
        client_root = live_root / "client-runtime"
        codex_home = live_root / "codex-home"
        for directory in (model_root, client_root, codex_home):
            directory.mkdir(parents=True)
        (codex_home / "auth.json").write_bytes(b"{}")

        executables: dict[str, Path] = {}
        for name in (
            "bubblewrap",
            "cadical",
            "codex",
            "g++",
            "gcc",
            "lean",
            "python",
            "shell",
            "systemctl",
            "systemd-run",
        ):
            parent = (
                client_root
                if name in {"bubblewrap", "codex", "systemctl", "systemd-run"}
                else model_root
            )
            executable = parent / name
            executable.write_bytes(f"synthetic-{name}".encode("ascii"))
            executable.chmod(executable.stat().st_mode | stat.S_IXUSR)
            executables[name] = executable
        (model_root / "cc").symlink_to("gcc")
        (model_root / "c++").symlink_to("g++")

        toolchain = AdaptiveCodexToolchain.capture(
            python_executable=executables["python"],
            shell_executable=executables["shell"],
            lean_executable=executables["lean"],
            cadical_executable=executables["cadical"],
            read_only_runtime_roots=(model_root,),
        )
        compiler_runtime = AdaptiveStandardCCxxRuntime(
            c_compiler=executables["gcc"],
            cxx_compiler=executables["g++"],
            model_read_only_roots=(model_root,),
            identity_digest=digest("synthetic-live-compiler-runtime"),
        )
        lean_toolchain_identity = (
            "proofgraph.spiders.research.pinned-lean-toolchain-runtime/1",
            digest("synthetic-live-lean-toolchain"),
        )
        lean_launcher_identity = (
            "proofgraph.spiders.research.lean-role-launcher-runtime/1",
            digest("synthetic-live-lean-launcher"),
        )
        runtime_identities = tuple(
            sorted(
                (
                    lean_toolchain_identity,
                    lean_launcher_identity,
                    (
                        ADAPTIVE_STANDARD_C_CXX_RUNTIME_PROFILE,
                        compiler_runtime.identity_digest,
                    ),
                )
            )
        )

        with (
            patch(
                "proofgraph_research.adaptive_compiler_runtime._capture",
                return_value=(
                    compiler_runtime.model_read_only_roots,
                    compiler_runtime.identity_digest,
                ),
            ),
            patch(
                "proofgraph_research.adaptive_local._spider_live."
                "_lean_toolchain_identity",
                return_value=lean_toolchain_identity,
            ),
            patch(
                "proofgraph_research.adaptive_local.inspect_lean_role_runtime",
                return_value=lean_launcher_identity,
            ),
            patch(
                "proofgraph_research.adaptive_local._require_scope_host_capacity"
            ),
            patch(
                "proofgraph_research.adaptive_linux_platform."
                "AdaptiveLinuxPlatformProfile.require_current_host"
            ),
            patch(
                "proofgraph_research.adaptive_linux_platform."
                "AdaptiveLinuxPlatformProfile.require_executable"
            ),
        ):
            builder = AdaptiveLocalLiveComponentBuilder(
                codex_executable=executables["codex"],
                bubblewrap_executable=executables["bubblewrap"],
                codex_home=codex_home,
                toolchain=toolchain,
                isolation_read_only_paths=tuple(
                    sorted((client_root, model_root), key=lambda path: path.as_posix())
                ),
                lean_toolchain_root=model_root,
                lean_launcher_root=model_root,
                standard_c_cxx_runtime=compiler_runtime,
                runtime_identities=runtime_identities,
                process_scope=CodexSystemdScopeConfig(
                    systemd_run_executable=executables["systemd-run"],
                    systemctl_executable=executables["systemctl"],
                    memory_high_bytes=64 * 1024 * 1024,
                    memory_max_bytes=128 * 1024 * 1024,
                    memory_swap_max_bytes=0,
                    tasks_max=64,
                ),
                maximum_parallel_nodes=2,
                host_memory_reserve_bytes=512 * 1024 * 1024,
            )
            opened = open_adaptive_local_runtime(
                self.config(resume=False),
                builder,
            )
        try:
            executor = opened.components.attempt_executor
            self.assertIs(
                type(executor),
                AdaptiveCompilerRuntimeGuardedAttemptExecutor,
            )
            self.assertIs(type(executor.delegate), CodexCliResearchExecutor)
            self.assertIs(executor.runtime, compiler_runtime)
            self.assertEqual(
                executor.command_search_paths,
                builder.toolchain.command_search_paths,
            )
            self.assertIsNotNone(
                executor.delegate._worker._wall_time_limit_ms,
            )
        finally:
            opened.close()

    def test_resource_cli_defaults_overrides_and_positive_validation(self) -> None:
        parser = _parser()
        base = ("--run-root", self.run_root.as_posix())
        defaults = parser.parse_args(base)
        self.assertFalse(defaults.allow_codex_credits)
        self.assertEqual(defaults.node_wall_time_ms, 5_400_000)
        self.assertEqual(defaults.node_tool_calls, 512)
        self.assertEqual(defaults.node_search_events, 128)
        self.assertEqual(defaults.node_output_bytes, 4 * 1024 * 1024)
        self.assertEqual(defaults.node_memory_high_bytes, 20 * 1024**3)
        self.assertEqual(defaults.node_memory_bytes, 24 * 1024**3)
        self.assertEqual(defaults.node_swap_bytes, 8 * 1024**3)
        self.assertEqual(defaults.node_processes, 2048)
        self.assertIsNone(defaults.node_tool_threads)
        self.assertEqual(defaults.host_memory_reserve_bytes, 4 * 1024**3)
        self.assertEqual(defaults.workers, 1)
        eight = replace(self.config(resume=False), worker_count=8, max_concurrent_nodes=8, max_nodes=16)
        self.assertEqual(eight.worker_count, 8)
        with self.assertRaises(AdaptiveLocalLaunchError):
            replace(eight, worker_count=9)
        self.assertEqual(defaults.max_concurrent, 1)
        self.assertEqual(defaults.run_wall_time_ms, 24 * 60 * 60 * 1000)
        self.assertIsNone(defaults.max_nodes)
        self.assertIsNone(defaults.max_depth)
        self.assertIsNone(defaults.systemd_slice)

        selected = parser.parse_args(
            (
                *base,
                "--node-wall-time-ms",
                "5000000",
                "--node-tool-calls",
                "640",
                "--node-search-events",
                "160",
                "--node-output-bytes",
                "3145728",
                "--node-memory-high-bytes",
                "10737418240",
                "--node-memory-bytes",
                "12884901888",
                "--node-swap-bytes",
                "2147483648",
                "--node-processes",
                "256",
                "--host-memory-reserve-bytes",
                "3221225472",
                "--run-wall-time-ms",
                "700000000",
                "--max-nodes",
                "96",
                "--max-depth",
                "unlimited",
                "--systemd-slice",
                "proofgraph-benchmark-adaptive.slice",
            )
        )
        self.assertEqual(selected.node_wall_time_ms, 5_000_000)
        self.assertEqual(selected.node_tool_calls, 640)
        self.assertEqual(selected.node_search_events, 160)
        self.assertEqual(selected.node_output_bytes, 3 * 1024 * 1024)
        self.assertEqual(selected.node_memory_high_bytes, 10 * 1024**3)
        self.assertEqual(selected.node_memory_bytes, 12 * 1024**3)
        self.assertEqual(selected.node_swap_bytes, 2 * 1024**3)
        self.assertEqual(selected.node_processes, 256)
        self.assertEqual(selected.host_memory_reserve_bytes, 3 * 1024**3)
        self.assertEqual(selected.run_wall_time_ms, 700_000_000)
        self.assertEqual(selected.max_nodes, 96)
        self.assertIsNone(selected.max_depth)
        self.assertEqual(selected.systemd_slice, "proofgraph-benchmark-adaptive.slice")

        for flag in (
            "--node-wall-time-ms",
            "--node-tool-calls",
            "--node-search-events",
            "--node-output-bytes",
            "--node-memory-high-bytes",
            "--node-memory-bytes",
            "--node-processes",
            "--host-memory-reserve-bytes",
            "--run-wall-time-ms",
        ):
            for value in ("0", "-1", "not-an-integer"):
                with self.subTest(flag=flag, value=value):
                    with redirect_stderr(io.StringIO()):
                        with self.assertRaises(SystemExit):
                            parser.parse_args((*base, flag, value))
        for value in ("-1", "not-an-integer"):
            with self.subTest(flag="--node-swap-bytes", value=value):
                with redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit):
                        parser.parse_args((*base, "--node-swap-bytes", value))

    def test_systemd_slice_cli_rejects_invalid_names_and_darwin(self) -> None:
        parser = _parser()
        base = ("--run-root", str(self.run_root))
        for value in ("", "../other.slice", "x.service", "a--b.slice", "a.slice\n"):
            with self.subTest(value=value), redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    parser.parse_args((*base, "--systemd-slice", value))
        args = parser.parse_args((
            *base, "--worker-platform", "darwin-arm64",
            "--systemd-slice", "proofgraph-test.slice",
        ))
        with self.assertRaisesRegex(AdaptiveLocalLaunchError, "only on Linux"):
            default_live_component_builder(args)

    def test_local_resource_bounds_construct_exact_core_node_budget(self) -> None:
        selected = replace(
            self.config(resume=False),
            node_wall_time_ms=ADAPTIVE_CODEX_MAX_WALL_TIME_MS,
            node_tool_calls=1,
            node_search_events=1,
            node_output_bytes=MAX_TOTAL_OUTPUT_BYTES,
        )
        resource = _node_resource_budget(selected.node_budget)
        self.assertEqual(
            resource.max_wall_time_ms,
            ADAPTIVE_CODEX_MAX_WALL_TIME_MS,
        )
        self.assertEqual(resource.max_tool_calls, 1)
        self.assertEqual(resource.max_network_requests, 1)
        self.assertEqual(resource.max_total_output_bytes, MAX_TOTAL_OUTPUT_BYTES)

        for field, value in (
            ("node_wall_time_ms", ADAPTIVE_CODEX_MAX_WALL_TIME_MS + 1),
            ("node_tool_calls", 0),
            ("node_search_events", 0),
            ("node_output_bytes", MAX_TOTAL_OUTPUT_BYTES + 1),
        ):
            with self.subTest(field=field):
                with self.assertRaisesRegex(
                    AdaptiveLocalLaunchError,
                    field,
                ):
                    replace(selected, **{field: value})

    def test_unbounded_local_manifest_and_monotonic_deadline_are_exact(self) -> None:
        wall = [1_000]
        monotonic = [5_000_000_000]
        deadline = AdaptiveRunDeadline(
            1_250,
            wall_clock_ms=lambda: wall[0],
            monotonic_ns=lambda: monotonic[0],
        )
        self.assertEqual(deadline.remaining_ms(), 250)
        wall[0] = 1_100
        monotonic[0] += 100_000_000
        self.assertEqual(deadline.remaining_ms(), 150)
        # A suspended VM may leave CLOCK_MONOTONIC unchanged. The retained
        # absolute Unix deadline still closes the campaign window.
        wall[0] = 9_999
        self.assertEqual(deadline.remaining_ms(), 0)

        builder = _FakeComponentBuilder(self.toolchain)
        config = replace(
            self.config(resume=False),
            max_nodes=None,
            max_depth=None,
        )
        opened = open_adaptive_local_runtime(config, builder)
        try:
            budget = opened.manifest.exploration_budget.to_dict()
            self.assertNotIn("max_nodes", budget)
            self.assertNotIn("max_depth", budget)
            self.assertFalse(
                any(key.startswith("max_total_requested_") for key in budget)
            )
            manifest_bytes = opened.manifest.to_bytes()
            self.assertEqual(
                AdaptiveLocalRunManifest.from_bytes(manifest_bytes).to_bytes(),
                manifest_bytes,
            )
        finally:
            opened.close()

        resumed = open_adaptive_local_runtime(
            replace(config, resume=True),
            builder,
        )
        resumed.close()

    def test_main_wires_resource_cli_into_manifest_bound_config(self) -> None:
        class _Runtime:
            manifest = SimpleNamespace(exploration_digest=digest("cli-exploration"))
            ui_url = "http://127.0.0.1:8785/"
            paths = SimpleNamespace(operator_secret=self.run_root / "operator.token")

            def run(self, *, ready):  # type: ignore[no-untyped-def]
                ready(self)
                return SimpleNamespace(
                    status="interrupted",
                    terminal_nodes=0,
                    materialized_nodes=1,
                )

        argv = (
            "--run-root",
            self.run_root.as_posix(),
            "--problem",
            self.problem.as_posix(),
            "--node-wall-time-ms",
            "5000000",
            "--node-tool-calls",
            "640",
            "--node-search-events",
            "160",
            "--node-output-bytes",
            "3145728",
            "--run-wall-time-ms",
            "700000000",
            "--allow-codex-credits",
        )
        with (
            patch(
                "proofgraph_research.adaptive_local.default_live_component_builder",
                return_value=object(),
            ),
            patch(
                "proofgraph_research.adaptive_local.open_adaptive_local_runtime",
                return_value=_Runtime(),
            ) as opened,
            redirect_stdout(io.StringIO()) as output,
        ):
            self.assertEqual(main(argv), 0)
        config = opened.call_args.args[0]
        self.assertEqual(config.node_wall_time_ms, 5_000_000)
        self.assertEqual(config.node_tool_calls, 640)
        self.assertEqual(config.node_search_events, 160)
        self.assertEqual(config.node_output_bytes, 3 * 1024 * 1024)
        self.assertEqual(config.run_wall_time_ms, 700_000_000)
        self.assertTrue(config.allow_codex_credits)
        rendered = output.getvalue()
        self.assertIn("Operator principal: adaptive-local-operator", rendered)
        self.assertIn(
            f"Operator bearer file: {self.run_root / 'operator.token'}",
            rendered,
        )

    def config(self, *, resume: bool) -> AdaptiveLocalLaunchConfig:
        return AdaptiveLocalLaunchConfig(
            run_root=self.run_root,
            problem_path=self.problem,
            resume=resume,
            worker_count=2,
            max_nodes=4,
            max_depth=3,
            max_children_per_node=2,
            max_concurrent_nodes=2,
            node_wall_time_ms=30_000,
            node_tool_calls=16,
            node_search_events=8,
            node_output_bytes=2 * 1024 * 1024,
            run_wall_time_ms=60_000,
            ui_port=0,
            coordinator_poll_seconds=0.02,
            checkpoint_interval_seconds=0,
        )

    def test_direct_runtime_constructor_keeps_legacy_collaborators_optional(
        self,
    ) -> None:
        signature = __import__("inspect").signature(AdaptiveLocalRuntime)
        for name in (
            "steering",
            "steering_journal",
            "recovery",
            "recovery_registry",
        ):
            with self.subTest(parameter=name):
                self.assertIsNone(signature.parameters[name].default)

    def test_single_node_roots_solve_directly_without_successor_prompting(self) -> None:
        for max_nodes, max_depth in ((1, 3), (4, 0)):
            with self.subTest(max_nodes=max_nodes, max_depth=max_depth):
                config = replace(
                    self.config(resume=False),
                    run_root=self.root / f"direct-{max_nodes}-{max_depth}",
                    worker_count=1,
                    max_concurrent_nodes=1,
                    max_nodes=max_nodes,
                    max_depth=max_depth,
                )
                with open_adaptive_local_runtime(config, _FakeComponentBuilder(self.toolchain)) as runtime:
                    state = runtime.adaptive_journal.resume(runtime.manifest.exploration_digest)
                    node = state.root_node
                    self.assertEqual(node.display_label, "Direct single-node investigation")
                    self.assertIn("Solve the exact root problem directly", node.objective)
                    self.assertIn("revise unsuccessful approaches", node.objective)
                    self.assertIn("check your candidate results internally", node.objective)
                    material = runtime.components.campaign_factory.materialize_with_context(node, ())
                    instruction = material.action.envelope.instruction
                    self.assertIn("Set successor_intents to an empty list", instruction)
                    self.assertNotIn("work belongs in focused successor nodes", instruction)
                    self.assertNotIn("Useful kinds are critic", instruction)
                    self.assertIn("live internet research", instruction)
                    self.assertIn("Python, Lean, CaDiCaL", instruction)
                    self.assertIn("packet_emitter", instruction)
                    self.assertEqual(node.requested_budget, config.node_budget)

    def test_explicit_credit_permission_reaches_runtime_usage_snapshot(self) -> None:
        config = replace(self.config(resume=False), allow_codex_credits=True)
        with open_adaptive_local_runtime(config, _FakeComponentBuilder(self.toolchain)) as runtime:
            self.assertTrue(runtime.usage_monitor.snapshot()["allow_codex_credits"])
        with self.assertRaisesRegex(AdaptiveLocalLaunchError, "allow_codex_credits must be boolean"):
            replace(config, allow_codex_credits=1)

    def test_expandable_root_keeps_adaptive_successor_instructions(self) -> None:
        with open_adaptive_local_runtime(
            self.config(resume=False), _FakeComponentBuilder(self.toolchain)
        ) as runtime:
            state = runtime.adaptive_journal.resume(runtime.manifest.exploration_digest)
            node = state.root_node
            self.assertEqual(node.display_label, "Adaptive root investigation")
            self.assertIn("adaptively propose", node.objective)
            material = runtime.components.campaign_factory.materialize_with_context(node, ())
            self.assertIn("work belongs in focused successor nodes", material.action.envelope.instruction)

    def test_direct_runtime_constructor_recovers_without_steering_authority(
        self,
    ) -> None:
        opened = open_adaptive_local_runtime(
            self.config(resume=False),
            _FakeComponentBuilder(self.toolchain),
        )
        legacy_arguments = {
            "config": opened.config,
            "paths": replace(
                opened.paths,
                recovery=opened.paths.run_root / "legacy-constructor-recovery.sqlite3",
            ),
            "manifest": opened.manifest,
            "ledger": opened.ledger,
            "store": opened.store,
            "broker": opened.broker,
            "fence": opened.fence,
            "control": opened.control,
            "adaptive_journal": opened.adaptive_journal,
            "fleet": opened.fleet,
            "components": opened.components,
            "run_deadline": opened.run_deadline,
            "root_campaign_digest": opened.root_campaign_digest,
            "worker_token": opened.worker_token,
        }
        compatible = None
        try:
            with self.assertRaisesRegex(
                AdaptiveLocalLaunchError,
                "must be supplied together",
            ):
                AdaptiveLocalRuntime(
                    **legacy_arguments,
                    steering=opened.steering,
                )
            compatible = AdaptiveLocalRuntime(**legacy_arguments)
            self.assertIsNone(compatible.steering)
            self.assertTrue(compatible.recovery.gate())
            self.assertEqual(
                tuple(
                    item.phase
                    for item in compatible.recovery_registry.records()
                ),
                ("started", "ready"),
            )
        finally:
            if compatible is not None:
                compatible.recovery.gate.close()
                compatible.recovery_registry.close()
            opened.close()

    def test_root_activation_follows_fenced_recovery(self) -> None:
        events: list[str] = []
        original_recover = CoordinatorRecoveryManager.recover
        original_activate = AdaptiveExplorationCoordinator.activate_ready

        def recover(opened, *args, **kwargs):  # type: ignore[no-untyped-def]
            events.append("recover")
            return original_recover(opened, *args, **kwargs)

        def activate(opened, *args, **kwargs):  # type: ignore[no-untyped-def]
            events.append("activate")
            return original_activate(opened, *args, **kwargs)

        with (
            patch.object(CoordinatorRecoveryManager, "recover", new=recover),
            patch.object(
                AdaptiveExplorationCoordinator,
                "activate_ready",
                new=activate,
            ),
        ):
            runtime = open_adaptive_local_runtime(
                self.config(resume=False),
                _FakeComponentBuilder(self.toolchain),
            )
            runtime.close()

        self.assertEqual(events, ["recover", "activate"])

    def test_fake_full_transport_creates_dynamic_child_and_resumes_settled(self) -> None:
        builder = _FakeComponentBuilder(self.toolchain)
        runtime = open_adaptive_local_runtime(self.config(resume=False), builder)
        ready_urls: list[str] = []

        def observe(opened):  # type: ignore[no-untyped-def]
            ready_urls.append(opened.ui_url)
            with urllib.request.urlopen(
                opened.ui_url + "api/v1/exploration",
                timeout=5,
            ) as response:
                self.assertEqual(response.status, 200)
                self.assertIn(
                    b'"type":"AdaptiveExplorationObservation@1"',
                    response.read(),
                )
            with urllib.request.urlopen(
                opened.ui_url + "api/v1/live-view",
                timeout=5,
            ) as response:
                live = json.loads(response.read())
                self.assertEqual(live["adaptive"]["state"], "ready")
                self.assertEqual(live["fleet"]["state"], "available")
                self.assertTrue(live["run_window"]["configured"])
                self.assertEqual(live["run_window"]["state"], "open")

        result = runtime.run(
            ready=observe,
            install_signal_handlers=False,
        )

        self.assertEqual(result.status, "settled")
        self.assertEqual(result.materialized_nodes, 2)
        self.assertEqual(result.terminal_nodes, 2)
        self.assertEqual(result.campaign_count, 2)
        self.assertEqual(len(builder.boundaries[0].executed), 2)
        self.assertEqual(len(set(builder.boundaries[0].executed)), 2)
        self.assertEqual(len(ready_urls), 1)
        self.assertRegex(ready_urls[0], r"\Ahttp://127\.0\.0\.1:\d+/\Z")

        manifest = AdaptiveLocalRunManifest.from_bytes(
            (self.run_root / "launch.json").read_bytes()
        )
        self.assertEqual(manifest.exploration_digest, result.exploration_digest)
        self.assertNotIn(
            b'"handoff_reserve_nodes"',
            (self.run_root / "launch.json").read_bytes(),
        )
        status = (self.run_root / "status.json").read_text(encoding="utf-8")
        self.assertIn('"status":"settled"', status)
        self.assertNotIn('"handoff_reserve"', status)

        reopened = open_adaptive_local_runtime(self.config(resume=True), builder)
        replayed = reopened.run(install_signal_handlers=False)
        self.assertEqual(replayed.status, "settled")
        self.assertEqual(replayed.exploration_digest, result.exploration_digest)
        self.assertEqual(builder.boundaries[1].executed, [])
        with self.assertRaisesRegex(
            AdaptiveLocalLaunchError,
            "resume configuration differs",
        ):
            open_adaptive_local_runtime(
                replace(
                    self.config(resume=True),
                    node_tool_calls=17,
                ),
                builder,
            )

    def test_live_discovery_channel_is_wired_through_real_local_worker_transport(self):
        from proofgraph_research.discovery_updates import UPDATE_PROVIDER
        observations = []
        test = self
        class MemoryBuilder(_FakeComponentBuilder):
            def __call__(self, context, budget):
                components = super().__call__(context, budget)
                components.campaign_factory.discovery_memory = True
                return components
        original = _DynamicPacketBoundary.run
        def research(boundary, envelope, resolved_inputs):
            provider = UPDATE_PROVIDER.get()
            test.assertIsNotNone(provider)
            try:
                update = provider(0)
            except Exception as exc:
                observations.append(type(exc).__name__ + ":" + str(exc))
                raise
            test.assertTrue(update["available"])
            observations.append(update["cursor"])
            return original(boundary, envelope, resolved_inputs)
        builder = MemoryBuilder(self.toolchain)
        with patch.object(_DynamicPacketBoundary, "run", research):
            result = open_adaptive_local_runtime(self.config(resume=False), builder).run(install_signal_handlers=False)
        self.assertEqual(result.status, "settled", (result, observations))
        self.assertEqual(observations, [0, 1])
        self.assertIsNone(UPDATE_PROVIDER.get())

    def test_deadline_governed_fake_campaign_runs_end_to_end(self) -> None:
        builder = _FakeComponentBuilder(self.toolchain)
        config = replace(
            self.config(resume=False),
            max_nodes=None,
            max_depth=None,
        )
        result = open_adaptive_local_runtime(config, builder).run(
            install_signal_handlers=False
        )
        self.assertEqual(result.status, "settled")
        self.assertEqual(result.materialized_nodes, 2)
        self.assertEqual(result.terminal_nodes, 2)
        status = json.loads((self.run_root / "status.json").read_bytes())
        self.assertNotIn("handoff_reserve", status)
        manifest = AdaptiveLocalRunManifest.from_bytes(
            (self.run_root / "launch.json").read_bytes()
        )
        self.assertIsNone(manifest.exploration_budget.max_nodes)
        self.assertIsNone(manifest.exploration_budget.max_depth)

    def test_handoff_reserve_cli_manifest_policy_and_resume_are_exact(self) -> None:
        args = _parser().parse_args(
            (
                "--run-root",
                self.run_root.as_posix(),
                "--handoff-reserve-nodes",
                "1",
            )
        )
        self.assertEqual(args.handoff_reserve_nodes, 1)

        reserved = replace(
            self.config(resume=False),
            handoff_reserve_nodes=1,
        )
        self.assertEqual(reserved.exploration_budget.handoff_reserve_nodes, 1)
        with self.assertRaisesRegex(AdaptiveLocalLaunchError, "ordinary nodes"):
            replace(reserved, handoff_reserve_nodes=3)

        builder = _FakeComponentBuilder(self.toolchain)
        runtime = open_adaptive_local_runtime(reserved, builder)
        try:
            self.assertEqual(
                runtime.fleet.adaptive_coordinator.policy.allocation_profile,
                ADAPTIVE_CAUSAL_HANDOFF_RESERVE_ALLOCATION_PROFILE,
            )
            self.assertEqual(
                runtime.manifest.exploration_budget.handoff_reserve_nodes,
                1,
            )
            manifest_payload = (self.run_root / "launch.json").read_bytes()
            self.assertIn(b'"handoff_reserve_nodes":1', manifest_payload)
            runtime._write_status("running")
            status = json.loads((self.run_root / "status.json").read_bytes())
            self.assertEqual(
                status["handoff_reserve"],
                {
                    "ordinary_node_limit": 3,
                    "remaining": 1,
                    "reserved_nodes": 1,
                    "used": 0,
                },
            )
        finally:
            runtime.close()

        with self.assertRaisesRegex(
            AdaptiveLocalLaunchError,
            "resume configuration differs",
        ):
            open_adaptive_local_runtime(
                self.config(resume=True),
                builder,
            )

    def test_fresh_refuses_nonempty_root_and_resume_rejects_problem_change(self) -> None:
        builder = _FakeComponentBuilder(self.toolchain)
        self.run_root.mkdir()
        (self.run_root / "unrelated").write_text("keep me", encoding="utf-8")
        with self.assertRaisesRegex(AdaptiveLocalLaunchError, "not empty"):
            open_adaptive_local_runtime(self.config(resume=False), builder)
        self.assertEqual(
            (self.run_root / "unrelated").read_text(encoding="utf-8"),
            "keep me",
        )

        other_run = self.root / "other-run"
        original = self.run_root
        self.run_root = other_run
        runtime = open_adaptive_local_runtime(self.config(resume=False), builder)
        runtime.run(install_signal_handlers=False)
        self.problem.write_text("Different graph problem.\n", encoding="utf-8")
        with self.assertRaisesRegex(AdaptiveLocalLaunchError, "differs"):
            open_adaptive_local_runtime(self.config(resume=True), builder)
        self.run_root = original

    def test_delayed_fresh_launcher_cannot_replace_initialized_run(self) -> None:
        self.run_root.mkdir()
        initial_checks = threading.Barrier(2)
        first_closed = threading.Event()
        seen_threads: set[str] = set()
        seen_lock = threading.Lock()
        original_iterdir = Path.iterdir
        original_acquire = CoordinatorFence.acquire
        results: dict[str, object] = {}

        def synchronized_iterdir(path: Path):  # type: ignore[no-untyped-def]
            name = threading.current_thread().name
            if path == self.run_root:
                with seen_lock:
                    first = name not in seen_threads
                    if first:
                        seen_threads.add(name)
                if first:
                    initial_checks.wait(timeout=10)
                    # Both contenders observed the same empty directory before
                    # either created its bootstrap roots.
                    return iter(())
            return original_iterdir(path)

        def delayed_acquire(path, *args, **kwargs):  # type: ignore[no-untyped-def]
            if threading.current_thread().name == "stale-fresh-b":
                if not first_closed.wait(timeout=10):
                    raise AssertionError("winning fresh launcher did not close")
            return original_acquire(path, *args, **kwargs)

        def open_named(name: str) -> None:
            runtime = None
            try:
                runtime = open_adaptive_local_runtime(
                    self.config(resume=False),
                    _FakeComponentBuilder(self.toolchain),
                )
                results[name] = runtime.manifest
            except BaseException as exc:  # pragma: no cover - asserted below
                results[name] = exc
            finally:
                if runtime is not None:
                    runtime.close()
                if name == "a":
                    first_closed.set()

        with (
            patch.object(Path, "iterdir", synchronized_iterdir),
            patch(
                "proofgraph_research.adaptive_local.CoordinatorFence.acquire",
                side_effect=delayed_acquire,
            ),
        ):
            winner = threading.Thread(target=open_named, args=("a",), name="fresh-a")
            delayed = threading.Thread(
                target=open_named,
                args=("b",),
                name="stale-fresh-b",
            )
            winner.start()
            delayed.start()
            winner.join(timeout=20)
            delayed.join(timeout=20)

        self.assertFalse(winner.is_alive())
        self.assertFalse(delayed.is_alive())
        self.assertIs(type(results.get("a")), AdaptiveLocalRunManifest)
        self.assertIs(type(results.get("b")), AdaptiveLocalLaunchError)
        retained = AdaptiveLocalRunManifest.from_bytes(
            (self.run_root / "launch.json").read_bytes()
        )
        self.assertEqual(retained, results["a"])

    def test_resume_rejects_changed_live_worker_identity(self) -> None:
        original = _FakeComponentBuilder(
            self.toolchain,
            worker_identity_label="worker-with-standard-c-cxx-runtime-a",
        )
        open_adaptive_local_runtime(
            self.config(resume=False), original
        ).run(install_signal_handlers=False)

        changed = _FakeComponentBuilder(
            self.toolchain,
            worker_identity_label="worker-with-standard-c-cxx-runtime-b",
        )
        with self.assertRaisesRegex(
            AdaptiveLocalLaunchError,
            "resume configuration differs",
        ):
            open_adaptive_local_runtime(self.config(resume=True), changed)

    def test_failed_adaptive_terminal_is_not_reported_as_settled(self) -> None:
        builder = _FakeComponentBuilder(
            self.toolchain,
            worker_failure=True,
        )
        runtime = open_adaptive_local_runtime(self.config(resume=False), builder)

        result = runtime.run(install_signal_handlers=False)

        self.assertEqual(result.status, "failed")
        self.assertEqual(result.materialized_nodes, 1)
        self.assertEqual(result.terminal_nodes, 1)
        status = json.loads((self.run_root / "status.json").read_bytes())
        self.assertEqual(status["status"], "failed")
        self.assertTrue(status["diagnostic"].startswith("adaptive_node_failures:1:"))

    def test_compiler_runtime_drift_stops_before_worker_and_node_terminal(
        self,
    ) -> None:
        runtime_root = self.root / "synthetic-c-runtime"
        runtime_root.mkdir()
        compilers: list[Path] = []
        for name in ("gcc", "g++"):
            compiler = runtime_root / name
            compiler.write_bytes(f"synthetic-{name}".encode("ascii"))
            compiler.chmod(compiler.stat().st_mode | stat.S_IXUSR)
            compilers.append(compiler)
        compiler_runtime = AdaptiveStandardCCxxRuntime(
            c_compiler=compilers[0],
            cxx_compiler=compilers[1],
            model_read_only_roots=(runtime_root,),
            identity_digest=digest("captured-synthetic-c-runtime"),
        )
        builder = _CompilerGuardedFakeComponentBuilder(
            self.toolchain,
            compiler_runtime,
        )
        runtime = open_adaptive_local_runtime(
            self.config(resume=False),
            builder,
        )

        changed = digest("drifted-synthetic-c-runtime")
        with (
            patch(
                "proofgraph_research.adaptive_compiler_runtime._capture",
                return_value=(compiler_runtime.model_read_only_roots, changed),
            ),
            patch(
                "proofgraph_research.adaptive_linux_platform."
                "AdaptiveLinuxPlatformProfile.require_current_host"
            ),
        ):
            result = runtime.run(install_signal_handlers=False)

        self.assertEqual(result.status, "failed")
        self.assertEqual(result.materialized_nodes, 1)
        self.assertEqual(result.terminal_nodes, 0)
        self.assertEqual(builder.boundaries[0].executed, [])
        status = json.loads((self.run_root / "status.json").read_bytes())
        self.assertEqual(status["status"], "failed")
        self.assertEqual(status["diagnostic"], AdaptiveCompilerRuntimeError.__name__)

    def test_postflight_compiler_drift_during_drain_is_failed_without_completion(
        self,
    ) -> None:
        runtime_root = self.root / "postflight-c-runtime"
        runtime_root.mkdir()
        compilers: list[Path] = []
        for name in ("gcc", "g++"):
            compiler = runtime_root / name
            compiler.write_bytes(f"synthetic-{name}".encode("ascii"))
            compiler.chmod(compiler.stat().st_mode | stat.S_IXUSR)
            compilers.append(compiler)
        compiler_runtime = AdaptiveStandardCCxxRuntime(
            c_compiler=compilers[0],
            cxx_compiler=compilers[1],
            model_read_only_roots=(runtime_root,),
            identity_digest=digest("captured-postflight-c-runtime"),
        )
        started = threading.Event()
        release = threading.Event()
        builder = _CompilerGuardedFakeComponentBuilder(
            self.toolchain,
            compiler_runtime,
            block_started=started,
            block_release=release,
        )
        runtime = open_adaptive_local_runtime(
            self.config(resume=False),
            builder,
        )
        returned: dict[str, object] = {}
        capture_count = 0
        capture_lock = threading.Lock()

        def capture(_c_compiler: Path, _cxx_compiler: Path):
            nonlocal capture_count
            with capture_lock:
                capture_count += 1
                identity = (
                    compiler_runtime.identity_digest
                    if capture_count == 1
                    else digest("drifted-postflight-c-runtime")
                )
            return compiler_runtime.model_read_only_roots, identity

        def run() -> None:
            try:
                returned["result"] = runtime.run(install_signal_handlers=False)
            except BaseException as exc:  # pragma: no cover - assertion reports it
                returned["error"] = exc

        with (
            patch(
                "proofgraph_research.adaptive_compiler_runtime._capture",
                side_effect=capture,
            ),
            patch(
                "proofgraph_research.adaptive_linux_platform."
                "AdaptiveLinuxPlatformProfile.require_current_host"
            ),
        ):
            thread = threading.Thread(target=run, name="adaptive-postflight-drift")
            thread.start()
            self.assertTrue(started.wait(timeout=10), "worker never entered boundary")
            runtime.request_stop()

            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                status_path = self.run_root / "status.json"
                if status_path.is_file() and '"status":"draining"' in (
                    status_path.read_text(encoding="utf-8")
                ):
                    break
                time.sleep(0.02)
            else:
                self.fail("runtime did not expose its draining state")

            release.set()
            thread.join(timeout=10)

        self.assertFalse(thread.is_alive(), "postflight drift did not stop runtime")
        self.assertNotIn("error", returned)
        result = returned["result"]
        self.assertEqual(result.status, "failed")  # type: ignore[union-attr]
        self.assertEqual(result.materialized_nodes, 1)  # type: ignore[union-attr]
        self.assertEqual(result.terminal_nodes, 0)  # type: ignore[union-attr]
        self.assertEqual(capture_count, 2)
        self.assertEqual(len(builder.boundaries[0].executed), 1)

        status = json.loads((self.run_root / "status.json").read_bytes())
        self.assertEqual(status["status"], "failed")
        self.assertEqual(status["diagnostic"], AdaptiveCompilerRuntimeError.__name__)
        self.assertEqual(status["broker"]["completed"], 0)
        self.assertEqual(status["broker"]["acknowledged"], 0)
        self.assertEqual(status["broker"]["leased"], 1)
        spool_directories = tuple(
            (self.run_root / "workers").glob("worker-*/spool")
        )
        self.assertEqual(len(spool_directories), self.config(resume=False).worker_count)
        for spool_directory in spool_directories:
            self.assertEqual(
                tuple(path for path in spool_directory.rglob("*") if path.is_file()),
                (),
            )

    def test_requested_stop_is_durable_and_resume_completes(self) -> None:
        builder = _FakeComponentBuilder(self.toolchain)
        runtime = open_adaptive_local_runtime(self.config(resume=False), builder)
        interrupted = runtime.run(
            ready=lambda opened: opened.request_stop(),
            install_signal_handlers=False,
        )
        self.assertEqual(interrupted.status, "interrupted")
        self.assertIn(
            '"status":"interrupted"',
            (self.run_root / "status.json").read_text(encoding="utf-8"),
        )

        resumed = open_adaptive_local_runtime(self.config(resume=True), builder)
        settled = resumed.run(install_signal_handlers=False)
        self.assertEqual(settled.status, "settled")
        self.assertEqual(settled.materialized_nodes, 2)
        self.assertEqual(settled.terminal_nodes, 2)

    def test_stop_drains_active_worker_before_closing_authority_resources(self) -> None:
        started = threading.Event()
        release = threading.Event()
        builder = _FakeComponentBuilder(
            self.toolchain,
            block_started=started,
            block_release=release,
        )
        runtime = open_adaptive_local_runtime(self.config(resume=False), builder)
        returned: dict[str, object] = {}

        def run() -> None:
            try:
                returned["result"] = runtime.run(install_signal_handlers=False)
            except BaseException as exc:  # pragma: no cover - assertion below reports it
                returned["error"] = exc

        thread = threading.Thread(target=run, name="adaptive-stop-test")
        thread.start()
        self.assertTrue(started.wait(timeout=10), "worker never entered boundary")
        runtime.request_stop()

        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            status = (self.run_root / "status.json").read_text(encoding="utf-8")
            if '"status":"draining"' in status:
                break
            time.sleep(0.02)
        else:
            self.fail("runtime did not expose its draining state")

        self.assertTrue(thread.is_alive())
        self.assertEqual(runtime.broker.counts.leased, 1)
        runtime.fence.require_current()
        runtime.adaptive_journal.resume(runtime.manifest.exploration_digest)

        release.set()
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive(), "graceful worker drain did not finish")
        self.assertNotIn("error", returned)
        result = returned["result"]
        self.assertEqual(result.status, "interrupted")  # type: ignore[union-attr]
        retained_status = json.loads(
            (self.run_root / "status.json").read_text(encoding="utf-8")
        )
        self.assertEqual(retained_status["broker"]["completed"], 0)
        self.assertEqual(retained_status["broker"]["acknowledged"], 1)
        self.assertEqual(result.terminal_nodes, 1)  # type: ignore[union-attr]

        resumed = open_adaptive_local_runtime(self.config(resume=True), builder)
        retained = resumed.adaptive_journal.resume(
            resumed.manifest.exploration_digest
        )
        self.assertEqual(len(retained.materialized_nodes), 1)
        self.assertEqual(len(retained.node_terminals), 1)
        self.assertEqual(len(retained.pending_proposals), 1)
        settled = resumed.run(install_signal_handlers=False)
        self.assertEqual(settled.status, "settled")
        self.assertEqual(settled.terminal_nodes, 2)

    def test_closed_admission_retries_fsynced_completion_without_new_claim(
        self,
    ) -> None:
        started = threading.Event()
        release = threading.Event()
        builder = _FakeComponentBuilder(
            self.toolchain,
            block_started=started,
            block_release=release,
        )
        runtime = open_adaptive_local_runtime(self.config(resume=False), builder)
        returned: dict[str, object] = {}
        completion_calls = 0
        completion_lock = threading.Lock()
        original_complete = DistributedHTTPClient.complete

        def flaky_complete(client, grant, payload):  # type: ignore[no-untyped-def]
            nonlocal completion_calls
            with completion_lock:
                completion_calls += 1
                selected_call = completion_calls
            if selected_call <= 5:
                raise DistributedHTTPError(503, "transport_unavailable")
            return original_complete(client, grant, payload)

        def run() -> None:
            try:
                returned["result"] = runtime.run(install_signal_handlers=False)
            except BaseException as exc:  # pragma: no cover - assertion reports it
                returned["error"] = exc

        with patch.object(DistributedHTTPClient, "complete", new=flaky_complete):
            thread = threading.Thread(target=run, name="adaptive-outbox-drain")
            thread.start()
            self.assertTrue(started.wait(timeout=10), "worker never entered boundary")
            runtime.request_stop()
            release.set()
            thread.join(timeout=15)

        self.assertFalse(thread.is_alive(), "completion-only drain did not finish")
        self.assertNotIn("error", returned)
        result = returned["result"]
        self.assertEqual(result.status, "interrupted")  # type: ignore[union-attr]
        self.assertEqual(result.terminal_nodes, 1)  # type: ignore[union-attr]
        self.assertEqual(completion_calls, 6)
        self.assertEqual(len(builder.boundaries[0].executed), 1)
        pending = tuple(
            (self.run_root / "workers").glob(
                "worker-*/spool/pending/*.completion-outbox.json"
            )
        )
        acknowledged = tuple(
            (self.run_root / "workers").glob(
                "worker-*/spool/acknowledged/durably_completed/"
                "*.completion-outbox.json"
            )
        )
        self.assertEqual(pending, ())
        self.assertEqual(len(acknowledged), 1)
        status = json.loads((self.run_root / "status.json").read_bytes())
        self.assertEqual(status["broker"]["acknowledged"], 1)
        self.assertEqual(status["broker"]["leased"], 0)

    def test_expired_resume_does_not_activate_retained_ready_successor(self) -> None:
        started = threading.Event()
        release = threading.Event()
        builder = _FakeComponentBuilder(
            self.toolchain,
            block_started=started,
            block_release=release,
        )
        runtime = open_adaptive_local_runtime(self.config(resume=False), builder)
        returned: dict[str, object] = {}

        def run() -> None:
            try:
                returned["result"] = runtime.run(install_signal_handlers=False)
            except BaseException as exc:  # pragma: no cover - assertion reports it
                returned["error"] = exc

        thread = threading.Thread(target=run, name="adaptive-expired-resume-seed")
        thread.start()
        self.assertTrue(started.wait(timeout=10), "worker never entered boundary")
        runtime.request_stop()
        release.set()
        thread.join(timeout=10)
        self.assertFalse(thread.is_alive())
        self.assertNotIn("error", returned)

        staging = open_adaptive_local_runtime(self.config(resume=True), builder)
        try:
            decisions = staging.fleet.adaptive_coordinator.resolve_pending(
                staging.manifest.exploration_digest
            )
            self.assertEqual(len(decisions), 1)
            retained = staging.adaptive_journal.resume(
                staging.manifest.exploration_digest
            )
            self.assertEqual(len(retained.materialized_nodes), 2)
            self.assertEqual(len(retained.activations), 1)
        finally:
            staging.close()

        manifest_path = self.run_root / "launch.json"
        manifest = AdaptiveLocalRunManifest.from_bytes(manifest_path.read_bytes())
        expired_manifest = replace(
            manifest,
            deadline_unix_ms=manifest.created_at_unix_ms + 1,
        )
        manifest_path.write_bytes(expired_manifest.to_bytes())

        expired = open_adaptive_local_runtime(self.config(resume=True), builder)
        try:
            retained = expired.adaptive_journal.resume(
                expired.manifest.exploration_digest
            )
            self.assertTrue(expired.run_deadline.expired)
            self.assertEqual(len(retained.materialized_nodes), 2)
            self.assertEqual(len(retained.activations), 1)
            self.assertNotIn(
                retained.materialized_nodes[1].node_digest,
                {item.node_digest for item in retained.activations},
            )
        finally:
            expired.close()

    def test_original_wall_deadline_is_not_extended_by_resume(self) -> None:
        builder = _FakeComponentBuilder(self.toolchain)
        short = self.config(resume=False)
        short = AdaptiveLocalLaunchConfig(
            **{
                field: getattr(short, field)
                for field in short.__dataclass_fields__
                if field != "run_wall_time_ms"
            },
            run_wall_time_ms=1,
        )
        first = open_adaptive_local_runtime(short, builder).run(
            install_signal_handlers=False
        )
        self.assertEqual(first.status, "budget_exhausted")
        self.assertEqual(builder.boundaries[0].executed, [])

        # The resume config's larger run_wall_time_ms is deliberately ignored:
        # deadline_unix_ms is retained in the original immutable manifest.
        replayed = open_adaptive_local_runtime(
            self.config(resume=True), builder
        ).run(install_signal_handlers=False)
        self.assertEqual(replayed.status, "budget_exhausted")
        self.assertEqual(builder.boundaries[1].executed, [])


if __name__ == "__main__":
    unittest.main()
