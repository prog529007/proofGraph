"""Native ARM64/Intel macOS campaign integration; no VM or root manager."""
from dataclasses import dataclass, replace
import os
from pathlib import Path
import shutil
import subprocess
import sys

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from .adaptive_codex import (AdaptiveCodexToolchain, adaptive_darwin_worker_config,
    ADAPTIVE_DEFAULT_MODEL_PROFILE, ADAPTIVE_MODEL_PROFILES, adaptive_model_config)
from .adaptive_codex_worker import AdaptiveCodexWorkerBoundary
from .adaptive_node_campaign import AdaptiveCodexNodeCampaignFactory, AdaptivePacketOutcomeProjector
from .adaptive_packet import AdaptiveResearchPacketChecker
from .codex_executor import CodexCliResearchExecutor
from .codex_worker import CodexCliResearchWorker, CodexFilesystemIsolation
from .darwin_campaign import (DarwinCampaignLimits, compact_roots, native_identity,
                              require_native, require_host_capacity, source_identity, dylib_dependencies, python_runtime)


@dataclass(frozen=True)
class DarwinAttemptGuard:
    delegate: object
    builder: object

    def execute(self, action, resolved_inputs):
        self.builder.require_current_identity()
        result = self.delegate.execute(action, resolved_inputs)
        self.builder.require_current_identity()
        return result


@dataclass(frozen=True, kw_only=True)
class AdaptiveDarwinComponentBuilder:
    platform: str
    codex_executable: Path
    codex_home: Path
    toolchain: AdaptiveCodexToolchain
    read_roots: tuple[Path, ...]
    limits: DarwinCampaignLimits
    maximum_parallel_nodes: int
    host_memory_reserve_bytes: int
    runtime_facts: dict
    critical_executables: tuple[Path, ...]
    research_network: str = "open"
    model_gateway_url: str | None = None
    sdk_root: Path | None = None
    codex_auth_pool: Path | None = None
    model_profile: str = ADAPTIVE_DEFAULT_MODEL_PROFILE

    @property
    def command_search_paths(self):
        # Preserve declared Python/Lean/tool priority, then use the qualified
        # compiler and Git installations before macOS's command shims. Do not
        # expose the user's PATH or an entire Homebrew prefix.
        system_paths = (Path("/usr/bin"), Path("/bin"))
        candidates = (
            *(path for path in self.toolchain.command_search_paths if path not in system_paths),
            *(path.parent for path in self.critical_executables if path.name in {"clang", "git"}),
            *system_paths,
        )
        return tuple(dict.fromkeys(candidates))

    def configure_commands(self, config):
        """Share the exact command environment between qualification and nodes."""
        return replace(config, command_search_paths=self.command_search_paths,
                       darwin_sdk_root=self.sdk_root)

    @property
    def runtime_identities(self):
        return (("proofgraph.research.darwin-campaign-runtime/1",
                 sha256_digest(canonical_json_bytes(self.runtime_facts))),)

    def require_current_identity(self):
        from .adaptive_local import _file_identity
        current = {"host": native_identity(self.platform),
                   "executables": [_file_identity(path) for path in self.critical_executables]}
        if current != self.runtime_facts:
            raise ValueError("Darwin runtime changed; start a new campaign with new identities")
        self.toolchain.__post_init__()
        for path in self.critical_executables:
            require_native(path, current["host"]["machine"])

    def require_launch(self, config):
        if config.research_network != self.research_network:
            raise ValueError("launch and worker research policies differ")
        self.require_current_identity()
        require_host_capacity(self.limits, self.maximum_parallel_nodes, self.host_memory_reserve_bytes)

    def __call__(self, context, node_budget):
        from .adaptive_local import AdaptiveLocalComponents, _source_closure_identity
        from .worker_deadline import parse_deadline_instruction
        self.require_current_identity()
        if self.research_network == "disabled" and node_budget.max_search_events != 0:
            raise ValueError("restricted Darwin research requires zero search allocation")
        isolation = CodexFilesystemIsolation(mode="darwin-seatbelt",
            sandbox_executable=Path("/usr/bin/sandbox-exec"),
            read_only_paths=self.read_roots, codex_home=self.codex_home,
            auth_pool=self.codex_auth_pool)
        worker_config = adaptive_darwin_worker_config(codex_executable=self.codex_executable,
            scratch_root=context.scratch_root, filesystem_isolation=isolation,
            toolchain=self.toolchain, darwin_limits=self.limits, research_network=self.research_network)
        worker_config = self.configure_commands(replace(worker_config, model_gateway_url=self.model_gateway_url))
        worker_config = adaptive_model_config(worker_config, self.model_profile)
        implementation = _source_closure_identity(AdaptiveDarwinComponentBuilder,
            parse_deadline_instruction,
            AdaptiveCodexWorkerBoundary, CodexCliResearchWorker, CodexCliResearchExecutor,
            AdaptiveCodexNodeCampaignFactory)
        policy = {"profile": "proofgraph.research.adaptive-darwin-campaign/1",
                  "platform": self.platform, "runtime": self.runtime_facts,
                  "model": worker_config.model,
                  "limits": self.limits.identity_dict(), "containment": source_identity(),
                  "config": [list(item) for item in worker_config.effective_config],
                  "read_roots": [str(path) for path in self.read_roots],
                  **({"codex_auth_pool": str(self.codex_auth_pool)} if self.codex_auth_pool is not None else {}),
                  "tools": self.toolchain.to_dicts(), "implementation": implementation}
        identity = sha256_digest(canonical_json_bytes(policy))
        factory = AdaptiveCodexNodeCampaignFactory(
            adaptive_journal=context.adaptive_journal, research_journal=context.research_journal,
            toolchain=self.toolchain, worker_identity_digest=identity,
            checker_implementation_identity_digest=_source_closure_identity(AdaptiveResearchPacketChecker),
            sandbox_policy_digest=identity, execution_implementation_identity_digest=implementation,
            max_peak_memory_bytes=self.limits.memory_bytes, research_network=self.research_network,
            research_mode=context.research_mode, deadline_plan=context.deadline_plan)
        projector = AdaptivePacketOutcomeProjector(adaptive_journal=context.adaptive_journal,
            research_journal=context.research_journal, checker_identity_digest=factory.checker_identity_digest,
            successor_budget=node_budget)
        worker = CodexCliResearchWorker(worker_config, environment={},
                                      wall_time_limit_ms=context.run_deadline.remaining_ms)
        executor = CodexCliResearchExecutor(AdaptiveCodexWorkerBoundary(worker),
            worker_identity_digest=identity, store=context.store,
            checkers={factory.checker_identity_digest: factory.checker})
        return AdaptiveLocalComponents(campaign_factory=factory, outcome_projector=projector,
            attempt_executor=DarwinAttemptGuard(executor, self), worker_identity_digest=identity,
            checker_identity_digest=factory.checker_identity_digest)

    def preflight_report(self):
        return {"type": "proofgraph.research.adaptive-darwin-preflight/1",
                "authority_effect": "none", "campaign_started": False,
                "platform": self.platform, "runtime": self.runtime_facts,
                "model_profile": self.model_profile,
                "model": ADAPTIVE_MODEL_PROFILES[self.model_profile][0],
                "reasoning_effort": ADAPTIVE_MODEL_PROFILES[self.model_profile][1],
                "limits": self.limits.identity_dict(),
                "runtime_identities": [{"profile": p, "payload_digest": d}
                                       for p, d in self.runtime_identities]}


def _select_codex(explicit, machine):
    if explicit is not None:
        return explicit.expanduser().resolve(strict=True)
    entry = shutil.which("codex")
    candidates = [Path(entry).resolve(strict=True)] if entry else []
    if entry and candidates[0].name == "codex.js":
        package = candidates.pop().parent.parent
        candidates.extend(package.glob("node_modules/@openai/codex-darwin-*/vendor/*/bin/codex"))
        candidates.extend(package.glob("vendor/*/codex/codex"))
    candidates.extend((Path("/Applications/Codex.app/Contents/Resources/codex"),
                       Path.home() / "Applications/Codex.app/Contents/Resources/codex"))
    for path in candidates:
        if path.is_file():
            from proofgraph.executor_darwin_v2 import _macho_architectures
            if machine in _macho_architectures(path):
                return path.resolve(strict=True)
    raise ValueError("native Codex client not found; pass --codex /absolute/native/codex")


def default_darwin_builder(args, platform):
    from .adaptive_local import _file_identity, _which
    host = native_identity(platform)
    codex = _select_codex(args.codex, host["machine"])
    python = (args.python or Path(sys.executable)).expanduser().resolve(strict=True)
    shell = (args.shell or Path("/bin/bash")).expanduser().resolve(strict=True)
    lean = args.lean
    if lean is None:
        pinned = (Path.home() / ".elan/toolchains" /
                  "leanprover--lean4---v4.32.2/bin/lean")
        lean = pinned if pinned.is_file() else _which("lean")
    lean = lean.expanduser().resolve(strict=True)
    lake = (lean.parent / "lake").resolve(strict=True)
    cadical = (args.cadical or _which("cadical")).expanduser().resolve(strict=True)
    compiler = Path(subprocess.check_output(("/usr/bin/xcrun", "--find", "clang"),
                                            timeout=10).decode().strip()).resolve(strict=True)
    git = Path(subprocess.check_output(("/usr/bin/xcrun", "--find", "git"),
                                       timeout=10).decode().strip()).resolve(strict=True)
    git_helpers = Path(subprocess.check_output((str(git), "--exec-path"), timeout=10,
        env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}).decode().strip()).resolve(strict=True)
    git_https = (git_helpers / "git-remote-https").resolve(strict=True)
    sdk = Path(subprocess.check_output(("/usr/bin/xcrun", "--show-sdk-path"),
                                      timeout=10).decode().strip()).resolve(strict=True)
    auth = (args.codex_home or Path(os.environ.get("CODEX_HOME", str(Path.home() / ".codex")))).expanduser().resolve(strict=True)
    python_roots, extensions = python_runtime(python)
    executables = (codex, python, shell, lean, lake, cadical, compiler, git, git_https,
                   Path("/usr/bin/sandbox-exec"), *extensions)
    dependencies = dylib_dependencies(executables)
    critical = tuple(sorted({*executables, *dependencies}, key=str))
    for path in critical:
        require_native(path, host["machine"])
    # Bind actual tool installations, not a Homebrew prefix or the user's home.
    tool_roots = compact_roots((*python_roots, shell.parent, Path("/usr/bin"), Path("/bin"),
                               lean.parent.parent, cadical.parent,
                               compiler.parent.parent, git.parent, git_helpers, sdk, *args.runtime_root,
                               *(path.parent for path in dependencies)))
    toolchain = AdaptiveCodexToolchain.capture(python_executable=python,
        shell_executable=shell, lean_executable=lean, cadical_executable=cadical,
        read_only_runtime_roots=tool_roots)
    read_roots = compact_roots((*tool_roots, codex.parent))
    builder = AdaptiveDarwinComponentBuilder(platform=platform, codex_executable=codex,
        codex_home=auth, toolchain=toolchain, read_roots=read_roots,
        limits=DarwinCampaignLimits(args.node_memory_bytes, args.node_processes),
        maximum_parallel_nodes=min(args.workers, args.max_concurrent),
        host_memory_reserve_bytes=args.host_memory_reserve_bytes,
        runtime_facts={"host": host, "executables": [_file_identity(p) for p in critical]},
        critical_executables=critical, research_network=args.research_network,
        model_gateway_url=args.model_gateway_url, sdk_root=sdk,
        codex_auth_pool=getattr(args, "codex_auth_pool", None))
    builder = replace(builder, model_profile=args.model_profile)
    builder.require_current_identity()
    require_host_capacity(builder.limits, builder.maximum_parallel_nodes, builder.host_memory_reserve_bytes)
    # Validate the real client configuration and command sandbox without a model call.
    from .darwin_campaign_preflight import qualify_commands
    qualify_commands(builder)
    return builder
