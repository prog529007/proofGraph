"""Native ARM64/Intel macOS campaign integration; no VM or root manager."""
from dataclasses import dataclass, replace
import os
from pathlib import Path
import shutil
import subprocess
import sys

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from .adaptive_codex import (AdaptiveCodexToolchain, adaptive_darwin_worker_config,
    ADAPTIVE_DEFAULT_MODEL_PROFILE, adaptive_model_client, adaptive_model_config,
    adaptive_model_profile_fields)
from .adaptive_codex_worker import AdaptiveCodexWorkerBoundary
from .adaptive_node_campaign import AdaptiveCodexNodeCampaignFactory, AdaptivePacketOutcomeProjector
from .adaptive_packet import AdaptiveResearchPacketChecker
from .codex_executor import CodexCliResearchExecutor
from .codex_worker import CodexCliResearchWorker, CodexFilesystemIsolation
from .model_client import CLAUDE_CLIENT, claude_settings
from .darwin_campaign import (DarwinCampaignLimits, compact_roots, native_identity,
                              require_native, require_host_capacity, source_identity, dylib_dependencies, dylib_link_roots,
                              python_runtime)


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
    # Unresolved Homebrew links the declared tools load libraries through;
    # only the Claude Code client needs them re-opened inside the denied home.
    link_roots: tuple[Path, ...] = ()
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
    large_evidence_file_bytes: int = 0
    large_evidence_total_bytes: int = 0
    native_tool_threads: int | None = None
    # Records whether the Claude command sandbox was qualified by a real,
    # bounded model call on this host; it is reported, never assumed.
    claude_sandbox_live_qualified: bool = False

    @property
    def model_client(self):
        return adaptive_model_client(self.model_profile)

    @property
    def command_search_paths(self):
        # The declared Python comes first, then the qualified compiler and Git
        # installations, then the remaining declared tool directories, then
        # macOS's command shims. Elan's Lean toolchain ships its own clang, so
        # the compiler directory must precede it for `clang` to select the
        # qualified compiler; the Python directory precedes Xcode's, which also
        # ships a python3. Do not expose the user's PATH or a Homebrew prefix.
        system_paths = (Path("/usr/bin"), Path("/bin"))
        python_directory = next(tool.executable_path.parent for tool in self.toolchain.tools
                                if tool.name == "python")
        tool_paths = tuple(path for path in self.toolchain.command_search_paths if path not in system_paths)
        candidates = (
            *(path for path in tool_paths if path == python_directory),
            *(path.parent for path in self.critical_executables if path.name in {"clang", "git"}),
            *(path for path in tool_paths if path != python_directory),
            *system_paths,
        )
        return tuple(dict.fromkeys(candidates))

    def configure_commands(self, config):
        """Share the exact command environment between qualification and nodes."""
        from .native_resources import tool_thread_budget
        return replace(config, command_search_paths=self.command_search_paths,
                       native_tool_threads=(tool_thread_budget(self.maximum_parallel_nodes)
                                            if self.native_tool_threads is None else self.native_tool_threads),
                       darwin_sdk_root=self.sdk_root,
                       large_evidence_file_bytes=self.large_evidence_file_bytes,
                       large_evidence_total_bytes=self.large_evidence_total_bytes)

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
        worker_config = self.worker_config(context.scratch_root)
        from .large_evidence import capture_large_evidence
        from .discovery_memory import memory_bundle
        from .discovery_prompt import discovery_prompt_identity
        from .discovery_updates import build_update
        from .discovery_plan import proof_plan
        from .deadline_synthesis import consolidation_reading_brief
        from .proof_package import bundle_records
        from .discovery_memory_tool import main as evidence_helper
        implementation = _source_closure_identity(AdaptiveDarwinComponentBuilder,
            consolidation_reading_brief,
            memory_bundle, discovery_prompt_identity, bundle_records, evidence_helper, build_update, proof_plan,
            parse_deadline_instruction,
            AdaptiveCodexWorkerBoundary, CodexCliResearchWorker, CodexCliResearchExecutor,
            AdaptiveCodexNodeCampaignFactory, claude_settings, capture_large_evidence)
        policy = {"profile": "proofgraph.research.adaptive-darwin-campaign/1",
                  "platform": self.platform, "runtime": self.runtime_facts,
                  "model": worker_config.model,
                  "large_evidence_retention": {"max_file_bytes": self.large_evidence_file_bytes,
                                               "max_total_bytes": self.large_evidence_total_bytes},
                  "limits": self.limits.identity_dict(), "containment": source_identity(),
                  "config": [list(item) for item in worker_config.effective_config],
                  "read_roots": [str(path) for path in self.read_roots],
                  **({"codex_auth_pool": str(self.codex_auth_pool)} if self.codex_auth_pool is not None else {}),
                  "link_roots": [str(path) for path in self.link_roots],
                  "tools": self.toolchain.to_dicts(), "implementation": implementation}
        if self.model_client == CLAUDE_CLIENT:
            policy.update(model_client=CLAUDE_CLIENT, model_effort=worker_config.model_effort)
        identity = sha256_digest(canonical_json_bytes(policy))
        factory = AdaptiveCodexNodeCampaignFactory(
            adaptive_journal=context.adaptive_journal, research_journal=context.research_journal,
            toolchain=self.toolchain, worker_identity_digest=identity,
            checker_implementation_identity_digest=_source_closure_identity(AdaptiveResearchPacketChecker),
            sandbox_policy_digest=identity, execution_implementation_identity_digest=implementation,
            max_peak_memory_bytes=self.limits.memory_bytes, research_network=self.research_network,
            research_mode=context.research_mode, deadline_plan=context.deadline_plan,
            discovery_memory=context.research_mode == "adaptive",
            model_client=self.model_client, model=worker_config.model, model_effort=worker_config.model_effort)
        projector = AdaptivePacketOutcomeProjector(adaptive_journal=context.adaptive_journal,
            research_journal=context.research_journal, checker_identity_digest=factory.checker_identity_digest,
            successor_budget=node_budget, convergence=context.research_mode == "adaptive")
        worker = CodexCliResearchWorker(worker_config, environment={},
                                      wall_time_limit_ms=context.run_deadline.remaining_ms,
                                      usage_monitor=context.usage_monitor)
        executor = CodexCliResearchExecutor(AdaptiveCodexWorkerBoundary(worker),
            worker_identity_digest=identity, store=context.store,
            checkers={factory.checker_identity_digest: factory.checker})
        return AdaptiveLocalComponents(campaign_factory=factory, outcome_projector=projector,
            attempt_executor=DarwinAttemptGuard(executor, self), worker_identity_digest=identity,
            checker_identity_digest=factory.checker_identity_digest)

    def worker_config(self, scratch_root, *, research_network=None):
        """Compose the exact worker configuration shared by preflight and nodes."""
        network = self.research_network if research_network is None else research_network
        isolation = CodexFilesystemIsolation(mode="darwin-seatbelt",
            sandbox_executable=Path("/usr/bin/sandbox-exec"),
            read_only_paths=self.read_roots, codex_home=self.codex_home,
            auth_pool=self.codex_auth_pool, model_client=self.model_client)
        config = adaptive_darwin_worker_config(codex_executable=self.codex_executable,
            scratch_root=scratch_root, filesystem_isolation=isolation,
            toolchain=self.toolchain, darwin_limits=self.limits, research_network=network,
            model_client=self.model_client,
            # The client sandbox leaves the operator home readable by default;
            # close it and let the workspace and declared roots re-open themselves.
            claude_denied_read_roots=(Path.home().resolve(strict=True),)
            if self.model_client == CLAUDE_CLIENT else (),
            claude_link_read_paths=self.link_roots if self.model_client == CLAUDE_CLIENT else ())
        config = self.configure_commands(replace(config, model_gateway_url=self.model_gateway_url))
        return adaptive_model_config(config, self.model_profile)

    def preflight_report(self):
        model_client, model, effort = adaptive_model_profile_fields(self.model_profile)
        report = {"type": "proofgraph.research.adaptive-darwin-preflight/1",
                  "authority_effect": "none", "campaign_started": False,
                  "platform": self.platform, "runtime": self.runtime_facts,
                  "model_profile": self.model_profile,
                  "model_client": model_client,
                  "model": model,
                  "reasoning_effort": effort,
                  "limits": self.limits.identity_dict(),
                  "runtime_identities": [{"profile": p, "payload_digest": d}
                                         for p, d in self.runtime_identities]}
        if model_client == CLAUDE_CLIENT:
            report["claude_sandbox_live_qualified"] = self.claude_sandbox_live_qualified
            report["link_roots"] = [str(path) for path in self.link_roots]
        return report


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


def _select_claude(explicit, machine):
    from proofgraph.executor_darwin_v2 import _macho_architectures
    if explicit is not None:
        path = explicit.expanduser().resolve(strict=True)
    else:
        entry = shutil.which("claude")
        if entry is None:
            raise ValueError("native Claude Code client not found; pass --claude /absolute/native/claude")
        path = Path(entry).resolve(strict=True)
    if machine not in _macho_architectures(path):
        raise ValueError(f"{path} is not a native {machine} Claude Code executable")
    return path


def default_darwin_builder(args, platform):
    from .adaptive_local import _file_identity, _which, default_claude_home
    host = native_identity(platform)
    model_client = adaptive_model_client(args.model_profile)
    claude = model_client == CLAUDE_CLIENT
    codex = (_select_claude(args.claude, host["machine"]) if claude
             else _select_codex(args.codex, host["machine"]))
    if not claude:
        # Raised as ModelClientError (a ValueError): the launcher may run as
        # __main__, whose AdaptiveLocalLaunchError is a different class.
        from .model_client import qualify_codex_cli
        args.codex_version, args.codex_version_qualified = qualify_codex_cli(
            codex, admit_unqualified=bool(getattr(args, "preflight_only", False)))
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
    if claude:
        auth = (args.claude_home or default_claude_home()).expanduser().resolve(strict=True)
    else:
        auth = (args.codex_home or Path(os.environ.get("CODEX_HOME", str(Path.home() / ".codex")))).expanduser().resolve(strict=True)
    python_roots, extensions = python_runtime(python)
    executables = (codex, python, shell, lean, lake, cadical, compiler, git, git_https,
                   Path("/usr/bin/sandbox-exec"), *extensions)
    dependencies = dylib_dependencies(executables)
    link_roots = dylib_link_roots(executables) if claude else ()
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
        codex_home=auth, toolchain=toolchain, read_roots=read_roots, link_roots=link_roots,
        limits=DarwinCampaignLimits(args.node_memory_bytes, args.node_processes),
        maximum_parallel_nodes=min(args.workers, args.max_concurrent),
        host_memory_reserve_bytes=args.host_memory_reserve_bytes,
        runtime_facts={"host": host, "executables": [_file_identity(p) for p in critical]},
        critical_executables=critical, research_network=args.research_network,
        model_gateway_url=args.model_gateway_url, sdk_root=sdk,
        codex_auth_pool=getattr(args, "codex_auth_pool", None),
        large_evidence_file_bytes=getattr(args, "large_evidence_file_bytes", 0),
        large_evidence_total_bytes=getattr(args, "large_evidence_total_bytes", 0),
        native_tool_threads=getattr(args, "node_tool_threads", None))
    builder = replace(builder, model_profile=args.model_profile)
    builder.require_current_identity()
    require_host_capacity(builder.limits, builder.maximum_parallel_nodes, builder.host_memory_reserve_bytes)
    if claude:
        # Claude Code has no model-free sandbox probe.  The client and its
        # flags are qualified here; the command sandbox is qualified only by
        # an explicit bounded live call, and the report says which happened.
        from .darwin_campaign_preflight import qualify_claude_client
        live = qualify_claude_client(builder, live_probe=bool(getattr(args, "claude_live_preflight", False)))
        return replace(builder, claude_sandbox_live_qualified=live)
    # Validate the real client configuration and command sandbox without a model call.
    from .darwin_campaign_preflight import qualify_commands
    qualify_commands(builder)
    return builder
