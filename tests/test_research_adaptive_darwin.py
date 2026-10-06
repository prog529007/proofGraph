from dataclasses import replace
import json
import os
from pathlib import Path
import socket
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from proofgraph.canonical import sha256_digest
from proofgraph_research.adaptive_codex import AdaptiveCodexToolchain, adaptive_darwin_worker_config
from proofgraph_research.adaptive_darwin import AdaptiveDarwinComponentBuilder, _select_codex
from proofgraph_research.adaptive_local import _file_identity, _parser
from proofgraph_research.codex_worker import CodexCliResearchWorker, CodexFilesystemIsolation
from proofgraph_research.darwin_campaign import (DarwinCampaignLimits, compact_roots,
    native_identity, model_permissions, seatbelt_policy, dylib_dependencies, python_runtime)
from tests import test_research_codex_worker as worker_fixtures


class DarwinSelectionTests(unittest.TestCase):
    def test_command_config_keeps_declared_tools_before_native_utilities(self):
        from tests.test_research_adaptive_codex import AdaptiveCodexFixture
        from proofgraph_research.codex_worker import CodexWorkerConfig, CodexOutputRoleSpec
        fixture = AdaptiveCodexFixture()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        compiler_bin = fixture.root / "xcode-toolchain" / "bin"
        git_bin = fixture.root / "xcode-developer" / "bin"
        compiler_bin.mkdir(parents=True)
        git_bin.mkdir(parents=True)
        builder = object.__new__(AdaptiveDarwinComponentBuilder)
        object.__setattr__(builder, "toolchain", fixture.toolchain)
        object.__setattr__(builder, "critical_executables", (compiler_bin / "clang", git_bin / "git"))
        object.__setattr__(builder, "sdk_root", None)
        object.__setattr__(builder, "maximum_parallel_nodes", 1)
        expected = (*fixture.toolchain.command_search_paths, compiler_bin, git_bin,
                    Path("/usr/bin"), Path("/bin"))
        config = CodexWorkerConfig(codex_executable=fixture.codex,
            scratch_root=fixture.scratch, model="portable-path-fixture",
            output_role_specs=(CodexOutputRoleSpec("research_report", 0, 1),))
        configured = builder.configure_commands(config)
        self.assertEqual(configured.command_search_paths, expected)
        self.assertNotIn(Path("/usr/local/bin"), configured.command_search_paths)
        self.assertNotIn(Path("/opt/homebrew/bin"), configured.command_search_paths)
        expected_path = ":".join(map(str, expected))
        self.assertEqual(json.loads(dict(configured.effective_config)["shell_environment_policy.set.PATH"]), expected_path)
        worker = CodexCliResearchWorker(configured, environment={})
        self.assertEqual(worker._process_environment(fixture.scratch)["PATH"], expected_path)

    def test_explicit_architectures_and_experiment_option(self):
        from proofgraph_research.experiment_adapters import validate_options
        for name in ("darwin-arm64", "darwin-x86_64"):
            args = _parser().parse_args(["--run-root", "/unused", "--worker-platform", name])
            self.assertEqual(args.worker_platform, name)
            validate_options({"adapter": "adaptive", "command": {"argv": ["/bin/true"]},
                              "options": ["--worker-platform", name]})

    def test_model_policy_hides_state_and_preserves_control_inputs(self):
        import tomllib
        policy = tomllib.loads("filesystem=" + model_permissions((Path("/usr/bin"),)))
        roots = policy["filesystem"][":workspace_roots"]
        self.assertEqual(roots[".codex-state"], "deny")
        self.assertEqual(roots["control"], "read")
        self.assertEqual(roots["."], "write")


@unittest.skipUnless(sys.platform == "darwin", "native macOS execution")
class NativeDarwinCampaignTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve(strict=True)
        self.scratch = self.root / "scratch"
        self.scratch.mkdir()
        self.home = self.root / "auth"
        self.home.mkdir()
        (self.home / "auth.json").write_text("{}\n")
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.fake = self.bin / "codex"
        self.fake.write_text(worker_fixtures.FAKE_CODEX.replace("#!/usr/bin/env python3", "#!" + sys.executable))
        self.fake.chmod(0o700)
        self.python = Path(sys.executable).resolve(strict=True)
        self.lean = Path.home() / ".elan/toolchains/leanprover--lean4---v4.32.2/bin/lean"
        if not self.lean.is_file():
            if os.environ.get("PROOFGRAPH_REQUIRE_NATIVE_DARWIN_CAMPAIGN") == "1":
                raise ValueError("native campaign tests require pinned Lean 4.32.2")
            self.skipTest("pinned native Lean runtime is unavailable")
        self.roots = compact_roots((self.bin, Path(sys.base_prefix), Path("/usr/bin"),
                                   Path("/bin"), self.lean.parent.parent,
                                   *(p.parent for p in dylib_dependencies((self.python, *python_runtime(self.python)[1])))))
        self.isolation = CodexFilesystemIsolation(mode="darwin-seatbelt",
            sandbox_executable=Path("/usr/bin/sandbox-exec"), read_only_paths=self.roots,
            codex_home=self.home)
        self.limits = DarwinCampaignLimits(2*1024**3, 64)

    def config(self, fixture):
        from proofgraph_research.codex_worker import CodexWorkerConfig
        return fixture.config(codex_executable=self.fake, scratch_root=self.scratch,
            model="fake-codex-model", filesystem_isolation=self.isolation,
            command_search_paths=(self.python.parent, Path("/usr/bin"), Path("/bin")),
            model_read_only_paths=self.roots, darwin_limits=self.limits,
            retain_scratch=True)

    def test_worker_retains_outputs_and_monitor_receipt(self):
        fixture = worker_fixtures.CodexWorkerTests()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        result = CodexCliResearchWorker(self.config(fixture), environment={}).run(fixture.envelope("success"), fixture.inputs)
        self.assertTrue(result.succeeded, result.telemetry)
        receipt = json.loads((result.scratch_directory / ".darwin-monitor.json").read_bytes())
        self.assertIsNone(receipt["limit"])
        self.assertGreater(receipt["peak_memory_bytes"], 0)
        self.assertTrue((result.scratch_directory / ".codex-state/auth.json").is_file())
        self.assertNotIn("systemd-run", result.invocation_argv)

    def test_gateway_requires_empty_auth_and_disabled_research(self):
        fixture = worker_fixtures.CodexWorkerTests()
        fixture.setUp()
        self.addCleanup(fixture.tearDown)
        config = replace(self.config(fixture), model_gateway_url="http://127.0.0.1:43210/v1/" + "a"*32)
        self.assertEqual(dict(config.effective_config)["model_provider"], '"proofgraph_budget"')
        with self.assertRaises(ValueError):
            replace(config, internet_access=True)
        (self.home / "auth.json").write_text('{"OPENAI_API_KEY":"fixture"}')
        with self.assertRaises(ValueError):
            replace(config)

    def test_outer_policy_denies_other_campaign_files_and_writes(self):
        secret = self.root / "private.txt"
        secret.write_text("not available")
        script = """import pathlib,sys
try: pathlib.Path(sys.argv[1]).read_bytes()
except PermissionError: pass
else: raise AssertionError('private read allowed')
try: pathlib.Path(sys.argv[1]).write_text('changed')
except PermissionError: pass
else: raise AssertionError('private write allowed')
pathlib.Path('allowed').write_text('ok')
"""
        result = subprocess.run(("/usr/bin/sandbox-exec", "-p", seatbelt_policy(self.roots, (self.scratch,)),
                                 str(self.python), "-I", "-S", "-c", script, str(secret)),
                                cwd=self.scratch, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(secret.read_text(), "not available")

    def test_watchdog_enforces_deadline_and_cleans_up_children(self):
        script = "import subprocess,time,pathlib; p=subprocess.Popen(['/bin/sleep','60']); pathlib.Path('child.pid').write_text(str(p.pid)); time.sleep(60)"
        argv = self.limits.wrap_argv((str(self.python), "-I", "-S", "-c", script), self.scratch, 500)
        result = subprocess.run(argv, cwd=self.scratch, capture_output=True, timeout=5, start_new_session=True)
        self.assertEqual(result.returncode, 124, result.stderr)
        self.assertEqual(json.loads((self.scratch / ".darwin-monitor.json").read_bytes())["limit"], "wall-time")
        pid = int((self.scratch / "child.pid").read_text())
        observed = subprocess.run(("/bin/ps", "-p", str(pid), "-o", "stat="), capture_output=True)
        self.assertTrue(observed.returncode != 0 or observed.stdout.strip().startswith(b"Z"), observed.stdout)

    def test_watchdog_enforces_memory_and_workspace_limits(self):
        for name, script, limits in (
            ("memory", "import time; x=bytearray(100*1024**2); time.sleep(10)",
             replace(self.limits, memory_bytes=64*1024**2)),
            ("workspace-bytes", "import pathlib,time; pathlib.Path('large').write_bytes(b'x'*(2*1024**2)); time.sleep(10)",
             replace(self.limits, workspace_bytes=1024**2))):
            with self.subTest(name=name):
                scratch = self.scratch / name
                scratch.mkdir()
                argv = limits.wrap_argv((str(self.python), "-I", "-S", "-c", script), scratch, 5000)
                result = subprocess.run(argv, cwd=scratch, capture_output=True, timeout=8, start_new_session=True)
                self.assertEqual(result.returncode, 124, result.stderr)
                self.assertEqual(json.loads((scratch / ".darwin-monitor.json").read_bytes())["limit"], name)

    def test_watchdog_stops_after_launcher_death(self):
        import signal
        child_script = "import pathlib,os,time; pathlib.Path('child.pid').write_text(str(os.getpid())); time.sleep(30)"
        argv = list(self.limits.wrap_argv((str(self.python), "-I", "-S", "-c", child_script), self.scratch, 10000))
        driver_script = "import os,subprocess,time; argv=" + repr(argv) + "; argv[5]=str(os.getpid()); subprocess.Popen(argv,start_new_session=True); time.sleep(30)"
        driver = subprocess.Popen((str(self.python), "-I", "-S", "-c", driver_script), cwd=self.scratch,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 5
            while not (self.scratch / "child.pid").exists() and time.monotonic() < deadline:
                time.sleep(.02)
            self.assertTrue((self.scratch / "child.pid").exists())
            driver.kill()
            driver.wait()
            receipt = self.scratch / ".darwin-monitor.json"
            while not receipt.exists() and time.monotonic() < deadline:
                time.sleep(.02)
            self.assertEqual(json.loads(receipt.read_bytes())["limit"], "parent-exited")
        finally:
            if driver.poll() is None:
                driver.kill()
            driver.wait()

    def builder(self, codex):
        roots = compact_roots((*self.roots, codex.parent))
        tools = AdaptiveCodexToolchain.capture(python_executable=self.python,
            shell_executable=Path("/bin/bash"), lean_executable=self.lean,
            cadical_executable=Path("/usr/bin/true"), read_only_runtime_roots=tuple(p for p in self.roots if p != self.bin))
        profile = "darwin-" + os.uname().machine
        critical = (self.python, self.lean)
        return AdaptiveDarwinComponentBuilder(platform=profile, codex_executable=codex,
            codex_home=self.home, toolchain=tools, read_roots=roots, limits=self.limits,
            maximum_parallel_nodes=1, host_memory_reserve_bytes=512*1024**2,
            runtime_facts={"host": native_identity(profile), "executables": [_file_identity(p) for p in critical]},
            critical_executables=critical, research_network="disabled")

    def test_installed_client_sandbox_runs_python_and_real_lean_without_model(self):
        from proofgraph_research.darwin_campaign_preflight import qualify_commands
        if not shutil.which("codex") and os.environ.get("PROOFGRAPH_REQUIRE_NATIVE_DARWIN_CAMPAIGN") != "1":
            self.skipTest("native Codex command-sandbox client is unavailable")
        codex = _select_codex(None, os.uname().machine)
        qualify_commands(self.builder(codex))

    def test_installed_claude_client_is_qualified_without_a_model_call(self):
        from proofgraph_research.adaptive_darwin import _select_claude
        from proofgraph_research.darwin_campaign_preflight import qualify_claude_client
        if not shutil.which("claude"):
            self.skipTest("native Claude Code client is unavailable")
        claude = _select_claude(None, os.uname().machine)
        claude_home = self.root / "claude-home"
        claude_home.mkdir(mode=0o700)
        (claude_home / "credentials.json").write_text('{"kind":"api_key","secret":"sk-ant-fixture"}\n')
        from proofgraph_research.darwin_campaign import dylib_link_roots
        links = dylib_link_roots((self.python, *python_runtime(self.python)[1]))
        builder = replace(self.builder(claude), codex_home=claude_home, model_profile="claude-opus-5-low",
                          link_roots=links)
        self.assertFalse(qualify_claude_client(builder, live_probe=False))
        config = builder.worker_config(self.scratch, research_network="disabled")
        self.assertEqual(config.model_client, "claude-code")
        effective = dict(config.effective_config)
        self.assertEqual(effective["sandbox.network.allowedDomains"], "[]")
        self.assertIn(str(Path.home().resolve()), effective["sandbox.filesystem.denyRead"])
        # Links the declared Python loads libraries through are re-opened by
        # their unresolved path inside the denied home and never writable.
        self.assertTrue(all(link.is_symlink() for link in links))
        for link in links:
            self.assertIn(str(link), effective["sandbox.filesystem.allowRead"])
            self.assertIn(str(link), effective["sandbox.filesystem.denyWrite"])
        self.assertEqual(builder.preflight_report()["link_roots"], [str(link) for link in links])
        (claude_home / "credentials.json").write_text("{}\n")
        with self.assertRaises(ValueError):
            qualify_claude_client(builder, live_probe=False)

    def test_claude_campaign_builder_runs_fake_client_with_the_same_boundary(self):
        from proofgraph_research.adaptive_local import AdaptiveLocalLaunchConfig, open_adaptive_local_runtime
        from proofgraph_research.adaptive_packet import AdaptiveResearchPacket, AdaptivePacketStatus, AdaptiveProgressClaim
        digest = sha256_digest(b"fixture")
        packet = AdaptiveResearchPacket(exploration_digest=digest, node_digest=digest,
            child_campaign_digest=digest, node_envelope_digest=digest, target_input_digest=digest,
            context_input_digests=(), status=AdaptivePacketStatus.PROGRESS,
            summary="Deterministic native campaign fixture", progress_claims=(AdaptiveProgressClaim(
                claim_id="fixture", statement="Fixture process ran", basis="Local deterministic test",
                related_input_digests=()),), blockers=(),
            citations=(), workspace_checkpoint_output_digest=None, successor_intents=()).to_dict()
        claude_home = self.root / "claude-home"
        claude_home.mkdir(mode=0o700)
        (claude_home / "credentials.json").write_text('{"kind":"api_key","secret":"sk-ant-fixture"}\n')
        fake = self.bin / "claude"
        fake.write_text("#!" + str(self.python) + "\n" + """import hashlib,json,os,pathlib,sys
sys.stdin.buffer.read()
assert sys.argv[sys.argv.index('--model')+1] == 'claude-opus-5'
assert sys.argv[sys.argv.index('--effort')+1] == 'low'
assert '--bare' not in sys.argv and 'bypassPermissions' not in sys.argv
assert sys.argv[sys.argv.index('--setting-sources')+1] == ''
settings=json.loads(sys.argv[sys.argv.index('--settings')+1])
assert settings['sandbox']['enabled'] and settings['sandbox']['network']['allowedDomains'] == []
assert os.environ['ANTHROPIC_API_KEY'] == 'sk-ant-fixture'
assert pathlib.Path(os.environ['CLAUDE_CONFIG_DIR']).is_dir()
def encode(v): return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def digest(v): return 'sha256:'+hashlib.sha256(v).hexdigest()
request=json.loads(pathlib.Path('control/request.json').read_bytes())
contexts=[]
for item in request['contexts']:
    payload=pathlib.Path(item['path']).read_bytes()
    if payload.startswith(b'{'): contexts.append(json.loads(payload))
binding=next(value for value in contexts if 'child_campaign_digest' in value and 'allowed_dependency_node_digests' in value)
packet=""" + repr(packet) + """
for key in ('exploration_digest','node_digest','child_campaign_digest'): packet[key]=binding[key]
packet['node_envelope_digest']=request['node_envelope_digest']
packet['target_input_digest']=request['target']['digest']
packet['context_input_digests']=sorted(item['digest'] for item in request['contexts'])
payload=encode(packet)
pathlib.Path('outputs/packet.json').write_bytes(payload)
manifest={'schema_version':request['schema_version'],'status':'completed','summary':'fixture',
 'execution_metadata_digest':request['execution_metadata_digest'],
 'outputs':[{'path':'packet.json','role':'research_report','media_type':'application/vnd.proofgraph.adaptive-research-packet+json;version=1',
             'size_bytes':len(payload),'sha256':digest(payload)}]}
print(encode({'type':'assistant','message':{'content':[{'type':'tool_use','id':'toolu_1','name':'Bash','input':{}}]}}).decode())
print(encode({'type':'result','subtype':'success','is_error':False,'total_cost_usd':0.01,'usage':{'input_tokens':10,'output_tokens':5},'structured_output':manifest}).decode())
""")
        fake.chmod(0o700)
        problem = self.root / "problem.txt"
        problem.write_text("SCENARIO=success\\nProve True")
        config = AdaptiveLocalLaunchConfig(run_root=self.root / "claude-campaign", problem_path=problem,
            worker_count=1, max_concurrent_nodes=1, max_nodes=1, max_depth=0,
            research_network="disabled", node_search_events=0, ui_port=0,
            run_wall_time_ms=15000, node_wall_time_ms=3000)
        builder = replace(self.builder(fake), codex_home=claude_home, model_profile="claude-opus-5-low")
        self.assertEqual(builder.preflight_report()["model_client"], "claude-code")
        self.assertFalse(builder.preflight_report()["claude_sandbox_live_qualified"])
        runtime = open_adaptive_local_runtime(config, builder)
        result = runtime.run()
        self.assertEqual(result.status, "settled", result)
        self.assertEqual(result.terminal_nodes, 1)
        resumed = open_adaptive_local_runtime(replace(config, resume=True), builder)
        self.assertEqual(resumed.manifest.worker_identity_digest, runtime.manifest.worker_identity_digest)
        resumed.close()
        from proofgraph_research.adaptive_local import AdaptiveLocalLaunchError
        with self.assertRaises(AdaptiveLocalLaunchError):
            open_adaptive_local_runtime(replace(config, resume=True),
                replace(builder, model_profile="claude-fable-5-1-medium"))

    def test_campaign_builder_runs_fake_agent_and_can_resume(self):
        from proofgraph_research.adaptive_local import AdaptiveLocalLaunchConfig, open_adaptive_local_runtime
        from proofgraph_research.adaptive_packet import AdaptiveResearchPacket, AdaptivePacketStatus, AdaptiveProgressClaim
        from proofgraph.canonical import canonical_json_bytes
        digest = sha256_digest(b"fixture")
        packet = AdaptiveResearchPacket(exploration_digest=digest, node_digest=digest,
            child_campaign_digest=digest, node_envelope_digest=digest, target_input_digest=digest,
            context_input_digests=(), status=AdaptivePacketStatus.PROGRESS,
            summary="Deterministic native campaign fixture", progress_claims=(AdaptiveProgressClaim(
                claim_id="fixture", statement="Fixture process ran", basis="Local deterministic test",
                related_input_digests=()),), blockers=(),
            citations=(), workspace_checkpoint_output_digest=None, successor_intents=()).to_dict()
        self.fake.write_text("#!" + str(self.python) + "\n" + """import hashlib,json,pathlib,sys
sys.stdin.buffer.read()
assert sys.argv[sys.argv.index('--model')+1] == 'gpt-5.6-sol'
assert 'model_reasoning_effort="low"' in sys.argv
def encode(v): return json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def digest(v): return 'sha256:'+hashlib.sha256(v).hexdigest()
request=json.loads(pathlib.Path('control/request.json').read_bytes())
contexts=[]
for item in request['contexts']:
    payload=pathlib.Path(item['path']).read_bytes()
    if payload.startswith(b'{'): contexts.append(json.loads(payload))
binding=next(value for value in contexts if 'child_campaign_digest' in value and 'allowed_dependency_node_digests' in value)
packet=""" + repr(packet) + """
for key in ('exploration_digest','node_digest','child_campaign_digest'): packet[key]=binding[key]
packet['node_envelope_digest']=request['node_envelope_digest']
packet['target_input_digest']=request['target']['digest']
packet['context_input_digests']=sorted(item['digest'] for item in request['contexts'])
payload=encode(packet)
pathlib.Path('outputs/packet.json').write_bytes(payload)
manifest={'schema_version':request['schema_version'],'status':'completed','summary':'fixture',
 'execution_metadata_digest':request['execution_metadata_digest'],
 'outputs':[{'path':'packet.json','role':'research_report','media_type':'application/vnd.proofgraph.adaptive-research-packet+json;version=1',
             'size_bytes':len(payload),'sha256':digest(payload)}]}
pathlib.Path('raw/last-message.json').write_bytes(encode(manifest))
print(encode({'type':'turn.completed','usage':{'input_tokens':10,'output_tokens':5}}).decode())
""")
        problem = self.root / "problem.txt"
        problem.write_text("SCENARIO=success\nProve True")
        config = AdaptiveLocalLaunchConfig(run_root=self.root / "campaign", problem_path=problem,
            worker_count=1, max_concurrent_nodes=1, max_nodes=1, max_depth=0,
            research_network="disabled", node_search_events=0, ui_port=0,
            run_wall_time_ms=15000, node_wall_time_ms=3000)
        builder = replace(self.builder(self.fake), model_profile="gpt-5.6-sol-low")
        runtime = open_adaptive_local_runtime(config, builder)
        result = runtime.run()
        self.assertEqual(result.status, "settled", result)
        self.assertEqual(result.terminal_nodes, 1)
        resumed = open_adaptive_local_runtime(replace(config, resume=True), builder)
        self.assertEqual(resumed.manifest.worker_identity_digest, runtime.manifest.worker_identity_digest)
        resumed.close()
        from proofgraph_research.adaptive_local import AdaptiveLocalLaunchError
        with self.assertRaises(AdaptiveLocalLaunchError):
            open_adaptive_local_runtime(replace(config, resume=True), self.builder(self.fake))
        with self.assertRaises(AdaptiveLocalLaunchError):
            open_adaptive_local_runtime(replace(config, resume=True),
                replace(builder, limits=replace(self.limits, processes=65)))
