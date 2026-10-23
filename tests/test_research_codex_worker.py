from __future__ import annotations

import json
from dataclasses import replace
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchResourceBudget,
    ResearchToolPolicy,
    ResearchWorker,
)
import proofgraph_research.codex_worker as codex_worker_module
from proofgraph_research.codex_worker import (
    CODEX_BUBBLEWRAP_AUTH_MOUNT,
    CODEX_BUBBLEWRAP_FILESYSTEM_POLICY,
    CODEX_BUBBLEWRAP_PERMISSION_PROFILE,
    CODEX_BUBBLEWRAP_RUNTIME_DIRECTORY,
    CODEX_BUBBLEWRAP_RUNTIME_EXECUTABLE,
    CODEX_BUBBLEWRAP_STATE_MOUNT,
    CODEX_BUBBLEWRAP_RIPGREP_MOUNT,
    CODEX_COMMAND_TOOL,
    CODEX_DISABLED_HOSTED_FEATURES,
    CODEX_MANIFEST_SCHEMA_VERSION,
    CODEX_WORKER_PROFILE,
    CODEX_WEB_SEARCH_TOOL,
    CodexCliResearchWorker,
    CodexFilesystemIsolation,
    CodexOutputRoleSpec,
    CodexSystemdScopeConfig,
    CodexWorkerConfig,
    CodexWorkerConfigurationError,
    CodexWorkerExecutionError,
)


FAKE_CODEX = r'''#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time


argv = sys.argv[1:]
prompt = sys.stdin.buffer.read()
match = re.search(rb"SCENARIO=([a-z_]+)", prompt)
scenario = match.group(1).decode("ascii") if match else "success"


def option(name: str) -> str:
    index = argv.index(name)
    return argv[index + 1]


def emit_success_events(*, web_count: int = 0) -> None:
    events = [
        {"type": "thread.started", "thread_id": "fake-thread"},
        {"type": "turn.started"},
    ]
    if web_count:
        for index in range(web_count):
            events.append(
                {
                    "type": "item.started",
                    "item": {"id": f"web-{index}", "type": "web_search"},
                }
            )
    else:
        events.extend(
            [
                {
                    "type": "item.started",
                    "item": {"id": "command-1", "type": "command_execution"},
                },
                {
                    "type": "item.completed",
                    "item": {"id": "command-1", "type": "command_execution"},
                },
            ]
        )
    events.append(
        {
            "type": "turn.completed",
            "usage": {
                "input_tokens": 17,
                "cached_input_tokens": 3,
                "output_tokens": 11,
                "reasoning_output_tokens": 5,
            },
        }
    )
    for event in events:
        print(json.dumps(event, sort_keys=True), flush=True)


def request() -> dict[str, object]:
    return json.loads(Path("control/request.json").read_text(encoding="utf-8"))


def write_manifest(
    *,
    declared_path: str = "candidate.json",
    actual_path: str = "candidate.json",
    digest_override: str | None = None,
    extra_output: bool = False,
    role: str = "proof_memo",
    media_type: str = "application/json",
    duplicate_path: bool = False,
    metadata_digest_override: str | None = None,
    size_override: int | None = None,
) -> None:
    specification = request()
    target = specification["target"]
    contexts = specification["contexts"]
    target_bytes = Path(target["path"]).read_bytes()
    context_bytes = [Path(item["path"]).read_bytes() for item in contexts]
    observed = {
        "argv_has_ephemeral": "--ephemeral" in argv,
        "argv_has_json": "--json" in argv,
        "argv_last_is_stdin": bool(argv) and argv[-1] == "-",
        "context_digests": [
            "sha256:" + hashlib.sha256(payload).hexdigest()
            for payload in context_bytes
        ],
        "prompt_on_stdin": b"SCENARIO=" in prompt,
        "schema_exists": Path(option("--output-schema")).is_file(),
        "target_digest": "sha256:" + hashlib.sha256(target_bytes).hexdigest(),
    }
    payload = json.dumps(observed, sort_keys=True, separators=(",", ":")).encode()
    output = Path("outputs") / actual_path
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(payload)
    if extra_output:
        Path("outputs/undeclared.txt").write_text("extra", encoding="utf-8")
    digest = "sha256:" + hashlib.sha256(payload).hexdigest()
    output_entry = {
        "media_type": media_type,
        "path": declared_path,
        "role": role,
        "sha256": digest_override or digest,
        "size_bytes": len(payload) if size_override is None else size_override,
    }
    document = {
        "execution_metadata_digest": (
            metadata_digest_override
            or specification["execution_metadata_digest"]
        ),
        "outputs": [output_entry, dict(output_entry)] if duplicate_path else [output_entry],
        "schema_version": specification["schema_version"],
        "status": "completed",
        "summary": "fake completed",
    }
    Path(option("--output-last-message")).write_text(
        json.dumps(document, sort_keys=True), encoding="utf-8"
    )


if scenario == "timeout":
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"]
    )
    Path("outputs/child.pid").write_text(str(child.pid), encoding="ascii")
    time.sleep(60)
elif scenario == "cgroup_detached_timeout":
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        start_new_session=True,
    )
    Path("outputs/child.pid").write_text(str(child.pid), encoding="ascii")
    time.sleep(60)
elif scenario == "cgroup_thread_recovery":
    import threading
    release = threading.Event()
    threads = []
    rejected = False
    try:
        for _ in range(96):  # Test scope has a hard 64-task cap, not 96 workers.
            thread = threading.Thread(target=release.wait)
            thread.start()
            threads.append(thread)
    except RuntimeError:
        rejected = True
    finally:
        release.set()
        for thread in threads:
            thread.join()
    if not rejected:
        sys.exit(8)
    # Give the supervisor time to observe the rejection, then continue normally.
    time.sleep(.2)
    emit_success_events()
    write_manifest()
elif scenario == "cgroup_descendant_oom":
    children = [
        subprocess.Popen(
            [
                sys.executable,
                "-c",
                (
                    "import time; time.sleep(0.3); x=bytearray(120*1024*1024); "
                    "[(x.__setitem__(i, 1)) for i in range(0, len(x), 4096)]; "
                    "time.sleep(1)"
                ),
            ]
        )
        for _ in range(2)
    ]
    codes = [child.wait() for child in children]
    print("child-codes=" + ",".join(str(code) for code in codes), file=sys.stderr)
    # Codex remains alive after the killed tool, observes its failure, and has
    # time to adapt before returning a valid node result.  This also exercises
    # the live counter path while the transient cgroup still exists.
    time.sleep(0.3)
    emit_success_events()
    write_manifest()
elif scenario == "live_progress":
    print(json.dumps({"type": "thread.started", "thread_id": "fake-thread"}), flush=True)
    print(json.dumps({"type": "turn.started"}), flush=True)
    print(
        json.dumps(
            {
                "type": "item.started",
                "item": {"id": "command-1", "type": "command_execution"},
            }
        ),
        flush=True,
    )
    time.sleep(1.2)
    print(
        json.dumps(
            {
                "type": "item.completed",
                "item": {"id": "command-1", "type": "command_execution"},
            }
        ),
        flush=True,
    )
    print(json.dumps({"type": "turn.completed"}), flush=True)
    write_manifest()
elif scenario == "stdout_cap":
    os.write(sys.stdout.fileno(), b"x" * (1024 * 1024))
    time.sleep(60)
elif scenario == "stderr_cap":
    os.write(sys.stderr.fileno(), b"e" * (1024 * 1024))
    time.sleep(60)
elif scenario == "event_cap":
    for index in range(100):
        print(json.dumps({"type": "turn.started", "index": index}), flush=True)
    time.sleep(60)
elif scenario == "process_failure":
    print(json.dumps({"type": "turn.failed"}), flush=True)
    print("fake-process-stderr", file=sys.stderr, flush=True)
    sys.exit(7)
elif scenario == "malformed_schema":
    emit_success_events()
    Path(option("--output-last-message")).write_text("{}", encoding="utf-8")
elif scenario == "metadata_digest_mismatch":
    emit_success_events()
    write_manifest(metadata_digest_override="sha256:" + "0" * 64)
elif scenario == "oversized_output":
    write_manifest(size_override=2_159_722)
    emit_success_events()
elif scenario == "path_escape":
    emit_success_events()
    write_manifest(declared_path="../escape", actual_path="candidate.json")
elif scenario == "digest_mismatch":
    emit_success_events()
    write_manifest(digest_override="sha256:" + "0" * 64)
elif scenario == "prefixed_path":
    emit_success_events()
    write_manifest(declared_path="outputs/candidate.json")
elif scenario == "prefixed_digest_mismatch":
    emit_success_events()
    write_manifest(
        declared_path="outputs/candidate.json",
        digest_override="sha256:" + "0" * 64,
    )
elif scenario == "repeated_prefixed_path":
    emit_success_events()
    write_manifest(declared_path="outputs/outputs/candidate.json")
elif scenario == "extra_output":
    emit_success_events()
    write_manifest(extra_output=True)
elif scenario in {"python_bytecode_cache", "nested_python_bytecode_cache"}:
    import py_compile

    emit_success_events()
    path = (
        "proof/verifier.py"
        if scenario == "nested_python_bytecode_cache"
        else "verifier.py"
    )
    write_manifest(declared_path=path, actual_path=path)
    py_compile.compile(str(Path("outputs") / path), doraise=True)
elif scenario == "invalid_role":
    emit_success_events()
    write_manifest(role="Bad Role")
elif scenario == "unknown_role":
    emit_success_events()
    write_manifest(role="counterexample")
elif scenario == "wrong_role_media":
    emit_success_events()
    write_manifest(role="lean_source", media_type="application/json")
elif scenario == "duplicate_path":
    emit_success_events()
    write_manifest(duplicate_path=True)
elif scenario == "symlink_output":
    emit_success_events()
    specification = request()
    Path("outputs/candidate.json").symlink_to("/etc/passwd")
    document = {
        "execution_metadata_digest": specification["execution_metadata_digest"],
        "outputs": [
            {
                "media_type": "application/json",
                "path": "candidate.json",
                "role": "proof_memo",
                "sha256": "sha256:" + "0" * 64,
                "size_bytes": 0,
            }
        ],
        "schema_version": specification["schema_version"],
        "status": "completed",
        "summary": "fake completed",
    }
    Path(option("--output-last-message")).write_text(
        json.dumps(document, sort_keys=True), encoding="utf-8"
    )
elif scenario == "input_tamper":
    target = Path(request()["target"]["path"])
    target.chmod(0o600)
    target.write_bytes(b"tampered")
    emit_success_events()
    write_manifest()
elif scenario == "duplicate_web_search_id":
    print(json.dumps({"type": "thread.started", "thread_id": "fake-thread"}), flush=True)
    print(json.dumps({"type": "turn.started"}), flush=True)
    print(
        '{"type":"item.started","item":{"id":"item-1",'
        '"type":"web_search","id":"exec-1","query":"",'
        '"action":{"type":"other"}}}',
        flush=True,
    )
    print(
        '{"type":"item.completed","item":{"id":"item-1",'
        '"type":"web_search","id":"exec-1","query":"",'
        '"action":{"type":"other"}}}',
        flush=True,
    )
    print(
        json.dumps(
            {
                "type": "turn.completed",
                "usage": {
                    "input_tokens": 17,
                    "cached_input_tokens": 3,
                    "output_tokens": 11,
                    "reasoning_output_tokens": 5,
                },
            }
        ),
        flush=True,
    )
    write_manifest()
elif scenario == "duplicate_command_id":
    print(json.dumps({"type": "thread.started", "thread_id": "fake-thread"}), flush=True)
    print(json.dumps({"type": "turn.started"}), flush=True)
    print(
        '{"type":"item.started","item":{"id":"item-1",'
        '"type":"command_execution","id":"exec-1"}}',
        flush=True,
    )
    print(json.dumps({"type": "turn.completed"}), flush=True)
    write_manifest()
elif scenario == "tool_violation":
    emit_success_events(web_count=1)
    write_manifest()
elif scenario == "network_over_budget":
    emit_success_events(web_count=2)
    write_manifest()
else:
    emit_success_events()
    write_manifest()
'''


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class CodexWorkerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.root = Path(self._temporary.name).resolve()
        self.bin_root = self.root / "bin"
        self.scratch_root = self.root / "scratch"
        self.bin_root.mkdir()
        self.scratch_root.mkdir()
        self.fake_codex = self.bin_root / "codex"
        self.fake_codex.write_text(FAKE_CODEX, encoding="utf-8")
        self.fake_codex.chmod(
            self.fake_codex.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
        )
        self.target = b"exact target bytes"
        self.context = b"exact context bytes"
        self.inputs = {
            sha256_digest(self.target): self.target,
            sha256_digest(self.context): self.context,
        }

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def envelope(
        self,
        scenario: str,
        *,
        tools: tuple[str, ...] = (CODEX_COMMAND_TOOL,),
        wall_time_ms: int = 5_000,
        output_bytes: int = 8_192,
        internet_access: bool = False,
        max_network_requests: int = 0,
    ) -> ResearchNodeEnvelope:
        return ResearchNodeEnvelope(
            node_id="codex-test-node",
            frontier_digest=digest("frontier"),
            target_digest=sha256_digest(self.target),
            context_digests=(sha256_digest(self.context),),
            instruction=f"SCENARIO={scenario}\nPerform the bounded fake task.",
            budget=ResearchResourceBudget(
                max_output_blobs=4,
                max_output_blob_bytes=min(4_096, output_bytes),
                max_total_output_bytes=output_bytes,
                max_wall_time_ms=wall_time_ms,
                max_peak_memory_bytes=1 << 30,
                max_tool_calls=2 if tools else 0,
                max_network_requests=max_network_requests,
            ),
            tool_policy=ResearchToolPolicy(
                sandbox_policy_digest=digest("codex-sandbox-policy"),
                allowed_tool_ids=tools,
            ),
            network_policy=ResearchNetworkPolicy(
                mode="unrestricted" if internet_access else "disabled"
            ),
        )

    def config(self, **changes: object) -> CodexWorkerConfig:
        values: dict[str, object] = {
            "codex_executable": self.fake_codex,
            "model": "fake-codex-model",
            "scratch_root": self.scratch_root,
            "output_role_specs": (
                CodexOutputRoleSpec(
                    role="critique",
                    min_count=0,
                    max_count=2,
                    media_types=("application/json",),
                ),
                CodexOutputRoleSpec(
                    role="lean_source",
                    min_count=0,
                    max_count=4,
                    media_types=("text/plain",),
                ),
                CodexOutputRoleSpec(
                    role="proof_memo",
                    min_count=1,
                    max_count=2,
                    media_types=("application/json",),
                ),
            ),
            "max_wall_time_ms": 5_000,
            "max_total_input_bytes": 64 * 1024,
            "max_prompt_bytes": 256 * 1024,
            "max_stdout_bytes": 64 * 1024,
            "max_stderr_bytes": 64 * 1024,
            "max_event_count": 128,
            "max_event_bytes": 16 * 1024,
            "max_last_message_bytes": 64 * 1024,
            "max_output_file_bytes": 4_096,
            "max_total_output_bytes": 8_192,
            "max_output_entries": 16,
        }
        values.update(changes)
        return CodexWorkerConfig(**values)  # type: ignore[arg-type]

    def live_scope(
        self,
        *,
        memory_high_bytes: int = 128 * 1024 * 1024,
        memory_max_bytes: int = 192 * 1024 * 1024,
    ) -> CodexSystemdScopeConfig:
        systemd_run = shutil.which("systemd-run")
        systemctl = shutil.which("systemctl")
        if (
            os.geteuid() != 0
            or systemd_run is None
            or systemctl is None
            or not Path("/run/systemd/system").is_dir()
            or not Path("/sys/fs/cgroup/cgroup.controllers").is_file()
        ):
            self.skipTest("live root cgroup-v2 systemd scope is unavailable")
        controllers = set(
            Path("/sys/fs/cgroup/cgroup.controllers")
            .read_text(encoding="ascii")
            .split()
        )
        if not {"memory", "pids"}.issubset(controllers):
            self.skipTest("live memory/pids cgroup controllers are unavailable")
        return CodexSystemdScopeConfig(
            systemd_run_executable=Path(systemd_run).resolve(strict=True),
            systemctl_executable=Path(systemctl).resolve(strict=True),
            memory_high_bytes=memory_high_bytes,
            memory_max_bytes=memory_max_bytes,
            memory_swap_max_bytes=0,
            tasks_max=64,
            unit_prefix="proofgraph-codex-test",
        )

    def run_scenario(self, scenario: str, **config: object):
        worker = CodexCliResearchWorker(self.config(**config), environment={})
        return worker.run(self.envelope(scenario), self.inputs)

    def test_tool_thread_defaults_reach_the_actual_model_shell(self):
        worker = CodexCliResearchWorker(self.config(native_tool_threads=3, internet_access=True), environment={})
        argv = worker.build_argv(self.scratch_root)
        for variable in ("OMP_NUM_THREADS", "OPENBLAS_NUM_THREADS", "MKL_NUM_THREADS", "PROOFGRAPH_TOOL_THREADS"):
            self.assertIn(f'shell_environment_policy.set.{variable}="3"', argv)
            self.assertEqual(worker._process_environment(self.scratch_root)[variable], "3")
        self.assertIn('shell_environment_policy.inherit="none"', argv)
        self.assertIn('web_search="live"', argv)

    def test_rejected_thread_creation_is_observed_without_killing_the_agent(self):
        from types import SimpleNamespace
        import sys
        executable = Path(sys.executable).resolve()
        scope = CodexSystemdScopeConfig(systemd_run_executable=executable,
            systemctl_executable=executable, memory_high_bytes=128 * 1024**2,
            memory_max_bytes=256 * 1024**2, memory_swap_max_bytes=0, tasks_max=2048)
        worker = CodexCliResearchWorker(self.config(process_scope=scope), environment={})
        files = tuple(self.root / name for name in ("memory.events", "memory.peak", "memory.swap.peak", "pids.events"))
        for path, value in zip(files, ("oom_kill 0\n", "4096\n", "0\n", "max 1\n")):
            path.write_text(value)
        with mock.patch.object(CodexSystemdScopeConfig, "invocation_unit", return_value="test.scope"), \
             mock.patch.object(worker, "_scope_files", return_value=files), \
             mock.patch.object(worker, "_scope_terminal_facts", return_value=("success", 4096, 0)), \
             mock.patch.object(worker, "_reset_scope"):
            captured = worker._execute_process(
                (str(executable), "-c", "import time; time.sleep(.15); print('agent recovered')"),
                scratch=self.scratch_root, prompt=b"", timeout_ms=2000,
                progress=SimpleNamespace(enabled=False, emit=lambda *a, **k: None))
        self.assertEqual(captured.exit_code, 0)
        self.assertEqual(captured.cgroup_process_limit_hits, 1)
        self.assertNotIn("processes", captured.limits)
        self.assertIn(b"agent recovered", captured.stdout)

    def test_streamed_event_parser_preserves_line_and_error_precedence(self) -> None:
        worker = CodexCliResearchWorker(self.config(), environment={})
        events = (
            b'{"type":"item.started","item":{"id":"b","type":"web_search"}}\r\n'
            b'{"type":"item.completed","item":{"id":"a","type":"command_execution"}}\n'
            b'{"type":"turn.completed","usage":{"input_tokens":1}}\r'
            b'{"type":"turn.completed","usage":{"input_tokens":2,"output_tokens":3}}'
        )
        facts = worker._parse_events(events)
        self.assertEqual(facts.count, 4)
        self.assertEqual(
            facts.tool_ids,
            (CODEX_COMMAND_TOOL, CODEX_WEB_SEARCH_TOOL),
        )
        self.assertEqual(facts.network_requests, 1)
        self.assertEqual(facts.input_tokens, 2)
        self.assertEqual(facts.output_tokens, 3)

        malformed_item = (
            b'{"type":"item.started","item":{}}\n'
            b'{"type":"turn.completed"}'
        )
        with self.assertRaisesRegex(ValueError, "item event is malformed"):
            worker._parse_events(malformed_item)
        with self.assertRaisesRegex(ValueError, "reports failure"):
            worker._parse_events(malformed_item + b'\n{"type":"turn.failed"}')
        with self.assertRaisesRegex(ValueError, "no completed turn"):
            worker._parse_events(b'{"type":"item.started","item":{}}')
        with self.assertRaisesRegex(ValueError, "item event is malformed"):
            worker._parse_events(
                b'{"type":"item.started","item":{}}\n'
                b'{"type":"turn.completed","usage":[]}'
            )
        with self.assertRaisesRegex(ValueError, "event type is missing"):
            worker._parse_events(b'{}\n{"type":"turn.failed"}')

        count_limited = CodexCliResearchWorker(
            self.config(max_event_count=1),
            environment={},
        )
        with self.assertRaisesRegex(ValueError, "event count exceeds"):
            count_limited._parse_events(
                b'{"type":"turn.started"}\n{"type":"turn.failed"}'
            )

    def test_success_uses_stdin_exact_materialization_and_retains_raw_channels(self) -> None:
        result = self.run_scenario("success")

        self.assertTrue(result.succeeded, result.telemetry)
        self.assertEqual(len(result.outputs), 1)
        media_type, payload = result.outputs[0]
        self.assertEqual(media_type, "application/json")
        observed = json.loads(payload)
        self.assertTrue(observed["prompt_on_stdin"])
        self.assertTrue(observed["argv_last_is_stdin"])
        self.assertTrue(observed["argv_has_ephemeral"])
        self.assertTrue(observed["argv_has_json"])
        self.assertTrue(observed["schema_exists"])
        self.assertEqual(observed["target_digest"], sha256_digest(self.target))
        self.assertEqual(
            observed["context_digests"], [sha256_digest(self.context)]
        )

        argv = result.invocation_argv
        self.assertEqual(argv[1], "exec")
        for flag in (
            "--ephemeral",
            "--json",
            "--output-schema",
            "--output-last-message",
            "--ignore-user-config",
            "--ignore-rules",
            "--strict-config",
        ):
            self.assertIn(flag, argv)
        self.assertEqual(argv[argv.index("--sandbox") + 1], "workspace-write")
        self.assertNotIn(
            "--dangerously-bypass-approvals-and-sandbox",
            argv,
        )
        self.assertNotIn("danger-full-access", argv)
        self.assertFalse(any("SCENARIO=success" in item for item in argv))
        self.assertIn(
            "sandbox_workspace_write.network_access=false", argv
        )
        for runner_owned_setting in (
            "agents.enabled=false",
            "features.apps=false",
            "features.skill_mcp_dependency_install=false",
            'shell_environment_policy.set.PATH="/usr/local/bin:/usr/bin:/bin"',
            'web_search="disabled"',
        ):
            self.assertEqual(argv.count(runner_owned_setting), 1)
        self.assertEqual(argv[-1], "-")

        retained = {item.path: item for item in result.retained_artifacts}
        self.assertEqual(tuple(retained), tuple(sorted(retained)))
        self.assertIn("request/envelope.json", retained)
        self.assertIn("request/request.json", retained)
        self.assertIn("request/output-schema.json", retained)
        self.assertIn("request/prompt.txt", retained)
        self.assertIn("raw/events.jsonl", retained)
        self.assertIn("raw/stderr.bin", retained)
        self.assertIn("raw/last-message.json", retained)
        self.assertIn("raw/telemetry.json", retained)
        self.assertIn("outputs/candidate.json", retained)
        self.assertEqual(retained["outputs/candidate.json"].role, "proof_memo")
        self.assertEqual(
            retained["raw/telemetry.json"].payload,
            canonical_json_bytes(result.telemetry.to_dict()),
        )
        self.assertEqual(result.telemetry.tool_calls, 1)
        self.assertEqual(result.telemetry.network_requests, 0)
        self.assertEqual(result.telemetry.input_tokens, 17)
        accounting = json.loads(retained['raw/token-accounting.json'].payload)
        self.assertEqual(accounting['measurements']['input_tokens']['total'], 17)
        self.assertEqual(accounting['measurements']['input_tokens']['known_subtotal'], 17)
        self.assertIsNone(result.scratch_directory)

    def test_progress_callback_reports_live_events_without_affecting_result(self) -> None:
        progress = []
        worker = CodexCliResearchWorker(
            self.config(max_wall_time_ms=3_000),
            environment={},
            progress_sink=progress.append,
        )

        result = worker.run(self.envelope("live_progress"), self.inputs)

        deadline = time.monotonic() + 2
        while (not progress or progress[-1].phase != "finished") and (
            time.monotonic() < deadline
        ):
            time.sleep(0.01)

        self.assertTrue(result.succeeded, result.telemetry)
        self.assertEqual(progress[0].phase, "preparing")
        self.assertEqual(progress[-1].phase, "finished")
        self.assertEqual(
            tuple(item.sequence for item in progress),
            tuple(range(1, len(progress) + 1)),
        )
        live = [item for item in progress if item.phase == "model_running"]
        self.assertTrue(live)
        self.assertTrue(any(item.event_count >= 3 for item in live))
        self.assertTrue(any(item.tool_calls == 1 for item in live))
        self.assertTrue(
            any(item.active_tool_types == ("command_execution",) for item in live)
        )
        self.assertEqual(progress[-1].event_count, result.telemetry.event_count)
        self.assertEqual(progress[-1].tool_calls, result.telemetry.tool_calls)
        self.assertFalse(any(item.authority for item in progress))

        def broken_sink(_item):  # type: ignore[no-untyped-def]
            raise RuntimeError("observer unavailable")

        unaffected = CodexCliResearchWorker(
            self.config(), environment={}, progress_sink=broken_sink
        ).run(self.envelope("success"), self.inputs)
        self.assertTrue(unaffected.succeeded, unaffected.telemetry)

    def test_blocking_progress_sink_cannot_block_worker_execution(self) -> None:
        entered = threading.Event()
        release = threading.Event()
        finished = threading.Event()
        result_box = []
        failure_box = []

        def blocking_sink(_item):  # type: ignore[no-untyped-def]
            entered.set()
            release.wait(10)

        worker = CodexCliResearchWorker(
            self.config(),
            environment={},
            progress_sink=blocking_sink,
        )

        def execute() -> None:
            try:
                result_box.append(worker.run(self.envelope("success"), self.inputs))
            except BaseException as exc:
                failure_box.append(exc)
            finally:
                finished.set()

        run_thread = threading.Thread(target=execute, daemon=True)
        run_thread.start()
        self.assertTrue(entered.wait(2), "progress daemon did not invoke the sink")
        completed_while_sink_blocked = finished.wait(2)
        release.set()
        run_thread.join(timeout=10)

        self.assertTrue(
            completed_while_sink_blocked,
            "observational progress callback blocked worker execution",
        )
        self.assertFalse(run_thread.is_alive())
        self.assertEqual(failure_box, [])
        self.assertEqual(len(result_box), 1)
        self.assertTrue(result_box[0].succeeded, result_box[0].telemetry)

    def test_no_progress_sink_does_no_live_event_observation_work(self) -> None:
        worker = CodexCliResearchWorker(self.config(), environment={})

        with mock.patch.object(
            codex_worker_module,
            "_LiveEventProgress",
            side_effect=AssertionError("disabled progress constructed its live parser"),
        ):
            result = worker.run(self.envelope("success"), self.inputs)

        self.assertTrue(result.succeeded, result.telemetry)

    def test_blocking_live_event_parser_cannot_block_worker_execution(self) -> None:
        entered = threading.Event()
        release = threading.Event()
        finished = threading.Event()
        result_box = []
        failure_box = []
        original_feed = codex_worker_module._LiveEventProgress.feed

        def blocking_feed(parser, chunk):  # type: ignore[no-untyped-def]
            entered.set()
            release.wait(10)
            return original_feed(parser, chunk)

        worker = CodexCliResearchWorker(
            self.config(),
            environment={},
            progress_sink=lambda _item: None,
        )

        def execute() -> None:
            try:
                result_box.append(worker.run(self.envelope("success"), self.inputs))
            except BaseException as exc:
                failure_box.append(exc)
            finally:
                finished.set()

        with mock.patch.object(
            codex_worker_module._LiveEventProgress,
            "feed",
            blocking_feed,
        ):
            run_thread = threading.Thread(target=execute, daemon=True)
            run_thread.start()
            self.assertTrue(entered.wait(2), "live parser daemon saw no stdout")
            completed_while_parser_blocked = finished.wait(2)
            release.set()
            run_thread.join(timeout=10)

        self.assertTrue(
            completed_while_parser_blocked,
            "observational live JSON parsing blocked worker execution",
        )
        self.assertFalse(run_thread.is_alive())
        self.assertEqual(failure_box, [])
        self.assertEqual(len(result_box), 1)
        self.assertTrue(result_box[0].succeeded, result_box[0].telemetry)

    def test_manifest_path_contract_is_explicitly_output_root_relative(self) -> None:
        result = self.run_scenario("success")

        self.assertTrue(result.succeeded, result.telemetry)
        retained = {item.path: item.payload for item in result.retained_artifacts}
        schema = json.loads(retained["request/output-schema.json"])
        path_schema = schema["properties"]["outputs"]["items"]["properties"][
            "path"
        ]
        self.assertEqual(
            path_schema["description"],
            "Canonical POSIX path relative to the outputs/ directory; the value "
            "MUST omit the literal outputs/ prefix (for example, constructor.md).",
        )
        prompt = retained["request/prompt.txt"].decode("utf-8")
        self.assertIn(
            "path is relative to the outputs/ directory: you must write only the\n"
            "suffix after outputs/",
            prompt,
        )
        request = json.loads(retained["request/request.json"])
        self.assertEqual(request["profile"], CODEX_WORKER_PROFILE)
        self.assertEqual(
            CODEX_WORKER_PROFILE,
            "proofgraph.research.codex-cli-worker/4",
        )
        self.assertEqual(CODEX_MANIFEST_SCHEMA_VERSION, 2)

    def test_output_limits_are_effective_visible_and_actionable(self) -> None:
        worker = CodexCliResearchWorker(self.config(), environment={})
        worker.reserve_submission_observation()
        envelope = self.envelope("success")
        result = worker.run(envelope, self.inputs)
        self.assertTrue(result.succeeded, result.telemetry)
        retained = {item.path: item.payload for item in result.retained_artifacts}
        request = json.loads(retained["request/request.json"])
        limits = request["execution_metadata"]["output_limits"]
        self.assertEqual(limits, {"max_entries": 3, "max_file_bytes": 4096,
                                  "max_total_bytes": 4096})
        schema = json.loads(retained["request/output-schema.json"])
        self.assertEqual(schema["properties"]["outputs"]["items"]["properties"]
                         ["size_bytes"]["maximum"], limits["max_file_bytes"])
        self.assertIn(b"Maximum bytes per declared output file: 4096", retained["request/prompt.txt"])
        rejected = self.run_scenario("oversized_output")
        self.assertEqual(rejected.telemetry.status, "invalid_schema")
        self.assertEqual(rejected.telemetry.diagnostic,
                         "invalid-final-message:output-limit:file-bytes:candidate.json:2159722>4096")
        self.assertFalse(rejected.outputs)

    def test_final_manifest_uses_compact_exact_execution_metadata_binding(self) -> None:
        result = self.run_scenario("success")

        self.assertTrue(result.succeeded, result.telemetry)
        retained = {item.path: item.payload for item in result.retained_artifacts}
        request = json.loads(retained["request/request.json"])
        self.assertEqual(
            request["execution_metadata"]["model_command_proc"],
            "denied",
        )
        self.assertNotIn(
            "isolated_proc_self_executable_readable",
            request["execution_metadata"],
        )
        expected_digest = sha256_digest(
            canonical_json_bytes(request["execution_metadata"])
        )
        self.assertEqual(request["execution_metadata_digest"], expected_digest)
        schema = json.loads(retained["request/output-schema.json"])
        self.assertNotIn("execution_metadata", schema["properties"])
        self.assertEqual(
            schema["properties"]["execution_metadata_digest"]["pattern"],
            "^sha256:[0-9a-f]{64}$",
        )
        self.assertEqual(
            schema["properties"]["schema_version"],
            {"type": "integer", "const": CODEX_MANIFEST_SCHEMA_VERSION},
        )
        prompt = retained["request/prompt.txt"].decode("utf-8")
        self.assertIn(
            f"execution_metadata_digest: {expected_digest}",
            prompt,
        )
        self.assertNotIn(
            canonical_json_bytes(request["execution_metadata"]).decode("utf-8"),
            prompt,
        )
        manifest = json.loads(retained["raw/last-message.json"])
        self.assertEqual(manifest["execution_metadata_digest"], expected_digest)
        self.assertNotIn("execution_metadata", manifest)
        self.assertEqual(
            manifest["schema_version"], CODEX_MANIFEST_SCHEMA_VERSION
        )

        mismatched = self.run_scenario("metadata_digest_mismatch")
        self.assertEqual(mismatched.telemetry.status, "invalid_schema")
        self.assertEqual(
            mismatched.telemetry.diagnostic,
            "invalid-final-message:ValueError",
        )
        self.assertEqual(mismatched.outputs, ())

    def test_one_redundant_outputs_prefix_is_canonicalized_before_exact_checks(self) -> None:
        accepted = self.run_scenario("prefixed_path")

        self.assertTrue(accepted.succeeded, accepted.telemetry)
        retained = {item.path: item for item in accepted.retained_artifacts}
        self.assertIn("outputs/candidate.json", retained)
        self.assertNotIn("outputs/outputs/candidate.json", retained)
        raw_manifest = json.loads(retained["raw/last-message.json"].payload)
        self.assertEqual(
            raw_manifest["outputs"][0]["path"],
            "outputs/candidate.json",
        )

        mismatched = self.run_scenario("prefixed_digest_mismatch")
        self.assertEqual(mismatched.telemetry.status, "invalid_manifest")
        self.assertEqual(mismatched.outputs, ())

        repeated = self.run_scenario("repeated_prefixed_path")
        self.assertEqual(repeated.telemetry.status, "invalid_output")
        self.assertEqual(repeated.outputs, ())

    def test_exact_input_binding_implements_vendor_neutral_worker_protocol(self) -> None:
        runner = CodexCliResearchWorker(self.config(), environment={})
        envelope = self.envelope("success")
        captured = []
        worker = runner.bind(envelope, self.inputs, captured.append)

        self.assertIsInstance(worker, ResearchWorker)
        outputs = worker(envelope)

        self.assertEqual(len(outputs), 1)
        self.assertEqual(len(captured), 1)
        self.assertTrue(captured[0].succeeded)
        with self.assertRaisesRegex(CodexWorkerExecutionError, "another envelope"):
            worker(self.envelope("malformed_schema"))

    def test_explicit_python_compile_cache_is_not_a_manifest_deliverable(self) -> None:
        for scenario, path in (
            ("python_bytecode_cache", "verifier.py"),
            ("nested_python_bytecode_cache", "proof/verifier.py"),
        ):
            with self.subTest(scenario=scenario):
                result = self.run_scenario(scenario)
                self.assertTrue(result.succeeded, result.telemetry)
                self.assertEqual(len(result.outputs), 1)
                retained = {item.path for item in result.retained_artifacts}
                self.assertIn(f"outputs/{path}", retained)
                self.assertFalse(any("__pycache__" in item for item in retained))

    def test_python_cache_collection_preserves_safety_and_resource_caps(self) -> None:
        worker = CodexCliResearchWorker(self.config(), environment={})
        output_root = self.root / "outputs"
        cache = output_root / "__pycache__"
        cache.mkdir(parents=True)
        (output_root / "proof.py").write_bytes(b"pass\n")
        bytecode = cache / "proof.cpython-314.pyc"
        bytecode.write_bytes(b"generated-cache")
        caps = {
            "maximum_entries": 3,
            "maximum_file_bytes": 15,
            "maximum_total_bytes": 20,
        }
        self.assertEqual(
            worker._capture_output_tree(output_root, **caps),
            {"proof.py": b"pass\n"},
        )
        for cap, value in (
            ("maximum_entries", 2),
            ("maximum_file_bytes", 14),
            ("maximum_total_bytes", 19),
        ):
            with self.subTest(cap=cap):
                with self.assertRaises(ValueError):
                    worker._capture_output_tree(output_root, **(caps | {cap: value}))

        bytecode.unlink()
        bytecode.symlink_to(output_root / "proof.py")
        with self.assertRaisesRegex(ValueError, "symbolic link"):
            worker._capture_output_tree(output_root, **caps)
        bytecode.unlink()
        os.mkfifo(bytecode)
        with self.assertRaisesRegex(ValueError, "special file"):
            worker._capture_output_tree(output_root, **caps)
        bytecode.unlink()
        cache.rmdir()
        cache.symlink_to(self.scratch_root, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "symbolic link"):
            worker._capture_output_tree(output_root, **caps)

    def test_python_cache_exception_does_not_accept_other_files_or_manifest_paths(self) -> None:
        worker = CodexCliResearchWorker(self.config(), environment={})
        output_root = self.root / "outputs"
        cache = output_root / "__pycache__"
        cache.mkdir(parents=True)
        bytecode = cache / "proof.cpython-314.pyc"
        bytecode.write_bytes(b"cache")
        other_file = cache / "notes.txt"
        other_file.write_bytes(b"not bytecode")
        caps = {
            "maximum_entries": 16,
            "maximum_file_bytes": 4096,
            "maximum_total_bytes": 8192,
        }
        with self.assertRaisesRegex(ValueError, "forbidden component"):
            worker._capture_output_tree(output_root, **caps)
        other_file.unlink()
        (output_root / "proof.pyc").write_bytes(b"ordinary undeclared file")
        self.assertEqual(
            worker._capture_output_tree(output_root, **caps),
            {"proof.pyc": b"ordinary undeclared file"},
        )
        for path in (
            "__pycache__/proof.cpython-314.pyc",
            "outputs/__pycache__/proof.cpython-314.pyc",
            "__pycache__/notes.txt",
        ):
            with self.subTest(path=path):
                with self.assertRaisesRegex(ValueError, "forbidden component"):
                    worker._manifest_output_path(path)

    def test_internet_access_is_explicit_and_preserves_offline_default(self) -> None:
        offline = CodexCliResearchWorker(self.config(), environment={})
        online = CodexCliResearchWorker(
            self.config(internet_access=True),
            environment={},
        )
        scratch = self.scratch_root / "internet-config-run"
        scratch.mkdir()

        offline_argv = offline.build_argv(scratch)
        online_argv = online.build_argv(scratch)

        self.assertIn("sandbox_workspace_write.network_access=false", offline_argv)
        self.assertIn('web_search="disabled"', offline_argv)
        self.assertIn("sandbox_workspace_write.network_access=true", online_argv)
        self.assertIn('web_search="live"', online_argv)
        for feature in CODEX_DISABLED_HOSTED_FEATURES:
            self.assertIn(f"features.{feature}=false", online_argv)

    def test_online_worker_accepts_bounded_web_search_and_command_events(self) -> None:
        worker = CodexCliResearchWorker(
            self.config(internet_access=True),
            environment={},
        )
        web = worker.run(
            self.envelope(
                "tool_violation",
                tools=(CODEX_WEB_SEARCH_TOOL,),
                internet_access=True,
                max_network_requests=1,
            ),
            self.inputs,
        )
        self.assertTrue(web.succeeded, web.telemetry)
        self.assertEqual(web.telemetry.network_requests, 1)

        command = worker.run(
            self.envelope(
                "success",
                internet_access=True,
                max_network_requests=1,
            ),
            self.inputs,
        )
        self.assertTrue(command.succeeded, command.telemetry)
        self.assertEqual(command.telemetry.tool_calls, 1)
        self.assertEqual(command.telemetry.network_requests, 0)

        over_budget = worker.run(
            self.envelope(
                "network_over_budget",
                tools=(CODEX_WEB_SEARCH_TOOL,),
                internet_access=True,
                max_network_requests=1,
            ),
            self.inputs,
        )
        self.assertEqual(over_budget.telemetry.status, "tool_policy_violated")
        self.assertEqual(over_budget.telemetry.network_requests, 2)

    def test_current_web_search_duplicate_id_shape_is_narrowly_accepted(self) -> None:
        worker = CodexCliResearchWorker(
            self.config(internet_access=True),
            environment={},
        )
        web = worker.run(
            self.envelope(
                "duplicate_web_search_id",
                tools=(CODEX_WEB_SEARCH_TOOL,),
                internet_access=True,
                max_network_requests=1,
            ),
            self.inputs,
        )

        self.assertTrue(web.succeeded, web.telemetry)
        self.assertEqual(web.telemetry.tool_calls, 1)
        self.assertEqual(web.telemetry.network_requests, 1)

        command = worker.run(
            self.envelope(
                "duplicate_command_id",
                internet_access=True,
                max_network_requests=1,
            ),
            self.inputs,
        )
        self.assertEqual(command.telemetry.status, "invalid_events")
        self.assertEqual(command.outputs, ())

        for malformed in (
            b'{"type":"item.started","item":{"id":"same",'
            b'"type":"web_search","id":"same"}}',
            b'{"type":"item.started","item":{"id":"item-1",'
            b'"type":"web_search","id":"exec-1","query":"",'
            b'"query":"again"}}',
            b'{"type":"item.started","type":"item.completed"}',
        ):
            with self.subTest(malformed=malformed):
                with self.assertRaisesRegex(ValueError, "duplicate event key"):
                    worker._strict_event_object(malformed)

        with self.assertRaisesRegex(ValueError, "duplicate manifest key"):
            worker._strict_json_object(
                b'{"status":"completed","status":"completed"}',
                "manifest",
            )

    def test_bubblewrap_command_exposes_only_explicit_roots_and_scratch(self) -> None:
        bwrap = Path(shutil.which("bwrap") or "").resolve(strict=True)
        auth_home = self.root / "auth-home"
        auth_home.mkdir()
        auth = auth_home / "auth.json"
        auth.write_bytes(b'{"token":"synthetic-test-secret"}\n')
        auth.chmod(0o600)
        isolation = CodexFilesystemIsolation(
            mode="bubblewrap",
            bubblewrap_executable=bwrap,
            read_only_paths=(self.fake_codex,),
            codex_home=auth_home,
            ripgrep_executable=self.fake_codex,
        )
        worker = CodexCliResearchWorker(
            self.config(filesystem_isolation=isolation), environment={}
        )
        scratch = self.scratch_root / "fixed-run"
        scratch.mkdir()

        argv = worker.build_argv(scratch)

        self.assertEqual(argv[0], str(bwrap))
        self.assertIn("--unshare-all", argv)
        self.assertIn("--share-net", argv)
        self.assertIn("--die-with-parent", argv)
        self.assertIn("--new-session", argv)
        self.assertIn(("--ro-bind", str(self.fake_codex), str(self.fake_codex)), tuple(zip(argv, argv[1:], argv[2:])))
        triples = tuple(zip(argv, argv[1:], argv[2:]))
        self.assertIn(
            ("--ro-bind", str(self.fake_codex), CODEX_BUBBLEWRAP_RIPGREP_MOUNT),
            triples,
        )
        pairs = tuple(zip(argv, argv[1:]))
        self.assertIn(
            ("--tmpfs", CODEX_BUBBLEWRAP_STATE_MOUNT),
            pairs,
        )
        self.assertIn(
            ("--ro-bind", str(auth), CODEX_BUBBLEWRAP_AUTH_MOUNT),
            triples,
        )
        self.assertNotIn(("--ro-bind", str(auth_home)), pairs)
        self.assertIn(("--bind", str(scratch), "/workspace"), tuple(zip(argv, argv[1:], argv[2:])))
        self.assertIn(
            ("--setenv", "CODEX_HOME", CODEX_BUBBLEWRAP_STATE_MOUNT),
            triples,
        )
        self.assertIn(
            (
                "--setenv",
                "HOME",
                f"{CODEX_BUBBLEWRAP_STATE_MOUNT}/home",
            ),
            triples,
        )
        self.assertNotIn("/root/proofgraph", argv)
        self.assertNotIn("/tmp/proofgraph-research-integrated", argv)
        self.assertNotIn("danger-full-access", argv)
        separator = argv.index("--")
        codex_argv = argv[separator + 1 :]
        self.assertEqual(codex_argv[0], str(self.fake_codex))
        self.assertEqual(
            codex_argv[1:4],
            (
                "exec",
                "--ephemeral",
                "--json",
            ),
        )
        self.assertNotIn("--sandbox", codex_argv)
        self.assertNotIn(
            "--dangerously-bypass-approvals-and-sandbox",
            codex_argv,
        )
        self.assertIn(
            "default_permissions="
            f'"{CODEX_BUBBLEWRAP_PERMISSION_PROFILE}"',
            codex_argv,
        )
        self.assertIn(
            "permissions."
            f"{CODEX_BUBBLEWRAP_PERMISSION_PROFILE}.filesystem="
            f"{CODEX_BUBBLEWRAP_FILESYSTEM_POLICY}",
            codex_argv,
        )
        self.assertNotIn(CODEX_BUBBLEWRAP_RUNTIME_DIRECTORY, argv)
        self.assertNotIn(
            "codex_runtime_executable_alias",
            worker._execution_metadata(self.envelope("success")),
        )
        self.assertIn(
            "permissions."
            f"{CODEX_BUBBLEWRAP_PERMISSION_PROFILE}.network.enabled=false",
            codex_argv,
        )
        for runner_owned_setting in (
            "agents.enabled=false",
            "features.apps=false",
            "features.skill_mcp_dependency_install=false",
            'shell_environment_policy.set.HOME="/workspace/home"',
            'shell_environment_policy.set.PATH="/usr/local/bin:/usr/bin:/bin"',
            'shell_environment_policy.set.TMPDIR="/workspace/tmp"',
            'web_search="disabled"',
        ):
            self.assertEqual(codex_argv.count(runner_owned_setting), 1)
        for feature in CODEX_DISABLED_HOSTED_FEATURES:
            self.assertEqual(
                codex_argv.count(f"features.{feature}=false"),
                1,
            )
        for runner_owned_setting in (
            "orchestrator.mcp.enabled=false",
            "orchestrator.skills.enabled=false",
            "skills.bundled.enabled=false",
            "skills.include_instructions=false",
        ):
            self.assertEqual(codex_argv.count(runner_owned_setting), 1)
        self.assertEqual(codex_argv[codex_argv.index("--cd") + 1], "/workspace")

    def test_opt_in_codex_runtime_alias_is_one_exact_read_only_bind(self) -> None:
        bwrap = self.fake_codex
        auth_home = self.root / "runtime-alias-auth-home"
        auth_home.mkdir()
        auth = auth_home / "auth.json"
        auth.write_bytes(b'{"token":"synthetic-test-secret"}\n')
        auth.chmod(0o600)
        isolation = CodexFilesystemIsolation(
            mode="bubblewrap",
            bubblewrap_executable=bwrap,
            read_only_paths=(self.fake_codex,),
            codex_home=auth_home,
            bind_codex_runtime_executable=True,
        )
        config = self.config(filesystem_isolation=isolation)
        worker = CodexCliResearchWorker(config, environment={})
        scratch = self.scratch_root / "runtime-alias-run"
        scratch.mkdir()

        argv = worker.build_argv(scratch)
        triples = tuple(zip(argv, argv[1:], argv[2:]))
        pairs = tuple(zip(argv, argv[1:]))
        self.assertEqual(
            triples.count(
                (
                    "--ro-bind",
                    str(self.fake_codex),
                    CODEX_BUBBLEWRAP_RUNTIME_EXECUTABLE,
                )
            ),
            1,
        )
        self.assertIn(("--dir", CODEX_BUBBLEWRAP_RUNTIME_DIRECTORY), pairs)
        self.assertNotIn(
            (
                "--ro-bind",
                str(self.fake_codex.parent),
                CODEX_BUBBLEWRAP_RUNTIME_DIRECTORY,
            ),
            triples,
        )
        outer_path = argv[argv.index("PATH") + 1]
        self.assertEqual(
            outer_path.split(":")[0],
            CODEX_BUBBLEWRAP_RUNTIME_DIRECTORY,
        )
        effective = dict(config.effective_config)
        model_path = json.loads(effective["shell_environment_policy.set.PATH"])
        self.assertEqual(
            model_path.split(":")[0],
            CODEX_BUBBLEWRAP_RUNTIME_DIRECTORY,
        )
        filesystem_key = (
            f"permissions.{CODEX_BUBBLEWRAP_PERMISSION_PROFILE}.filesystem"
        )
        policy = effective[filesystem_key]
        self.assertIn(
            f'"{CODEX_BUBBLEWRAP_RUNTIME_EXECUTABLE}"="read"',
            policy,
        )
        self.assertIn(
            f'{json.dumps(self.fake_codex.as_posix())}="read"',
            policy,
        )
        self.assertNotIn(
            f'"{CODEX_BUBBLEWRAP_RUNTIME_DIRECTORY}"="read"',
            policy,
        )
        self.assertNotIn(
            f'{json.dumps(self.fake_codex.parent.as_posix())}="read"',
            policy,
        )
        self.assertIn(f'"{CODEX_BUBBLEWRAP_STATE_MOUNT}"="deny"', policy)
        self.assertIn('"/proc"="deny"', policy)
        metadata = worker._execution_metadata(self.envelope("success"))
        self.assertEqual(
            metadata["codex_runtime_executable_alias"],
            CODEX_BUBBLEWRAP_RUNTIME_EXECUTABLE,
        )
        self.assertNotIn(
            CODEX_BUBBLEWRAP_RUNTIME_EXECUTABLE,
            metadata["read_only_paths"],
        )

    def test_codex_runtime_alias_rejects_nonboolean_mode_and_root_collision(
        self,
    ) -> None:
        with self.assertRaisesRegex(
            CodexWorkerConfigurationError,
            "must be boolean",
        ):
            CodexFilesystemIsolation(
                bind_codex_runtime_executable=1,  # type: ignore[arg-type]
            )
        with self.assertRaisesRegex(
            CodexWorkerConfigurationError,
            "scratch_cwd mode cannot bind",
        ):
            CodexFilesystemIsolation(bind_codex_runtime_executable=True)
        with self.assertRaisesRegex(
            CodexWorkerConfigurationError,
            "overlaps the reserved Codex alias",
        ):
            CodexFilesystemIsolation(
                mode="bubblewrap",
                read_only_paths=(Path(CODEX_BUBBLEWRAP_RUNTIME_DIRECTORY),),
                bind_codex_runtime_executable=True,
            )
        with self.assertRaisesRegex(
            CodexWorkerConfigurationError,
            "overlaps the reserved Codex alias",
        ):
            CodexFilesystemIsolation(
                mode="bubblewrap",
                read_only_paths=(Path("/var/../proofgraph-runtime"),),
                bind_codex_runtime_executable=True,
            )
        host_root_alias = self.root / "host-root-alias"
        host_root_alias.symlink_to(Path("/"), target_is_directory=True)
        with self.assertRaisesRegex(
            CodexWorkerConfigurationError,
            "overlaps the reserved Codex alias",
        ):
            CodexFilesystemIsolation(
                mode="bubblewrap",
                read_only_paths=(host_root_alias,),
                bind_codex_runtime_executable=True,
            )

        bwrap = self.fake_codex
        auth_home = self.root / "reserved-source-auth-home"
        auth_home.mkdir()
        auth = auth_home / "auth.json"
        auth.write_bytes(b'{"token":"synthetic-test-secret"}\n')
        auth.chmod(0o600)
        isolation = CodexFilesystemIsolation(
            mode="bubblewrap",
            bubblewrap_executable=bwrap,
            read_only_paths=(self.fake_codex,),
            codex_home=auth_home,
            bind_codex_runtime_executable=True,
        )
        for reserved_source in (
            Path("/proc/proofgraph-codex"),
            Path(f"{CODEX_BUBBLEWRAP_STATE_MOUNT}/codex"),
            Path("/workspace/codex"),
        ):
            with self.subTest(reserved_source=reserved_source):
                with mock.patch.object(codex_worker_module, "_canonical_file"):
                    with self.assertRaisesRegex(
                        CodexWorkerConfigurationError,
                        "cannot occupy a reserved sandbox path",
                    ):
                        self.config(
                            codex_executable=reserved_source,
                            filesystem_isolation=isolation,
                        )

    def test_custom_runtime_path_is_exact_and_proc_and_loader_env_stay_closed(
        self,
    ) -> None:
        bwrap = Path(shutil.which("bwrap") or "").resolve(strict=True)
        auth_home = self.root / "custom-auth-home"
        auth_home.mkdir()
        auth = auth_home / "auth.json"
        auth.write_bytes(b'{"token":"synthetic-test-secret"}\n')
        auth.chmod(0o600)
        runtime = self.root / "role-runtime"
        runtime_bin = runtime / "bin"
        runtime_bin.mkdir(parents=True)
        isolation = CodexFilesystemIsolation(
            mode="bubblewrap",
            bubblewrap_executable=bwrap,
            read_only_paths=tuple(
                sorted((self.fake_codex, runtime), key=lambda item: item.as_posix())
            ),
            codex_home=auth_home,
            ripgrep_executable=self.fake_codex,
        )
        config = self.config(
            filesystem_isolation=isolation,
            command_search_paths=(runtime_bin, Path("/usr/bin"), Path("/bin")),
            model_read_only_paths=(runtime,),
        )
        effective = dict(config.effective_config)
        filesystem_key = (
            f"permissions.{CODEX_BUBBLEWRAP_PERMISSION_PROFILE}.filesystem"
        )
        self.assertEqual(
            effective[filesystem_key],
            '{":minimal"="read","/proc"="deny",'
            f'"{CODEX_BUBBLEWRAP_STATE_MOUNT}"="deny",'
            f'"/workspace"="write","{runtime}"="read"}}',
        )
        self.assertEqual(
            json.loads(effective["shell_environment_policy.set.PATH"]),
            f"{runtime_bin}:/usr/bin:/bin",
        )
        self.assertFalse(
            any(
                key.endswith("LD_LIBRARY_PATH") or key.endswith("LD_PRELOAD")
                for key in effective
            )
        )
        worker = CodexCliResearchWorker(config, environment={})
        environment = worker._process_environment(self.scratch_root)
        self.assertNotIn("LD_LIBRARY_PATH", environment)
        self.assertNotIn("LD_PRELOAD", environment)
        metadata = worker._execution_metadata(self.envelope("success"))
        self.assertEqual(metadata["model_command_proc"], "denied")
        self.assertEqual(
            metadata["sandbox"],
            f"permission-profile:{CODEX_BUBBLEWRAP_PERMISSION_PROFILE}",
        )

        for proc_path in (
            Path("/proc"),
            Path("/proc/self/exe"),
            Path("/proc/123/exe"),
        ):
            with self.subTest(proc_path=proc_path):
                with self.assertRaises(CodexWorkerConfigurationError):
                    self.config(model_read_only_paths=(proc_path,))
        with self.assertRaises(TypeError):
            self.config(library_search_paths=(runtime / "lib",))
        with self.assertRaises(TypeError):
            self.config(isolated_proc_readable=True)

    def test_timeout_kills_the_complete_process_group(self) -> None:
        result = self.run_scenario(
            "timeout", retain_scratch=True, max_wall_time_ms=150
        )

        self.assertEqual(result.telemetry.status, "timed_out")
        self.assertTrue(result.telemetry.timed_out)
        self.assertLessEqual(result.telemetry.wall_time_ms, 150)
        self.assertIsNotNone(result.scratch_directory)
        assert result.scratch_directory is not None
        child_pid = int(
            (result.scratch_directory / "outputs" / "child.pid").read_text(
                encoding="ascii"
            )
        )
        running = True
        for _ in range(50):
            proc_stat = Path(f"/proc/{child_pid}/stat")
            if not proc_stat.exists():
                running = False
                break
            fields = proc_stat.read_text(encoding="ascii").split()
            if len(fields) >= 3 and fields[2] == "Z":
                running = False
                break
            time.sleep(0.01)
        self.assertFalse(running, "grandchild survived process-group timeout")

    def test_systemd_scope_propagates_channels_exit_and_cleans_up(self) -> None:
        scope = self.live_scope(memory_max_bytes=512 * 1024 * 1024)
        success = self.run_scenario("success", process_scope=scope)
        self.assertTrue(success.succeeded, success.telemetry)
        self.assertGreater(success.telemetry.stdout_bytes, 0)
        self.assertEqual(success.invocation_argv[0], str(scope.systemd_run_executable))
        self.assertIn("--property=OOMPolicy=continue", success.invocation_argv)
        self.assertIn("--property=MemoryHigh=134217728", success.invocation_argv)
        self.assertIn("--property=MemoryMax=536870912", success.invocation_argv)
        self.assertIn("--property=MemorySwapMax=0", success.invocation_argv)

        failed = self.run_scenario("process_failure", process_scope=scope)
        self.assertEqual(failed.telemetry.status, "process_failed")
        self.assertEqual(failed.telemetry.exit_code, 7)
        self.assertGreater(failed.telemetry.stdout_bytes, 0)
        self.assertGreater(failed.telemetry.stderr_bytes, 0)

        for result in (success, failed):
            unit_argument = next(
                item for item in result.invocation_argv if item.startswith("--unit=")
            )
            completed = subprocess.run(
                (
                    scope.systemctl_executable,
                    "show",
                    "--property=LoadState",
                    "--value",
                    unit_argument.removeprefix("--unit="),
                ),
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(completed.stdout.strip(), "not-found")

    def test_systemd_thread_rejection_does_not_discard_a_recovered_result(self) -> None:
        scope = self.live_scope(memory_max_bytes=512 * 1024 * 1024)
        result = self.run_scenario("cgroup_thread_recovery", process_scope=scope)
        self.assertTrue(result.succeeded, result.telemetry)
        self.assertIn("cgroup-process-limit-hits:", result.telemetry.diagnostic)
        self.assertIn("--property=TasksMax=64", result.invocation_argv)
        self.assertTrue(result.outputs)

    def test_systemd_scope_limits_are_bound_into_execution_identity(self) -> None:
        base = CodexSystemdScopeConfig(
            systemd_run_executable=self.fake_codex,
            systemctl_executable=self.fake_codex,
            memory_high_bytes=128 * 1024 * 1024,
            memory_max_bytes=192 * 1024 * 1024,
            memory_swap_max_bytes=64 * 1024 * 1024,
            tasks_max=64,
        )
        changed = CodexSystemdScopeConfig(
            systemd_run_executable=self.fake_codex,
            systemctl_executable=self.fake_codex,
            memory_high_bytes=128 * 1024 * 1024,
            memory_max_bytes=256 * 1024 * 1024,
            memory_swap_max_bytes=64 * 1024 * 1024,
            tasks_max=64,
        )
        self.assertNotEqual(base.identity_dict(), changed.identity_dict())
        base_metadata = CodexCliResearchWorker(
            self.config(process_scope=base),
            environment={},
        )._execution_metadata(self.envelope("success"))
        changed_metadata = CodexCliResearchWorker(
            self.config(process_scope=changed),
            environment={},
        )._execution_metadata(self.envelope("success"))
        self.assertEqual(base_metadata["process_scope"], base.identity_dict())
        self.assertNotEqual(
            sha256_digest(canonical_json_bytes(base_metadata)),
            sha256_digest(canonical_json_bytes(changed_metadata)),
        )

    def test_systemd_scope_slice_is_bound_and_default_argv_is_unchanged(self) -> None:
        base = CodexSystemdScopeConfig(
            systemd_run_executable=self.fake_codex,
            systemctl_executable=self.fake_codex,
            memory_high_bytes=128 * 1024 * 1024,
            memory_max_bytes=192 * 1024 * 1024,
            memory_swap_max_bytes=0,
            tasks_max=64,
        )
        selected = replace(base, systemd_slice="proofgraph-benchmark-baseline.slice")
        expected_identity = base.identity_dict()
        self.assertNotIn("systemd_slice", expected_identity)
        self.assertEqual(set(expected_identity), {
            "memory_high_bytes", "memory_max_bytes", "memory_swap_max_bytes",
            "profile", "systemctl", "systemd_run", "tasks_max", "unit_prefix",
        })
        expected_identity["systemd_slice"] = "proofgraph-benchmark-baseline.slice"
        self.assertEqual(selected.identity_dict(), expected_identity)
        argv = (str(self.fake_codex), "exec")
        base_argv = base.wrap_argv(argv, self.root)
        selected_argv = selected.wrap_argv(argv, self.root)
        self.assertFalse(any(item.startswith("--slice=") for item in base_argv))
        slice_argument = "--slice=proofgraph-benchmark-baseline.slice"
        self.assertEqual(selected_argv.count(slice_argument), 1)
        self.assertLess(selected_argv.index(slice_argument), selected_argv.index("--"))
        self.assertEqual(tuple(item for item in selected_argv if item != slice_argument), base_argv)
        for name in ("", "../other.slice", "/system.slice", "proofgraph.service",
                     "--slice=other.slice", "a--b.slice", "a-.slice", "a.slice\n",
                     "a" * 250 + ".slice", 17, False):
            with self.subTest(name=name), self.assertRaises(CodexWorkerConfigurationError):
                replace(base, systemd_slice=name)

    def test_systemd_scope_keeps_parent_alive_after_descendant_oom(self) -> None:
        scope = self.live_scope(memory_high_bytes=192 * 1024 * 1024)
        result = self.run_scenario("cgroup_descendant_oom", process_scope=scope)

        self.assertTrue(result.succeeded, result.telemetry)
        self.assertIn("cgroup-descendant-oom-kills:", result.telemetry.diagnostic)
        self.assertGreater(result.telemetry.peak_memory_bytes or 0, 0)
        self.assertLessEqual(
            result.telemetry.peak_memory_bytes or 0,
            scope.memory_max_bytes,
        )

    def test_systemd_scope_timeout_kills_descendants_outside_child_session(self) -> None:
        scope = self.live_scope(memory_max_bytes=512 * 1024 * 1024)
        result = self.run_scenario(
            "cgroup_detached_timeout",
            retain_scratch=True,
            max_wall_time_ms=150,
            process_scope=scope,
        )
        self.assertEqual(result.telemetry.status, "timed_out")
        assert result.scratch_directory is not None
        child_pid = int(
            (result.scratch_directory / "outputs" / "child.pid").read_text(
                encoding="ascii"
            )
        )
        for _ in range(50):
            proc_stat = Path(f"/proc/{child_pid}/stat")
            if not proc_stat.exists():
                break
            fields = proc_stat.read_text(encoding="ascii").split()
            if len(fields) >= 3 and fields[2] == "Z":
                break
            time.sleep(0.01)
        else:
            self.fail("cgroup-scoped grandchild survived the node timeout")
        unit_argument = next(
            item for item in result.invocation_argv if item.startswith("--unit=")
        )
        completed = subprocess.run(
            (
                scope.systemctl_executable,
                "show",
                "--property=LoadState",
                "--value",
                unit_argument.removeprefix("--unit="),
            ),
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.stdout.strip(), "not-found")

    def test_outer_campaign_deadline_clamps_the_process_timeout(self) -> None:
        worker = CodexCliResearchWorker(
            self.config(max_wall_time_ms=5_000),
            environment={},
            wall_time_limit_ms=lambda: 100,
        )
        result = worker.run(self.envelope("timeout"), self.inputs)
        self.assertEqual(result.telemetry.status, "timed_out")
        self.assertEqual(
            result.telemetry.diagnostic,
            "campaign-wall-deadline",
        )
        self.assertLessEqual(result.telemetry.wall_time_ms, 100)

        never_launch = CodexCliResearchWorker(
            self.config(max_wall_time_ms=5_000),
            environment={},
            wall_time_limit_ms=lambda: 0,
        ).run(self.envelope("success"), self.inputs)
        self.assertEqual(never_launch.telemetry.status, "launch_failed")
        self.assertEqual(
            never_launch.telemetry.diagnostic,
            "campaign-wall-deadline-before-launch",
        )
        self.assertEqual(never_launch.telemetry.tool_calls, 0)

    def test_stdout_stderr_and_event_caps_fail_gracefully(self) -> None:
        cases = (
            ("stdout_cap", {"max_stdout_bytes": 128}, "stdout"),
            ("stderr_cap", {"max_stderr_bytes": 128}, "stderr"),
            ("event_cap", {"max_event_count": 2}, "event_count"),
        )
        for scenario, config, expected_limit in cases:
            with self.subTest(scenario=scenario):
                result = self.run_scenario(scenario, **config)
                self.assertEqual(result.telemetry.status, "channel_limit_exceeded")
                self.assertIn(expected_limit, result.telemetry.limit_exceeded or "")
                self.assertEqual(result.outputs, ())

    def test_schema_manifest_and_path_failures_are_nonthrowing(self) -> None:
        for scenario, statuses in (
            ("malformed_schema", {"invalid_schema"}),
            ("path_escape", {"invalid_output"}),
            ("digest_mismatch", {"invalid_manifest"}),
            ("extra_output", {"invalid_manifest"}),
            ("symlink_output", {"invalid_output"}),
        ):
            with self.subTest(scenario=scenario):
                result = self.run_scenario(scenario)
                self.assertIn(result.telemetry.status, statuses)
                self.assertFalse(result.succeeded)
                self.assertEqual(result.outputs, ())
                self.assertIn(
                    "raw/telemetry.json",
                    {item.path for item in result.retained_artifacts},
                )

        inventory = self.run_scenario("extra_output")
        self.assertEqual(
            inventory.telemetry.diagnostic,
            "invalid-output-manifest:"
            "output-root-relative-inventory-mismatch",
        )

    def test_semantic_roles_reject_invalid_unknown_media_and_duplicate_paths(self) -> None:
        for scenario in (
            "invalid_role",
            "unknown_role",
            "wrong_role_media",
            "duplicate_path",
        ):
            with self.subTest(scenario=scenario):
                result = self.run_scenario(scenario)
                self.assertEqual(result.telemetry.status, "invalid_schema")
                self.assertEqual(result.outputs, ())

    def test_launch_process_policy_and_input_failures_are_nonthrowing(self) -> None:
        process = self.run_scenario("process_failure")
        self.assertEqual(process.telemetry.status, "process_failed")
        self.assertEqual(process.telemetry.exit_code, 7)

        tampered = self.run_scenario("input_tamper")
        self.assertEqual(tampered.telemetry.status, "input_tampered")

        violated = self.run_scenario("tool_violation")
        self.assertEqual(violated.telemetry.status, "tool_policy_violated")
        self.assertEqual(violated.telemetry.network_requests, 1)

        worker = CodexCliResearchWorker(self.config(), environment={})
        self.fake_codex.unlink()
        launch = worker.run(self.envelope("success"), self.inputs)
        self.assertEqual(launch.telemetry.status, "launch_failed")

        missing = dict(self.inputs)
        missing.pop(sha256_digest(self.context))
        rejected = worker.run(self.envelope("success"), missing)
        self.assertEqual(rejected.telemetry.status, "policy_rejected")

    def test_configuration_cannot_select_dangerous_or_broad_boundaries(self) -> None:
        with self.assertRaises(CodexWorkerConfigurationError):
            self.config(config_overrides=(("sandbox", '"danger-full-access"'),))
        with self.assertRaises(CodexWorkerConfigurationError):
            self.config(config_overrides=(("features.apps", "true"),))
        with self.assertRaises(CodexWorkerConfigurationError):
            self.config(inherited_environment_names=("LD_PRELOAD",))
        with self.assertRaises(CodexWorkerConfigurationError):
            CodexFilesystemIsolation(
                mode="bubblewrap",
                bubblewrap_executable=Path(shutil.which("bwrap") or "").resolve(
                    strict=True
                ),
                read_only_paths=(Path("/"),),
                codex_home=self.scratch_root,
            )


if __name__ == "__main__":
    unittest.main()
