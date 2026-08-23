from __future__ import annotations

from io import BytesIO
from pathlib import Path
import shutil
import stat
import sys
import tarfile
import tempfile
import unittest

from tests._live_runtime_support import (
    minimal_python_runtime_roots,
    resolved_python_executable,
)
from proofgraph_research.components import InProcessResearchExecutor
from proofgraph_spider_research.end_to_end_lean import LEAN_EXACT_TYPE_AUDIT_MARKER
from proofgraph_spider_research.end_to_end_live import (
    SPIDER_LIVE_CODEX_AUTH_ENTRIES,
    SpiderLiveCodexBoundaryConfig,
)
from proofgraph_spider_research.end_to_end_v5_executor import (
    FourTwosV5HeterogeneousAttemptExecutor,
)
from proofgraph_spider_research.end_to_end_v5_launch import (
    OpenedSpiderV5Execution,
    PreparedSpiderV5Launch,
    open_spider_v5_execution,
    open_spider_v5_observation,
    prepare_spider_v5_launch,
    run_spider_v5_launch,
)
from proofgraph_spider_research.end_to_end_v5_lean import (
    V5DeterministicLeanAttemptExecutor,
)
from proofgraph_spider_research.end_to_end_v5_live import (
    FourTwosV5LiveCodexExecutorFactory,
)
from proofgraph_spider_research.frontier_workbench import SpiderFrontierPlan
from proofgraph_spider_research.sweep import exact_six_arm_edge_layer


ROOT = Path(__file__).resolve().parents[1]
_CACHE_MARKER = (
    "spider_pack/.lake/build/lib/lean/ProofGraphSpider/LaunchFixture.olean"
)


FAKE_V5_CODEX = r'''#!PYTHON_EXECUTABLE
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys


argv = sys.argv[1:]
sys.stdin.buffer.read()


def option(name: str) -> str:
    index = argv.index(name)
    return argv[index + 1]


request = json.loads(Path("control/request.json").read_text(encoding="utf-8"))
task = json.loads(Path(request["target"]["path"]).read_text(encoding="utf-8"))
role = task["role"]
obligation = task["obligation_id"]
if role in {"constructor", "falsifier", "skeptic"}:
    relative = f"{obligation}-{role}.md"
    payload = (
        f"# Offline {role} fixture\n\n"
        f"Obligation: `{obligation}`\n"
    ).encode("utf-8")
else:
    relative = task["obligation_spec"]["source_path"]
    payload = (
        "namespace ProofGraphSpiderV5OfflineFixture\n\n"
        f'def marker : String := "{obligation}:{role}"\n\n'
        "end ProofGraphSpiderV5OfflineFixture\n"
    ).encode("utf-8")

specification = request["execution_metadata"]["output_role_specs"][0]
semantic_role = specification["role"]
media_type = specification["media_types"][0]
path = Path("outputs") / relative
path.parent.mkdir(parents=True, exist_ok=True)
path.write_bytes(payload)

manifest = {
    "execution_metadata_digest": request["execution_metadata_digest"],
    "outputs": [
        {
            "media_type": media_type,
            "path": relative,
            "role": semantic_role,
            "sha256": "sha256:" + hashlib.sha256(payload).hexdigest(),
            "size_bytes": len(payload),
        }
    ],
    "schema_version": request["schema_version"],
    "status": "completed",
    "summary": "offline deterministic v5 Codex fixture completed",
}
Path(option("--output-last-message")).write_text(
    json.dumps(manifest, sort_keys=True),
    encoding="utf-8",
)
events = [
    {"thread_id": "offline-v5-launch-fixture", "type": "thread.started"},
    {"type": "turn.started"},
    {
        "type": "turn.completed",
        "usage": {
            "cached_input_tokens": 0,
            "input_tokens": 10,
            "output_tokens": 5,
            "reasoning_output_tokens": 1,
        },
    },
]
for event in events:
    print(json.dumps(event, sort_keys=True), flush=True)
'''


class SpiderV5LaunchTests(unittest.TestCase):
    def setUp(self) -> None:
        bwrap_path = shutil.which("bwrap")
        if bwrap_path is None:
            self.skipTest("bubblewrap is required for the live launch boundary")
        self.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-spider-v5-launch-test-"
        )
        self.addCleanup(self.temporary.cleanup)
        self.runtime_root = Path(self.temporary.name).resolve(strict=True)
        self.bin_root = self.runtime_root / "bin"
        self.scratch_root = self.runtime_root / "scratch"
        self.codex_home = self.runtime_root / "codex-home"
        self.bin_root.mkdir()
        self.scratch_root.mkdir()
        self.codex_home.mkdir(mode=0o700)
        self.codex_home.chmod(0o700)

        self.fake_codex = self.bin_root / "codex"
        self.fake_codex.write_text(
            FAKE_V5_CODEX.replace(
                "#!PYTHON_EXECUTABLE",
                f"#!{resolved_python_executable().as_posix()}",
            ),
            encoding="utf-8",
        )
        self.fake_codex.chmod(
            self.fake_codex.stat().st_mode
            | stat.S_IXUSR
            | stat.S_IXGRP
            | stat.S_IXOTH
        )
        auth = self.codex_home / SPIDER_LIVE_CODEX_AUTH_ENTRIES[0]
        auth.write_bytes(b'{"token":"offline-v5-launch-fixture"}\n')
        auth.chmod(0o600)

        self.live_config = SpiderLiveCodexBoundaryConfig(
            model="gpt-5.6-sol",
            codex_executable=self.fake_codex,
            bubblewrap_executable=Path(bwrap_path).resolve(strict=True),
            ripgrep_executable=self.fake_codex,
            read_only_runtime_roots=minimal_python_runtime_roots(self.fake_codex),
            codex_home=self.codex_home,
            scratch_root=self.scratch_root,
        )
        self.plan = SpiderFrontierPlan(
            experiment_id="proofgraph.spiders.research.v5-launch-test/1",
            classification="knowledge-controlled-v5-launch-test",
            targets=exact_six_arm_edge_layer(21)[:1],
            node_limit=20_000,
        )
        lean_script = (
            "from pathlib import Path;"
            "root=Path('lean/ProofGraphSpiderUniversal.lean').read_text();"
            "module=root.strip().split()[1];"
            "audit=Path('lean',*module.split('.')).with_suffix('.lean');"
            "theorem=next(line.split()[-1] for line in audit.read_text().splitlines() "
            "if line.startswith('#print axioms '));"
            f"print({LEAN_EXACT_TYPE_AUDIT_MARKER!r});"
            "print(chr(39)+theorem+chr(39)+' does not depend on any axioms')"
        )
        self.lean_command = (sys.executable, "-c", lean_script)
        self.build_calls: list[Path] = []

    def _clean_build_step(self, staging: Path) -> None:
        self.build_calls.append(staging)
        marker = staging / _CACHE_MARKER
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_bytes(b"clean-v5-launch-cache\n")

    def _prepare(self) -> PreparedSpiderV5Launch:
        return prepare_spider_v5_launch(
            ROOT,
            self.runtime_root / "store",
            self.runtime_root / "research.sqlite3",
            self.plan,
            self.live_config,
            source_build_step=self._clean_build_step,
            lean_command=self.lean_command,
            lean_max_wall_time_ms=10_000,
            lean_max_peak_memory_bytes=512 * 1024 * 1024,
            max_repair_rounds=0,
        )

    def test_preparation_retains_clean_cache_and_seeds_ui_locator(self) -> None:
        launch = self._prepare()
        self.assertEqual(len(self.build_calls), 1)
        with tarfile.open(fileobj=BytesIO(launch.sources.base_project_archive)) as archive:
            marker = archive.extractfile(_CACHE_MARKER)
            self.assertIsNotNone(marker)
            assert marker is not None
            self.assertEqual(marker.read(), b"clean-v5-launch-cache\n")
        self.assertTrue(
            launch.store.contains(launch.sources.base_project_payload_digest)
        )
        self.assertTrue(
            launch.store.contains(launch.sources.model_source_snapshot_digest)
        )
        self.assertTrue(launch.store.contains(launch.lean_runtime.payload_digest))
        self.assertTrue(
            launch.store.contains(launch.codex_boundary_manifest.payload_digest)
        )
        self.assertIsInstance(
            launch.codex_executor_factory,
            FourTwosV5LiveCodexExecutorFactory,
        )
        self.assertIsInstance(launch.in_process_executor, InProcessResearchExecutor)
        self.assertIsInstance(
            launch.lean_executor,
            V5DeterministicLeanAttemptExecutor,
        )
        self.assertIsInstance(
            launch.attempt_executor,
            FourTwosV5HeterogeneousAttemptExecutor,
        )

        with open_spider_v5_observation(launch.locator) as opened:
            snapshot = opened.observer.snapshot()
            self.assertEqual(snapshot.campaign_digest, launch.locator.campaign_digest)
            self.assertEqual(snapshot.resources.completed_steps, 0)
        ui = launch.locator.web_ui_kwargs()
        self.assertEqual(ui["ledger_path"], launch.ledger_path)
        self.assertEqual(ui["store_path"], launch.store_root)
        self.assertEqual(
            ui["runtime_activity_path"], launch.locator.runtime_activity_path
        )
        argv = launch.locator.web_ui_argv()
        self.assertIn(launch.locator.campaign_digest, argv)
        self.assertIn("--runtime-activity", argv)
        self.assertIn(launch.locator.runtime_activity_path.as_posix(), argv)
        self.assertEqual(
            launch.codex_executor_factory.runtime_activity_path,
            launch.locator.runtime_activity_path,
        )

    def test_live_fake_run_and_terminal_resume(self) -> None:
        launch = self._prepare()
        with open_spider_v5_execution(launch) as opened:
            self.assertIsInstance(opened, OpenedSpiderV5Execution)
            first = opened.run()
        self.assertEqual(first.terminal.stop_reason.value, "no_actions")
        self.assertGreater(first.terminal.completed_steps, 0)

        resumed = run_spider_v5_launch(launch)
        self.assertEqual(resumed.terminal, first.terminal)
        self.assertEqual(resumed.state.frontier_digest, first.state.frontier_digest)
        with open_spider_v5_observation(launch.locator) as observed:
            snapshot = observed.observer.snapshot()
            self.assertEqual(snapshot.lifecycle_status, "terminal")
            self.assertEqual(
                snapshot.resources.completed_steps,
                first.terminal.completed_steps,
            )


if __name__ == "__main__":
    unittest.main()
