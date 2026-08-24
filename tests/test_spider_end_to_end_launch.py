from __future__ import annotations

from pathlib import Path
import shutil
import stat
import sys
import tempfile
import unittest
from unittest import mock

from tests._live_runtime_support import (
    minimal_python_runtime_roots,
    resolved_python_executable,
)
from proofgraph.canonical import canonical_json_bytes
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.components import InProcessResearchExecutor
from proofgraph_research.journal import ResearchJournal
from proofgraph_research.observer import ResearchObserver
from proofgraph_spider_research.end_to_end_executor import (
    SpiderHeterogeneousAttemptExecutor,
)
from proofgraph_spider_research.end_to_end_experiment import (
    FULL_TERMINAL_STAGE,
    KNOWLEDGE_CONTROLLED,
    deterministic_full_backend_manifest_digest,
)
from proofgraph_spider_research.end_to_end_launch import (
    OpenedSpiderEndToEndExecution,
    OpenedSpiderEndToEndLaunch,
    PreparedSpiderEndToEndLaunch,
    SpiderEndToEndLaunchDescriptor,
    SpiderEndToEndLaunchError,
    load_spider_end_to_end_launch_descriptor,
    open_spider_end_to_end_execution,
    open_spider_end_to_end_launch,
    prepare_spider_end_to_end_launch,
    reconstruct_spider_end_to_end_launch,
    reopen_spider_end_to_end_launch,
    run_spider_end_to_end_launch,
)
from proofgraph_spider_research.end_to_end_lean import (
    LEAN_EXACT_TYPE_AUDIT_MARKER,
    DeterministicLeanAttemptExecutor,
)
from proofgraph_spider_research.end_to_end_live import (
    SPIDER_LIVE_CODEX_AUTH_ENTRIES,
    SpiderLiveCodexBoundaryConfig,
    SpiderLiveCodexBoundaryError,
    SpiderLiveCodexExecutorFactory,
)
from proofgraph_spider_research.end_to_end_runtime import (
    FOUR_TWOS_THEOREM_NAME,
    SpiderLeanRuntimeConfig,
)
from proofgraph_spider_research.frontier_workbench import SpiderFrontierPlan
from proofgraph_spider_research.sweep import exact_six_arm_edge_layer


ROOT = Path(__file__).resolve().parents[1]


FAKE_CODEX = r'''#!/usr/bin/python3 -S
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
memo_roles = {
    "constructor": "constructor_memo",
    "falsifier": "falsifier_memo",
    "skeptic": "skeptic_memo",
}
path_for_role = {
    **{memo_role: f"{name}.md" for name, memo_role in memo_roles.items()},
    "lean_candidate": task["source_path"],
}
contracts = [
    (
        path_for_role[specification["role"]],
        specification["role"],
        specification["media_types"][0],
    )
    for specification in request["execution_metadata"]["output_role_specs"]
]

outputs = []
for relative, semantic_role, media_type in sorted(contracts):
    payload = f"fake role={role};round={task['repair_round']}\n".encode("utf-8")
    path = Path("outputs") / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    outputs.append(
        {
            "media_type": media_type,
            "path": relative,
            "role": semantic_role,
            "sha256": "sha256:" + hashlib.sha256(payload).hexdigest(),
            "size_bytes": len(payload),
        }
    )

manifest = {
    "execution_metadata_digest": request["execution_metadata_digest"],
    "outputs": outputs,
    "schema_version": request["schema_version"],
    "status": "completed",
    "summary": "offline deterministic Codex fixture completed",
}
Path(option("--output-last-message")).write_text(
    json.dumps(manifest, sort_keys=True),
    encoding="utf-8",
)
events = [
    {"thread_id": "offline-launch-fixture", "type": "thread.started"},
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


class SpiderEndToEndLaunchTests(unittest.TestCase):
    def setUp(self) -> None:
        if shutil.which("bwrap") is None:
            self.skipTest("bubblewrap is required for the live launch boundary")
        self.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-spider-launch-test-"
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
            FAKE_CODEX.replace(
                "#!/usr/bin/python3",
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
        self.auth_secret = b'{"token":"launch-secret-must-not-be-retained"}\n'
        auth = self.codex_home / SPIDER_LIVE_CODEX_AUTH_ENTRIES[0]
        auth.write_bytes(self.auth_secret)
        auth.chmod(0o600)

        bwrap = Path(shutil.which("bwrap") or "").resolve(strict=True)
        runtime_roots = minimal_python_runtime_roots(self.fake_codex)
        self.live_config = SpiderLiveCodexBoundaryConfig(
            model="gpt-5.6-sol",
            codex_executable=self.fake_codex,
            bubblewrap_executable=bwrap,
            ripgrep_executable=self.fake_codex,
            read_only_runtime_roots=runtime_roots,
            codex_home=self.codex_home,
            scratch_root=self.scratch_root,
        )
        self.plan = SpiderFrontierPlan(
            experiment_id="proofgraph.spiders.research.live-launch-test/1",
            classification="knowledge-controlled-live-launch-test",
            targets=exact_six_arm_edge_layer(21),
            node_limit=20_000,
        )
        lean_script = (
            f'print("{LEAN_EXACT_TYPE_AUDIT_MARKER}");'
            f'print("\'{FOUR_TWOS_THEOREM_NAME}\' does not depend on any axioms")'
        )
        self.lean_command = (sys.executable, "-c", lean_script)

    def _prepare(self) -> PreparedSpiderEndToEndLaunch:
        return prepare_spider_end_to_end_launch(
            ROOT,
            self.runtime_root / "store",
            self.runtime_root / "research.sqlite3",
            self.plan,
            self.live_config,
            lean_command=self.lean_command,
            lean_max_wall_time_ms=10_000,
            lean_max_peak_memory_bytes=512 * 1024 * 1024,
            source_build_step=None,
        )

    def _assert_credentials_absent_from_campaign_data(self) -> None:
        paths = [
            *(
                path
                for root in (
                    self.runtime_root / "store",
                    self.runtime_root,
                )
                for path in root.glob("research.sqlite3*")
                if path.is_file()
            ),
            *(
                path
                for path in self.runtime_root.glob(
                    "research.sqlite3.observation.sqlite3*"
                )
                if path.is_file()
            ),
        ]
        store = self.runtime_root / "store"
        if store.exists():
            paths.extend(path for path in store.rglob("*") if path.is_file())
        self.assertTrue(paths)
        self.assertTrue(
            all(self.auth_secret not in path.read_bytes() for path in set(paths))
        )

    def test_prepare_retains_real_sources_and_exact_cross_binding(self) -> None:
        launch = self._prepare()

        self.assertIs(type(launch), PreparedSpiderEndToEndLaunch)
        self.assertIs(type(launch.descriptor), SpiderEndToEndLaunchDescriptor)
        self.assertEqual(len(launch.experiment.plan.targets), 26)
        self.assertIs(type(launch.store), FilesystemContentAddressedStore)
        self.assertIs(
            type(launch.codex_executor_factory),
            SpiderLiveCodexExecutorFactory,
        )
        self.assertIs(type(launch.in_process_executor), InProcessResearchExecutor)
        self.assertIs(
            type(launch.lean_executor), DeterministicLeanAttemptExecutor
        )
        self.assertIs(
            type(launch.attempt_executor), SpiderHeterogeneousAttemptExecutor
        )
        self.assertIs(type(launch.lean_runtime), SpiderLeanRuntimeConfig)
        self.assertEqual(launch.experiment.config.mode, KNOWLEDGE_CONTROLLED)
        self.assertEqual(
            launch.experiment.config.terminal_stage,
            FULL_TERMINAL_STAGE,
        )
        self.assertEqual(
            launch.lean_runtime.base_project_payload_digest,
            launch.sources.base_project_payload_digest,
        )
        self.assertEqual(
            launch.experiment.config.repository_snapshot_digest,
            launch.sources.model_source_snapshot_digest,
        )
        self.assertEqual(
            launch.experiment.config.backend_manifest_digest,
            deterministic_full_backend_manifest_digest(
                launch.experiment.plan,
                model=self.live_config.model,
                lean_runtime=launch.lean_runtime,
                codex_boundary_profile=(
                    launch.codex_executor_factory.boundary_profile
                ),
            ),
        )
        for payload, digest in (
            (
                launch.sources.base_project_archive,
                launch.sources.base_project_payload_digest,
            ),
            (
                launch.sources.model_source_snapshot,
                launch.sources.model_source_snapshot_digest,
            ),
            (
                launch.codex_boundary_manifest.to_bytes(),
                launch.codex_boundary_manifest.payload_digest,
            ),
            (launch.descriptor.to_bytes(), launch.descriptor.payload_digest),
        ):
            self.assertEqual(launch.store.get(digest), payload)
        self.assertTrue(launch.ledger_path.is_file())
        self.assertEqual(tuple(self.scratch_root.iterdir()), ())
        self._assert_credentials_absent_from_campaign_data()

        incomplete = SpiderFrontierPlan(
            experiment_id="proofgraph.spiders.research.incomplete-launch-test/1",
            classification="knowledge-controlled-incomplete-launch-test",
            targets=(exact_six_arm_edge_layer(16)[0],),
            node_limit=20_000,
        )
        with self.assertRaisesRegex(
            SpiderEndToEndLaunchError,
            "complete exact-21 frontier",
        ):
            prepare_spider_end_to_end_launch(
                ROOT,
                self.runtime_root / "incomplete-store",
                self.runtime_root / "incomplete.sqlite3",
                incomplete,
                self.live_config,
                lean_command=self.lean_command,
                source_build_step=None,
            )

    def test_prepare_rejects_runtime_root_that_exposes_repository(self) -> None:
        unsafe_roots = tuple(
            sorted(
                (*self.live_config.read_only_runtime_roots, ROOT),
                key=lambda item: item.as_posix(),
            )
        )
        unsafe_config = SpiderLiveCodexBoundaryConfig(
            model=self.live_config.model,
            codex_executable=self.live_config.codex_executable,
            bubblewrap_executable=self.live_config.bubblewrap_executable,
            ripgrep_executable=self.live_config.ripgrep_executable,
            read_only_runtime_roots=unsafe_roots,
            codex_home=self.live_config.codex_home,
            scratch_root=self.live_config.scratch_root,
        )
        with self.assertRaisesRegex(
            SpiderEndToEndLaunchError,
            "repository root",
        ):
            prepare_spider_end_to_end_launch(
                ROOT,
                self.runtime_root / "unsafe-store",
                self.runtime_root / "unsafe.sqlite3",
                self.plan,
                unsafe_config,
                lean_command=self.lean_command,
                source_build_step=None,
            )

    def test_open_is_checkout_independent_and_immutable(self) -> None:
        launch = self._prepare()
        missing_checkout = self.runtime_root / "checkout-is-deliberately-absent"

        with open_spider_end_to_end_launch(launch) as opened:
            self.assertIs(type(opened), OpenedSpiderEndToEndLaunch)
            self.assertIs(type(opened.ledger), SQLiteLedger)
            self.assertIs(type(opened.journal), ResearchJournal)
            self.assertIs(type(opened.observer), ResearchObserver)
            before = canonical_json_bytes(opened.observer.snapshot().to_dict())
            self.assertIsNone(opened.observer.terminal_dossier())

        with open_spider_end_to_end_launch(launch) as reopened:
            self.assertEqual(
                canonical_json_bytes(reopened.observer.snapshot().to_dict()),
                before,
            )

        descriptor = load_spider_end_to_end_launch_descriptor(
            launch.store_root,
            launch.descriptor.payload_digest,
        )
        with reopen_spider_end_to_end_launch(
            descriptor,
            store_root=launch.store_root,
            ledger_path=launch.ledger_path,
            observation_index_path=launch.observation_index_path,
        ) as process_reopened:
            self.assertEqual(
                canonical_json_bytes(
                    process_reopened.observer.snapshot().to_dict()
                ),
                before,
            )
        reconstructed = reconstruct_spider_end_to_end_launch(
            descriptor,
            repository_root=missing_checkout,
            store_root=launch.store_root,
            ledger_path=launch.ledger_path,
            observation_index_path=launch.observation_index_path,
            live_codex_config=self.live_config,
        )
        self.assertEqual(reconstructed.descriptor, descriptor)
        self.assertIsNot(reconstructed.store, launch.store)

        visible_directory = next(
            path
            for path in self.live_config.read_only_runtime_roots
            if path.is_dir()
        )
        with self.assertRaisesRegex(
            SpiderEndToEndLaunchError,
            "repository root",
        ):
            open_spider_end_to_end_execution(
                launch,
                repository_root=visible_directory,
            )

        # Observation remains available after mutable Lean drift, while an
        # executable reopen must fail before any campaign action is selected.
        with mock.patch(
            "proofgraph_spider_research.end_to_end_launch."
            "resolved_lean_toolchain_digest",
            return_value="sha256:" + "0" * 64,
        ):
            with open_spider_end_to_end_launch(launch) as observer_only:
                self.assertEqual(
                    canonical_json_bytes(observer_only.observer.snapshot().to_dict()),
                    before,
                )
            with self.assertRaisesRegex(
                SpiderEndToEndLaunchError,
                "current Lean toolchain",
            ):
                open_spider_end_to_end_execution(
                    launch,
                    repository_root=missing_checkout,
                )

        self.fake_codex.write_text(FAKE_CODEX + "\n# executable drift\n")
        self.fake_codex.chmod(0o755)
        # Observation is immutable campaign-data replay and must stay useful
        # even when a mutable execution dependency has drifted.
        with open_spider_end_to_end_launch(launch) as observer_only:
            self.assertEqual(
                canonical_json_bytes(observer_only.observer.snapshot().to_dict()),
                before,
            )
        with self.assertRaises(SpiderLiveCodexBoundaryError):
            open_spider_end_to_end_execution(
                launch,
                repository_root=missing_checkout,
            )

    def test_run_reaches_terminal_offline_and_reopens_exactly(self) -> None:
        launch = self._prepare()
        missing_checkout = self.runtime_root / "checkout-is-deliberately-absent"

        with open_spider_end_to_end_execution(
            launch,
            repository_root=missing_checkout,
        ) as opened:
            self.assertIs(type(opened), OpenedSpiderEndToEndExecution)
            result = opened.run()
            dossier = opened.observer.terminal_dossier()
            self.assertIsNotNone(dossier)
            assert dossier is not None
            dossier_bytes = canonical_json_bytes(dossier.to_dict())
            snapshot_bytes = canonical_json_bytes(
                opened.observer.snapshot().to_dict()
            )
        self.assertEqual(result.terminal.stop_reason.value, "no_actions")
        self.assertEqual(result.state.failed_steps, 0)

        resumed = run_spider_end_to_end_launch(
            launch,
            repository_root=missing_checkout,
        )
        self.assertEqual(resumed, result)
        with open_spider_end_to_end_launch(launch) as reopened:
            reopened_dossier = reopened.observer.terminal_dossier()
            self.assertIsNotNone(reopened_dossier)
            assert reopened_dossier is not None
            self.assertEqual(
                canonical_json_bytes(reopened_dossier.to_dict()),
                dossier_bytes,
            )
            self.assertEqual(
                canonical_json_bytes(reopened.observer.snapshot().to_dict()),
                snapshot_bytes,
            )
        self._assert_credentials_absent_from_campaign_data()


if __name__ == "__main__":
    unittest.main()
