from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import unittest

from tests._live_runtime_support import (
    minimal_python_runtime_roots,
    resolved_python_executable,
)
from proofgraph.ledger import SQLiteLedger
from proofgraph_research.journal import ResearchJournal, ResearchStopReason
from proofgraph_spider_research.end_to_end_launch import (
    PreparedSpiderEndToEndLaunch,
    prepare_spider_end_to_end_launch,
)
from proofgraph_spider_research.end_to_end_live import (
    SPIDER_LIVE_CODEX_AUTH_ENTRIES,
    SpiderLiveCodexBoundaryConfig,
)
from proofgraph_spider_research.end_to_end_smoke import (
    SPIDER_CONSTRUCTOR_SMOKE_MAX_STEPS,
    SPIDER_CONSTRUCTOR_SMOKE_PRELIVE_STEPS,
    PreparedSpiderConstructorSmoke,
    SpiderConstructorSmokeAmbiguousExecutionError,
    SpiderConstructorSmokeDescriptor,
    SpiderConstructorSmokeError,
    prepare_spider_constructor_smoke,
    reconstruct_spider_constructor_smoke,
    run_spider_constructor_smoke,
)
from proofgraph_spider_research.frontier_workbench import SpiderFrontierPlan
from proofgraph_spider_research.sweep import exact_six_arm_edge_layer


ROOT = Path(__file__).resolve().parents[1]


FAKE_CODEX = r'''#!/usr/bin/python3 -S
from __future__ import annotations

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
if role != "constructor":
    raise RuntimeError("offline smoke fixture permits only constructor")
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
    payload = b"offline smoke role=constructor\n"
    path = Path("outputs") / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    outputs.append(
        {
            "media_type": media_type,
            "path": relative,
            "role": semantic_role,
            "sha256": (
                "sha256:7746289a7febd9fd7b7ecaba67cd959b"
                "61068209394c903325693b36604834b3"
            ),
            "size_bytes": len(payload),
        }
    )
manifest = {
    "execution_metadata_digest": request["execution_metadata_digest"],
    "outputs": outputs,
    "schema_version": request["schema_version"],
    "status": "completed",
    "summary": "offline constructor smoke fixture completed",
}
Path(option("--output-last-message")).write_text(
    json.dumps(manifest, sort_keys=True),
    encoding="utf-8",
)
for event in (
    {"thread_id": "offline-constructor-smoke", "type": "thread.started"},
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
):
    print(json.dumps(event, sort_keys=True), flush=True)
'''


class SpiderConstructorSmokeTests(unittest.TestCase):
    def setUp(self) -> None:
        if shutil.which("bwrap") is None:
            self.skipTest("bubblewrap is required for the constructor smoke")
        self.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-constructor-smoke-test-"
        )
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve(strict=True)
        self.bin_root = self.root / "bin"
        self.scratch_root = self.root / "scratch"
        self.codex_home = self.root / "codex-home"
        self.bin_root.mkdir()
        self.scratch_root.mkdir()
        self.codex_home.mkdir(mode=0o700)
        self.codex_home.chmod(0o700)
        self.fake_codex = self.bin_root / "codex"
        python_executable = resolved_python_executable()
        self.fake_codex.write_text(
            FAKE_CODEX.replace(
                "#!/usr/bin/python3",
                f"#!{python_executable.as_posix()}",
                1,
            ),
            encoding="utf-8",
        )
        self.fake_codex.chmod(
            self.fake_codex.stat().st_mode
            | stat.S_IXUSR
            | stat.S_IXGRP
            | stat.S_IXOTH
        )
        self.auth_secret = b'{"token":"constructor-smoke-secret"}\n'
        auth = self.codex_home / SPIDER_LIVE_CODEX_AUTH_ENTRIES[0]
        auth.write_bytes(self.auth_secret)
        auth.chmod(0o600)
        bwrap = Path(shutil.which("bwrap") or "").resolve(strict=True)
        runtime_roots = set(minimal_python_runtime_roots(self.fake_codex))
        runtime_roots.remove(self.fake_codex)
        runtime_roots.add(self.bin_root)
        roots = tuple(sorted(runtime_roots, key=lambda item: item.as_posix()))
        self.live_config = SpiderLiveCodexBoundaryConfig(
            model="gpt-5.6-sol",
            codex_executable=self.fake_codex,
            bubblewrap_executable=bwrap,
            ripgrep_executable=self.fake_codex,
            read_only_runtime_roots=roots,
            codex_home=self.codex_home,
            scratch_root=self.scratch_root,
        )
        self.plan = SpiderFrontierPlan(
            experiment_id="proofgraph.spiders.research.constructor-smoke-test/1",
            classification="knowledge-controlled-constructor-smoke-test",
            targets=exact_six_arm_edge_layer(21),
            node_limit=20_000,
        )
        self.lean_command = (
            sys.executable,
            "-c",
            "print('constructor smoke never invokes Lean')",
        )

    def _reference(self) -> PreparedSpiderEndToEndLaunch:
        return prepare_spider_end_to_end_launch(
            ROOT,
            self.root / "reference-store",
            self.root / "reference.sqlite3",
            self.plan,
            self.live_config,
            lean_command=self.lean_command,
            lean_max_wall_time_ms=10_000,
            lean_max_peak_memory_bytes=512 * 1024 * 1024,
            source_build_step=None,
        )

    def _smoke(
        self,
        reference: PreparedSpiderEndToEndLaunch,
    ) -> PreparedSpiderConstructorSmoke:
        return prepare_spider_constructor_smoke(
            reference,
            store_root=self.root / "smoke-store",
            ledger_path=self.root / "smoke.sqlite3",
            observation_index_path=self.root / "smoke-observation.sqlite3",
        )

    @staticmethod
    def _tree_bytes(root: Path) -> dict[str, bytes]:
        return {
            path.relative_to(root).as_posix(): path.read_bytes()
            for path in sorted(root.rglob("*"))
            if path.is_file()
        }

    def _assert_secret_absent(self, smoke: PreparedSpiderConstructorSmoke) -> None:
        paths = [
            *(path for path in smoke.store_root.rglob("*") if path.is_file()),
            *(path for path in self.root.glob("smoke*.sqlite3*") if path.is_file()),
        ]
        self.assertTrue(paths)
        self.assertTrue(
            all(self.auth_secret not in path.read_bytes() for path in paths)
        )

    def test_prepare_is_disjoint_canonical_and_process_reconstructable(self) -> None:
        reference = self._reference()
        reference_store_before = self._tree_bytes(reference.store_root)
        reference_ledger_before = self._tree_bytes(self.root)["reference.sqlite3"]

        smoke = self._smoke(reference)

        self.assertIs(type(smoke), PreparedSpiderConstructorSmoke)
        self.assertEqual(
            SpiderConstructorSmokeDescriptor.from_bytes(
                smoke.descriptor.to_bytes()
            ),
            smoke.descriptor,
        )
        self.assertEqual(
            smoke.store.get(smoke.descriptor.payload_digest),
            smoke.descriptor.to_bytes(),
        )
        descriptor_fields = smoke.descriptor.to_dict()
        self.assertEqual(descriptor_fields["authority_effect"], "none")
        self.assertIs(descriptor_fields["credential_contents_hashed"], False)
        self.assertIs(descriptor_fields["credential_contents_retained"], False)
        with self.assertRaisesRegex(
            SpiderConstructorSmokeError,
            "profile differs",
        ):
            replace(
                smoke.descriptor,
                codex_boundary_profile=(
                    "proofgraph.spiders.research.live-codex-boundary/1@"
                    f"{smoke.descriptor.codex_boundary_manifest_digest}"
                ),
            )
        self.assertEqual(
            smoke.experiment.spec.limits.max_steps,
            SPIDER_CONSTRUCTOR_SMOKE_MAX_STEPS,
        )
        self.assertNotEqual(
            smoke.experiment.spec.campaign_digest,
            reference.experiment.spec.campaign_digest,
        )
        self.assertEqual(
            self._tree_bytes(reference.store_root),
            reference_store_before,
        )
        self.assertEqual(
            self._tree_bytes(self.root)["reference.sqlite3"],
            reference_ledger_before,
        )
        with SQLiteLedger(smoke.ledger_path) as ledger:
            state = ResearchJournal(ledger, smoke.store).resume(
                smoke.descriptor.campaign_digest
            )
            self.assertEqual(state.completed_steps, 0)
            self.assertIsNone(state.campaign_terminal)

        reconstructed = reconstruct_spider_constructor_smoke(
            reference,
            smoke.descriptor,
            store_root=smoke.store_root,
            ledger_path=smoke.ledger_path,
            observation_index_path=smoke.observation_index_path,
        )
        self.assertEqual(reconstructed.descriptor, smoke.descriptor)
        self.assertIsNot(reconstructed.store, smoke.store)
        self._assert_secret_absent(smoke)

        with self.assertRaisesRegex(
            SpiderConstructorSmokeError,
            "fixed live Codex boundary",
        ):
            prepare_spider_constructor_smoke(
                reference,
                store_root=self.bin_root / "unsafe-smoke-store",
                ledger_path=self.root / "unsafe-smoke.sqlite3",
                observation_index_path=(
                    self.root / "unsafe-smoke-observation.sqlite3"
                ),
            )
        self.assertFalse((self.bin_root / "unsafe-smoke-store").exists())

    def test_offline_run_commits_only_constructor_and_refuses_ambiguous_resume(
        self,
    ) -> None:
        reference = self._reference()
        reference_store_before = self._tree_bytes(reference.store_root)
        reference_ledger_before = self._tree_bytes(self.root)["reference.sqlite3"]
        smoke = self._smoke(reference)

        result = run_spider_constructor_smoke(smoke)

        self.assertEqual(result.terminal.stop_reason, ResearchStopReason.STEP_LIMIT)
        self.assertEqual(result.state.completed_steps, 31)
        self.assertEqual(result.state.failed_steps, 0)
        resumed = run_spider_constructor_smoke(
            reconstruct_spider_constructor_smoke(
                reference,
                smoke.descriptor,
                store_root=smoke.store_root,
                ledger_path=smoke.ledger_path,
                observation_index_path=smoke.observation_index_path,
            )
        )
        self.assertEqual(resumed, result)

        ambiguous_ledger_path = self.root / "ambiguous.sqlite3"
        ambiguous_index_path = self.root / "ambiguous-observation.sqlite3"
        with (
            SQLiteLedger(smoke.ledger_path) as source_ledger,
            SQLiteLedger(ambiguous_ledger_path) as target_ledger,
        ):
            source = ResearchJournal(source_ledger, smoke.store)
            target = ResearchJournal(target_ledger, smoke.store)
            source_state = source.resume(smoke.descriptor.campaign_digest)
            target.persist_initial_graph(smoke.experiment.initial_graph)
            target.append_campaign(smoke.experiment.spec)
            for ordinal in range(SPIDER_CONSTRUCTOR_SMOKE_PRELIVE_STEPS):
                decision = source_state.decisions[ordinal]
                terminal = source_state.step_terminals[ordinal]
                target.persist_proposed_action(
                    source.load_proposed_action(decision.selected_action_digest)
                )
                target.append_decision(decision)
                target.persist_attempt(
                    source.load_checked_attempt(
                        action_digest=terminal.action_digest,
                        submission_digest=terminal.submission_digest,
                        telemetry_digest=terminal.telemetry_digest,
                        check_result_digest=terminal.check_result_digest,
                    )
                )
                target.persist_delta(source.load_delta(terminal.delta_digest))
                target.append_step_terminal(terminal)
            open_decision = source_state.decisions[
                SPIDER_CONSTRUCTOR_SMOKE_PRELIVE_STEPS
            ]
            target.persist_proposed_action(
                source.load_proposed_action(open_decision.selected_action_digest)
            )
            target.append_decision(open_decision)
            ambiguous = target.resume(smoke.descriptor.campaign_digest)
            self.assertEqual(
                ambiguous.open_decision.ordinal,  # type: ignore[union-attr]
                SPIDER_CONSTRUCTOR_SMOKE_PRELIVE_STEPS,
            )

        ambiguous_smoke = replace(
            smoke,
            ledger_path=ambiguous_ledger_path,
            observation_index_path=ambiguous_index_path,
        )
        with self.assertRaisesRegex(
            SpiderConstructorSmokeAmbiguousExecutionError,
            "refusing a possible repeat",
        ):
            run_spider_constructor_smoke(ambiguous_smoke)
        self.assertEqual(
            self._tree_bytes(reference.store_root),
            reference_store_before,
        )
        self.assertEqual(
            self._tree_bytes(self.root)["reference.sqlite3"],
            reference_ledger_before,
        )
        self._assert_secret_absent(smoke)


if __name__ == "__main__":
    unittest.main()
