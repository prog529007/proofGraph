from __future__ import annotations

from io import BytesIO
from pathlib import Path
import shutil
import stat
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from tests._live_runtime_support import (
    minimal_python_runtime_roots,
    resolved_python_executable,
)
from proofgraph.canonical import sha256_digest
from proofgraph.models import Artifact
from proofgraph_research.codex_executor import CodexCliResearchExecutor
from proofgraph_research.components import InProcessResearchExecutor
from proofgraph_research.models import ResearchStateView
from proofgraph_spider_research.end_to_end_live import (
    SPIDER_LIVE_CODEX_AUTH_ENTRIES,
    SpiderLiveCodexBoundaryConfig,
)

from proofgraph_cubic3dc_research.adapter import (
    STAGE_CHECKED_CERTIFICATE,
    STAGE_LEAN_ASSEMBLY,
    STAGE_LEAN_LEAF,
    Cubic3DCResearchCampaignAdapter,
)
from proofgraph_cubic3dc_research.codex import (
    Cubic3DCLiveCodexExecutorFactory,
)
from proofgraph_cubic3dc_research.executor import (
    Cubic3DCHeterogeneousAttemptExecutor,
)
from proofgraph_cubic3dc_research.components import (
    Cubic3DCSkepticFallbackChecker,
    Cubic3DCSkepticFallbackWorker,
)
from proofgraph_cubic3dc_research.launch import (
    Cubic3DCLaunchError,
    PreparedCubic3DCLaunch,
    build_cubic3dc_repository_snapshot,
    open_cubic3dc_execution,
    open_cubic3dc_observation,
    prepare_cubic3dc_lean_base_archive,
    prepare_cubic3dc_launch,
)
import proofgraph_cubic3dc_research.launch as cubic3dc_launch_module
from proofgraph_cubic3dc_research.problem import (
    load_cubic3dc_problem_package,
)
from proofgraph_cubic3dc_research.lean import (
    cubic3dc_lean_executor_identity,
)
from proofgraph_cubic3dc_research.wire import (
    STAGE_EXPLORATION,
    STAGE_SKEPTIC,
    Cubic3DCStageRequest,
)


ROOT = Path(__file__).resolve().parents[1]
BATCH3_ROOT = "problems/hoffmann_ostenhof_3dc_exact44_batch3"


class Cubic3DCResearchLaunchTests(unittest.TestCase):
    def setUp(self) -> None:
        bwrap = shutil.which("bwrap")
        if bwrap is None:
            self.skipTest("bubblewrap is required for the live boundary fixture")
        self.temporary = tempfile.TemporaryDirectory(
            prefix="proofgraph-cubic3dc-launch-"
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
            f"#!{resolved_python_executable().as_posix()}\nraise SystemExit(0)\n",
            encoding="utf-8",
        )
        self.fake_codex.chmod(
            self.fake_codex.stat().st_mode
            | stat.S_IXUSR
            | stat.S_IXGRP
            | stat.S_IXOTH
        )
        auth = self.codex_home / SPIDER_LIVE_CODEX_AUTH_ENTRIES[0]
        auth.write_bytes(b'{"token":"offline-cubic3dc-launch-fixture"}\n')
        auth.chmod(0o600)
        self.live_config = SpiderLiveCodexBoundaryConfig(
            model="gpt-5.6-sol",
            codex_executable=self.fake_codex,
            bubblewrap_executable=Path(bwrap).resolve(strict=True),
            ripgrep_executable=self.fake_codex,
            read_only_runtime_roots=minimal_python_runtime_roots(
                self.fake_codex
            ),
            codex_home=self.codex_home,
            scratch_root=self.scratch_root,
        )
        self.build_calls: list[Path] = []

    def _build_step(self, staging: Path) -> None:
        self.build_calls.append(staging)
        marker = staging / ".lake" / "build" / "launch-prebuild.marker"
        marker.parent.mkdir(parents=True)
        marker.write_bytes(b"clean-prebuild-completed\n")

    def _prepare(self) -> PreparedCubic3DCLaunch:
        return prepare_cubic3dc_launch(
            ROOT,
            self.runtime_root / "store",
            self.runtime_root / "research.sqlite3",
            self.live_config,
            classification="launch-focused-test",
            lean_build_step=self._build_step,
            max_codex_wall_time_ms=10_000,
            max_codex_tool_calls=8,
            max_codex_network_requests=8,
        )

    def test_preparation_retains_result_free_seed_and_opens_ui_and_resume(self) -> None:
        launch = self._prepare()
        self.assertEqual(len(self.build_calls), 1)
        self.assertTrue(
            launch.store.contains(launch.locator.repository_snapshot_digest)
        )
        self.assertTrue(
            launch.store.contains(launch.locator.lean_base_project_payload_digest)
        )
        self.assertTrue(
            launch.store.contains(launch.locator.codex_boundary_manifest_digest)
        )
        self.assertTrue(launch.store.contains(launch.plan.payload_digest))
        self.assertEqual(
            launch.plan.lean_implementation_digest,
            cubic3dc_lean_executor_identity(),
        )
        self.assertEqual(launch.seed.initial_graph.assessments, ())
        self.assertIsInstance(launch.adapter, Cubic3DCResearchCampaignAdapter)
        self.assertIsInstance(
            launch.in_process_executor, InProcessResearchExecutor
        )
        self.assertIsInstance(
            launch.codex_executor_factory, Cubic3DCLiveCodexExecutorFactory
        )

        self.assertIsInstance(
            launch.attempt_executor, Cubic3DCHeterogeneousAttemptExecutor
        )
        self.assertEqual(
            len(launch.attempt_executor.static_worker_identity_digests),
            5,
        )
        self.assertTrue(
            any(
                isinstance(worker, Cubic3DCSkepticFallbackWorker)
                for worker in launch.registry._workers.values()
            )
        )
        self.assertTrue(
            any(
                isinstance(checker, Cubic3DCSkepticFallbackChecker)
                for checker in launch.registry._checkers.values()
            )
        )

        with open_cubic3dc_observation(launch.locator) as opened:
            snapshot = opened.observer.snapshot()
            self.assertEqual(
                snapshot.campaign_digest, launch.locator.campaign_digest
            )
            self.assertEqual(snapshot.resources.completed_steps, 0)
            self.assertEqual(snapshot.resources.failed_steps, 0)
        argv = launch.locator.web_ui_argv()
        self.assertIn("proofgraph_research.web_ui", argv)
        self.assertIn(launch.locator.campaign_digest, argv)
        self.assertIn("--runtime-activity", argv)
        self.assertIn(launch.locator.runtime_activity_path.as_posix(), argv)
        self.assertEqual(
            launch.codex_executor_factory.runtime_activity_path,
            launch.locator.runtime_activity_path,
        )

        with open_cubic3dc_execution(launch) as execution:
            self.assertEqual(execution.seed.spec, launch.seed.spec)
            self.assertEqual(
                execution.observation.journal.resume(
                    launch.locator.campaign_digest
                ).completed_steps,
                0,
            )

    def test_batch3_prepare_and_reopen_are_target_free_and_package_bound(self) -> None:
        package = load_cubic3dc_problem_package(ROOT, BATCH3_ROOT)
        with patch.object(
            cubic3dc_launch_module,
            "find_three_decomposition",
            side_effect=AssertionError("batch3 finder must not run during preflight"),
        ):
            launch = prepare_cubic3dc_launch(
                ROOT,
                self.runtime_root / "batch3-store",
                self.runtime_root / "batch3-research.sqlite3",
                self.live_config,
                classification="batch3-target-free-preflight",
                lean_build_step=self._build_step,
                max_codex_wall_time_ms=10_000,
                max_codex_tool_calls=8,
                max_codex_network_requests=8,
                problem_package=package,
            )
            self.assertEqual(launch.problem_package, package)
            self.assertEqual(
                launch.attempt_executor.problem_package, package
            )
            self.assertEqual(
                launch.plan.manifest_payload_digest,
                package.manifest_payload_digest,
            )
            self.assertEqual(
                launch.plan.problem_package_identity_digest,
                package.package_identity_digest,
            )
            self.assertNotEqual(
                launch.plan.lean_implementation_digest,
                cubic3dc_lean_executor_identity(),
            )
            with open_cubic3dc_execution(launch) as opened:
                self.assertEqual(opened.seed.problem_package, package)
                self.assertEqual(
                    opened.attempt_executor.problem_package, package
                )

    def test_snapshot_is_deterministic_and_excludes_local_build_cache(self) -> None:
        first = build_cubic3dc_repository_snapshot(ROOT)
        second = build_cubic3dc_repository_snapshot(ROOT)
        self.assertEqual(first, second)
        with tarfile.open(fileobj=BytesIO(first), mode="r:") as archive:
            names = tuple(item.name for item in archive)
        self.assertIn(
            "problems/hoffmann_ostenhof_3dc_exact44_batch2/statement.md", names
        )
        self.assertNotIn(
            "problems/hoffmann_ostenhof_3dc_exact30/statement.md", names
        )
        self.assertIn(
            "src/proofgraph_cubic3dc_research/adapter.py", names
        )
        self.assertFalse(any("/.lake/" in f"/{name}/" for name in names))

    def test_adapter_rich_skeptic_reconstructs_through_launch_live_factory(self) -> None:
        launch = self._prepare()
        producer = sha256_digest(b"launch skeptic fixture producer")
        additions: list[Artifact] = []

        def add(
            *,
            stage: str,
            role: str,
            claim,
            house_of_graphs_id: int | None,
            label: str,
        ) -> Artifact:
            payload_digest = launch.store.put(label.encode("utf-8"))
            artifact = Artifact(
                payload_digest=payload_digest,
                kind="proofgraph.research/Cubic3DCTestArtifact@1",
                problem_version=claim.problem_version,
                domain_pack_and_version=(
                    claim.logical_scope.domain_pack_and_version
                ),
                logical_scope=claim.logical_scope,
                producer_attempt=producer,
                parent_artifact_digests=(),
                declared_trust_requirements={"authority_effect": "none"},
                provenance={
                    "house_of_graphs_id": house_of_graphs_id,
                    "plan_payload_digest": launch.plan.payload_digest,
                    "role": role,
                    "stage": stage,
                },
                media_type="application/octet-stream",
            ).with_digest()
            additions.append(artifact)
            return artifact

        for house_of_graphs_id, claim in launch.seed.instance_claims.items():
            add(
                stage=STAGE_EXPLORATION,
                role="memo",
                claim=claim,
                house_of_graphs_id=house_of_graphs_id,
                label=f"exploration-{house_of_graphs_id}",
            )
            add(
                stage=STAGE_CHECKED_CERTIFICATE,
                role="certificate",
                claim=claim,
                house_of_graphs_id=house_of_graphs_id,
                label=f"certificate-{house_of_graphs_id}",
            )
            for role in ("source", "goal", "observation", "receipt"):
                add(
                    stage=STAGE_LEAN_LEAF,
                    role=role,
                    claim=claim,
                    house_of_graphs_id=house_of_graphs_id,
                    label=f"leaf-{role}-{house_of_graphs_id}",
                )
        for role in ("source", "goal", "observation"):
            add(
                stage=STAGE_LEAN_ASSEMBLY,
                role=role,
                claim=launch.seed.root_claim,
                house_of_graphs_id=None,
                label=f"assembly-{role}",
            )

        initial = launch.seed.initial_graph
        state = ResearchStateView(
            campaign_digest=launch.seed.spec.campaign_digest,
            root_question_digest=initial.root_question_digest,
            frontier_digest=sha256_digest(b"launch skeptic frontier"),
            completed_steps=0,
            failed_steps=0,
            completed_actions=(),
            artifacts=tuple(
                sorted(
                    (*initial.artifacts, *additions),
                    key=lambda item: item.artifact_digest,
                )
            ),
            claims=initial.claims,
            edges=initial.edges,
            assessments=(),
            opaque_observation_digests=initial.opaque_observation_digests,
        )
        observations = {
            digest: launch.store.get(digest)
            for digest in state.opaque_observation_digests
        }
        proposals = launch.adapter.propose_actions(state, observations)
        self.assertEqual(len(proposals), 1)
        action = proposals[0]
        request = Cubic3DCStageRequest.from_bytes(
            action.new_input_blobs[0].payload
        )
        self.assertEqual(request.stage, STAGE_SKEPTIC)
        self.assertEqual(len(request.ordered_input_digests), 26)
        for blob in action.new_input_blobs:
            launch.store.put(blob.payload, expected_id=blob.payload_digest)
        executor = launch.codex_executor_factory(action, launch.store)
        self.assertIsInstance(executor, CodexCliResearchExecutor)

    def test_clean_prebuild_rejects_source_mutation(self) -> None:
        def mutate(staging: Path) -> None:
            (staging / "lakefile.toml").write_bytes(b"changed\n")

        with self.assertRaisesRegex(
            Cubic3DCLaunchError, "modified a frozen input"
        ):
            prepare_cubic3dc_lean_base_archive(ROOT, build_step=mutate)


if __name__ == "__main__":
    unittest.main()
