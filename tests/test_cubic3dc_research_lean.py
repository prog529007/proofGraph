from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.canonical import sha256_digest
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_cubic3dc.instances import (
    FROZEN_INSTANCES,
    FROZEN_MANIFEST,
    graph_for_house_of_graphs_id,
)
from proofgraph_cubic3dc.models import (
    EXACT_HOG_IDS,
    ExactInstanceManifest,
    ThreeDecompositionCertificate,
)
from proofgraph_cubic3dc_research.problem import package_from_manifest
from proofgraph_cubic3dc.search import find_three_decomposition
import proofgraph_cubic3dc_research.lean as cubic3dc_lean
from proofgraph_cubic3dc_research.lean import (
    CUBIC3DC_ASSEMBLY_GOAL_KIND,
    CUBIC3DC_ASSEMBLY_MODULE,
    CUBIC3DC_ASSEMBLY_THEOREM,
    CUBIC3DC_CERTIFICATE_MAX_REC_DEPTH,
    CUBIC3DC_DEFAULT_MEMORY_BYTES,
    CUBIC3DC_LEAF_MODULES,
    CUBIC3DC_LEAF_PATHS,
    CUBIC3DC_LEAN_COMMAND,
    CUBIC3DC_LEAN_PROFILE,
    Cubic3DCCheckedLeafReceipt,
    Cubic3DCLeanBoundaryError,
    Cubic3DCLeanExecutor,
    Cubic3DCLeanGoal,
    Cubic3DCLeanObservation,
    RankedGreenWitness,
    build_cubic3dc_lean_base_archive,
    checked_leaf_receipt,
    derive_ranked_green_witness,
    prepare_assembly_lean_goal,
    prepare_leaf_lean_goal,
    render_assembly_source,
    render_leaf_source,
)
from proofgraph_spider_research.end_to_end_lean import PINNED_LEAN_NUM_THREADS


ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "cubic3dc_lean_pack"


class Cubic3DCResearchLeanIdentityTests(unittest.TestCase):
    def test_exact_order_44_batch_2_surface(self) -> None:
        self.assertEqual(EXACT_HOG_IDS, (25159, 31145, 31147))
        self.assertEqual(
            CUBIC3DC_LEAN_PROFILE,
            "proofgraph.cubic3dc.research/exact-hog-44-batch2-lean-poc@2",
        )
        self.assertEqual(
            CUBIC3DC_LEAF_MODULES,
            (
                "ProofGraphSpiderUniversal.Hog25159",
                "ProofGraphSpiderUniversal.Hog31145",
                "ProofGraphSpiderUniversal.Hog31147",
            ),
        )
        self.assertEqual(
            CUBIC3DC_ASSEMBLY_MODULE,
            "ProofGraphSpiderUniversal.ExactHog44Batch2Assembly",
        )
        self.assertEqual(
            CUBIC3DC_ASSEMBLY_THEOREM,
            "ProofGraphCubic3DC.Experiment."
            "exactHog44Batch2_hasThreeDecompositions",
        )

        assembly = render_assembly_source().decode("utf-8")
        for house_of_graphs_id in EXACT_HOG_IDS:
            self.assertIn(
                f"HasThreeDecomposition hog{house_of_graphs_id}", assembly
            )
            self.assertIn(
                f"hog{house_of_graphs_id}_hasThreeDecomposition", assembly
            )
        self.assertEqual(assembly.count("HasThreeDecomposition hog"), 3)

    def test_leaf_renderer_has_a_bounded_decide_only_recursion_option(self) -> None:
        self.assertEqual(CUBIC3DC_CERTIFICATE_MAX_REC_DEPTH, 10_000)
        synthetic = ThreeDecompositionCertificate(
            graph_payload_digest=sha256_digest(b"synthetic graph identity"),
            edge_colors=("G",),
        )
        witness = RankedGreenWitness(parents=(0,), ranks=(0,))
        with patch.object(
            cubic3dc_lean,
            "derive_ranked_green_witness",
            return_value=witness,
        ):
            source = render_leaf_source(EXACT_HOG_IDS[0], synthetic).decode(
                "utf-8"
            )

        expected = f"""theorem hog25159_certificateAccepted :
    checkThreeDecomposition hog25159 hog25159Certificate = true := by
  set_option maxRecDepth {CUBIC3DC_CERTIFICATE_MAX_REC_DEPTH} in
    decide
"""
        self.assertIn(expected, source)
        self.assertEqual(source.count("set_option maxRecDepth"), 1)
        self.assertNotIn(
            "set_option maxRecDepth", render_assembly_source().decode()
        )

    def test_executor_and_checker_identities_bind_the_revised_source(self) -> None:
        toolchain_digest = sha256_digest(b"synthetic pinned toolchain")
        first_source_digest = sha256_digest(b"renderer source revision one")
        second_source_digest = sha256_digest(b"renderer source revision two")
        with patch.object(
            cubic3dc_lean._sealed,
            "resolved_lean_toolchain_digest",
            return_value=toolchain_digest,
        ):
            with patch.object(
                cubic3dc_lean, "_SOURCE_DIGEST", first_source_digest
            ):
                first_executor = cubic3dc_lean.cubic3dc_lean_executor_identity()
                first_checker = cubic3dc_lean.cubic3dc_lean_checker_identity()
            with patch.object(
                cubic3dc_lean, "_SOURCE_DIGEST", second_source_digest
            ):
                second_executor = cubic3dc_lean.cubic3dc_lean_executor_identity()
                second_checker = cubic3dc_lean.cubic3dc_lean_checker_identity()

        self.assertNotEqual(first_executor, second_executor)
        self.assertNotEqual(first_checker, second_checker)


class Cubic3DCResearchLeanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        certificates = []
        for house_of_graphs_id in EXACT_HOG_IDS:
            certificate = find_three_decomposition(
                graph_for_house_of_graphs_id(house_of_graphs_id)
            )
            if certificate is None:
                raise AssertionError("exact cubic 3DC search failed in test setup")
            certificates.append(certificate)
        cls.certificates = tuple(certificates)

    def test_bfs_witness_and_exact_rendered_surfaces(self) -> None:
        for house_of_graphs_id, certificate, module in zip(
            EXACT_HOG_IDS,
            self.certificates,
            CUBIC3DC_LEAF_MODULES,
            strict=True,
        ):
            graph = graph_for_house_of_graphs_id(house_of_graphs_id)
            witness = derive_ranked_green_witness(graph, certificate)
            self.assertEqual(witness.parents[0], 0)
            self.assertEqual(witness.ranks[0], 0)
            green = {
                edge
                for edge, color in zip(
                    graph.edges, certificate.edge_colors, strict=True
                )
                if color == "G"
            }
            for vertex in range(1, graph.vertex_count):
                parent = witness.parents[vertex]
                self.assertIn(tuple(sorted((vertex, parent))), green)
                self.assertLess(witness.ranks[parent], witness.ranks[vertex])

            source = render_leaf_source(house_of_graphs_id, certificate)
            self.assertEqual(
                source,
                render_leaf_source(house_of_graphs_id, certificate),
            )
            self.assertTrue(
                source.startswith(
                    b"import ProofGraphCubic3DC.Checker\n"
                )
            )
            self.assertIn(
                f"def hog{house_of_graphs_id} : ExactGraph".encode(),
                source,
            )
            self.assertIn(
                f"hog{house_of_graphs_id}_hasThreeDecomposition".encode(),
                source,
            )
            self.assertNotIn(module.encode(), source)

        assembly = render_assembly_source().decode("utf-8")
        imports = tuple(
            line.removeprefix("import ")
            for line in assembly.splitlines()
            if line.startswith("import ")
        )
        self.assertEqual(imports, CUBIC3DC_LEAF_MODULES)
        self.assertEqual(len(imports), 3)

    def test_invalid_certificate_fails_before_rendering(self) -> None:
        certificate = self.certificates[0]
        colors = list(certificate.edge_colors)
        colors[0] = "R" if colors[0] != "R" else "B"
        corrupt = ThreeDecompositionCertificate(
            graph_payload_digest=certificate.graph_payload_digest,
            edge_colors=tuple(colors),
        )
        with self.assertRaises(Cubic3DCLeanBoundaryError):
            render_leaf_source(EXACT_HOG_IDS[0], corrupt)

    @unittest.skipUnless(shutil.which("lake"), "Lake is not installed")
    def test_synthetic_three_record_package_generates_and_compiles_exact_graph(self) -> None:
        synthetic_ids = (40001, 40003, 40005)
        manifest = ExactInstanceManifest(
            instances=tuple(
                replace(
                    instance,
                    house_of_graphs_id=house_of_graphs_id,
                    source_url=(
                        "https://houseofgraphs.org/api/graphs/"
                        f"{house_of_graphs_id}"
                    ),
                )
                for instance, house_of_graphs_id in zip(
                    FROZEN_INSTANCES, synthetic_ids, strict=True
                )
            ),
            problem_id="synthetic-cubic3dc-lean-package-v1",
            retrieved_on="2026-08-23",
        )
        package = package_from_manifest(
            manifest,
            repository_relative_root="problems/synthetic-cubic3dc-lean-package",
        )
        sources = tuple(
            render_leaf_source(
                house_of_graphs_id,
                certificate,
                problem_package=package,
            )
            for house_of_graphs_id, certificate in zip(
                synthetic_ids, self.certificates, strict=True
            )
        )
        self.assertTrue(
            all(
                source.startswith(b"import ProofGraphCubic3DC.Checker\n")
                and b" : ExactGraph where\n" in source
                for source in sources
            )
        )
        assembly = render_assembly_source(problem_package=package).decode()
        for house_of_graphs_id in synthetic_ids:
            self.assertIn(f"Hog{house_of_graphs_id}", assembly)

        with tempfile.TemporaryDirectory(
            prefix="proofgraph-cubic3dc-synthetic-lean-"
        ) as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "cas")
            base_digest = store.put(build_cubic3dc_lean_base_archive(PACK))
            executor = Cubic3DCLeanExecutor(
                store, problem_package=package
            )
            receipts = []
            for house_of_graphs_id, certificate in zip(
                synthetic_ids, self.certificates, strict=True
            ):
                goal = prepare_leaf_lean_goal(
                    store,
                    base_project_payload_digest=base_digest,
                    task_claim_digest=manifest.payload_digest,
                    house_of_graphs_id=house_of_graphs_id,
                    certificate=certificate,
                    problem_package=package,
                )
                observation = executor.execute(goal)
                self.assertEqual(observation.result, "pass")
                receipts.append(
                    checked_leaf_receipt(store, goal, observation)
                )
            with self.assertRaisesRegex(
                Cubic3DCLeanBoundaryError, "another problem package"
            ):
                Cubic3DCLeanExecutor(store).execute(goal)
            assembly_goal = prepare_assembly_lean_goal(
                store,
                task_claim_digest=manifest.payload_digest,
                checked_leaf_receipt_payload_digests=tuple(
                    item.payload_digest for item in receipts
                ),
                problem_package=package,
            )
            assembly_observation = executor.execute(assembly_goal)
        self.assertEqual(assembly_observation.result, "pass")

    @staticmethod
    def _synthetic_passing_observation(
        store: FilesystemContentAddressedStore,
        goal: Cubic3DCLeanGoal,
    ) -> Cubic3DCLeanObservation:
        empty_digest = store.put(b"")
        observation = Cubic3DCLeanObservation(
            goal_payload_digest=goal.payload_digest,
            theorem_name=goal.theorem_name,
            candidate_source_payload_digest=goal.candidate_source_payload_digest,
            source_archive_payload_digest=goal.source_archive_payload_digest,
            support_source_payload_digests=(),
            support_observation_payload_digests=(),
            support_receipt_payload_digests=(),
            result="pass",
            raw_exit_status="succeeded",
            raw_exit_code=0,
            wall_time_ms=1,
            stdout_payload_digest=empty_digest,
            stdout_size_bytes=0,
            stderr_payload_digest=empty_digest,
            stderr_size_bytes=0,
            reported_axiom_surface=("propext",),
            escape_hatch_tokens=(),
        )
        store.put(observation.to_bytes())
        return observation

    def test_assembly_binds_ordered_leaf_goal_observation_receipt_and_source(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-cubic3dc-chain-") as tmp:
            store = FilesystemContentAddressedStore(Path(tmp) / "cas")
            base_digest = store.put(build_cubic3dc_lean_base_archive(PACK))
            receipts = []
            leaf_goals = []
            observations = []
            for house_of_graphs_id, certificate in zip(
                EXACT_HOG_IDS, self.certificates, strict=True
            ):
                goal = prepare_leaf_lean_goal(
                    store,
                    base_project_payload_digest=base_digest,
                    task_claim_digest=FROZEN_MANIFEST.payload_digest,
                    house_of_graphs_id=house_of_graphs_id,
                    certificate=certificate,
                )
                observation = self._synthetic_passing_observation(store, goal)
                receipt = checked_leaf_receipt(store, goal, observation)
                leaf_goals.append(goal)
                observations.append(observation)
                receipts.append(receipt)

            receipt_digests = tuple(item.payload_digest for item in receipts)
            goal = prepare_assembly_lean_goal(
                store,
                task_claim_digest=FROZEN_MANIFEST.payload_digest,
                checked_leaf_receipt_payload_digests=receipt_digests,
            )
            self.assertEqual(goal.goal_kind, CUBIC3DC_ASSEMBLY_GOAL_KIND)
            self.assertEqual(goal.support_source_paths, CUBIC3DC_LEAF_PATHS)
            self.assertEqual(
                goal.support_source_payload_digests,
                tuple(item.source_payload_digest for item in receipts),
            )
            self.assertEqual(
                goal.support_goal_payload_digests,
                tuple(item.payload_digest for item in leaf_goals),
            )
            self.assertEqual(
                goal.support_observation_payload_digests,
                tuple(item.payload_digest for item in observations),
            )
            self.assertEqual(goal.support_receipt_payload_digests, receipt_digests)
            self.assertEqual(Cubic3DCLeanGoal.from_bytes(goal.to_bytes()), goal)
            for receipt in receipts:
                self.assertEqual(
                    Cubic3DCCheckedLeafReceipt.from_bytes(receipt.to_bytes()),
                    receipt,
                )

            with self.assertRaises(Cubic3DCLeanBoundaryError):
                prepare_assembly_lean_goal(
                    store,
                    task_claim_digest=FROZEN_MANIFEST.payload_digest,
                    checked_leaf_receipt_payload_digests=(
                        receipt_digests[1],
                        receipt_digests[0],
                        receipt_digests[2],
                    ),
                )

    def test_candidate_cross_splice_fails_before_execution(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-cubic3dc-splice-") as tmp:
            store = FilesystemContentAddressedStore(Path(tmp) / "cas")
            base_digest = store.put(build_cubic3dc_lean_base_archive(PACK))
            goal = prepare_leaf_lean_goal(
                store,
                base_project_payload_digest=base_digest,
                task_claim_digest=FROZEN_MANIFEST.payload_digest,
                house_of_graphs_id=EXACT_HOG_IDS[0],
                certificate=self.certificates[0],
            )
            changed_digest = store.put(b"import ProofGraphCubic3DC.ExactInstances\n")
            changed = replace(
                goal, candidate_source_payload_digest=changed_digest
            )
            with self.assertRaisesRegex(
                Cubic3DCLeanBoundaryError,
                "differs from its exact certificate",
            ):
                Cubic3DCLeanExecutor(store).execute(changed)

    @unittest.skipUnless(shutil.which("lake"), "Lake is not installed")
    def test_one_real_leaf_passes_the_sealed_kernel_boundary(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-cubic3dc-kernel-") as tmp:
            store = FilesystemContentAddressedStore(Path(tmp) / "cas")
            base_digest = store.put(build_cubic3dc_lean_base_archive(PACK))
            goal = prepare_leaf_lean_goal(
                store,
                base_project_payload_digest=base_digest,
                task_claim_digest=FROZEN_MANIFEST.payload_digest,
                house_of_graphs_id=EXACT_HOG_IDS[0],
                certificate=self.certificates[0],
            )
            observation = Cubic3DCLeanExecutor(store).execute(goal)
        self.assertEqual(observation.result, "pass")
        self.assertEqual(observation.raw_exit_status, "succeeded")
        self.assertEqual(observation.raw_exit_code, 0)
        self.assertEqual(observation.reported_axiom_surface, ("propext",))
        self.assertEqual(observation.escape_hatch_tokens, ())
        self.assertEqual(PINNED_LEAN_NUM_THREADS, "1")
        self.assertEqual(CUBIC3DC_DEFAULT_MEMORY_BYTES, 12 * 1024**3)
        self.assertEqual(CUBIC3DC_LEAN_COMMAND, ("lake", "build", "ProofGraphSpiderUniversal"))


if __name__ == "__main__":
    unittest.main()
