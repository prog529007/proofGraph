from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import sha256_digest
from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_cubic3dc.instances import (
    FROZEN_INSTANCES,
    FROZEN_MANIFEST,
    load_frozen_manifest,
)
from proofgraph_cubic3dc.models import ExactInstanceManifest
from proofgraph_cubic3dc_research.problem import (
    Cubic3DCProblemPackageError,
    DEFAULT_CUBIC3DC_PROBLEM_ROOT,
    default_cubic3dc_problem_package,
    load_cubic3dc_problem_package,
    package_from_manifest,
)
from proofgraph_cubic3dc_research.components import (
    EXPLORE_ACTION_KIND,
    build_exploration_actions,
    cubic3dc_worker_identity,
)
from proofgraph_cubic3dc_research.wire import Cubic3DCStageRequest


ROOT = Path(__file__).resolve().parents[1]
BATCH3_ROOT = "problems/hoffmann_ostenhof_3dc_exact44_batch3"
BATCH3_MANIFEST_BODY_DIGEST = (
    "sha256:b3df3799d5ce5711c91430de2027fcf048db9b533d816d36e9e40d9bf9044dcc"
)
BATCH3_MANIFEST_FILE_DIGEST = (
    "sha256:9c939629fadd1e8da827902812c115fe41537f87972d2d6fec981b84f37fb3f1"
)


def instances_with_ids(ids: tuple[int, ...]):  # type: ignore[no-untyped-def]
    return tuple(
        replace(
            FROZEN_INSTANCES[index % len(FROZEN_INSTANCES)],
            house_of_graphs_id=house_of_graphs_id,
            source_url=(
                "https://houseofgraphs.org/api/graphs/"
                f"{house_of_graphs_id}"
            ),
        )
        for index, house_of_graphs_id in enumerate(ids)
    )


class Cubic3DCProblemPackageTests(unittest.TestCase):
    def test_default_and_repository_loaded_packages_are_identical(self) -> None:
        expected = default_cubic3dc_problem_package()
        observed = load_cubic3dc_problem_package(
            ROOT, DEFAULT_CUBIC3DC_PROBLEM_ROOT
        )
        self.assertEqual(observed, expected)
        self.assertEqual(observed.manifest, FROZEN_MANIFEST)
        checked_in_payload = (
            ROOT / DEFAULT_CUBIC3DC_PROBLEM_ROOT / "instances.json"
        ).read_bytes()
        self.assertEqual(checked_in_payload, FROZEN_MANIFEST.to_bytes() + b"\n")
        self.assertEqual(load_frozen_manifest(checked_in_payload), FROZEN_MANIFEST)
        self.assertEqual(
            observed.house_of_graphs_ids,
            tuple(item.house_of_graphs_id for item in FROZEN_INSTANCES),
        )
        for house_of_graphs_id, digest in zip(
            observed.house_of_graphs_ids,
            observed.graph_payload_digests,
            strict=True,
        ):
            self.assertEqual(
                observed.graph_for_house_of_graphs_id(
                    house_of_graphs_id
                ).payload_digest,
                digest,
            )

    def test_another_prospectively_frozen_manifest_is_not_a_global_relock(self) -> None:
        synthetic_instances = instances_with_ids((40001, 40003, 40005))
        manifest = ExactInstanceManifest(
            instances=synthetic_instances,
            problem_id="synthetic-cubic3dc-package-test-v1",
            retrieved_on="2026-08-23",
        )
        package = package_from_manifest(
            manifest,
            repository_relative_root="problems/synthetic-cubic3dc-package-test",
        )
        self.assertEqual(package.manifest_payload_digest, manifest.payload_digest)
        self.assertNotEqual(
            package.manifest_payload_digest, FROZEN_MANIFEST.payload_digest
        )
        self.assertEqual(package.house_of_graphs_ids, (40001, 40003, 40005))

        claims = {
            item: sha256_digest(f"synthetic-claim-{item}".encode())
            for item in package.house_of_graphs_ids
        }
        actions = build_exploration_actions(
            adapter_id="proofgraph.cubic3dc.research/exact-hog44-batch2@1",
            frontier_digest=sha256_digest(b"synthetic frontier"),
            subject_claim_digests=claims,
            implementation_identity_digest=sha256_digest(
                b"synthetic exploration implementation"
            ),
            problem_package=package,
        )
        implementation = sha256_digest(
            b"synthetic exploration implementation"
        )
        self.assertNotEqual(
            cubic3dc_worker_identity(
                EXPLORE_ACTION_KIND,
                implementation,
                problem_package=package,
            ),
            cubic3dc_worker_identity(EXPLORE_ACTION_KIND, implementation),
        )
        self.assertEqual(len(actions), 3)
        for action, house_of_graphs_id in zip(
            actions, package.house_of_graphs_ids, strict=True
        ):
            request = Cubic3DCStageRequest.from_bytes(
                action.new_input_blobs[0].payload
            )
            self.assertEqual(
                request.ordered_input_digests,
                (
                    package.manifest_payload_digest,
                    package.graph_for_house_of_graphs_id(
                        house_of_graphs_id
                    ).payload_digest,
                ),
            )

    def test_generic_manifest_requires_three_ascending_unique_ids(self) -> None:
        for ids in (
            (40001, 40003),
            (40001, 40003, 40005, 40007),
            (40001, 40001, 40005),
            (40003, 40001, 40005),
        ):
            with self.subTest(ids=ids):
                with self.assertRaises(GraphSchemaError):
                    ExactInstanceManifest(
                        instances=instances_with_ids(ids),
                        problem_id="generic-three-id-validation-v1",
                        retrieved_on="2026-08-23",
                    )

        for problem_id, retrieved_on in (
            ("Generic-Uppercase", "2026-08-23"),
            ("generic-three-id-validation-v1", "2026-8-23"),
            ("generic-three-id-validation-v1", "not-a-date"),
        ):
            with self.subTest(problem_id=problem_id, retrieved_on=retrieved_on):
                with self.assertRaises(GraphSchemaError):
                    ExactInstanceManifest(
                        instances=instances_with_ids((40001, 40003, 40005)),
                        problem_id=problem_id,
                        retrieved_on=retrieved_on,
                    )

        corrupted = instances_with_ids((40001, 40003, 40005))[0]
        object.__setattr__(corrupted, "source_url", "https://example.invalid/")
        with self.assertRaises(GraphSchemaError):
            ExactInstanceManifest(
                instances=(
                    corrupted,
                    *instances_with_ids((40003, 40005)),
                ),
                problem_id="generic-nested-revalidation-v1",
                retrieved_on="2026-08-23",
            )

    def test_loader_accepts_only_canonical_body_with_optional_single_lf(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-cubic3dc-package-"
        ) as temporary:
            repository = Path(temporary).resolve(strict=True)
            package_root = repository / "problems" / "candidate"
            package_root.mkdir(parents=True)
            manifest_path = package_root / "instances.json"
            canonical = FROZEN_MANIFEST.to_bytes()
            for payload in (canonical, canonical + b"\n"):
                with self.subTest(accepted_payload=payload[-1:]):
                    manifest_path.write_bytes(payload)
                    self.assertEqual(
                        load_cubic3dc_problem_package(
                            repository, "problems/candidate"
                        ).manifest,
                        FROZEN_MANIFEST,
                    )

            pretty = json.dumps(
                json.loads(canonical),
                indent=2,
                sort_keys=True,
            ).encode("utf-8")
            for payload in (
                canonical + b"\n\n",
                canonical + b" ",
                b" " + canonical,
                pretty,
            ):
                with self.subTest(rejected_payload=payload[:20]):
                    manifest_path.write_bytes(payload)
                    with self.assertRaises(Cubic3DCProblemPackageError):
                        load_cubic3dc_problem_package(
                            repository, "problems/candidate"
                        )

    def test_loader_rejects_escape_aliases_and_symlink_boundaries(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-cubic3dc-confinement-"
        ) as temporary:
            root = Path(temporary).resolve(strict=True)
            repository = root / "repository"
            package_root = repository / "problems" / "candidate"
            package_root.mkdir(parents=True)
            manifest_path = package_root / "instances.json"
            manifest_path.write_bytes(FROZEN_MANIFEST.to_bytes() + b"\n")

            for problem_root in (
                "../candidate",
                "problems",
                "problems//candidate",
                "problems/./candidate",
                "problems/candidate/",
                "problems/Candidate",
                "problems/candidate name",
                package_root,
            ):
                with self.subTest(problem_root=problem_root):
                    with self.assertRaises(Cubic3DCProblemPackageError):
                        load_cubic3dc_problem_package(repository, problem_root)

            repository_link = root / "repository-link"
            repository_link.symlink_to(repository, target_is_directory=True)
            with self.assertRaisesRegex(
                Cubic3DCProblemPackageError,
                "repository root must not be a symlink",
            ):
                load_cubic3dc_problem_package(
                    repository_link, "problems/candidate"
                )

            problem_link = repository / "problems" / "problem-link"
            problem_link.symlink_to(package_root, target_is_directory=True)
            with self.assertRaisesRegex(
                Cubic3DCProblemPackageError,
                "confined non-symlink",
            ):
                load_cubic3dc_problem_package(
                    repository, "problems/problem-link"
                )

            linked_manifest_root = repository / "problems" / "linked-manifest"
            linked_manifest_root.mkdir()
            (linked_manifest_root / "instances.json").symlink_to(manifest_path)
            with self.assertRaisesRegex(
                Cubic3DCProblemPackageError,
                "confined regular file",
            ):
                load_cubic3dc_problem_package(
                    repository, "problems/linked-manifest"
                )

    def test_batch3_loader_identities_match_checked_in_input_bytes(self) -> None:
        manifest_path = ROOT / BATCH3_ROOT / "instances.json"
        checked_in_payload = manifest_path.read_bytes()
        package = load_cubic3dc_problem_package(ROOT, BATCH3_ROOT)

        self.assertEqual(checked_in_payload, package.manifest_payload + b"\n")
        self.assertEqual(
            sha256_digest(package.manifest_payload),
            BATCH3_MANIFEST_BODY_DIGEST,
        )
        self.assertEqual(
            sha256_digest(checked_in_payload),
            BATCH3_MANIFEST_FILE_DIGEST,
        )
        self.assertEqual(
            package.manifest_payload_digest,
            BATCH3_MANIFEST_BODY_DIGEST,
        )
        self.assertEqual(
            package.problem_id,
            "hoffmann-ostenhof-3-decomposition-exact-hog-44-batch3-v1",
        )
        self.assertEqual(package.manifest.retrieved_on, "2026-08-23")
        self.assertEqual(package.house_of_graphs_ids, (31149, 31151, 31153))
        self.assertEqual(
            package.graph_payload_digests,
            (
                "sha256:6fc00a5356ae312894fe96e1f0874401cb7e9a1ac86ea7f59b59a4dd1024d158",
                "sha256:15a7093c2da645280d14e4d2f2981582b94b7ea9d59b0c5455dd3a0d33e6e4cd",
                "sha256:edc428725997efadf467aa9a74c3ef5bce24edb3f143dca18a84fd55cb3cd31b",
            ),
        )
        self.assertEqual(
            tuple(
                sha256_digest(item.graph6.encode("ascii"))
                for item in package.manifest.instances
            ),
            tuple(
                item.graph6_ascii_digest for item in package.manifest.instances
            ),
        )
        for house_of_graphs_id, graph_payload_digest in zip(
            package.house_of_graphs_ids,
            package.graph_payload_digests,
            strict=True,
        ):
            self.assertEqual(
                package.graph_for_house_of_graphs_id(
                    house_of_graphs_id
                ).payload_digest,
                graph_payload_digest,
            )
        self.assertTrue(
            {
                "README.md",
                "instances.json",
                "literature.md",
                "selection_ancestry.json",
                "statement.md",
            }.issubset(path.name for path in manifest_path.parent.iterdir())
        )
        self.assertTrue(
            {path.name for path in manifest_path.parent.iterdir()}.isdisjoint(
                {
                    "certificate.json",
                    "finder-output.json",
                    "result.json",
                }
            )
        )


if __name__ == "__main__":
    unittest.main()
