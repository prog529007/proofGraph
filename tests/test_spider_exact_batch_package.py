from __future__ import annotations

from dataclasses import replace
import hashlib
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_spider_exact_batch.package import (
    EXACT_SPIDER_BATCH_SIZE,
    EXACT_SPIDER_HASH_SELECTION_PROFILE,
    EXACT_SPIDER_POOL_ORDERING,
    ExactSpiderBatchManifest,
    ExactSpiderBatchPackageError,
    ExactSpiderHashSelection,
    ExactSpiderSelectionPool,
    exact_spider_candidate_stream_digest,
    exact_spider_edge_layer,
    exact_spider_selection_score,
    load_exact_spider_frozen_package,
    load_exact_spider_frozen_package_directory,
)


SYNTHETIC_EDGE_COUNT = 16
SYNTHETIC_SELECTION_DOMAIN = "synthetic-exact16-preflight-v1"
SYNTHETIC_SOURCE_COMMIT = "1" * 40
SYNTHETIC_PROBLEM_ID = "synthetic-exact16-three-batch-v1"


class ExactSpiderBatchPackageTests(unittest.TestCase):
    def setUp(self) -> None:
        # This is the complete tiny exact-16 input layer.  No target exact-41
        # instance and no graceful-labeling search participates in preflight.
        self.pool = ExactSpiderSelectionPool.from_edge_count(SYNTHETIC_EDGE_COUNT)
        self.selection = ExactSpiderHashSelection.from_pool(
            self.pool,
            selection_domain=SYNTHETIC_SELECTION_DOMAIN,
            source_commit=SYNTHETIC_SOURCE_COMMIT,
        )
        self.manifest = ExactSpiderBatchManifest.from_selection(
            problem_id=SYNTHETIC_PROBLEM_ID,
            pool=self.pool,
            selection=self.selection,
        )

    def test_compact_pool_replays_complete_canonical_byte_stream(self) -> None:
        instances = exact_spider_edge_layer(SYNTHETIC_EDGE_COUNT)
        self.assertEqual(len(instances), 5)
        self.assertEqual(self.pool.candidate_count, len(instances))
        self.assertEqual(self.pool.ordering, EXACT_SPIDER_POOL_ORDERING)
        encoded = tuple(instance.to_bytes() for instance in instances)
        self.assertEqual(encoded, tuple(sorted(encoded)))
        self.assertEqual(self.pool.regenerate_instances(), instances)

        hasher = hashlib.sha256()
        for payload in encoded:
            hasher.update(payload)
            hasher.update(b"\n")
        self.assertEqual(
            self.pool.candidate_stream_digest,
            f"sha256:{hasher.hexdigest()}",
        )
        self.assertEqual(
            exact_spider_candidate_stream_digest(instances),
            self.pool.candidate_stream_digest,
        )
        self.assertNotIn("instances", self.pool.to_dict())

    def test_declared_domain_commit_score_rule_and_tiebreak_are_exact(self) -> None:
        instances = self.pool.regenerate_instances()
        seed = (
            SYNTHETIC_SELECTION_DOMAIN.encode("ascii")
            + b"\0"
            + SYNTHETIC_SOURCE_COMMIT.encode("ascii")
            + b"\0"
        )
        ranked = sorted(
            (
                sha256_digest(seed + instance.to_bytes()),
                instance.to_bytes(),
                instance.payload_digest,
            )
            for instance in instances
        )
        self.assertEqual(
            self.selection.selected_score_digests,
            tuple(score for score, _, _ in ranked[:EXACT_SPIDER_BATCH_SIZE]),
        )
        self.assertEqual(
            self.selection.selected_instance_payload_digests,
            tuple(digest for _, _, digest in ranked[:EXACT_SPIDER_BATCH_SIZE]),
        )
        self.assertEqual(
            exact_spider_selection_score(
                selection_domain=SYNTHETIC_SELECTION_DOMAIN,
                source_commit=SYNTHETIC_SOURCE_COMMIT,
                instance=instances[0],
            ),
            sha256_digest(seed + instances[0].to_bytes()),
        )
        self.assertEqual(
            self.selection.profile,
            EXACT_SPIDER_HASH_SELECTION_PROFILE,
        )

    def test_pool_selection_and_manifest_roundtrip_canonically(self) -> None:
        self.assertEqual(
            ExactSpiderSelectionPool.from_bytes(self.pool.to_bytes()),
            self.pool,
        )
        self.assertEqual(
            ExactSpiderHashSelection.from_bytes(self.selection.to_bytes()),
            self.selection,
        )
        self.assertEqual(
            ExactSpiderBatchManifest.from_bytes(self.manifest.to_bytes()),
            self.manifest,
        )
        self.selection.require_matches(self.pool)
        self.manifest.require_matches(pool=self.pool, selection=self.selection)
        self.assertEqual(
            self.manifest.ordered_instance_payload_digests,
            self.selection.selected_instance_payload_digests,
        )
        self.assertEqual(
            self.manifest.selected_score_digests,
            self.selection.selected_score_digests,
        )

    def test_every_package_record_is_explicitly_authority_inert(self) -> None:
        for record in (self.pool, self.selection, self.manifest):
            wire = record.to_dict()
            self.assertEqual(wire["authority_effect"], "none")
            self.assertFalse(wire["authoritative_status_created"])
            self.assertFalse(wire["closure_created"])
            self.assertFalse(wire["universal_claim_created"])
        self.assertEqual(
            self.manifest.to_dict()["conjunction_profile"],
            "ordered-three-exact-six-arm-graceful-conjunction-v1",
        )
        self.assertEqual(len(self.manifest.instances), 3)

    def test_pool_stream_and_selection_replay_fail_closed(self) -> None:
        corrupted_pool = replace(
            self.pool,
            candidate_stream_digest=sha256_digest(b"another candidate stream"),
        )
        with self.assertRaisesRegex(
            ExactSpiderBatchPackageError,
            "generator replay",
        ):
            corrupted_pool.regenerate_instances()
        with self.assertRaises(ExactSpiderBatchPackageError):
            ExactSpiderSelectionPool.from_bytes(corrupted_pool.to_bytes())

        forged = self.selection.to_dict()
        forged["selected_instance_payload_digests"][0:2] = reversed(
            forged["selected_instance_payload_digests"][0:2]
        )
        parsed = ExactSpiderHashSelection.from_bytes(canonical_json_bytes(forged))
        with self.assertRaisesRegex(ExactSpiderBatchPackageError, "does not replay"):
            parsed.require_matches(self.pool)

    def test_manifest_rejects_cross_splice_order_score_and_ancestry(self) -> None:
        wrong_order = self.manifest.to_dict()
        wrong_order["instances"][0], wrong_order["instances"][1] = (
            wrong_order["instances"][1],
            wrong_order["instances"][0],
        )
        with self.assertRaisesRegex(ExactSpiderBatchPackageError, "scores do not bind"):
            ExactSpiderBatchManifest.from_bytes(canonical_json_bytes(wrong_order))

        other_selection = ExactSpiderHashSelection.from_pool(
            self.pool,
            selection_domain="synthetic-exact16-other-v1",
            source_commit=SYNTHETIC_SOURCE_COMMIT,
        )
        self.assertNotEqual(other_selection.payload_digest, self.selection.payload_digest)
        with self.assertRaisesRegex(ExactSpiderBatchPackageError, "does not match"):
            self.manifest.require_matches(
                pool=self.pool,
                selection=other_selection,
            )

    def test_wire_is_exact_and_rejects_unknown_or_noncanonical_json(self) -> None:
        forged = self.pool.to_dict()
        forged["unexpected"] = False
        with self.assertRaises(ExactSpiderBatchPackageError):
            ExactSpiderSelectionPool.from_bytes(canonical_json_bytes(forged))
        with self.assertRaises(ExactSpiderBatchPackageError):
            ExactSpiderSelectionPool.from_bytes(self.pool.to_bytes() + b"\n")

    def test_frozen_exact41_package_replays_identities_without_search(self) -> None:
        package_root = (
            Path(__file__).resolve().parents[1]
            / "problems"
            / "spider_graceful_exact41_fresh_batch1"
        )
        frozen = load_exact_spider_frozen_package(
            selection_pool_file=(package_root / "selection_pool.json").read_bytes(),
            selection_ancestry_file=(
                package_root / "selection_ancestry.json"
            ).read_bytes(),
            manifest_file=(package_root / "instances.json").read_bytes(),
        )
        self.assertEqual(frozen.pool.edge_count, 41)
        self.assertEqual(frozen.pool.candidate_count, 1057)
        self.assertEqual(
            frozen.pool.candidate_stream_digest,
            "sha256:75bbebbbbab0f30e3119e550e4e0cc5ef0f90febb2a40b8a949d96cfaa26063e",
        )
        self.assertEqual(
            frozen.pool.payload_digest,
            "sha256:b613eddf7f75942caef17f368f5fdab10246b695db9aa39295b82581e0f71f92",
        )
        self.assertEqual(
            frozen.selection.payload_digest,
            "sha256:73aaaf3f63967d717ec41ae2970b53076f9e07b762f0505b1470e2aacf590186",
        )
        self.assertEqual(
            frozen.manifest.payload_digest,
            "sha256:620c055a5d3c34edbacb6c37da4219c3c57a90d888a0c14023e26cb5e441a293",
        )
        self.assertEqual(
            tuple(instance.arm_lengths for instance in frozen.manifest.instances),
            (
                (2, 3, 4, 5, 6, 21),
                (2, 6, 6, 7, 7, 13),
                (2, 6, 6, 8, 9, 10),
            ),
        )
        self.assertEqual(
            load_exact_spider_frozen_package_directory(package_root),
            frozen,
        )

        with self.assertRaisesRegex(
            ExactSpiderBatchPackageError,
            "exactly one repository LF",
        ):
            load_exact_spider_frozen_package(
                selection_pool_file=(package_root / "selection_pool.json").read_bytes()
                + b"\n",
                selection_ancestry_file=(
                    package_root / "selection_ancestry.json"
                ).read_bytes(),
                manifest_file=(package_root / "instances.json").read_bytes(),
            )

    def test_frozen_exact41_batch2_is_disjoint_and_replays_without_search(
        self,
    ) -> None:
        problems_root = Path(__file__).resolve().parents[1] / "problems"
        package_root = problems_root / "spider_graceful_exact41_fresh_batch2"
        first = load_exact_spider_frozen_package_directory(
            problems_root / "spider_graceful_exact41_fresh_batch1"
        )
        second = load_exact_spider_frozen_package_directory(package_root)
        self.assertEqual(second.pool, first.pool)
        self.assertEqual(
            second.selection.payload_digest,
            "sha256:1cfc608129e75432d950ef83bb0555da452b021bca2b3dccb619c45ed9028ae9",
        )
        self.assertEqual(
            second.manifest.payload_digest,
            "sha256:0cf55c06063604f4c8ba18a41c408918f41c69dd78a6c81aff6ddbf33debfd94",
        )
        self.assertEqual(
            tuple(instance.arm_lengths for instance in second.manifest.instances),
            (
                (2, 3, 4, 6, 12, 14),
                (2, 2, 2, 3, 4, 28),
                (2, 2, 5, 8, 8, 16),
            ),
        )
        self.assertTrue(
            set(first.selection.selected_instance_payload_digests).isdisjoint(
                second.selection.selected_instance_payload_digests
            )
        )
        with tempfile.TemporaryDirectory() as temporary:
            linked = Path(temporary) / "linked-package"
            linked.symlink_to(package_root, target_is_directory=True)
            with self.assertRaisesRegex(
                ExactSpiderBatchPackageError,
                "real directory",
            ):
                load_exact_spider_frozen_package_directory(linked)


if __name__ == "__main__":
    unittest.main()
