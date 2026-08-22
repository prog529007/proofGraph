from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from proofgraph_spider_research.end_to_end_lean import _read_lean_project_archive
from proofgraph_spider_research.end_to_end_sources import (
    build_spider_lean_base_project,
)
from proofgraph_spider_research.end_to_end_v5_sources import (
    SPIDER_V5_GENERATED_AUDIT_PATHS,
    SPIDER_V5_GENERATED_SOURCE_PATHS,
    build_spider_v5_lean_base_project,
    build_spider_v5_model_source_snapshot,
)


ROOT = Path(__file__).resolve().parents[1]


def _entries(payload: bytes) -> dict[str, bytes]:
    return {item.path: item.payload for item in _read_lean_project_archive(payload)}


class SpiderV5SourceTests(unittest.TestCase):
    def test_v5_base_adds_handoff_without_reinterpreting_v4(self) -> None:
        v4 = _entries(build_spider_lean_base_project(ROOT))
        v5 = _entries(build_spider_v5_lean_base_project(ROOT))
        family = "lean/ProofGraphSpiderUniversal/FourTwosFamily.lean"
        goals = "lean/ProofGraphSpiderUniversal/FourTwosV5Goals.lean"
        self.assertNotIn(family, v4)
        self.assertNotIn(goals, v4)
        self.assertEqual(
            v5[family],
            (ROOT / "spider_universal_lean_pack" / family).read_bytes(),
        )
        self.assertEqual(
            v5[goals],
            (ROOT / "spider_universal_lean_pack" / goals).read_bytes(),
        )
        self.assertEqual(
            v5["lean/ProofGraphSpiderUniversal.lean"],
            b"import ProofGraphSpiderUniversal.FourTwosV5Goals\n",
        )

    def test_snapshot_contains_fixed_handoff_and_no_generated_answer(self) -> None:
        snapshot = _entries(build_spider_v5_model_source_snapshot(ROOT))
        self.assertIn(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/"
            "FourTwosFamily.lean",
            snapshot,
        )
        self.assertIn(
            "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/"
            "FourTwosV5Goals.lean",
            snapshot,
        )
        for path in (*SPIDER_V5_GENERATED_SOURCE_PATHS, *SPIDER_V5_GENERATED_AUDIT_PATHS):
            self.assertNotIn(path, snapshot)

    def test_clean_prebuild_products_are_retained_without_generated_answers(
        self,
    ) -> None:
        staging_roots: list[bytes] = []

        def build_step(staging: Path) -> None:
            staging_roots.append(str(staging).encode("utf-8"))
            product = staging / ".lake" / "build" / "synthetic.cache"
            product.parent.mkdir(parents=True)
            product.write_bytes(b"ambient-build-product")
            dependency = (
                staging
                / "spider_pack"
                / ".lake"
                / "build"
                / "lib"
                / "lean"
                / "ProofGraphSpiders.olean"
            )
            dependency.parent.mkdir(parents=True)
            dependency.write_bytes(b"clean-dependency-product")
            aggregate = (
                staging
                / ".lake"
                / "build"
                / "lib"
                / "lean"
                / "ProofGraphSpiderUniversal.olean"
            )
            aggregate.parent.mkdir(parents=True, exist_ok=True)
            aggregate.write_bytes(b"temporary-aggregate-product")
            setup = staging / ".lake" / "build" / "candidate.setup.json"
            setup.write_bytes(b"temporary command recipe")
            trace = staging / ".lake" / "build" / "candidate.trace"
            trace.write_bytes(
                b"input=" + str(staging).encode("utf-8") + b"/lean/source.lean"
            )

        archive = build_spider_v5_lean_base_project(ROOT, build_step=build_step)
        entries = _entries(archive)
        self.assertEqual(
            entries[".lake/build/synthetic.cache"],
            b"ambient-build-product",
        )
        self.assertEqual(
            entries[
                "spider_pack/.lake/build/lib/lean/ProofGraphSpiders.olean"
            ],
            b"clean-dependency-product",
        )
        self.assertNotIn(
            ".lake/build/lib/lean/ProofGraphSpiderUniversal.olean",
            entries,
        )
        self.assertNotIn(".lake/build/candidate.setup.json", entries)
        self.assertIn(b"/proofgraph/lean-v5-base", entries[".lake/build/candidate.trace"])
        self.assertEqual(len(staging_roots), 1)
        self.assertNotIn(staging_roots[0], entries[".lake/build/candidate.trace"])
        for path in (
            *SPIDER_V5_GENERATED_SOURCE_PATHS,
            *SPIDER_V5_GENERATED_AUDIT_PATHS,
        ):
            self.assertNotIn(Path(path).stem, "\n".join(entries))


if __name__ == "__main__":
    unittest.main()
