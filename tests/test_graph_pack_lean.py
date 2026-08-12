from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
GRAPH_PACK = ROOT / "graph_pack"
LEAN_ROOT = GRAPH_PACK / "lean"
THEOREM = (
    "ProofGraphGraphs."
    "not_every_finite_simple_triangle_free_graph_is_bipartite"
)


class GraphPackLeanTests(unittest.TestCase):
    def test_sources_use_only_the_kernel_checked_fragment(self) -> None:
        forbidden = re.compile(r"\b(sorry|admit|axiom|unsafe|native_decide)\b")
        sources = sorted(LEAN_ROOT.rglob("*.lean"))
        self.assertEqual(len(sources), 4)
        for source in sources:
            self.assertIsNone(
                forbidden.search(source.read_text(encoding="utf-8")), source
            )

    def test_clean_offline_build_has_exact_theorem_and_no_axioms(self) -> None:
        if shutil.which("lake") is None:
            self.skipTest("Lake is not installed")
        with tempfile.TemporaryDirectory() as directory:
            clean_project = Path(directory) / "graph_pack"
            shutil.copytree(
                GRAPH_PACK,
                clean_project,
                ignore=shutil.ignore_patterns(".lake"),
            )
            built = subprocess.run(
                ["lake", "build"],
                cwd=clean_project,
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=60,
            )
        self.assertEqual(built.returncode, 0, built.stdout)
        expected_type = (
            f"{THEOREM} :\n"
            "  ¬∀ (G : ProofGraphGraphs.FiniteSimpleGraph), "
            "ProofGraphGraphs.TriangleFree G → ProofGraphGraphs.Bipartite G"
        )
        self.assertIn(expected_type, built.stdout)
        expected_audits = (
            "allFin_sound",
            "checkTriangleFree_sound",
            "checkFiveCycle_sound",
            "fiveCycleSemantics_not_bipartite",
            "checkCounterexample_sound",
            "counterexampleSemantics_refutes_target",
            "c5Counterexample_checked",
            "c5Counterexample",
            "not_every_finite_simple_triangle_free_graph_is_bipartite",
        )
        for name in expected_audits:
            self.assertIn(
                f"'ProofGraphGraphs.{name}' does not depend on any axioms",
                built.stdout,
            )
        self.assertNotIn("depends on axioms:", built.stdout)


if __name__ == "__main__":
    unittest.main()
