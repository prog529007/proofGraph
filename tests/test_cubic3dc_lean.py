from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

from proofgraph_cubic3dc.instances import graph_for_house_of_graphs_id
from proofgraph_cubic3dc.models import EXACT_HOG_IDS


ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "cubic3dc_lean_pack"
LEAN = PACK / "lean"
HOG_IDS = EXACT_HOG_IDS


def _lean_edges(edges: tuple[tuple[int, int], ...]) -> str:
    return ",\n    ".join(f"⟨{left}, {right}⟩" for left, right in edges)


def _generated_smoke_source() -> str:
    exact_instances = []
    for house_of_graphs_id in HOG_IDS:
        graph = graph_for_house_of_graphs_id(house_of_graphs_id)
        exact_instances.append(
            f"""
def expectedHog{house_of_graphs_id} : ExactGraph where
  vertexCount := {graph.vertex_count}
  edges := [
    {_lean_edges(graph.edges)}
  ]

example : hog{house_of_graphs_id} = expectedHog{house_of_graphs_id} := by
  decide
"""
        )
    return (
        "import ProofGraphCubic3DC.ExactInstances\n\n"
        "namespace ProofGraphCubic3DC\n"
        + "".join(exact_instances)
        + """
def k4 : ExactGraph where
  vertexCount := 4
  edges := [⟨0, 1⟩, ⟨0, 2⟩, ⟨0, 3⟩, ⟨1, 2⟩, ⟨1, 3⟩, ⟨2, 3⟩]

def k4Certificate : ThreeDecompositionCertificate where
  colors := [
    EdgeColor.green, EdgeColor.green, EdgeColor.green,
    EdgeColor.red, EdgeColor.red, EdgeColor.red
  ]
  parents := [0, 0, 0, 0]
  ranks := [0, 1, 1, 1]

theorem k4_cubicSimple : checkCubicSimple k4 = true := by
  decide

theorem k4_certificate_accepted :
    checkThreeDecomposition k4 k4Certificate = true := by
  decide

theorem k4_semantics : ThreeDecompositionSemantics k4 k4Certificate :=
  checkThreeDecomposition_sound k4 k4Certificate k4_certificate_accepted

theorem k4_exactSimpleCubic : ExactSimpleCubic k4 :=
  k4_semantics.1

theorem k4_exactColorCoverage : ExactColorCoverage k4 k4Certificate :=
  k4_semantics.2.1

theorem k4_rankedGreenTree :
    RankedGreenSpanningTreeCertificate k4 k4Certificate :=
  k4_semantics.2.2.1

theorem k4_redTwoRegular : RedTwoRegular k4 k4Certificate :=
  k4_semantics.2.2.2.1

theorem k4_blueMatching : BlueMatching k4 k4Certificate :=
  k4_semantics.2.2.2.2

theorem k4_hasThreeDecomposition : HasThreeDecomposition k4 :=
  checked_hasThreeDecomposition k4 k4Certificate k4_certificate_accepted

def k4ShortColors : ThreeDecompositionCertificate :=
  { k4Certificate with colors := [
      EdgeColor.green, EdgeColor.green, EdgeColor.green,
      EdgeColor.red, EdgeColor.red
    ] }

def k4BadParent : ThreeDecompositionCertificate :=
  { k4Certificate with parents := [0, 0, 0, 1], ranks := [0, 1, 1, 2] }

def k4BadRedDegrees : ThreeDecompositionCertificate where
  colors := [
    EdgeColor.green, EdgeColor.red, EdgeColor.red,
    EdgeColor.green, EdgeColor.red, EdgeColor.green
  ]
  parents := [0, 0, 1, 2]
  ranks := [0, 1, 2, 3]

def k4BadBlueMatching : ThreeDecompositionCertificate where
  colors := [
    EdgeColor.green, EdgeColor.green, EdgeColor.green,
    EdgeColor.blue, EdgeColor.blue, EdgeColor.blue
  ]
  parents := [0, 0, 0, 0]
  ranks := [0, 1, 1, 1]

example : checkThreeDecomposition k4 k4ShortColors = false := by
  decide

example : checkThreeDecomposition k4 k4BadParent = false := by
  decide

example : checkThreeDecomposition k4 k4BadRedDegrees = false := by
  decide

example : checkThreeDecomposition k4 k4BadBlueMatching = false := by
  decide

#print axioms k4_hasThreeDecomposition

end ProofGraphCubic3DC
"""
    )


class CubicThreeDecompositionLeanTests(unittest.TestCase):
    def test_semantics_surface_is_independent_of_boolean_checkers(self) -> None:
        checker = (
            LEAN / "ProofGraphCubic3DC" / "Checker.lean"
        ).read_text(encoding="utf-8")
        semantics = checker.split(
            "def ThreeDecompositionSemantics", 1
        )[1].split("def HasThreeDecomposition", 1)[0]
        for proposition in (
            "ExactSimpleCubic graph",
            "ExactColorCoverage graph certificate",
            "RankedGreenSpanningTreeCertificate graph certificate",
            "RedTwoRegular graph certificate",
            "BlueMatching graph certificate",
        ):
            self.assertIn(proposition, semantics)
        self.assertNotIn("check", semantics)
        self.assertNotIn("= true", semantics)

    def test_source_surface_has_no_untrusted_escape_hatches(self) -> None:
        sources = sorted(LEAN.rglob("*.lean"))
        self.assertEqual(len(sources), 5)
        forbidden = re.compile(r"\b(sorry|admit|axiom|unsafe|native_decide)\b")
        for source in sources:
            self.assertIsNone(
                forbidden.search(source.read_text(encoding="utf-8")), source
            )

    def test_clean_build_exact_instances_and_checker_smoke(self) -> None:
        if shutil.which("lake") is None:
            self.skipTest("Lake is not installed")
        with tempfile.TemporaryDirectory(prefix="proofgraph-cubic3dc-lean-") as tmp:
            clean_pack = Path(tmp) / "cubic3dc_lean_pack"
            shutil.copytree(PACK, clean_pack, ignore=shutil.ignore_patterns(".lake"))
            built = subprocess.run(
                ["lake", "build", "-KwarningAsError=true"],
                cwd=clean_pack,
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=120,
            )
            self.assertEqual(built.returncode, 0, built.stdout)
            generated = (
                clean_pack
                / "lean"
                / "ProofGraphCubic3DC"
                / "GeneratedCheckerSmoke.lean"
            )
            generated.write_text(_generated_smoke_source(), encoding="utf-8")
            checked = subprocess.run(
                ["lake", "env", "lean", str(generated.relative_to(clean_pack))],
                cwd=clean_pack,
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=120,
            )
        self.assertEqual(checked.returncode, 0, checked.stdout)
        self.assertIn(
            "'ProofGraphCubic3DC.k4_hasThreeDecomposition' depends on axioms: "
            "[propext]",
            checked.stdout,
        )
        self.assertNotIn("sorryAx", built.stdout + checked.stdout)


if __name__ == "__main__":
    unittest.main()
