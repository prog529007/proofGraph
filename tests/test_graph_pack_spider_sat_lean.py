from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

from proofgraph_spiders.calibration import six_arm_length_two_instance
from proofgraph_spiders.sat_encoding import build_graceful_spider_cnf


ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "spider_sat_pack"
LEAN_ROOT = PACK / "lean"


class SpiderSATLeanBridgeTests(unittest.TestCase):
    def test_sources_are_isolated_and_forbid_trust_shortcuts(self) -> None:
        forbidden = re.compile(r"\b(sorry|admit|axiom|unsafe|native_decide)\b")
        sources = sorted(LEAN_ROOT.rglob("*.lean")) + sorted(
            (PACK / "app").rglob("*.lean")
        )
        self.assertEqual(
            {source.relative_to(PACK).as_posix() for source in sources},
            {
                "app/RenderMain.lean",
                "lean/ProofGraphSpiderSAT.lean",
                "lean/ProofGraphSpiderSAT/Audit.lean",
                "lean/ProofGraphSpiderSAT/Encoding.lean",
                "lean/ProofGraphSpiderSAT/ExactRange.lean",
                "lean/ProofGraphSpiderSAT/Semantics.lean",
                "lean/ProofGraphSpiderSAT/Soundness.lean",
                "lean/ProofGraphSpiderSAT/UniformTwo.lean",
                "lean/ProofGraphSpiderSAT/Wire.lean",
            },
        )
        for source in sources:
            self.assertIsNone(forbidden.search(source.read_text(encoding="utf-8")), source)
        lakefile = (PACK / "lakefile.toml").read_text(encoding="utf-8")
        self.assertIn('path = "../spider_pack"', lakefile)
        self.assertNotIn("sat_lrat_lean_pack", lakefile)
        self.assertNotIn("graph_pack", lakefile)
        self.assertEqual(
            (PACK / "lean-toolchain").read_text(encoding="utf-8"),
            "leanprover/lean4:v4.32.2\n",
        )

    def test_clean_offline_build_audit_and_complete_dimacs_identity(self) -> None:
        if shutil.which("lake") is None:
            self.skipTest("Lake is not installed")
        expected = build_graceful_spider_cnf(six_arm_length_two_instance())[1]
        with tempfile.TemporaryDirectory() as directory:
            sandbox = Path(directory)
            shutil.copytree(
                ROOT / "spider_pack",
                sandbox / "spider_pack",
                ignore=shutil.ignore_patterns(".lake", "lake-manifest.json"),
            )
            clean_pack = sandbox / "spider_sat_pack"
            shutil.copytree(
                PACK,
                clean_pack,
                ignore=shutil.ignore_patterns(".lake", "lake-manifest.json"),
            )
            built = subprocess.run(
                ["lake", "build"],
                cwd=clean_pack,
                check=False,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=120,
            )
            self.assertEqual(built.returncode, 0, built.stdout.decode(errors="replace"))
            output = built.stdout.decode("utf-8", errors="replace")
            for theorem in (
                "certificateValuation_satisfies",
                "graceful_has_sat_model",
                "encoding_unsat_implies_not_graceful",
            ):
                self.assertIn(
                    f"'ProofGraphSpiderSAT.{theorem}' depends on axioms: [propext]",
                    output,
                )
            for theorem in (
                "vertexLabelVariable_injective",
                "edgeDifferenceVariable_injective",
                "vertexLabelVariable_ne_edgeDifferenceVariable",
            ):
                self.assertIn(
                    f"'ProofGraphSpiderSAT.{theorem}' depends on axioms: "
                    "[propext, Quot.sound]",
                    output,
                )
            for theorem in (
                "s222222_variableCount",
                "s222222_clauseCount",
                "s222222_literalCount",
            ):
                self.assertIn(
                    f"'ProofGraphSpiderSAT.{theorem}' does not depend on any axioms",
                    output,
                )
            self.assertNotIn("Classical.choice", output)
            rendered = subprocess.run(
                [str(clean_pack / ".lake" / "build" / "bin" / "spider-sat-render")],
                cwd=clean_pack,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30,
            ).stdout
        self.assertEqual(rendered, expected)
        self.assertEqual(len(rendered), 71534)


if __name__ == "__main__":
    unittest.main()
