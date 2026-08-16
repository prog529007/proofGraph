from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
RAMSEY_PACK = ROOT / "ramsey_pack"
LEAN_ROOT = RAMSEY_PACK / "lean"


class RamseyPackLeanTests(unittest.TestCase):
    def test_sources_use_only_kernel_checked_fragment(self) -> None:
        forbidden = re.compile(r"\b(sorry|admit|axiom|unsafe|native_decide)\b")
        sources = sorted(LEAN_ROOT.rglob("*.lean"))
        self.assertEqual(len(sources), 3)
        for source in sources:
            self.assertIsNone(
                forbidden.search(source.read_text(encoding="utf-8")), source
            )

    def test_toolchain_and_package_are_standalone(self) -> None:
        self.assertEqual(
            (RAMSEY_PACK / "lean-toolchain").read_text(encoding="utf-8"),
            "leanprover/lean4:v4.32.2\n",
        )
        lakefile = (RAMSEY_PACK / "lakefile.toml").read_text(encoding="utf-8")
        self.assertNotIn("require", lakefile)
        self.assertNotIn("graph_pack", lakefile)
        self.assertNotIn("spider_pack", lakefile)
        ramsey_source = (
            LEAN_ROOT / "ProofGraphRamsey" / "Ramsey33.lean"
        ).read_text(encoding="utf-8")
        imports = [line for line in ramsey_source.splitlines() if line.startswith("import ")]
        self.assertEqual(imports, ["import Std"])

    def test_clean_network_disabled_build_has_exact_roots_and_no_axioms(self) -> None:
        if shutil.which("lake") is None:
            self.skipTest("Lake is not installed")
        with tempfile.TemporaryDirectory() as directory:
            clean_project = Path(directory) / "ramsey_pack"
            shutil.copytree(
                RAMSEY_PACK,
                clean_project,
                ignore=shutil.ignore_patterns(".lake", "lake-manifest.json"),
            )
            environment = os.environ.copy()
            unavailable_proxy = "http://127.0.0.1:9"
            environment.update(
                {
                    "HTTP_PROXY": unavailable_proxy,
                    "HTTPS_PROXY": unavailable_proxy,
                    "ALL_PROXY": unavailable_proxy,
                    "NO_PROXY": "",
                }
            )
            built = subprocess.run(
                ["lake", "build"],
                cwd=clean_project,
                env=environment,
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=60,
            )
        self.assertEqual(built.returncode, 0, built.stdout)
        self.assertIn(
            "ProofGraphRamsey.k5CycleColoring_noTriangle : "
            "ProofGraphRamsey.NoMonochromaticTriangle "
            "ProofGraphRamsey.k5CycleColoring",
            built.stdout,
        )
        self.assertIn(
            "ProofGraphRamsey.everyK6ColoringHasMonochromaticTriangle "
            "(coloring : ProofGraphRamsey.EdgeColoring 6) :\n"
            "  ProofGraphRamsey.MonochromaticTriangle coloring",
            built.stdout,
        )
        self.assertIn(
            "ProofGraphRamsey.ramsey33_operationalBoundary : "
            "ProofGraphRamsey.Ramsey33OperationalBoundary",
            built.stdout,
        )
        self.assertIn(
            "ProofGraphRamsey.operationalBoundary_to_leastRamsey33 "
            "(boundary : ProofGraphRamsey.Ramsey33OperationalBoundary) :\n"
            "  ProofGraphRamsey.IsLeastRamsey33Order 6",
            built.stdout,
        )
        self.assertIn(
            "ProofGraphRamsey.leastRamsey33_to_standard {n : Nat} "
            "(internal : ProofGraphRamsey.IsLeastRamsey33Order n) :\n"
            "  ProofGraphRamsey.IsLeastStandardRamsey33Order n",
            built.stdout,
        )
        self.assertIn(
            "ProofGraphRamsey.ramsey33_leastOrderSix : "
            "ProofGraphRamsey.IsLeastRamsey33Order 6",
            built.stdout,
        )
        self.assertIn(
            "ProofGraphRamsey.ramsey33_standardLeastOrderSix : "
            "ProofGraphRamsey.IsLeastStandardRamsey33Order 6",
            built.stdout,
        )
        audited = (
            "checkMonochromaticAt_sound",
            "checkHasMonochromaticTriangle_sound",
            "checkNoMonochromaticTriangle_sound",
            "k5CycleColoring_checked",
            "k5CycleColoring_noTriangle",
            "everyK6ColoringHasMonochromaticTriangle",
            "restrictColoring_preservesNoTriangle",
            "operationalBoundary_to_leastRamsey33",
            "ramsey33_operationalBoundary",
            "ramsey33_leastOrderSix",
            "natBelow_iff_lt",
            "monochromaticAt_iff_standard",
            "leastRamsey33_to_standard",
            "ramsey33_standardLeastOrderSix",
        )
        for name in audited:
            self.assertIn(
                f"'ProofGraphRamsey.{name}' does not depend on any axioms",
                built.stdout,
            )
        self.assertNotIn("depends on axioms:", built.stdout)


if __name__ == "__main__":
    unittest.main()
