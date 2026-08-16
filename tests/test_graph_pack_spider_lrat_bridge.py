from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "spider_lrat_bridge_pack"
LEAN = PACK / "lean"


class SpiderLRATCompositionTests(unittest.TestCase):
    def test_isolated_sources_and_trust_boundary(self) -> None:
        self.assertEqual(
            (PACK / "lean-toolchain").read_text(encoding="utf-8"),
            "leanprover/lean4:v4.32.2\n",
        )
        lakefile = (PACK / "lakefile.toml").read_text(encoding="utf-8")
        self.assertIn('path = "../spider_sat_pack"', lakefile)
        self.assertIn('path = "../sat_lrat_lean_pack"', lakefile)
        forbidden = re.compile(r"\b(sorry|admit|axiom|unsafe|native_decide)\b")
        sources = sorted(LEAN.rglob("*.lean"))
        self.assertEqual(
            {source.relative_to(PACK).as_posix() for source in sources},
            {
                "lean/ProofGraphSpiderLRATBridge.lean",
                "lean/ProofGraphSpiderLRATBridge/Audit.lean",
                "lean/ProofGraphSpiderLRATBridge/Composition.lean",
                "lean/ProofGraphSpiderLRATBridge/UniformTwo.lean",
            },
        )
        for source in sources:
            self.assertIsNone(forbidden.search(source.read_text(encoding="utf-8")), source)

        composition = (LEAN / "ProofGraphSpiderLRATBridge" / "Composition.lean").read_text(
            encoding="utf-8"
        )
        self.assertIn("(bounds : wireBoundsCheck spider = true)", composition)
        self.assertIn("(identity : CanonicalParseIdentity spider)", composition)
        self.assertIn(
            "(accepted : ProofGraphSatLRAT.check (canonicalDimacsBytes spider) "
            "proofBytes = true)",
            composition,
        )
        self.assertEqual(composition.count("theorem not_graceful_of_exact_lrat"), 1)
        self.assertEqual(composition.count("def UniversalSixArmGraceful"), 1)
        self.assertEqual(composition.count("theorem not_universal_of_exact_lrat"), 1)
        universal_start = composition.index("theorem not_universal_of_exact_lrat")
        universal_surface = composition[universal_start:]
        self.assertIn("(bounds : wireBoundsCheck spider = true)", universal_surface)
        self.assertIn("(identity : CanonicalParseIdentity spider)", universal_surface)
        self.assertIn(
            "(accepted : ProofGraphSatLRAT.check (canonicalDimacsBytes spider) "
            "proofBytes = true)",
            universal_surface,
        )
        self.assertIn("¬ UniversalSixArmGraceful", universal_surface)

    def test_clean_offline_build_and_axiom_audit(self) -> None:
        if shutil.which("lake") is None:
            self.skipTest("Lake is not installed")
        with tempfile.TemporaryDirectory() as directory:
            sandbox = Path(directory)
            for name in (
                "spider_pack",
                "spider_sat_pack",
                "sat_lrat_lean_pack",
                "spider_lrat_bridge_pack",
            ):
                shutil.copytree(
                    ROOT / name,
                    sandbox / name,
                    ignore=shutil.ignore_patterns(".lake", "lake-manifest.json"),
                )
            completed = subprocess.run(
                ["lake", "build"],
                cwd=sandbox / "spider_lrat_bridge_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=120,
            )
            probe = sandbox / "ParseIdentityProbe.lean"
            probe.write_text(
                "import ProofGraphSpiderLRATBridge\n"
                "#eval ProofGraphSpiderLRATBridge.canonicalParseCheck "
                "ProofGraphSpiders.s222222\n",
                encoding="utf-8",
            )
            parsed = subprocess.run(
                ["lake", "-q", "env", "lean", str(probe)],
                cwd=sandbox / "spider_lrat_bridge_pack",
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=30,
            )
        self.assertEqual(completed.returncode, 0, completed.stdout)
        self.assertEqual(parsed.returncode, 0, parsed.stdout)
        self.assertEqual(parsed.stdout.strip(), "true")
        normalized = " ".join(completed.stdout.split())
        for theorem in (
            "canonicalStrictFormula_toCNF",
            "wireInjective_of_boundsCheck",
            "encoding_unsat_of_exact_lrat",
            "not_graceful_of_exact_lrat",
            "not_universal_of_exact_lrat",
            "s222222_wireBoundsCheck",
            "s222222_rejects_exact_unsat_claim",
        ):
            self.assertIn(theorem, completed.stdout)
        self.assertIn(
            "(identity : ProofGraphSpiderLRATBridge.CanonicalParseIdentity spider)",
            normalized,
        )
        self.assertIn("does not depend on any axioms", completed.stdout)
        self.assertNotIn("trustCompiler", completed.stdout)
        self.assertNotIn("sorryAx", completed.stdout)


if __name__ == "__main__":
    unittest.main()
