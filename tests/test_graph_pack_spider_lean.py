from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPIDER_PACK = ROOT / "spider_pack"
LEAN_ROOT = SPIDER_PACK / "lean"


class SpiderPackLeanTests(unittest.TestCase):
    def test_isolated_sources_use_only_kernel_checked_fragment(self) -> None:
        forbidden = re.compile(r"\b(sorry|admit|axiom|unsafe|native_decide)\b")
        sources = sorted(LEAN_ROOT.rglob("*.lean"))
        self.assertEqual(len(sources), 4)
        for source in sources:
            self.assertIsNone(
                forbidden.search(source.read_text(encoding="utf-8")), source
            )

    def test_toolchain_and_package_are_isolated_from_approved_graph_pack(self) -> None:
        self.assertEqual(
            (SPIDER_PACK / "lean-toolchain").read_text(encoding="utf-8"),
            "leanprover/lean4:v4.32.2\n",
        )
        lakefile = (SPIDER_PACK / "lakefile.toml").read_text(encoding="utf-8")
        self.assertNotIn("graph_pack", lakefile)
        self.assertNotIn("require", lakefile)

    def test_clean_offline_build_has_exact_semantics_and_no_axioms(self) -> None:
        if shutil.which("lake") is None:
            self.skipTest("Lake is not installed")
        with tempfile.TemporaryDirectory() as directory:
            clean_project = Path(directory) / "spider_pack"
            shutil.copytree(
                SPIDER_PACK,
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
        self.assertIn(
            "ProofGraphSpiders.checkGraceful_sound (spider : "
            "ProofGraphSpiders.SixArmSpider)\n"
            "  (certificate : ProofGraphSpiders.GracefulCertificate)\n"
            "  (accepted : ProofGraphSpiders.checkGraceful spider certificate "
            "= true) :\n"
            "  ProofGraphSpiders.IsGraceful spider certificate",
            built.stdout,
        )
        self.assertIn(
            "ProofGraphSpiders.s222222_isGraceful :\n"
            "  ProofGraphSpiders.IsGraceful ProofGraphSpiders.s222222 "
            "ProofGraphSpiders.s222222Certificate",
            built.stdout,
        )
        for name in (
            "allFin_sound",
            "natEqual_sound",
            "natEqual_complete",
            "contains_sound",
            "contains_false_sound",
            "checkDistinct_sound",
            "checkExactRange_sound",
            "checkGraceful_sound",
            "s222222_checked",
            "s222222_isGraceful",
        ):
            self.assertIn(
                f"'ProofGraphSpiders.{name}' does not depend on any axioms",
                built.stdout,
            )
        self.assertNotIn("depends on axioms:", built.stdout)


if __name__ == "__main__":
    unittest.main()
