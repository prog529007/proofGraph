from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "spider_universal_lean_pack"
FAMILY = (
    PACK / "lean" / "ProofGraphSpiderUniversal" / "FourTwosFamily.lean"
)
AUDIT = (
    PACK
    / "lean"
    / "ProofGraphSpiderUniversal"
    / "FourTwosFamilyAudit.lean"
)


def lean_code_without_comments(source: str) -> str:
    """Remove nested block comments and line comments before token checks."""
    output: list[str] = []
    index = 0
    block_depth = 0
    while index < len(source):
        if source.startswith("/-", index):
            block_depth += 1
            output.append(" ")
            index += 2
        elif block_depth and source.startswith("-/", index):
            block_depth -= 1
            output.append(" ")
            index += 2
        elif block_depth:
            if source[index] == "\n":
                output.append("\n")
            index += 1
        elif source.startswith("--", index):
            newline = source.find("\n", index)
            if newline < 0:
                break
            output.append("\n")
            index = newline + 1
        else:
            output.append(source[index])
            index += 1
    return "".join(output)


class SpiderFourTwosLeanTests(unittest.TestCase):
    def test_handoff_keeps_both_family_obligations_explicit(self) -> None:
        source = FAMILY.read_text(encoding="utf-8")
        theorem_start = source.index("theorem fourTwos_hubZero_of_permutations")
        theorem_surface = source[theorem_start:]
        self.assertIn("(labelsPerm :", theorem_surface)
        self.assertIn("(differencesPerm :", theorem_surface)
        self.assertIn("fiveBlockCertificate_hubZero", theorem_surface)
        self.assertNotIn("theorem fourTwos_all", source)
        self.assertNotIn("theorem fourTwos_family_closed", source)

    def test_only_named_ground_instances_are_closed(self) -> None:
        source = FAMILY.read_text(encoding="utf-8")
        for name in (
            "fourTwos_two_hubZero",
            "fourTwos_three_hubZero",
            "fourTwos_four_hubZero",
            "fourTwos_five_hubZero",
        ):
            self.assertIn(f"theorem {name} : IsHubZeroGraceful", source)
        self.assertIn("fourTwosCertificate_two_labels", source)
        self.assertIn("checkExactRange_sound", source)

    def test_selective_module_is_not_promoted_into_default_root(self) -> None:
        root_module = (
            PACK / "lean" / "ProofGraphSpiderUniversal.lean"
        ).read_text(encoding="utf-8")
        self.assertNotIn("FourTwosFamily", root_module)
        self.assertNotIn("FourTwosFamilyAudit", root_module)

    def test_handoff_contains_no_untrusted_lean_escape_hatches(self) -> None:
        forbidden = re.compile(
            r"\b(sorry|admit|axiom|unsafe|native_decide)\b"
        )
        for path in (FAMILY, AUDIT):
            code = lean_code_without_comments(path.read_text(encoding="utf-8"))
            self.assertIsNone(forbidden.search(code), path)

    def test_standalone_kernel_audit_builds(self) -> None:
        if shutil.which("lake") is None:
            self.skipTest("Lake is not installed")
        completed = subprocess.run(
            [
                "lake",
                "build",
                "-KwarningAsError=true",
                "ProofGraphSpiderUniversal.FourTwosFamilyAudit",
            ],
            cwd=PACK,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=180,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout)
        self.assertIn(
            "'ProofGraphSpiderUniversal.fourTwos_hubZero_of_permutations' "
            "depends on axioms: [propext, Classical.choice, Quot.sound]",
            completed.stdout,
        )
        for theorem in (
            "fourTwos_two_hubZero",
            "fourTwos_three_hubZero",
            "fourTwos_four_hubZero",
            "fourTwos_five_hubZero",
        ):
            self.assertIn(
                f"'ProofGraphSpiderUniversal.{theorem}' does not depend on any axioms",
                completed.stdout,
            )
        self.assertNotIn("sorryAx", completed.stdout)


if __name__ == "__main__":
    unittest.main()
