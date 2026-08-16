from __future__ import annotations

import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "sat_lrat_lean_pack"
LEAN = PACK / "lean"

FIXTURES = {
    "initial_empty": (b"p cnf 1 1\n0\n", b"2 0 1 0\n"),
    "php_2_1": (
        b"p cnf 2 3\n1 0\n2 0\n-1 -2 0\n",
        b"4 -2 0 1 3 0\n5 0 2 4 0\n",
    ),
    "rat_delete": (
        b"p cnf 4 5\n1 2 0\n1 -2 0\n-1 2 0\n-1 -2 0\n-3 -4 0\n",
        b"6 3 4 0 -5 0\n1 d 5 6 0\n7 1 0 1 2 0\n8 0 7 3 4 0\n",
    ),
    "two_group_rat": (
        b"p cnf 4 6\n1 3 0\n1 -3 0\n2 4 0\n2 -4 0\n-1 -2 0\n-1 -2 0\n",
        b"7 1 0 -5 1 2 -6 1 2 0\n8 2 0 3 4 0\n9 0 7 8 5 0\n",
    ),
    "two_group_unit_mismatch": (
        b"p cnf 2 4\n1 0\n2 0\n-1 -2 0\n-1 -2 0\n",
        b"5 1 0 -3 1 -4 1 0\n1 d 5 0\n6 0 1 2 3 0\n",
    ),
}


def _bytearray_term(payload: bytes) -> str:
    return "[" + ", ".join(str(byte) for byte in payload) + "].toByteArray"


class LeanLRATPackTests(unittest.TestCase):
    def test_package_is_isolated_and_sources_have_no_escape_hatches(self) -> None:
        self.assertEqual(
            (PACK / "lean-toolchain").read_text(encoding="utf-8"),
            "leanprover/lean4:v4.32.2\n",
        )
        lakefile = (PACK / "lakefile.toml").read_text(encoding="utf-8")
        self.assertNotIn("require", lakefile)
        self.assertIn("/lake-manifest.json", (PACK / ".gitignore").read_text())
        forbidden = re.compile(r"\b(sorry|admit|axiom|unsafe|native_decide)\b")
        sources = sorted(LEAN.rglob("*.lean"))
        self.assertEqual(len(sources), 6)
        for source in sources:
            self.assertIsNone(forbidden.search(source.read_text(encoding="utf-8")), source)

    def test_vendor_hashes_and_license_are_locked(self) -> None:
        vendor = PACK / "vendor" / "lrat-catcher"
        expected = {
            "LRATCatcher/Basic.lean": "eba596f276ae5e54c6cf7ad0092dd30513127574c7dc5e4bc5d70ce376d144be",
            "LRATCatcher/Kernel.lean": "e1dcf087aeb26ad1f149fda7b728fa9b8fcfd9f705b1c24669a2e030b3f7e4b7",
            "LRATCatcher.lean": "dd59f072a87450e2364cae28fbc9bfdd059fe48a390f290d14b564921a295c3f",
            "LICENSE": "c27434d23df7241edd45a0b09690d730c866dc94e358c68cc91b85abae25bd0a",
        }
        manifest = (vendor / "VENDOR.md").read_text(encoding="utf-8")
        self.assertIn("771ac65c7f69a74d8383219e529b9eb2c9795b73", manifest)
        self.assertIn("not claimed to be byte-identical to upstream", manifest)
        for relative, digest in expected.items():
            self.assertEqual(hashlib.sha256((vendor / relative).read_bytes()).hexdigest(), digest)
            self.assertIn(digest, manifest)
        self.assertIn("MIT License", (vendor / "LICENSE").read_text(encoding="utf-8"))

    def test_filesystem_fixtures_match_the_exact_embedded_bytes(self) -> None:
        source = (LEAN / "ProofGraphSatLRAT" / "Fixtures.lean").read_text(encoding="utf-8")
        lean_names = {
            "initial_empty": ("initialEmptyCnf", "initialEmptyProof"),
            "php_2_1": ("phpCnf", "phpProof"),
            "rat_delete": ("ratDeleteCnf", "ratDeleteProof"),
            "two_group_rat": ("twoGroupCnf", "twoGroupProof"),
            "two_group_unit_mismatch": (
                "twoGroupUnitMismatchCnf", "twoGroupUnitMismatchProof"
            ),
        }
        for stem, (cnf, proof) in FIXTURES.items():
            self.assertEqual((PACK / "fixtures" / f"{stem}.cnf").read_bytes(), cnf)
            self.assertEqual((PACK / "fixtures" / f"{stem}.lrat").read_bytes(), proof)
            cnf_name, proof_name = lean_names[stem]
            for declaration, payload in ((cnf_name, cnf), (proof_name, proof)):
                match = re.search(
                    rf"def {declaration} : ByteArray :=\s*(\[[^]]*\]\.toByteArray)",
                    source,
                    flags=re.DOTALL,
                )
                self.assertIsNotNone(match, declaration)
                numbers = bytes(int(item) for item in re.findall(r"\d+", match.group(1)))
                self.assertEqual(numbers, payload, declaration)

    def test_clean_offline_build_proves_profile_kernel_and_mismatch_locks(self) -> None:
        if shutil.which("lake") is None:
            self.skipTest("Lake is not installed")
        with tempfile.TemporaryDirectory() as directory:
            clean = Path(directory) / "sat_lrat_lean_pack"
            shutil.copytree(PACK, clean, ignore=shutil.ignore_patterns(".lake"))
            built = subprocess.run(
                ["lake", "build"], cwd=clean, check=False, text=True,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=90,
            )
        self.assertEqual(built.returncode, 0, built.stdout)
        self.assertIn(
            "ProofGraphSatLRAT.acceptedCnf_sound (formulaBytes proofBytes : ByteArray) "
            "(cnf : Std.Sat.CNF Nat)\n  (accepted : ProofGraphSatLRAT.acceptedCnf "
            "formulaBytes proofBytes = some cnf) : cnf.Unsat",
            built.stdout,
        )

        exact_byte_types = {
            "initialEmptyExactBytesUnsat": (
                "initialEmptyCnf", "initialEmptyProof"
            ),
            "phpExactBytesUnsat": ("phpCnf", "phpProof"),
            "ratDeleteExactBytesUnsat": ("ratDeleteCnf", "ratDeleteProof"),
            "twoGroupExactBytesUnsat": ("twoGroupCnf", "twoGroupProof"),
        }

        def normalized(text: str) -> str:
            return " ".join(text.split())

        normalized_output = normalized(built.stdout)
        for theorem, (cnf_bytes, proof_bytes) in exact_byte_types.items():
            expected_type = (
                f"ProofGraphSatLRAT.Fixtures.{theorem} : ∃ cnf, "
                f"ProofGraphSatLRAT.acceptedCnf ProofGraphSatLRAT.Fixtures.{cnf_bytes} "
                f"ProofGraphSatLRAT.Fixtures.{proof_bytes} = some cnf ∧ cnf.Unsat"
            )
            self.assertIn(normalized(expected_type), normalized_output)

        allowed = "depends on axioms: [propext, Classical.choice, Quot.sound]"
        self.assertIn(
            normalized("'ProofGraphSatLRAT.acceptedCnf_sound' " + allowed),
            normalized_output,
        )
        for theorem in (
            "allProfileChecks_true",
            "allCombinedChecks_true",
            *exact_byte_types,
            "unitFixtureIntersectionMismatch_true",
            "ratDeleteFacts_locked",
            "twoGroupFacts_locked",
        ):
            self.assertIn(theorem, built.stdout)
            self.assertIn(
                normalized(f"'ProofGraphSatLRAT.Fixtures.{theorem}' {allowed}"),
                normalized_output,
            )
        self.assertNotIn("trustCompiler", built.stdout)
        self.assertNotIn("sorryAx", built.stdout)

    def test_mandatory_mutations_and_std_boundaries(self) -> None:
        if shutil.which("lake") is None:
            self.skipTest("Lake is not installed")
        built = subprocess.run(
            ["lake", "build"],
            cwd=PACK,
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=90,
        )
        self.assertEqual(built.returncode, 0, built.stdout)
        initial_cnf, initial_proof = FIXTURES["initial_empty"]
        rat_cnf, rat_proof = FIXTURES["rat_delete"]
        two_cnf, two_proof = FIXTURES["two_group_rat"]
        mismatch_cnf, mismatch_proof = FIXTURES["two_group_unit_mismatch"]
        mutations = {
            "non_dense_label": (initial_cnf, b"99 0 1 0\n"),
            "bad_delete_prefix": (rat_cnf, rat_proof.replace(b"1 d 5 6 0", b"9 d 5 6 0")),
            "tail_after_empty": (initial_cnf, b"2 0 1 0\n3 0 1 0\n"),
            "unrepresentable_action": (b"p cnf 2 1\n1 0\n", b"2 2 0 1 0\n"),
            "above_header_literal": (b"p cnf 2 1\n3 0\n", initial_proof),
            "two_group_omitted": (two_cnf, two_proof.replace(b" -6 1 2", b"")),
            "two_group_duplicate": (
                two_cnf, two_proof.replace(b"-5 1 2 -6 1 2", b"-5 1 2 -5 1 2 -6 1 2")
            ),
            "two_group_out_of_order": (
                two_cnf, two_proof.replace(b"-5 1 2 -6 1 2", b"-6 1 2 -5 1 2")
            ),
            "two_group_omitted_hint": (
                two_cnf, two_proof.replace(b"-5 1 2 -6 1 2", b"-5 1 -6 1 2")
            ),
            "two_group_corrupt_hint": (
                two_cnf, two_proof.replace(b"-5 1 2 -6 1 2", b"-5 1 3 -6 1 2")
            ),
        }
        swapped_partner_cnf = rat_cnf.replace(b"-3 -4 0", b"-4 -3 0")
        declarations = [
            "import ProofGraphSatLRAT.Fixtures",
            "open ProofGraphSatLRAT ProofGraphSatLRAT.Fixtures",
        ]
        for name, (cnf, proof) in mutations.items():
            declarations.append(
                f"example : profileCheck {_bytearray_term(cnf)} {_bytearray_term(proof)} = false := by decide +kernel"
            )
            declarations.append(
                f"example : check {_bytearray_term(cnf)} {_bytearray_term(proof)} = false := by decide +kernel"
            )
        declarations.extend(
            [
                f"example : profileCheck {_bytearray_term(two_cnf)} {_bytearray_term(two_proof)} = true := by decide +kernel",
                f"example : check {_bytearray_term(two_cnf)} {_bytearray_term(two_proof)} = true := by decide +kernel",
                f"example : profileCheck {_bytearray_term(mismatch_cnf)} {_bytearray_term(mismatch_proof)} = true := by decide +kernel",
                f"example : check {_bytearray_term(mismatch_cnf)} {_bytearray_term(mismatch_proof)} = false := by decide +kernel",
                f"example : profileCheck {_bytearray_term(swapped_partner_cnf)} {_bytearray_term(rat_proof)} = true := by decide +kernel",
                f"example : check {_bytearray_term(swapped_partner_cnf)} {_bytearray_term(rat_proof)} = true := by decide +kernel",
            ]
        )
        text = "\n".join(
            declarations[:2]
            + ["set_option maxRecDepth 1000000 in\nset_option maxHeartbeats 0 in\n" + d for d in declarations[2:]]
        ) + "\n"
        with tempfile.TemporaryDirectory() as directory:
            probe = Path(directory) / "Mutations.lean"
            probe.write_text(text, encoding="utf-8")
            completed = subprocess.run(
                ["lake", "env", "lean", str(probe)], cwd=PACK, check=False,
                text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60,
            )
        self.assertEqual(completed.returncode, 0, completed.stdout)


if __name__ == "__main__":
    unittest.main()
