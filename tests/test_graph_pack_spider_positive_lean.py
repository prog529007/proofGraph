from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "spider_positive_lean_pack"
LEAN = PACK / "lean"
EXACT_LABEL_VALUES = (0, 1, 4, 11, 3, 9, 5, 7, 2, 10, 8, 12, 6)
EXACT_LABELS = "[" + ", ".join(str(value) for value in EXACT_LABEL_VALUES) + "]"


class SpiderPositiveLeanTests(unittest.TestCase):
    def test_isolated_exact_positive_surface_has_no_trust_shortcuts(self) -> None:
        self.assertEqual(
            (PACK / "lean-toolchain").read_text(encoding="utf-8"),
            "leanprover/lean4:v4.32.2\n",
        )
        self.assertEqual(
            {
                source.relative_to(PACK).as_posix()
                for source in LEAN.rglob("*.lean")
            },
            {
                "lean/ProofGraphSpiderPositive.lean",
                "lean/ProofGraphSpiderPositive/Audit.lean",
                "lean/ProofGraphSpiderPositive/Certificate.lean",
            },
        )
        forbidden = re.compile(r"\b(sorry|admit|axiom|unsafe|native_decide)\b")
        for source in LEAN.rglob("*.lean"):
            self.assertIsNone(
                forbidden.search(source.read_text(encoding="utf-8")), source
            )

        lakefile = (PACK / "lakefile.toml").read_text(encoding="utf-8")
        self.assertIn('path = "../spider_sat_pack"', lakefile)
        self.assertNotIn("git =", lakefile)
        self.assertNotIn("url =", lakefile)
        self.assertIn(
            'path = "../spider_pack"',
            (ROOT / "spider_sat_pack" / "lakefile.toml").read_text(
                encoding="utf-8"
            ),
        )

        certificate = (
            LEAN / "ProofGraphSpiderPositive" / "Certificate.lean"
        ).read_text(encoding="utf-8")
        positive_lock = json.loads(
            (ROOT / "sat_cadical" / "POSITIVE_CONTROL_LOCK.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(
            tuple(positive_lock["labeling"]["vertex_labels"]),
            EXACT_LABEL_VALUES,
        )
        self.assertEqual(
            tuple(positive_lock["instance"]["arm_lengths"]),
            (2, 2, 2, 2, 2, 2),
        )
        self.assertEqual(
            positive_lock["instance"]["instance_payload_sha256"],
            "sha256:f360cf9e02804810febdc2c091a3c472fa0163b0198ba938fc8f1e500fd05423",
        )
        self.assertEqual(
            positive_lock["encoding"]["formula_payload_sha256"],
            "sha256:a6aeb037697304fc2f8b1dd9d6893b2cfb969366d35ca1498dae2eeaa4b5b88c",
        )
        self.assertEqual(
            positive_lock["encoding"]["encoding_payload_sha256"],
            "sha256:10e1561cdca0e1a2ebf1612a6d24927cd705446b98cba2d211bc17979cd9b542",
        )
        self.assertEqual(
            positive_lock["model"]["model_certificate_sha256"],
            "sha256:ae3e4b88a92b3910dd5dc9dba52660d6cd0c1f576704f7394c0ed7d613106913",
        )
        self.assertEqual(
            positive_lock["labeling"]["labeling_payload_sha256"],
            "sha256:16f0525e582c273c7c05813b0e5db1eef6a26e2eb856f696b105dde874f99df2",
        )
        self.assertEqual(
            positive_lock["solver_binary_sha256"],
            "sha256:dee047a017f871d7bc2613f6977852e205d04e96f578ae0a2fa86e5c5d5a3eeb",
        )
        self.assertEqual(certificate.count(EXACT_LABELS), 3)
        self.assertIn("IsGraceful s222222 cadicalDecodedS222222Certificate", certificate)
        self.assertIn("Satisfies (encode s222222)", certificate)
        self.assertIn(
            "cadicalDecodedS222222Certificate.labels ≠ "
            "s222222Certificate.labels",
            certificate,
        )
        for authority_surface in (
            "ProofGraph.Artifact",
            "ValidatorExecutionRecord",
            "ReproductionRecord",
            "UniversalSixArmGraceful",
            "Unsatisfiable",
        ):
            self.assertNotIn(authority_surface, certificate)

    def test_clean_offline_build_checks_exact_labels_model_and_axioms(self) -> None:
        if shutil.which("lake") is None:
            self.skipTest("Lake is not installed")
        with tempfile.TemporaryDirectory() as directory:
            sandbox = Path(directory)
            for name in (
                "spider_pack",
                "spider_sat_pack",
                "spider_positive_lean_pack",
            ):
                shutil.copytree(
                    ROOT / name,
                    sandbox / name,
                    ignore=shutil.ignore_patterns(".lake", "lake-manifest.json"),
                )
            clean_pack = sandbox / "spider_positive_lean_pack"
            built = subprocess.run(
                ["lake", "build"],
                cwd=clean_pack,
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=120,
            )
            probe = sandbox / "PositiveProbe.lean"
            probe.write_text(
                "import ProofGraphSpiderPositive\n"
                "#eval ProofGraphSpiders.checkGraceful "
                "ProofGraphSpiders.s222222 "
                "ProofGraphSpiderPositive.cadicalDecodedS222222Certificate\n"
                "#eval ProofGraphSpiderPositive.cadicalDecodedS222222Certificate.labels "
                "== ProofGraphSpiders.s222222Certificate.labels\n",
                encoding="utf-8",
            )
            evaluated = subprocess.run(
                ["lake", "-q", "env", "lean", str(probe)],
                cwd=clean_pack,
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=30,
            )

        self.assertEqual(built.returncode, 0, built.stdout)
        self.assertEqual(evaluated.returncode, 0, evaluated.stdout)
        self.assertEqual(evaluated.stdout.strip().splitlines(), ["true", "false"])
        normalized = " ".join(built.stdout.split())
        self.assertIn(
            "cadicalDecodedS222222Certificate.labels = " + EXACT_LABELS,
            normalized,
        )
        self.assertIn(
            "IsGraceful ProofGraphSpiders.s222222 "
            "ProofGraphSpiderPositive.cadicalDecodedS222222Certificate",
            normalized,
        )
        self.assertIn(
            "Satisfies (ProofGraphSpiderSAT.encode ProofGraphSpiders.s222222)",
            normalized,
        )
        for theorem in (
            "cadicalDecodedS222222_labels",
            "cadicalDecodedS222222_checked",
            "cadicalDecodedS222222_isGraceful",
            "cadicalDecodedS222222_ne_uniformTwo",
        ):
            self.assertIn(
                f"'ProofGraphSpiderPositive.{theorem}' does not depend on any axioms",
                built.stdout,
            )
        for theorem in (
            "cadicalDecodedS222222_satisfiesEncoding",
            "cadicalDecodedS222222_exactPositive",
        ):
            self.assertIn(
                f"'ProofGraphSpiderPositive.{theorem}' depends on axioms: [propext]",
                built.stdout,
            )
        self.assertNotIn("Classical.choice", built.stdout)
        self.assertNotIn("Quot.sound", built.stdout)
        self.assertNotIn("trustCompiler", built.stdout)
        self.assertNotIn("sorryAx", built.stdout)


if __name__ == "__main__":
    unittest.main()
