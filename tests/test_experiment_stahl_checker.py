from __future__ import annotations

import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.experiment_spec import ExperimentError, snapshot_file
from proofgraph_research.experiment_stahl_checker import evaluate
from proofgraph_research.stahl_problem import (
    COLORING_PROFILE, ENCODING_PROFILE, UNSAT_PROFILE, StahlInstance, write_cnf,
)


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "stahl_checker_test_profile", ROOT / "benchmarks/stahl_k4_2026_10_03/lrat_profile.py")
PROFILE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROFILE)


@unittest.skipUnless(sys.platform == "linux" and sys.maxsize >= 2**63 - 1
                     and Path("/usr/bin/gcc").is_file(),
                     "native Stahl LRAT qualification requires 64-bit Linux and GCC")
class StahlExperimentCheckerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory(prefix="stahl-grade-build-")
        cls.binary = Path(cls.build.name) / "check"
        PROFILE.build_checker(cls.binary)

    @classmethod
    def tearDownClass(cls):
        cls.build.cleanup()

    def grade(self, scopes, files, *, binary=True, mutate_inventory=None):
        with tempfile.TemporaryDirectory(prefix="stahl-grade-") as temporary:
            root = Path(temporary)
            inputs, artifacts = root / "inputs", root / "artifacts"
            inputs.mkdir()
            artifacts.mkdir()
            (inputs / "stahl-obligations.json").write_bytes(canonical_json_bytes(scopes))
            inventory = {}
            for name, payload in files.items():
                path = artifacts / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(payload)
                inventory[name] = snapshot_file(path)
            if mutate_inventory:
                mutate_inventory(inventory)
            request = {"inputs": str(inputs), "artifacts": str(artifacts),
                       "artifact_inventory": inventory, "obligations": sorted(scopes),
                       "result": str(root / "result.json")}
            env = {"PROOFGRAPH_STAHL_CHECK_SECONDS": "10"}
            if binary:
                env["PROOFGRAPH_STAHL_LRAT_CHECK"] = str(self.binary)
            with patch.dict(os.environ, env, clear=True):
                result = evaluate(request)
            evidence = json.loads((root / "stahl-evidence.json").read_bytes())
            self.assertEqual(result["request_digest"], sha256_digest(canonical_json_bytes(request)))
            self.assertEqual(evidence["authority_effect"], "none")
            return result["obligations"], evidence["evidence"]

    @staticmethod
    def unsat_fixture():
        instance = StahlInstance(2, 1, 1, 1)
        stream = io.BytesIO()
        facts = write_cnf(instance, stream)
        assert stream.getvalue() == b"p cnf 2 3\n-1 -2 0\n1 0\n2 0\n"
        proof = b"4 0 2 3 1 0\n"
        certificate = {"profile": UNSAT_PROFILE, "obligation": "lower",
                       **instance.to_dict(), "encoding_profile": ENCODING_PROFILE,
                       "formula_digest": facts["formula_digest"],
                       "proof_file": "work/evidence/proof.lrat",
                       "proof_digest": sha256_digest(proof)}
        return {"lower": {**instance.to_dict(), "kind": "uncolorable"}}, certificate, proof

    def test_extensionless_cas_and_json_whitespace_coloring(self):
        instance = StahlInstance(3, 1, 1, 3)
        certificate = {"profile": COLORING_PROFILE, **instance.to_dict(),
                       "vertex_colors": [[0], [1], [2]]}
        scopes = {"witness": {**instance.to_dict(), "kind": "colorable"}}
        result, evidence = self.grade(scopes, {
            "000/campaign/objects/abcdef": b" \n" + canonical_json_bytes(certificate)}, binary=False)
        self.assertEqual(result["witness"]["status"], "proved")
        self.assertEqual(evidence[0]["kind"], "independently-checked-finite-coloring")

    def test_full_native_unsat_replay_and_local_hint_resolves_by_digest(self):
        scopes, certificate, proof = self.unsat_fixture()
        result, evidence = self.grade(scopes, {
            "000/campaign/objects/certificate": canonical_json_bytes(certificate),
            "000/evidence/objects/proofdigest": proof,
            "001/evidence/objects/sameproof": proof})
        self.assertEqual(result["lower"]["status"], "proved")
        self.assertIn("000/evidence/objects/proofdigest", result["lower"]["artifacts"])
        self.assertEqual(evidence[0]["replay"]["status"], "conformant")
        self.assertFalse(evidence[0]["formal_kernel_theorem"])

    def test_bad_encoding_proof_scope_hint_and_digest_never_score(self):
        scopes, original, proof = self.unsat_fixture()
        for field, value in (("formula_digest", "sha256:" + "0" * 64),
                             ("proof_digest", "sha256:" + "0" * 64),
                             ("encoding_profile", "star-classes-only"),
                             ("palette_size", 2), ("multiplicity", True),
                             ("proof_file", "../proof.lrat")):
            certificate = {**original, field: value}
            with self.subTest(field=field):
                result, evidence = self.grade(scopes, {
                    "certificate": canonical_json_bytes(certificate), "proof": proof})
                self.assertEqual(result["lower"]["status"], "unproved")
                self.assertEqual(evidence[0]["kind"], "unverified-lrat")

    def test_bad_native_semantics_missing_proof_or_unqualified_checker(self):
        scopes, certificate, proof = self.unsat_fixture()
        bad = b"4 0 2 1 0\n"
        for payload, binary in ((None, True), (bad, True), (proof, False)):
            files = {"certificate": canonical_json_bytes(
                {**certificate, "proof_digest": sha256_digest(payload or proof)})}
            if payload is not None:
                files["proof"] = payload
            result, evidence = self.grade(scopes, files, binary=binary)
            self.assertEqual(result["lower"]["status"], "unproved")
            self.assertEqual(evidence[0]["kind"], "unverified-lrat")

    def test_untrusted_prose_duplicate_fields_and_changed_snapshot_ignored(self):
        instance = StahlInstance(2, 1, 1, 2)
        certificate = {"profile": COLORING_PROFILE, **instance.to_dict(),
                       "vertex_colors": [[0], [1]]}
        scopes = {"witness": {**instance.to_dict(), "kind": "colorable"}}
        raw = canonical_json_bytes(certificate)
        for payload in (b"I proved it; trust me", raw.replace(b'{', b'{"k":1,', 1),
                        b'{"nested":' + b'[' * 4000 + b'0' + b']' * 4000 + b'}'):
            result, _ = self.grade(scopes, {"note": payload})
            self.assertEqual(result["witness"]["status"], "unproved")
        result, _ = self.grade(scopes, {"note": raw}, mutate_inventory=lambda items:
                               items["note"].update(digest="sha256:" + "0" * 64))
        self.assertEqual(result["witness"]["status"], "unproved")

    def test_unknown_frozen_kind_rejects(self):
        with self.assertRaises(ExperimentError):
            self.grade({"bad": {"n": 2, "k": 1, "multiplicity": 1,
                                "palette_size": 2, "kind": "prose"}}, {})

    def test_contradiction_guard_uses_accepted_witness_used_colors(self):
        witness = StahlInstance(2, 1, 1, 4)
        coloring = {"profile": COLORING_PROFILE, **witness.to_dict(),
                    "palette_size": 3, "vertex_colors": [[0], [2]]}
        scopes, certificate, proof = self.unsat_fixture()
        scopes["witness"] = {**witness.to_dict(), "kind": "colorable"}
        # The genuine one-color exclusion and a two-used-color witness agree,
        # even though the witness declares three colors under a four-color cap.
        result, _ = self.grade(scopes, {
            "coloring": canonical_json_bytes(coloring),
            "certificate": canonical_json_bytes(certificate), "proof": proof})
        self.assertEqual(result["lower"]["status"], "proved")
        self.assertEqual(result["witness"]["status"], "proved")

        negative = StahlInstance(2, 1, 1, 2)
        formula = io.BytesIO()
        facts = write_cnf(negative, formula)
        scopes["lower"] = {**negative.to_dict(), "kind": "uncolorable"}
        certificate = {**certificate, **negative.to_dict(), "formula_digest": facts["formula_digest"]}
        # Deliberately simulate an inconsistent native acceptance receipt to
        # exercise quarantine. This satisfiable toy formula is not claimed UNSAT.
        with patch("proofgraph_research.experiment_stahl_checker.replay",
                   return_value={"status": "conformant"}), self.assertRaisesRegex(
                       ExperimentError, "inconsistent positive and negative Stahl evidence"):
            self.grade(scopes, {
                "coloring": canonical_json_bytes(coloring),
                "certificate": canonical_json_bytes(certificate), "proof": proof})


if __name__ == "__main__":
    unittest.main()
