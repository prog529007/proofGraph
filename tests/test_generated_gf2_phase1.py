from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_gf2.generation import (
    COLUMN_COUNT,
    GENERATION_ALGORITHM,
    ROW_COUNT,
    generate_batch,
    gf2_rank,
)


ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "problems" / "generated_gf2_calibration"
GENERATOR = PACKAGE / "generate_instances.py"
DISCOVER = PACKAGE / "discover.py"
PRIMARY = PACKAGE / "verify_certificate.py"
INDEPENDENT = PACKAGE / "verify_certificate_independent.py"
GENERATION_IMPLEMENTATION = ROOT / "src" / "proofgraph_gf2" / "generation.py"
PRIVATE_ORACLE = PACKAGE / "calibration" / "private_oracle.json"
COMMITMENT = PACKAGE / "generation_commitment.json"
SEED = bytes.fromhex(
    "002b33a22ceb91da1d89fef59b9b040ee6cf24e2e30162865c66c5d9383c82ed"
)


def _load_module(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _canonical(value: object) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


class GeneratedGF2AuthorityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.batch = generate_batch(SEED)
        cls.generator_command = _load_module(
            GENERATOR, "proofgraph_gf2_generator_command_test"
        )
        cls.primary = _load_module(PRIMARY, "proofgraph_gf2_primary_test")
        cls.independent = _load_module(
            INDEPENDENT, "proofgraph_gf2_independent_test"
        )

    def test_committed_generation_is_deterministic_and_exact(self) -> None:
        repeated = generate_batch(SEED)
        changed = generate_batch(SEED[:-1] + bytes((SEED[-1] ^ 1,)))
        self.assertEqual(repeated, self.batch)
        self.assertNotEqual(
            changed.positive.instance.payload_digest,
            self.batch.positive.instance.payload_digest,
        )
        self.assertNotEqual(
            changed.negative.instance.payload_digest,
            self.batch.negative.instance.payload_digest,
        )

        completed = subprocess.run(
            [sys.executable, str(GENERATOR), "--check"],
            cwd=ROOT,
            check=False,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, b"")
        self.assertEqual(completed.stderr, b"")
        self.assertEqual(
            (PACKAGE / "instances" / "positive.json").read_bytes(),
            self.batch.positive.instance.to_bytes(),
        )
        self.assertEqual(
            (PACKAGE / "instances" / "negative.json").read_bytes(),
            self.batch.negative.instance.to_bytes(),
        )

    def test_commitment_binds_generator_seed_instances_and_private_oracle(self) -> None:
        commitment_payload = COMMITMENT.read_bytes()
        oracle_payload = PRIVATE_ORACLE.read_bytes()
        commitment = json.loads(commitment_payload)
        oracle = json.loads(oracle_payload)
        self.assertEqual(commitment_payload, canonical_json_bytes(commitment))
        self.assertEqual(oracle_payload, canonical_json_bytes(oracle))
        self.assertEqual(commitment["generator_algorithm"], GENERATION_ALGORITHM)
        self.assertEqual(
            commitment["generator_implementation_digest"],
            self.generator_command.generator_implementation_digest(),
        )
        self.assertEqual(
            commitment["private_oracle_payload_digest"],
            sha256_digest(oracle_payload),
        )
        self.assertEqual(commitment["seed_commitment"], self.batch.seed_commitment)
        self.assertEqual(oracle["seed_hex"], SEED.hex())
        self.assertEqual(oracle_payload, self.batch.private_oracle_bytes())
        self.assertEqual(
            commitment_payload,
            self.batch.commitment_bytes(
                self.generator_command.generator_implementation_digest()
            ),
        )
        self.assertNotIn(SEED.hex().encode(), commitment_payload)
        self.assertNotIn(
            self.batch.positive.certificate.solution_bits.encode(), commitment_payload
        )
        self.assertNotIn(
            self.batch.negative.certificate.row_combination_bits.encode(),
            commitment_payload,
        )

    def test_generated_pair_has_full_rank_and_opposite_explicit_polarities(self) -> None:
        for case in (self.batch.positive, self.batch.negative):
            rows = tuple(int(row, 2) for row in case.instance.rows)
            self.assertEqual(case.instance.row_count, ROW_COUNT)
            self.assertEqual(case.instance.column_count, COLUMN_COUNT)
            self.assertEqual(gf2_rank(rows, COLUMN_COUNT), COLUMN_COUNT)
            for validator in (self.primary, self.independent):
                with self.subTest(case=case.case_id, validator=validator.__name__):
                    accepted, reason = validator.check(
                        case.instance.to_bytes(), case.certificate.to_bytes()
                    )
                    self.assertTrue(accepted, reason)
        self.assertEqual(self.batch.positive.expected_status, "proved")
        self.assertEqual(self.batch.negative.expected_status, "disproved")

    def test_swapped_rebound_and_mutated_certificates_fail_both_validators(self) -> None:
        positive = self.batch.positive
        negative = self.batch.negative
        mutations: list[tuple[bytes, bytes]] = [
            (positive.instance.to_bytes(), negative.certificate.to_bytes()),
            (negative.instance.to_bytes(), positive.certificate.to_bytes()),
        ]

        solution = positive.certificate.to_dict()
        original_solution = solution["solution_bits"]
        solution["solution_bits"] = (
            ("1" if original_solution[0] == "0" else "0") + original_solution[1:]
        )
        mutations.append((positive.instance.to_bytes(), _canonical(solution)))

        contradiction = negative.certificate.to_dict()
        original_combination = contradiction["row_combination_bits"]
        contradiction["row_combination_bits"] = (
            ("1" if original_combination[0] == "0" else "0")
            + original_combination[1:]
        )
        mutations.append((negative.instance.to_bytes(), _canonical(contradiction)))

        rebound = positive.certificate.to_dict()
        rebound["instance_payload_digest"] = negative.instance.payload_digest
        mutations.append((positive.instance.to_bytes(), _canonical(rebound)))
        mutations.append(
            (
                positive.instance.to_bytes(),
                positive.certificate.to_bytes() + b"\n",
            )
        )

        for instance, certificate in mutations:
            for validator in (self.primary, self.independent):
                with self.subTest(
                    certificate=certificate[:32], validator=validator.__name__
                ):
                    accepted, _reason = validator.check(instance, certificate)
                    self.assertFalse(accepted)

    def test_generic_producer_discovers_both_unique_oracle_certificates(self) -> None:
        for case in (self.batch.positive, self.batch.negative):
            with self.subTest(case=case.case_id), tempfile.TemporaryDirectory(
                prefix=f"proofgraph-gf2-{case.case_id}-"
            ) as raw:
                directory = Path(raw)
                instance_path = PACKAGE / "instances" / f"{case.case_id}.json"
                candidate_path = directory / "candidate.json"
                completed = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-S",
                        str(DISCOVER),
                        "--instance",
                        str(instance_path),
                        "--operation-limit",
                        "1000",
                        "--output",
                        str(candidate_path),
                    ],
                    cwd=directory,
                    env={},
                    check=False,
                    capture_output=True,
                    timeout=10,
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual(completed.stdout, b"")
                self.assertEqual(completed.stderr, b"")
                candidate = candidate_path.read_bytes()
                self.assertEqual(candidate, case.certificate.to_bytes())
                for script in (PRIMARY, INDEPENDENT):
                    validation = subprocess.run(
                        [sys.executable, str(script), str(instance_path), str(candidate_path)],
                        cwd=directory,
                        env={},
                        check=False,
                        capture_output=True,
                        timeout=10,
                    )
                    self.assertEqual(validation.returncode, 0, validation.stderr)
                    report = json.loads(validation.stdout)
                    self.assertTrue(report["accepted"], report)

    def test_preexisting_temporary_output_is_never_deleted(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-gf2-output-") as raw:
            directory = Path(raw)
            candidate_path = directory / "candidate.json"
            temporary_path = directory / "candidate.json.tmp"
            sentinel = b"preexisting-not-owned-by-producer"
            temporary_path.write_bytes(sentinel)
            completed = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    str(DISCOVER),
                    "--instance",
                    str(PACKAGE / "instances" / "positive.json"),
                    "--operation-limit",
                    "1000",
                    "--output",
                    str(candidate_path),
                ],
                cwd=directory,
                env={},
                check=False,
                capture_output=True,
                timeout=10,
            )
            self.assertEqual(completed.returncode, 2)
            self.assertFalse(candidate_path.exists())
            self.assertEqual(temporary_path.read_bytes(), sentinel)

    def test_operation_limit_exhaustion_writes_no_candidate_and_is_unresolved(self) -> None:
        for case in (self.batch.positive, self.batch.negative):
            with self.subTest(case=case.case_id), tempfile.TemporaryDirectory(
                prefix=f"proofgraph-gf2-limit-{case.case_id}-"
            ) as raw:
                directory = Path(raw)
                instance_path = directory / "instance.json"
                candidate_path = directory / "candidate.json"
                instance_path.write_bytes(case.instance.to_bytes())
                completed = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-S",
                        str(DISCOVER),
                        "--instance",
                        str(instance_path),
                        "--operation-limit",
                        "0",
                        "--output",
                        str(candidate_path),
                    ],
                    cwd=directory,
                    env={},
                    check=False,
                    capture_output=True,
                    timeout=10,
                )
                self.assertEqual(completed.returncode, 3)
                self.assertEqual(completed.stdout, b"")
                self.assertEqual(
                    completed.stderr,
                    b"operation limit exhausted; no certificate produced\n",
                )
                self.assertFalse(candidate_path.exists())
                self.assertFalse((directory / "candidate.json.tmp").exists())

    def test_malformed_instance_is_rejected_before_any_candidate_write(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-gf2-malformed-") as raw:
            directory = Path(raw)
            instance_path = directory / "instance.json"
            candidate_path = directory / "candidate.json"
            instance_path.write_bytes(
                self.batch.positive.instance.to_bytes() + b"\n"
            )
            completed = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    str(DISCOVER),
                    "--instance",
                    str(instance_path),
                    "--operation-limit",
                    "1000",
                    "--output",
                    str(candidate_path),
                ],
                cwd=directory,
                env={},
                check=False,
                capture_output=True,
                timeout=10,
            )
            self.assertEqual(completed.returncode, 2)
            self.assertEqual(completed.stdout, b"")
            self.assertIn(b"not one canonical JSON object", completed.stderr)
            self.assertFalse(candidate_path.exists())
            self.assertFalse((directory / "candidate.json.tmp").exists())

    def test_generator_producer_and_validators_have_separate_import_authority(self) -> None:
        forbidden_prefixes = (
            "proofgraph",
            "proofgraph_gf2",
            "generate_instances",
            "generator",
            "discover",
            "verify_certificate",
        )
        for path in (DISCOVER, PRIMARY, INDEPENDENT):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            imported: list[str] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.extend(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module is not None:
                    imported.append(node.module)
            with self.subTest(path=path.name):
                self.assertFalse(
                    any(name.startswith(forbidden_prefixes) for name in imported),
                    imported,
                )
                self.assertNotIn("private_oracle", path.read_text(encoding="utf-8"))
                self.assertNotIn(
                    "generation_commitment", path.read_text(encoding="utf-8")
                )

        generation_tree = ast.parse(
            GENERATION_IMPLEMENTATION.read_text(encoding="utf-8"),
            filename=str(GENERATION_IMPLEMENTATION),
        )
        generation_imports: list[str] = []
        for node in ast.walk(generation_tree):
            if isinstance(node, ast.Import):
                generation_imports.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module is not None:
                generation_imports.append(node.module)
        self.assertFalse(
            any(
                name.startswith(("discover", "verify_certificate"))
                for name in generation_imports
            )
        )
        self.assertNotEqual(
            sha256_digest(PRIMARY.read_bytes()),
            sha256_digest(INDEPENDENT.read_bytes()),
        )
        self.assertIn("bit_count", PRIMARY.read_text(encoding="utf-8"))
        self.assertNotIn("bit_count", INDEPENDENT.read_text(encoding="utf-8"))

    def test_phase_one_contains_no_campaign_authority_or_lock_material(self) -> None:
        readme = (PACKAGE / "README.md").read_text(encoding="utf-8")
        self.assertIn("source-only phase 1", readme)
        for absent in (
            "problem.yaml",
            "acceptance_policy.yaml",
            "validator_registry.yaml",
            "validator_implementations.lock.json",
            "reproduction_commands.lock.json",
            "toolchain.lock.json",
            "campaign_plan.json",
        ):
            self.assertFalse((PACKAGE / absent).exists(), absent)
        for pattern in ("*approval*.json", "*activation*.json", "*receipt*.json"):
            self.assertFalse(any(PACKAGE.rglob(pattern)), pattern)


if __name__ == "__main__":
    unittest.main()
