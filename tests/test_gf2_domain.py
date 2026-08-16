from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import sys
from types import MappingProxyType
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.domain_registry import DomainPackRegistry, DomainRegistryError
from proofgraph_gf2.domain_pack import (
    DOMAIN_PACK_AND_VERSION,
    INCONSISTENCY_ARTIFACT_KIND,
    SOLUTION_ARTIFACT_KIND,
    canonical_instance_scope,
    gf2_domain_registration,
)
from proofgraph_gf2.errors import GF2SchemaError
from proofgraph_gf2.generation import generate_batch
from proofgraph_gf2.models import (
    GF2InconsistencyCertificate,
    GF2LinearSystem,
    GF2SolutionCertificate,
)


ROOT = Path(__file__).resolve().parents[1]
DOMAIN_IMPLEMENTATION_PATHS = (
    "src/proofgraph_gf2/__init__.py",
    "src/proofgraph_gf2/domain_pack.py",
    "src/proofgraph_gf2/errors.py",
    "src/proofgraph_gf2/models.py",
    "src/proofgraph_gf2/wire.py",
)
SEED = bytes.fromhex(
    "002b33a22ceb91da1d89fef59b9b040ee6cf24e2e30162865c66c5d9383c82ed"
)


def reviewed_domain_implementation_digest() -> str:
    transcript = bytearray(b"ProofGraph GF(2) reviewed domain closure\x00v1\x00")
    for relative in DOMAIN_IMPLEMENTATION_PATHS:
        encoded = relative.encode("utf-8")
        payload = (ROOT / relative).read_bytes()
        transcript.extend(len(encoded).to_bytes(8, "big"))
        transcript.extend(encoded)
        transcript.extend(len(payload).to_bytes(8, "big"))
        transcript.extend(payload)
    return sha256_digest(bytes(transcript))


class _StringSubclass(str):
    pass


class GF2WireModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.batch = generate_batch(SEED)

    def test_exact_instance_and_certificate_wire_forms_are_stable(self) -> None:
        positive = self.batch.positive
        negative = self.batch.negative
        self.assertEqual(
            positive.instance.payload_digest,
            "sha256:194ebaf2510c7d4917da0ad91b4f72935d48f35099e699bc4d7631b84fa2c6ec",
        )
        self.assertEqual(
            positive.certificate.payload_digest,
            "sha256:0f7f7a447d6cbc8377eead36a483cd925aabdc1d3adc087b6a198e3a96b9307e",
        )
        self.assertEqual(
            negative.instance.payload_digest,
            "sha256:93438e6dd41248534d801a514bc7735b4637815c3e691ca36ada33f6d411c02e",
        )
        self.assertEqual(
            negative.certificate.payload_digest,
            "sha256:0f4dfdb7fd66f694131512d24a5800a04db1edb5e58030283cd2aa1838f6bd10",
        )
        self.assertEqual(
            GF2LinearSystem.from_bytes(positive.instance.to_bytes()),
            positive.instance,
        )
        self.assertEqual(
            GF2SolutionCertificate.from_bytes(positive.certificate.to_bytes()),
            positive.certificate,
        )
        self.assertEqual(
            GF2InconsistencyCertificate.from_bytes(
                negative.certificate.to_bytes()
            ),
            negative.certificate,
        )

    def test_instance_wire_rejects_aliases_noncanonical_bytes_and_bad_shapes(self) -> None:
        instance = self.batch.positive.instance
        canonical = instance.to_bytes()
        decoded = instance.to_dict()
        noncanonical = json.dumps(decoded, sort_keys=False).encode("utf-8")
        duplicate = canonical[:-1] + b',"schema_version":1}'
        oversized = b"{" + b" " * (128 * 1024) + b"}"
        for payload in (
            canonical + b"\n",
            noncanonical,
            duplicate,
            b"[]",
            b'{"x":1.0}',
            b'{"x":NaN}',
            b'{"x":' + b"[" * 8 + b"0" + b"]" * 8 + b"}",
            oversized,
        ):
            with self.subTest(payload=payload[:40]), self.assertRaises(
                GF2SchemaError
            ):
                GF2LinearSystem.from_bytes(payload)

        for mutation in (
            {**decoded, "row_count": True},
            {**decoded, "column_count": 0},
            {**decoded, "rows": decoded["rows"][:-1]},
            {**decoded, "rows": [*decoded["rows"][:-1], "2" * 16]},
            {**decoded, "rhs": decoded["rhs"][:-1]},
            {**decoded, "field": "GF(3)"},
            {**decoded, "extra": None},
        ):
            with self.subTest(mutation=mutation), self.assertRaises(GF2SchemaError):
                GF2LinearSystem.from_dict(mutation)
        with self.assertRaises(GF2SchemaError):
            GF2LinearSystem.from_dict(MappingProxyType(decoded))
        with self.assertRaises(GF2SchemaError):
            replace(instance, rhs=_StringSubclass(instance.rhs))

    def test_certificate_codecs_are_distinct_and_schema_only(self) -> None:
        solution = self.batch.positive.certificate
        inconsistency = self.batch.negative.certificate
        assert type(solution) is GF2SolutionCertificate
        assert type(inconsistency) is GF2InconsistencyCertificate
        with self.assertRaises(GF2SchemaError):
            GF2SolutionCertificate.from_bytes(inconsistency.to_bytes())
        with self.assertRaises(GF2SchemaError):
            GF2InconsistencyCertificate.from_bytes(solution.to_bytes())
        with self.assertRaises(GF2SchemaError):
            GF2SolutionCertificate.from_bytes(solution.to_bytes() + b"\n")
        with self.assertRaises(GF2SchemaError):
            replace(solution, solution_bits=_StringSubclass(solution.solution_bits))
        with self.assertRaises(GF2SchemaError):
            replace(inconsistency, row_combination_bits="")

        # Wire validity deliberately does not claim mathematical validity.
        malformed_math = replace(solution, solution_bits="0")
        self.assertEqual(
            GF2SolutionCertificate.from_bytes(malformed_math.to_bytes()),
            malformed_math,
        )


class GF2DomainRegistrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.batch = generate_batch(SEED)

    def test_explicit_registration_normalizes_scope_and_decodes_both_kinds(self) -> None:
        implementation_digest = reviewed_domain_implementation_digest()
        registration = gf2_domain_registration(
            reviewed_implementation_digest=implementation_digest
        )
        self.assertEqual(registration.implementation_digest, implementation_digest)
        self.assertNotEqual(
            registration.registration_digest,
            gf2_domain_registration(
                reviewed_implementation_digest=sha256_digest(
                    b"different reviewed GF(2) closure"
                )
            ).registration_digest,
        )
        self.assertEqual(
            tuple(item.kind for item in registration.artifact_kinds),
            (INCONSISTENCY_ARTIFACT_KIND, SOLUTION_ARTIFACT_KIND),
        )
        registry = DomainPackRegistry((registration,))
        for case, kind in (
            (self.batch.negative, INCONSISTENCY_ARTIFACT_KIND),
            (self.batch.positive, SOLUTION_ARTIFACT_KIND),
        ):
            with self.subTest(case=case.case_id):
                normalized = registry.normalize_scope(
                    DOMAIN_PACK_AND_VERSION,
                    canonical_instance_scope(case.instance),
                )
                self.assertEqual(normalized, case.instance.to_bytes())
                decoded = registry.decode_artifact(
                    DOMAIN_PACK_AND_VERSION,
                    kind,
                    case.certificate.to_bytes(),
                )
                self.assertEqual(decoded, case.certificate)

    def test_kind_confusion_and_noncanonical_payloads_fail_closed(self) -> None:
        registry = DomainPackRegistry(
            (
                gf2_domain_registration(
                    reviewed_implementation_digest=(
                        reviewed_domain_implementation_digest()
                    )
                ),
            )
        )
        positive = self.batch.positive.certificate.to_bytes()
        negative = self.batch.negative.certificate.to_bytes()
        for kind, payload in (
            (INCONSISTENCY_ARTIFACT_KIND, positive),
            (SOLUTION_ARTIFACT_KIND, negative),
            (SOLUTION_ARTIFACT_KIND, positive + b"\n"),
        ):
            with self.subTest(kind=kind), self.assertRaises(DomainRegistryError):
                registry.decode_artifact(DOMAIN_PACK_AND_VERSION, kind, payload)
        with self.assertRaises(DomainRegistryError):
            registry.artifact_kind(
                DOMAIN_PACK_AND_VERSION,
                "proofgraph.gf2/SearchExhaustion@1",
            )

    def test_import_has_no_registration_or_cross_domain_side_effect(self) -> None:
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(ROOT / "src")
        completed = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import sys; import proofgraph_gf2; "
                    "print(','.join(sorted(name for name in sys.modules "
                    "if name.startswith(('proofgraph_gf2.', 'proofgraph_ramsey', "
                    "'proofgraph_sat', 'proofgraph_spiders')))))"
                ),
            ],
            cwd=ROOT,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, "\n")


if __name__ == "__main__":
    unittest.main()
