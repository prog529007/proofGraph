from __future__ import annotations

import ast
from dataclasses import replace
import itertools
import os
from pathlib import Path
import subprocess
import sys
import unittest

from proofgraph_sat.dimacs import (
    DEFAULT_DIMACS_LIMITS,
    CanonicalDimacsCNF,
    DimacsLimits,
    encode_dimacs_cnf,
    parse_dimacs_cnf,
)
from proofgraph_sat.errors import (
    SATDimacsError,
    SATModelError,
    SATSafetyLimitError,
    SATSchemaError,
)
from proofgraph_sat.independent import (
    independent_evaluate_assignment,
    independent_verify_sat_model_certificate,
)
from proofgraph_sat.models import (
    ASSIGNMENT_ENCODING,
    MAX_MODEL_VARIABLES,
    SATModelCertificate,
)
from proofgraph_sat.sat import (
    evaluate_assignment,
    verify_sat_model_certificate,
)
from proofgraph_sat.wire import CanonicalJSONLimits, encode_canonical_object
from proofgraph.errors import PolicyError
from proofgraph.manifest import load_problem_package
from proofgraph.policy import required_capabilities_for_artifact


ROOT = Path(__file__).resolve().parents[1]
MIXED_FORMULA = (
    b"p cnf 4 4\n"
    b"1 -2 0\n"
    b"2 3 0\n"
    b"-1 3 0\n"
    b"-3 4 0\n"
)
MIXED_DIGEST = (
    "sha256:fd29f6b1c101ca3169b608349cd4716646a596766ccc71e2265d59feb6ca2234"
)


def model_payload(formula_payload: bytes, values: str) -> bytes:
    formula = parse_dimacs_cnf(formula_payload)
    return SATModelCertificate(
        formula_payload_digest=formula.payload_digest,
        values=values,
        variable_count=formula.variable_count,
    ).to_bytes()


class StrictDimacsTests(unittest.TestCase):
    def test_exact_parse_order_identity_and_initial_ids(self) -> None:
        formula = parse_dimacs_cnf(MIXED_FORMULA)
        self.assertEqual(formula.variable_count, 4)
        self.assertEqual(formula.clause_count, 4)
        self.assertEqual(formula.total_literal_count, 8)
        self.assertEqual(
            formula.clauses,
            ((1, -2), (2, 3), (-1, 3), (-3, 4)),
        )
        self.assertEqual(formula.initial_clause_ids, (1, 2, 3, 4))
        self.assertEqual(formula.payload_digest, MIXED_DIGEST)
        self.assertEqual(formula.to_dimacs_bytes(), MIXED_FORMULA)
        self.assertEqual(encode_dimacs_cnf(formula), MIXED_FORMULA)
        self.assertEqual(parse_dimacs_cnf(encode_dimacs_cnf(formula)), formula)

    def test_exact_known_identities_and_order_is_data(self) -> None:
        fixtures = {
            b"p cnf 3 0\n": (
                "sha256:b2118860f019d8437b035eb927bd0de3cfe276b25d9cffc450cf75c4ad304394"
            ),
            b"p cnf 4 1\n1 0\n": (
                "sha256:a145aedd9c314c9b9a0964dcfe25fe8692e1424aa20a285af201c0c3b89b7f50"
            ),
            b"p cnf 2 2\n1 2 0\n-1 2 0\n": (
                "sha256:c723087c6c5f7c739aa6f938795f888f96ddff55f6ff620953f14fb726660296"
            ),
            b"p cnf 2 2\n2 1 0\n-1 2 0\n": (
                "sha256:cfda585715d8b3e59ad2be061dbba73552e628239c4339785bd7d2736ea489b8"
            ),
        }
        parsed = [parse_dimacs_cnf(payload) for payload in fixtures]
        self.assertEqual(
            [formula.payload_digest for formula in parsed], list(fixtures.values())
        )
        self.assertNotEqual(parsed[-2].payload_digest, parsed[-1].payload_digest)
        self.assertNotEqual(parsed[-2].clauses, parsed[-1].clauses)

    def test_zero_clauses_empty_clause_and_unused_variables(self) -> None:
        no_clauses = parse_dimacs_cnf(b"p cnf 3 0\n")
        self.assertEqual(no_clauses.clauses, ())
        for values in ("000", "010", "111"):
            self.assertTrue(evaluate_assignment(no_clauses.payload, values))
            self.assertTrue(
                independent_evaluate_assignment(no_clauses.payload, values)
            )

        empty_clause = parse_dimacs_cnf(b"p cnf 4 1\n0\n")
        self.assertEqual(empty_clause.clauses, ((),))
        self.assertFalse(evaluate_assignment(empty_clause.payload, "1000"))
        self.assertFalse(
            independent_evaluate_assignment(empty_clause.payload, "1000")
        )

    def test_from_clauses_requires_exact_lossless_types(self) -> None:
        formula = CanonicalDimacsCNF.from_clauses(
            variable_count=3,
            clauses=((3, -1), (), (2,)),
        )
        self.assertEqual(
            formula.payload, b"p cnf 3 3\n3 -1 0\n0\n2 0\n"
        )
        with self.assertRaises(SATDimacsError):
            CanonicalDimacsCNF.from_clauses(
                variable_count=True, clauses=()  # type: ignore[arg-type]
            )
        with self.assertRaises(SATDimacsError):
            CanonicalDimacsCNF.from_clauses(
                variable_count=1, clauses=[]  # type: ignore[arg-type]
            )
        with self.assertRaises(SATDimacsError):
            CanonicalDimacsCNF.from_clauses(
                variable_count=1, clauses=([1],)  # type: ignore[arg-type]
            )
        with self.assertRaises(SATDimacsError):
            CanonicalDimacsCNF.from_clauses(
                variable_count=1, clauses=((True,),)  # type: ignore[arg-type]
            )
        with self.assertRaises(SATDimacsError):
            encode_dimacs_cnf(object())  # type: ignore[arg-type]

    def test_direct_object_and_post_init_corruption_are_rejected(self) -> None:
        with self.assertRaises(SATDimacsError):
            CanonicalDimacsCNF(
                variable_count=1,
                clauses=((1,),),
                payload=b"p cnf 1 1\n-1 0\n",
            )
        formula = parse_dimacs_cnf(b"p cnf 1 1\n1 0\n")
        object.__setattr__(formula, "payload", b"p cnf 1 1\n-1 0\n")
        with self.assertRaises(SATDimacsError):
            formula.to_dimacs_bytes()
        with self.assertRaises(SATDimacsError):
            encode_dimacs_cnf(formula)

    def test_every_derived_formula_boundary_revalidates_all_fields(self) -> None:
        corruptions = {
            "variable_count_type": ("variable_count", True),
            "clauses_container_type": ("clauses", [[1]]),
            "clause_container_type": ("clauses", ([1],)),
            "literal_type": ("clauses", ((True,),)),
            "payload_type": ("payload", bytearray(b"p cnf 1 1\n1 0\n")),
            "payload_content": ("payload", b"p cnf 1 1\n-1 0\n"),
        }
        boundaries = {
            "clause_count": lambda formula: formula.clause_count,
            "total_literal_count": lambda formula: formula.total_literal_count,
            "initial_clause_ids": lambda formula: formula.initial_clause_ids,
            "payload_digest": lambda formula: formula.payload_digest,
            "to_dimacs_bytes": lambda formula: formula.to_dimacs_bytes(),
            "encode_dimacs_cnf": lambda formula: encode_dimacs_cnf(formula),
        }
        for corruption_name, (field_name, forged_value) in corruptions.items():
            for boundary_name, boundary in boundaries.items():
                with self.subTest(
                    corruption=corruption_name,
                    boundary=boundary_name,
                ):
                    formula = parse_dimacs_cnf(b"p cnf 1 1\n1 0\n")
                    object.__setattr__(formula, field_name, forged_value)
                    with self.assertRaises(SATDimacsError):
                        boundary(formula)

    def test_encoder_checks_line_and_payload_caps(self) -> None:
        with self.assertRaises(SATSafetyLimitError):
            CanonicalDimacsCNF.from_clauses(
                variable_count=100,
                clauses=((100, -99, 98),),
                limits=replace(DEFAULT_DIMACS_LIMITS, max_line_bytes=11),
            )
        with self.assertRaises(SATSafetyLimitError):
            CanonicalDimacsCNF.from_clauses(
                variable_count=1,
                clauses=((1,), (1,), (1,)),
                limits=replace(DEFAULT_DIMACS_LIMITS, max_bytes=20),
            )

    def test_malformed_wire_profile_rejections(self) -> None:
        malformed = (
            b"",
            b"p cnf 1 0",
            b"p cnf 1 0\n\n",
            b"p cnf 1 0\r\n",
            b"p\tcnf 1 0\n",
            b"p cnf 1 0\x00\n",
            b"p cnf 1 0\n\xff\n",
            b"c comment\np cnf 1 0\n",
            b" p cnf 1 0\n",
            b"p  cnf 1 0\n",
            b"p cnf 1 0 \n",
            b"p CNF 1 0\n",
            b"p cnf +1 0\n",
            b"p cnf -1 0\n",
            b"p cnf 01 0\n",
            b"p cnf 1 01\n1 0\n",
            b"p cnf 1 1\n+1 0\n",
            b"p cnf 1 1\n-0 0\n",
            b"p cnf 1 1\n01 0\n",
            b"p cnf 1 1\n 1 0\n",
            b"p cnf 1 1\n1  0\n",
            b"p cnf 1 1\n1 0 \n",
            b"p cnf 1 1\n1\n",
            b"p cnf 1 1\n1 0 0\n",
            b"p cnf 1 1\n0 1 0\n",
            b"p cnf 1 0\n1 0\n",
            b"p cnf 1 2\n1 0\n",
            b"p cnf 1 1\n2 0\n",
            b"p cnf 1 1\n1 1 0\n",
            b"p cnf 1 1\n1 -1 0\n",
            b"p cnf 1 1\nc nope\n",
            b"p cnf 1 2\n1 0\n\n",
        )
        for payload in malformed:
            with self.subTest(payload=payload):
                with self.assertRaises(SATDimacsError):
                    parse_dimacs_cnf(payload)
                with self.assertRaises(SATDimacsError):
                    independent_evaluate_assignment(payload, "1")

    def test_all_dimacs_limits_are_positive_exact_and_fail_closed(self) -> None:
        for field_name in DimacsLimits.__dataclass_fields__:
            with self.subTest(field=field_name, value=0):
                with self.assertRaises(SATSafetyLimitError):
                    replace(DEFAULT_DIMACS_LIMITS, **{field_name: 0})
            with self.subTest(field=field_name, value=True):
                with self.assertRaises(SATSafetyLimitError):
                    replace(DEFAULT_DIMACS_LIMITS, **{field_name: True})
            with self.subTest(field=field_name, value="expanded"):
                with self.assertRaises(SATSafetyLimitError):
                    replace(
                        DEFAULT_DIMACS_LIMITS,
                        **{
                            field_name: getattr(DEFAULT_DIMACS_LIMITS, field_name)
                            + 1
                        },
                    )

        cases = (
            replace(DEFAULT_DIMACS_LIMITS, max_bytes=len(MIXED_FORMULA) - 1),
            replace(DEFAULT_DIMACS_LIMITS, max_line_bytes=8),
            replace(DEFAULT_DIMACS_LIMITS, max_variables=3),
            replace(DEFAULT_DIMACS_LIMITS, max_clauses=3),
            replace(DEFAULT_DIMACS_LIMITS, max_total_literals=7),
            replace(DEFAULT_DIMACS_LIMITS, max_clause_width=1),
        )
        for limits in cases:
            with self.subTest(limits=limits):
                with self.assertRaises(SATSafetyLimitError):
                    parse_dimacs_cnf(MIXED_FORMULA, limits=limits)
                with self.assertRaises(SATSafetyLimitError):
                    independent_evaluate_assignment(
                        MIXED_FORMULA, "0011", limits=limits
                    )

        huge_count = b"p cnf " + (b"9" * 5000) + b" 0\n"
        with self.assertRaises(SATSafetyLimitError):
            parse_dimacs_cnf(huge_count)
        with self.assertRaises(SATSafetyLimitError):
            independent_evaluate_assignment(huge_count, "")


class SATModelWireTests(unittest.TestCase):
    def test_model_and_formula_variable_caps_are_one_frozen_profile(self) -> None:
        self.assertEqual(
            MAX_MODEL_VARIABLES, DEFAULT_DIMACS_LIMITS.max_variables
        )

    def test_exact_canonical_json_round_trip(self) -> None:
        certificate = SATModelCertificate(
            formula_payload_digest=MIXED_DIGEST,
            values="0011",
            variable_count=4,
        )
        expected = (
            b'{"assignment_encoding":"variable-index-ascending-bitstring-v1",'
            b'"formula_payload_digest":"sha256:fd29f6b1c101ca3169b608349cd4716646a596766ccc71e2265d59feb6ca2234",'
            b'"schema_version":1,"values":"0011","variable_count":4}'
        )
        self.assertEqual(certificate.assignment_encoding, ASSIGNMENT_ENCODING)
        self.assertEqual(certificate.to_bytes(), expected)
        self.assertEqual(SATModelCertificate.from_bytes(expected), certificate)
        self.assertEqual(
            SATModelCertificate.from_dict(certificate.to_dict()), certificate
        )

    def test_model_schema_rejects_partial_extra_and_non_exact_values(self) -> None:
        valid = SATModelCertificate(
            formula_payload_digest=MIXED_DIGEST,
            values="0011",
            variable_count=4,
        ).to_dict()
        mutations = (
            {**valid, "values": "001"},
            {**valid, "values": "00110"},
            {**valid, "values": "00x1"},
            {**valid, "variable_count": True},
            {**valid, "schema_version": True},
            {**valid, "schema_version": 2},
            {**valid, "assignment_encoding": "different"},
            {**valid, "formula_payload_digest": "sha256:" + "A" * 64},
            {**valid, "unexpected": 0},
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                with self.assertRaises((SATModelError, SATSafetyLimitError)):
                    SATModelCertificate.from_dict(mutation)

        class TextSubclass(str):
            pass

        with self.assertRaises(SATModelError):
            SATModelCertificate(
                formula_payload_digest=MIXED_DIGEST,
                values=TextSubclass("0011"),
                variable_count=4,
            )
        with self.assertRaises(SATModelError):
            SATModelCertificate(
                formula_payload_digest=MIXED_DIGEST,
                values="0011",
                variable_count=4,
                assignment_encoding=TextSubclass(ASSIGNMENT_ENCODING),
            )

    def test_model_bytes_reject_noncanonical_duplicate_deep_and_large(self) -> None:
        canonical = model_payload(MIXED_FORMULA, "0011")
        malformed = (
            canonical + b"\n",
            canonical.replace(b'"schema_version":1', b'"schema_version": 1'),
            b'{"schema_version":1,"schema_version":1}',
            b"[]",
            b'{"variable_count":1.0}',
            b'{"variable_count":NaN}',
            b"{\xff}",
        )
        for payload in malformed:
            with self.subTest(payload=payload):
                with self.assertRaises(ModelOrSafetyError):
                    SATModelCertificate.from_bytes(payload)

        deep = b'{"x":' + (b"[" * 9) + (b"]" * 9) + b"}"
        with self.assertRaises(SATSafetyLimitError):
            SATModelCertificate.from_bytes(deep)
        with self.assertRaises(SATSafetyLimitError):
            SATModelCertificate.from_bytes(
                canonical,
                limits=CanonicalJSONLimits(
                    max_payload_bytes=len(canonical) - 1,
                    max_depth=8,
                    max_integer_digits=20,
                ),
            )
        huge_integer = b'{"variable_count":' + (b"9" * 21) + b"}"
        with self.assertRaises(SATSafetyLimitError):
            SATModelCertificate.from_bytes(huge_integer)

        defaults = CanonicalJSONLimits()
        for field_name in CanonicalJSONLimits.__dataclass_fields__:
            with self.subTest(json_limit=field_name, value=0):
                with self.assertRaises(SATSafetyLimitError):
                    replace(defaults, **{field_name: 0})
            with self.subTest(json_limit=field_name, value="expanded"):
                with self.assertRaises(SATSafetyLimitError):
                    replace(
                        defaults,
                        **{field_name: getattr(defaults, field_name) + 1},
                    )

    def test_post_init_corruption_is_not_serialized(self) -> None:
        certificate = SATModelCertificate(
            formula_payload_digest=MIXED_DIGEST,
            values="0011",
            variable_count=4,
        )
        object.__setattr__(certificate, "variable_count", True)
        with self.assertRaises(SATModelError):
            certificate.to_bytes()

    def test_generic_encoder_rejects_nested_python_normalizations(self) -> None:
        class DictSubclass(dict):
            pass

        class ListSubclass(list):
            pass

        class IntSubclass(int):
            pass

        invalid_values = (
            {"nested": ()},
            {"nested": TextSubclass("text")},
            {TextSubclass("key"): "value"},
            {1: "value"},
            {"nested": 1.0},
            {"nested": b"bytes"},
            {"nested": {"set"}},
            {"nested": IntSubclass(1)},
            {"nested": DictSubclass({"key": "value"})},
            {"nested": ListSubclass(["value"])},
        )
        for value in invalid_values:
            with self.subTest(value=value):
                with self.assertRaises(SATSchemaError):
                    encode_canonical_object(value, label="generic-test")

        exact = {
            "array": [None, True, False, 3, "text"],
            "object": {"key": "value"},
        }
        self.assertEqual(
            encode_canonical_object(exact, label="generic-test"),
            b'{"array":[null,true,false,3,"text"],"object":{"key":"value"}}',
        )
        with self.assertRaises(SATSafetyLimitError):
            encode_canonical_object(
                {"one": [{"three": 3}]},
                label="generic-test",
                limits=CanonicalJSONLimits(
                    max_payload_bytes=1024,
                    max_depth=2,
                    max_integer_digits=20,
                ),
            )
        with self.assertRaises(SATSafetyLimitError):
            encode_canonical_object(
                {"integer": 1000},
                label="generic-test",
                limits=CanonicalJSONLimits(
                    max_payload_bytes=1024,
                    max_depth=8,
                    max_integer_digits=3,
                ),
            )


# unittest's assertRaises accepts a tuple, but naming it keeps subtests compact.
ModelOrSafetyError = (SATModelError, SATSafetyLimitError)


class SATModelVerificationTests(unittest.TestCase):
    def test_package_import_is_lazy_and_has_no_negative_authority(self) -> None:
        script = """
import sys
import proofgraph_sat
assert proofgraph_sat.SAT_ADAPTER_AND_VERSION == 'proofgraph.sat@1-incubator'
assert proofgraph_sat.NEGATIVE_EVIDENCE_AUTHORIZED is False
assert set(proofgraph_sat.__all__) == {
    'NEGATIVE_EVIDENCE_AUTHORIZED', 'SAT_ADAPTER_AND_VERSION'
}
for forbidden in (
    'proofgraph_sat.dimacs',
    'proofgraph_sat.models',
    'proofgraph_sat.sat',
    'proofgraph_sat.independent',
):
    assert forbidden not in sys.modules, forbidden
print('package-isolated')
"""
        environment = dict(os.environ)
        existing = environment.get("PYTHONPATH")
        source_path = str(ROOT / "src")
        environment["PYTHONPATH"] = (
            source_path if not existing else source_path + os.pathsep + existing
        )
        completed = subprocess.run(
            [sys.executable, "-c", script],
            cwd=ROOT,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, "package-isolated\n")

    def test_incubator_has_no_core_authority_or_negative_api(self) -> None:
        problem_paths = sorted((ROOT / "problems").glob("*/problem.yaml"))
        self.assertGreaterEqual(len(problem_paths), 4)
        artifact_kinds = (
            "proofgraph.sat/CanonicalDimacsCNF@1",
            "proofgraph.sat/SATModelCertificate@1",
        )
        for problem_path in problem_paths:
            loaded = load_problem_package(problem_path.parent)
            for artifact_kind in artifact_kinds:
                with self.subTest(
                    package=problem_path.parent.name,
                    artifact_kind=artifact_kind,
                ):
                    with self.assertRaises(PolicyError):
                        required_capabilities_for_artifact(
                            loaded.acceptance_policy, artifact_kind
                        )

        production_modules: set[str] = set()
        for package_root in sorted((ROOT / "src").glob("proofgraph*")):
            if not package_root.is_dir() or package_root.name == "proofgraph_sat":
                continue
            production_modules.add(package_root.name)
            production_modules.update(
                f"{package_root.name}.{source_path.stem}"
                for source_path in package_root.glob("*.py")
                if source_path.name != "__init__.py"
            )
        imported_modules: set[str] = set()
        package_root = ROOT / "src" / "proofgraph_sat"
        for source_path in package_root.glob("*.py"):
            tree = ast.parse(
                source_path.read_text(encoding="utf-8"),
                filename=str(source_path),
            )
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported_modules.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module is not None:
                    if node.level == 0:
                        imported_modules.add(node.module)
        self.assertTrue(production_modules.isdisjoint(imported_modules))
        self.assertFalse(
            any(
                imported == production
                or imported.startswith(production + ".")
                for imported in imported_modules
                for production in production_modules
            )
        )

        import proofgraph_sat

        forbidden_api_fragments = (
            "CLAIMSTATUS",
            "LRAT",
            "REFUTED",
            "UNSAT",
        )
        # Importing an explicitly requested incubator submodule causes Python
        # to cache that module as an attribute on its parent package.  Those
        # implementation-module attributes are not public authority APIs; the
        # package's declared export surface is ``__all__``.
        exposed_names = set(proofgraph_sat.__all__)
        for name in exposed_names:
            with self.subTest(exposed_name=name):
                upper_name = name.upper()
                self.assertFalse(
                    any(fragment in upper_name for fragment in forbidden_api_fragments)
                )

    def test_both_paths_accept_exact_complete_model(self) -> None:
        payload = model_payload(MIXED_FORMULA, "0011")
        self.assertTrue(verify_sat_model_certificate(MIXED_FORMULA, payload))
        self.assertTrue(
            independent_verify_sat_model_certificate(MIXED_FORMULA, payload)
        )

    def test_both_paths_reject_well_formed_wrong_evidence(self) -> None:
        unsatisfying = model_payload(MIXED_FORMULA, "0000")
        self.assertFalse(
            verify_sat_model_certificate(MIXED_FORMULA, unsatisfying)
        )
        self.assertFalse(
            independent_verify_sat_model_certificate(MIXED_FORMULA, unsatisfying)
        )

        wrong_digest = SATModelCertificate(
            formula_payload_digest="sha256:" + "0" * 64,
            values="0011",
            variable_count=4,
        ).to_bytes()
        self.assertFalse(verify_sat_model_certificate(MIXED_FORMULA, wrong_digest))
        self.assertFalse(
            independent_verify_sat_model_certificate(MIXED_FORMULA, wrong_digest)
        )

        wrong_count = SATModelCertificate(
            formula_payload_digest=MIXED_DIGEST,
            values="010",
            variable_count=3,
        ).to_bytes()
        self.assertFalse(verify_sat_model_certificate(MIXED_FORMULA, wrong_count))
        self.assertFalse(
            independent_verify_sat_model_certificate(MIXED_FORMULA, wrong_count)
        )

        reordered = b"p cnf 4 4\n-2 1 0\n2 3 0\n-1 3 0\n-3 4 0\n"
        self.assertFalse(verify_sat_model_certificate(reordered, model_payload(MIXED_FORMULA, "0011")))
        self.assertFalse(
            independent_verify_sat_model_certificate(
                reordered, model_payload(MIXED_FORMULA, "0011")
            )
        )

    def test_complete_assignment_and_semantics_agree_exhaustively(self) -> None:
        satisfying = 0
        for bits in map("".join, itertools.product("01", repeat=4)):
            primary = evaluate_assignment(MIXED_FORMULA, bits)
            independent = independent_evaluate_assignment(MIXED_FORMULA, bits)
            self.assertEqual(primary, independent)
            payload = model_payload(MIXED_FORMULA, bits)
            self.assertEqual(
                verify_sat_model_certificate(MIXED_FORMULA, payload), primary
            )
            self.assertEqual(
                independent_verify_sat_model_certificate(MIXED_FORMULA, payload),
                independent,
            )
            satisfying += primary
        self.assertEqual(satisfying, 3)

    def test_public_boundaries_revalidate_exact_types(self) -> None:
        certificate = model_payload(MIXED_FORMULA, "0011")

        class BytesSubclass(bytes):
            pass

        for function in (
            verify_sat_model_certificate,
            independent_verify_sat_model_certificate,
        ):
            with self.subTest(function=function.__name__, side="formula"):
                with self.assertRaises(SATDimacsError):
                    function(bytearray(MIXED_FORMULA), certificate)  # type: ignore[arg-type]
                with self.assertRaises(SATDimacsError):
                    function(BytesSubclass(MIXED_FORMULA), certificate)
            with self.subTest(function=function.__name__, side="certificate"):
                with self.assertRaises(SATModelError):
                    function(MIXED_FORMULA, bytearray(certificate))  # type: ignore[arg-type]
                with self.assertRaises(SATModelError):
                    function(MIXED_FORMULA, BytesSubclass(certificate))
        for function in (evaluate_assignment, independent_evaluate_assignment):
            with self.assertRaises(SATDimacsError):
                function(bytearray(MIXED_FORMULA), "0011")  # type: ignore[arg-type]
            with self.assertRaises(SATModelError):
                function(MIXED_FORMULA, TextSubclass("0011"))

    def test_partial_and_extra_assignments_are_never_completed_or_truncated(self) -> None:
        for values in ("001", "00110", "00x1"):
            for function in (evaluate_assignment, independent_evaluate_assignment):
                with self.subTest(values=values, function=function.__name__):
                    with self.assertRaises(SATModelError):
                        function(MIXED_FORMULA, values)

    def test_independent_path_survives_poisoned_primary_functions_fresh_process(self) -> None:
        certificate = model_payload(MIXED_FORMULA, "0011")
        script = f"""
import importlib.abc
import sys
from proofgraph_sat import independent
assert 'proofgraph_sat.dimacs' not in sys.modules
assert 'proofgraph_sat.sat' not in sys.modules

class BlockPrimary(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path, target=None):
        if fullname in {{'proofgraph_sat.dimacs', 'proofgraph_sat.sat'}}:
            raise AssertionError('independent route imported poisoned ' + fullname)
        return None

sys.meta_path.insert(0, BlockPrimary())
assert independent.independent_verify_sat_model_certificate({MIXED_FORMULA!r}, {certificate!r})
assert 'proofgraph_sat.dimacs' not in sys.modules
assert 'proofgraph_sat.sat' not in sys.modules
print('independent-ok')
"""
        environment = dict(os.environ)
        existing = environment.get("PYTHONPATH")
        source_path = str(ROOT / "src")
        environment["PYTHONPATH"] = (
            source_path if not existing else source_path + os.pathsep + existing
        )
        completed = subprocess.run(
            [sys.executable, "-c", script],
            cwd=ROOT,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, "independent-ok\n")


class TextSubclass(str):
    pass


if __name__ == "__main__":
    unittest.main()
