"""Local source binders for the PHP(5,4) receipt-calibration foundation.

The functions here deliberately stop short of ProofGraph validation records.
They bind exact candidate bytes to local producer/C/Lean facts so a future
offline runner can place those facts behind executor-issued receipts.  A
successful return is not an approval, activation, claim, edge, or closure.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any, Final

from proofgraph_sat.cadical import (
    OUTCOME_REFUTED_CANDIDATE,
    analyze_cadical_run,
)
from proofgraph_sat.errors import SATError, SATSchemaError
from proofgraph_sat.lrat import replay_lrat
from proofgraph_sat.lrat_independent import independent_replay_lrat
from proofgraph_sat.wire import sha256_digest
from proofgraph_sat.wire import require_digest as require_wire_digest

from .errors import SATReceiptSchemaError
from .models import (
    C_VALIDATION_ROUTE,
    LEAN_VALIDATION_ROUTE,
    PHP54_COMPOUND_ARTIFACT_KIND,
    PHP54_FORMULA_DIGEST,
    PHP54_NORMALIZED_LRAT_DIGEST,
    PHP54_RAW_LRAT_DIGEST,
    PHP54_RESULT_DIGEST,
    ROLE_ORDER,
    ROLE_SPECS,
    PHP54UnsatCompoundEvidence,
    canonical_php54_compound_evidence,
)


BoundPHP54Payloads = tuple[tuple[str, bytes], ...]

PHP54_MANIFEST_PAYLOAD_DIGEST: Final[str] = (
    "sha256:c0fbcb2f46c5e9ae85ea32d7eaa9eb60b0363c19747b87638c8fec97eff7319d"
)

C_CHECKER_SOURCE_DIGEST: Final[str] = (
    "sha256:e46e1a493a633973867cb6b03a9284d0dcad24b2e259d9ce310dec3f74593c13"
)
C_CHECKER_BINARY_DIGEST: Final[str] = (
    "sha256:89fafd688d8d84abb73665b2e681505b860849a03f09ce69bb033523314d2813"
)
C_CHECKER_BINARY_BYTE_COUNT: Final[int] = 29_752
C_CHECKER_PROFILE: Final[str] = "clean-room-standalone-c11-v1"

LEAN_TOOLCHAIN: Final[str] = "leanprover/lean4:v4.32.2"
LEAN_THEOREM_NAME: Final[str] = "ProofGraphPHP54Receipt.php54ExactBytesUnsat"
LEAN_THEOREM_TYPE: Final[str] = (
    "∃ cnf, ProofGraphSatLRAT.acceptedCnf "
    "ProofGraphPHP54Receipt.formulaBytes "
    "ProofGraphPHP54Receipt.proofBytes = some cnf ∧ cnf.Unsat"
)
LEAN_EXPECTED_AXIOMS: Final[tuple[str, str, str]] = (
    "propext",
    "Classical.choice",
    "Quot.sound",
)
LEAN_GENERATED_SOURCE_PAYLOAD_DIGEST: Final[str] = (
    "sha256:664d15890f0e2334f0c5128aed6e156779ffb78a812040891a3aa67263c5d377"
)
EXPECTED_LEAN_AUDIT_OUTPUT: Final[bytes] = (
    (
        f"{LEAN_THEOREM_NAME} :\n  {LEAN_THEOREM_TYPE}\n"
        f"'{LEAN_THEOREM_NAME}' depends on axioms: "
        "[propext, Classical.choice, Quot.sound]\n"
    ).encode("utf-8")
)
EXPECTED_LEAN_AUDIT_OUTPUT_DIGEST: Final[str] = (
    "sha256:a87150d6b6e1f0fda07eb3512d1e2264bcbe379eaf4aef15ed81d85ae3f51b22"
)

EXPECTED_C_OUTPUT: Final[bytes] = (
    b'{"result_version":1,"status":"conformant","profile":"dense-full-lrat-text-v1",'
    b'"formula_payload_digest":"sha256:6dcaae62ca4bca5ec55200900c00656f826fd8bcb265f9d9feb417a5b93c319a",'
    b'"proof_payload_digest":"sha256:38cf4cfafe7e4e93970566711bb60154c95bbec746903c47f1eac5d7452df534",'
    b'"formula_byte_count":437,"proof_byte_count":1800,"formula_variable_count":20,'
    b'"formula_clause_count":45,"proof_step_count":55,"addition_count":48,'
    b'"deletion_count":7,"final_empty_clause_id":93,"replay_literal_visits":1223}\n'
)


@dataclass(frozen=True, slots=True)
class PHP54ProducerReplayFacts:
    manifest_payload_digest: str
    formula_payload_digest: str
    result_payload_digest: str
    raw_lrat_payload_digest: str
    normalized_lrat_payload_digest: str
    formula_variable_count: int
    formula_clause_count: int
    proof_step_count: int
    addition_count: int
    deletion_count: int
    final_empty_clause_id: int
    producer_provenance_only: bool = True
    proofgraph_receipt_issued: bool = False
    proofgraph_authorized: bool = False

    def __post_init__(self) -> None:
        expected = {
            "formula_payload_digest": PHP54_FORMULA_DIGEST,
            "result_payload_digest": PHP54_RESULT_DIGEST,
            "raw_lrat_payload_digest": PHP54_RAW_LRAT_DIGEST,
            "normalized_lrat_payload_digest": PHP54_NORMALIZED_LRAT_DIGEST,
        }
        _require_exact_string(
            self.manifest_payload_digest,
            PHP54_MANIFEST_PAYLOAD_DIGEST,
            label="producer manifest digest",
        )
        for name, value in expected.items():
            _require_exact_string(getattr(self, name), value, label=f"producer {name}")
        for name, value in (
            ("formula_variable_count", 20),
            ("formula_clause_count", 45),
            ("proof_step_count", 55),
            ("addition_count", 48),
            ("deletion_count", 7),
            ("final_empty_clause_id", 93),
        ):
            _require_exact_integer(getattr(self, name), value, label=f"producer {name}")
        if type(self.producer_provenance_only) is not bool or not self.producer_provenance_only:
            raise SATReceiptSchemaError("producer facts must remain provenance-only")
        _require_false(self.proofgraph_receipt_issued, label="producer receipt flag")
        _require_false(self.proofgraph_authorized, label="producer authority flag")


@dataclass(frozen=True, slots=True)
class PHP54CValidationFacts:
    validation_route: str
    manifest_payload_digest: str
    checker_source_payload_digest: str
    checker_binary_payload_digest: str
    checker_binary_byte_count: int
    result_payload_digest: str
    formula_payload_digest: str
    proof_payload_digest: str
    final_empty_clause_id: int
    replay_literal_visits: int
    execution_receipt_issued: bool = False
    proofgraph_authorized: bool = False

    def __post_init__(self) -> None:
        _require_exact_string(self.validation_route, C_VALIDATION_ROUTE, label="C route")
        _require_exact_string(
            self.manifest_payload_digest,
            PHP54_MANIFEST_PAYLOAD_DIGEST,
            label="C manifest digest",
        )
        _require_exact_string(
            self.checker_source_payload_digest,
            C_CHECKER_SOURCE_DIGEST,
            label="C checker source digest",
        )
        _require_exact_string(
            self.checker_binary_payload_digest,
            C_CHECKER_BINARY_DIGEST,
            label="C checker binary digest",
        )
        _require_exact_integer(
            self.checker_binary_byte_count,
            C_CHECKER_BINARY_BYTE_COUNT,
            label="C checker binary byte count",
        )
        _require_exact_string(
            self.result_payload_digest,
            sha256_digest(EXPECTED_C_OUTPUT),
            label="C result digest",
        )
        _require_exact_string(
            self.formula_payload_digest,
            PHP54_FORMULA_DIGEST,
            label="C formula digest",
        )
        _require_exact_string(
            self.proof_payload_digest,
            PHP54_NORMALIZED_LRAT_DIGEST,
            label="C proof digest",
        )
        _require_exact_integer(self.final_empty_clause_id, 93, label="C empty clause id")
        _require_exact_integer(self.replay_literal_visits, 1223, label="C replay visits")
        _require_false(self.execution_receipt_issued, label="C receipt flag")
        _require_false(self.proofgraph_authorized, label="C authority flag")


@dataclass(frozen=True, slots=True)
class PHP54LeanValidationFacts:
    validation_route: str
    manifest_payload_digest: str
    generated_source_payload_digest: str
    audit_output_payload_digest: str
    theorem_name: str
    theorem_type: str
    axiom_result: tuple[str, ...]
    toolchain: str
    execution_receipt_issued: bool = False
    proofgraph_authorized: bool = False

    def __post_init__(self) -> None:
        _require_exact_string(self.validation_route, LEAN_VALIDATION_ROUTE, label="Lean route")
        _require_exact_string(
            self.manifest_payload_digest,
            PHP54_MANIFEST_PAYLOAD_DIGEST,
            label="Lean manifest digest",
        )
        _require_exact_string(
            self.generated_source_payload_digest,
            LEAN_GENERATED_SOURCE_PAYLOAD_DIGEST,
            label="Lean generated source digest",
        )
        _require_exact_string(
            self.audit_output_payload_digest,
            EXPECTED_LEAN_AUDIT_OUTPUT_DIGEST,
            label="Lean audit output digest",
        )
        _require_exact_string(self.theorem_name, LEAN_THEOREM_NAME, label="Lean theorem name")
        _require_exact_string(self.theorem_type, LEAN_THEOREM_TYPE, label="Lean theorem type")
        if type(self.axiom_result) is not tuple or self.axiom_result != LEAN_EXPECTED_AXIOMS:
            raise SATReceiptSchemaError("Lean axiom result differs from the exact expected report")
        if any(type(item) is not str for item in self.axiom_result):
            raise SATReceiptSchemaError("Lean axiom names must be exact strings")
        _require_exact_string(self.toolchain, LEAN_TOOLCHAIN, label="Lean toolchain")
        _require_false(self.execution_receipt_issued, label="Lean receipt flag")
        _require_false(self.proofgraph_authorized, label="Lean authority flag")


def _require_exact_string(value: object, expected: str, *, label: str) -> str:
    if type(value) is not str or value != expected:
        raise SATReceiptSchemaError(f"{label} differs from its locked value")
    return value


def _require_digest(value: object, *, label: str) -> str:
    if type(value) is not str:
        raise SATReceiptSchemaError(f"{label} must be an exact digest string")
    try:
        return require_wire_digest(value, label=label)
    except SATSchemaError as exc:
        raise SATReceiptSchemaError(str(exc)) from exc


def _require_exact_integer(value: object, expected: int, *, label: str) -> int:
    if type(value) is not int or value != expected:
        raise SATReceiptSchemaError(f"{label} must equal exact integer {expected}")
    return value


def _require_false(value: object, *, label: str) -> bool:
    if type(value) is not bool or value is not False:
        raise SATReceiptSchemaError(f"{label} must be exactly false")
    return False


def _strict_json_line(payload: bytes, *, label: str) -> dict[str, Any]:
    if type(payload) is not bytes:
        raise SATReceiptSchemaError(f"{label} must be exactly bytes")
    if not payload.endswith(b"\n") or payload.endswith(b"\n\n"):
        raise SATReceiptSchemaError(f"{label} must end in exactly one LF")

    def reject_duplicates(items: list[tuple[str, Any]]) -> dict[str, Any]:
        answer: dict[str, Any] = {}
        for key, value in items:
            if key in answer:
                raise SATReceiptSchemaError(f"{label} contains a duplicate key")
            answer[key] = value
        return answer

    try:
        value = json.loads(
            payload[:-1].decode("utf-8", errors="strict"),
            object_pairs_hook=reject_duplicates,
            parse_float=lambda _token: (_ for _ in ()).throw(
                SATReceiptSchemaError(f"{label} forbids floats")
            ),
            parse_constant=lambda _token: (_ for _ in ()).throw(
                SATReceiptSchemaError(f"{label} forbids non-finite constants")
            ),
        )
    except SATReceiptSchemaError:
        raise
    except (UnicodeError, ValueError, json.JSONDecodeError) as exc:
        raise SATReceiptSchemaError(f"{label} is not strict JSON") from exc
    if type(value) is not dict:
        raise SATReceiptSchemaError(f"{label} must contain one JSON object")
    return value


def assemble_php54_compound_candidate(
    formula_payload: bytes,
    solver_result_payload: bytes,
    raw_lrat_payload: bytes,
    normalized_lrat_payload: bytes,
) -> tuple[bytes, BoundPHP54Payloads]:
    """Assemble the sole exact candidate without issuing any receipt."""

    payloads: BoundPHP54Payloads = (
        ("formula", formula_payload),
        ("solver_result", solver_result_payload),
        ("raw_lrat", raw_lrat_payload),
        ("normalized_lrat", normalized_lrat_payload),
    )
    manifest = canonical_php54_compound_evidence()
    _bind_components(manifest, payloads)
    return manifest.to_bytes(), payloads


def _bind_components(
    manifest: PHP54UnsatCompoundEvidence,
    payloads: BoundPHP54Payloads,
) -> dict[str, bytes]:
    manifest.__post_init__()
    if type(payloads) is not tuple or len(payloads) != len(ROLE_ORDER):
        raise SATReceiptSchemaError("PHP54 bindings must be the exact four-role tuple")
    answer: dict[str, bytes] = {}
    for index, expected_role in enumerate(ROLE_ORDER):
        binding = payloads[index]
        if type(binding) is not tuple or len(binding) != 2:
            raise SATReceiptSchemaError("each PHP54 binding must be an exact pair")
        role, payload = binding
        if type(role) is not str or role != expected_role:
            raise SATReceiptSchemaError("PHP54 bindings have the wrong role or order")
        if type(payload) is not bytes:
            raise SATReceiptSchemaError(f"PHP54 role {role!r} must be exactly bytes")
        expected = ROLE_SPECS[role]
        identity = manifest.components[index]
        if len(payload) != expected.byte_count or identity.byte_count != len(payload):
            raise SATReceiptSchemaError(f"PHP54 role {role!r} has the wrong byte count")
        digest = sha256_digest(payload)
        if digest != expected.payload_digest or identity.payload_digest != digest:
            raise SATReceiptSchemaError(f"PHP54 role {role!r} has the wrong exact digest")
        answer[role] = payload
    return answer


def bind_php54_components(
    manifest_payload: bytes, payloads: BoundPHP54Payloads
) -> tuple[PHP54UnsatCompoundEvidence, dict[str, bytes]]:
    if type(manifest_payload) is not bytes:
        raise SATReceiptSchemaError("PHP54 compound manifest must be exactly bytes")
    manifest = PHP54UnsatCompoundEvidence.from_bytes(manifest_payload)
    return manifest, _bind_components(manifest, payloads)


def verify_php54_producer_chain(
    manifest_payload: bytes, payloads: BoundPHP54Payloads
) -> PHP54ProducerReplayFacts:
    """Recheck the producer chain while retaining its zero-authority status."""

    manifest, bound = bind_php54_components(manifest_payload, payloads)
    try:
        analyzed = analyze_cadical_run(
            bound["formula"],
            bound["solver_result"],
            bound["raw_lrat"],
            exit_code=manifest.producer_provenance.exit_code,
        )
        if (
            analyzed.result.outcome != OUTCOME_REFUTED_CANDIDATE
            or analyzed.normalization is None
            or analyzed.normalized_proof_payload != bound["normalized_lrat"]
        ):
            raise SATReceiptSchemaError("CaDiCaL producer chain did not reproduce")
        primary = replay_lrat(bound["formula"], bound["normalized_lrat"])
        independent = independent_replay_lrat(
            bound["formula"], bound["normalized_lrat"]
        )
    except SATReceiptSchemaError:
        raise
    except SATError as exc:
        raise SATReceiptSchemaError("PHP54 producer chain failed local replay") from exc

    facts = analyzed.normalization
    comparisons = (
        primary.formula_payload_digest == independent.formula_payload_digest == PHP54_FORMULA_DIGEST,
        primary.proof_payload_digest == independent.proof_payload_digest == PHP54_NORMALIZED_LRAT_DIGEST,
        primary.formula_variable_count == independent.formula_variable_count == 20,
        primary.formula_clause_count == independent.formula_clause_count == 45,
        primary.proof_step_count == independent.proof_step_count == facts.proof_step_count == 55,
        primary.addition_count == independent.addition_count == facts.addition_count == 48,
        primary.deletion_count == independent.deletion_count == facts.deletion_count == 7,
        primary.final_empty_clause_id == independent.final_empty_clause_id == facts.final_empty_clause_id == 93,
        analyzed.result.result_payload_digest == PHP54_RESULT_DIGEST,
        facts.raw_proof_payload_digest == PHP54_RAW_LRAT_DIGEST,
    )
    if not all(comparisons):
        raise SATReceiptSchemaError("PHP54 producer/replay facts disagree")
    return PHP54ProducerReplayFacts(
        manifest_payload_digest=sha256_digest(manifest_payload),
        formula_payload_digest=primary.formula_payload_digest,
        result_payload_digest=analyzed.result.result_payload_digest,
        raw_lrat_payload_digest=facts.raw_proof_payload_digest,
        normalized_lrat_payload_digest=primary.proof_payload_digest,
        formula_variable_count=primary.formula_variable_count,
        formula_clause_count=primary.formula_clause_count,
        proof_step_count=primary.proof_step_count,
        addition_count=primary.addition_count,
        deletion_count=primary.deletion_count,
        final_empty_clause_id=primary.final_empty_clause_id,
    )


def bind_c_validation_output(
    manifest_payload: bytes,
    payloads: BoundPHP54Payloads,
    checker_output: bytes,
    *,
    exit_code: int,
    checker_source_payload_digest: str,
    checker_binary_payload_digest: str,
    checker_binary_byte_count: int,
) -> PHP54CValidationFacts:
    """Bind exact C process output, but do not synthesize an execution receipt."""

    _manifest, bound = bind_php54_components(manifest_payload, payloads)
    if type(exit_code) is not int or exit_code != 0:
        raise SATReceiptSchemaError("C validation requires exact process exit 0")
    if checker_source_payload_digest != C_CHECKER_SOURCE_DIGEST:
        raise SATReceiptSchemaError("C checker source identity is not pinned")
    if checker_binary_payload_digest != C_CHECKER_BINARY_DIGEST:
        raise SATReceiptSchemaError("C checker binary identity is not pinned")
    if type(checker_binary_byte_count) is not int or checker_binary_byte_count != C_CHECKER_BINARY_BYTE_COUNT:
        raise SATReceiptSchemaError("C checker binary size is not pinned")
    if checker_output != EXPECTED_C_OUTPUT:
        raise SATReceiptSchemaError("C checker output is not the exact PHP54 result")
    decoded = _strict_json_line(checker_output, label="C checker output")
    if (
        decoded.get("status") != "conformant"
        or decoded.get("profile") != "dense-full-lrat-text-v1"
        or decoded.get("formula_payload_digest") != sha256_digest(bound["formula"])
        or decoded.get("proof_payload_digest") != sha256_digest(bound["normalized_lrat"])
        or decoded.get("final_empty_clause_id") != 93
        or decoded.get("replay_literal_visits") != 1223
    ):
        raise SATReceiptSchemaError("C checker result facts are inconsistent")
    return PHP54CValidationFacts(
        validation_route=C_VALIDATION_ROUTE,
        manifest_payload_digest=sha256_digest(manifest_payload),
        checker_source_payload_digest=checker_source_payload_digest,
        checker_binary_payload_digest=checker_binary_payload_digest,
        checker_binary_byte_count=checker_binary_byte_count,
        result_payload_digest=sha256_digest(checker_output),
        formula_payload_digest=decoded["formula_payload_digest"],
        proof_payload_digest=decoded["proof_payload_digest"],
        final_empty_clause_id=decoded["final_empty_clause_id"],
        replay_literal_visits=decoded["replay_literal_visits"],
    )


def _lean_array(payload: bytes) -> str:
    rows = []
    values = [str(byte) for byte in payload]
    for start in range(0, len(values), 24):
        rows.append("    " + ", ".join(values[start : start + 24]))
    return "[\n" + ",\n".join(rows) + "\n  ].toByteArray"


def render_dynamic_lean_validation_source(
    manifest_payload: bytes, payloads: BoundPHP54Payloads
) -> bytes:
    """Render a theorem whose declarations contain the exact candidate bytes."""

    _manifest, bound = bind_php54_components(manifest_payload, payloads)
    source = f'''import ProofGraphSatLRAT

namespace ProofGraphPHP54Receipt

def formulaBytes : ByteArray :=
  {_lean_array(bound["formula"])}

def proofBytes : ByteArray :=
  {_lean_array(bound["normalized_lrat"])}

private theorem exactBytesAcceptedUnsat (formula proof : ByteArray)
    (accepted : ProofGraphSatLRAT.check formula proof = true) :
    ∃ cnf, ProofGraphSatLRAT.acceptedCnf formula proof = some cnf ∧ cnf.Unsat := by
  unfold ProofGraphSatLRAT.check at accepted
  cases h : ProofGraphSatLRAT.acceptedCnf formula proof with
  | none => simp [h] at accepted
  | some cnf =>
      exact ⟨cnf, rfl, ProofGraphSatLRAT.acceptedCnf_sound formula proof cnf h⟩

set_option maxRecDepth 1000000 in
set_option maxHeartbeats 0 in
theorem php54ExactBytesUnsat :
    ∃ cnf, ProofGraphSatLRAT.acceptedCnf formulaBytes proofBytes = some cnf ∧
      cnf.Unsat := by
  apply exactBytesAcceptedUnsat
  decide +kernel

#check php54ExactBytesUnsat
#print axioms php54ExactBytesUnsat

end ProofGraphPHP54Receipt
'''
    try:
        return source.encode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise SATReceiptSchemaError("generated Lean source is not UTF-8") from exc


def bind_dynamic_lean_audit_output(
    manifest_payload: bytes,
    payloads: BoundPHP54Payloads,
    generated_source_payload: bytes,
    audit_output: bytes,
    *,
    exit_code: int,
    toolchain: str,
) -> PHP54LeanValidationFacts:
    """Bind a future exact verifier report, without running Lean or issuing a receipt.

    No such report is retained by this source-only package.  The exact payload
    is a protocol contract for the missing offline runner/verifier.
    """

    expected_source = render_dynamic_lean_validation_source(manifest_payload, payloads)
    if type(generated_source_payload) is not bytes or generated_source_payload != expected_source:
        raise SATReceiptSchemaError("Lean source is not the exact generated source")
    if type(exit_code) is not int or exit_code != 0:
        raise SATReceiptSchemaError("Lean validation requires exact process exit 0")
    if type(toolchain) is not str or toolchain != LEAN_TOOLCHAIN:
        raise SATReceiptSchemaError("Lean validation toolchain is not pinned")
    if type(audit_output) is not bytes:
        raise SATReceiptSchemaError("Lean audit output must be exactly bytes")
    if audit_output != EXPECTED_LEAN_AUDIT_OUTPUT:
        raise SATReceiptSchemaError(
            "Lean verifier output is not the exact theorem/axiom protocol payload"
        )
    return PHP54LeanValidationFacts(
        validation_route=LEAN_VALIDATION_ROUTE,
        manifest_payload_digest=sha256_digest(manifest_payload),
        generated_source_payload_digest=sha256_digest(generated_source_payload),
        audit_output_payload_digest=sha256_digest(audit_output),
        theorem_name=LEAN_THEOREM_NAME,
        theorem_type=LEAN_THEOREM_TYPE,
        axiom_result=LEAN_EXPECTED_AXIOMS,
        toolchain=toolchain,
    )


__all__ = [
    "BoundPHP54Payloads",
    "C_CHECKER_BINARY_BYTE_COUNT",
    "C_CHECKER_BINARY_DIGEST",
    "C_CHECKER_SOURCE_DIGEST",
    "EXPECTED_C_OUTPUT",
    "EXPECTED_LEAN_AUDIT_OUTPUT",
    "EXPECTED_LEAN_AUDIT_OUTPUT_DIGEST",
    "LEAN_EXPECTED_AXIOMS",
    "LEAN_GENERATED_SOURCE_PAYLOAD_DIGEST",
    "LEAN_THEOREM_NAME",
    "LEAN_THEOREM_TYPE",
    "LEAN_TOOLCHAIN",
    "PHP54_MANIFEST_PAYLOAD_DIGEST",
    "PHP54CValidationFacts",
    "PHP54LeanValidationFacts",
    "PHP54ProducerReplayFacts",
    "assemble_php54_compound_candidate",
    "bind_c_validation_output",
    "bind_dynamic_lean_audit_output",
    "bind_php54_components",
    "render_dynamic_lean_validation_source",
    "verify_php54_producer_chain",
]
