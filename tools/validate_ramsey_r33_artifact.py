#!/usr/bin/env python3
"""Strict external Artifact binder for the R33 calibration package.

The binder validates exact Artifact envelopes and then delegates mathematical
checks to one frozen package checker.  It never creates evidence, approvals,
claims, or campaign records.
"""

from __future__ import annotations

import hashlib
import importlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any, Final


SCHEMA_VERSION: Final[int] = 1
DOMAIN_PACK_AND_VERSION: Final[str] = "proofgraph.ramsey@1"
ASSIGNMENT_KIND: Final[str] = (
    "proofgraph.ramsey/RamseyAssignmentCertificate@1"
)
REFUTATION_KIND: Final[str] = (
    "proofgraph.ramsey/R33RefutationCertificate@1"
)
STATEMENT_KIND: Final[str] = "core/FormalStatement@1"
ASSEMBLY_KIND: Final[str] = "core/FormalSoundnessBridge@1"
COVERAGE_KIND: Final[str] = "core/CoverageCertificate@1"
COVERAGE_CERTIFICATE_TYPE: Final[str] = (
    "proofgraph.ramsey/R33BoundaryExactUnion@1"
)
ROOT_OBLIGATIONS: Final[tuple[str, str]] = (
    "k5_lower_boundary",
    "k6_upper_boundary",
)
LOWER_OBLIGATIONS: Final[tuple[str]] = ("k5_lower_boundary",)
UPPER_OBLIGATIONS: Final[tuple[str]] = ("k6_upper_boundary",)
SCOPE_TYPE: Final[str] = "r33-boundary-obligation-set-v1"

THEOREM_BY_ROLE: Final[dict[str, tuple[str, str]]] = {
    "root_statement": (
        "ProofGraphRamseyR33Calibration.target",
        "ProofGraphRamseyR33Calibration.IsLeastRamsey33Order 6",
    ),
    "lower_statement": (
        "ProofGraphRamseyR33Calibration.assignment220_noMonochromaticTriangle",
        "ProofGraphRamseyR33Calibration.NoMonochromaticTriangle\n"
        "    (ProofGraphRamseyR33Calibration.coloringFromAssignmentCode5 220)",
    ),
    "upper_statement": (
        "ProofGraphRamseyR33Calibration.everyK6ColoringHasMonochromaticTriangle_structural",
        "(coloring : ProofGraphRamseyR33Calibration.EdgeColoring 6) :\n"
        "  ProofGraphRamseyR33Calibration.MonochromaticTriangle coloring",
    ),
    "assembly": (
        "ProofGraphRamseyR33Calibration.operationalBoundary_to_leastOrder",
        "(boundary : ProofGraphRamseyR33Calibration.Ramsey33OperationalBoundary) :\n"
        "  ProofGraphRamseyR33Calibration.IsLeastRamsey33Order 6",
    ),
}

SHA256_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
MAX_ENVELOPE_BYTES: Final[int] = 256 * 1024
MAX_CONTEXT_BYTES: Final[int] = 64 * 1024
MAX_COVERAGE_BYTES: Final[int] = 16 * 1024
MAX_EVIDENCE_BYTES: Final[int] = 8 * 1024 * 1024

ARTIFACT_KEYS = {
    "schema_version",
    "artifact_digest",
    "payload_digest",
    "kind",
    "problem_version",
    "domain_pack_and_version",
    "logical_scope",
    "producer_attempt",
    "parent_artifact_digests",
    "declared_trust_requirements",
    "provenance",
    "media_type",
}
SCOPE_KEYS = {
    "domain_pack_and_version",
    "normalized_scope_digest",
    "schema_version",
    "scope_payload",
}
SCOPE_PAYLOAD_KEYS = {"obligations", "schema_version", "scope_type"}
LEAN_CONTEXT_KEYS = {
    "build_output_digest",
    "command_digest",
    "locked_spec_digest",
    "policy_digest",
    "schema_version",
    "semantic_fingerprint",
    "toolchain_digest",
    "validator_digest",
    "validator_implementation_digest",
}

sys.dont_write_bytecode = True


class ValidationFailure(ValueError):
    """An external artifact or fixed validator input is malformed."""


def canonical(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise ValidationFailure(
            f"value is not canonicalizable JSON: {exc}"
        ) from exc


def digest(payload: bytes) -> str:
    if type(payload) is not bytes:
        raise ValidationFailure("digest input must be bytes")
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _reject_constant(value: str) -> Any:
    raise ValidationFailure(f"non-finite JSON constant {value!r}")


def _reject_duplicates(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if type(key) is not str or key in result:
            raise ValidationFailure(f"duplicate or invalid JSON key {key!r}")
        result[key] = value
    return result


def strict_json(payload: bytes, label: str, *, maximum: int) -> Any:
    if type(payload) is not bytes:
        raise ValidationFailure(f"{label} must be bytes")
    if len(payload) > maximum:
        raise ValidationFailure(f"{label} exceeds its byte limit")
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicates,
            parse_constant=_reject_constant,
        )
    except (
        UnicodeError,
        ValueError,
        json.JSONDecodeError,
        RecursionError,
    ) as exc:
        raise ValidationFailure(f"{label} is not strict JSON: {exc}") from exc
    if canonical(value) != payload:
        raise ValidationFailure(f"{label} is not exact canonical JSON")
    return value


def _exact_object(
    value: Any, keys: set[str], *, label: str
) -> dict[str, Any]:
    if type(value) is not dict or set(value) != keys:
        raise ValidationFailure(f"{label} has an inexact schema")
    return value


def require_digest(value: Any, label: str) -> str:
    if type(value) is not str or SHA256_RE.fullmatch(value) is None:
        raise ValidationFailure(f"{label} is not a canonical SHA-256 digest")
    return value


def _scope_payload(obligations: tuple[str, ...]) -> dict[str, Any]:
    return {
        "obligations": list(obligations),
        "schema_version": SCHEMA_VERSION,
        "scope_type": SCOPE_TYPE,
    }


def _expected_scope(obligations: tuple[str, ...]) -> dict[str, Any]:
    payload = _scope_payload(obligations)
    return {
        "domain_pack_and_version": DOMAIN_PACK_AND_VERSION,
        "normalized_scope_digest": digest(canonical(payload)),
        "schema_version": SCHEMA_VERSION,
        "scope_payload": payload,
    }


def _framed_component(buffer: bytearray, label: str, payload: bytes) -> None:
    label_bytes = label.encode("utf-8")
    buffer.extend(len(label_bytes).to_bytes(8, "big"))
    buffer.extend(label_bytes)
    buffer.extend(len(payload).to_bytes(8, "big"))
    buffer.extend(payload)


def semantic_identity(
    source_bytes: bytes,
    root_snapshot: bytes,
    executable_bytes: bytes,
    spec_bytes: bytes,
    counterexample_schema_bytes: bytes,
    sanity_bytes: bytes,
) -> tuple[str, str]:
    """Independently reproduce the core semantic-fingerprint transcript."""

    source = _exact_object(
        strict_json(source_bytes, "problem source", maximum=MAX_CONTEXT_BYTES),
        {
            "citation",
            "evidence_artifact_kinds",
            "executable_model_path",
            "formal_module",
            "formal_theorem",
            "id",
            "lean_model_path",
            "open_status_checked_at",
            "parameters",
            "schema_version",
            "symmetries",
            "version",
        },
        label="problem source",
    )
    if type(source["schema_version"]) is not int or source["schema_version"] != 1:
        raise ValidationFailure("problem source schema version is unsupported")
    for field in (
        "executable_model_path",
        "formal_module",
        "formal_theorem",
        "lean_model_path",
        "version",
    ):
        if type(source[field]) is not str or not source[field]:
            raise ValidationFailure(f"problem source {field} is invalid")
    if type(source["parameters"]) is not dict or type(source["symmetries"]) is not list:
        raise ValidationFailure("problem source semantic parameters are invalid")
    transcript = bytearray(b"ProofGraph semantic fingerprint\x00v1\x00")
    components = (
        ("parameters.canonical.json", canonical(source["parameters"])),
        (
            "formal_target.canonical.json",
            canonical(
                {
                    "module": source["formal_module"],
                    "theorem": source["formal_theorem"],
                }
            ),
        ),
        (
            "models.paths.canonical.json",
            canonical(
                {
                    "executable": source["executable_model_path"],
                    "lean": source["lean_model_path"],
                }
            ),
        ),
        ("symmetries.canonical.json", canonical(source["symmetries"])),
        ("source.statement_snapshot.raw", root_snapshot),
        ("models.executable.raw", executable_bytes),
        ("models.lean_spec.raw", spec_bytes),
        ("counterexample.schema.raw", counterexample_schema_bytes),
        ("sanity.examples.raw", sanity_bytes),
    )
    for label, component in components:
        _framed_component(transcript, label, component)
    return digest(bytes(transcript)), source["version"]


def _require_scope(value: Any, expected: tuple[str, ...], *, label: str) -> None:
    scope = _exact_object(value, SCOPE_KEYS, label=label)
    payload = _exact_object(
        scope["scope_payload"], SCOPE_PAYLOAD_KEYS, label=f"{label}.scope_payload"
    )
    if scope != _expected_scope(expected) or payload != _scope_payload(expected):
        raise ValidationFailure(f"{label} is not the exact R33 boundary scope")


def artifact_and_payload(
    artifact_bytes: bytes,
    payload: bytes,
    *,
    expected_kind: str,
    expected_scope: tuple[str, ...],
    expected_semantic_fingerprint: str,
    expected_problem_version: str,
) -> tuple[dict[str, Any], str]:
    artifact = _exact_object(
        strict_json(
            artifact_bytes,
            "artifact envelope",
            maximum=MAX_ENVELOPE_BYTES,
        ),
        ARTIFACT_KEYS,
        label="artifact envelope",
    )
    if (
        type(artifact["schema_version"]) is not int
        or artifact["schema_version"] != SCHEMA_VERSION
    ):
        raise ValidationFailure("artifact schema version is unsupported")
    artifact_digest = require_digest(
        artifact["artifact_digest"], "artifact identity"
    )
    identity_input = dict(artifact)
    del identity_input["artifact_digest"]
    if digest(canonical(identity_input)) != artifact_digest:
        raise ValidationFailure("artifact identity differs from its exact envelope")
    payload_digest = require_digest(
        artifact["payload_digest"], "payload identity"
    )
    if digest(payload) != payload_digest:
        raise ValidationFailure("payload bytes differ from the Artifact binding")
    if type(artifact["kind"]) is not str or artifact["kind"] != expected_kind:
        raise ValidationFailure("artifact kind differs from the validator role")
    if (
        type(artifact["domain_pack_and_version"]) is not str
        or artifact["domain_pack_and_version"] != DOMAIN_PACK_AND_VERSION
    ):
        raise ValidationFailure("artifact uses another domain pack")
    if (
        type(artifact["problem_version"]) is not str
        or artifact["problem_version"] != expected_problem_version
    ):
        raise ValidationFailure("artifact uses another problem version")
    _require_scope(artifact["logical_scope"], expected_scope, label="logical_scope")
    provenance = artifact["provenance"]
    if type(provenance) is not dict:
        raise ValidationFailure("artifact provenance must be an object")
    semantic_fingerprint = require_digest(
        provenance.get("semantic_fingerprint"), "semantic fingerprint"
    )
    if semantic_fingerprint != expected_semantic_fingerprint:
        raise ValidationFailure("artifact uses another semantic fingerprint")
    return artifact, artifact_digest


def _load_module(path: Path, label: str):
    if not path.is_file() or path.is_symlink():
        raise ValidationFailure(f"{label} is not a regular file")
    try:
        parent = str(path.parent.resolve(strict=True))
    except OSError as exc:
        raise ValidationFailure(f"could not resolve {label} directory") from exc
    spec = importlib.util.spec_from_file_location(
        "proofgraph_r33_" + label, path
    )
    if spec is None or spec.loader is None:
        raise ValidationFailure(f"could not load {label}")
    module = importlib.util.module_from_spec(spec)
    sys.path.insert(0, parent)
    try:
        spec.loader.exec_module(module)
    except (ImportError, OSError, TypeError, ValueError) as exc:
        raise ValidationFailure(f"could not execute {label}: {exc}") from exc
    finally:
        if sys.path and sys.path[0] == parent:
            del sys.path[0]
    return module


def semantic_result(
    artifact_bytes: bytes,
    payload: bytes,
    root_snapshot: bytes,
    lower_snapshot: bytes,
    upper_snapshot: bytes,
    assembly_snapshot: bytes,
    model_path: Path,
    sanity_bytes: bytes,
    source_bytes: bytes,
    spec_bytes: bytes,
    counterexample_schema_bytes: bytes,
) -> dict[str, Any]:
    expected_fingerprint, problem_version = semantic_identity(
        source_bytes,
        root_snapshot,
        model_path.read_bytes(),
        spec_bytes,
        counterexample_schema_bytes,
        sanity_bytes,
    )
    role_table = {
        "root_statement": (STATEMENT_KIND, ROOT_OBLIGATIONS, root_snapshot),
        "lower_statement": (STATEMENT_KIND, LOWER_OBLIGATIONS, lower_snapshot),
        "upper_statement": (STATEMENT_KIND, UPPER_OBLIGATIONS, upper_snapshot),
        "assembly": (ASSEMBLY_KIND, ROOT_OBLIGATIONS, assembly_snapshot),
    }
    matches = tuple(
        (role, kind, scope, snapshot)
        for role, (kind, scope, snapshot) in role_table.items()
        if payload == snapshot
    )
    if len(matches) != 1:
        raise ValidationFailure("payload is not one unique frozen semantic snapshot")
    artifact_role, kind, scope, statement_snapshot = matches[0]
    artifact, artifact_digest = artifact_and_payload(
        artifact_bytes,
        payload,
        expected_kind=kind,
        expected_scope=scope,
        expected_semantic_fingerprint=expected_fingerprint,
        expected_problem_version=problem_version,
    )
    if payload != statement_snapshot:
        raise ValidationFailure("payload differs from the frozen semantic snapshot")

    suite = _exact_object(
        strict_json(
            sanity_bytes, "sanity suite", maximum=MAX_CONTEXT_BYTES
        ),
        {"negative", "positive", "schema_version"},
        label="sanity suite",
    )
    if type(suite["schema_version"]) is not int or suite["schema_version"] != 1:
        raise ValidationFailure("sanity suite schema version is unsupported")
    model = _load_module(model_path, "executable_model")
    target_holds = getattr(model, "target_holds", None)
    mutate = getattr(model, "_mutated", None)
    accepts = getattr(model, "_accepts", None)
    if not callable(target_holds) or not callable(mutate) or not callable(accepts):
        raise ValidationFailure("executable model omits its frozen interface")
    for polarity, expected in (("positive", True), ("negative", False)):
        cases = suite[polarity]
        if type(cases) is not list or not cases:
            raise ValidationFailure("each sanity polarity must be nonempty")
        for case in cases:
            case = _exact_object(
                case,
                {"artifact", "id", "mutation"},
                label="sanity case",
            )
            if any(
                type(case[field]) is not str or not case[field]
                for field in ("artifact", "id", "mutation")
            ):
                raise ValidationFailure("sanity case strings are invalid")
            observed = accepts(
                case["artifact"], mutate(case["artifact"], case["mutation"])
            )
            if type(observed) is not bool or observed is not expected:
                raise ValidationFailure("executable model disagrees with sanity case")
    holds = target_holds()
    if type(holds) is not bool or holds is not True:
        raise ValidationFailure("known R33 target did not verify")
    return {
        "accepted": True,
        "artifact_digest": artifact_digest,
        "artifact_envelope_digest": digest(artifact_bytes),
        "artifact_role": artifact_role,
        "executable_model_digest": digest(model_path.read_bytes()),
        "payload_digest": digest(payload),
        "sanity_suite_digest": digest(sanity_bytes),
        "schema_version": SCHEMA_VERSION,
        "semantic_fingerprint": artifact["provenance"]["semantic_fingerprint"],
        "statement_snapshot_digest": digest(statement_snapshot),
        "target_holds": True,
    }


def evidence_result(
    artifact_bytes: bytes,
    payload: bytes,
    checker_path: Path,
    source_bytes: bytes,
    root_snapshot: bytes,
    executable_bytes: bytes,
    spec_bytes: bytes,
    counterexample_schema_bytes: bytes,
    sanity_bytes: bytes,
) -> dict[str, Any]:
    expected_fingerprint, problem_version = semantic_identity(
        source_bytes,
        root_snapshot,
        executable_bytes,
        spec_bytes,
        counterexample_schema_bytes,
        sanity_bytes,
    )
    scope_by_kind = {
        ASSIGNMENT_KIND: LOWER_OBLIGATIONS,
        REFUTATION_KIND: UPPER_OBLIGATIONS,
    }
    raw_artifact = _exact_object(
        strict_json(
            artifact_bytes,
            "artifact envelope",
            maximum=MAX_ENVELOPE_BYTES,
        ),
        ARTIFACT_KEYS,
        label="artifact envelope",
    )
    expected_kind = raw_artifact.get("kind")
    scope = scope_by_kind.get(expected_kind)
    if scope is None:
        raise ValidationFailure("evidence kind is unsupported")
    artifact, artifact_digest = artifact_and_payload(
        artifact_bytes,
        payload,
        expected_kind=expected_kind,
        expected_scope=scope,
        expected_semantic_fingerprint=expected_fingerprint,
        expected_problem_version=problem_version,
    )
    if checker_path.name not in {
        "verify_direct.py",
        "verify_cnf.py",
        "verify_independent.py",
    }:
        raise ValidationFailure("evidence checker path is not recognized")
    candidate = strict_json(
        payload, "evidence payload", maximum=MAX_EVIDENCE_BYTES
    )
    checker = _load_module(checker_path, "evidence_checker")
    check = getattr(checker, "check", None)
    if not callable(check):
        raise ValidationFailure("evidence checker omits its exact check interface")
    checked = check(candidate)
    if (
        type(checked) is not tuple
        or len(checked) != 2
        or checked[0] is not True
        or type(checked[1]) is not str
        or not checked[1]
    ):
        raise ValidationFailure("evidence checker rejected the payload")
    return {
        "accepted": True,
        "artifact_digest": artifact_digest,
        "artifact_envelope_digest": digest(artifact_bytes),
        "checker_digest": digest(checker_path.read_bytes()),
        "kind": artifact["kind"],
        "payload_digest": digest(payload),
        "reason": checked[1],
        "schema_version": SCHEMA_VERSION,
    }


def coverage_result(
    artifact_bytes: bytes,
    payload: bytes,
    checker_path: Path,
    source_bytes: bytes,
    root_snapshot: bytes,
    executable_bytes: bytes,
    spec_bytes: bytes,
    counterexample_schema_bytes: bytes,
    sanity_bytes: bytes,
) -> dict[str, Any]:
    expected_fingerprint, problem_version = semantic_identity(
        source_bytes,
        root_snapshot,
        executable_bytes,
        spec_bytes,
        counterexample_schema_bytes,
        sanity_bytes,
    )
    _, artifact_digest = artifact_and_payload(
        artifact_bytes,
        payload,
        expected_kind=COVERAGE_KIND,
        expected_scope=ROOT_OBLIGATIONS,
        expected_semantic_fingerprint=expected_fingerprint,
        expected_problem_version=problem_version,
    )
    if checker_path.name not in {"coverage.py", "coverage_independent.py"}:
        raise ValidationFailure("coverage checker path is not recognized")
    candidate = _exact_object(
        strict_json(
        payload, "coverage payload", maximum=MAX_COVERAGE_BYTES
        ),
        {"certificate", "obligation", "payload", "schema_version"},
        label="coverage composite",
    )
    if type(candidate["schema_version"]) is not int or candidate["schema_version"] != 1:
        raise ValidationFailure("coverage composite schema is unsupported")
    domain_payload = candidate["payload"]
    if (
        type(domain_payload) is not dict
        or domain_payload.get("certificate_type") != COVERAGE_CERTIFICATE_TYPE
    ):
        raise ValidationFailure("coverage payload has another certificate type")
    try:
        from proofgraph.coverage import validate_coverage_binding
        from proofgraph.models import CoverageCertificate, CoverageObligation
    except ImportError as exc:
        raise ValidationFailure("coverage checker closure is incomplete") from exc
    checker_name = checker_path.name
    if checker_name == "coverage.py":
        checker = importlib.import_module("proofgraph_ramsey.coverage")
        validator_type = getattr(checker, "R33BoundaryExactUnionValidator", None)
    else:
        checker = importlib.import_module(
            "proofgraph_ramsey.coverage_independent"
        )
        validator_type = getattr(
            checker, "IndependentR33BoundaryExactUnionValidator", None
        )
    if not callable(validator_type):
        raise ValidationFailure("coverage checker omits its validator interface")
    try:
        loaded_path = Path(checker.__file__).resolve(strict=True)
        expected_path = checker_path.resolve(strict=True)
    except (AttributeError, OSError) as exc:
        raise ValidationFailure("coverage checker path cannot be resolved") from exc
    if loaded_path != expected_path:
        raise ValidationFailure("imported coverage checker differs from fixed path")
    try:
        obligation = CoverageObligation.from_dict(candidate["obligation"])
        certificate = CoverageCertificate.from_dict(candidate["certificate"])
        domain_bytes = canonical(candidate["payload"])
        result = validate_coverage_binding(
            obligation,
            certificate,
            domain_bytes,
            validator_type(digest(checker_path.read_bytes())),
        )
    except Exception as exc:
        raise ValidationFailure(f"coverage evidence is invalid: {exc}") from exc
    if result.accepted is not True:
        raise ValidationFailure("coverage checker rejected the payload")
    return {
        "accepted": True,
        "artifact_digest": artifact_digest,
        "artifact_envelope_digest": digest(artifact_bytes),
        "checker_digest": digest(checker_path.read_bytes()),
        "payload_digest": digest(payload),
        "reason": result.diagnostic,
        "schema_version": SCHEMA_VERSION,
    }


def lean_result(
    artifact_bytes: bytes,
    payload: bytes,
    root_snapshot: bytes,
    lower_snapshot: bytes,
    upper_snapshot: bytes,
    assembly_snapshot: bytes,
    spec_bytes: bytes,
    audit_output: bytes,
    context_bytes: bytes,
    source_bytes: bytes,
    executable_bytes: bytes,
    counterexample_schema_bytes: bytes,
    sanity_bytes: bytes,
) -> dict[str, Any]:
    expected_fingerprint, problem_version = semantic_identity(
        source_bytes,
        root_snapshot,
        executable_bytes,
        spec_bytes,
        counterexample_schema_bytes,
        sanity_bytes,
    )
    context = _exact_object(
        strict_json(
            context_bytes, "validator context", maximum=MAX_CONTEXT_BYTES
        ),
        LEAN_CONTEXT_KEYS,
        label="validator context",
    )
    if (
        type(context["schema_version"]) is not int
        or context["schema_version"] != SCHEMA_VERSION
    ):
        raise ValidationFailure("context schema version is unsupported")
    role_table = {
        "root_statement": (
            STATEMENT_KIND,
            ROOT_OBLIGATIONS,
            root_snapshot,
        ),
        "lower_statement": (
            STATEMENT_KIND,
            LOWER_OBLIGATIONS,
            lower_snapshot,
        ),
        "upper_statement": (
            STATEMENT_KIND,
            UPPER_OBLIGATIONS,
            upper_snapshot,
        ),
        "assembly": (
            ASSEMBLY_KIND,
            ROOT_OBLIGATIONS,
            assembly_snapshot,
        ),
    }
    raw_artifact = _exact_object(
        strict_json(
            artifact_bytes,
            "artifact envelope",
            maximum=MAX_ENVELOPE_BYTES,
        ),
        ARTIFACT_KEYS,
        label="artifact envelope",
    )
    matches = tuple(
        role
        for role, (kind, _scope, snapshot) in role_table.items()
        if payload == snapshot and raw_artifact.get("kind") == kind
    )
    if len(matches) != 1:
        raise ValidationFailure("artifact does not select one exact Lean role")
    role = matches[0]
    kind, scope, _snapshot = role_table[role]
    artifact, artifact_digest = artifact_and_payload(
        artifact_bytes,
        payload,
        expected_kind=kind,
        expected_scope=scope,
        expected_semantic_fingerprint=expected_fingerprint,
        expected_problem_version=problem_version,
    )
    for field in (
        "build_output_digest",
        "command_digest",
        "locked_spec_digest",
        "policy_digest",
        "semantic_fingerprint",
        "toolchain_digest",
        "validator_digest",
        "validator_implementation_digest",
    ):
        require_digest(context[field], f"context.{field}")
    if context["semantic_fingerprint"] != artifact["provenance"].get(
        "semantic_fingerprint"
    ):
        raise ValidationFailure("context semantic fingerprint differs")
    if context["semantic_fingerprint"] != expected_fingerprint:
        raise ValidationFailure("context differs from frozen semantic inputs")
    theorem_name, theorem_type = THEOREM_BY_ROLE[role]
    lean_provenance = artifact["provenance"].get("lean_validation")
    expected_provenance = {
        "build_output_digest": context["build_output_digest"],
        "command_digest": context["command_digest"],
        "locked_spec_digest": context["locked_spec_digest"],
        "schema_version": SCHEMA_VERSION,
        "theorem_name": theorem_name,
        "theorem_type": theorem_type,
    }
    if lean_provenance != expected_provenance:
        raise ValidationFailure(
            "artifact Lean provenance differs from the independently inferred role"
        )
    if digest(spec_bytes) != context["locked_spec_digest"]:
        raise ValidationFailure("locked Lean source differs from context")
    if digest(audit_output) != context["build_output_digest"]:
        raise ValidationFailure("Lean audit output differs from context")
    try:
        spec_text = spec_bytes.decode("utf-8", errors="strict")
        audit_text = audit_output.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise ValidationFailure("Lean evidence is not UTF-8") from exc
    if role == "lower_statement":
        expected_line = f"{theorem_name} :\n  {theorem_type}\n"
    elif role in {"upper_statement", "assembly"}:
        expected_line = f"{theorem_name}\n  {theorem_type}\n"
    else:
        expected_line = f"{theorem_name} : {theorem_type}\n"
    expected_axiom = f"'{theorem_name}' does not depend on any axioms\n"
    if expected_line not in audit_text or expected_axiom not in audit_text:
        raise ValidationFailure("Lean audit omits the exact theorem/no-axiom report")
    markers = {
        "root_statement": "theorem target : IsLeastRamsey33Order 6 :=",
        "lower_statement": "theorem assignment220_noMonochromaticTriangle :",
        "upper_statement": (
            "theorem everyK6ColoringHasMonochromaticTriangle_structural"
        ),
        "assembly": "theorem operationalBoundary_to_leastOrder",
    }
    if markers[role] not in spec_text:
        raise ValidationFailure("locked Lean source omits the role proof anchor")
    forbidden = re.compile(r"\b(?:sorry|admit|axiom|unsafe|native_decide)\b")
    if forbidden.search(spec_text):
        raise ValidationFailure("locked Lean source contains a proof escape")
    return {
        "accepted": True,
        "artifact_digest": artifact_digest,
        "artifact_envelope_digest": digest(artifact_bytes),
        "axiom_result": [],
        "build_output_digest": context["build_output_digest"],
        "command_digest": context["command_digest"],
        "exit_code": 0,
        "exit_status": "succeeded",
        "locked_spec_digest": context["locked_spec_digest"],
        "payload_digest": artifact["payload_digest"],
        "policy_digest": context["policy_digest"],
        "schema_version": SCHEMA_VERSION,
        "theorem_name": theorem_name,
        "theorem_type": theorem_type,
        "toolchain_digest": context["toolchain_digest"],
        "validator_digest": context["validator_digest"],
        "validator_implementation_digest": context[
            "validator_implementation_digest"
        ],
    }


def main(arguments: list[str] | None = None) -> int:
    args = sys.argv[1:] if arguments is None else arguments
    try:
        if len(args) == 12 and args[0] == "semantic":
            result = semantic_result(
                Path(args[1]).read_bytes(),
                Path(args[2]).read_bytes(),
                Path(args[3]).read_bytes(),
                Path(args[4]).read_bytes(),
                Path(args[5]).read_bytes(),
                Path(args[6]).read_bytes(),
                Path(args[7]),
                Path(args[8]).read_bytes(),
                Path(args[9]).read_bytes(),
                Path(args[10]).read_bytes(),
                Path(args[11]).read_bytes(),
            )
        elif len(args) == 10 and args[0] == "evidence":
            result = evidence_result(
                Path(args[1]).read_bytes(),
                Path(args[2]).read_bytes(),
                Path(args[3]),
                Path(args[4]).read_bytes(),
                Path(args[5]).read_bytes(),
                Path(args[6]).read_bytes(),
                Path(args[7]).read_bytes(),
                Path(args[8]).read_bytes(),
                Path(args[9]).read_bytes(),
            )
        elif len(args) == 10 and args[0] == "coverage":
            result = coverage_result(
                Path(args[1]).read_bytes(),
                Path(args[2]).read_bytes(),
                Path(args[3]),
                Path(args[4]).read_bytes(),
                Path(args[5]).read_bytes(),
                Path(args[6]).read_bytes(),
                Path(args[7]).read_bytes(),
                Path(args[8]).read_bytes(),
                Path(args[9]).read_bytes(),
            )
        elif len(args) == 14 and args[0] == "lean":
            result = lean_result(
                Path(args[1]).read_bytes(),
                Path(args[2]).read_bytes(),
                Path(args[3]).read_bytes(),
                Path(args[4]).read_bytes(),
                Path(args[5]).read_bytes(),
                Path(args[6]).read_bytes(),
                Path(args[7]).read_bytes(),
                Path(args[8]).read_bytes(),
                Path(args[9]).read_bytes(),
                Path(args[10]).read_bytes(),
                Path(args[11]).read_bytes(),
                Path(args[12]).read_bytes(),
                Path(args[13]).read_bytes(),
            )
        else:
            raise ValidationFailure("unsupported validator invocation")
    except (
        OSError,
        TypeError,
        ValidationFailure,
        ValueError,
        RecursionError,
    ) as exc:
        sys.stderr.buffer.write(
            canonical(
                {
                    "accepted": False,
                    "error": str(exc),
                    "schema_version": SCHEMA_VERSION,
                }
            )
            + b"\n"
        )
        return 2
    sys.stdout.buffer.write(canonical(result) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
