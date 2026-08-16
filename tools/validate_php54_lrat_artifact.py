#!/usr/bin/env python3
"""Exact Artifact binding plus semantic PHP(5,4) LRAT validation.

The two accepted routes deliberately differ after the shared envelope binder:
the primary route uses the primary CaDiCaL normalizer and LRAT replay, while
the independent route uses separately implemented normalization and replay.
Normalization alone never returns acceptance.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any


MAX_JSON_BYTES = 512 * 1024
MAX_FORMULA_BYTES = 16 * 1024
MAX_PROOF_BYTES = 16 * 1024 * 1024
DIGEST = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
STATEMENT_KIND = "core/FormalStatement@1"
CANDIDATE_KIND = "proofgraph.sat.php54/RawLRATRefutation@1"
DOMAIN = "proofgraph.sat.php54@1"
PROBLEM_VERSION = "1.0.0"
PACKAGE_ID = "proofgraph.sat.php54.repository-withheld"
FORMULA_DIGEST = (
    "sha256:6dcaae62ca4bca5ec55200900c00656f826fd8bcb265f9d9feb417a5b93c319a"
)
FORMULA_BYTES = 437
RAW_MEDIA_TYPE = "text/x-lrat;charset=us-ascii"
PRIMARY_CAPABILITY = "proofgraph.sat.php54.lrat.primary"
INDEPENDENT_CAPABILITY = "proofgraph.sat.php54.lrat.independent"
SCOPE_PAYLOAD = {
    "clause_count": 45,
    "formula_payload_digest": FORMULA_DIGEST,
    "hole_count": 4,
    "pigeon_count": 5,
    "schema_version": 1,
    "scope_type": "exact-php-5-pigeons-4-holes-cnf-v1",
    "variable_count": 20,
}
ARTIFACT_FIELDS = {
    "artifact_digest",
    "declared_trust_requirements",
    "domain_pack_and_version",
    "kind",
    "logical_scope",
    "media_type",
    "parent_artifact_digests",
    "payload_digest",
    "problem_version",
    "producer_attempt",
    "provenance",
    "schema_version",
}
SCOPE_FIELDS = {
    "domain_pack_and_version",
    "normalized_scope_digest",
    "schema_version",
    "scope_payload",
}


class ValidationError(ValueError):
    """The staged inputs fail binding or semantic replay."""


def _wire(value: object) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8", errors="strict")


def _digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _read(path: str, *, label: str, maximum: int) -> bytes:
    selected = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(selected, flags)
    except OSError as exc:
        raise ValidationError(f"{label} cannot be safely opened") from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= maximum:
            raise ValidationError(f"{label} violates its regular-file boundary")
        chunks: list[bytes] = []
        total = 0
        while total <= maximum:
            chunk = os.read(descriptor, min(64 * 1024, maximum + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        after = os.fstat(descriptor)
        if (
            total != before.st_size
            or total > maximum
            or before.st_dev != after.st_dev
            or before.st_ino != after.st_ino
            or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
        ):
            raise ValidationError(f"{label} changed during its bounded read")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _object(payload: bytes, *, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_JSON_BYTES:
        raise ValidationError(f"{label} violates its JSON byte boundary")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if type(key) is not str or key in result:
                raise ValidationError(f"{label} repeats or malforms a key")
            result[key] = value
        return result

    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_constant=lambda token: (_ for _ in ()).throw(
                ValidationError(f"{label} contains {token}")
            ),
            parse_float=lambda token: (_ for _ in ()).throw(
                ValidationError(f"{label} contains float {token}")
            ),
        )
    except ValidationError:
        raise
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ValidationError(f"{label} is not strict JSON") from exc
    if type(value) is not dict or _wire(value) != payload:
        raise ValidationError(f"{label} is not one canonical JSON object")
    return value


def _record_digest(value: dict[str, Any], identity: str) -> str:
    if identity not in value:
        raise ValidationError(f"record omits {identity}")
    body = dict(value)
    del body[identity]
    return _digest(_wire(body))


def _artifact(payload: bytes, *, label: str) -> dict[str, Any]:
    value = _object(payload, label=label)
    if (
        set(value) != ARTIFACT_FIELDS
        or type(value.get("schema_version")) is not int
        or value.get("schema_version") != 1
    ):
        raise ValidationError(f"{label} has an inexact Artifact schema")
    if (
        type(value["artifact_digest"]) is not str
        or DIGEST.fullmatch(value["artifact_digest"]) is None
        or value["artifact_digest"] != _record_digest(value, "artifact_digest")
        or type(value["payload_digest"]) is not str
        or DIGEST.fullmatch(value["payload_digest"]) is None
        or type(value["parent_artifact_digests"]) is not list
        or type(value["logical_scope"]) is not dict
        or set(value["logical_scope"]) != SCOPE_FIELDS
    ):
        raise ValidationError(f"{label} identity or scope is invalid")
    return value


def _expected_scope() -> dict[str, Any]:
    return {
        "domain_pack_and_version": DOMAIN,
        "normalized_scope_digest": _digest(_wire(SCOPE_PAYLOAD)),
        "schema_version": 1,
        "scope_payload": SCOPE_PAYLOAD,
    }


def _require_digest(value: object, *, label: str) -> str:
    if type(value) is not str or DIGEST.fullmatch(value) is None:
        raise ValidationError(f"{label} is not a canonical digest")
    return value


def _check_statement_authority(statement: dict[str, Any]) -> None:
    trust = statement["declared_trust_requirements"]
    provenance = statement["provenance"]
    if (
        statement["problem_version"] != PROBLEM_VERSION
        or statement["producer_attempt"] != "semantic-lock"
        or type(trust) is not dict
        or set(trust) != {"acceptance_policy_digest", "semantic_fingerprint"}
        or type(provenance) is not dict
        or set(provenance)
        != {"package_id", "semantic_fingerprint", "semantic_role"}
        or provenance.get("package_id") != PACKAGE_ID
        or provenance.get("semantic_role") != "root_statement"
    ):
        raise ValidationError("statement Artifact authority envelope differs")
    policy = _require_digest(
        trust["acceptance_policy_digest"], label="statement acceptance policy"
    )
    del policy
    fingerprint = _require_digest(
        trust["semantic_fingerprint"], label="statement semantic fingerprint"
    )
    if provenance["semantic_fingerprint"] != fingerprint:
        raise ValidationError("statement semantic fingerprint is rebound")


def _check_candidate_authority(candidate: dict[str, Any]) -> None:
    required = sorted((PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY))
    trust = candidate["declared_trust_requirements"]
    provenance = candidate["provenance"]
    expected_provenance = {
        "campaign_plan_digest",
        "command_spec_digest",
        "node_spec_digest",
        "output_role",
        "producer_attempt",
        "quarantined_payload_digest",
        "selected_action_digest",
    }
    if (
        candidate["problem_version"] != PROBLEM_VERSION
        or type(candidate["producer_attempt"]) is not str
        or not candidate["producer_attempt"]
        or type(trust) is not dict
        or trust != {"required_validation_capabilities": required}
        or type(provenance) is not dict
        or set(provenance) != expected_provenance
        or provenance.get("producer_attempt") != candidate["producer_attempt"]
        or provenance.get("quarantined_payload_digest")
        != candidate["payload_digest"]
        or provenance.get("output_role") != "candidate"
    ):
        raise ValidationError("candidate Artifact authority envelope differs")
    for field in (
        "campaign_plan_digest",
        "command_spec_digest",
        "node_spec_digest",
        "quarantined_payload_digest",
        "selected_action_digest",
    ):
        _require_digest(provenance[field], label=f"candidate provenance {field}")


def _literal(token: bytes, *, label: str) -> int:
    negative = token.startswith(b"-")
    digits = token[1:] if negative else token
    if (
        not digits
        or any(value < 48 or value > 57 for value in digits)
        or (len(digits) > 1 and digits[0] == 48)
    ):
        raise ValidationError(f"{label} is not a canonical literal")
    value = int(digits)
    if not 1 <= value <= 20:
        raise ValidationError(f"{label} is outside 1..20")
    return -value if negative else value


def _independent_statement_check(formula: bytes) -> None:
    if len(formula) != FORMULA_BYTES or _digest(formula) != FORMULA_DIGEST:
        raise ValidationError("formula bytes differ from the public statement")
    lines = formula[:-1].split(b"\n") if formula.endswith(b"\n") else []
    if len(lines) != 46 or lines[0] != b"p cnf 20 45":
        raise ValidationError("independent formula header or line count differs")
    observed: list[tuple[int, ...]] = []
    for ordinal, line in enumerate(lines[1:], start=1):
        if not line.endswith(b" 0") or b"  " in line or b"\t" in line:
            raise ValidationError(f"independent clause {ordinal} is non-canonical")
        tokens = line[:-2].split(b" ")
        if not tokens or any(not token for token in tokens):
            raise ValidationError(f"independent clause {ordinal} is malformed")
        clause = tuple(
            _literal(token, label=f"independent clause {ordinal}")
            for token in tokens
        )
        if len(set(clause)) != len(clause) or any(-item in clause for item in clause):
            raise ValidationError(f"independent clause {ordinal} is degenerate")
        observed.append(clause)
    expected: list[tuple[int, ...]] = []
    for hole in range(4):
        for first in range(5):
            for second in range(first + 1, 5):
                expected.append((-(4 * first + hole + 1), -(4 * second + hole + 1)))
    for pigeon in range(5):
        expected.append(tuple(4 * pigeon + hole + 1 for hole in range(3, -1, -1)))
    if observed != expected:
        raise ValidationError("independent formula clauses differ from PHP(5,4)")


def _primary_statement_check(formula: bytes) -> None:
    try:
        from proofgraph_sat.dimacs import parse_dimacs_cnf

        parsed = parse_dimacs_cnf(formula)
    except Exception as exc:
        raise ValidationError("primary canonical DIMACS parse failed") from exc
    if (
        parsed.payload_digest != FORMULA_DIGEST
        or parsed.variable_count != 20
        or parsed.clause_count != 45
    ):
        raise ValidationError("primary formula facts differ from PHP(5,4)")


def _primary_semantic_check(formula: bytes, raw_proof: bytes) -> str:
    try:
        from proofgraph_sat.cadical import normalize_cadical_lrat
        from proofgraph_sat.lrat import replay_lrat

        normalized, normalization = normalize_cadical_lrat(formula, raw_proof)
        replay = replay_lrat(formula, normalized)
    except Exception as exc:
        raise ValidationError("primary normalization plus semantic replay failed") from exc
    if (
        normalization.formula_payload_digest != FORMULA_DIGEST
        or normalization.raw_proof_payload_digest != _digest(raw_proof)
        or normalization.normalized_proof_payload_digest != _digest(normalized)
        or replay.formula_payload_digest != FORMULA_DIGEST
        or replay.proof_payload_digest != normalization.normalized_proof_payload_digest
        or replay.final_empty_clause_id != normalization.final_empty_clause_id
        or replay.proof_step_count != normalization.proof_step_count
    ):
        raise ValidationError("primary semantic facts are internally inconsistent")
    return "primary native normalization and LRAT semantic replay accepted"


def _independent_semantic_check(formula: bytes, raw_proof: bytes) -> str:
    try:
        from proofgraph_sat.cadical_independent import (
            independent_normalize_cadical_lrat,
        )
        from proofgraph_sat.lrat_independent import independent_replay_lrat

        normalized, normalization = independent_normalize_cadical_lrat(
            formula, raw_proof
        )
        replay = independent_replay_lrat(formula, normalized)
    except Exception as exc:
        raise ValidationError(
            "independent normalization plus semantic replay failed"
        ) from exc
    if (
        normalization.formula_payload_digest != FORMULA_DIGEST
        or normalization.raw_proof_payload_digest != _digest(raw_proof)
        or normalization.normalized_proof_payload_digest != _digest(normalized)
        or replay.formula_payload_digest != FORMULA_DIGEST
        or replay.proof_payload_digest != normalization.normalized_proof_payload_digest
        or replay.final_empty_clause_id != normalization.final_empty_clause_id
        or replay.proof_step_count != normalization.proof_step_count
    ):
        raise ValidationError("independent semantic facts are internally inconsistent")
    return "independent native normalization and LRAT semantic replay accepted"


def check_binding(
    route: str,
    module_root: str,
    formula: bytes,
    statement_envelope: bytes,
    artifact_envelope: bytes,
    artifact_payload: bytes,
) -> tuple[bool, str]:
    try:
        if route not in {"primary", "independent"}:
            raise ValidationError("semantic route is unsupported")
        selected_root = Path(module_root)
        if selected_root.is_symlink() or not selected_root.is_dir():
            raise ValidationError("semantic module root is unsafe")
        sys.path.insert(0, selected_root.resolve(strict=True).as_posix())
        if len(formula) != FORMULA_BYTES or _digest(formula) != FORMULA_DIGEST:
            raise ValidationError("formula bytes differ from the exact package input")
        statement = _artifact(statement_envelope, label="statement Artifact")
        candidate = _artifact(artifact_envelope, label="candidate Artifact")
        expected_scope = _expected_scope()
        if (
            statement["kind"] != STATEMENT_KIND
            or statement["domain_pack_and_version"] != DOMAIN
            or statement["payload_digest"] != FORMULA_DIGEST
            or _wire(statement["logical_scope"]) != _wire(expected_scope)
            or statement["parent_artifact_digests"] != []
            or statement["media_type"] != "text/x-dimacs"
        ):
            raise ValidationError("statement Artifact differs from the exact formula")
        _check_statement_authority(statement)
        statement_check = (
            _primary_statement_check
            if route == "primary"
            else _independent_statement_check
        )
        statement_check(formula)
        if candidate["kind"] == STATEMENT_KIND:
            if artifact_envelope != statement_envelope or artifact_payload != formula:
                raise ValidationError("statement validation inputs are not byte-identical")
            return True, f"{route} exact PHP(5,4) statement validation accepted"
        if (
            candidate["kind"] != CANDIDATE_KIND
            or candidate["domain_pack_and_version"] != DOMAIN
            or candidate["problem_version"] != statement["problem_version"]
            or _wire(candidate["logical_scope"]) != _wire(expected_scope)
            or candidate["payload_digest"] != _digest(artifact_payload)
            or candidate["parent_artifact_digests"] != [statement["artifact_digest"]]
            or candidate["media_type"] != RAW_MEDIA_TYPE
        ):
            raise ValidationError("raw LRAT Artifact differs from the exact route")
        _check_candidate_authority(candidate)
        if route == "primary":
            return True, _primary_semantic_check(formula, artifact_payload)
        return True, _independent_semantic_check(formula, artifact_payload)
    except ValidationError as exc:
        return False, str(exc)


def main(arguments: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if arguments is None else arguments
    if len(arguments) != 6:
        sys.stderr.write(
            "usage: validate_php54_lrat_artifact.py ROUTE MODULE_ROOT FORMULA "
            "STATEMENT_ARTIFACT ARTIFACT_ENVELOPE ARTIFACT_PAYLOAD\n"
        )
        return 2
    try:
        accepted, reason = check_binding(
            arguments[0],
            arguments[1],
            _read(arguments[2], label="formula", maximum=MAX_FORMULA_BYTES),
            _read(arguments[3], label="statement Artifact", maximum=MAX_JSON_BYTES),
            _read(arguments[4], label="candidate Artifact", maximum=MAX_JSON_BYTES),
            _read(arguments[5], label="candidate payload", maximum=MAX_PROOF_BYTES),
        )
    except ValidationError as exc:
        accepted, reason = False, str(exc)
    sys.stdout.buffer.write(
        _wire({"accepted": accepted, "reason": reason, "schema_version": 1}) + b"\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
