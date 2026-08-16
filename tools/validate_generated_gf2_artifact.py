#!/usr/bin/env python3
"""Standalone Artifact-binding wrapper for generated GF(2) certificates.

The locked arithmetic checker remains an independent fixed input.  This
wrapper adds the ProofGraph envelope triangle: the candidate payload is bound
to its Artifact, its sole parent is the exact statement Artifact, and both
Artifacts describe the exact staged GF(2) instance and logical scope.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from types import ModuleType
from typing import Any


MAX_BYTES = 256 * 1024
DIGEST = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
STATEMENT_KIND = "core/FormalStatement@1"
DOMAIN = "proofgraph.gf2@1"
SOLUTION_KIND = "proofgraph.gf2/GF2SolutionCertificate@1"
INCONSISTENCY_KIND = "proofgraph.gf2/GF2InconsistencyCertificate@1"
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
    "schema_version",
    "domain_pack_and_version",
    "normalized_scope_digest",
    "scope_payload",
}


class ValidationError(ValueError):
    """The staged validation inputs do not form one exact route."""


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


def _object(payload: bytes, *, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_BYTES:
        raise ValidationError(f"{label} violates its byte boundary")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if type(key) is not str or key in result:
                raise ValidationError(f"{label} has duplicate or invalid keys")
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


def _read(path: str, *, label: str) -> bytes:
    selected = Path(path)
    try:
        if selected.is_symlink() or not selected.is_file():
            raise ValidationError(f"{label} is not a regular non-symlink file")
        size = selected.stat().st_size
        if not 0 < size <= MAX_BYTES:
            raise ValidationError(f"{label} violates its byte boundary")
        payload = selected.read_bytes()
    except ValidationError:
        raise
    except OSError as exc:
        raise ValidationError(f"{label} cannot be read") from exc
    if len(payload) != size:
        raise ValidationError(f"{label} changed while being read")
    return payload


def _record_digest(value: dict[str, Any], identity: str) -> str:
    if identity not in value:
        raise ValidationError(f"record omits {identity}")
    body = dict(value)
    del body[identity]
    return _digest(_wire(body))


def _artifact(payload: bytes, *, label: str) -> dict[str, Any]:
    value = _object(payload, label=label)
    if set(value) != ARTIFACT_FIELDS or value.get("schema_version") != 1:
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


def _load_checker(path: str) -> ModuleType:
    selected = Path(path)
    if selected.is_symlink() or not selected.is_file():
        raise ValidationError("checker is not a regular non-symlink file")
    spec = importlib.util.spec_from_file_location("locked_gf2_checker", selected)
    if spec is None or spec.loader is None:
        raise ValidationError("checker cannot be imported")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if not callable(getattr(module, "check", None)):
        raise ValidationError("checker omits check(instance, candidate)")
    return module


def _check_instance_with_checker(checker: ModuleType, payload: bytes) -> None:
    """Use each byte-identical checker's independent strict instance parser."""

    primary = getattr(checker, "_instance", None)
    independent = getattr(checker, "_system", None)
    if callable(primary) and not callable(independent):
        parsed = primary(payload)
        if type(parsed) is not tuple or len(parsed) != 4:
            raise ValidationError("primary checker returned a malformed system")
        return
    if callable(independent) and not callable(primary):
        parsed = independent(payload)
        if type(parsed) is not tuple or len(parsed) != 4:
            raise ValidationError("independent checker returned a malformed system")
        return
    raise ValidationError("checker omits one unique strict instance parser")


def check_binding(
    checker_path: str,
    instance_payload: bytes,
    statement_envelope: bytes,
    candidate_envelope: bytes,
    candidate_payload: bytes,
    expected_kind: str,
) -> tuple[bool, str]:
    try:
        if expected_kind not in {SOLUTION_KIND, INCONSISTENCY_KIND}:
            raise ValidationError("expected candidate kind is unsupported")
        instance = _object(instance_payload, label="instance")
        statement = _artifact(statement_envelope, label="statement Artifact")
        candidate = _artifact(candidate_envelope, label="candidate Artifact")
        instance_digest = _digest(instance_payload)
        expected_scope = {
            "schema_version": 1,
            "domain_pack_and_version": DOMAIN,
            "normalized_scope_digest": instance_digest,
            "scope_payload": instance,
        }
        if (
            statement["kind"] != STATEMENT_KIND
            or statement["domain_pack_and_version"] != DOMAIN
            or statement["payload_digest"] != instance_digest
            or statement["logical_scope"] != expected_scope
            or statement["parent_artifact_digests"] != []
        ):
            raise ValidationError("statement Artifact differs from the exact instance")
        checker = _load_checker(checker_path)
        if candidate["kind"] == STATEMENT_KIND:
            if candidate_envelope != statement_envelope or candidate_payload != instance_payload:
                raise ValidationError("statement validation inputs are not byte-identical")
            _check_instance_with_checker(checker, instance_payload)
            return True, "valid exact GF(2) statement Artifact"
        if (
            candidate["kind"] != expected_kind
            or candidate["domain_pack_and_version"] != DOMAIN
            or candidate["problem_version"] != statement["problem_version"]
            or candidate["logical_scope"] != expected_scope
            or candidate["payload_digest"] != _digest(candidate_payload)
            or candidate["parent_artifact_digests"]
            != [statement["artifact_digest"]]
        ):
            raise ValidationError("candidate Artifact differs from the exact route")
        certificate = _object(candidate_payload, label="candidate payload")
        if certificate.get("instance_payload_digest") != instance_digest:
            raise ValidationError("candidate payload is rebound to another instance")
        if expected_kind == SOLUTION_KIND and set(certificate) != {
            "instance_payload_digest",
            "schema_version",
            "solution_bits",
        }:
            raise ValidationError("solution Artifact contains another certificate kind")
        if expected_kind == INCONSISTENCY_KIND and set(certificate) != {
            "instance_payload_digest",
            "row_combination_bits",
            "schema_version",
        }:
            raise ValidationError(
                "inconsistency Artifact contains another certificate kind"
            )
        accepted, reason = checker.check(instance_payload, candidate_payload)
        if type(accepted) is not bool or type(reason) is not str:
            raise ValidationError("checker returned a malformed result")
        return accepted, reason
    except ValidationError as exc:
        return False, str(exc)


def main(arguments: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if arguments is None else arguments
    if len(arguments) != 6:
        sys.stderr.write(
            "usage: validate_generated_gf2_artifact.py CHECKER INSTANCE "
            "STATEMENT_ARTIFACT CANDIDATE_ARTIFACT CANDIDATE EXPECTED_KIND\n"
        )
        return 2
    try:
        accepted, reason = check_binding(
            arguments[0],
            _read(arguments[1], label="instance"),
            _read(arguments[2], label="statement Artifact"),
            _read(arguments[3], label="candidate Artifact"),
            _read(arguments[4], label="candidate payload"),
            arguments[5],
        )
    except ValidationError as exc:
        accepted, reason = False, str(exc)
    sys.stdout.buffer.write(
        _wire({"accepted": accepted, "reason": reason, "schema_version": 1})
        + b"\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
