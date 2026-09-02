#!/usr/bin/env python3
"""Standalone V2-envelope validator for generated GF(2) Artifacts.

This is a successor adapter, not a rewrite of the historical calibration
validator.  It emits the exact nonce/subject/stage-bound result consumed by
the production V2 decoder.  Structurally malformed inputs fail at the process
boundary; a well-formed but mathematically invalid certificate returns the
canonical semantic value ``accepted=false``.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
from types import ModuleType
from typing import Any


MAX_BYTES = 256 * 1024
DIGEST = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
NONCE = re.compile(r"\A[0-9a-f]{64}\Z")
STATEMENT_KIND = "core/FormalStatement@1"
DOMAIN = "proofgraph.gf2@1"
SOLUTION_KIND = "proofgraph.gf2/GF2SolutionCertificate@1"
INCONSISTENCY_KIND = "proofgraph.gf2/GF2InconsistencyCertificate@1"
STAGE = "artifact_binding"
RESULT_RECORD = "proofgraph.validator-result/3"
EXECUTION_GENERATION = "proofgraph.verification-execution/3"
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
    """The staged inputs do not form one exact, structurally valid route."""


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
    spec = importlib.util.spec_from_file_location("locked_gf2_checker_v2", selected)
    if spec is None or spec.loader is None:
        raise ValidationError("checker cannot be imported")
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        raise ValidationError("checker cannot be loaded") from exc
    if not callable(getattr(module, "check", None)):
        raise ValidationError("checker omits check(instance, candidate)")
    return module


def _check_instance_with_checker(checker: ModuleType, payload: bytes) -> None:
    primary = getattr(checker, "_instance", None)
    independent = getattr(checker, "_system", None)
    try:
        if callable(primary) and not callable(independent):
            parsed = primary(payload)
        elif callable(independent) and not callable(primary):
            parsed = independent(payload)
        else:
            raise ValidationError("checker omits one unique strict instance parser")
    except ValidationError:
        raise
    except Exception as exc:
        raise ValidationError("checker rejected the staged instance") from exc
    if type(parsed) is not tuple or len(parsed) != 4:
        raise ValidationError("checker returned a malformed system")


def check_binding(
    checker_path: str,
    instance_payload: bytes,
    statement_envelope: bytes,
    candidate_envelope: bytes,
    candidate_payload: bytes,
    expected_kind: str,
) -> tuple[str, bool]:
    if expected_kind not in {STATEMENT_KIND, SOLUTION_KIND, INCONSISTENCY_KIND}:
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
    if expected_kind == STATEMENT_KIND:
        if candidate["kind"] != STATEMENT_KIND:
            raise ValidationError("statement validator received another Artifact kind")
        candidate_instance = _object(candidate_payload, label="candidate statement")
        candidate_payload_digest = _digest(candidate_payload)
        candidate_scope = {
            "schema_version": 1,
            "domain_pack_and_version": DOMAIN,
            "normalized_scope_digest": candidate_payload_digest,
            "scope_payload": candidate_instance,
        }
        if (
            candidate["domain_pack_and_version"] != DOMAIN
            or candidate["problem_version"] != statement["problem_version"]
            or candidate["payload_digest"] != candidate_payload_digest
            or candidate["logical_scope"] != candidate_scope
            or candidate["parent_artifact_digests"] != []
        ):
            raise ValidationError("candidate statement Artifact is structurally rebound")
        _check_instance_with_checker(checker, candidate_payload)
        return (
            candidate["artifact_digest"],
            candidate_envelope == statement_envelope
            and candidate_payload == instance_payload,
        )
    if candidate["kind"] == STATEMENT_KIND:
        raise ValidationError("certificate validator received a statement Artifact")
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
        raise ValidationError("inconsistency Artifact contains another certificate kind")
    try:
        accepted, _reason = checker.check(instance_payload, candidate_payload)
    except Exception as exc:
        raise ValidationError("certificate checker failed closed") from exc
    if type(accepted) is not bool or type(_reason) is not str:
        raise ValidationError("checker returned a malformed result")
    return candidate["artifact_digest"], accepted


def _run_nonce() -> str:
    nonce = os.environ.get("PROOFGRAPH_RUN_NONCE")
    if type(nonce) is not str or NONCE.fullmatch(nonce) is None or nonce == "0" * 64:
        raise ValidationError("PROOFGRAPH_RUN_NONCE is absent or invalid")
    return nonce


def main(arguments: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if arguments is None else arguments
    try:
        if len(arguments) != 6:
            raise ValidationError("expected six exact validator arguments")
        nonce = _run_nonce()
        subject_digest, accepted = check_binding(
            arguments[0],
            _read(arguments[1], label="instance"),
            _read(arguments[2], label="statement Artifact"),
            _read(arguments[3], label="candidate Artifact"),
            _read(arguments[4], label="candidate payload"),
            arguments[5],
        )
        result = {
            "schema_version": 1,
            "record_type": RESULT_RECORD,
            "generation": EXECUTION_GENERATION,
            "subject_digest": subject_digest,
            "stage": STAGE,
            "run_nonce": nonce,
            "accepted": accepted,
        }
        sys.stdout.buffer.write(_wire(result) + b"\n")
        return 0
    except ValidationError as exc:
        diagnostic = _wire(
            {
                "error": str(exc)[:512],
                "record_type": "proofgraph.validator-process-rejection/1",
                "schema_version": 1,
            }
        )
        sys.stderr.buffer.write(diagnostic + b"\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
