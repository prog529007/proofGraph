#!/usr/bin/env python3
"""Bind one exact synthetic Artifact to exact checked Lean evidence.

This validator is deliberately standalone and stdlib-only.  On success it
prints one canonical JSON object followed by exactly one newline.  The object
is suitable for embedding (without that transport newline) in a
``ValidationRecord.result``.  A failure prints only a canonical diagnostic to
stderr and exits nonzero.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any


SCHEMA_VERSION = 1
SHA256_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")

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
CONTEXT_KEYS = {
    "schema_version",
    "artifact_role",
    "expected_artifact_kind",
    "expected_payload_digest",
    "expected_payload_value",
    "semantic_fingerprint",
    "validator_digest",
    "validator_implementation_digest",
    "toolchain_digest",
    "policy_digest",
    "locked_spec_digest",
    "theorem_name",
    "theorem_type",
    "build_output_digest",
    "command_digest",
}
LEAN_PROVENANCE_KEYS = {
    "schema_version",
    "locked_spec_digest",
    "theorem_name",
    "theorem_type",
    "build_output_digest",
    "command_digest",
}
OUTPUT_KEYS = {
    "schema_version",
    "accepted",
    "artifact_digest",
    "artifact_envelope_digest",
    "payload_digest",
    "validator_digest",
    "validator_implementation_digest",
    "toolchain_digest",
    "policy_digest",
    "locked_spec_digest",
    "theorem_name",
    "theorem_type",
    "build_output_digest",
    "axiom_result",
    "command_digest",
    "exit_status",
    "exit_code",
}
COMMAND_SPEC = {
    "argv": [
        "python3",
        "lean_artifact_validator.py",
        "artifact.json",
        "payload.bin",
        "Spec.lean",
        "build-output.bin",
        "context.json",
    ],
    "memory_bytes": 268_435_456,
    "network_policy": "disabled",
    "process_limit": 1,
    "schema_version": SCHEMA_VERSION,
    "timeout_seconds": 10,
}


class ValidationFailure(ValueError):
    pass


def canonical(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ValidationFailure(f"value is not canonicalizable JSON: {exc}") from exc


def digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def reject_constant(value: str) -> Any:
    raise ValidationFailure(f"non-finite JSON constant {value!r}")


def reject_duplicates(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ValidationFailure(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def strict_object(payload: bytes, label: str, expected_keys: set[str]) -> dict[str, Any]:
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (UnicodeError, ValueError, json.JSONDecodeError) as exc:
        raise ValidationFailure(f"{label} is not strict JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ValidationFailure(f"{label} must be a JSON object")
    if set(value) != expected_keys:
        raise ValidationFailure(f"{label} has an inexact schema")
    if canonical(value) != payload:
        raise ValidationFailure(f"{label} is not exact canonical JSON")
    return value


def require_digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None:
        raise ValidationFailure(f"{label} is not a canonical SHA-256 digest")
    return value


def require_text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValidationFailure(f"{label} must be nonempty trimmed text")
    return value


def validate(
    artifact_bytes: bytes,
    payload: bytes,
    spec_bytes: bytes,
    build_output: bytes,
    context_bytes: bytes,
) -> dict[str, Any]:
    artifact = strict_object(artifact_bytes, "artifact envelope", ARTIFACT_KEYS)
    context = strict_object(context_bytes, "validator context", CONTEXT_KEYS)
    if type(artifact["schema_version"]) is not int or artifact["schema_version"] != 1:
        raise ValidationFailure("artifact schema version is unsupported")
    if type(context["schema_version"]) is not int or context["schema_version"] != 1:
        raise ValidationFailure("context schema version is unsupported")

    declared_artifact_digest = require_digest(
        artifact["artifact_digest"], "artifact.artifact_digest"
    )
    identity_input = dict(artifact)
    del identity_input["artifact_digest"]
    if digest(canonical(identity_input)) != declared_artifact_digest:
        raise ValidationFailure("artifact identity does not match its canonical envelope")
    payload_digest = require_digest(artifact["payload_digest"], "artifact.payload_digest")
    if digest(payload) != payload_digest:
        raise ValidationFailure("payload bytes do not match the artifact")
    if (
        require_digest(context["expected_payload_digest"], "context.expected_payload_digest")
        != payload_digest
    ):
        raise ValidationFailure("payload differs from the frozen expected payload")
    if artifact["kind"] != context["expected_artifact_kind"]:
        raise ValidationFailure("artifact kind differs from the pinned context")

    for field in (
        "semantic_fingerprint",
        "validator_digest",
        "validator_implementation_digest",
        "toolchain_digest",
        "policy_digest",
        "locked_spec_digest",
        "build_output_digest",
        "command_digest",
    ):
        require_digest(context[field], f"context.{field}")
    theorem_name = require_text(context["theorem_name"], "context.theorem_name")
    theorem_type = require_text(context["theorem_type"], "context.theorem_type")

    provenance = artifact["provenance"]
    if not isinstance(provenance, dict):
        raise ValidationFailure("artifact provenance must be an object")
    if provenance.get("semantic_fingerprint") != context["semantic_fingerprint"]:
        raise ValidationFailure("artifact semantic fingerprint differs from context")
    lean_provenance = provenance.get("lean_validation")
    if not isinstance(lean_provenance, dict) or set(lean_provenance) != LEAN_PROVENANCE_KEYS:
        raise ValidationFailure("artifact lacks exact Lean validation provenance")
    expected_provenance = {
        "schema_version": SCHEMA_VERSION,
        "locked_spec_digest": context["locked_spec_digest"],
        "theorem_name": theorem_name,
        "theorem_type": theorem_type,
        "build_output_digest": context["build_output_digest"],
        "command_digest": context["command_digest"],
    }
    if lean_provenance != expected_provenance:
        raise ValidationFailure("artifact Lean provenance differs from context")

    if digest(spec_bytes) != context["locked_spec_digest"]:
        raise ValidationFailure("locked Spec bytes differ from context")
    if digest(build_output) != context["build_output_digest"]:
        raise ValidationFailure("Lean build output bytes differ from context")
    try:
        spec_text = spec_bytes.decode("utf-8", errors="strict")
        build_text = build_output.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise ValidationFailure("Lean evidence is not UTF-8") from exc

    expected_command_digest = digest(canonical(COMMAND_SPEC))
    if context["command_digest"] != expected_command_digest:
        raise ValidationFailure("validator command descriptor differs from implementation")
    expected_type_line = f"{theorem_name} : {theorem_type}"
    expected_axiom_line = f"'{theorem_name}' does not depend on any axioms"
    expected_build_output = expected_type_line + "\n" + expected_axiom_line + "\n"
    if build_text != expected_build_output:
        raise ValidationFailure(
            "build output must be exactly one anchored theorem-type line and "
            "one anchored no-axiom line"
        )

    role = context["artifact_role"]
    if role == "statement":
        if artifact["kind"] != "core/FormalStatement@1":
            raise ValidationFailure("statement role requires a formal-statement artifact")
        if context["expected_payload_value"] is not None:
            raise ValidationFailure("statement role cannot declare a candidate value")
    elif role == "candidate":
        if type(context["expected_payload_value"]) is not int:
            raise ValidationFailure("candidate role requires an exact integer value")
        candidate = strict_object(
            payload.rstrip(b"\n"),
            "candidate payload",
            {"schema_version", "value"},
        )
        if payload != canonical(candidate) + b"\n":
            raise ValidationFailure("candidate transport must have one canonical newline")
        if candidate != {
            "schema_version": SCHEMA_VERSION,
            "value": context["expected_payload_value"],
        }:
            raise ValidationFailure("candidate value differs from the pinned context")
        value = context["expected_payload_value"]
        if theorem_name.endswith(".target"):
            marker = f"def discoveredCertificate : Certificate := ⟨{value}⟩"
        elif theorem_name.endswith(".not_target"):
            marker = f"def discoveredCounterexample : Nat := {value}"
        else:
            raise ValidationFailure("candidate theorem is not a supported locked target")
        if marker not in spec_text:
            raise ValidationFailure("locked Spec does not encode the exact candidate")
    else:
        raise ValidationFailure("artifact role is unsupported")

    result = {
        "schema_version": SCHEMA_VERSION,
        "accepted": True,
        "artifact_digest": declared_artifact_digest,
        "artifact_envelope_digest": digest(artifact_bytes),
        "payload_digest": payload_digest,
        "validator_digest": context["validator_digest"],
        "validator_implementation_digest": context[
            "validator_implementation_digest"
        ],
        "toolchain_digest": context["toolchain_digest"],
        "policy_digest": context["policy_digest"],
        "locked_spec_digest": context["locked_spec_digest"],
        "theorem_name": theorem_name,
        "theorem_type": theorem_type,
        "build_output_digest": context["build_output_digest"],
        "axiom_result": [],
        "command_digest": context["command_digest"],
        "exit_status": "succeeded",
        "exit_code": 0,
    }
    if set(result) != OUTPUT_KEYS:
        raise AssertionError("validator output implementation schema drifted")
    return result


def main(arguments: list[str] | None = None) -> int:
    args = sys.argv[1:] if arguments is None else arguments
    if len(args) != 5 or Path(sys.argv[0]).name != "lean_artifact_validator.py":
        failure = {
            "schema_version": SCHEMA_VERSION,
            "accepted": False,
            "error": "usage: lean_artifact_validator.py artifact.json payload.bin Spec.lean build-output.bin context.json",
        }
        sys.stderr.buffer.write(canonical(failure) + b"\n")
        return 2
    try:
        paths = tuple(Path(value) for value in args)
        if tuple(path.name for path in paths) != (
            "artifact.json",
            "payload.bin",
            "Spec.lean",
            "build-output.bin",
            "context.json",
        ):
            raise ValidationFailure("validator input names differ from command descriptor")
        result = validate(*(path.read_bytes() for path in paths))
    except (OSError, ValidationFailure) as exc:
        failure = {
            "schema_version": SCHEMA_VERSION,
            "accepted": False,
            "error": str(exc),
        }
        sys.stderr.buffer.write(canonical(failure) + b"\n")
        return 1
    sys.stdout.buffer.write(canonical(result) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
