#!/usr/bin/env python3
"""Bind one exact C5 Artifact to the package's trusted Lean audit evidence.

This boundary is deliberately stdlib-only.  It accepts exact canonical bytes
and emits one canonical JSON record plus a single transport newline.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any


SCHEMA_VERSION = 1
CANDIDATE_KIND = "proofgraph.graphs/C5Counterexample@1"
CANDIDATE_DIGEST = (
    "sha256:ab76fc50a24105a3faf3e797dd291756eab1491077f206d302c0db8298b96f97"
)
THEOREM_NAME = "ProofGraphC5Calibration.not_target"
THEOREM_TYPE = "¬ProofGraphC5Calibration.Target"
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
        "Verification.lean",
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


def strict_object(payload: bytes, label: str, keys: set[str]) -> dict[str, Any]:
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (UnicodeError, ValueError) as exc:
        raise ValidationFailure(f"{label} is not strict JSON: {exc}") from exc
    if not isinstance(value, dict) or set(value) != keys:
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
    audit_output: bytes,
    context_bytes: bytes,
) -> dict[str, Any]:
    artifact = strict_object(artifact_bytes, "artifact envelope", ARTIFACT_KEYS)
    context = strict_object(context_bytes, "validator context", CONTEXT_KEYS)
    if type(artifact["schema_version"]) is not int or artifact["schema_version"] != 1:
        raise ValidationFailure("artifact schema version is unsupported")
    if type(context["schema_version"]) is not int or context["schema_version"] != 1:
        raise ValidationFailure("context schema version is unsupported")

    artifact_digest = require_digest(
        artifact["artifact_digest"], "artifact.artifact_digest"
    )
    identity = dict(artifact)
    del identity["artifact_digest"]
    if digest(canonical(identity)) != artifact_digest:
        raise ValidationFailure("artifact identity differs from its exact envelope")
    payload_digest = require_digest(artifact["payload_digest"], "artifact.payload_digest")
    if digest(payload) != payload_digest:
        raise ValidationFailure("payload bytes differ from the Artifact binding")
    if require_digest(
        context["expected_payload_digest"], "context.expected_payload_digest"
    ) != payload_digest:
        raise ValidationFailure("payload differs from the pinned context")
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
    if theorem_name != THEOREM_NAME or theorem_type != THEOREM_TYPE:
        raise ValidationFailure("theorem identity differs from the C5 formal target")

    provenance = artifact["provenance"]
    if not isinstance(provenance, dict):
        raise ValidationFailure("artifact provenance must be an object")
    if provenance.get("semantic_fingerprint") != context["semantic_fingerprint"]:
        raise ValidationFailure("artifact semantic fingerprint differs from context")
    lean_provenance = provenance.get("lean_validation")
    if (
        not isinstance(lean_provenance, dict)
        or set(lean_provenance) != LEAN_PROVENANCE_KEYS
    ):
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
        raise ValidationFailure("locked Verification bytes differ from context")
    if digest(audit_output) != context["build_output_digest"]:
        raise ValidationFailure("trusted Lean audit output differs from context")
    try:
        spec_text = spec_bytes.decode("utf-8", errors="strict")
        audit_text = audit_output.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise ValidationFailure("Lean evidence is not UTF-8") from exc
    if context["command_digest"] != digest(canonical(COMMAND_SPEC)):
        raise ValidationFailure("validator command descriptor differs from implementation")
    expected_output = (
        f"{THEOREM_NAME} : {THEOREM_TYPE}\n"
        f"'{THEOREM_NAME}' does not depend on any axioms\n"
    )
    if audit_text != expected_output:
        raise ValidationFailure(
            "trusted Lean audit output is not the exact theorem/no-axiom report"
        )
    required_source_markers = (
        "def canonicalC5Graph : ProofGraphGraphs.FiniteSimpleGraph",
        "def canonicalC5Certificate :",
        "theorem not_target : ¬ Target :=",
    )
    if any(marker not in spec_text for marker in required_source_markers):
        raise ValidationFailure("locked Verification source omits a C5 proof anchor")
    forbidden_diagnostics = re.compile(
        r"(?m)^\s*(?:#(?:check|print|eval|reduce|synth)\b|run_cmd\b|"
        r"set_option\s+trace\.)"
    )
    if forbidden_diagnostics.search(spec_text):
        raise ValidationFailure(
            "locked Verification source must be silent; only Audit.lean may report"
        )

    role = context["artifact_role"]
    if role == "statement":
        if artifact["kind"] != "core/FormalStatement@1":
            raise ValidationFailure("statement role requires a formal-statement Artifact")
        if context["expected_payload_value"] is not None:
            raise ValidationFailure("statement role cannot pin a candidate digest")
    elif role == "candidate":
        if artifact["kind"] != CANDIDATE_KIND:
            raise ValidationFailure("candidate role requires the registered C5 kind")
        if context["expected_payload_value"] != CANDIDATE_DIGEST:
            raise ValidationFailure("candidate role does not pin the canonical C5 bytes")
        if payload_digest != CANDIDATE_DIGEST:
            raise ValidationFailure("candidate payload is not the exact canonical C5")
        # The graph-domain parser separately validates all nested certificates;
        # this boundary pins its exact canonical bytes without importing it.
        strict_object(
            payload,
            "candidate payload",
            {
                "schema_version",
                "graph",
                "odd_cycle_witness",
                "canonicalization_certificate",
                "vertex_minimality_certificate",
            },
        )
    else:
        raise ValidationFailure("artifact role is unsupported")

    result = {
        "schema_version": SCHEMA_VERSION,
        "accepted": True,
        "artifact_digest": artifact_digest,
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
        raise AssertionError("validator output schema drifted")
    return result


def main(arguments: list[str] | None = None) -> int:
    args = sys.argv[1:] if arguments is None else arguments
    if len(args) != 5 or Path(sys.argv[0]).name != "lean_artifact_validator.py":
        sys.stderr.buffer.write(
            canonical(
                {
                    "schema_version": SCHEMA_VERSION,
                    "accepted": False,
                    "error": "unsupported Lean artifact validator invocation",
                }
            )
            + b"\n"
        )
        return 2
    try:
        paths = tuple(Path(value) for value in args)
        if tuple(path.name for path in paths) != (
            "artifact.json",
            "payload.bin",
            "Verification.lean",
            "build-output.bin",
            "context.json",
        ):
            raise ValidationFailure("validator input names differ from command descriptor")
        result = validate(*(path.read_bytes() for path in paths))
    except (OSError, TypeError, ValidationFailure) as exc:
        sys.stderr.buffer.write(
            canonical(
                {"schema_version": SCHEMA_VERSION, "accepted": False, "error": str(exc)}
            )
            + b"\n"
        )
        return 1
    sys.stdout.buffer.write(canonical(result) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
