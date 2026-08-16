#!/usr/bin/env python3
"""Bind exact candidate/statement bytes to the locked Lean theorem receipt."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
import sys
from typing import Any


SCHEMA_VERSION = 1
CANDIDATE_KIND = "proofgraph.spiders.discovery/GracefulLabelingCertificate@1"
THEOREM_NAME = "ProofGraphSpiderS2X6DiscoveryCalibration.target"
THEOREM_TYPE = "ProofGraphSpiderS2X6DiscoveryCalibration.Target"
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
COMMAND_SPEC = {
    "argv": [
        "python3",
        "lean_artifact_validator.py",
        "artifact.json",
        "payload.bin",
        "Verification.lean",
        "build-output.bin",
        "context.json",
        "render_candidate_lean.py",
    ],
    "memory_bytes": 268_435_456,
    "network_policy": "disabled",
    "process_limit": 1,
    "schema_version": 1,
    "timeout_seconds": 10,
}

sys.dont_write_bytecode = True


class ValidationFailure(ValueError):
    pass


def canonical(value: object) -> bytes:
    return json.dumps(
        value,
        allow_nan=False,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def strict_object(payload: bytes, label: str, fields: set[str]) -> dict[str, Any]:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValidationFailure(f"{label} repeats a key")
            result[key] = value
        return result

    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_constant=lambda item: (_ for _ in ()).throw(
                ValidationFailure(f"{label} contains {item}")
            ),
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ValidationFailure(f"{label} is not strict JSON") from exc
    if type(value) is not dict or set(value) != fields or canonical(value) != payload:
        raise ValidationFailure(f"{label} is not an exact canonical object")
    return value


def require_digest(value: object, label: str) -> str:
    if type(value) is not str or SHA256_RE.fullmatch(value) is None:
        raise ValidationFailure(f"{label} is not a canonical digest")
    return value


def validate(
    artifact_bytes: bytes,
    payload: bytes,
    spec_bytes: bytes,
    audit_output: bytes,
    context_bytes: bytes,
    renderer_path: Path | None = None,
) -> dict[str, Any]:
    artifact = strict_object(artifact_bytes, "artifact envelope", ARTIFACT_KEYS)
    context = strict_object(context_bytes, "validator context", CONTEXT_KEYS)
    if artifact["schema_version"] != 1 or type(artifact["schema_version"]) is not int:
        raise ValidationFailure("artifact schema version is unsupported")
    if context["schema_version"] != 1 or type(context["schema_version"]) is not int:
        raise ValidationFailure("context schema version is unsupported")
    declared = require_digest(artifact["artifact_digest"], "artifact identity")
    identity = dict(artifact)
    del identity["artifact_digest"]
    if digest(canonical(identity)) != declared:
        raise ValidationFailure("artifact identity differs from its envelope")
    payload_digest = require_digest(artifact["payload_digest"], "payload identity")
    if digest(payload) != payload_digest:
        raise ValidationFailure("payload bytes differ from the Artifact")
    if require_digest(context["expected_payload_digest"], "expected payload") != payload_digest:
        raise ValidationFailure("payload differs from the locked context")
    if artifact["kind"] != context["expected_artifact_kind"]:
        raise ValidationFailure("artifact kind differs from the locked context")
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
    if context["theorem_name"] != THEOREM_NAME or context["theorem_type"] != THEOREM_TYPE:
        raise ValidationFailure("theorem identity differs from the calibration target")
    if digest(spec_bytes) != context["locked_spec_digest"]:
        raise ValidationFailure("locked Verification bytes differ from context")
    if digest(audit_output) != context["build_output_digest"]:
        raise ValidationFailure("Lean audit bytes differ from context")
    if context["command_digest"] != digest(canonical(COMMAND_SPEC)):
        raise ValidationFailure("binder command descriptor differs from implementation")
    expected_audit = (
        f"{THEOREM_NAME} : {THEOREM_TYPE}\n"
        f"'{THEOREM_NAME}' does not depend on any axioms\n"
    ).encode("utf-8")
    if audit_output != expected_audit:
        raise ValidationFailure("Lean audit is not the exact theorem/no-axiom report")
    try:
        spec_text = spec_bytes.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise ValidationFailure("Lean source is not UTF-8") from exc
    if (
        "theorem candidate_checked : checkGraceful candidateLabels = true" not in spec_text
        or "theorem target : Target :=" not in spec_text
        or re.search(r"\b(?:sorry|admit|axiom|unsafe|native_decide)\b", spec_text)
    ):
        raise ValidationFailure("locked Lean source omits an exact proof anchor")
    role = context["artifact_role"]
    if role == "statement":
        if artifact["kind"] != "core/FormalStatement@1":
            raise ValidationFailure("statement role requires a formal statement")
        if context["expected_payload_value"] is not None:
            raise ValidationFailure("statement role cannot pin a candidate identity")
    elif role == "candidate":
        if artifact["kind"] != CANDIDATE_KIND:
            raise ValidationFailure("candidate role requires the registered kind")
        if context["expected_payload_value"] != payload_digest:
            raise ValidationFailure("candidate role does not pin the exact candidate bytes")
        candidate = strict_object(
            payload,
            "candidate payload",
            {
                "graph_payload_digest",
                "instance_payload_digest",
                "schema_version",
                "vertex_labels",
            },
        )
        labels = candidate["vertex_labels"]
        if (
            candidate["schema_version"] != 1
            or type(candidate["schema_version"]) is not int
            or type(labels) is not list
            or len(labels) != 13
            or any(type(item) is not int or not 0 <= item <= 12 for item in labels)
        ):
            raise ValidationFailure("candidate has invalid exact label data")
        label_text = ", ".join(str(item) for item in labels)
        if (
            f"def candidateLabels : List Nat := [{label_text}]" not in spec_text
            or f"exact canonical candidate bytes: {payload_digest}." not in spec_text
        ):
            raise ValidationFailure("generated Lean source differs from candidate bytes")
        if renderer_path is not None:
            if renderer_path.is_symlink() or not renderer_path.is_file():
                raise ValidationFailure("candidate renderer is not a regular file")
            import importlib.util
            spec = importlib.util.spec_from_file_location(
                "proofgraph_spider_candidate_renderer", renderer_path
            )
            if spec is None or spec.loader is None:
                raise ValidationFailure("candidate renderer cannot be loaded")
            renderer = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(renderer)
            render = getattr(renderer, "render", None)
            if not callable(render) or render(payload) != spec_bytes:
                raise ValidationFailure("generated Lean source is not exact renderer output")
    else:
        raise ValidationFailure("artifact role is unsupported")
    return {
        "accepted": True,
        "artifact_digest": declared,
        "artifact_envelope_digest": digest(artifact_bytes),
        "axiom_result": [],
        "build_output_digest": context["build_output_digest"],
        "command_digest": context["command_digest"],
        "exit_code": 0,
        "exit_status": "succeeded",
        "locked_spec_digest": context["locked_spec_digest"],
        "payload_digest": payload_digest,
        "policy_digest": context["policy_digest"],
        "schema_version": 1,
        "theorem_name": THEOREM_NAME,
        "theorem_type": THEOREM_TYPE,
        "toolchain_digest": context["toolchain_digest"],
        "validator_digest": context["validator_digest"],
        "validator_implementation_digest": context[
            "validator_implementation_digest"
        ],
    }


def main(arguments: list[str] | None = None) -> int:
    args = sys.argv[1:] if arguments is None else arguments
    try:
        if len(args) != 6 or Path(sys.argv[0]).name != "lean_artifact_validator.py":
            raise ValidationFailure("unsupported Lean binder invocation")
        paths = tuple(Path(item) for item in args)
        if tuple(path.name for path in paths) != (
            "artifact.json",
            "payload.bin",
            "Verification.lean",
            "build-output.bin",
            "context.json",
            "render_candidate_lean.py",
        ):
            raise ValidationFailure("Lean binder input names are inexact")
        result = validate(
            *(path.read_bytes() for path in paths[:5]),
            renderer_path=paths[5],
        )
    except (OSError, TypeError, ValidationFailure) as exc:
        sys.stderr.buffer.write(
            canonical({"accepted": False, "error": str(exc), "schema_version": 1})
            + b"\n"
        )
        return 1
    sys.stdout.buffer.write(canonical(result) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
