#!/usr/bin/env python3
"""Strict stdlib validator for one synthetic Artifact and its exact payload.

The validator has two frozen modes.  ``semantic`` checks a formal-statement
Artifact against the exact statement snapshot, executable model, and sanity
suite.  ``candidate`` checks an evidence Artifact with the exact independent
certificate/counterexample checker.  Success is one canonical JSON line;
failure is a canonical diagnostic on stderr and a nonzero exit.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any, Callable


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

sys.dont_write_bytecode = True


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


def strict_json(payload: bytes, label: str) -> Any:
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (UnicodeError, ValueError, json.JSONDecodeError) as exc:
        raise ValidationFailure(f"{label} is not strict JSON: {exc}") from exc
    if canonical(value) != payload:
        raise ValidationFailure(f"{label} is not exact canonical JSON")
    return value


def artifact_and_payload(
    artifact_bytes: bytes, payload: bytes
) -> tuple[dict[str, Any], str]:
    artifact = strict_json(artifact_bytes, "artifact envelope")
    if not isinstance(artifact, dict) or set(artifact) != ARTIFACT_KEYS:
        raise ValidationFailure("artifact envelope has an inexact schema")
    if artifact["schema_version"] != SCHEMA_VERSION or type(
        artifact["schema_version"]
    ) is not int:
        raise ValidationFailure("artifact schema version is unsupported")
    declared = artifact["artifact_digest"]
    if not isinstance(declared, str) or SHA256_RE.fullmatch(declared) is None:
        raise ValidationFailure("artifact identity is not a canonical digest")
    identity_input = dict(artifact)
    del identity_input["artifact_digest"]
    if digest(canonical(identity_input)) != declared:
        raise ValidationFailure("artifact identity differs from its exact envelope")
    payload_digest = artifact["payload_digest"]
    if (
        not isinstance(payload_digest, str)
        or SHA256_RE.fullmatch(payload_digest) is None
        or digest(payload) != payload_digest
    ):
        raise ValidationFailure("payload bytes differ from the Artifact binding")
    provenance = artifact["provenance"]
    if not isinstance(provenance, dict):
        raise ValidationFailure("artifact provenance must be an object")
    semantic_fingerprint = provenance.get("semantic_fingerprint")
    if (
        not isinstance(semantic_fingerprint, str)
        or SHA256_RE.fullmatch(semantic_fingerprint) is None
    ):
        raise ValidationFailure("artifact omits a canonical semantic fingerprint")
    return artifact, declared


def load_module(path: Path, label: str):
    spec = importlib.util.spec_from_file_location(
        "proofgraph_synthetic_" + label, path
    )
    if spec is None or spec.loader is None:
        raise ValidationFailure(f"could not load {label}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def semantic_result(
    artifact_bytes: bytes,
    payload: bytes,
    statement_snapshot: bytes,
    model_path: Path,
    sanity_bytes: bytes,
) -> dict[str, Any]:
    artifact, artifact_digest = artifact_and_payload(artifact_bytes, payload)
    if artifact["kind"] != "core/FormalStatement@1":
        raise ValidationFailure("semantic mode requires a formal-statement Artifact")
    if payload != statement_snapshot:
        raise ValidationFailure("statement payload differs from the frozen snapshot")
    sanity_json = sanity_bytes.rstrip(b"\n")
    if not sanity_json or sanity_bytes[len(sanity_json) :] not in {b"\n", b"\n\n"}:
        raise ValidationFailure("sanity suite transport is not canonical JSON plus newlines")
    suite = strict_json(sanity_json, "sanity suite")
    if (
        not isinstance(suite, dict)
        or set(suite) != {"negative", "positive", "schema_version"}
        or suite["schema_version"] != SCHEMA_VERSION
        or type(suite["schema_version"]) is not int
    ):
        raise ValidationFailure("sanity suite has an inexact schema")
    model = load_module(model_path, "executable_model")
    predicates: tuple[tuple[str, Callable[[int], bool]], ...] = tuple(
        (name, value)
        for name in ("certificate_semantics", "is_counterexample")
        if callable(value := getattr(model, name, None))
    )
    target_holds = getattr(model, "target_holds", None)
    if len(predicates) != 1 or not callable(target_holds):
        raise ValidationFailure("executable model has an unsupported exact interface")
    predicate_name, predicate = predicates[0]
    for polarity, expected in (("positive", True), ("negative", False)):
        cases = suite[polarity]
        if not isinstance(cases, list) or not cases:
            raise ValidationFailure("each frozen sanity polarity must be nonempty")
        for case in cases:
            if (
                not isinstance(case, dict)
                or set(case) != {"schema_version", "value"}
                or case["schema_version"] != SCHEMA_VERSION
                or type(case["schema_version"]) is not int
                or type(case["value"]) is not int
                or predicate(case["value"]) is not expected
            ):
                raise ValidationFailure("executable model disagrees with frozen sanity polarity")
    target_value = target_holds()
    if type(target_value) is not bool:
        raise ValidationFailure("executable target must return an exact boolean")
    return {
        "accepted": True,
        "artifact_digest": artifact_digest,
        "artifact_envelope_digest": digest(artifact_bytes),
        "executable_model_digest": digest(model_path.read_bytes()),
        "payload_digest": digest(payload),
        "predicate": predicate_name,
        "sanity_suite_digest": digest(sanity_bytes),
        "schema_version": SCHEMA_VERSION,
        "statement_snapshot_digest": digest(statement_snapshot),
        "target_holds": target_value,
    }


def candidate_result(
    artifact_bytes: bytes,
    payload: bytes,
    checker_path: Path,
) -> dict[str, Any]:
    artifact, artifact_digest = artifact_and_payload(artifact_bytes, payload)
    expected_kind = {
        "verify_certificate.py": "synthetic/BoundedSquareCertificate@1",
        "check_witness.py": "synthetic/BoundedSquareCounterexample@1",
    }.get(checker_path.name)
    if expected_kind is None or artifact["kind"] != expected_kind:
        raise ValidationFailure("candidate Artifact kind differs from the pinned checker")
    candidate_payload = payload[:-1] if payload.endswith(b"\n") else payload
    candidate = strict_json(candidate_payload, "candidate payload")
    if payload != canonical(candidate) + b"\n":
        raise ValidationFailure("candidate transport must be canonical plus one newline")
    checker = load_module(checker_path, "candidate_checker")
    check = getattr(checker, "check", None)
    if not callable(check):
        raise ValidationFailure("candidate checker omits its exact check interface")
    accepted, reason = check(candidate)
    if accepted is not True or not isinstance(reason, str):
        raise ValidationFailure("independent candidate checker rejected the payload")
    return {
        "accepted": True,
        "artifact_digest": artifact_digest,
        "artifact_envelope_digest": digest(artifact_bytes),
        "checker_digest": digest(checker_path.read_bytes()),
        "payload_digest": digest(payload),
        "reason": reason,
        "schema_version": SCHEMA_VERSION,
    }


def main(arguments: list[str] | None = None) -> int:
    args = sys.argv[1:] if arguments is None else arguments
    try:
        if len(args) == 6 and args[0] == "semantic":
            result = semantic_result(
                Path(args[1]).read_bytes(),
                Path(args[2]).read_bytes(),
                Path(args[3]).read_bytes(),
                Path(args[4]),
                Path(args[5]).read_bytes(),
            )
        elif len(args) == 4 and args[0] == "candidate":
            result = candidate_result(
                Path(args[1]).read_bytes(),
                Path(args[2]).read_bytes(),
                Path(args[3]),
            )
        else:
            raise ValidationFailure("unsupported validator invocation")
    except (OSError, TypeError, ValidationFailure) as exc:
        sys.stderr.buffer.write(
            canonical(
                {"accepted": False, "error": str(exc), "schema_version": SCHEMA_VERSION}
            )
            + b"\n"
        )
        return 1
    sys.stdout.buffer.write(canonical(result) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
