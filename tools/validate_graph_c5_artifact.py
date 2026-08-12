#!/usr/bin/env python3
"""Strict standalone Artifact binder for the C5 graph calibration.

The checker is intentionally an external boundary: it accepts exact bytes,
loads only a frozen executable/checker path, and emits one canonical JSON
result line.  Candidate generation never imports this module.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any


SCHEMA_VERSION = 1
SHA256_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
CANDIDATE_KIND = "proofgraph.graphs/C5Counterexample@1"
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


def require_digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None:
        raise ValidationFailure(f"{label} is not a canonical SHA-256 digest")
    return value


def artifact_and_payload(
    artifact_bytes: bytes, payload: bytes
) -> tuple[dict[str, Any], str]:
    artifact = strict_json(artifact_bytes, "artifact envelope")
    if not isinstance(artifact, dict) or set(artifact) != ARTIFACT_KEYS:
        raise ValidationFailure("artifact envelope has an inexact schema")
    if type(artifact["schema_version"]) is not int or artifact["schema_version"] != 1:
        raise ValidationFailure("artifact schema version is unsupported")
    declared = require_digest(artifact["artifact_digest"], "artifact identity")
    identity_input = dict(artifact)
    del identity_input["artifact_digest"]
    if digest(canonical(identity_input)) != declared:
        raise ValidationFailure("artifact identity differs from its exact envelope")
    payload_digest = require_digest(artifact["payload_digest"], "payload identity")
    if digest(payload) != payload_digest:
        raise ValidationFailure("payload bytes differ from the Artifact binding")
    provenance = artifact["provenance"]
    if not isinstance(provenance, dict):
        raise ValidationFailure("artifact provenance must be an object")
    require_digest(provenance.get("semantic_fingerprint"), "semantic fingerprint")
    return artifact, declared


def load_module(path: Path, label: str):
    spec = importlib.util.spec_from_file_location("proofgraph_c5_" + label, path)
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
    suite = strict_json(sanity_bytes, "sanity suite")
    if (
        not isinstance(suite, dict)
        or set(suite) != {"negative", "positive", "schema_version"}
        or type(suite["schema_version"]) is not int
        or suite["schema_version"] != 1
    ):
        raise ValidationFailure("sanity suite has an inexact schema")
    model = load_module(model_path, "executable_model")
    target_holds = getattr(model, "target_holds", None)
    evaluate = getattr(model, "_evaluate_sanity_case", None)
    if not callable(target_holds) or not callable(evaluate):
        raise ValidationFailure("executable model omits its frozen semantic interface")
    for polarity, expected in (("positive", True), ("negative", False)):
        cases = suite[polarity]
        if not isinstance(cases, list) or not cases:
            raise ValidationFailure("each sanity polarity must be nonempty")
        for case in cases:
            if (
                not isinstance(case, dict)
                or set(case) != {"id", "mutation"}
                or not isinstance(case["id"], str)
                or not case["id"]
                or not isinstance(case["mutation"], str)
            ):
                raise ValidationFailure("sanity case has an inexact schema")
            observed = evaluate(case["mutation"])
            if (
                not isinstance(observed, tuple)
                or len(observed) != 2
                or type(observed[0]) is not bool
                or not isinstance(observed[1], str)
                or observed[0] is not expected
            ):
                raise ValidationFailure("executable model disagrees with sanity polarity")
    target = target_holds()
    if type(target) is not bool or target is not False:
        raise ValidationFailure("known-false executable target did not refute itself")
    return {
        "accepted": True,
        "artifact_digest": artifact_digest,
        "artifact_envelope_digest": digest(artifact_bytes),
        "executable_model_digest": digest(model_path.read_bytes()),
        "payload_digest": digest(payload),
        "predicate": "is_counterexample",
        "sanity_suite_digest": digest(sanity_bytes),
        "schema_version": SCHEMA_VERSION,
        "statement_snapshot_digest": digest(statement_snapshot),
        "target_holds": False,
    }


def candidate_result(
    artifact_bytes: bytes, payload: bytes, checker_path: Path
) -> dict[str, Any]:
    artifact, artifact_digest = artifact_and_payload(artifact_bytes, payload)
    if artifact["kind"] != CANDIDATE_KIND:
        raise ValidationFailure("candidate Artifact kind differs from the graph registry")
    if checker_path.name not in {
        "verify_counterexample.py",
        "verify_counterexample_independent.py",
    }:
        raise ValidationFailure("candidate checker path is not recognized")
    candidate = strict_json(payload, "candidate payload")
    checker = load_module(checker_path, "candidate_checker")
    check = getattr(checker, "check", None)
    if not callable(check):
        raise ValidationFailure("candidate checker omits its exact check interface")
    accepted, reason = check(candidate)
    if accepted is not True or not isinstance(reason, str) or not reason:
        raise ValidationFailure("candidate checker rejected the payload")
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
        return 2
    sys.stdout.buffer.write(canonical(result) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
