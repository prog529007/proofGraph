#!/usr/bin/env python3
"""Strict external Artifact binder for the S(2^6) discovery calibration."""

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
PACKAGE_ID = "proofgraph.spiders.discovery.calibration.s2x6"
DOMAIN = "proofgraph.spiders.discovery@1"
CANDIDATE_KIND = (
    "proofgraph.spiders.discovery/GracefulLabelingCertificate@1"
)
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


def canonical(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ValidationFailure("value is not canonical JSON") from exc


def digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def strict_json(payload: bytes, label: str) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValidationFailure(f"{label} repeats a key")
            result[key] = value
        return result

    try:
        decoded = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_constant=lambda value: (_ for _ in ()).throw(
                ValidationFailure(f"{label} contains {value}")
            ),
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ValidationFailure(f"{label} is not strict JSON") from exc
    if canonical(decoded) != payload:
        raise ValidationFailure(f"{label} is not exact canonical JSON")
    return decoded


def require_digest(value: object, label: str) -> str:
    if type(value) is not str or SHA256_RE.fullmatch(value) is None:
        raise ValidationFailure(f"{label} is not a canonical SHA-256 digest")
    return value


def artifact_and_payload(
    artifact_bytes: bytes, payload: bytes
) -> tuple[dict[str, Any], str]:
    artifact = strict_json(artifact_bytes, "artifact envelope")
    if type(artifact) is not dict or set(artifact) != ARTIFACT_KEYS:
        raise ValidationFailure("artifact envelope has an inexact schema")
    if type(artifact["schema_version"]) is not int or artifact["schema_version"] != 1:
        raise ValidationFailure("artifact schema version is unsupported")
    identity = dict(artifact)
    declared = require_digest(identity.pop("artifact_digest"), "artifact identity")
    if digest(canonical(identity)) != declared:
        raise ValidationFailure("artifact identity differs from its envelope")
    if digest(payload) != require_digest(artifact["payload_digest"], "payload identity"):
        raise ValidationFailure("payload bytes differ from the Artifact binding")
    if artifact["problem_version"] != "1.0.0":
        raise ValidationFailure("artifact problem version is unsupported")
    if artifact["domain_pack_and_version"] != DOMAIN:
        raise ValidationFailure("artifact domain is unsupported")
    if type(artifact["provenance"]) is not dict:
        raise ValidationFailure("artifact provenance must be an exact object")
    return artifact, declared


def load_module(path: Path, name: str):
    if path.is_symlink() or not path.is_file():
        raise ValidationFailure(f"{name} is not a regular non-symlink file")
    spec = importlib.util.spec_from_file_location("proofgraph_spider_" + name, path)
    if spec is None or spec.loader is None:
        raise ValidationFailure(f"could not load {name}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def semantic_result(
    artifact_bytes: bytes,
    payload: bytes,
    statement: bytes,
    model_path: Path,
    sanity_path: Path,
) -> dict[str, Any]:
    artifact, artifact_digest = artifact_and_payload(artifact_bytes, payload)
    if artifact["kind"] != "core/FormalStatement@1" or payload != statement:
        raise ValidationFailure("semantic mode requires the frozen statement Artifact")
    require_digest(
        artifact["provenance"].get("semantic_fingerprint"),
        "semantic fingerprint",
    )
    model = load_module(model_path, "executable_model")
    target_holds = getattr(model, "target_holds", None)
    run_sanity = getattr(model, "run_sanity", None)
    if not callable(target_holds) or not callable(run_sanity):
        raise ValidationFailure("executable model omits its exact interface")
    report = run_sanity(sanity_path)
    if (
        type(report) is not dict
        or report.get("all_passed") is not True
        or report.get("target_holds") is not True
        or target_holds() is not True
    ):
        raise ValidationFailure("executable semantics or sanity suite did not pass")
    return {
        "accepted": True,
        "artifact_digest": artifact_digest,
        "artifact_envelope_digest": digest(artifact_bytes),
        "executable_model_digest": digest(model_path.read_bytes()),
        "payload_digest": digest(payload),
        "predicate": "exact-s2x6-existence",
        "sanity_suite_digest": digest(sanity_path.read_bytes()),
        "schema_version": 1,
        "statement_snapshot_digest": digest(statement),
        "target_holds": True,
    }


def candidate_result(
    artifact_bytes: bytes, payload: bytes, checker_path: Path
) -> dict[str, Any]:
    artifact, artifact_digest = artifact_and_payload(artifact_bytes, payload)
    if artifact["kind"] != CANDIDATE_KIND:
        raise ValidationFailure("candidate Artifact kind differs from the registry")
    if checker_path.name not in {
        "verify_certificate.py",
        "verify_certificate_independent.py",
    }:
        raise ValidationFailure("candidate checker path is unsupported")
    checker = load_module(checker_path, "candidate_checker")
    check = getattr(checker, "check", None)
    if not callable(check):
        raise ValidationFailure("candidate checker omits its exact interface")
    accepted, reason = check(payload)
    if accepted is not True or type(reason) is not str or not reason:
        raise ValidationFailure("candidate checker rejected the payload")
    return {
        "accepted": True,
        "artifact_digest": artifact_digest,
        "artifact_envelope_digest": digest(artifact_bytes),
        "checker_digest": digest(checker_path.read_bytes()),
        "payload_digest": digest(payload),
        "reason": reason,
        "schema_version": 1,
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
                Path(args[5]),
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
            canonical({"accepted": False, "error": str(exc), "schema_version": 1})
            + b"\n"
        )
        return 2
    sys.stdout.buffer.write(canonical(result) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
