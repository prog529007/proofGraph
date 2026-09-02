#!/usr/bin/env python3
"""Authority-inert generation-three audit adapter for one GF(2) leaf route.

The adapter independently parses a canonical ``DependencyClosure``, its root
``Claim``, and its selected ``EvidenceEdge``.  It then reconstructs the exact
verified leaf closure from those records and compares that reconstruction with
the supplied subject.  It deliberately does not validate mathematical
artifacts, approve a package, register a verifier, or activate authority.

Malformed records are rejected at the process boundary.  A well-formed but
incorrect closure emits ``audit_failed`` so the operational corpus exercises
both semantic rejection and process rejection.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sys
from typing import Any


MAX_BYTES = 256 * 1024
DIGEST = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
NONCE = re.compile(r"\A[0-9a-f]{64}\Z")
DEPENDENCY_CLOSURE_FIELDS = frozenset(
    {
        "artifact_digests",
        "child_closure_digests",
        "claim_digests",
        "digest",
        "edge_digests",
        "root_claim_digest",
        "schema_version",
    }
)
CLAIM_FIELDS = frozenset(
    {
        "claim_digest",
        "kind",
        "logical_scope",
        "problem_version",
        "schema_version",
        "statement_artifact_digest",
    }
)
SCOPE_FIELDS = frozenset(
    {
        "domain_pack_and_version",
        "normalized_scope_digest",
        "schema_version",
        "scope_payload",
    }
)
EVIDENCE_EDGE_FIELDS = frozenset(
    {
        "child_claim_digests",
        "edge_digest",
        "evidence_artifact_digests",
        "kind",
        "parent_claim_digest",
        "schema_version",
    }
)
STAGE = "dependency_audit"
RESULT_RECORD = "proofgraph.audit-result/3"
EXECUTION_GENERATION = "proofgraph.verification-execution/3"
GF2_DOMAIN_PACK_AND_VERSION = "proofgraph.gf2@1"
GF2_ROOT_CLAIM_KIND = "existence"


class DependencyAuditError(ValueError):
    """The staged subject cannot be audited through this exact route."""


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
        raise DependencyAuditError(f"{label} violates its byte boundary")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if type(key) is not str or key in result:
                raise DependencyAuditError(
                    f"{label} has duplicate or invalid keys"
                )
            result[key] = value
        return result

    def reject_number(token: str) -> Any:
        raise DependencyAuditError(f"{label} contains unsupported number {token}")

    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_constant=reject_number,
            parse_float=reject_number,
        )
    except DependencyAuditError:
        raise
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise DependencyAuditError(f"{label} is not strict JSON") from exc
    try:
        canonical = _wire(value)
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise DependencyAuditError(
            f"{label} cannot be represented as canonical JSON"
        ) from exc
    if type(value) is not dict or canonical != payload:
        raise DependencyAuditError(
            f"{label} is not one canonical JSON object"
        )
    return value


def _read(path: str, *, label: str) -> bytes:
    selected = Path(path)
    try:
        if selected.is_symlink() or not selected.is_file():
            raise DependencyAuditError(
                f"{label} is not a regular non-symlink file"
            )
        before = selected.stat()
        if not 0 < before.st_size <= MAX_BYTES:
            raise DependencyAuditError(f"{label} violates its byte boundary")
        payload = selected.read_bytes()
        after = selected.stat()
    except DependencyAuditError:
        raise
    except OSError as exc:
        raise DependencyAuditError(f"{label} cannot be read") from exc
    if (
        len(payload) != before.st_size
        or before.st_dev != after.st_dev
        or before.st_ino != after.st_ino
        or before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
    ):
        raise DependencyAuditError(f"{label} changed while being read")
    return payload


def _run_nonce() -> str:
    nonce = os.environ.get("PROOFGRAPH_RUN_NONCE")
    if (
        type(nonce) is not str
        or NONCE.fullmatch(nonce) is None
        or nonce == "0" * 64
    ):
        raise DependencyAuditError("PROOFGRAPH_RUN_NONCE is absent or invalid")
    return nonce


def _digest_array(
    value: object,
    *,
    field: str,
    sorted_unique: bool,
) -> list[str]:
    if type(value) is not list:
        raise DependencyAuditError(f"DependencyClosure.{field} must be an array")
    if any(
        type(item) is not str or DIGEST.fullmatch(item) is None
        for item in value
    ):
        raise DependencyAuditError(
            f"DependencyClosure.{field} contains an invalid digest"
        )
    if sorted_unique and value != sorted(set(value)):
        raise DependencyAuditError(
            f"DependencyClosure.{field} must be sorted and duplicate-free"
        )
    return value


def _dependency_closure(payload: bytes) -> dict[str, Any]:
    value = _object(payload, label="DependencyClosure")
    if set(value) != DEPENDENCY_CLOSURE_FIELDS:
        raise DependencyAuditError("DependencyClosure has an inexact schema")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise DependencyAuditError("DependencyClosure.schema_version must equal 1")
    if (
        type(value["digest"]) is not str
        or DIGEST.fullmatch(value["digest"]) is None
        or type(value["root_claim_digest"]) is not str
        or DIGEST.fullmatch(value["root_claim_digest"]) is None
    ):
        raise DependencyAuditError("DependencyClosure has an invalid identity")

    for field in (
        "claim_digests",
        "edge_digests",
        "artifact_digests",
        "child_closure_digests",
    ):
        _digest_array(value[field], field=field, sorted_unique=True)
    if value["root_claim_digest"] not in value["claim_digests"]:
        raise DependencyAuditError(
            "DependencyClosure.claim_digests omits root_claim_digest"
        )

    body = dict(value)
    del body["digest"]
    if value["digest"] != _digest(_wire(body)):
        raise DependencyAuditError("DependencyClosure digest is invalid")
    return value


def _record_digest_is_valid(value: dict[str, Any], *, field: str) -> None:
    identity = value[field]
    if type(identity) is not str or DIGEST.fullmatch(identity) is None:
        raise DependencyAuditError(f"{field} is not a canonical digest")
    body = dict(value)
    del body[field]
    if identity != _digest(_wire(body)):
        raise DependencyAuditError(f"{field} does not identify its record")


def _claim(payload: bytes) -> dict[str, Any]:
    value = _object(payload, label="Claim")
    if set(value) != CLAIM_FIELDS:
        raise DependencyAuditError("Claim has an inexact schema")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise DependencyAuditError("Claim.schema_version must equal 1")
    for field in ("problem_version", "kind"):
        if type(value[field]) is not str or not value[field]:
            raise DependencyAuditError(f"Claim.{field} must be nonempty")
    if value["kind"] != GF2_ROOT_CLAIM_KIND:
        raise DependencyAuditError("Claim.kind is not the GF(2) root claim kind")
    if (
        type(value["statement_artifact_digest"]) is not str
        or DIGEST.fullmatch(value["statement_artifact_digest"]) is None
    ):
        raise DependencyAuditError(
            "Claim.statement_artifact_digest is invalid"
        )
    scope = value["logical_scope"]
    if type(scope) is not dict or set(scope) != SCOPE_FIELDS:
        raise DependencyAuditError("Claim.logical_scope has an inexact schema")
    if type(scope["schema_version"]) is not int or scope["schema_version"] != 1:
        raise DependencyAuditError(
            "Claim.logical_scope.schema_version must equal 1"
        )
    if scope["domain_pack_and_version"] != GF2_DOMAIN_PACK_AND_VERSION:
        raise DependencyAuditError(
            "Claim.logical_scope is not in the exact GF(2) domain"
        )
    if (
        type(scope["normalized_scope_digest"]) is not str
        or DIGEST.fullmatch(scope["normalized_scope_digest"]) is None
        or type(scope["scope_payload"]) is not dict
    ):
        raise DependencyAuditError("Claim.logical_scope is malformed")
    _record_digest_is_valid(value, field="claim_digest")
    return value


def _evidence_edge(payload: bytes) -> dict[str, Any]:
    value = _object(payload, label="EvidenceEdge")
    if set(value) != EVIDENCE_EDGE_FIELDS:
        raise DependencyAuditError("EvidenceEdge has an inexact schema")
    if type(value["schema_version"]) is not int or value["schema_version"] != 1:
        raise DependencyAuditError("EvidenceEdge.schema_version must equal 1")
    if value["kind"] != "verified_by":
        raise DependencyAuditError(
            "EvidenceEdge.kind is not the positive verified leaf kind"
        )
    if (
        type(value["parent_claim_digest"]) is not str
        or DIGEST.fullmatch(value["parent_claim_digest"]) is None
    ):
        raise DependencyAuditError("EvidenceEdge parent identity is invalid")
    children = _digest_array(
        value["child_claim_digests"],
        field="EvidenceEdge.child_claim_digests",
        sorted_unique=False,
    )
    evidence = _digest_array(
        value["evidence_artifact_digests"],
        field="EvidenceEdge.evidence_artifact_digests",
        sorted_unique=False,
    )
    if children:
        raise DependencyAuditError("EvidenceEdge is not a leaf route")
    if not evidence or len(evidence) != len(set(evidence)):
        raise DependencyAuditError(
            "EvidenceEdge must name nonempty duplicate-free evidence"
        )
    _record_digest_is_valid(value, field="edge_digest")
    return value


def audit_dependency_closure(
    closure_payload: bytes,
    claim_payload: bytes,
    edge_payload: bytes,
    *,
    run_nonce: str,
) -> dict[str, Any]:
    """Return the generation-three result for one exact leaf route."""

    if (
        type(run_nonce) is not str
        or NONCE.fullmatch(run_nonce) is None
        or run_nonce == "0" * 64
    ):
        raise DependencyAuditError("run_nonce is invalid")
    closure = _dependency_closure(closure_payload)
    claim = _claim(claim_payload)
    edge = _evidence_edge(edge_payload)
    root_bound = (
        closure["root_claim_digest"] == claim["claim_digest"]
        and edge["parent_claim_digest"] == claim["claim_digest"]
    )
    expected_body = {
        "schema_version": 1,
        "root_claim_digest": claim["claim_digest"],
        "claim_digests": [claim["claim_digest"]],
        "edge_digests": [edge["edge_digest"]],
        "artifact_digests": sorted(
            {
                claim["statement_artifact_digest"],
                *edge["evidence_artifact_digests"],
            }
        ),
        "child_closure_digests": [],
    }
    expected = {**expected_body, "digest": _digest(_wire(expected_body))}
    exact_projection = closure == expected
    audited = root_bound and exact_projection
    checks = [
        {
            "check": "canonical_route_record_identities",
            "claim_digest": claim["claim_digest"],
            "edge_digest": edge["edge_digest"],
            "passed": True,
            "subject_digest": closure["digest"],
        },
        {
            "check": "exact_positive_gf2_leaf_shape",
            "passed": True,
        },
        {
            "check": "root_claim_and_edge_pairing",
            "passed": root_bound,
            "root_claim_digest": claim["claim_digest"],
        },
        {
            "check": "independent_exact_dependency_reconstruction",
            "expected_subject_digest": expected["digest"],
            "passed": exact_projection,
        },
    ]
    findings: list[dict[str, object]] = []
    if not root_bound:
        findings.append(
            {
                "code": "route_record_pairing_mismatch",
                "finding": "root Claim and selected EvidenceEdge are not paired",
                "severity": "error",
            }
        )
    if not exact_projection:
        findings.append(
            {
                "code": "dependency_reconstruction_mismatch",
                "finding": "DependencyClosure differs from the reconstructed leaf route",
                "severity": "error",
            }
        )
    return {
        "schema_version": 1,
        "record_type": RESULT_RECORD,
        "generation": EXECUTION_GENERATION,
        "subject_digest": closure["digest"],
        "stage": STAGE,
        "run_nonce": run_nonce,
        "result": "audited" if audited else "audit_failed",
        "check_results": checks,
        "findings": findings,
    }


def main(arguments: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if arguments is None else arguments
    try:
        if len(arguments) != 3:
            raise DependencyAuditError(
                "expected exact DependencyClosure, Claim, and EvidenceEdge paths"
            )
        result = audit_dependency_closure(
            _read(arguments[0], label="DependencyClosure"),
            _read(arguments[1], label="Claim"),
            _read(arguments[2], label="EvidenceEdge"),
            run_nonce=_run_nonce(),
        )
        sys.stdout.buffer.write(_wire(result) + b"\n")
        return 0
    except DependencyAuditError as exc:
        diagnostic = _wire(
            {
                "error": str(exc)[:512],
                "record_type": "proofgraph.audit-process-rejection/1",
                "schema_version": 1,
            }
        )
        sys.stderr.buffer.write(diagnostic + b"\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
