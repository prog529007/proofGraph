#!/usr/bin/env python3
"""Standalone replay verifier for the PHP(5,4) raw-LRAT campaign.

The authoritative invocation is ``python3 -I -S verify_result.py result`` from
the root of an extracted reproduction bundle.  This file imports only the
Python standard library.  The SAT implementations it executes are exact,
digest-pinned source files carried inside that bundle; no repository, installed
ProofGraph package, subprocess, or network service participates in replay.

Successful structural decoding is never mathematical authority.  Acceptance
requires primary CaDiCaL normalization followed by primary semantic LRAT
replay, and separately implemented normalization followed by separately
implemented semantic replay, over the exact public PHP(5,4) formula and the
candidate-parametric raw proof bytes.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import math
import os
from pathlib import PurePosixPath
import re
import stat
import sys
from types import ModuleType
from typing import Any


sys.dont_write_bytecode = True


SCHEMA_VERSION = 1
PACKAGE_ID = "proofgraph.sat.php54.repository-withheld"
PACKAGE_VERSION = "1.0.0"
DOMAIN = "proofgraph.sat.php54@1"
STATEMENT_KIND = "core/FormalStatement@1"
CANDIDATE_KIND = "proofgraph.sat.php54/RawLRATRefutation@1"
CAPSULE_TYPE = "proofgraph.php54-sat-lrat-result-capsule/1"
PRIMARY_CAPABILITY = "proofgraph.sat.php54.lrat.primary"
INDEPENDENT_CAPABILITY = "proofgraph.sat.php54.lrat.independent"
CLOSURE_CAPABILITY = "core.closure.validate"
AUDIT_CAPABILITY = "core.audit.dependency"
SOURCE_CITATION = "Finite pigeonhole principle PHP(5,4) repository-withheld calibration"
SOURCE_REVIEW_DATE = "2026-08-16"
CAPSULE_LICENSE = {
    "status": "repository license not declared",
    "use": "PHP(5,4) SAT/LRAT campaign calibration",
}
FORMULA_DIGEST = (
    "sha256:6dcaae62ca4bca5ec55200900c00656f826fd8bcb265f9d9feb417a5b93c319a"
)
FORMULA_BYTES = 437
SCOPE_TYPE = "exact-php-5-pigeons-4-holes-cnf-v1"
RAW_MEDIA_TYPE = "text/x-lrat;charset=us-ascii"
CADICAL_EXECUTABLE_DIGEST = (
    "sha256:dee047a017f871d7bc2613f6977852e205d04e96f578ae0a2fa86e5c5d5a3eeb"
)
EXECUTOR_AUTHORITY = (
    "sha256:c961f036e03addb01e56456de0943f149bd0527f7347f2b6b252aa8547ac9532"
)
EXECUTOR_INTERFACE = "core.campaign-executor/1"
ISOLATION_BACKEND = "linux-landlock-seccomp/1"
AUDIT_ENVIRONMENT_DIGEST = (
    "sha256:33d2602edc9365fef45a3af23789eff9c76f04b8444b2daa340c42420e624c50"
)
STDOUT_BYTES = b"s UNSATISFIABLE\n"
STDERR_BYTES = b""

MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_CANDIDATE_BYTES = 1_048_576
MAX_JSON_INTEGER_DIGITS = 20
SHA256_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
TOKEN_RE = re.compile(r"\A[a-z][a-z0-9_.-]{0,127}\Z")
UTC_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?Z\Z"
)

VERIFIER_PATH = "verify_result.py"
FLAT_PAYLOAD_PATHS = frozenset(
    {
        "acceptance-policy.json",
        "audit.json",
        "candidate-artifact.json",
        "candidate.lrat",
        "capsule.json",
        "dependency-closure.json",
        "evidence-edge.json",
        "instance.cnf",
        "problem.json",
        "producer-execution-receipt.json",
        "producer-isolation-receipt.json",
        "reproduction-lock.json",
        "root-claim.json",
        "route-subject.json",
        "statement-artifact.json",
        "toolchain-lock.json",
        "validation-independent-candidate.json",
        "validation-independent-statement.json",
        "validation-primary-candidate.json",
        "validation-primary-statement.json",
        "validator-lock.json",
        "validator-registry.json",
        "validator.py",
        VERIFIER_PATH,
    }
)
FROZEN_SAT_SOURCE_DIGESTS = {
    "proofgraph_sat/__init__.py": "sha256:43370d9b8a69c9cb9693144d660ddb8307bd6afb441d2da628ff710e889bf103",
    "proofgraph_sat/cadical.py": "sha256:38c3e52ae3e831fa4702c64debcf02fa2dfa23e3968d711370928dc2eadcc7b5",
    "proofgraph_sat/cadical_independent.py": "sha256:992ae13327b5623ca7e2e959f866f8a817734e07ffa6112fb378d550a72b263d",
    "proofgraph_sat/dimacs.py": "sha256:dc8cc8b30b675a1889100cae5bb405d4782a45839e59807e871bdc229de1b008",
    "proofgraph_sat/errors.py": "sha256:1e7ac58bd65d77241e82f056749ccb78df2d04ae06007fac95683c2c7274ae70",
    "proofgraph_sat/independent.py": "sha256:d48ac7f09d524d965ba1250a05da65bf16ff7bc6dabc09f66a5589a1db62705d",
    "proofgraph_sat/lrat.py": "sha256:36278a07cf982408476709b687f02359a64f39003ef7304bf9ed019333b43ed8",
    "proofgraph_sat/lrat_independent.py": "sha256:ab3c615bda83136a8556d0cc27223300a2797a113321da684d79b8fe85ebe459",
    "proofgraph_sat/lrat_models.py": "sha256:970f7652022e591305182047cad20735f0077da2309d38a87ff5fcdd6db05cd4",
    "proofgraph_sat/models.py": "sha256:8ad67f2ec45c6046b844722adb4e261a32d068a5881a56dd5c70f95cefbdc21b",
    "proofgraph_sat/sat.py": "sha256:d53df6be8d6d294a4603fcbb665c5fdf5d3a282d31a1497214b13f303a89b9e0",
    "proofgraph_sat/wire.py": "sha256:00e47ab94ddabb37f5051ce6024eda68acc4d72f8a015b53ddc9ae2b1ddccbfe",
}
PAYLOAD_PATHS = FLAT_PAYLOAD_PATHS | frozenset(FROZEN_SAT_SOURCE_DIGESTS)
CAPSULE_BOUND_PAYLOAD_PATHS = PAYLOAD_PATHS - {"capsule.json"}
ACTUAL_FILE_PATHS = PAYLOAD_PATHS | {"manifest.json"}
ACTUAL_DIRECTORY_PATHS = frozenset({"proofgraph_sat"})

PRIMARY_MODULE_PATHS = (
    "proofgraph_sat/__init__.py",
    "proofgraph_sat/cadical.py",
    "proofgraph_sat/dimacs.py",
    "proofgraph_sat/errors.py",
    "proofgraph_sat/independent.py",
    "proofgraph_sat/lrat.py",
    "proofgraph_sat/lrat_models.py",
    "proofgraph_sat/models.py",
    "proofgraph_sat/sat.py",
    "proofgraph_sat/wire.py",
)
INDEPENDENT_MODULE_PATHS = (
    "proofgraph_sat/__init__.py",
    "proofgraph_sat/cadical_independent.py",
    "proofgraph_sat/errors.py",
    "proofgraph_sat/lrat_independent.py",
    "proofgraph_sat/lrat_models.py",
)
MODULE_LOAD_ORDER = (
    ("proofgraph_sat", "proofgraph_sat/__init__.py", True),
    ("proofgraph_sat.errors", "proofgraph_sat/errors.py", False),
    ("proofgraph_sat.wire", "proofgraph_sat/wire.py", False),
    ("proofgraph_sat.models", "proofgraph_sat/models.py", False),
    ("proofgraph_sat.dimacs", "proofgraph_sat/dimacs.py", False),
    ("proofgraph_sat.independent", "proofgraph_sat/independent.py", False),
    ("proofgraph_sat.sat", "proofgraph_sat/sat.py", False),
    ("proofgraph_sat.lrat_models", "proofgraph_sat/lrat_models.py", False),
    ("proofgraph_sat.cadical", "proofgraph_sat/cadical.py", False),
    ("proofgraph_sat.lrat", "proofgraph_sat/lrat.py", False),
    (
        "proofgraph_sat.cadical_independent",
        "proofgraph_sat/cadical_independent.py",
        False,
    ),
    (
        "proofgraph_sat.lrat_independent",
        "proofgraph_sat/lrat_independent.py",
        False,
    ),
)

SCOPE_PAYLOAD = {
    "clause_count": 45,
    "formula_payload_digest": FORMULA_DIGEST,
    "hole_count": 4,
    "pigeon_count": 5,
    "schema_version": 1,
    "scope_type": SCOPE_TYPE,
    "variable_count": 20,
}

MANIFEST_KEYS = frozenset(
    {
        "schema_version",
        "digest",
        "subject_digest",
        "problem_id",
        "problem_version",
        "problem_manifest_digest",
        "problem_specification_hash",
        "acceptance_policy_digest",
        "toolchain_digest",
        "required_platform",
        "files",
        "commands",
        "provenance",
        "citation",
        "license",
    }
)
BUNDLE_FILE_KEYS = frozenset(
    {"schema_version", "path", "payload_digest", "size_bytes", "media_type", "executable"}
)
BUNDLE_COMMAND_KEYS = frozenset(
    {
        "schema_version",
        "command_digest",
        "level",
        "argv",
        "executable_digest",
        "cwd",
        "expected_exit_code",
        "timeout_seconds",
        "memory_bytes",
        "process_limit",
    }
)
CAPSULE_KEYS = frozenset(
    {
        "schema_version",
        "digest",
        "type",
        "authority",
        "route",
        "producer_command",
        "producer_action",
        "producer_receipt_digest",
        "producer_execution_receipt_digest",
        "payload_digests",
        "commands",
        "citation",
        "license",
    }
)
AUTHORITY_KEYS = frozenset(
    {
        "problem_id",
        "problem_version",
        "problem_manifest_digest",
        "problem_specification_hash",
        "acceptance_policy_digest",
        "validator_registry_digest",
        "validator_lock_digest",
        "reproduction_lock_digest",
        "toolchain_lock_digest",
        "toolchain_digest",
        "domain_pack_and_version",
        "primary_capability",
        "primary_validator_digest",
        "primary_implementation_digest",
        "primary_toolchain_digest",
        "independent_capability",
        "independent_validator_digest",
        "independent_implementation_digest",
        "independent_toolchain_digest",
        "closure_validator_digest",
        "closure_implementation_digest",
        "closure_toolchain_digest",
        "audit_validator_digest",
        "audit_implementation_digest",
        "audit_toolchain_digest",
        "audit_environment_digest",
        "result_runner_digest",
        "result_implementation_digest",
        "result_toolchain_digest",
        "campaign_plan_digest",
        "campaign_spec_digest",
        "command_spec_digest",
        "node_spec_digest",
        "execution_policy_digest",
        "tool_and_model_policy_digest",
        "executor_authority_digest",
        "cadical_executable_digest",
    }
)
ROUTE_BINDING_KEYS = frozenset(
    {
        "status",
        "edge_kind",
        "candidate_kind",
        "statement_artifact_digest",
        "candidate_artifact_digest",
        "root_claim_digest",
        "evidence_edge_digest",
        "dependency_closure_digest",
        "route_subject_digest",
        "primary_statement_validation_digest",
        "primary_candidate_validation_digest",
        "independent_statement_validation_digest",
        "independent_candidate_validation_digest",
        "audit_digest",
    }
)
CAPSULE_COMMAND_KEYS = frozenset(
    {"python_executable_digest", "result_command_digest"}
)

SCOPE_KEYS = frozenset(
    {"schema_version", "domain_pack_and_version", "normalized_scope_digest", "scope_payload"}
)
ARTIFACT_KEYS = frozenset(
    {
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
)
CLAIM_KEYS = frozenset(
    {"schema_version", "claim_digest", "problem_version", "kind", "statement_artifact_digest", "logical_scope"}
)
EDGE_KEYS = frozenset(
    {"schema_version", "edge_digest", "kind", "parent_claim_digest", "child_claim_digests", "evidence_artifact_digests"}
)
DEPENDENCY_KEYS = frozenset(
    {"schema_version", "digest", "root_claim_digest", "claim_digests", "edge_digests", "artifact_digests", "child_closure_digests"}
)
ROUTE_KEYS = frozenset(
    {"schema_version", "digest", "problem_manifest_digest", "claim_digest", "logical_scope", "derived_status", "supporting_edge_digest", "dependency_closure_digest", "acceptance_policy_digest", "closure_validator_digest"}
)
VALIDATION_KEYS = frozenset(
    {"schema_version", "digest", "artifact_digest", "validator_digest", "logical_scope", "result", "supported_trust_classification", "toolchain_digest", "acceptance_policy_digest", "timestamp"}
)
AUDIT_KEYS = frozenset(
    {"schema_version", "digest", "subject_digest", "acceptance_policy_digest", "check_results", "findings", "result", "auditor_digest", "toolchain_digest", "environment_digest", "timestamp"}
)
AUDIT_CHECK_KEYS = frozenset(
    {
        "schema_version",
        "check",
        "passed",
        "root_claim_digest",
        "edge_digest",
        "artifact_digests",
        "producer_isolation_receipt_digest",
        "producer_execution_receipt_digest",
    }
)

PRODUCER_RECEIPT_KEYS = frozenset(
    {
        "schema_version", "digest", "classification", "campaign_plan_digest",
        "campaign_spec_digest", "command_spec_digest", "node_spec_digest",
        "attempt_id", "execution_receipt_digest", "execution_policy_digest",
        "executor_authority_digest", "tool_and_model_policy_digest",
        "input_artifact_digests", "declared_problem_inputs", "executable_source",
        "executable_alias", "executable_digest", "resolved_executable_path",
        "raw_exit_status", "raw_exit_code", "expected_exit_code", "timed_out",
        "network_policy", "filesystem_policy", "repository_package_withheld",
        "ambient_runtime_content_frozen", "originality_claimed", "issued_at",
    }
)
DECLARED_INPUT_KEYS = frozenset(
    {"role", "artifact_kind", "artifact_digest", "artifact_envelope_digest", "payload_digest", "relative_path", "classification"}
)
EXECUTION_RECEIPT_KEYS = frozenset(
    {
        "schema_version", "digest", "campaign_plan_digest", "attempt_id",
        "terminal_event_digest", "execution_policy_digest",
        "executor_authority_digest", "executor_interface_version",
        "isolation_backend", "exit_status", "stdout_digest",
        "stdout_byte_length", "stderr_digest", "stderr_byte_length",
        "output_digests", "output_byte_lengths", "output_relative_paths",
        "aggregate_output_bytes", "cache_hit", "issued_at",
    }
)

NODE_COMMAND_KEYS = frozenset(
    {"schema_version", "digest", "strategy_id", "node_spec", "executable_alias", "executable_source", "executable_digest", "argv_template", "environment", "declared_problem_inputs", "outputs", "expected_exit_code"}
)
NODE_SPEC_KEYS = frozenset(
    {"schema_version", "id", "version", "implementation_digest", "domain_pack_and_version", "input_types", "output_types", "deterministic", "resource_limits", "network_policy", "required_validation_capabilities", "retry_policy", "toolchain_digest"}
)
DECLARED_INPUT_SPEC_KEYS = frozenset(
    {"role", "artifact_kind", "artifact_digest", "relative_path", "classification"}
)
NODE_OUTPUT_KEYS = frozenset(
    {"role", "artifact_kind", "relative_path", "media_type"}
)
PRODUCER_ACTION_KEYS = frozenset(
    {
        "schema_version",
        "action_digest",
        "campaign_plan_digest",
        "campaign_spec_digest",
        "root_claim_digest",
        "command_spec_digest",
        "node_spec_digest",
        "strategy_id",
        "expected_edge_kind",
        "root_leverage",
        "probability_of_progress",
        "checkability",
        "information_gain",
        "reuse_value",
        "diversity_bonus",
        "expected_cost",
        "correlation_penalty",
    }
)


class ReplayFailure(ValueError):
    """Closed failure for malformed, incomplete, or inconsistent replay input."""


def canonical(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8", errors="strict")
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise ReplayFailure("value is not canonical JSON") from exc


def same_json(observed: object, expected: object) -> bool:
    """Compare JSON values without Python's bool/int/float equality aliases."""

    return canonical(observed) == canonical(expected)


def digest(payload: bytes) -> str:
    if type(payload) is not bytes:
        raise ReplayFailure("digest input is not exact bytes")
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def require_digest(value: object, label: str) -> str:
    if type(value) is not str or SHA256_RE.fullmatch(value) is None:
        raise ReplayFailure(f"{label} is not a canonical SHA-256 digest")
    return value


def require_text(value: object, label: str) -> str:
    if type(value) is not str or not value or value.strip() != value or "\x00" in value:
        raise ReplayFailure(f"{label} is not a nonempty trimmed string")
    return value


def require_token(value: object, label: str) -> str:
    if type(value) is not str or TOKEN_RE.fullmatch(value) is None:
        raise ReplayFailure(f"{label} is not a canonical lowercase token")
    return value


def require_keys(value: object, expected: frozenset[str], label: str) -> dict[str, Any]:
    if type(value) is not dict or frozenset(value) != expected:
        raise ReplayFailure(f"{label} has an inexact schema")
    return value


def require_schema(value: dict[str, Any], label: str) -> None:
    if type(value.get("schema_version")) is not int or value["schema_version"] != 1:
        raise ReplayFailure(f"{label}.schema_version is not exact integer one")


def require_utc(value: object, label: str) -> datetime:
    if type(value) is not str or UTC_RE.fullmatch(value) is None:
        raise ReplayFailure(f"{label} is not an RFC 3339 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ReplayFailure(f"{label} is not a valid timestamp") from exc
    if parsed.tzinfo != timezone.utc:
        raise ReplayFailure(f"{label} is not UTC")
    return parsed


def strict_json_bytes(payload: bytes, label: str) -> Any:
    if type(payload) is not bytes or not payload or len(payload) > MAX_FILE_BYTES:
        raise ReplayFailure(f"{label} violates the JSON byte boundary")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if type(key) is not str or key in result:
                raise ReplayFailure(f"{label} repeats an object key")
            result[key] = value
        return result

    def integer(token: str) -> int:
        digits = token[1:] if token.startswith("-") else token
        if len(digits) > MAX_JSON_INTEGER_DIGITS:
            raise ReplayFailure(f"{label} contains an oversized integer")
        return int(token)

    def floating(token: str) -> float:
        if len(token) > 64:
            raise ReplayFailure(f"{label} contains an oversized float")
        value = float(token)
        if not math.isfinite(value):
            raise ReplayFailure(f"{label} contains a non-finite float")
        return value

    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_int=integer,
            parse_float=floating,
            parse_constant=lambda token: (_ for _ in ()).throw(
                ReplayFailure(f"{label} contains {token}")
            ),
        )
    except ReplayFailure:
        raise
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ReplayFailure(f"{label} is not strict JSON") from exc
    if canonical(value) != payload:
        raise ReplayFailure(f"{label} is not exact canonical JSON")
    return value


def object_from(payloads: dict[str, bytes], path: str) -> dict[str, Any]:
    value = strict_json_bytes(payloads[path], path)
    if type(value) is not dict:
        raise ReplayFailure(f"{path} must contain one object")
    return value


def identity(
    value: dict[str, Any], field: str, expected_keys: frozenset[str], label: str
) -> str:
    require_keys(value, expected_keys, label)
    require_schema(value, label)
    declared = require_digest(value.get(field), f"{label}.{field}")
    material = dict(value)
    del material[field]
    if digest(canonical(material)) != declared:
        raise ReplayFailure(f"{label} identity differs from canonical content")
    return declared


def record_digest(value: dict[str, Any], field: str = "digest") -> str:
    if type(value) is not dict or field not in value:
        raise ReplayFailure("record digest material is malformed")
    material = dict(value)
    del material[field]
    return digest(canonical(material))


def descriptor_digest(kind: str, fields: dict[str, Any]) -> str:
    return digest(
        canonical({"descriptor_type": kind, "descriptor_version": 1, **fields})
    )


def file_set_digest(paths: dict[str, bytes]) -> str:
    if not paths:
        raise ReplayFailure("exact file set must not be empty")
    transcript = bytearray(b"ProofGraph exact file set\x00v1\x00")
    for path in sorted(paths):
        encoded = path.encode("utf-8")
        payload = paths[path]
        transcript.extend(len(encoded).to_bytes(8, "big"))
        transcript.extend(encoded)
        transcript.extend(len(payload).to_bytes(8, "big"))
        transcript.extend(payload)
    return digest(bytes(transcript))


def _safe_relative(path: object, label: str) -> str:
    if type(path) is not str or not path or "\\" in path or "\x00" in path:
        raise ReplayFailure(f"{label} is not a safe relative path")
    selected = PurePosixPath(path)
    if (
        selected.is_absolute()
        or selected.as_posix() != path
        or path == "."
        or any(part in {"", ".", ".."} for part in selected.parts)
    ):
        raise ReplayFailure(f"{label} is not a canonical relative path")
    return path


def _canonical_absolute(path: object, label: str) -> str:
    if type(path) is not str or not path or "\\" in path or "\x00" in path:
        raise ReplayFailure(f"{label} is not a canonical absolute path")
    selected = PurePosixPath(path)
    if (
        not selected.is_absolute()
        or selected.as_posix() != path
        or any(part in {"", ".", ".."} for part in selected.parts[1:])
    ):
        raise ReplayFailure(f"{label} is not a canonical absolute path")
    return path


def _read_exact_regular_file(path: str) -> bytes:
    if path not in ACTUAL_FILE_PATHS:
        raise ReplayFailure("attempted to read outside the closed bundle")
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ReplayFailure(f"bundle file is missing or unsafe: {path}") from exc
    try:
        before = os.fstat(descriptor)
        maximum = MAX_CANDIDATE_BYTES if path == "candidate.lrat" else MAX_FILE_BYTES
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= maximum:
            raise ReplayFailure(f"bundle file violates its type/size boundary: {path}")
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 64 * 1024))
            if not chunk:
                raise ReplayFailure(f"bundle file changed while reading: {path}")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise ReplayFailure(f"bundle file grew while reading: {path}")
        after = os.fstat(descriptor)
        if (
            before.st_dev != after.st_dev
            or before.st_ino != after.st_ino
            or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns
        ):
            raise ReplayFailure(f"bundle file changed while reading: {path}")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def require_exact_inventory() -> dict[str, bytes]:
    files: set[str] = set()
    directories: set[str] = set()
    try:
        for root, dirnames, filenames in os.walk(".", topdown=True, followlinks=False):
            relative_root = PurePosixPath(root).as_posix()
            if relative_root == ".":
                relative_root = ""
            for name in tuple(dirnames):
                path = f"{relative_root}/{name}" if relative_root else name
                if os.path.islink(path):
                    raise ReplayFailure("bundle contains a symbolic-link directory")
                metadata = os.stat(path, follow_symlinks=False)
                if not stat.S_ISDIR(metadata.st_mode):
                    raise ReplayFailure("bundle contains a non-directory tree entry")
                directories.add(path)
            for name in filenames:
                path = f"{relative_root}/{name}" if relative_root else name
                if os.path.islink(path):
                    raise ReplayFailure("bundle contains a symbolic-link file")
                metadata = os.stat(path, follow_symlinks=False)
                if not stat.S_ISREG(metadata.st_mode):
                    raise ReplayFailure("bundle contains a special file")
                files.add(path)
    except ReplayFailure:
        raise
    except OSError as exc:
        raise ReplayFailure("could not enumerate the exact bundle tree") from exc
    if directories != ACTUAL_DIRECTORY_PATHS or files != ACTUAL_FILE_PATHS:
        raise ReplayFailure("bundle has undeclared, missing, or nested entries")
    return {path: _read_exact_regular_file(path) for path in sorted(files)}


def expected_scope() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "domain_pack_and_version": DOMAIN,
        "normalized_scope_digest": digest(canonical(SCOPE_PAYLOAD)),
        "scope_payload": SCOPE_PAYLOAD,
    }


def validate_capsule(
    payloads: dict[str, bytes],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    capsule = object_from(payloads, "capsule.json")
    identity(capsule, "digest", CAPSULE_KEYS, "result capsule")
    if capsule["type"] != CAPSULE_TYPE:
        raise ReplayFailure("result capsule type is unsupported")
    authority = require_keys(capsule["authority"], AUTHORITY_KEYS, "capsule authority")
    route = require_keys(capsule["route"], ROUTE_BINDING_KEYS, "capsule route")
    commands = require_keys(capsule["commands"], CAPSULE_COMMAND_KEYS, "capsule commands")
    if (
        authority["problem_id"] != PACKAGE_ID
        or authority["problem_version"] != PACKAGE_VERSION
        or authority["domain_pack_and_version"] != DOMAIN
        or authority["primary_capability"] != PRIMARY_CAPABILITY
        or authority["independent_capability"] != INDEPENDENT_CAPABILITY
        or authority["executor_authority_digest"] != EXECUTOR_AUTHORITY
        or authority["cadical_executable_digest"] != CADICAL_EXECUTABLE_DIGEST
    ):
        raise ReplayFailure("capsule authority names a different campaign boundary")
    digest_authority_fields = AUTHORITY_KEYS - {
        "problem_id",
        "problem_version",
        "domain_pack_and_version",
        "primary_capability",
        "independent_capability",
    }
    for name in digest_authority_fields:
        require_digest(authority[name], f"capsule authority {name}")
    if (
        authority["primary_validator_digest"]
        == authority["independent_validator_digest"]
        or authority["primary_implementation_digest"]
        == authority["independent_implementation_digest"]
    ):
        raise ReplayFailure("capsule collapses the primary and independent routes")
    if route["status"] != "disproved" or route["edge_kind"] != "refutes" or route[
        "candidate_kind"
    ] != CANDIDATE_KIND:
        raise ReplayFailure("capsule route has the wrong claim polarity")
    for name in ROUTE_BINDING_KEYS - {"status", "edge_kind", "candidate_kind"}:
        require_digest(route[name], f"capsule route {name}")
    for name in CAPSULE_COMMAND_KEYS:
        require_digest(commands[name], f"capsule commands {name}")
    require_digest(capsule["producer_receipt_digest"], "capsule producer receipt")
    require_digest(
        capsule["producer_execution_receipt_digest"],
        "capsule producer execution receipt",
    )
    payload_digests = capsule["payload_digests"]
    if (
        type(payload_digests) is not dict
        or set(payload_digests) != CAPSULE_BOUND_PAYLOAD_PATHS
    ):
        raise ReplayFailure("capsule payload digest inventory is inexact")
    for path in sorted(CAPSULE_BOUND_PAYLOAD_PATHS):
        if payload_digests[path] != digest(payloads[path]):
            raise ReplayFailure(f"capsule payload binding differs: {path}")
    citation = require_keys(
        capsule["citation"], frozenset({"citation"}), "capsule citation"
    )
    license_record = require_keys(
        capsule["license"], frozenset({"status", "use"}), "capsule license"
    )
    if citation["citation"] != SOURCE_CITATION or not same_json(
        license_record, CAPSULE_LICENSE
    ):
        raise ReplayFailure("capsule citation/license differs from the exact package")
    return capsule, authority, route, commands


def validate_formula(payload: bytes) -> None:
    if len(payload) != FORMULA_BYTES or digest(payload) != FORMULA_DIGEST:
        raise ReplayFailure("formula bytes differ from the exact public PHP(5,4) input")
    if not payload.endswith(b"\n") or b"\r" in payload or b"\t" in payload:
        raise ReplayFailure("formula is not canonical ASCII/LF DIMACS")
    lines = payload[:-1].split(b"\n")
    if len(lines) != 46 or lines[0] != b"p cnf 20 45":
        raise ReplayFailure("formula header or clause count differs")

    def literal(token: bytes, label: str) -> int:
        negative = token.startswith(b"-")
        digits = token[1:] if negative else token
        if (
            not digits
            or any(value < 48 or value > 57 for value in digits)
            or (len(digits) > 1 and digits[0] == 48)
        ):
            raise ReplayFailure(f"{label} is not a canonical literal")
        value = int(digits)
        if not 1 <= value <= 20:
            raise ReplayFailure(f"{label} is outside variables 1..20")
        return -value if negative else value

    observed: list[tuple[int, ...]] = []
    for ordinal, line in enumerate(lines[1:], start=1):
        if not line.endswith(b" 0") or b"  " in line:
            raise ReplayFailure(f"formula clause {ordinal} is noncanonical")
        tokens = line[:-2].split(b" ")
        if not tokens or any(not token for token in tokens):
            raise ReplayFailure(f"formula clause {ordinal} is malformed")
        clause = tuple(literal(token, f"formula clause {ordinal}") for token in tokens)
        if len(clause) != len(set(clause)) or any(-item in clause for item in clause):
            raise ReplayFailure(f"formula clause {ordinal} is degenerate")
        observed.append(clause)
    expected: list[tuple[int, ...]] = []
    for hole in range(4):
        for first in range(5):
            for second in range(first + 1, 5):
                expected.append((-(4 * first + hole + 1), -(4 * second + hole + 1)))
    for pigeon in range(5):
        expected.append(tuple(4 * pigeon + hole + 1 for hole in range(3, -1, -1)))
    if observed != expected:
        raise ReplayFailure("formula clauses differ from exact PHP(5,4)")


def validate_artifacts(
    payloads: dict[str, bytes],
    authority: dict[str, Any],
    route: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    scope = expected_scope()
    statement = object_from(payloads, "statement-artifact.json")
    statement_id = identity(
        statement, "artifact_digest", ARTIFACT_KEYS, "statement Artifact"
    )
    expected_statement_trust = {
        "acceptance_policy_digest": authority["acceptance_policy_digest"],
        "semantic_fingerprint": authority["problem_specification_hash"],
    }
    expected_statement_provenance = {
        "package_id": PACKAGE_ID,
        "semantic_fingerprint": authority["problem_specification_hash"],
        "semantic_role": "root_statement",
    }
    if (
        statement_id != route["statement_artifact_digest"]
        or statement["payload_digest"] != FORMULA_DIGEST
        or statement["kind"] != STATEMENT_KIND
        or statement["problem_version"] != PACKAGE_VERSION
        or statement["domain_pack_and_version"] != DOMAIN
        or not same_json(statement["logical_scope"], scope)
        or statement["producer_attempt"] != "semantic-lock"
        or not same_json(statement["parent_artifact_digests"], [])
        or not same_json(
            statement["declared_trust_requirements"], expected_statement_trust
        )
        or not same_json(statement["provenance"], expected_statement_provenance)
        or statement["media_type"] != "text/x-dimacs"
        or statement["payload_digest"] != digest(payloads["instance.cnf"])
    ):
        raise ReplayFailure("statement Artifact differs from the exact public formula")

    candidate = object_from(payloads, "candidate-artifact.json")
    candidate_id = identity(
        candidate, "artifact_digest", ARTIFACT_KEYS, "candidate Artifact"
    )
    receipt = object_from(payloads, "producer-isolation-receipt.json")
    provenance = require_keys(
        candidate["provenance"],
        frozenset(
            {
                "campaign_plan_digest",
                "command_spec_digest",
                "producer_attempt",
                "node_spec_digest",
                "quarantined_payload_digest",
                "selected_action_digest",
                "output_role",
            }
        ),
        "candidate provenance",
    )
    require_digest(provenance["selected_action_digest"], "candidate selected action")
    expected_capabilities = sorted((PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY))
    if (
        candidate_id != route["candidate_artifact_digest"]
        or candidate["payload_digest"] != digest(payloads["candidate.lrat"])
        or candidate["kind"] != CANDIDATE_KIND
        or candidate["problem_version"] != PACKAGE_VERSION
        or candidate["domain_pack_and_version"] != DOMAIN
        or not same_json(candidate["logical_scope"], scope)
        or candidate["producer_attempt"] != receipt.get("attempt_id")
        or not same_json(candidate["parent_artifact_digests"], [statement_id])
        or not same_json(
            candidate["declared_trust_requirements"],
            {"required_validation_capabilities": expected_capabilities},
        )
        or provenance["campaign_plan_digest"] != receipt.get("campaign_plan_digest")
        or provenance["command_spec_digest"] != receipt.get("command_spec_digest")
        or provenance["producer_attempt"] != receipt.get("attempt_id")
        or provenance["node_spec_digest"] != receipt.get("node_spec_digest")
        or provenance["quarantined_payload_digest"] != candidate["payload_digest"]
        or provenance["output_role"] != "candidate"
        or candidate["media_type"] != RAW_MEDIA_TYPE
    ):
        raise ReplayFailure("candidate Artifact authority or provenance differs")
    return statement, candidate, scope


def expected_execution_policy_digest() -> str:
    value = {
        "schema_version": 1,
        "digest": "",
        "mode": "production",
        "executor_authority_digest": EXECUTOR_AUTHORITY,
        "executor_interface_version": EXECUTOR_INTERFACE,
        "isolation_backend": ISOLATION_BACKEND,
        "max_stdout_bytes": 1024,
        "max_stderr_bytes": 4096,
        "max_output_file_bytes": MAX_CANDIDATE_BYTES,
        "max_aggregate_output_bytes": MAX_CANDIDATE_BYTES,
        "max_output_entries": 1,
    }
    return record_digest(value)


def validate_producer_command(
    value: object,
    *,
    statement: dict[str, Any],
    authority: dict[str, Any],
) -> dict[str, Any]:
    command = require_keys(value, NODE_COMMAND_KEYS, "producer command")
    command_id = identity(command, "digest", NODE_COMMAND_KEYS, "producer command")
    node = require_keys(command["node_spec"], NODE_SPEC_KEYS, "producer NodeSpec")
    require_schema(node, "producer NodeSpec")
    node_digest = digest(canonical(node))
    declared_inputs = command["declared_problem_inputs"]
    outputs = command["outputs"]
    if type(declared_inputs) is not list or len(declared_inputs) != 1:
        raise ReplayFailure("producer command must declare one formula input")
    if type(outputs) is not list or len(outputs) != 1:
        raise ReplayFailure("producer command must declare one candidate output")
    declared = require_keys(
        declared_inputs[0], DECLARED_INPUT_SPEC_KEYS, "producer declared input"
    )
    output = require_keys(outputs[0], NODE_OUTPUT_KEYS, "producer output")
    expected_capabilities = sorted((PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY))
    formula_path = f"../inputs/0000-{FORMULA_DIGEST[7:]}.bin"
    if (
        command_id != authority["command_spec_digest"]
        or node_digest != authority["node_spec_digest"]
        or command["strategy_id"] != "php54.cadical.raw_lrat"
        or command["executable_alias"] != "sealed-cadical"
        or command["executable_source"] != "sealed_external"
        or command["executable_digest"] != CADICAL_EXECUTABLE_DIGEST
        or not same_json(
            command["argv_template"],
            [
                "sealed-cadical",
                "--strict",
                "--lrat",
                "--no-binary",
                "--factor=false",
                "--seed=0",
                "{formula}",
                "../output/candidate.lrat",
            ],
        )
        or not same_json(command["environment"], {})
        or type(command["expected_exit_code"]) is not int
        or command["expected_exit_code"] != 20
        or not same_json(
            node,
            {
                "schema_version": 1,
                "id": "php54-cadical-native-lrat",
                "version": "2",
                "implementation_digest": CADICAL_EXECUTABLE_DIGEST,
                "domain_pack_and_version": DOMAIN,
                "input_types": [STATEMENT_KIND],
                "output_types": [CANDIDATE_KIND],
                "deterministic": True,
                "resource_limits": {
                    "memory_bytes": 536_870_912,
                    "process_limit": 1,
                    "wall_seconds": 30,
                },
                "network_policy": {"mode": "disabled"},
                "required_validation_capabilities": expected_capabilities,
                "retry_policy": {"max_attempts": 1},
                "toolchain_digest": authority["toolchain_digest"],
            },
        )
        or not same_json(
            declared,
            {
                "role": "formula",
                "artifact_kind": STATEMENT_KIND,
                "artifact_digest": statement["artifact_digest"],
                "relative_path": formula_path,
                "classification": "declared_problem_input",
            },
        )
        or not same_json(
            output,
            {
                "role": "candidate",
                "artifact_kind": CANDIDATE_KIND,
                "relative_path": "candidate.lrat",
                "media_type": RAW_MEDIA_TYPE,
            },
        )
    ):
        raise ReplayFailure("producer command differs from the exact CaDiCaL contract")
    return command


def validate_receipts(
    payloads: dict[str, bytes],
    *,
    capsule: dict[str, Any],
    authority: dict[str, Any],
    statement: dict[str, Any],
    candidate: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], datetime]:
    execution = object_from(payloads, "producer-execution-receipt.json")
    execution_id = identity(
        execution,
        "digest",
        EXECUTION_RECEIPT_KEYS,
        "CampaignExecutionReceipt",
    )
    receipt = object_from(payloads, "producer-isolation-receipt.json")
    receipt_id = identity(
        receipt, "digest", PRODUCER_RECEIPT_KEYS, "ProducerIsolationReceiptV2"
    )
    execution_time = require_utc(execution["issued_at"], "execution receipt issued_at")
    receipt_time = require_utc(receipt["issued_at"], "producer receipt issued_at")
    candidate_payload = payloads["candidate.lrat"]
    expected_policy = expected_execution_policy_digest()
    if (
        execution_id != capsule["producer_execution_receipt_digest"]
        or execution["campaign_plan_digest"] != authority["campaign_plan_digest"]
        or execution["attempt_id"] != receipt["attempt_id"]
        or execution["execution_policy_digest"] != expected_policy
        or execution["execution_policy_digest"] != authority["execution_policy_digest"]
        or execution["executor_authority_digest"] != EXECUTOR_AUTHORITY
        or execution["executor_interface_version"] != EXECUTOR_INTERFACE
        or execution["isolation_backend"] != ISOLATION_BACKEND
        or execution["exit_status"] != "failed"
        or execution["stdout_digest"] != digest(STDOUT_BYTES)
        or type(execution["stdout_byte_length"]) is not int
        or execution["stdout_byte_length"] != len(STDOUT_BYTES)
        or execution["stderr_digest"] != digest(STDERR_BYTES)
        or type(execution["stderr_byte_length"]) is not int
        or execution["stderr_byte_length"] != 0
        or not same_json(execution["output_digests"], [digest(candidate_payload)])
        or not same_json(
            execution["output_byte_lengths"], [len(candidate_payload)]
        )
        or not same_json(execution["output_relative_paths"], ["candidate.lrat"])
        or type(execution["aggregate_output_bytes"]) is not int
        or execution["aggregate_output_bytes"] != len(candidate_payload)
        or execution["cache_hit"] is not False
        or execution_time != receipt_time
    ):
        raise ReplayFailure("CampaignExecutionReceipt differs from raw failed/20 output")
    require_digest(execution["terminal_event_digest"], "execution terminal event")

    bindings = receipt["declared_problem_inputs"]
    if type(bindings) is not list or len(bindings) != 1:
        raise ReplayFailure("producer receipt must bind exactly one formula input")
    binding = require_keys(bindings[0], DECLARED_INPUT_KEYS, "producer input binding")
    expected_binding = {
        "role": "formula",
        "artifact_kind": STATEMENT_KIND,
        "artifact_digest": statement["artifact_digest"],
        "artifact_envelope_digest": digest(payloads["statement-artifact.json"]),
        "payload_digest": FORMULA_DIGEST,
        "relative_path": f"../inputs/0000-{FORMULA_DIGEST[7:]}.bin",
        "classification": "declared_problem_input",
    }
    if (
        receipt_id != capsule["producer_receipt_digest"]
        or receipt["classification"] != "repository_withheld"
        or receipt["campaign_plan_digest"] != authority["campaign_plan_digest"]
        or receipt["campaign_spec_digest"] != authority["campaign_spec_digest"]
        or receipt["command_spec_digest"] != authority["command_spec_digest"]
        or receipt["node_spec_digest"] != authority["node_spec_digest"]
        or receipt["execution_receipt_digest"] != execution_id
        or receipt["execution_policy_digest"] != expected_policy
        or receipt["executor_authority_digest"] != EXECUTOR_AUTHORITY
        or receipt["tool_and_model_policy_digest"]
        != digest(canonical({"models": []}))
        or receipt["tool_and_model_policy_digest"]
        != authority["tool_and_model_policy_digest"]
        or not same_json(
            receipt["input_artifact_digests"], [statement["artifact_digest"]]
        )
        or not same_json(binding, expected_binding)
        or receipt["executable_source"] != "sealed_external"
        or receipt["executable_alias"] != "sealed-cadical"
        or receipt["executable_digest"] != CADICAL_EXECUTABLE_DIGEST
        or _canonical_absolute(
            receipt["resolved_executable_path"], "producer executable path"
        )
        != receipt["resolved_executable_path"]
        or receipt["raw_exit_status"] != "failed"
        or type(receipt["raw_exit_code"]) is not int
        or receipt["raw_exit_code"] != 20
        or type(receipt["expected_exit_code"]) is not int
        or receipt["expected_exit_code"] != 20
        or receipt["timed_out"] is not False
        or receipt["network_policy"] != "disabled"
        or receipt["filesystem_policy"] != "sealed-production-runtime-v1"
        or receipt["repository_package_withheld"] is not True
        or receipt["ambient_runtime_content_frozen"] is not False
        or receipt["originality_claimed"] is not False
        or candidate["producer_attempt"] != receipt["attempt_id"]
    ):
        raise ReplayFailure("ProducerIsolationReceiptV2 authority or raw exit differs")
    return receipt, execution, receipt_time


def _validator_entry(value: object, label: str) -> dict[str, Any]:
    selected = require_keys(
        value,
        frozenset(
            {
                "capability",
                "validator_digest",
                "implementation_digest",
                "toolchain_digest",
                "supported_trust_classification",
            }
        ),
        label,
    )
    require_text(selected["capability"], f"{label}.capability")
    for name in ("validator_digest", "implementation_digest", "toolchain_digest"):
        require_digest(selected[name], f"{label}.{name}")
    if selected["supported_trust_classification"] != "external_checked":
        raise ReplayFailure(f"{label} has the wrong trust classification")
    return selected


def _reproducer_entry(value: object, label: str) -> dict[str, Any]:
    selected = require_keys(
        value,
        frozenset(
            {
                "level",
                "runner_digest",
                "allowed_command_digests",
                "implementation_digest",
                "toolchain_digest",
            }
        ),
        label,
    )
    if selected["level"] != "result_verification":
        raise ReplayFailure(f"{label} has a non-result level")
    for name in ("runner_digest", "implementation_digest", "toolchain_digest"):
        require_digest(selected[name], f"{label}.{name}")
    commands = selected["allowed_command_digests"]
    if type(commands) is not list or len(commands) != 1:
        raise ReplayFailure(f"{label} must allow one result command")
    require_digest(commands[0], f"{label}.allowed command")
    return selected


def _validate_validator_command(
    command: object,
    *,
    route_name: str,
    payloads: dict[str, bytes],
    toolchain_digest: str,
    python_digest: str,
) -> dict[str, Any]:
    keys = frozenset(
        {
            "schema_version",
            "digest",
            "stage",
            "stage_implementation_digest",
            "stage_toolchain_digest",
            "executable_alias",
            "executable_digest",
            "argv_template",
            "input_layout",
            "fixed_input_digests",
            "dynamic_input_roles",
            "required_upstream_bindings",
            "passive_input_roles",
            "result_channel",
            "result_protocol",
            "expected_exit_code",
            "environment",
            "resource_limits",
            "network_policy",
        }
    )
    selected = require_keys(command, keys, f"{route_name} validator command")
    identity(selected, "digest", keys, f"{route_name} validator command")
    route_paths = (
        PRIMARY_MODULE_PATHS if route_name == "primary" else INDEPENDENT_MODULE_PATHS
    )
    layout = {
        "artifact_envelope": "candidate-artifact.json",
        "artifact_payload": "candidate.lrat",
        "problem_input": "instance.cnf",
        "statement_envelope": "statement-artifact.json",
        "validator_program": "validator.py",
    }
    fixed = {"validator_program": digest(payloads["validator.py"])}
    passive: list[str] = []
    for index, path in enumerate(route_paths):
        role = f"semantic_module_{index:02d}"
        layout[role] = path
        fixed[role] = digest(payloads[path])
        passive.append(role)
    dynamic = sorted(
        ("artifact_envelope", "artifact_payload", "problem_input", "statement_envelope")
    )
    expected = {
        "stage": "artifact_binding",
        "stage_implementation_digest": digest(payloads["validator.py"]),
        "stage_toolchain_digest": toolchain_digest,
        "executable_alias": "python3",
        "executable_digest": python_digest,
        "argv_template": [
            "python3",
            "-I",
            "-S",
            "{validator_program}",
            route_name,
            ".",
            "{problem_input}",
            "{statement_envelope}",
            "{artifact_envelope}",
            "{artifact_payload}",
        ],
        "input_layout": layout,
        "fixed_input_digests": fixed,
        "dynamic_input_roles": dynamic,
        "required_upstream_bindings": {},
        "passive_input_roles": sorted(passive),
        "result_channel": "stdout",
        "result_protocol": "canonical-json-accepted/1",
        "expected_exit_code": 0,
        "environment": {},
        "resource_limits": {
            "memory_bytes": 536_870_912,
            "process_limit": 1,
            "timeout_seconds": 20,
        },
        "network_policy": {"mode": "disabled"},
    }
    if any(not same_json(selected[name], value) for name, value in expected.items()):
        raise ReplayFailure(f"{route_name} validator command differs from frozen route")
    return selected


def validate_package_authority(
    payloads: dict[str, bytes],
    *,
    capsule: dict[str, Any],
    authority: dict[str, Any],
    capsule_commands: dict[str, Any],
) -> tuple[
    dict[str, Any],
    dict[str, Any],
    dict[str, dict[str, Any]],
    dict[str, Any],
]:
    problem = object_from(payloads, "problem.json")
    require_keys(
        problem,
        frozenset(
            {
                "schema_version",
                "id",
                "version",
                "source",
                "parameters",
                "formal_target",
                "acceptance_policy_digest",
                "models",
                "symmetries",
            }
        ),
        "ProblemManifest",
    )
    require_schema(problem, "ProblemManifest")
    problem_digest = digest(payloads["problem.json"])
    source = require_keys(
        problem["source"],
        frozenset({"citation", "open_status_checked_at", "statement_snapshot"}),
        "ProblemManifest.source",
    )
    if (
        source["citation"] != SOURCE_CITATION
        or source["open_status_checked_at"] != SOURCE_REVIEW_DATE
    ):
        raise ReplayFailure("ProblemManifest citation/review date differs")
    formal = require_keys(
        problem["formal_target"],
        frozenset({"module", "specification_hash", "theorem"}),
        "ProblemManifest.formal_target",
    )
    require_digest(formal["specification_hash"], "problem specification hash")
    expected_parameters = {
        "target_region": {
            "clause_count": 45,
            "formula_payload_digest": FORMULA_DIGEST,
            "hole_count": 4,
            "pigeon_count": 5,
            "scope_type": SCOPE_TYPE,
            "variable_count": 20,
        },
        "variables": [{"name": "assignment", "type": "Fin 20 -> Bool"}],
    }
    if (
        problem["id"] != PACKAGE_ID
        or problem["version"] != PACKAGE_VERSION
        or source["statement_snapshot"] != "instance.cnf"
        or not same_json(problem["parameters"], expected_parameters)
        or formal["module"] != "PHP54SATCalibration"
        or formal["theorem"]
        != "PHP54SATCalibration.ExistsSatisfyingAssignment"
        or not same_json(
            problem["models"],
            {"executable": "executable_model.py", "lean": "formal_spec.txt"},
        )
        or not same_json(problem["symmetries"], [])
        or problem_digest != authority["problem_manifest_digest"]
        or formal["specification_hash"] != authority["problem_specification_hash"]
    ):
        raise ReplayFailure("ProblemManifest differs from exact PHP(5,4) target")

    policy = object_from(payloads, "acceptance-policy.json")
    policy_keys = frozenset(
        {
            "schema_version",
            "digest",
            "version",
            "validator_registry_digest",
            "required_validation_capabilities",
            "artifact_validation_requirements",
            "minimum_trust_classification",
            "allowed_axioms",
            "native_decide",
            "lean_version",
            "mathlib_revision",
            "result_verification_required",
            "build_reproduction_required",
            "independent_second_check_required",
        }
    )
    policy_id = identity(policy, "digest", policy_keys, "AcceptancePolicy")
    required_routes = sorted((PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY))
    expected_requirements = [
        {"artifact_kind": STATEMENT_KIND, "required_capabilities": required_routes},
        {"artifact_kind": CANDIDATE_KIND, "required_capabilities": required_routes},
    ]
    if (
        policy_id != authority["acceptance_policy_digest"]
        or problem["acceptance_policy_digest"] != policy_id
        or policy["version"] != "php54-repository-withheld-policy-v1"
        or not same_json(policy["required_validation_capabilities"], [])
        or not same_json(
            policy["artifact_validation_requirements"], expected_requirements
        )
        or policy["minimum_trust_classification"] != "external_checked"
        or not same_json(policy["allowed_axioms"], [])
        or policy["native_decide"] != "forbidden"
        or policy["lean_version"] != "not-used"
        or policy["mathlib_revision"] != "not-used"
        or policy["result_verification_required"] is not True
        or policy["build_reproduction_required"] is not False
        or policy["independent_second_check_required"] is not True
    ):
        raise ReplayFailure("AcceptancePolicy differs from the exact two-route gate")

    registry = object_from(payloads, "validator-registry.json")
    registry_keys = frozenset(
        {"schema_version", "digest", "validator_entries", "reproducer_entries"}
    )
    registry_id = identity(registry, "digest", registry_keys, "ValidatorRegistry")
    if (
        registry_id != authority["validator_registry_digest"]
        or policy["validator_registry_digest"] != registry_id
        or type(registry["validator_entries"]) is not list
        or len(registry["validator_entries"]) != 4
        or type(registry["reproducer_entries"]) is not list
        or len(registry["reproducer_entries"]) != 1
    ):
        raise ReplayFailure("ValidatorRegistry identity or entry count differs")
    entries: dict[str, dict[str, Any]] = {}
    for index, raw_entry in enumerate(registry["validator_entries"]):
        entry = _validator_entry(raw_entry, f"validator entry {index}")
        capability = entry["capability"]
        if capability in entries:
            raise ReplayFailure("ValidatorRegistry repeats a capability")
        entries[capability] = entry
    if set(entries) != {
        PRIMARY_CAPABILITY,
        INDEPENDENT_CAPABILITY,
        CLOSURE_CAPABILITY,
        AUDIT_CAPABILITY,
    }:
        raise ReplayFailure("ValidatorRegistry has an inexact capability set")
    reproducer = _reproducer_entry(registry["reproducer_entries"][0], "result reproducer")

    toolchain = object_from(payloads, "toolchain-lock.json")
    require_keys(
        toolchain,
        frozenset({"schema_version", "python_executable_digest", "python_minimum", "cadical"}),
        "toolchain lock",
    )
    require_schema(toolchain, "toolchain lock")
    cadical = require_keys(
        toolchain["cadical"],
        frozenset(
            {
                "binary_byte_length",
                "binary_digest",
                "native_lrat_profile",
                "source_commit",
                "source_tree",
                "version",
            }
        ),
        "toolchain CaDiCaL",
    )
    python_digest = require_digest(
        toolchain["python_executable_digest"], "toolchain Python executable"
    )
    toolchain_set_digest = file_set_digest(
        {
            "problems/php54_sat_lrat_campaign_calibration/toolchain.lock.json": payloads[
                "toolchain-lock.json"
            ]
        }
    )
    if (
        toolchain["python_minimum"] != "3.11"
        or not same_json(
            cadical,
            {
                "binary_byte_length": 2_747_456,
                "binary_digest": CADICAL_EXECUTABLE_DIGEST,
                "native_lrat_profile": "cadical-3.0.1-native-text-lrat-v1",
                "source_commit": "c60730422e758ef1cebe7aeddf2dda31c996bf04",
                "source_tree": "git-tree-sha1:9630ba7aaccee77f6fec916e5babd6d1ccedd404",
                "version": "3.0.1",
            },
        )
        or digest(payloads["toolchain-lock.json"]) != authority["toolchain_lock_digest"]
        or toolchain_set_digest != authority["toolchain_digest"]
        or capsule_commands["python_executable_digest"] != python_digest
    ):
        raise ReplayFailure("toolchain lock differs from exact Python/CaDiCaL boundary")
    if any(entry["toolchain_digest"] != toolchain_set_digest for entry in entries.values()):
        raise ReplayFailure("validator entries do not share the locked toolchain")
    if reproducer["toolchain_digest"] != toolchain_set_digest:
        raise ReplayFailure("result reproducer uses another toolchain")

    validator_lock = object_from(payloads, "validator-lock.json")
    validator_lock_keys = frozenset(
        {
            "schema_version",
            "digest",
            "interface_version",
            "package_id",
            "type",
            "command_specs",
            "components",
            "validator_entries",
            "workflow_specs",
        }
    )
    validator_lock_id = identity(
        validator_lock, "digest", validator_lock_keys, "validator implementation lock"
    )
    if (
        digest(payloads["validator-lock.json"]) != authority["validator_lock_digest"]
        or validator_lock["interface_version"] != "proofgraph.package-lock/2"
        or validator_lock["package_id"] != PACKAGE_ID
        or validator_lock["type"] != "proofgraph.validator-implementations.lock/1"
    ):
        raise ReplayFailure("validator implementation lock header differs")
    components = validator_lock["components"]
    if type(components) is not list or not components:
        raise ReplayFailure("validator implementation lock has no components")
    component_by_path: dict[str, dict[str, Any]] = {}
    ordering: list[tuple[str, str]] = []
    for index, raw_component in enumerate(components):
        component = require_keys(
            raw_component,
            frozenset({"byte_length", "digest", "path", "role"}),
            f"validator component {index}",
        )
        path = _safe_relative(component["path"], f"validator component {index} path")
        role = require_text(component["role"], f"validator component {index} role")
        if (
            path in component_by_path
            or type(component["byte_length"]) is not int
            or component["byte_length"] <= 0
        ):
            raise ReplayFailure("validator component inventory is malformed")
        require_digest(component["digest"], f"validator component {index} digest")
        component_by_path[path] = component
        ordering.append((role, path))
    if ordering != sorted(ordering):
        raise ReplayFailure("validator components are not canonically ordered")
    staged_components = {
        "tools/validate_php54_lrat_artifact.py": "validator.py",
        "tools/verify_php54_sat_lrat_result.py": VERIFIER_PATH,
        **{
            f"src/{bundle_path}": bundle_path
            for bundle_path in FROZEN_SAT_SOURCE_DIGESTS
        },
    }
    for source_path, bundle_path in staged_components.items():
        component = component_by_path.get(source_path)
        if component is None or component["digest"] != digest(payloads[bundle_path]) or component[
            "byte_length"
        ] != len(payloads[bundle_path]):
            raise ReplayFailure(f"staged source differs from validator lock: {bundle_path}")

    command_specs = validator_lock["command_specs"]
    if type(command_specs) is not list or len(command_specs) != 2:
        raise ReplayFailure("validator lock must carry exactly two command specs")
    commands_by_route: dict[str, dict[str, Any]] = {}
    for raw_command in command_specs:
        if type(raw_command) is not dict:
            raise ReplayFailure("validator command spec is not an object")
        argv = raw_command.get("argv_template")
        if type(argv) is not list or len(argv) < 5 or argv[4] not in {
            "primary",
            "independent",
        }:
            raise ReplayFailure("validator command does not expose an exact route")
        route_name = argv[4]
        if route_name in commands_by_route:
            raise ReplayFailure("validator lock repeats a semantic route")
        commands_by_route[route_name] = _validate_validator_command(
            raw_command,
            route_name=route_name,
            payloads=payloads,
            toolchain_digest=toolchain_set_digest,
            python_digest=python_digest,
        )
    if set(commands_by_route) != {"primary", "independent"}:
        raise ReplayFailure("validator lock omits a semantic route")

    locked_entries = validator_lock["validator_entries"]
    if type(locked_entries) is not list or len(locked_entries) != 4:
        raise ReplayFailure("validator lock entry inventory differs")
    locked_by_capability: dict[str, dict[str, Any]] = {}
    locked_entry_keys = frozenset(
        {
            "capability",
            "validator_digest",
            "implementation_digest",
            "toolchain_digest",
            "supported_trust_classification",
            "implementation_closure_digest",
            "implementation_paths",
            "toolchain_paths",
        }
    )
    for index, raw_locked in enumerate(locked_entries):
        locked = require_keys(raw_locked, locked_entry_keys, f"locked validator {index}")
        capability = require_text(locked["capability"], f"locked validator {index} capability")
        if capability in locked_by_capability or capability not in entries:
            raise ReplayFailure("validator lock repeats or invents a capability")
        require_digest(
            locked["implementation_closure_digest"],
            f"locked validator {index} closure",
        )
        implementation_paths = locked["implementation_paths"]
        toolchain_paths = locked["toolchain_paths"]
        if (
            type(implementation_paths) is not list
            or not implementation_paths
            or any(type(path) is not str for path in implementation_paths)
            or len(implementation_paths) != len(set(implementation_paths))
            or not same_json(
                toolchain_paths,
                ["problems/php54_sat_lrat_campaign_calibration/toolchain.lock.json"],
            )
            or any(locked[name] != entries[capability][name] for name in entries[capability])
        ):
            raise ReplayFailure("validator lock entry differs from registry")
        for path_index, path in enumerate(implementation_paths):
            _safe_relative(path, f"locked validator {index} implementation path {path_index}")
        locked_by_capability[capability] = locked
    if set(locked_by_capability) != set(entries):
        raise ReplayFailure("validator lock capability set differs from registry")

    workflows = validator_lock["workflow_specs"]
    workflow_keys = frozenset(
        {"schema_version", "digest", "validator_digest", "toolchain_digest", "command_spec_digests"}
    )
    if type(workflows) is not list or len(workflows) != 2:
        raise ReplayFailure("validator lock must carry two workflow specs")
    workflow_by_validator: dict[str, dict[str, Any]] = {}
    for index, raw_workflow in enumerate(workflows):
        workflow = require_keys(raw_workflow, workflow_keys, f"validator workflow {index}")
        identity(workflow, "digest", workflow_keys, f"validator workflow {index}")
        validator_digest = require_digest(
            workflow["validator_digest"], f"validator workflow {index} validator"
        )
        if validator_digest in workflow_by_validator:
            raise ReplayFailure("validator workflows repeat a validator")
        if workflow["toolchain_digest"] != toolchain_set_digest:
            raise ReplayFailure("validator workflow toolchain differs")
        workflow_by_validator[validator_digest] = workflow

    for capability, route_name in (
        (PRIMARY_CAPABILITY, "primary"),
        (INDEPENDENT_CAPABILITY, "independent"),
    ):
        entry = entries[capability]
        locked = locked_by_capability[capability]
        command = commands_by_route[route_name]
        expected_validator = descriptor_digest(
            "proofgraph.validator/3",
            {
                "capability": capability,
                "implementation_closure_digest": locked[
                    "implementation_closure_digest"
                ],
                "supported_trust_classification": "external_checked",
                "toolchain_digest": toolchain_set_digest,
            },
        )
        workflow = workflow_by_validator.get(entry["validator_digest"])
        if (
            entry["validator_digest"] != expected_validator
            or workflow is None
            or workflow["digest"] != entry["implementation_digest"]
            or not same_json(
                workflow["command_spec_digests"], [command["digest"]]
            )
        ):
            raise ReplayFailure(f"{route_name} validator descriptor/workflow differs")
        required_sources = {
            "tools/validate_php54_lrat_artifact.py",
            *(f"src/{path}" for path in FROZEN_SAT_SOURCE_DIGESTS),
        }
        if not required_sources.issubset(set(locked["implementation_paths"])):
            raise ReplayFailure(f"{route_name} validator implementation closure is incomplete")

    for capability in (CLOSURE_CAPABILITY, AUDIT_CAPABILITY):
        entry = entries[capability]
        locked = locked_by_capability[capability]
        expected_validator = descriptor_digest(
            "proofgraph.validator/1",
            {
                "capability": capability,
                "implementation_digest": locked["implementation_closure_digest"],
                "supported_trust_classification": "external_checked",
                "toolchain_digest": toolchain_set_digest,
            },
        )
        if (
            entry["validator_digest"] != expected_validator
            or entry["implementation_digest"]
            != locked["implementation_closure_digest"]
        ):
            raise ReplayFailure(f"{capability} descriptor differs from lock")

    reproduction_lock = object_from(payloads, "reproduction-lock.json")
    reproduction_lock_keys = frozenset(
        {
            "schema_version",
            "digest",
            "interface_version",
            "package_id",
            "type",
            "commands",
            "reproducer_entries",
        }
    )
    reproduction_lock_id = identity(
        reproduction_lock,
        "digest",
        reproduction_lock_keys,
        "reproduction command lock",
    )
    if (
        digest(payloads["reproduction-lock.json"])
        != authority["reproduction_lock_digest"]
        or reproduction_lock["interface_version"] != "proofgraph.package-lock/2"
        or reproduction_lock["package_id"] != PACKAGE_ID
        or reproduction_lock["type"] != "proofgraph.reproduction-commands.lock/1"
        or type(reproduction_lock["commands"]) is not list
        or len(reproduction_lock["commands"]) != 1
        or type(reproduction_lock["reproducer_entries"]) is not list
        or len(reproduction_lock["reproducer_entries"]) != 1
    ):
        raise ReplayFailure("reproduction command lock header/inventory differs")
    result_command = require_keys(
        reproduction_lock["commands"][0], BUNDLE_COMMAND_KEYS, "result command"
    )
    result_command_id = identity(
        result_command, "command_digest", BUNDLE_COMMAND_KEYS, "result command"
    )
    if (
        result_command["level"] != "result_verification"
        or not same_json(
            result_command["argv"],
            ["python3", "-I", "-S", VERIFIER_PATH, "result"],
        )
        or result_command["executable_digest"] != python_digest
        or result_command["cwd"] != "."
        or type(result_command["expected_exit_code"]) is not int
        or result_command["expected_exit_code"] != 0
        or type(result_command["timeout_seconds"]) is not int
        or result_command["timeout_seconds"] != 30
        or type(result_command["memory_bytes"]) is not int
        or result_command["memory_bytes"] != 536_870_912
        or type(result_command["process_limit"]) is not int
        or result_command["process_limit"] != 1
        or result_command_id != capsule_commands["result_command_digest"]
    ):
        raise ReplayFailure("result reproduction command differs")
    locked_reproducer_keys = frozenset(
        {
            "level",
            "runner_digest",
            "allowed_command_digests",
            "implementation_digest",
            "toolchain_digest",
            "implementation_paths",
            "toolchain_paths",
        }
    )
    locked_reproducer = require_keys(
        reproduction_lock["reproducer_entries"][0],
        locked_reproducer_keys,
        "locked result reproducer",
    )
    if (
        any(locked_reproducer[name] != reproducer[name] for name in reproducer)
        or not same_json(
            locked_reproducer["allowed_command_digests"], [result_command_id]
        )
        or not same_json(
            locked_reproducer["toolchain_paths"],
            ["problems/php54_sat_lrat_campaign_calibration/toolchain.lock.json"],
        )
        or type(locked_reproducer["implementation_paths"]) is not list
        or not locked_reproducer["implementation_paths"]
        or any(
            type(path) is not str
            for path in locked_reproducer["implementation_paths"]
        )
        or len(locked_reproducer["implementation_paths"])
        != len(set(locked_reproducer["implementation_paths"]))
        or "tools/verify_php54_sat_lrat_result.py"
        not in locked_reproducer["implementation_paths"]
        or not {
            *(f"src/{path}" for path in FROZEN_SAT_SOURCE_DIGESTS),
        }.issubset(set(locked_reproducer["implementation_paths"]))
        or reproducer["runner_digest"]
        != descriptor_digest(
            "proofgraph.reproducer/1",
            {
                "implementation_digest": reproducer["implementation_digest"],
                "level": "result_verification",
                "toolchain_digest": toolchain_set_digest,
            },
        )
    ):
        raise ReplayFailure("result reproducer lock differs from registry")
    for path_index, path in enumerate(locked_reproducer["implementation_paths"]):
        _safe_relative(path, f"locked reproducer implementation path {path_index}")

    authority_expectations = {
        "primary_validator_digest": entries[PRIMARY_CAPABILITY]["validator_digest"],
        "primary_implementation_digest": entries[PRIMARY_CAPABILITY]["implementation_digest"],
        "primary_toolchain_digest": entries[PRIMARY_CAPABILITY]["toolchain_digest"],
        "independent_validator_digest": entries[INDEPENDENT_CAPABILITY]["validator_digest"],
        "independent_implementation_digest": entries[INDEPENDENT_CAPABILITY]["implementation_digest"],
        "independent_toolchain_digest": entries[INDEPENDENT_CAPABILITY]["toolchain_digest"],
        "closure_validator_digest": entries[CLOSURE_CAPABILITY]["validator_digest"],
        "closure_implementation_digest": entries[CLOSURE_CAPABILITY]["implementation_digest"],
        "closure_toolchain_digest": entries[CLOSURE_CAPABILITY]["toolchain_digest"],
        "audit_validator_digest": entries[AUDIT_CAPABILITY]["validator_digest"],
        "audit_implementation_digest": entries[AUDIT_CAPABILITY]["implementation_digest"],
        "audit_toolchain_digest": entries[AUDIT_CAPABILITY]["toolchain_digest"],
        "result_runner_digest": reproducer["runner_digest"],
        "result_implementation_digest": reproducer["implementation_digest"],
        "result_toolchain_digest": reproducer["toolchain_digest"],
    }
    if any(authority[name] != value for name, value in authority_expectations.items()):
        raise ReplayFailure("capsule validator/reproducer authority differs from registry")
    return problem, policy, entries, result_command


def validate_graph(
    payloads: dict[str, bytes],
    *,
    authority: dict[str, Any],
    route_binding: dict[str, Any],
    statement: dict[str, Any],
    candidate: dict[str, Any],
    scope: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    claim = object_from(payloads, "root-claim.json")
    claim_id = identity(claim, "claim_digest", CLAIM_KEYS, "root Claim")
    if (
        claim_id != route_binding["root_claim_digest"]
        or claim["problem_version"] != PACKAGE_VERSION
        or claim["kind"] != "existence"
        or claim["statement_artifact_digest"] != statement["artifact_digest"]
        or not same_json(claim["logical_scope"], scope)
    ):
        raise ReplayFailure("root Claim differs from the false existential target")

    edge = object_from(payloads, "evidence-edge.json")
    edge_id = identity(edge, "edge_digest", EDGE_KEYS, "refutation EvidenceEdge")
    if (
        edge_id != route_binding["evidence_edge_digest"]
        or edge["kind"] != "refutes"
        or edge["parent_claim_digest"] != claim_id
        or not same_json(edge["child_claim_digests"], [])
        or not same_json(
            edge["evidence_artifact_digests"], [candidate["artifact_digest"]]
        )
    ):
        raise ReplayFailure("EvidenceEdge shape or disproof polarity differs")

    dependency = object_from(payloads, "dependency-closure.json")
    dependency_id = identity(
        dependency, "digest", DEPENDENCY_KEYS, "DependencyClosure"
    )
    expected_artifacts = sorted(
        [statement["artifact_digest"], candidate["artifact_digest"]]
    )
    if (
        dependency_id != route_binding["dependency_closure_digest"]
        or dependency["root_claim_digest"] != claim_id
        or not same_json(dependency["claim_digests"], [claim_id])
        or not same_json(dependency["edge_digests"], [edge_id])
        or not same_json(dependency["artifact_digests"], expected_artifacts)
        or not same_json(dependency["child_closure_digests"], [])
    ):
        raise ReplayFailure("DependencyClosure is not the exact two-Artifact leaf")

    route = object_from(payloads, "route-subject.json")
    route_id = identity(route, "digest", ROUTE_KEYS, "ClosureRouteSubject")
    if (
        route_id != route_binding["route_subject_digest"]
        or route["problem_manifest_digest"] != authority["problem_manifest_digest"]
        or route["claim_digest"] != claim_id
        or not same_json(route["logical_scope"], scope)
        or route["derived_status"] != "disproved"
        or route["supporting_edge_digest"] != edge_id
        or route["dependency_closure_digest"] != dependency_id
        or route["acceptance_policy_digest"] != authority["acceptance_policy_digest"]
        or route["closure_validator_digest"]
        != authority["closure_validator_digest"]
    ):
        raise ReplayFailure("ClosureRouteSubject authority or disproof polarity differs")
    return claim, edge, dependency, route


def validate_producer_action(
    value: object,
    *,
    authority: dict[str, Any],
    claim: dict[str, Any],
    command: dict[str, Any],
    candidate: dict[str, Any],
) -> dict[str, Any]:
    action = require_keys(value, PRODUCER_ACTION_KEYS, "producer candidate action")
    action_id = identity(
        action,
        "action_digest",
        PRODUCER_ACTION_KEYS,
        "producer candidate action",
    )
    expected_scores = {
        "root_leverage": 1.0,
        "probability_of_progress": 1.0,
        "checkability": 1.0,
        "information_gain": 1.0,
        "reuse_value": 1.0,
        "diversity_bonus": 0.0,
        "expected_cost": 1.0,
        "correlation_penalty": 0.0,
    }
    provenance = candidate["provenance"]
    if (
        action["campaign_plan_digest"] != authority["campaign_plan_digest"]
        or action["campaign_spec_digest"] != authority["campaign_spec_digest"]
        or action["root_claim_digest"] != claim["claim_digest"]
        or action["command_spec_digest"] != command["digest"]
        or action["node_spec_digest"] != authority["node_spec_digest"]
        or action["strategy_id"] != "php54.cadical.raw_lrat"
        or action["expected_edge_kind"] != "refutes"
        or any(type(action[name]) is not float for name in expected_scores)
        or any(
            not same_json(action[name], score)
            for name, score in expected_scores.items()
        )
        or provenance["selected_action_digest"] != action_id
    ):
        raise ReplayFailure("producer candidate action or selected-action binding differs")
    return action


def validate_validation_record(
    payloads: dict[str, bytes],
    *,
    path: str,
    label: str,
    expected_digest: str,
    artifact: dict[str, Any],
    validator_digest: str,
    toolchain_digest: str,
    authority: dict[str, Any],
    scope: dict[str, Any],
) -> tuple[dict[str, Any], datetime]:
    record = object_from(payloads, path)
    record_id = identity(record, "digest", VALIDATION_KEYS, label)
    timestamp = require_utc(record["timestamp"], f"{label}.timestamp")
    if (
        record_id != expected_digest
        or record["artifact_digest"] != artifact["artifact_digest"]
        or record["validator_digest"] != validator_digest
        or not same_json(record["logical_scope"], scope)
        or record["result"] is not True
        or record["supported_trust_classification"] != "external_checked"
        or record["toolchain_digest"] != toolchain_digest
        or record["acceptance_policy_digest"]
        != authority["acceptance_policy_digest"]
    ):
        raise ReplayFailure(f"{label} authority, scope, or result differs")
    return record, timestamp


def validate_validations_and_audit(
    payloads: dict[str, bytes],
    *,
    capsule: dict[str, Any],
    authority: dict[str, Any],
    route_binding: dict[str, Any],
    statement: dict[str, Any],
    candidate: dict[str, Any],
    scope: dict[str, Any],
    claim: dict[str, Any],
    edge: dict[str, Any],
    dependency: dict[str, Any],
    producer_time: datetime,
) -> tuple[tuple[dict[str, Any], ...], dict[str, Any]]:
    specifications = (
        (
            "validation-primary-statement.json",
            "primary statement ValidationRecord",
            route_binding["primary_statement_validation_digest"],
            statement,
            authority["primary_validator_digest"],
            authority["primary_toolchain_digest"],
        ),
        (
            "validation-primary-candidate.json",
            "primary candidate ValidationRecord",
            route_binding["primary_candidate_validation_digest"],
            candidate,
            authority["primary_validator_digest"],
            authority["primary_toolchain_digest"],
        ),
        (
            "validation-independent-statement.json",
            "independent statement ValidationRecord",
            route_binding["independent_statement_validation_digest"],
            statement,
            authority["independent_validator_digest"],
            authority["independent_toolchain_digest"],
        ),
        (
            "validation-independent-candidate.json",
            "independent candidate ValidationRecord",
            route_binding["independent_candidate_validation_digest"],
            candidate,
            authority["independent_validator_digest"],
            authority["independent_toolchain_digest"],
        ),
    )
    records: list[dict[str, Any]] = []
    times: list[datetime] = []
    for path, label, expected_id, artifact, validator, toolchain in specifications:
        record, timestamp = validate_validation_record(
            payloads,
            path=path,
            label=label,
            expected_digest=expected_id,
            artifact=artifact,
            validator_digest=validator,
            toolchain_digest=toolchain,
            authority=authority,
            scope=scope,
        )
        records.append(record)
        times.append(timestamp)
    if len({record["digest"] for record in records}) != 4:
        raise ReplayFailure("four validation identities unexpectedly collapse")
    if any(timestamp < producer_time for timestamp in times):
        raise ReplayFailure("Artifact validation predates producer execution authority")

    audit = object_from(payloads, "audit.json")
    audit_id = identity(audit, "digest", AUDIT_KEYS, "AuditRecord")
    audit_time = require_utc(audit["timestamp"], "AuditRecord.timestamp")
    checks = audit["check_results"]
    if type(checks) is not list or len(checks) != 1:
        raise ReplayFailure("AuditRecord must contain one exact leaf check")
    check = require_keys(checks[0], AUDIT_CHECK_KEYS, "PHP54 dependency audit check")
    expected_check = {
        "schema_version": 1,
        "check": "exact-php54-unsat-leaf-dependency",
        "passed": True,
        "root_claim_digest": claim["claim_digest"],
        "edge_digest": edge["edge_digest"],
        "artifact_digests": dependency["artifact_digests"],
        "producer_isolation_receipt_digest": capsule["producer_receipt_digest"],
        "producer_execution_receipt_digest": capsule[
            "producer_execution_receipt_digest"
        ],
    }
    if (
        not same_json(check, expected_check)
        or audit_id != route_binding["audit_digest"]
        or audit["subject_digest"] != dependency["digest"]
        or audit["acceptance_policy_digest"]
        != authority["acceptance_policy_digest"]
        or not same_json(audit["findings"], [])
        or audit["result"] != "audited"
        or audit["auditor_digest"] != authority["audit_validator_digest"]
        or audit["toolchain_digest"] != authority["audit_toolchain_digest"]
        or audit["environment_digest"] != AUDIT_ENVIRONMENT_DIGEST
        or authority["audit_environment_digest"] != AUDIT_ENVIRONMENT_DIGEST
        or audit_time < max(times)
    ):
        raise ReplayFailure("AuditRecord does not bind the exact accepted leaf")
    return tuple(records), audit


def _media_type(path: str) -> str:
    if path.endswith(".json"):
        return "application/json"
    if path.endswith(".py"):
        return "text/x-python"
    if path.endswith(".cnf"):
        return "text/x-dimacs"
    if path.endswith(".lrat"):
        return RAW_MEDIA_TYPE
    raise ReplayFailure(f"bundle payload has no closed media type: {path}")


def validate_manifest(
    payloads: dict[str, bytes],
    *,
    capsule: dict[str, Any],
    authority: dict[str, Any],
    route_binding: dict[str, Any],
    capsule_commands: dict[str, Any],
    result_command: dict[str, Any],
) -> dict[str, Any]:
    manifest = object_from(payloads, "manifest.json")
    identity(manifest, "digest", MANIFEST_KEYS, "bundle manifest")
    expected_header = {
        "subject_digest": route_binding["route_subject_digest"],
        "problem_id": PACKAGE_ID,
        "problem_version": PACKAGE_VERSION,
        "problem_manifest_digest": authority["problem_manifest_digest"],
        "problem_specification_hash": authority["problem_specification_hash"],
        "acceptance_policy_digest": authority["acceptance_policy_digest"],
        "toolchain_digest": authority["result_toolchain_digest"],
    }
    if any(manifest[name] != value for name, value in expected_header.items()):
        raise ReplayFailure("bundle manifest authority header differs")
    platform = require_keys(
        manifest["required_platform"],
        frozenset({"machine", "python_implementation", "python_version", "system"}),
        "bundle platform",
    )
    for name, value in platform.items():
        require_text(value, f"bundle platform {name}")
    if not same_json(
        manifest["provenance"],
        {
            "capsule_digest": capsule["digest"],
            "network": "disabled",
            "producer_execution_receipt_digest": capsule[
                "producer_execution_receipt_digest"
            ],
            "producer_isolation_receipt_digest": capsule["producer_receipt_digest"],
        },
    ):
        raise ReplayFailure("bundle manifest provenance differs from runtime authority")
    if not same_json(manifest["citation"], capsule["citation"]) or not same_json(
        manifest["license"], capsule["license"]
    ):
        raise ReplayFailure("bundle manifest citation/license differs from capsule")

    files = manifest["files"]
    if type(files) is not list or len(files) != len(PAYLOAD_PATHS):
        raise ReplayFailure("bundle manifest file inventory length differs")
    paths: list[str] = []
    for index, item in enumerate(files):
        require_keys(item, BUNDLE_FILE_KEYS, f"bundle file {index}")
        require_schema(item, f"bundle file {index}")
        path = item["path"]
        if type(path) is not str or path not in PAYLOAD_PATHS:
            raise ReplayFailure("bundle manifest names an unexpected payload")
        paths.append(path)
        payload = payloads[path]
        if (
            item["payload_digest"] != digest(payload)
            or type(item["size_bytes"]) is not int
            or item["size_bytes"] != len(payload)
            or item["media_type"] != _media_type(path)
            or item["executable"] is not False
        ):
            raise ReplayFailure(f"bundle file descriptor differs: {path}")
    if paths != sorted(PAYLOAD_PATHS):
        raise ReplayFailure("bundle file descriptors are not exactly sorted and unique")
    commands = manifest["commands"]
    if type(commands) is not list or not same_json(commands, [result_command]):
        raise ReplayFailure("bundle manifest does not carry the sole locked result command")
    if result_command["command_digest"] != capsule_commands["result_command_digest"]:
        raise ReplayFailure("bundle command identity differs from capsule")
    return manifest


def validate_frozen_sat_sources(payloads: dict[str, bytes]) -> None:
    for path, expected in FROZEN_SAT_SOURCE_DIGESTS.items():
        if digest(payloads[path]) != expected:
            raise ReplayFailure(f"staged SAT source is not byte-identical: {path}")


def bootstrap_sat_modules() -> dict[str, ModuleType]:
    if any(
        name == "proofgraph_sat" or name.startswith("proofgraph_sat.")
        for name in sys.modules
    ):
        raise ReplayFailure("ambient proofgraph_sat modules are already loaded")
    loaded: dict[str, ModuleType] = {}
    try:
        for module_name, path, is_package in MODULE_LOAD_ORDER:
            kwargs: dict[str, Any] = {}
            if is_package:
                kwargs["submodule_search_locations"] = [
                    os.path.abspath("proofgraph_sat")
                ]
            specification = importlib.util.spec_from_file_location(
                module_name, os.path.abspath(path), **kwargs
            )
            if specification is None or specification.loader is None:
                raise ReplayFailure(f"could not stage frozen module {module_name}")
            module = importlib.util.module_from_spec(specification)
            sys.modules[module_name] = module
            specification.loader.exec_module(module)
            loaded[module_name] = module
    except ReplayFailure:
        for module_name in reversed(tuple(loaded)):
            sys.modules.pop(module_name, None)
        sys.modules.pop("proofgraph_sat", None)
        raise
    except Exception as exc:
        for module_name in reversed(tuple(loaded)):
            sys.modules.pop(module_name, None)
        sys.modules.pop("proofgraph_sat", None)
        raise ReplayFailure("frozen SAT module bootstrap failed") from exc
    return loaded


def run_semantic_replays(
    payloads: dict[str, bytes], modules: dict[str, ModuleType]
) -> tuple[str, str, int]:
    formula = payloads["instance.cnf"]
    candidate = payloads["candidate.lrat"]
    try:
        parse_dimacs = getattr(modules["proofgraph_sat.dimacs"], "parse_dimacs_cnf")
        primary_normalize = getattr(
            modules["proofgraph_sat.cadical"], "normalize_cadical_lrat"
        )
        primary_replay = getattr(modules["proofgraph_sat.lrat"], "replay_lrat")
        independent_normalize = getattr(
            modules["proofgraph_sat.cadical_independent"],
            "independent_normalize_cadical_lrat",
        )
        independent_replay = getattr(
            modules["proofgraph_sat.lrat_independent"],
            "independent_replay_lrat",
        )
        if not all(
            callable(item)
            for item in (
                parse_dimacs,
                primary_normalize,
                primary_replay,
                independent_normalize,
                independent_replay,
            )
        ):
            raise ReplayFailure("frozen SAT modules omit a semantic entry point")
        parsed = parse_dimacs(formula)
        primary_proof, primary_normalization = primary_normalize(formula, candidate)
        primary_result = primary_replay(formula, primary_proof)
        independent_proof, independent_normalization = independent_normalize(
            formula, candidate
        )
        independent_result = independent_replay(formula, independent_proof)
    except ReplayFailure:
        raise
    except Exception as exc:
        raise ReplayFailure("primary or independent semantic LRAT replay failed") from exc

    raw_digest = digest(candidate)
    normalized_digest = digest(primary_proof)
    common_normalization_fields = (
        "formula_payload_digest",
        "raw_proof_payload_digest",
        "normalized_proof_payload_digest",
        "raw_proof_byte_count",
        "normalized_proof_byte_count",
        "proof_step_count",
        "addition_count",
        "deletion_count",
        "final_empty_clause_id",
        "source_proof_format",
        "normalized_proof_format",
    )
    common_replay_fields = (
        "formula_payload_digest",
        "proof_payload_digest",
        "formula_variable_count",
        "formula_clause_count",
        "proof_byte_count",
        "proof_step_count",
        "addition_count",
        "deletion_count",
        "final_empty_clause_id",
        "proof_format",
    )
    if (
        primary_proof != independent_proof
        or type(primary_proof) is not bytes
        or parsed.payload_digest != FORMULA_DIGEST
        or parsed.variable_count != 20
        or parsed.clause_count != 45
        or any(
            getattr(primary_normalization, name)
            != getattr(independent_normalization, name)
            for name in common_normalization_fields
        )
        or any(
            getattr(primary_result, name) != getattr(independent_result, name)
            for name in common_replay_fields
        )
        or primary_normalization.formula_payload_digest != FORMULA_DIGEST
        or primary_normalization.raw_proof_payload_digest != raw_digest
        or primary_normalization.normalized_proof_payload_digest != normalized_digest
        or primary_normalization.raw_proof_byte_count != len(candidate)
        or primary_normalization.normalized_proof_byte_count != len(primary_proof)
        or primary_result.formula_payload_digest != FORMULA_DIGEST
        or primary_result.proof_payload_digest != normalized_digest
        or primary_result.proof_byte_count != len(primary_proof)
        or primary_result.proof_step_count
        != primary_normalization.proof_step_count
        or primary_result.addition_count != primary_normalization.addition_count
        or primary_result.deletion_count != primary_normalization.deletion_count
        or primary_result.final_empty_clause_id
        != primary_normalization.final_empty_clause_id
        or type(primary_result.final_empty_clause_id) is not int
        or primary_result.final_empty_clause_id <= 45
    ):
        raise ReplayFailure("primary and independent semantic replay facts differ")
    return (
        "primary native normalization and LRAT semantic replay accepted",
        "independent native normalization and LRAT semantic replay accepted",
        primary_result.final_empty_clause_id,
    )


def replay(mode: str) -> dict[str, Any]:
    if mode != "result":
        raise ReplayFailure("mode must be exactly 'result'")
    payloads = require_exact_inventory()
    validate_frozen_sat_sources(payloads)
    validate_formula(payloads["instance.cnf"])
    capsule, authority, route_binding, capsule_commands = validate_capsule(payloads)
    problem, policy, entries, result_command = validate_package_authority(
        payloads,
        capsule=capsule,
        authority=authority,
        capsule_commands=capsule_commands,
    )
    statement, candidate, scope = validate_artifacts(
        payloads, authority, route_binding
    )
    producer_command = validate_producer_command(
        capsule["producer_command"], statement=statement, authority=authority
    )
    producer_receipt, producer_execution, producer_time = validate_receipts(
        payloads,
        capsule=capsule,
        authority=authority,
        statement=statement,
        candidate=candidate,
    )
    if (
        producer_receipt["command_spec_digest"] != producer_command["digest"]
        or producer_receipt["executable_digest"]
        != producer_command["executable_digest"]
        or producer_execution["campaign_plan_digest"]
        != producer_receipt["campaign_plan_digest"]
    ):
        raise ReplayFailure("producer command and execution receipts are rebound")
    claim, edge, dependency, route = validate_graph(
        payloads,
        authority=authority,
        route_binding=route_binding,
        statement=statement,
        candidate=candidate,
        scope=scope,
    )
    producer_action = validate_producer_action(
        capsule["producer_action"],
        authority=authority,
        claim=claim,
        command=producer_command,
        candidate=candidate,
    )
    validations, audit = validate_validations_and_audit(
        payloads,
        capsule=capsule,
        authority=authority,
        route_binding=route_binding,
        statement=statement,
        candidate=candidate,
        scope=scope,
        claim=claim,
        edge=edge,
        dependency=dependency,
        producer_time=producer_time,
    )
    manifest = validate_manifest(
        payloads,
        capsule=capsule,
        authority=authority,
        route_binding=route_binding,
        capsule_commands=capsule_commands,
        result_command=result_command,
    )
    modules = bootstrap_sat_modules()
    primary_reason, independent_reason, _final_empty = run_semantic_replays(
        payloads, modules
    )
    if (
        problem["acceptance_policy_digest"] != policy["digest"]
        or entries[PRIMARY_CAPABILITY]["validator_digest"]
        == entries[INDEPENDENT_CAPABILITY]["validator_digest"]
        or producer_action["action_digest"]
        != candidate["provenance"]["selected_action_digest"]
        or audit["digest"] != route_binding["audit_digest"]
        or route["digest"] != manifest["subject_digest"]
        or len(validations) != 4
    ):
        raise ReplayFailure("accepted route authority unexpectedly collapses")
    return {
        "accepted": True,
        "candidate_artifact_digest": candidate["artifact_digest"],
        "candidate_payload_digest": candidate["payload_digest"],
        "independent_reason": independent_reason,
        "mode": "result",
        "primary_reason": primary_reason,
        "route_subject_digest": route["digest"],
        "schema_version": 1,
        "status": "disproved",
    }


def main(arguments: list[str] | None = None) -> int:
    selected = sys.argv[1:] if arguments is None else arguments
    if selected != ["result"]:
        sys.stderr.buffer.write(
            canonical(
                {
                    "accepted": False,
                    "error": "usage: verify_result.py result",
                    "schema_version": 1,
                }
            )
            + b"\n"
        )
        return 2
    try:
        result = replay("result")
    except (
        AttributeError,
        ImportError,
        KeyError,
        OSError,
        TypeError,
        ValueError,
    ) as exc:
        sys.stderr.buffer.write(
            canonical(
                {"accepted": False, "error": str(exc), "schema_version": 1}
            )
            + b"\n"
        )
        return 1
    sys.stdout.buffer.write(canonical(result) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
