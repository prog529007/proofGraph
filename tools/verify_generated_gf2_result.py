#!/usr/bin/env python3
"""Standalone verifier for one generated GF(2) campaign result bundle.

The verifier is deliberately stdlib-only.  It accepts one of two modes:

``result``
    Recheck the complete flat capsule, both independently implemented
    certificate checkers, the exact leaf route, and the repository-withheld
    producer authority.

``build``
    Perform every result check and additionally import the frozen discovery
    program, rerun ``produce(instance, operation_limit=1000)``, and require its
    exact output bytes to equal the submitted candidate.

No subprocess, network, installed ProofGraph package, or repository path is
used.  All authority-bearing inputs are exact files in the extracted bundle.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import PurePosixPath
import re
import stat
import sys
from types import ModuleType
from typing import Any


# Dynamic imports must not add an undeclared __pycache__ to the exact capsule.
sys.dont_write_bytecode = True


SCHEMA_VERSION = 1
DOMAIN = "proofgraph.gf2@1"
STATEMENT_KIND = "core/FormalStatement@1"
SOLUTION_KIND = "proofgraph.gf2/GF2SolutionCertificate@1"
INCONSISTENCY_KIND = "proofgraph.gf2/GF2InconsistencyCertificate@1"
CAPSULE_TYPE = "proofgraph.generated-gf2-result-capsule/1"
EXECUTOR_AUTHORITY = (
    "sha256:c961f036e03addb01e56456de0943f149bd0527f7347f2b6b252aa8547ac9532"
)

DISCOVER_DIGEST = (
    "sha256:0cc80a1790c20791d7f8da55bf0f4015f9de59a079cbc8d0b5a787128b1e37e0"
)
PRIMARY_CHECKER_DIGEST = (
    "sha256:8c40bf6ca8eaa7d0169102b446a5c7108bef7cda7a7dfc2bfa13cad300ad2012"
)
INDEPENDENT_CHECKER_DIGEST = (
    "sha256:bd278be81ea6ddf34f29497604d2a2b4369a26c76663e6977b683dbeab363c0c"
)

POSITIVE_INSTANCE_DIGEST = (
    "sha256:194ebaf2510c7d4917da0ad91b4f72935d48f35099e699bc4d7631b84fa2c6ec"
)
NEGATIVE_INSTANCE_DIGEST = (
    "sha256:93438e6dd41248534d801a514bc7735b4637815c3e691ca36ada33f6d411c02e"
)

# The expected route is fixed by the exact phase-1 calibration instance, while
# the witness bytes remain candidate-parametric and are checked independently.
KNOWN_ROUTES = {
    POSITIVE_INSTANCE_DIGEST: (
        "proved",
        "verified_by",
        SOLUTION_KIND,
    ),
    NEGATIVE_INSTANCE_DIGEST: (
        "disproved",
        "refutes",
        INCONSISTENCY_KIND,
    ),
}

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_JSON_INTEGER_DIGITS = 20
SHA256_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
TOKEN_RE = re.compile(r"\A[a-z][a-z0-9_.-]{0,127}\Z")
UTC_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]+)?Z\Z"
)

# The repository source is tools/verify_generated_gf2_result.py.  The bundle
# deliberately gives those exact bytes the short, lock-pinned payload name.
VERIFIER_PATH = "verify_result.py"
PAYLOAD_PATHS = frozenset(
    {
        "audit.json",
        "candidate-artifact.json",
        "candidate.json",
        "capsule.json",
        "dependency-closure.json",
        "discover.py",
        "evidence-edge.json",
        "instance.json",
        "root-claim.json",
        "route-subject.json",
        "statement-artifact.json",
        "validation-independent.json",
        "validation-primary.json",
        VERIFIER_PATH,
        "verify_certificate.py",
        "verify_certificate_independent.py",
    }
)
CAPSULE_BOUND_PAYLOAD_PATHS = PAYLOAD_PATHS - {"capsule.json"}
ACTUAL_FILE_PATHS = PAYLOAD_PATHS | {"manifest.json"}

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
        "producer_receipt",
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
        "domain_pack_and_version",
        "closure_validator_digest",
        "audit_validator_digest",
        "audit_toolchain_digest",
        "audit_environment_digest",
        "primary_capability",
        "primary_validator_digest",
        "primary_implementation_digest",
        "primary_toolchain_digest",
        "independent_capability",
        "independent_validator_digest",
        "independent_implementation_digest",
        "independent_toolchain_digest",
        "reproduction_toolchain_digest",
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
        "primary_validation_digest",
        "independent_validation_digest",
        "audit_digest",
    }
)
CAPSULE_COMMAND_KEYS = frozenset(
    {"python_executable_digest", "result_command_digest", "build_command_digest"}
)
PRODUCER_RECEIPT_KEYS = frozenset(
    {
        "schema_version",
        "digest",
        "classification",
        "campaign_plan_digest",
        "campaign_spec_digest",
        "command_spec_digest",
        "node_spec_digest",
        "attempt_id",
        "execution_receipt_digest",
        "execution_policy_digest",
        "executor_authority_digest",
        "tool_and_model_policy_digest",
        "input_artifact_digests",
        "declared_problem_inputs",
        "executable_source",
        "executable_alias",
        "executable_digest",
        "resolved_executable_path",
        "raw_exit_status",
        "raw_exit_code",
        "expected_exit_code",
        "timed_out",
        "network_policy",
        "filesystem_policy",
        "repository_package_withheld",
        "ambient_runtime_content_frozen",
        "originality_claimed",
        "issued_at",
    }
)
DECLARED_INPUT_KEYS = frozenset(
    {
        "role",
        "artifact_kind",
        "artifact_digest",
        "artifact_envelope_digest",
        "payload_digest",
        "relative_path",
        "classification",
    }
)
SCOPE_KEYS = frozenset(
    {"schema_version", "domain_pack_and_version", "normalized_scope_digest", "scope_payload"}
)
INSTANCE_KEYS = frozenset(
    {"column_count", "encoding", "field", "rhs", "row_count", "rows", "schema_version"}
)
SOLUTION_KEYS = frozenset(
    {"instance_payload_digest", "schema_version", "solution_bits"}
)
INCONSISTENCY_KEYS = frozenset(
    {"instance_payload_digest", "row_combination_bits", "schema_version"}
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
CANDIDATE_PROVENANCE_KEYS = frozenset(
    {
        "campaign_plan_digest",
        "command_spec_digest",
        "producer_attempt",
        "node_spec_digest",
        "quarantined_payload_digest",
        "selected_action_digest",
        "output_role",
    }
)
CLAIM_KEYS = frozenset(
    {
        "schema_version",
        "claim_digest",
        "problem_version",
        "kind",
        "statement_artifact_digest",
        "logical_scope",
    }
)
EDGE_KEYS = frozenset(
    {
        "schema_version",
        "edge_digest",
        "kind",
        "parent_claim_digest",
        "child_claim_digests",
        "evidence_artifact_digests",
    }
)
DEPENDENCY_KEYS = frozenset(
    {
        "schema_version",
        "digest",
        "root_claim_digest",
        "claim_digests",
        "edge_digests",
        "artifact_digests",
        "child_closure_digests",
    }
)
ROUTE_KEYS = frozenset(
    {
        "schema_version",
        "digest",
        "problem_manifest_digest",
        "claim_digest",
        "logical_scope",
        "derived_status",
        "supporting_edge_digest",
        "dependency_closure_digest",
        "acceptance_policy_digest",
        "closure_validator_digest",
    }
)
VALIDATION_KEYS = frozenset(
    {
        "schema_version",
        "digest",
        "artifact_digest",
        "validator_digest",
        "logical_scope",
        "result",
        "supported_trust_classification",
        "toolchain_digest",
        "acceptance_policy_digest",
        "timestamp",
    }
)
VALIDATION_SET_KEYS = frozenset(
    {
        "schema_version",
        "digest",
        "capability",
        "validator_digest",
        "toolchain_digest",
        "statement_validation",
        "candidate_validation",
    }
)
AUDIT_KEYS = frozenset(
    {
        "schema_version",
        "digest",
        "subject_digest",
        "acceptance_policy_digest",
        "check_results",
        "findings",
        "result",
        "auditor_digest",
        "toolchain_digest",
        "environment_digest",
        "timestamp",
    }
)
AUDIT_CHECK_KEYS = frozenset(
    {
        "schema_version",
        "check",
        "passed",
        "root_claim_digest",
        "edge_digest",
        "artifact_digests",
    }
)


class ReplayFailure(ValueError):
    """Closed failure for malformed, incomplete, or inconsistent capsules."""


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


def digest(payload: bytes) -> str:
    if type(payload) is not bytes:
        raise ReplayFailure("digest input is not exact bytes")
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def require_digest(value: object, label: str) -> str:
    if type(value) is not str or SHA256_RE.fullmatch(value) is None:
        raise ReplayFailure(f"{label} is not a canonical SHA-256 digest")
    return value


def require_text(value: object, label: str) -> str:
    if (
        type(value) is not str
        or not value
        or value.strip() != value
        or "\x00" in value
    ):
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

    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_int=integer,
            parse_float=lambda _token: (_ for _ in ()).throw(
                ReplayFailure(f"{label} contains a float")
            ),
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


def _read_exact_regular_file(path: str) -> bytes:
    if path not in ACTUAL_FILE_PATHS:
        raise ReplayFailure("attempted to read a path outside the closed capsule")
    flags = os.O_RDONLY
    flags |= getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise ReplayFailure(f"capsule file is missing or unsafe: {path}") from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_FILE_BYTES:
            raise ReplayFailure(f"capsule file has an invalid type or size: {path}")
        chunks: list[bytes] = []
        remaining = before.st_size
        while remaining:
            chunk = os.read(descriptor, min(remaining, 64 * 1024))
            if not chunk:
                raise ReplayFailure(f"capsule file changed while reading: {path}")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            raise ReplayFailure(f"capsule file grew while reading: {path}")
        after = os.fstat(descriptor)
        if (
            after.st_dev != before.st_dev
            or after.st_ino != before.st_ino
            or after.st_size != before.st_size
            or after.st_mtime_ns != before.st_mtime_ns
        ):
            raise ReplayFailure(f"capsule file changed while reading: {path}")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def require_exact_inventory() -> dict[str, bytes]:
    try:
        entries = list(os.scandir("."))
    except OSError as exc:
        raise ReplayFailure("could not enumerate the capsule") from exc
    names: set[str] = set()
    for entry in entries:
        if entry.name in {".", ".."} or entry.is_symlink():
            raise ReplayFailure("capsule contains an unsafe directory entry")
        try:
            metadata = entry.stat(follow_symlinks=False)
        except OSError as exc:
            raise ReplayFailure("could not inspect a capsule entry") from exc
        if not stat.S_ISREG(metadata.st_mode):
            raise ReplayFailure("capsule must be one exact flat regular-file inventory")
        names.add(entry.name)
    if names != ACTUAL_FILE_PATHS:
        raise ReplayFailure("capsule has undeclared, missing, or nested files")
    return {path: _read_exact_regular_file(path) for path in sorted(names)}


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
        raise ReplayFailure(f"{label} identity differs from its canonical content")
    return declared


def _media_type(path: str) -> str:
    return "application/json" if path.endswith(".json") else "text/x-python"


def validate_capsule(
    payloads: dict[str, bytes],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    capsule = object_from(payloads, "capsule.json")
    identity(capsule, "digest", CAPSULE_KEYS, "capsule")
    if capsule["type"] != CAPSULE_TYPE:
        raise ReplayFailure("capsule type is unsupported")

    authority = require_keys(capsule["authority"], AUTHORITY_KEYS, "capsule.authority")
    route = require_keys(capsule["route"], ROUTE_BINDING_KEYS, "capsule.route")
    commands = require_keys(capsule["commands"], CAPSULE_COMMAND_KEYS, "capsule.commands")
    if authority["domain_pack_and_version"] != DOMAIN:
        raise ReplayFailure("capsule domain authority differs")
    for name in (
        "problem_manifest_digest",
        "problem_specification_hash",
        "acceptance_policy_digest",
        "closure_validator_digest",
        "audit_validator_digest",
        "audit_toolchain_digest",
        "audit_environment_digest",
        "primary_validator_digest",
        "primary_implementation_digest",
        "primary_toolchain_digest",
        "independent_validator_digest",
        "independent_implementation_digest",
        "independent_toolchain_digest",
        "reproduction_toolchain_digest",
    ):
        require_digest(authority[name], f"capsule.authority.{name}")
    require_text(authority["problem_id"], "capsule.authority.problem_id")
    require_text(authority["problem_version"], "capsule.authority.problem_version")
    primary_capability = require_token(
        authority["primary_capability"], "capsule.authority.primary_capability"
    )
    independent_capability = require_token(
        authority["independent_capability"],
        "capsule.authority.independent_capability",
    )
    if (
        primary_capability == independent_capability
        or authority["primary_validator_digest"]
        == authority["independent_validator_digest"]
        or authority["primary_implementation_digest"]
        == authority["independent_implementation_digest"]
    ):
        raise ReplayFailure(
            "capsule does not bind two distinct validator implementations"
        )

    for name in ROUTE_BINDING_KEYS - {"status", "edge_kind", "candidate_kind"}:
        require_digest(route[name], f"capsule.route.{name}")
    expected_route = KNOWN_ROUTES.get(
        digest(payloads["instance.json"])
    )
    if expected_route is None or (
        route["status"], route["edge_kind"], route["candidate_kind"]
    ) != expected_route:
        raise ReplayFailure("capsule route polarity differs from the exact instance")

    for name in CAPSULE_COMMAND_KEYS:
        require_digest(commands[name], f"capsule.commands.{name}")
    if commands["result_command_digest"] == commands["build_command_digest"]:
        raise ReplayFailure("result and build command identities must be distinct")

    payload_digests = capsule["payload_digests"]
    if type(payload_digests) is not dict or set(payload_digests) != CAPSULE_BOUND_PAYLOAD_PATHS:
        raise ReplayFailure("capsule payload digest inventory is inexact")
    for path in sorted(CAPSULE_BOUND_PAYLOAD_PATHS):
        if payload_digests[path] != digest(payloads[path]):
            raise ReplayFailure(f"capsule payload binding differs: {path}")

    citation = require_keys(capsule["citation"], frozenset({"citation"}), "capsule.citation")
    license_record = require_keys(
        capsule["license"], frozenset({"status", "use"}), "capsule.license"
    )
    require_text(citation["citation"], "capsule.citation.citation")
    require_text(license_record["status"], "capsule.license.status")
    require_text(license_record["use"], "capsule.license.use")
    return capsule, authority, route, commands


def validate_manifest(
    payloads: dict[str, bytes],
    capsule: dict[str, Any],
    authority: dict[str, Any],
    route: dict[str, Any],
    capsule_commands: dict[str, Any],
    producer_receipt_digest: str,
) -> None:
    manifest = object_from(payloads, "manifest.json")
    identity(manifest, "digest", MANIFEST_KEYS, "bundle manifest")

    expected_header = {
        "subject_digest": route["route_subject_digest"],
        "problem_id": authority["problem_id"],
        "problem_version": authority["problem_version"],
        "problem_manifest_digest": authority["problem_manifest_digest"],
        "problem_specification_hash": authority["problem_specification_hash"],
        "acceptance_policy_digest": authority["acceptance_policy_digest"],
        "toolchain_digest": authority["reproduction_toolchain_digest"],
    }
    if any(manifest[name] != value for name, value in expected_header.items()):
        raise ReplayFailure("bundle manifest authority header differs from capsule")
    platform = manifest["required_platform"]
    if type(platform) is not dict or set(platform) != {
        "machine",
        "python_implementation",
        "python_version",
        "system",
    } or any(require_text(value, f"required_platform.{name}") != value for name, value in platform.items()):
        raise ReplayFailure("bundle platform constraints have an inexact schema")
    if manifest["provenance"] != {
        "capsule_digest": capsule["digest"],
        "network": "disabled",
        "producer_isolation_receipt_digest": producer_receipt_digest,
    }:
        raise ReplayFailure("bundle provenance differs from capsule authority")
    if manifest["citation"] != capsule["citation"] or manifest["license"] != capsule["license"]:
        raise ReplayFailure("bundle citation or license differs from capsule")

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
    if type(commands) is not list or len(commands) != 2:
        raise ReplayFailure("bundle must carry exactly result and build commands")
    by_level: dict[str, dict[str, Any]] = {}
    command_ids: list[str] = []
    for index, command in enumerate(commands):
        command_id = identity(
            command,
            "command_digest",
            BUNDLE_COMMAND_KEYS,
            f"bundle command {index}",
        )
        command_ids.append(command_id)
        level = command["level"]
        if level in by_level or level not in {"result_verification", "build_reproduction"}:
            raise ReplayFailure("bundle command levels are not exact")
        by_level[level] = command
    if command_ids != sorted(set(command_ids)):
        raise ReplayFailure("bundle commands are not sorted by unique identity")

    expected_modes = {
        "result_verification": (
            "result",
            capsule_commands["result_command_digest"],
        ),
        "build_reproduction": (
            "build",
            capsule_commands["build_command_digest"],
        ),
    }
    for level, (mode, expected_id) in expected_modes.items():
        command = by_level[level]
        if (
            command["command_digest"] != expected_id
            or command["argv"] != ["python3", "-I", "-S", VERIFIER_PATH, mode]
            or command["executable_digest"]
            != capsule_commands["python_executable_digest"]
            or command["cwd"] != "."
            or type(command["expected_exit_code"]) is not int
            or command["expected_exit_code"] != 0
            or type(command["timeout_seconds"]) is not int
            or command["timeout_seconds"] != 20
            or type(command["memory_bytes"]) is not int
            or command["memory_bytes"] != 268_435_456
            or type(command["process_limit"]) is not int
            or command["process_limit"] != 1
        ):
            raise ReplayFailure(f"{level} command differs from the closed contract")


def validate_frozen_sources(payloads: dict[str, bytes]) -> None:
    expected = {
        "discover.py": DISCOVER_DIGEST,
        "verify_certificate.py": PRIMARY_CHECKER_DIGEST,
        "verify_certificate_independent.py": INDEPENDENT_CHECKER_DIGEST,
    }
    for path, expected_digest in expected.items():
        if digest(payloads[path]) != expected_digest:
            raise ReplayFailure(f"{path} is not the byte-identical frozen phase-1 source")


def bitstring(value: object, length: int, label: str) -> str:
    if (
        type(value) is not str
        or len(value) != length
        or any(character not in "01" for character in value)
    ):
        raise ReplayFailure(f"{label} is not an exact {length}-bit string")
    return value


def validate_instance(payloads: dict[str, bytes]) -> tuple[dict[str, Any], tuple[int, ...], tuple[int, ...]]:
    instance = object_from(payloads, "instance.json")
    require_keys(instance, INSTANCE_KEYS, "GF(2) instance")
    require_schema(instance, "GF(2) instance")
    row_count = instance["row_count"]
    column_count = instance["column_count"]
    if (
        instance["field"] != "GF(2)"
        or instance["encoding"] != "row-major-left-to-right-bitstrings-v1"
        or type(row_count) is not int
        or type(column_count) is not int
        or not 1 <= row_count <= 256
        or not 1 <= column_count <= 256
        or type(instance["rows"]) is not list
        or len(instance["rows"]) != row_count
    ):
        raise ReplayFailure("GF(2) instance header is invalid")
    rows = tuple(
        int(bitstring(row, column_count, f"instance row {index}"), 2)
        for index, row in enumerate(instance["rows"])
    )
    rhs_text = bitstring(instance["rhs"], row_count, "instance right-hand side")
    rhs = tuple(int(value) for value in rhs_text)
    instance_digest = digest(payloads["instance.json"])
    if instance_digest not in KNOWN_ROUTES:
        raise ReplayFailure("instance is not one of the exact phase-1 calibration systems")
    return instance, rows, rhs


def validate_candidate(
    payloads: dict[str, bytes],
    instance: dict[str, Any],
    rows: tuple[int, ...],
    rhs: tuple[int, ...],
) -> tuple[dict[str, Any], str, str, str]:
    candidate = object_from(payloads, "candidate.json")
    require_schema(candidate, "GF(2) candidate")
    if candidate.get("instance_payload_digest") != digest(payloads["instance.json"]):
        raise ReplayFailure("candidate is bound to another instance")
    row_count = instance["row_count"]
    column_count = instance["column_count"]
    keys = frozenset(candidate)
    if keys == SOLUTION_KEYS:
        solution_text = bitstring(candidate["solution_bits"], column_count, "solution")
        solution = int(solution_text, 2)
        if any(
            (row & solution).bit_count() % 2 != expected
            for row, expected in zip(rows, rhs, strict=True)
        ):
            raise ReplayFailure("candidate solution does not satisfy the exact system")
        semantics = (SOLUTION_KIND, "proved", "verified_by")
    elif keys == INCONSISTENCY_KEYS:
        combination_text = bitstring(
            candidate["row_combination_bits"], row_count, "row combination"
        )
        combination = int(combination_text, 2)
        combined_row = 0
        combined_rhs = 0
        for index, row in enumerate(rows):
            if combination & (1 << (row_count - 1 - index)):
                combined_row ^= row
                combined_rhs ^= rhs[index]
        if combined_row != 0 or combined_rhs != 1:
            raise ReplayFailure("candidate row combination does not derive 0 = 1")
        semantics = (INCONSISTENCY_KIND, "disproved", "refutes")
    else:
        raise ReplayFailure("candidate has an unsupported exact field set")
    expected_status, expected_edge, expected_kind = KNOWN_ROUTES[
        digest(payloads["instance.json"])
    ]
    kind, status, edge = semantics
    if (status, edge, kind) != (expected_status, expected_edge, expected_kind):
        raise ReplayFailure("candidate polarity differs from the exact calibration route")
    return candidate, kind, status, edge


def validate_scope(value: object, instance: dict[str, Any], instance_digest: str, label: str) -> dict[str, Any]:
    scope = require_keys(value, SCOPE_KEYS, label)
    require_schema(scope, label)
    if (
        scope["domain_pack_and_version"] != DOMAIN
        or scope["normalized_scope_digest"] != instance_digest
        or scope["scope_payload"] != instance
    ):
        raise ReplayFailure(f"{label} differs from the exact GF(2) instance scope")
    return scope


def validate_artifacts(
    payloads: dict[str, bytes],
    capsule: dict[str, Any],
    authority: dict[str, Any],
    route: dict[str, Any],
    producer_receipt: dict[str, Any],
    instance: dict[str, Any],
    candidate_kind: str,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    instance_digest = digest(payloads["instance.json"])
    scope = {
        "schema_version": 1,
        "domain_pack_and_version": DOMAIN,
        "normalized_scope_digest": instance_digest,
        "scope_payload": instance,
    }
    statement = object_from(payloads, "statement-artifact.json")
    statement_id = identity(statement, "artifact_digest", ARTIFACT_KEYS, "statement Artifact")
    validate_scope(statement["logical_scope"], instance, instance_digest, "statement Artifact scope")
    if (
        statement_id != route["statement_artifact_digest"]
        or statement["payload_digest"] != instance_digest
        or statement["kind"] != STATEMENT_KIND
        or statement["problem_version"] != authority["problem_version"]
        or statement["domain_pack_and_version"] != DOMAIN
        or require_text(statement["producer_attempt"], "statement producer_attempt") == ""
        or statement["parent_artifact_digests"] != []
        or statement["declared_trust_requirements"]
        != {
            "acceptance_policy_digest": authority["acceptance_policy_digest"],
            "semantic_fingerprint": authority["problem_specification_hash"],
        }
        or statement["provenance"]
        != {
            "package_id": authority["problem_id"],
            "semantic_fingerprint": authority["problem_specification_hash"],
            "semantic_role": "root_statement",
        }
        or statement["media_type"] != "application/json"
    ):
        raise ReplayFailure("statement Artifact authority or payload binding differs")

    candidate = object_from(payloads, "candidate-artifact.json")
    candidate_id = identity(candidate, "artifact_digest", ARTIFACT_KEYS, "candidate Artifact")
    validate_scope(candidate["logical_scope"], instance, instance_digest, "candidate Artifact scope")
    expected_capabilities = sorted(
        [authority["primary_capability"], authority["independent_capability"]]
    )
    provenance = require_keys(
        candidate["provenance"],
        CANDIDATE_PROVENANCE_KEYS,
        "candidate Artifact provenance",
    )
    expected_provenance = {
        "campaign_plan_digest": producer_receipt["campaign_plan_digest"],
        "command_spec_digest": producer_receipt["command_spec_digest"],
        "producer_attempt": producer_receipt["attempt_id"],
        "node_spec_digest": producer_receipt["node_spec_digest"],
        "quarantined_payload_digest": digest(payloads["candidate.json"]),
        "selected_action_digest": provenance["selected_action_digest"],
        "output_role": "candidate",
    }
    require_digest(
        expected_provenance["selected_action_digest"],
        "candidate provenance selected_action_digest",
    )
    if (
        candidate_id != route["candidate_artifact_digest"]
        or candidate["payload_digest"] != digest(payloads["candidate.json"])
        or candidate["kind"] != candidate_kind
        or candidate["problem_version"] != authority["problem_version"]
        or candidate["domain_pack_and_version"] != DOMAIN
        or candidate["producer_attempt"] != producer_receipt["attempt_id"]
        or candidate["parent_artifact_digests"] != [statement_id]
        or candidate["declared_trust_requirements"]
        != {"required_validation_capabilities": expected_capabilities}
        or provenance != expected_provenance
        or candidate["media_type"] != "application/json"
    ):
        raise ReplayFailure("candidate Artifact authority or parent binding differs")
    if statement["logical_scope"] != scope or candidate["logical_scope"] != scope:
        raise ReplayFailure("Artifact scopes differ from the canonical instance")
    return statement, candidate, scope


def validate_producer_receipt(
    payloads: dict[str, bytes],
    capsule: dict[str, Any],
    route: dict[str, Any],
) -> tuple[dict[str, Any], str]:
    receipt = require_keys(
        capsule["producer_receipt"], PRODUCER_RECEIPT_KEYS, "producer receipt"
    )
    receipt_id = identity(receipt, "digest", PRODUCER_RECEIPT_KEYS, "producer receipt")
    for name in (
        "campaign_plan_digest",
        "campaign_spec_digest",
        "command_spec_digest",
        "node_spec_digest",
        "execution_receipt_digest",
        "execution_policy_digest",
        "executor_authority_digest",
        "tool_and_model_policy_digest",
        "executable_digest",
    ):
        require_digest(receipt[name], f"producer receipt {name}")
    require_text(receipt["attempt_id"], "producer receipt attempt_id")
    require_utc(receipt["issued_at"], "producer receipt issued_at")
    path = receipt["resolved_executable_path"]
    if (
        type(path) is not str
        or not path.startswith("/")
        or PurePosixPath(path).as_posix() != path
        or any(part in {"", ".", ".."} for part in PurePosixPath(path).parts[1:])
    ):
        raise ReplayFailure("producer receipt executable path is not canonical absolute POSIX")
    if (
        receipt["classification"] != "repository_withheld"
        or receipt["executor_authority_digest"] != EXECUTOR_AUTHORITY
        or receipt["executable_source"] != "sealed_external"
        or receipt["executable_alias"] != "sealed-python"
        or receipt["raw_exit_status"] != "succeeded"
        or type(receipt["raw_exit_code"]) is not int
        or receipt["raw_exit_code"] != 0
        or type(receipt["expected_exit_code"]) is not int
        or receipt["expected_exit_code"] != 0
        or receipt["timed_out"] is not False
        or receipt["network_policy"] != "disabled"
        or receipt["filesystem_policy"] != "sealed-production-runtime-v1"
        or receipt["repository_package_withheld"] is not True
        or receipt["ambient_runtime_content_frozen"] is not False
        or receipt["originality_claimed"] is not False
        or receipt["input_artifact_digests"]
        != [route["statement_artifact_digest"]]
    ):
        raise ReplayFailure("producer receipt does not assert the exact successful sealed boundary")
    bindings = receipt["declared_problem_inputs"]
    if type(bindings) is not list or len(bindings) != 1:
        raise ReplayFailure("producer receipt must bind exactly one problem input")
    binding = require_keys(bindings[0], DECLARED_INPUT_KEYS, "declared problem input")
    instance_digest = digest(payloads["instance.json"])
    if (
        binding["role"] != "instance"
        or binding["artifact_kind"] != STATEMENT_KIND
        or binding["artifact_digest"] != route["statement_artifact_digest"]
        or binding["artifact_envelope_digest"]
        != digest(payloads["statement-artifact.json"])
        or binding["payload_digest"] != instance_digest
        or binding["relative_path"]
        != f"../inputs/0000-{instance_digest[7:]}.bin"
        or binding["classification"] != "declared_problem_input"
    ):
        raise ReplayFailure("producer receipt input envelope/payload binding differs")
    return receipt, receipt_id


def validate_graph(
    payloads: dict[str, bytes],
    authority: dict[str, Any],
    route_binding: dict[str, Any],
    scope: dict[str, Any],
    statement: dict[str, Any],
    candidate: dict[str, Any],
    status: str,
    edge_kind: str,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any]]:
    claim = object_from(payloads, "root-claim.json")
    claim_id = identity(claim, "claim_digest", CLAIM_KEYS, "root Claim")
    if (
        claim_id != route_binding["root_claim_digest"]
        or claim["problem_version"] != authority["problem_version"]
        or claim["kind"] != "existence"
        or claim["statement_artifact_digest"] != statement["artifact_digest"]
        or claim["logical_scope"] != scope
    ):
        raise ReplayFailure("root Claim differs from the exact existential statement")

    edge = object_from(payloads, "evidence-edge.json")
    edge_id = identity(edge, "edge_digest", EDGE_KEYS, "EvidenceEdge")
    if (
        edge_id != route_binding["evidence_edge_digest"]
        or edge["kind"] != edge_kind
        or edge["parent_claim_digest"] != claim_id
        or edge["child_claim_digests"] != []
        or edge["evidence_artifact_digests"] != [candidate["artifact_digest"]]
    ):
        raise ReplayFailure("EvidenceEdge shape or polarity differs")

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
        or dependency["claim_digests"] != [claim_id]
        or dependency["edge_digests"] != [edge_id]
        or dependency["artifact_digests"] != expected_artifacts
        or dependency["child_closure_digests"] != []
    ):
        raise ReplayFailure("DependencyClosure is not the exact two-Artifact leaf")

    route = object_from(payloads, "route-subject.json")
    route_id = identity(route, "digest", ROUTE_KEYS, "ClosureRouteSubject")
    if (
        route_id != route_binding["route_subject_digest"]
        or route["problem_manifest_digest"] != authority["problem_manifest_digest"]
        or route["claim_digest"] != claim_id
        or route["logical_scope"] != scope
        or route["derived_status"] != status
        or route["supporting_edge_digest"] != edge_id
        or route["dependency_closure_digest"] != dependency_id
        or route["acceptance_policy_digest"] != authority["acceptance_policy_digest"]
        or route["closure_validator_digest"] != authority["closure_validator_digest"]
    ):
        raise ReplayFailure("ClosureRouteSubject authority or polarity differs")
    return claim, edge, dependency, route


def validate_validation_record(
    record: object,
    *,
    label: str,
    artifact: dict[str, Any],
    expected_validator: str,
    expected_toolchain: str,
    authority: dict[str, Any],
    scope: dict[str, Any],
) -> tuple[dict[str, Any], datetime]:
    selected = require_keys(record, VALIDATION_KEYS, label)
    identity(selected, "digest", VALIDATION_KEYS, label)
    timestamp = require_utc(selected["timestamp"], f"{label}.timestamp")
    if (
        selected["artifact_digest"] != artifact["artifact_digest"]
        or selected["validator_digest"] != expected_validator
        or selected["logical_scope"] != scope
        or selected["result"] is not True
        or selected["supported_trust_classification"] != "external_checked"
        or selected["toolchain_digest"] != expected_toolchain
        or selected["acceptance_policy_digest"]
        != authority["acceptance_policy_digest"]
    ):
        raise ReplayFailure(f"{label} authority, scope, or positive result differs")
    return selected, timestamp


def validate_validation_set(
    payloads: dict[str, bytes],
    *,
    path: str,
    label: str,
    expected_digest: str,
    expected_capability: str,
    expected_validator: str,
    expected_toolchain: str,
    statement: dict[str, Any],
    candidate: dict[str, Any],
    authority: dict[str, Any],
    scope: dict[str, Any],
) -> tuple[dict[str, Any], tuple[datetime, datetime]]:
    validation_set = object_from(payloads, path)
    set_id = identity(validation_set, "digest", VALIDATION_SET_KEYS, label)
    if (
        set_id != expected_digest
        or validation_set["capability"] != expected_capability
        or validation_set["validator_digest"] != expected_validator
        or validation_set["toolchain_digest"] != expected_toolchain
    ):
        raise ReplayFailure(f"{label} wrapper authority differs")
    statement_record, statement_time = validate_validation_record(
        validation_set["statement_validation"],
        label=f"{label} statement ValidationRecord",
        artifact=statement,
        expected_validator=expected_validator,
        expected_toolchain=expected_toolchain,
        authority=authority,
        scope=scope,
    )
    candidate_record, candidate_time = validate_validation_record(
        validation_set["candidate_validation"],
        label=f"{label} candidate ValidationRecord",
        artifact=candidate,
        expected_validator=expected_validator,
        expected_toolchain=expected_toolchain,
        authority=authority,
        scope=scope,
    )
    if statement_record["digest"] == candidate_record["digest"]:
        raise ReplayFailure(f"{label} collapses statement and candidate validation")
    return validation_set, (statement_time, candidate_time)


def validate_audit(
    payloads: dict[str, bytes],
    authority: dict[str, Any],
    route_binding: dict[str, Any],
    dependency: dict[str, Any],
    claim: dict[str, Any],
    edge: dict[str, Any],
    validation_times: tuple[datetime, ...],
) -> dict[str, Any]:
    audit = object_from(payloads, "audit.json")
    audit_id = identity(audit, "digest", AUDIT_KEYS, "AuditRecord")
    timestamp = require_utc(audit["timestamp"], "AuditRecord.timestamp")
    check_results = audit["check_results"]
    if type(check_results) is not list or len(check_results) != 1:
        raise ReplayFailure("AuditRecord must carry one exact dependency check")
    check = require_keys(check_results[0], AUDIT_CHECK_KEYS, "dependency audit check")
    if (
        check != {
            "schema_version": 1,
            "check": "exact-generated-gf2-leaf-dependency",
            "passed": True,
            "root_claim_digest": claim["claim_digest"],
            "edge_digest": edge["edge_digest"],
            "artifact_digests": dependency["artifact_digests"],
        }
        or audit_id != route_binding["audit_digest"]
        or audit["subject_digest"] != dependency["digest"]
        or audit["acceptance_policy_digest"] != authority["acceptance_policy_digest"]
        or audit["findings"] != []
        or audit["result"] != "audited"
        or audit["auditor_digest"] != authority["audit_validator_digest"]
        or audit["toolchain_digest"] != authority["audit_toolchain_digest"]
        or audit["environment_digest"] != authority["audit_environment_digest"]
        or timestamp < max(validation_times)
    ):
        raise ReplayFailure("AuditRecord does not bind the exact accepted dependency leaf")
    return audit


def load_module(path: str, module_name: str) -> ModuleType:
    if path not in {
        "discover.py",
        "verify_certificate.py",
        "verify_certificate_independent.py",
    }:
        raise ReplayFailure("dynamic import path is outside the frozen source set")
    try:
        specification = importlib.util.spec_from_file_location(module_name, path)
        if specification is None or specification.loader is None:
            raise ReplayFailure(f"could not load {path}")
        module = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(module)
    except ReplayFailure:
        raise
    except Exception as exc:
        raise ReplayFailure(f"frozen module import failed: {path}") from exc
    return module


def run_checker(path: str, module_name: str, instance: bytes, candidate: bytes) -> str:
    module = load_module(path, module_name)
    check = getattr(module, "check", None)
    if not callable(check):
        raise ReplayFailure(f"{path} does not expose callable check")
    try:
        result = check(instance, candidate)
    except Exception as exc:
        raise ReplayFailure(f"{path} raised during direct certificate checking") from exc
    if (
        type(result) is not tuple
        or len(result) != 2
        or result[0] is not True
        or type(result[1]) is not str
        or not result[1]
        or result[1].strip() != result[1]
    ):
        raise ReplayFailure(f"{path} did not return one exact positive check result")
    return result[1]


def replay(mode: str) -> dict[str, Any]:
    if mode not in {"result", "build"}:
        raise ReplayFailure("mode must be exactly 'result' or 'build'")
    payloads = require_exact_inventory()
    validate_frozen_sources(payloads)
    capsule, authority, route_binding, capsule_commands = validate_capsule(payloads)
    producer_receipt, producer_receipt_digest = validate_producer_receipt(
        payloads, capsule, route_binding
    )
    if (
        producer_receipt["executable_digest"]
        != capsule_commands["python_executable_digest"]
    ):
        raise ReplayFailure(
            "producer and isolated reproduction Python executable identities differ"
        )
    validate_manifest(
        payloads,
        capsule,
        authority,
        route_binding,
        capsule_commands,
        producer_receipt_digest,
    )

    instance, rows, rhs = validate_instance(payloads)
    _candidate, candidate_kind, status, edge_kind = validate_candidate(
        payloads, instance, rows, rhs
    )
    if (
        route_binding["candidate_kind"] != candidate_kind
        or route_binding["status"] != status
        or route_binding["edge_kind"] != edge_kind
    ):
        raise ReplayFailure("capsule route facts differ from candidate semantics")
    statement, candidate, scope = validate_artifacts(
        payloads,
        capsule,
        authority,
        route_binding,
        producer_receipt,
        instance,
        candidate_kind,
    )
    claim, edge, dependency, route = validate_graph(
        payloads,
        authority,
        route_binding,
        scope,
        statement,
        candidate,
        status,
        edge_kind,
    )
    primary, primary_times = validate_validation_set(
        payloads,
        path="validation-primary.json",
        label="primary validation set",
        expected_digest=route_binding["primary_validation_digest"],
        expected_capability=authority["primary_capability"],
        expected_validator=authority["primary_validator_digest"],
        expected_toolchain=authority["primary_toolchain_digest"],
        statement=statement,
        candidate=candidate,
        authority=authority,
        scope=scope,
    )
    independent, independent_times = validate_validation_set(
        payloads,
        path="validation-independent.json",
        label="independent validation set",
        expected_digest=route_binding["independent_validation_digest"],
        expected_capability=authority["independent_capability"],
        expected_validator=authority["independent_validator_digest"],
        expected_toolchain=authority["independent_toolchain_digest"],
        statement=statement,
        candidate=candidate,
        authority=authority,
        scope=scope,
    )
    issued_at = require_utc(producer_receipt["issued_at"], "producer receipt issued_at")
    validation_times = (*primary_times, *independent_times)
    if any(timestamp < issued_at for timestamp in validation_times):
        raise ReplayFailure("Artifact validation predates producer execution authority")
    audit = validate_audit(
        payloads,
        authority,
        route_binding,
        dependency,
        claim,
        edge,
        validation_times,
    )

    primary_reason = run_checker(
        "verify_certificate.py",
        "proofgraph_generated_gf2_primary_replay",
        payloads["instance.json"],
        payloads["candidate.json"],
    )
    independent_reason = run_checker(
        "verify_certificate_independent.py",
        "proofgraph_generated_gf2_independent_replay",
        payloads["instance.json"],
        payloads["candidate.json"],
    )

    if mode == "build":
        module = load_module(
            "discover.py", "proofgraph_generated_gf2_discovery_replay"
        )
        produce = getattr(module, "produce", None)
        if not callable(produce):
            raise ReplayFailure("discover.py does not expose callable produce")
        try:
            rebuilt = produce(payloads["instance.json"], operation_limit=1000)
        except Exception as exc:
            raise ReplayFailure("discover.py failed during deterministic build replay") from exc
        if type(rebuilt) is not bytes or rebuilt != payloads["candidate.json"]:
            raise ReplayFailure("build replay candidate bytes differ from submission")

    # Referencing these verified records here makes accidental removal from the
    # closed replay path conspicuous to static review.
    if (
        primary["digest"] == independent["digest"]
        or audit["digest"] != route_binding["audit_digest"]
        or route["digest"] != route_binding["route_subject_digest"]
    ):
        raise ReplayFailure("independent evidence identities unexpectedly collapse")

    return {
        "accepted": True,
        "candidate_artifact_digest": candidate["artifact_digest"],
        "candidate_payload_digest": candidate["payload_digest"],
        "independent_reason": independent_reason,
        "mode": mode,
        "primary_reason": primary_reason,
        "route_subject_digest": route["digest"],
        "schema_version": 1,
        "status": status,
    }


def main(arguments: list[str] | None = None) -> int:
    selected = sys.argv[1:] if arguments is None else arguments
    if len(selected) != 1 or selected[0] not in {"result", "build"}:
        failure = {
            "accepted": False,
            "error": "usage: verify_result.py {result|build}",
            "schema_version": 1,
        }
        sys.stderr.buffer.write(canonical(failure) + b"\n")
        return 2
    try:
        result = replay(selected[0])
    except (OSError, TypeError, ReplayFailure) as exc:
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
