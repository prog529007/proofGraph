#!/usr/bin/env python3
"""Deterministically replay one C5 calibration pre-closure result capsule.

The script is deliberately standalone and stdlib-only.  It rechecks the exact
candidate, route polarity, claim/edge/dependency identities, policy/registry
resolution, and recorded artifact-validator bindings.  Runtime execution-DAG
bindings are added to the same closed input contract by the campaign harness;
no discovery process or network access is required.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys
from typing import Any


# Importing the bundled checker is a read-only operation.  Do not let Python
# create an incidental __pycache__ inside the verified extraction directory.
sys.dont_write_bytecode = True


SCHEMA_VERSION = 1
SHA256_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
POSITIVE_RESULTS = {"passed", "success", "succeeded", "valid", "verified"}
LEAN_TRUST = {"lean_native_verified", "lean_kernel_verified"}

ROUTE_KEYS = {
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
PROBLEM_MANIFEST_KEYS = {
    "schema_version",
    "id",
    "version",
    "source",
    "parameters",
    "formal_target",
    "models",
    "symmetries",
    "acceptance_policy_digest",
}
CLAIM_KEYS = {
    "schema_version",
    "claim_digest",
    "problem_version",
    "kind",
    "statement_artifact_digest",
    "logical_scope",
}
EDGE_REQUIRED_KEYS = {
    "schema_version",
    "edge_digest",
    "kind",
    "parent_claim_digest",
    "child_claim_digests",
    "evidence_artifact_digests",
}
EDGE_OPTIONAL_KEYS = {"assembly_artifact_digest", "coverage_obligation_digest"}
DEPENDENCY_KEYS = {
    "schema_version",
    "digest",
    "root_claim_digest",
    "claim_digests",
    "edge_digests",
    "artifact_digests",
    "child_closure_digests",
}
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
VALIDATION_KEYS = {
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
AUDIT_KEYS = {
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
POLICY_KEYS = {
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
REGISTRY_KEYS = {
    "schema_version",
    "digest",
    "validator_entries",
    "reproducer_entries",
}
VALIDATOR_ENTRY_KEYS = {
    "capability",
    "validator_digest",
    "implementation_digest",
    "toolchain_digest",
    "supported_trust_classification",
}
LEAN_OUTPUT_KEYS = {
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
LEAN_PROVENANCE_KEYS = {
    "schema_version",
    "locked_spec_digest",
    "theorem_name",
    "theorem_type",
    "build_output_digest",
    "command_digest",
}
LEAN_CONTEXT_KEYS = {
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
PACKAGE_ID = "proofgraph.graphs.calibration.c5-triangle-free-bipartite"
DOMAIN_PACK_AND_VERSION = "proofgraph.graphs@1"
CANDIDATE_KIND = "proofgraph.graphs/C5Counterexample@1"
CANDIDATE_PAYLOAD_DIGEST = (
    "sha256:ab76fc50a24105a3faf3e797dd291756eab1491077f206d302c0db8298b96f97"
)
SEMANTIC_CAPABILITY = "proofgraph.graphs.c5.semantic_triangle.external"
PRIMARY_CAPABILITY = "proofgraph.graphs.c5.counterexample.primary"
INDEPENDENT_CAPABILITY = "proofgraph.graphs.c5.counterexample.independent"
LEAN_CAPABILITY = "proofgraph.graphs.c5.claim.lean_kernel"
REQUIRED_CAPABILITIES = {
    SEMANTIC_CAPABILITY,
    PRIMARY_CAPABILITY,
    INDEPENDENT_CAPABILITY,
    LEAN_CAPABILITY,
    "core.closure.validate",
    "core.audit.dependency",
}
THEOREM_NAME = "ProofGraphC5Calibration.not_target"
THEOREM_TYPE = "¬ProofGraphC5Calibration.Target"
FIXED_TIMESTAMP = "2026-08-12T12:00:00Z"
EXPECTED_SCOPE_PAYLOAD = {
    "minimum_vertex_count": 0,
    "schema_version": SCHEMA_VERSION,
    "scope_type": "finite-simple-undirected-order-interval-v1",
}
EXPECTED_SCOPE = {
    "schema_version": SCHEMA_VERSION,
    "domain_pack_and_version": DOMAIN_PACK_AND_VERSION,
    "normalized_scope_digest": "",
    "scope_payload": EXPECTED_SCOPE_PAYLOAD,
}
EXPECTED_SCOPE["normalized_scope_digest"] = (
    "sha256:" + hashlib.sha256(
        json.dumps(
            EXPECTED_SCOPE_PAYLOAD,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()
)
EXPECTED_PARAMETERS = {
    "conventions": {
        "adjacency": "symmetric Boolean relation",
        "bipartite": "proper Boolean vertex coloring",
        "finite_simple_undirected": True,
        "loops": False,
        "triangle_free": "no three vertices span a triangle",
    },
    "target_region": {
        "minimum_vertex_count": 0,
        "scope_type": "finite-simple-undirected-order-interval-v1",
    },
    "variables": [{"name": "G", "type": "FiniteSimpleGraph"}],
}
APPROVAL_KEYS = {
    "schema_version",
    "digest",
    "type",
    "decision",
    "problem_id",
    "problem_version",
    "semantic_fingerprint",
    "acceptance_policy_digest",
    "validator_registry_digest",
    "approved_by",
    "approved_at",
}
LEAN_BINDER_COMMAND = {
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
SEMANTIC_OUTPUT_KEYS = {
    "schema_version",
    "accepted",
    "artifact_digest",
    "artifact_envelope_digest",
    "executable_model_digest",
    "payload_digest",
    "predicate",
    "sanity_suite_digest",
    "statement_snapshot_digest",
    "target_holds",
}
CANDIDATE_OUTPUT_KEYS = {
    "schema_version",
    "accepted",
    "artifact_digest",
    "artifact_envelope_digest",
    "checker_digest",
    "payload_digest",
    "reason",
}
COMMAND_SPEC_KEYS = {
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
WORKFLOW_KEYS = {
    "schema_version",
    "digest",
    "validator_digest",
    "toolchain_digest",
    "command_spec_digests",
}
EXECUTION_KEYS = {
    "schema_version",
    "digest",
    "validation_record_digest",
    "stage",
    "artifact_digest",
    "capability",
    "acceptance_policy_digest",
    "validator_registry_digest",
    "validator_digest",
    "validator_implementation_digest",
    "validator_toolchain_digest",
    "workflow_spec_digest",
    "command_spec_digest",
    "stage_implementation_digest",
    "stage_toolchain_digest",
    "executable_alias",
    "executable_digest",
    "resolved_executable_path",
    "attempt_id",
    "attempt_record_digest",
    "terminal_event_digest",
    "input_bindings",
    "upstream_execution_digests",
    "result_blob_digest",
    "stdout_digest",
    "stderr_digest",
    "executor_authority_digest",
    "executor_interface_version",
    "isolation_backend",
    "timestamp",
}
INPUT_BINDING_KEYS = {"role", "relative_path", "blob_digest", "storage_class"}
ATTEMPT_KEYS = {
    "schema_version",
    "attempt_id",
    "campaign_id",
    "campaign_spec_digest",
    "campaign_activation_digest",
    "parent_attempt_ids",
    "node_spec_digest",
    "configuration_digest",
    "input_artifact_digests",
    "environment_digest",
    "scheduled_at",
}
NODE_SPEC_KEYS = {
    "schema_version",
    "id",
    "version",
    "implementation_digest",
    "domain_pack_and_version",
    "input_types",
    "output_types",
    "deterministic",
    "resource_limits",
    "network_policy",
    "required_validation_capabilities",
    "retry_policy",
    "toolchain_digest",
}
ATTEMPT_EVENT_KEYS = {
    "schema_version",
    "digest",
    "attempt_id",
    "sequence_number",
    "event_type",
    "timestamp",
    "exit_status",
    "output_blob_digests",
    "diagnostic_blob_digests",
    "resource_usage",
}
POLICY_COMPARISON_KEYS = {
    "schema_version",
    "digest",
    "baseline_policy_digest",
    "candidate_policy_digest",
    "comparison",
    "field_comparisons",
}
CAMPAIGN_KEYS = {
    "schema_version",
    "digest",
    "campaign_id",
    "version",
    "problem_version",
    "root_claim",
    "knowledge_snapshot",
    "budget",
    "stop_policy",
    "acceptance_policy_digest",
    "tool_and_model_policy",
    "network_policy",
    "human_approval_policy",
    "publication_policy",
}
ACTIVATION_KEYS = {
    "schema_version",
    "digest",
    "campaign_spec_digest",
    "problem_manifest_digest",
    "semantic_approval_digest",
    "acceptance_policy_digest",
    "validator_registry_digest",
    "policy_comparison_digest",
    "activated_at",
}
TELEMETRY_KEYS = {
    "schema_version",
    "timestamp",
    "attempt_id",
    "campaign_id",
    "campaign_spec_digest",
    "problem_version",
    "claim_digest",
    "domain_pack_and_version",
    "problem_features",
    "problem_feature_extractor_digest",
    "claim_features",
    "claim_feature_extractor_digest",
    "representation_ids",
    "strategy_id",
    "scheduler_policy_digest",
    "candidate_action_digests",
    "selected_action_digest",
    "selection_probability",
    "budget_state_before",
    "budget_state_after",
    "node_spec_digest",
    "tool_and_model_versions",
    "validator_digest",
    "random_seed",
    "input_digests",
    "output_digests",
    "outcome",
    "diagnostic_class",
    "diagnostic_classifier_digest",
    "raw_diagnostic_digest",
    "coverage_delta",
    "reused_artifacts",
    "human_interventions",
    "token_cost",
    "compute_cost",
    "wall_time",
    "peak_memory",
}
BUNDLE_MANIFEST_KEYS = {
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
BUNDLE_FILE_KEYS = {
    "schema_version",
    "path",
    "payload_digest",
    "size_bytes",
    "media_type",
    "executable",
}
BUNDLE_COMMAND_KEYS = {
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
VALIDATOR_LOCK_KEYS = {
    "schema_version",
    "digest",
    "type",
    "interface_version",
    "package_id",
    "components",
    "command_specs",
    "workflow_specs",
    "validator_entries",
}
VALIDATOR_LOCK_ENTRY_KEYS = {
    *VALIDATOR_ENTRY_KEYS,
    "implementation_closure_digest",
    "implementation_paths",
    "toolchain_paths",
}
COMPONENT_KEYS = {"path", "role", "digest", "byte_length"}
REPRODUCTION_LOCK_KEYS = {
    "schema_version",
    "digest",
    "type",
    "interface_version",
    "package_id",
    "commands",
    "reproducer_entries",
}
REPRODUCER_ENTRY_KEYS = {
    "level",
    "runner_digest",
    "allowed_command_digests",
    "implementation_digest",
    "toolchain_digest",
}
REPRODUCER_LOCK_ENTRY_KEYS = {
    *REPRODUCER_ENTRY_KEYS,
    "implementation_paths",
    "toolchain_paths",
}


class ReplayFailure(ValueError):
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
        raise ReplayFailure(f"value is not canonicalizable JSON: {exc}") from exc


def digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def reject_constant(value: str) -> Any:
    raise ReplayFailure(f"non-finite JSON constant {value!r}")


def reject_duplicates(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ReplayFailure(f"duplicate JSON key {key!r}")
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
        raise ReplayFailure(f"{label} is not strict JSON: {exc}") from exc
    if canonical(value) != payload:
        raise ReplayFailure(f"{label} is not exact canonical JSON")
    return value


def strict_object(path: str, expected_keys: set[str]) -> dict[str, Any]:
    value = strict_json(Path(path).read_bytes(), path)
    if not isinstance(value, dict) or set(value) != expected_keys:
        raise ReplayFailure(f"{path} has an inexact object schema")
    return value


def require_digest(value: Any, label: str) -> str:
    if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None:
        raise ReplayFailure(f"{label} is not a canonical SHA-256 digest")
    return value


def verify_identity(value: dict[str, Any], identity_field: str, label: str) -> str:
    declared = require_digest(value.get(identity_field), f"{label}.{identity_field}")
    identity_input = dict(value)
    del identity_input[identity_field]
    if digest(canonical(identity_input)) != declared:
        raise ReplayFailure(f"{label} identity does not match canonical content")
    return declared


def semantic_fingerprint(problem_manifest: dict[str, Any]) -> str:
    """Recompute the v1 semantic transcript from bundled frozen package bytes."""

    formal = problem_manifest.get("formal_target")
    models = problem_manifest.get("models")
    if not isinstance(formal, dict) or not isinstance(models, dict):
        raise ReplayFailure("problem formal target/models are malformed")
    components = (
        ("parameters.canonical.json", canonical(problem_manifest["parameters"])),
        (
            "formal_target.canonical.json",
            canonical({"module": formal.get("module"), "theorem": formal.get("theorem")}),
        ),
        ("models.paths.canonical.json", canonical(models)),
        ("symmetries.canonical.json", canonical(problem_manifest["symmetries"])),
        (
            "source.statement_snapshot.raw",
            Path("referee/package/statement.md").read_bytes(),
        ),
        (
            "models.executable.raw",
            Path("referee/package/executable_model.py").read_bytes(),
        ),
        (
            "models.lean_spec.raw",
            Path("referee/package/reproduction/Verification.lean").read_bytes(),
        ),
        (
            "counterexample.schema.raw",
            Path("referee/package/counterexample.schema.json").read_bytes(),
        ),
        (
            "sanity.examples.raw",
            Path("referee/package/sanity/examples.json").read_bytes(),
        ),
    )
    transcript = bytearray(b"ProofGraph semantic fingerprint\x00v1\x00")
    for label, payload in components:
        encoded = label.encode("utf-8")
        transcript.extend(len(encoded).to_bytes(8, "big"))
        transcript.extend(encoded)
        transcript.extend(len(payload).to_bytes(8, "big"))
        transcript.extend(payload)
    return digest(bytes(transcript))


def require_exact_scope(value: Any, label: str) -> None:
    """Require the one normalized, unbounded finite-simple-graph scope."""

    if value != EXPECTED_SCOPE:
        raise ReplayFailure(f"{label} is not the exact unbounded graph scope")
    payload = value.get("scope_payload") if isinstance(value, dict) else None
    if not isinstance(payload, dict) or "maximum_vertex_count" in payload:
        raise ReplayFailure(f"{label} encodes a forbidden upper bound")
    if digest(canonical(payload)) != value["normalized_scope_digest"]:
        raise ReplayFailure(f"{label} normalized scope digest differs")


def require_timestamp(value: Any, label: str) -> str:
    if (
        not isinstance(value, str)
        or re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value) is None
    ):
        raise ReplayFailure(f"{label} is not an exact UTC-second timestamp")
    return value


def exact_execution_timestamp(approved_at: str) -> str:
    require_timestamp(approved_at, "approval.approved_at")
    return max(FIXED_TIMESTAMP, approved_at)


def require_duplicate(left: str, right: str, label: str) -> None:
    if Path(left).read_bytes() != Path(right).read_bytes():
        raise ReplayFailure(f"{label} duplicate bytes differ")


def descriptor_digest(kind: str, fields: dict[str, Any]) -> str:
    return digest(
        canonical({"descriptor_type": kind, "descriptor_version": 1, **fields})
    )


def file_set_digest(paths: list[str], *, label: str) -> str:
    """Recompute a lock file-set digest from its bundled repository mirror."""

    if not paths or paths != list(dict.fromkeys(paths)):
        raise ReplayFailure(f"{label} paths must be nonempty and unique")
    payloads: list[tuple[str, bytes]] = []
    for relative in paths:
        if (
            not isinstance(relative, str)
            or not relative
            or relative.startswith("/")
            or "\\" in relative
            or any(part in {"", ".", ".."} for part in relative.split("/"))
        ):
            raise ReplayFailure(f"{label} contains an unsafe repository path")
        mirror = Path("referee/repository").joinpath(*relative.split("/"))
        if mirror.is_symlink() or not mirror.is_file():
            raise ReplayFailure(f"{label} repository mirror is absent: {relative}")
        payloads.append((relative, mirror.read_bytes()))
    transcript = bytearray(b"ProofGraph exact file set\x00v1\x00")
    for relative, payload in sorted(payloads):
        encoded = relative.encode("utf-8")
        transcript.extend(len(encoded).to_bytes(8, "big"))
        transcript.extend(encoded)
        transcript.extend(len(payload).to_bytes(8, "big"))
        transcript.extend(payload)
    return digest(bytes(transcript))


def validate_package_duplicates(
    *,
    problem_manifest: dict[str, Any],
    policy: dict[str, Any],
    registry: dict[str, Any],
    approval: dict[str, Any],
    policy_comparison: dict[str, Any],
) -> None:
    """Reject split-view copies of every package/authority input."""

    duplicate_pairs = (
        ("problem-manifest.json", "referee/package/problem.yaml", "manifest"),
        (
            "acceptance-policy.json",
            "referee/package/acceptance_policy.yaml",
            "acceptance policy",
        ),
        (
            "validator-registry.json",
            "referee/package/validator_registry.yaml",
            "validator registry",
        ),
        (
            "validator_implementations.lock.json",
            "referee/package/validator_implementations.lock.json",
            "validator implementation lock",
        ),
        (
            "reproduction_commands.lock.json",
            "referee/package/reproduction_commands.lock.json",
            "reproduction lock",
        ),
        ("toolchain.lock.json", "referee/package/toolchain.lock.json", "toolchain lock"),
        ("lean-toolchain", "referee/package/lean-toolchain", "Lean toolchain"),
        (
            "Verification.lean",
            "referee/package/reproduction/Verification.lean",
            "flattened Lean verification",
        ),
        ("statement.md", "referee/package/statement.md", "statement"),
        (
            "verify_counterexample.py",
            "referee/package/verify_counterexample.py",
            "primary checker",
        ),
        (
            "verify_counterexample_independent.py",
            "referee/package/verify_counterexample_independent.py",
            "independent checker",
        ),
        (
            "route-subject.json",
            "referee/evidence/route-subject.json",
            "route subject",
        ),
        (
            "artifact-statement.json",
            "referee/evidence/artifact-statement.json",
            "statement Artifact",
        ),
        (
            "artifact-candidate.json",
            "referee/evidence/artifact-candidate.json",
            "candidate Artifact",
        ),
        ("claim.json", "referee/evidence/claim.json", "claim"),
        ("edge.json", "referee/evidence/edge.json", "edge"),
        (
            "dependency-closure.json",
            "referee/evidence/dependency-closure.json",
            "dependency closure",
        ),
        (
            "semantic-approval.json",
            "referee/evidence/external-semantic-approval.json",
            "semantic approval",
        ),
        (
            "policy-comparison.json",
            "referee/evidence/policy-comparison.json",
            "policy comparison",
        ),
    )
    for left, right, label in duplicate_pairs:
        require_duplicate(left, right, label)
    if Path("problem-manifest.json").read_bytes() != canonical(problem_manifest):
        raise ReplayFailure("problem manifest transport differs from parsed manifest")
    if Path("acceptance-policy.json").read_bytes() != canonical(policy):
        raise ReplayFailure("acceptance policy transport differs from parsed policy")
    if Path("validator-registry.json").read_bytes() != canonical(registry):
        raise ReplayFailure("validator registry transport differs from parsed registry")
    if Path("semantic-approval.json").read_bytes() != canonical(approval):
        raise ReplayFailure("semantic approval transport differs from parsed approval")
    if Path("policy-comparison.json").read_bytes() != canonical(policy_comparison):
        raise ReplayFailure("policy comparison transport differs from parsed record")
    validations = strict_json(Path("validations.json").read_bytes(), "validations.json")
    if not isinstance(validations, dict) or not isinstance(
        validations.get("validation_records"), list
    ):
        raise ReplayFailure("validation transport is malformed")
    for index, record in enumerate(validations["validation_records"]):
        evidence_path = f"referee/evidence/validation-{index:02d}.json"
        if Path(evidence_path).read_bytes() != canonical(record):
            raise ReplayFailure("validation evidence duplicate differs")

    source = strict_json(
        Path("referee/package/problem.source.json").read_bytes(),
        "referee/package/problem.source.json",
    )
    source_keys = {
        "schema_version",
        "id",
        "version",
        "citation",
        "open_status_checked_at",
        "parameters",
        "formal_module",
        "formal_theorem",
        "executable_model_path",
        "lean_model_path",
        "evidence_artifact_kind",
        "symmetries",
    }
    if not isinstance(source, dict) or set(source) != source_keys:
        raise ReplayFailure("problem source definition has an inexact schema")
    expected_source = {
        "schema_version": SCHEMA_VERSION,
        "id": problem_manifest["id"],
        "version": problem_manifest["version"],
        "citation": problem_manifest["source"].get("citation"),
        "open_status_checked_at": problem_manifest["source"].get(
            "open_status_checked_at"
        ),
        "parameters": problem_manifest["parameters"],
        "formal_module": problem_manifest["formal_target"].get("module"),
        "formal_theorem": problem_manifest["formal_target"].get("theorem"),
        "executable_model_path": problem_manifest["models"].get("executable"),
        "lean_model_path": problem_manifest["models"].get("lean"),
        "evidence_artifact_kind": CANDIDATE_KIND,
        "symmetries": problem_manifest["symmetries"],
    }
    if source != expected_source:
        raise ReplayFailure("problem source definition differs from frozen manifest")


def expected_media_type(path: str) -> str:
    if path.endswith((".json", ".yaml")):
        return "application/json"
    if path.endswith(".lean"):
        return "text/x-lean"
    if path.endswith(".py"):
        return "text/x-python"
    if path.endswith(".md"):
        return "text/markdown"
    return "text/plain"


def validate_package_locks(
    registry: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any], dict[str, dict[str, Any]]]:
    """Re-derive every v2 lock identity solely from bundled mirror bytes."""

    validator_lock = strict_object(
        "validator_implementations.lock.json", VALIDATOR_LOCK_KEYS
    )
    reproduction_lock = strict_object(
        "reproduction_commands.lock.json", REPRODUCTION_LOCK_KEYS
    )
    verify_identity(validator_lock, "digest", "validator implementation lock")
    verify_identity(reproduction_lock, "digest", "reproduction command lock")
    for lock, expected_type, label in (
        (
            validator_lock,
            "proofgraph.validator-implementations.lock/1",
            "validator lock",
        ),
        (
            reproduction_lock,
            "proofgraph.reproduction-commands.lock/1",
            "reproduction lock",
        ),
    ):
        if (
            lock["schema_version"] != SCHEMA_VERSION
            or type(lock["schema_version"]) is not int
            or lock["interface_version"] != "proofgraph.package-lock/2"
            or lock["package_id"] != PACKAGE_ID
            or lock["type"] != expected_type
        ):
            raise ReplayFailure(f"{label} is not the exact C5 v2 lock")

    components = validator_lock["components"]
    if not isinstance(components, list) or any(
        not isinstance(item, dict) or set(item) != COMPONENT_KEYS
        for item in components
    ):
        raise ReplayFailure("validator lock component inventory has an inexact schema")
    ordering = [(item["role"], item["path"]) for item in components]
    if ordering != sorted(set(ordering)):
        raise ReplayFailure("validator lock components are not sorted and unique")
    component_by_path: dict[str, dict[str, Any]] = {}
    for item in components:
        relative = item["path"]
        if (
            not isinstance(relative, str)
            or not relative
            or relative.startswith("/")
            or "\\" in relative
            or any(part in {"", ".", ".."} for part in relative.split("/"))
        ):
            raise ReplayFailure("validator component path is unsafe")
        if relative in component_by_path:
            raise ReplayFailure("validator lock assigns multiple roles to one path")
        payload_path = Path("referee/repository").joinpath(*relative.split("/"))
        if payload_path.is_symlink() or not payload_path.is_file():
            raise ReplayFailure(f"validator component mirror is absent: {relative}")
        payload = payload_path.read_bytes()
        if (
            not isinstance(item["role"], str)
            or not item["role"]
            or item["digest"] != digest(payload)
            or item["byte_length"] != len(payload)
            or type(item["byte_length"]) is not int
        ):
            raise ReplayFailure(f"validator component descriptor differs: {relative}")
        duplicate_path: Path | None = None
        package_prefix = "problems/graph_c5_calibration/"
        if relative.startswith(package_prefix):
            candidate = Path("referee/package") / relative.removeprefix(
                package_prefix
            )
            if candidate.is_file():
                duplicate_path = candidate
        elif relative.startswith("src/proofgraph_graphs/"):
            candidate = Path("proofgraph_graphs") / Path(relative).name
            if candidate.is_file():
                duplicate_path = candidate
        elif relative in {
            "src/proofgraph/__init__.py",
            "src/proofgraph/canonical.py",
            "src/proofgraph/errors.py",
        }:
            candidate = Path("proofgraph") / Path(relative).name
            if candidate.is_file():
                duplicate_path = candidate
        elif relative == "tools/verify_graph_c5_result.py":
            duplicate_path = Path("verify_result.py")
        if duplicate_path is not None and duplicate_path.read_bytes() != payload:
            raise ReplayFailure(f"trust-bearing component has a split view: {relative}")
        component_by_path[relative] = item

    command_values = validator_lock["command_specs"]
    workflow_values = validator_lock["workflow_specs"]
    if not isinstance(command_values, list) or any(
        not isinstance(item, dict) or set(item) != COMMAND_SPEC_KEYS
        for item in command_values
    ):
        raise ReplayFailure("validator lock command specs have an inexact schema")
    if not isinstance(workflow_values, list) or any(
        not isinstance(item, dict) or set(item) != WORKFLOW_KEYS
        for item in workflow_values
    ):
        raise ReplayFailure("validator lock workflows have an inexact schema")
    commands: dict[str, dict[str, Any]] = {}
    for command in command_values:
        command_id = verify_identity(command, "digest", "locked validator command")
        if command_id in commands:
            raise ReplayFailure("validator lock repeats a command identity")
        commands[command_id] = command
    workflows: dict[str, dict[str, Any]] = {}
    for workflow in workflow_values:
        workflow_id = verify_identity(workflow, "digest", "locked validator workflow")
        command_ids = workflow["command_spec_digests"]
        if (
            workflow_id in workflows
            or not isinstance(command_ids, list)
            or not command_ids
            or len(command_ids) != len(set(command_ids))
            or any(item not in commands for item in command_ids)
        ):
            raise ReplayFailure("validator workflow command closure differs")
        workflows[workflow_id] = workflow

    lock_entries = validator_lock["validator_entries"]
    registry_entries = registry["validator_entries"]
    if not isinstance(lock_entries, list) or any(
        not isinstance(item, dict) or set(item) != VALIDATOR_LOCK_ENTRY_KEYS
        for item in lock_entries
    ):
        raise ReplayFailure("validator lock entries have an inexact v2 schema")
    lock_by_capability = {item["capability"]: item for item in lock_entries}
    registry_by_capability = {item["capability"]: item for item in registry_entries}
    if (
        len(lock_by_capability) != len(lock_entries)
        or set(lock_by_capability) != REQUIRED_CAPABILITIES
        or set(registry_by_capability) != REQUIRED_CAPABILITIES
    ):
        raise ReplayFailure("validator lock capability closure is not exact")
    referenced_component_paths: set[str] = set()
    workflow_capabilities = {
        SEMANTIC_CAPABILITY,
        PRIMARY_CAPABILITY,
        INDEPENDENT_CAPABILITY,
        LEAN_CAPABILITY,
    }
    for capability, locked in lock_by_capability.items():
        implementation_paths = locked["implementation_paths"]
        toolchain_paths = locked["toolchain_paths"]
        if not isinstance(implementation_paths, list) or not isinstance(
            toolchain_paths, list
        ):
            raise ReplayFailure("validator lock path closure is malformed")
        implementation_closure = file_set_digest(
            implementation_paths, label=f"{capability} implementation"
        )
        toolchain = file_set_digest(toolchain_paths, label=f"{capability} toolchain")
        referenced_component_paths.update(implementation_paths)
        referenced_component_paths.update(toolchain_paths)
        if (
            implementation_closure != locked["implementation_closure_digest"]
            or toolchain != locked["toolchain_digest"]
        ):
            raise ReplayFailure("validator lock file-set identity differs")
        expected_validator = descriptor_digest(
            "proofgraph.validator/3",
            {
                "capability": capability,
                "implementation_closure_digest": implementation_closure,
                "supported_trust_classification": locked[
                    "supported_trust_classification"
                ],
                "toolchain_digest": toolchain,
            },
        )
        if capability in workflow_capabilities:
            workflow = workflows.get(locked["implementation_digest"])
            if workflow is None or (
                workflow["validator_digest"] != locked["validator_digest"]
                or workflow["toolchain_digest"] != toolchain
            ):
                raise ReplayFailure("workflow validator lock binding differs")
        else:
            if locked["implementation_digest"] != implementation_closure:
                raise ReplayFailure("direct validator implementation closure differs")
            expected_validator = descriptor_digest(
                "proofgraph.validator/1",
                {
                    "capability": capability,
                    "implementation_digest": implementation_closure,
                    "supported_trust_classification": locked[
                        "supported_trust_classification"
                    ],
                    "toolchain_digest": toolchain,
                },
            )
        if locked["validator_digest"] != expected_validator:
            raise ReplayFailure("validator logical identity was not re-derived")
        registry_projection = {
            key: locked[key] for key in VALIDATOR_ENTRY_KEYS
        }
        if registry_by_capability.get(capability) != registry_projection:
            raise ReplayFailure("validator lock differs from live registry")
    if not referenced_component_paths <= set(component_by_path):
        raise ReplayFailure("validator file closure is absent from component inventory")
    if len(commands) != 6 or len(workflows) != 4:
        raise ReplayFailure("validator lock does not contain the exact six-stage set")
    used_command_ids: list[str] = []
    for capability in workflow_capabilities:
        workflow = workflows[lock_by_capability[capability]["implementation_digest"]]
        stages = [commands[item]["stage"] for item in workflow["command_spec_digests"]]
        expected_stages = (
            ["lean_build", "lean_audit", "artifact_binding"]
            if capability == LEAN_CAPABILITY
            else ["artifact_binding"]
        )
        if stages != expected_stages:
            raise ReplayFailure("locked validator workflow stage sequence differs")
        used_command_ids.extend(workflow["command_spec_digests"])
    if len(used_command_ids) != len(set(used_command_ids)) or set(
        used_command_ids
    ) != set(commands):
        raise ReplayFailure("validator lock command set is not exact and disjoint")

    reproduction_commands = reproduction_lock["commands"]
    if not isinstance(reproduction_commands, list) or any(
        not isinstance(item, dict) or set(item) != BUNDLE_COMMAND_KEYS
        for item in reproduction_commands
    ):
        raise ReplayFailure("reproduction lock commands have an inexact schema")
    reproduction_by_digest: dict[str, dict[str, Any]] = {}
    for command in reproduction_commands:
        command_id = verify_identity(command, "command_digest", "bundle command")
        if command_id in reproduction_by_digest:
            raise ReplayFailure("reproduction lock repeats a command identity")
        reproduction_by_digest[command_id] = command
    commands_by_level = {item["level"]: item for item in reproduction_commands}
    if len(commands_by_level) != 2 or set(commands_by_level) != {
        "result_verification",
        "build_reproduction",
    }:
        raise ReplayFailure("reproduction command levels are not exact")
    expected_command_shapes = {
        "result_verification": {
            "argv": ["python3", "verify_result.py"],
            "cwd": ".",
            "expected_exit_code": 0,
            "timeout_seconds": 10,
            "memory_bytes": 268_435_456,
            "process_limit": 1,
        },
        "build_reproduction": {
            "argv": ["lean", "-j", "1", "Verification.lean"],
            "cwd": ".",
            "expected_exit_code": 0,
            "timeout_seconds": 30,
            "memory_bytes": 8_589_934_592,
            "process_limit": 1,
        },
    }
    for level, expected in expected_command_shapes.items():
        command = commands_by_level[level]
        if any(command.get(key) != value for key, value in expected.items()):
            raise ReplayFailure(f"{level} command shape differs")

    reproducer_locks = reproduction_lock["reproducer_entries"]
    registry_reproducers = registry["reproducer_entries"]
    if not isinstance(reproducer_locks, list) or any(
        not isinstance(item, dict) or set(item) != REPRODUCER_LOCK_ENTRY_KEYS
        for item in reproducer_locks
    ) or not isinstance(registry_reproducers, list) or any(
        not isinstance(item, dict) or set(item) != REPRODUCER_ENTRY_KEYS
        for item in registry_reproducers
    ):
        raise ReplayFailure("reproducer registry/lock has an inexact schema")
    locked_reproducer_by_level = {item["level"]: item for item in reproducer_locks}
    registry_reproducer_by_level = {item["level"]: item for item in registry_reproducers}
    if (
        len(locked_reproducer_by_level) != 2
        or set(locked_reproducer_by_level) != set(expected_command_shapes)
        or set(registry_reproducer_by_level) != set(expected_command_shapes)
    ):
        raise ReplayFailure("reproducer level closure is not exact")
    reproducer_toolchains: set[str] = set()
    for level, locked in locked_reproducer_by_level.items():
        implementation = file_set_digest(
            locked["implementation_paths"], label=f"{level} reproducer implementation"
        )
        toolchain = file_set_digest(
            locked["toolchain_paths"], label=f"{level} reproducer toolchain"
        )
        referenced_component_paths.update(locked["implementation_paths"])
        referenced_component_paths.update(locked["toolchain_paths"])
        expected_runner = descriptor_digest(
            "proofgraph.reproducer/1",
            {
                "implementation_digest": implementation,
                "level": level,
                "toolchain_digest": toolchain,
            },
        )
        command_id = commands_by_level[level]["command_digest"]
        if (
            locked["implementation_digest"] != implementation
            or locked["toolchain_digest"] != toolchain
            or locked["runner_digest"] != expected_runner
            or locked["allowed_command_digests"] != [command_id]
        ):
            raise ReplayFailure("reproducer identity was not exactly re-derived")
        projection = {key: locked[key] for key in REPRODUCER_ENTRY_KEYS}
        if registry_reproducer_by_level.get(level) != projection:
            raise ReplayFailure("reproduction lock differs from live registry")
        reproducer_toolchains.add(toolchain)
    if not referenced_component_paths <= set(component_by_path):
        raise ReplayFailure("reproducer file closure is absent from components")
    expected_component_paths = {
        *referenced_component_paths,
        "problems/graph_c5_calibration/discover.py",
    }
    if set(component_by_path) != expected_component_paths:
        raise ReplayFailure("validator component inventory has unrelated or missing paths")
    if len(reproducer_toolchains) != 1:
        raise ReplayFailure("C5 reproducers do not share one exact toolchain")
    reproduction_lock["toolchain_digest"] = next(iter(reproducer_toolchains))
    return validator_lock, reproduction_lock, commands


def validate_bundle_manifest(
    *,
    route: dict[str, Any],
    problem_manifest: dict[str, Any],
    policy: dict[str, Any],
    approval: dict[str, Any],
    reproduction_lock: dict[str, Any],
    validator_lock: dict[str, Any],
    trace_index: dict[str, Any],
) -> None:
    manifest = strict_object("manifest.json", BUNDLE_MANIFEST_KEYS)
    verify_identity(manifest, "digest", "ReproductionBundleManifest")
    required_platform = manifest.get("required_platform")
    if (
        manifest.get("schema_version") != SCHEMA_VERSION
        or type(manifest.get("schema_version")) is not int
        or not isinstance(required_platform, dict)
        or set(required_platform)
        != {"machine", "python_implementation", "python_version", "system"}
        or any(
            not isinstance(value, str) or not value or value.strip() != value
            for value in required_platform.values()
        )
    ):
        raise ReplayFailure("bundle platform/schema declaration differs")
    expected_header = {
        "subject_digest": route["digest"],
        "problem_id": PACKAGE_ID,
        "problem_version": problem_manifest["version"],
        "problem_manifest_digest": digest(canonical(problem_manifest)),
        "problem_specification_hash": problem_manifest["formal_target"].get(
            "specification_hash"
        ),
        "acceptance_policy_digest": policy["digest"],
        "toolchain_digest": reproduction_lock.get("toolchain_digest"),
    }
    if any(manifest.get(key) != value for key, value in expected_header.items()):
        raise ReplayFailure("bundle manifest authority header differs")
    provenance = manifest.get("provenance")
    if provenance != {
        "approval_digest": approval["digest"],
        "network": "disabled",
        "package_reproduction_lock_digest": reproduction_lock["digest"],
    }:
        raise ReplayFailure("bundle manifest provenance differs")
    if manifest.get("citation") != {
        "citation": problem_manifest["source"].get("citation")
    }:
        raise ReplayFailure("bundle manifest citation differs")
    if manifest.get("license") != {
        "status": "repository license not declared",
        "use": "C5 calibration",
    }:
        raise ReplayFailure("bundle manifest license declaration differs")

    files = manifest.get("files")
    if not isinstance(files, list) or any(
        not isinstance(item, dict) or set(item) != BUNDLE_FILE_KEYS for item in files
    ):
        raise ReplayFailure("bundle manifest file inventory has an inexact schema")
    paths = [item["path"] for item in files]
    if paths != sorted(set(paths)):
        raise ReplayFailure("bundle manifest file paths are not sorted and unique")
    for item in files:
        path = item["path"]
        if (
            not isinstance(path, str)
            or not path
            or path.startswith("/")
            or "\\" in path
            or any(part in {"", ".", ".."} for part in path.split("/"))
        ):
            raise ReplayFailure("bundle manifest contains an unsafe path")
        payload_path = Path(path)
        if payload_path.is_symlink() or not payload_path.is_file():
            raise ReplayFailure(f"bundle payload is absent: {path}")
        payload = payload_path.read_bytes()
        if (
            item["schema_version"] != SCHEMA_VERSION
            or type(item["schema_version"]) is not int
            or item["payload_digest"] != digest(payload)
            or item["size_bytes"] != len(payload)
            or type(item["size_bytes"]) is not int
            or item["media_type"] != expected_media_type(path)
            or item["executable"] is not False
        ):
            raise ReplayFailure(f"bundle file descriptor differs: {path}")
    actual_paths = sorted(
        item.as_posix()
        for item in Path(".").rglob("*")
        if item.is_file() and not item.is_symlink()
    )
    if actual_paths != sorted(["manifest.json", *paths]):
        raise ReplayFailure("bundle has undeclared, missing, or symlinked files")

    expected_paths = {
        "Verification.lean",
        "acceptance-policy.json",
        "artifact-candidate.json",
        "artifact-statement.json",
        "candidate.json",
        "claim.json",
        "dependency-closure.json",
        "edge.json",
        "lean-toolchain",
        "policy-comparison.json",
        "problem-manifest.json",
        "reproduction_commands.lock.json",
        "route-subject.json",
        "semantic-approval.json",
        "statement.md",
        "toolchain.lock.json",
        "validations.json",
        "validator-registry.json",
        "validator_implementations.lock.json",
        "verify_counterexample.py",
        "verify_counterexample_independent.py",
        "verify_result.py",
        "validator-trace.json",
    }
    expected_paths.update(
        f"proofgraph_graphs/{name}"
        for name in (
            "__init__.py",
            "artifacts.py",
            "c5.py",
            "c5_independent.py",
            "canonicalize.py",
            "domain_pack.py",
            "errors.py",
            "models.py",
            "predicates.py",
            "scope.py",
            "verify.py",
            "wire.py",
        )
    )
    package_paths = {
        "acceptance_policy.yaml",
        "counterexample.schema.json",
        "discover.py",
        "exact_negation.md",
        "executable_model.py",
        "lean-toolchain",
        "lean_artifact_validator.py",
        "literature.md",
        "problem.source.json",
        "problem.yaml",
        "reproduction_commands.lock.json",
        "statement.md",
        "toolchain.lock.json",
        "validator_implementations.lock.json",
        "validator_registry.yaml",
        "verify_counterexample.py",
        "verify_counterexample_independent.py",
        "sanity/examples.json",
        "reproduction/Audit.lean",
        "reproduction/Verification.lean",
        "lean/ProofGraphC5Calibration.lean",
        "lean/ProofGraphC5Calibration/Audit.lean",
        "lean/ProofGraphC5Calibration/Sanity.lean",
        "lean/ProofGraphC5Calibration/Spec.lean",
        "lean/ProofGraphC5Calibration/Verification.lean",
    }
    expected_paths.update(f"referee/package/{path}" for path in package_paths)
    evidence_paths = {
        "artifact-candidate.json",
        "artifact-statement.json",
        "audit.json",
        "claim.json",
        "dependency-closure.json",
        "edge.json",
        "external-semantic-approval.json",
        "policy-comparison.json",
        "route-subject.json",
        *(f"validation-{index:02d}.json" for index in range(5)),
    }
    expected_paths.update(f"referee/evidence/{path}" for path in evidence_paths)
    expected_paths.update(item["path"] for item in trace_index["records"])
    expected_paths.update(item["path"] for item in trace_index["blobs"])
    components = validator_lock.get("components")
    if not isinstance(components, list):
        raise ReplayFailure("validator lock component inventory is absent")
    expected_paths.update(
        f"referee/repository/{item.get('path')}"
        for item in components
        if isinstance(item, dict)
    )
    if set(paths) != expected_paths:
        raise ReplayFailure("bundle payload set is not the exact C5 input closure")

    commands = manifest.get("commands")
    locked_commands = reproduction_lock.get("commands")
    if (
        not isinstance(commands, list)
        or any(not isinstance(item, dict) or set(item) != BUNDLE_COMMAND_KEYS for item in commands)
        or commands != sorted(commands, key=lambda item: item["command_digest"])
        or commands != sorted(locked_commands, key=lambda item: item["command_digest"])
    ):
        raise ReplayFailure("bundle command set differs from the reproduction lock")


def require_sorted_digests(value: Any, label: str) -> list[str]:
    if not isinstance(value, list) or any(
        not isinstance(item, str) or SHA256_RE.fullmatch(item) is None
        for item in value
    ):
        raise ReplayFailure(f"{label} must be an array of digests")
    if value != sorted(set(value)):
        raise ReplayFailure(f"{label} must be sorted and duplicate-free")
    return value


def load_candidate_checker(filename: str):
    if filename not in {
        "verify_counterexample.py",
        "verify_counterexample_independent.py",
    }:
        raise ReplayFailure("candidate checker name is not one of the exact C5 pair")
    if not Path(filename).is_file():
        raise ReplayFailure(f"capsule omits exact candidate checker {filename}")
    module_name = "proofgraph_c5_replay_" + filename.removesuffix(".py")
    spec = importlib.util.spec_from_file_location(module_name, filename)
    if spec is None or spec.loader is None:
        raise ReplayFailure("could not load candidate checker")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    check = getattr(module, "check", None)
    if not callable(check):
        raise ReplayFailure("candidate checker does not expose check")
    return check


def validate_lean_result(
    record: dict[str, Any],
    artifact: dict[str, Any],
    entry: dict[str, Any],
    policy: dict[str, Any],
) -> dict[str, Any]:
    result = record["result"]
    if not isinstance(result, str):
        raise ReplayFailure("Lean validation result is not canonical inline output")
    output = strict_json(result.encode("utf-8"), "Lean validation result")
    if not isinstance(output, dict) or set(output) != LEAN_OUTPUT_KEYS:
        raise ReplayFailure("Lean validation result has an inexact schema")
    if (
        type(output["schema_version"]) is not int
        or output["schema_version"] != SCHEMA_VERSION
        or type(output["accepted"]) is not bool
        or output["accepted"] is not True
        or type(output["exit_code"]) is not int
        or output["exit_code"] != 0
        or output["exit_status"] != "succeeded"
    ):
        raise ReplayFailure("Lean validation result is not successful")
    provenance = artifact["provenance"]
    if not isinstance(provenance, dict):
        raise ReplayFailure("Lean-validated artifact provenance is not an object")
    lean = provenance.get("lean_validation")
    if not isinstance(lean, dict) or set(lean) != LEAN_PROVENANCE_KEYS:
        raise ReplayFailure("artifact lacks exact Lean validation provenance")
    expected = {
        "artifact_digest": artifact["artifact_digest"],
        "artifact_envelope_digest": digest(canonical(artifact)),
        "payload_digest": artifact["payload_digest"],
        "validator_digest": entry["validator_digest"],
        "validator_implementation_digest": entry["implementation_digest"],
        "toolchain_digest": entry["toolchain_digest"],
        "policy_digest": policy["digest"],
        "locked_spec_digest": lean["locked_spec_digest"],
        "theorem_name": lean["theorem_name"],
        "theorem_type": lean["theorem_type"],
        "build_output_digest": lean["build_output_digest"],
        "command_digest": lean["command_digest"],
    }
    for field, expected_value in expected.items():
        if output.get(field) != expected_value:
            raise ReplayFailure(f"Lean validation {field} binding differs")
    axioms = output["axiom_result"]
    if (
        not isinstance(axioms, list)
        or not all(isinstance(item, str) and item for item in axioms)
        or axioms != sorted(set(axioms))
        or set(axioms) - set(policy["allowed_axioms"])
    ):
        raise ReplayFailure("Lean validation axiom result violates policy")
    return output


def validate_external_output(
    *,
    capability: str,
    output: Any,
    artifact: dict[str, Any],
    bindings: dict[str, dict[str, Any]],
    route: dict[str, Any],
) -> None:
    """Check every semantic field emitted by the frozen Python validators."""

    if not isinstance(output, dict):
        raise ReplayFailure("external validator output is not an object")
    if (
        type(output.get("schema_version")) is not int
        or output.get("schema_version") != SCHEMA_VERSION
        or type(output.get("accepted")) is not bool
        or output.get("accepted") is not True
    ):
        raise ReplayFailure("external validator output is not exact success")
    common = {
        "schema_version": SCHEMA_VERSION,
        "accepted": True,
        "artifact_digest": artifact["artifact_digest"],
        "artifact_envelope_digest": digest(canonical(artifact)),
        "payload_digest": artifact["payload_digest"],
    }
    if capability == SEMANTIC_CAPABILITY:
        if set(output) != SEMANTIC_OUTPUT_KEYS:
            raise ReplayFailure("semantic validator output has an inexact schema")
        expected = {
            **common,
            "executable_model_digest": bindings["executable_model"]["blob_digest"],
            "sanity_suite_digest": bindings["sanity_suite"]["blob_digest"],
            "statement_snapshot_digest": bindings["statement_snapshot"][
                "blob_digest"
            ],
            "predicate": "is_counterexample",
            "target_holds": False,
        }
        if type(output.get("target_holds")) is not bool:
            raise ReplayFailure("semantic target result is not an exact boolean")
    elif capability in {PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY}:
        if set(output) != CANDIDATE_OUTPUT_KEYS:
            raise ReplayFailure("candidate validator output has an inexact schema")
        reason = output.get("reason")
        if not isinstance(reason, str) or not reason or reason.strip() != reason:
            raise ReplayFailure("candidate validator reason is not exact text")
        expected = {
            **common,
            "checker_digest": bindings["candidate_checker"]["blob_digest"],
        }
        checker_name = (
            "verify_counterexample.py"
            if capability == PRIMARY_CAPABILITY
            else "verify_counterexample_independent.py"
        )
        if expected["checker_digest"] != digest(Path(checker_name).read_bytes()):
            raise ReplayFailure("top-level candidate checker differs from workflow")
    else:
        raise ReplayFailure("unrecognized external validator capability")
    if any(output.get(field) != value for field, value in expected.items()):
        raise ReplayFailure("external validator semantic bindings differ")


def validate_lean_execution_output(
    *,
    record: dict[str, Any],
    artifact: dict[str, Any],
    entry: dict[str, Any],
    policy: dict[str, Any],
    problem_manifest: dict[str, Any],
    command: dict[str, Any],
    bindings: dict[str, dict[str, Any]],
    blobs: dict[str, bytes],
) -> None:
    """Cross-bind inline Lean evidence to the actual staged inputs and output."""

    output = validate_lean_result(record, artifact, entry, policy)
    required_roles = {
        "artifact_envelope",
        "artifact_payload",
        "build_output",
        "locked_spec",
        "validator_context",
        "validator_program",
    }
    if set(bindings) != required_roles or command["stage"] != "artifact_binding":
        raise ReplayFailure("Lean artifact-binding stage has an inexact role set")
    spec_digest = bindings["locked_spec"]["blob_digest"]
    build_digest = bindings["build_output"]["blob_digest"]
    context_digest = bindings["validator_context"]["blob_digest"]
    if (
        command["fixed_input_digests"].get("locked_spec") != spec_digest
        or output["locked_spec_digest"] != spec_digest
        or output["build_output_digest"] != build_digest
    ):
        raise ReplayFailure("Lean result is not bound to staged Spec/build bytes")
    context = strict_json(blobs[context_digest], "Lean validator context")
    if not isinstance(context, dict) or set(context) != LEAN_CONTEXT_KEYS:
        raise ReplayFailure("Lean validator context has an inexact schema")
    formal_target = problem_manifest.get("formal_target")
    if not isinstance(formal_target, dict):
        raise ReplayFailure("problem manifest formal target is not an object")
    theorem_name = formal_target.get("theorem")
    specification_hash = formal_target.get("specification_hash")
    provenance = artifact.get("provenance")
    candidate_value: str | None = None
    role = "statement" if artifact["kind"] == "core/FormalStatement@1" else "candidate"
    if role == "candidate":
        candidate_bytes = blobs[artifact["payload_digest"]]
        candidate = strict_json(candidate_bytes, "candidate payload")
        if (
            not isinstance(candidate, dict)
            or set(candidate)
            != {
                "schema_version",
                "graph",
                "odd_cycle_witness",
                "canonicalization_certificate",
                "vertex_minimality_certificate",
            }
            or digest(candidate_bytes) != CANDIDATE_PAYLOAD_DIGEST
        ):
            raise ReplayFailure("Lean candidate payload has an inexact schema")
        candidate_value = CANDIDATE_PAYLOAD_DIGEST
    expected_context = {
        "schema_version": SCHEMA_VERSION,
        "artifact_role": role,
        "expected_artifact_kind": artifact["kind"],
        "expected_payload_digest": artifact["payload_digest"],
        "expected_payload_value": candidate_value,
        "semantic_fingerprint": specification_hash,
        "validator_digest": entry["validator_digest"],
        "validator_implementation_digest": entry["implementation_digest"],
        "toolchain_digest": entry["toolchain_digest"],
        "policy_digest": policy["digest"],
        "locked_spec_digest": spec_digest,
        "theorem_name": theorem_name,
        "theorem_type": output["theorem_type"],
        "build_output_digest": build_digest,
        "command_digest": digest(canonical(LEAN_BINDER_COMMAND)),
    }
    if context != expected_context or not isinstance(provenance, dict) or (
        provenance.get("semantic_fingerprint") != specification_hash
    ):
        raise ReplayFailure("Lean context differs from the exact semantic lock")
    if output["theorem_name"] != theorem_name or output["command_digest"] != (
        expected_context["command_digest"]
    ):
        raise ReplayFailure("Lean theorem/command binding differs")
    try:
        spec_text = blobs[spec_digest].decode("utf-8", errors="strict")
        build_output = blobs[build_digest]
    except UnicodeError as exc:
        raise ReplayFailure("staged Lean Spec is not UTF-8") from exc
    expected_build = (
        f"{theorem_name} : {output['theorem_type']}\n"
        f"'{theorem_name}' does not depend on any axioms\n"
    ).encode("utf-8")
    if build_output != expected_build:
        raise ReplayFailure("staged Lean output is not the exact theorem/axiom report")
    if theorem_name != THEOREM_NAME or output["theorem_type"] != THEOREM_TYPE:
        raise ReplayFailure("Lean output does not name the exact C5 target")
    for marker in (
        "structure FiniteSimpleGraph where",
        "def canonicalC5Graph : ProofGraphGraphs.FiniteSimpleGraph",
        "def canonicalC5Certificate :",
        "theorem not_target : ¬ Target :=",
    ):
        if spec_text.count(marker) != 1:
            raise ReplayFailure("staged Verification source omits an exact C5 anchor")
    if re.search(
        r"(?m)^\s*(?:#(?:check|print|eval|reduce|synth)\b|run_cmd\b|"
        r"set_option\s+trace\.)",
        spec_text,
    ):
        raise ReplayFailure("staged Verification source is not silent")


def validate_records(
    *,
    artifacts: tuple[dict[str, Any], dict[str, Any]],
    validations: list[Any],
    policy: dict[str, Any],
    registry: dict[str, Any],
) -> list[str]:
    if not all(isinstance(item, dict) and set(item) == VALIDATION_KEYS for item in validations):
        raise ReplayFailure("validation-record array has an inexact schema")
    artifact_by_digest = {item["artifact_digest"]: item for item in artifacts}
    if len(artifact_by_digest) != len(artifacts):
        raise ReplayFailure("artifact identities are not unique")
    entries = registry["validator_entries"]
    if not isinstance(entries, list) or not all(
        isinstance(item, dict) and set(item) == VALIDATOR_ENTRY_KEYS for item in entries
    ):
        raise ReplayFailure("validator registry entries have an inexact schema")
    entry_by_capability = {item["capability"]: item for item in entries}
    if len(entry_by_capability) != len(entries):
        raise ReplayFailure("validator capabilities are not unique")
    entry_by_digest = {item["validator_digest"]: item for item in entries}
    if len(entry_by_digest) != len(entries):
        raise ReplayFailure("validator identities are not unique")

    requirements: dict[str, list[str]] = {}
    raw_requirements = policy["artifact_validation_requirements"]
    if not isinstance(raw_requirements, list):
        raise ReplayFailure("artifact requirements are not an array")
    for item in raw_requirements:
        if not isinstance(item, dict) or set(item) != {
            "artifact_kind",
            "required_capabilities",
        }:
            raise ReplayFailure("artifact requirement has an inexact schema")
        if item["artifact_kind"] in requirements:
            raise ReplayFailure("artifact requirement kind is duplicated")
        capabilities = item["required_capabilities"]
        if not isinstance(capabilities, list) or len(capabilities) != len(set(capabilities)):
            raise ReplayFailure("artifact capabilities are not unique")
        requirements[item["artifact_kind"]] = capabilities

    validation_by_pair: dict[tuple[str, str], dict[str, Any]] = {}
    digests: list[str] = []
    for record in validations:
        record_digest = verify_identity(record, "digest", "ValidationRecord")
        artifact = artifact_by_digest.get(record["artifact_digest"])
        entry = entry_by_digest.get(record["validator_digest"])
        if artifact is None or entry is None:
            raise ReplayFailure("validation references an unknown artifact or validator")
        if (
            record["logical_scope"] != artifact["logical_scope"]
            or record["acceptance_policy_digest"] != policy["digest"]
            or record["toolchain_digest"] != entry["toolchain_digest"]
            or record["supported_trust_classification"]
            != entry["supported_trust_classification"]
        ):
            raise ReplayFailure("validation outer bindings differ")
        pair = (record["artifact_digest"], entry["capability"])
        if pair in validation_by_pair:
            raise ReplayFailure("artifact capability has duplicate validations")
        validation_by_pair[pair] = record
        if entry["supported_trust_classification"] in LEAN_TRUST:
            validate_lean_result(record, artifact, entry, policy)
        elif not (
            record["result"] is True
            or isinstance(record["result"], str)
            and record["result"] in POSITIVE_RESULTS
        ):
            raise ReplayFailure("external validation result is not positive")
        digests.append(record_digest)

    global_capabilities = policy["required_validation_capabilities"]
    if not isinstance(global_capabilities, list):
        raise ReplayFailure("global capabilities are not an array")
    expected_pairs: set[tuple[str, str]] = set()
    for artifact in artifacts:
        artifact_capabilities = requirements.get(artifact["kind"])
        if artifact_capabilities is None:
            raise ReplayFailure("artifact kind is not policy-allowed")
        for capability in dict.fromkeys((*global_capabilities, *artifact_capabilities)):
            if capability not in entry_by_capability:
                raise ReplayFailure("required capability has no registry entry")
            expected_pairs.add((artifact["artifact_digest"], capability))
    if set(validation_by_pair) != expected_pairs:
        raise ReplayFailure("validation set is not the exact policy-required set")
    return sorted(digests)


def validate_execution_trace(
    *,
    route: dict[str, Any],
    problem_manifest: dict[str, Any],
    artifacts: tuple[dict[str, Any], dict[str, Any]],
    validations: list[Any],
    policy: dict[str, Any],
    registry: dict[str, Any],
    approval: dict[str, Any],
    policy_comparison: dict[str, Any],
    locked_commands: dict[str, dict[str, Any]],
) -> list[str]:
    index = strict_object(
        "validator-trace.json",
        {
            "blobs",
            "records",
            "schema_version",
            "validation_chains",
            "policy_comparison_digest",
        },
    )
    if index["schema_version"] != SCHEMA_VERSION or type(
        index["schema_version"]
    ) is not int:
        raise ReplayFailure("validator trace schema version is unsupported")
    if index["policy_comparison_digest"] != policy_comparison["digest"]:
        raise ReplayFailure("validator trace policy comparison authority differs")

    record_refs = index["records"]
    if not isinstance(record_refs, list) or any(
        not isinstance(item, dict)
        or set(item) != {"envelope_digest", "kind", "path", "record_id"}
        for item in record_refs
    ):
        raise ReplayFailure("validator trace record inventory has an inexact schema")
    record_ids = [item["record_id"] for item in record_refs]
    if record_ids != sorted(set(record_ids)):
        raise ReplayFailure("validator trace records are not sorted and unique")
    records: dict[str, tuple[str, dict[str, Any], str]] = {}
    by_envelope: dict[str, dict[str, Any]] = {}
    for item in record_refs:
        record_id = require_digest(item["record_id"], "trace record ID")
        envelope_digest = require_digest(
            item["envelope_digest"], "trace record envelope"
        )
        expected_path = f"validator-trace/records/{record_id[7:]}.json"
        if item["path"] != expected_path or not isinstance(item["kind"], str):
            raise ReplayFailure("validator trace record path or kind differs")
        payload = Path(expected_path).read_bytes()
        value = strict_json(payload, expected_path)
        if not isinstance(value, dict) or digest(payload) != envelope_digest:
            raise ReplayFailure("validator trace record envelope differs")
        identity_fields = {
            "ValidationRecord": "digest",
            "ValidatorExecutionRecord": "digest",
            "ValidatorCommandSpec": "digest",
            "ValidatorWorkflowSpec": "digest",
            "AttemptEvent": "digest",
            "CampaignActivationRecord": "digest",
            "CampaignSpec": "digest",
            "PolicyComparisonRecord": "digest",
        }
        identity_field = identity_fields.get(item["kind"])
        if identity_field is None:
            if digest(payload) != record_id:
                raise ReplayFailure("digestless runtime record identity differs")
        elif verify_identity(value, identity_field, item["kind"]) != record_id:
            raise ReplayFailure("typed validator trace record identity differs")
        if envelope_digest in by_envelope:
            raise ReplayFailure("validator trace repeats an envelope identity")
        records[record_id] = (item["kind"], value, envelope_digest)
        by_envelope[envelope_digest] = value

    policy_record = records.get(index["policy_comparison_digest"])
    if policy_record is None or policy_record[:2] != (
        "PolicyComparisonRecord",
        policy_comparison,
    ):
        raise ReplayFailure("validator trace policy comparison record differs")
    policy_fields = {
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
    if (
        set(policy_comparison) != POLICY_COMPARISON_KEYS
        or policy_comparison["baseline_policy_digest"] != policy["digest"]
        or policy_comparison["candidate_policy_digest"] != policy["digest"]
        or policy_comparison["comparison"] != "equal"
        or policy_comparison["field_comparisons"]
        != {field: "equal" for field in policy_fields}
    ):
        raise ReplayFailure("policy comparison is not exact self-equality")

    campaigns = [item[1] for item in records.values() if item[0] == "CampaignSpec"]
    activations = [
        item[1] for item in records.values() if item[0] == "CampaignActivationRecord"
    ]
    if len(campaigns) != 1 or len(activations) != 1:
        raise ReplayFailure("validator trace does not have one campaign authority")
    campaign = campaigns[0]
    activation = activations[0]
    if set(campaign) != CAMPAIGN_KEYS or set(activation) != ACTIVATION_KEYS:
        raise ReplayFailure("campaign authority records have an inexact schema")
    expected_campaign = {
        "schema_version": SCHEMA_VERSION,
        "digest": campaign["digest"],
        "campaign_id": "graph-c5-calibration:canonical-c5",
        "version": "phase2-c5-calibration-v1",
        "problem_version": problem_manifest["version"],
        "root_claim": {"claim_digest": route["claim_digest"]},
        "knowledge_snapshot": {
            "semantic_fingerprint": problem_manifest["formal_target"][
                "specification_hash"
            ]
        },
        "budget": {"attempts": 2, "candidate_vertex_count": 5},
        "stop_policy": {"on_checked_counterexample": True},
        "acceptance_policy_digest": policy["digest"],
        "tool_and_model_policy": {"llm": "forbidden", "stochastic": False},
        "network_policy": {"mode": "forbidden"},
        "human_approval_policy": {"approval_digest": approval["digest"]},
        "publication_policy": {"release_approval": False},
    }
    if campaign != expected_campaign:
        raise ReplayFailure("CampaignSpec differs from the exact approved C5 run")
    timestamp = exact_execution_timestamp(approval["approved_at"])
    expected_activation = {
        "schema_version": SCHEMA_VERSION,
        "digest": activation["digest"],
        "campaign_spec_digest": campaign["digest"],
        "problem_manifest_digest": digest(canonical(problem_manifest)),
        "semantic_approval_digest": approval["digest"],
        "acceptance_policy_digest": policy["digest"],
        "validator_registry_digest": registry["digest"],
        "policy_comparison_digest": policy_comparison["digest"],
        "activated_at": timestamp,
    }
    if activation != expected_activation:
        raise ReplayFailure("CampaignActivationRecord authority differs")

    blob_refs = index["blobs"]
    if not isinstance(blob_refs, list) or any(
        not isinstance(item, dict) or set(item) != {"digest", "path"}
        for item in blob_refs
    ):
        raise ReplayFailure("validator trace blob inventory has an inexact schema")
    blob_ids = [item["digest"] for item in blob_refs]
    if blob_ids != sorted(set(blob_ids)):
        raise ReplayFailure("validator trace blobs are not sorted and unique")
    blobs: dict[str, bytes] = {}
    for item in blob_refs:
        blob_digest = require_digest(item["digest"], "trace blob")
        expected_path = f"validator-trace/blobs/{blob_digest[7:]}.bin"
        if item["path"] != expected_path:
            raise ReplayFailure("validator trace blob path differs")
        payload = Path(expected_path).read_bytes()
        if digest(payload) != blob_digest:
            raise ReplayFailure("validator trace blob content differs")
        blobs[blob_digest] = payload
    expected_trace_paths = {
        "validator-trace.json",
        *(item["path"] for item in record_refs),
        *(item["path"] for item in blob_refs),
    }
    actual_trace_paths = {
        path.as_posix()
        for path in Path(".").glob("validator-trace/**/*")
        if path.is_file()
    }
    if actual_trace_paths != expected_trace_paths - {"validator-trace.json"}:
        raise ReplayFailure("validator trace has missing or unindexed files")

    validation_by_digest = {item["digest"]: item for item in validations}
    artifact_by_digest = {item["artifact_digest"]: item for item in artifacts}
    registry_entries = {
        item["capability"]: item for item in registry["validator_entries"]
    }
    executor_sources = {
        name: digest(
            Path(f"referee/repository/src/proofgraph/{name}").read_bytes()
        )
        for name in ("executor.py", "interfaces.py", "sandbox.py", "sandbox_worker.py")
    }
    expected_executor_authority = digest(
        canonical(
            {
                "schema_version": SCHEMA_VERSION,
                "executor_interface_version": "core.executor/1",
                "isolation_backend": "linux-landlock-seccomp/1",
                "source_digests": executor_sources,
            }
        )
    )
    chains = index["validation_chains"]
    if not isinstance(chains, list) or any(
        not isinstance(item, dict)
        or set(item)
        != {
            "artifact_digest",
            "capability",
            "execution_digests",
            "validation_record_digest",
            "workflow_spec_digest",
        }
        for item in chains
    ):
        raise ReplayFailure("validator trace chains have an inexact schema")
    chain_ids = [item["validation_record_digest"] for item in chains]
    if chain_ids != sorted(set(chain_ids)) or set(chain_ids) != set(
        validation_by_digest
    ):
        raise ReplayFailure("validator trace does not cover exact validations")

    reachable_records: set[str] = {
        policy_comparison["digest"],
        campaign["digest"],
        activation["digest"],
    }
    reachable_blobs: set[str] = set()
    execution_digests: list[str] = []
    for chain in chains:
        validation = validation_by_digest.get(chain["validation_record_digest"])
        artifact = artifact_by_digest.get(chain["artifact_digest"])
        entry = registry_entries.get(chain["capability"])
        if validation is None or artifact is None or entry is None:
            raise ReplayFailure("validator chain names unknown live records")
        if (
            validation["artifact_digest"] != artifact["artifact_digest"]
            or validation["validator_digest"] != entry["validator_digest"]
        ):
            raise ReplayFailure("validator chain Artifact differs")
        validation_record = records.get(validation["digest"])
        if validation_record is None or validation_record[:2] != (
            "ValidationRecord",
            validation,
        ):
            raise ReplayFailure("validator trace ValidationRecord envelope differs")
        reachable_records.add(validation["digest"])

        workflow_record = records.get(chain["workflow_spec_digest"])
        if workflow_record is None or workflow_record[0] != "ValidatorWorkflowSpec":
            raise ReplayFailure("validator chain workflow is absent")
        workflow = workflow_record[1]
        if set(workflow) != WORKFLOW_KEYS or (
            workflow["digest"] != entry["implementation_digest"]
            or workflow["validator_digest"] != entry["validator_digest"]
            or workflow["toolchain_digest"] != entry["toolchain_digest"]
        ):
            raise ReplayFailure("validator workflow differs from registry entry")
        reachable_records.add(workflow["digest"])
        receipt_ids = chain["execution_digests"]
        if not isinstance(receipt_ids, list) or len(receipt_ids) != len(
            workflow["command_spec_digests"]
        ):
            raise ReplayFailure("validator chain stage count differs")
        expected_stages = (
            ["lean_build", "lean_audit", "artifact_binding"]
            if chain["capability"] == LEAN_CAPABILITY
            else ["artifact_binding"]
        )
        prior_by_stage: dict[str, dict[str, Any]] = {}
        prior_attempt_by_stage: dict[str, str] = {}
        for index_number, (receipt_id, command_id) in enumerate(
            zip(receipt_ids, workflow["command_spec_digests"], strict=True)
        ):
            require_digest(receipt_id, "validator execution")
            execution_record = records.get(receipt_id)
            command_record = records.get(command_id)
            if execution_record is None or execution_record[0] != "ValidatorExecutionRecord":
                raise ReplayFailure("validator execution receipt is absent")
            if command_record is None or command_record[0] != "ValidatorCommandSpec":
                raise ReplayFailure("validator command spec is absent")
            execution = execution_record[1]
            command = command_record[1]
            if set(execution) != EXECUTION_KEYS or set(command) != COMMAND_SPEC_KEYS:
                raise ReplayFailure("validator execution or command schema differs")
            if command != locked_commands.get(command_id):
                raise ReplayFailure("validator trace command differs from the v2 lock")
            if command["stage"] != expected_stages[index_number]:
                raise ReplayFailure("validator workflow stage sequence is not exact")
            expected_limits = (
                {
                    "timeout_seconds": 30,
                    "memory_bytes": 8_589_934_592,
                    "process_limit": 1,
                }
                if command["executable_alias"] == "lean"
                else {
                    "timeout_seconds": 10,
                    "memory_bytes": 268_435_456,
                    "process_limit": 1,
                }
            )
            if (
                command["resource_limits"] != expected_limits
                or command["network_policy"] != {"mode": "disabled"}
                or command["expected_exit_code"] != 0
                or command["executable_alias"] not in {"lean", "python3"}
            ):
                raise ReplayFailure("validator command resource authority differs")
            layout_roles = set(command["input_layout"])
            passive_roles = command["passive_input_roles"]
            if (
                not isinstance(passive_roles, list)
                or passive_roles != sorted(set(passive_roles))
                or not set(passive_roles).issubset(layout_roles)
            ):
                raise ReplayFailure("validator passive input roles are inexact")
            placeholders = [
                argument[1:-1]
                for argument in command["argv_template"]
                if isinstance(argument, str)
                and argument.startswith("{")
                and argument.endswith("}")
            ]
            if (
                len(placeholders) != len(set(placeholders))
                or set(placeholders) != layout_roles - set(passive_roles)
            ):
                raise ReplayFailure("validator argv/passive input partition differs")
            expected_common = {
                "validation_record_digest": validation["digest"],
                "artifact_digest": artifact["artifact_digest"],
                "capability": chain["capability"],
                "acceptance_policy_digest": policy["digest"],
                "validator_registry_digest": registry["digest"],
                "validator_digest": entry["validator_digest"],
                "validator_implementation_digest": workflow["digest"],
                "validator_toolchain_digest": entry["toolchain_digest"],
                "workflow_spec_digest": workflow["digest"],
                "command_spec_digest": command["digest"],
                "stage": command["stage"],
                "stage_implementation_digest": command[
                    "stage_implementation_digest"
                ],
                "stage_toolchain_digest": command["stage_toolchain_digest"],
                "executable_alias": command["executable_alias"],
                "executable_digest": command["executable_digest"],
                "executor_authority_digest": expected_executor_authority,
            }
            if any(execution.get(key) != value for key, value in expected_common.items()):
                raise ReplayFailure("validator execution chain bindings differ")
            implementation_roles = [
                role
                for role, fixed_digest in command["fixed_input_digests"].items()
                if fixed_digest == command["stage_implementation_digest"]
            ]
            if len(implementation_roles) != 1:
                raise ReplayFailure("validator stage implementation bytes are not pinned")
            reachable_records.update((receipt_id, command_id))
            execution_digests.append(receipt_id)

            raw_bindings = execution["input_bindings"]
            if not isinstance(raw_bindings, list) or any(
                not isinstance(item, dict) or set(item) != INPUT_BINDING_KEYS
                for item in raw_bindings
            ):
                raise ReplayFailure("validator input bindings have an inexact schema")
            bindings = {item["role"]: item for item in raw_bindings}
            if len(bindings) != len(raw_bindings) or list(bindings) != sorted(
                command["input_layout"]
            ):
                raise ReplayFailure("validator input binding order/layout differs")
            for role, binding in bindings.items():
                if binding["relative_path"] != command["input_layout"].get(role):
                    raise ReplayFailure("validator materialized input path differs")
                blob_digest = require_digest(binding["blob_digest"], "validator input")
                if blob_digest not in blobs:
                    raise ReplayFailure("validator input bytes are absent")
                reachable_blobs.add(blob_digest)
                if role not in command["required_upstream_bindings"] and (
                    binding["storage_class"] != "ordinary"
                ):
                    raise ReplayFailure("non-upstream validator input is quarantined")
                if role in command["fixed_input_digests"] and (
                    blob_digest != command["fixed_input_digests"][role]
                    or binding["storage_class"] != "ordinary"
                ):
                    raise ReplayFailure("fixed validator input was substituted")
                if role == "artifact_envelope" and (
                    blob_digest != digest(canonical(artifact))
                    or binding["storage_class"] != "ordinary"
                ):
                    raise ReplayFailure("validator Artifact envelope was substituted")
                if role == "artifact_payload" and (
                    blob_digest != artifact["payload_digest"]
                    or binding["storage_class"] != "ordinary"
                ):
                    raise ReplayFailure("validator Artifact payload was substituted")
            expected_upstream_ids: list[str] = []
            for role, upstream in command["required_upstream_bindings"].items():
                source = prior_by_stage.get(upstream["stage"])
                if source is None:
                    raise ReplayFailure("validator upstream stage is absent")
                expected_upstream_ids.append(source["digest"])
                source_digest = (
                    source["stdout_digest"]
                    if upstream["channel"] == "stdout"
                    else source["stderr_digest"]
                    if upstream["channel"] == "stderr"
                    else source["result_blob_digest"]
                )
                if (
                    bindings[role]["blob_digest"] != source_digest
                    or bindings[role]["storage_class"] != "quarantine"
                ):
                    raise ReplayFailure("validator upstream channel was substituted")
            if execution["upstream_execution_digests"] != expected_upstream_ids:
                raise ReplayFailure("validator execution DAG parent set differs")

            for field in ("stdout_digest", "stderr_digest", "result_blob_digest"):
                blob_digest = require_digest(execution[field], f"execution.{field}")
                if blob_digest not in blobs:
                    raise ReplayFailure("validator execution channel bytes are absent")
                reachable_blobs.add(blob_digest)
            expected_result_digest = (
                execution["stdout_digest"]
                if command["result_channel"] == "stdout"
                else execution["stderr_digest"]
                if command["result_channel"] == "stderr"
                else execution["result_blob_digest"]
            )
            if execution["result_blob_digest"] != expected_result_digest:
                raise ReplayFailure("validator result channel binding differs")
            if chain["capability"] != LEAN_CAPABILITY:
                if "validator_program" not in bindings:
                    raise ReplayFailure("external validator program binding is absent")
                common_external = (
                    command["stage"] == "artifact_binding"
                    and command["executable_alias"] == "python3"
                    and command["result_channel"] == "stdout"
                    and command["result_protocol"] == "canonical-json-accepted/1"
                    and command["expected_exit_code"] == 0
                    and command["environment"] == {}
                    and command["network_policy"] == {"mode": "disabled"}
                    and command["required_upstream_bindings"] == {}
                    and command["passive_input_roles"] == []
                    and command["dynamic_input_roles"]
                    == ["artifact_envelope", "artifact_payload"]
                    and command["stage_implementation_digest"]
                    == bindings["validator_program"]["blob_digest"]
                    and blobs[bindings["validator_program"]["blob_digest"]]
                    == Path(
                        "referee/repository/tools/validate_graph_c5_artifact.py"
                    ).read_bytes()
                    and blobs[execution["stderr_digest"]] == b""
                )
                if not common_external:
                    raise ReplayFailure("external validator command shape differs")
                if chain["capability"] == SEMANTIC_CAPABILITY:
                    expected_roles = {
                        "artifact_envelope",
                        "artifact_payload",
                        "executable_model",
                        "sanity_suite",
                        "statement_snapshot",
                        "validator_program",
                    }
                    if (
                        set(bindings) != expected_roles
                        or command["argv_template"]
                        != [
                            "python3",
                            "{validator_program}",
                            "semantic",
                            "{artifact_envelope}",
                            "{artifact_payload}",
                            "{statement_snapshot}",
                            "{executable_model}",
                            "{sanity_suite}",
                        ]
                        or blobs[bindings["statement_snapshot"]["blob_digest"]]
                        != Path("referee/package/statement.md").read_bytes()
                        or blobs[bindings["executable_model"]["blob_digest"]]
                        != Path("referee/package/executable_model.py").read_bytes()
                        or blobs[bindings["sanity_suite"]["blob_digest"]]
                        != Path("referee/package/sanity/examples.json").read_bytes()
                    ):
                        raise ReplayFailure("semantic validator inputs differ")
                else:
                    checker_name = (
                        "verify_counterexample.py"
                        if chain["capability"] == PRIMARY_CAPABILITY
                        else "verify_counterexample_independent.py"
                    )
                    if (
                        set(bindings)
                        != {
                            "artifact_envelope",
                            "artifact_payload",
                            "candidate_checker",
                            "validator_program",
                        }
                        or command["argv_template"]
                        != [
                            "python3",
                            "{validator_program}",
                            "candidate",
                            "{artifact_envelope}",
                            "{artifact_payload}",
                            "{candidate_checker}",
                        ]
                        or command["input_layout"].get("candidate_checker")
                        != checker_name
                        or blobs[bindings["candidate_checker"]["blob_digest"]]
                        != Path(checker_name).read_bytes()
                    ):
                        raise ReplayFailure("candidate validator inputs differ")
            if chain["capability"] == LEAN_CAPABILITY:
                provenance = artifact.get("provenance")
                lean_provenance = (
                    provenance.get("lean_validation")
                    if isinstance(provenance, dict)
                    else None
                )
                if not isinstance(lean_provenance, dict):
                    raise ReplayFailure("Lean stage Artifact lacks locked provenance")
                formal_target = problem_manifest.get("formal_target")
                if not isinstance(formal_target, dict):
                    raise ReplayFailure("problem manifest formal target is malformed")
                theorem_name = formal_target.get("theorem")
                theorem_type = lean_provenance.get("theorem_type")
                expected_audit_output = (
                    f"{theorem_name} : {theorem_type}\n"
                    f"'{theorem_name}' does not depend on any axioms\n"
                ).encode("utf-8")
                if command["stage"] == "lean_build":
                    if (
                        set(bindings) != {"locked_spec"}
                        or command["argv_template"]
                        != [
                            "lean",
                            "-j",
                            "1",
                            "-o",
                            "../output/Verification.olean",
                            "{locked_spec}",
                        ]
                        or command["input_layout"]
                        != {"locked_spec": "Verification.lean"}
                        or command["fixed_input_digests"]
                        != {"locked_spec": bindings["locked_spec"]["blob_digest"]}
                        or command["dynamic_input_roles"] != []
                        or command["required_upstream_bindings"] != {}
                        or command["passive_input_roles"] != []
                        or command["result_channel"] != "output"
                        or command["result_protocol"] != "opaque-success/1"
                        or command["environment"] != {"LEAN_NUM_THREADS": "1"}
                        or command["network_policy"] != {"mode": "disabled"}
                        or command["executable_alias"] != "lean"
                        or command["stage_implementation_digest"]
                        != bindings["locked_spec"]["blob_digest"]
                        or blobs[bindings["locked_spec"]["blob_digest"]]
                        != Path("Verification.lean").read_bytes()
                        or blobs[execution["stdout_digest"]] != b""
                        or blobs[execution["stderr_digest"]] != b""
                        or not blobs[execution["result_blob_digest"]]
                    ):
                        raise ReplayFailure(
                            "Lean build is not the exact silent Verification-to-OLean stage"
                        )
                elif command["stage"] == "lean_audit":
                    if (
                        set(bindings) != {"audit_wrapper", "compiled_spec"}
                        or command["argv_template"]
                        != ["lean", "-j", "1", "{audit_wrapper}"]
                        or command["input_layout"]
                        != {
                            "audit_wrapper": "Audit.lean",
                            "compiled_spec": "Verification.olean",
                        }
                        or command["fixed_input_digests"]
                        != {"audit_wrapper": bindings["audit_wrapper"]["blob_digest"]}
                        or command["dynamic_input_roles"] != []
                        or command["required_upstream_bindings"]
                        != {
                            "compiled_spec": {
                                "channel": "result",
                                "stage": "lean_build",
                            }
                        }
                        or command["passive_input_roles"] != ["compiled_spec"]
                        or command["result_channel"] != "stdout"
                        or command["result_protocol"] != "opaque-success/1"
                        or command["environment"]
                        != {"LEAN_NUM_THREADS": "1", "LEAN_PATH": "."}
                        or command["network_policy"] != {"mode": "disabled"}
                        or command["executable_alias"] != "lean"
                        or command["stage_implementation_digest"]
                        != bindings["audit_wrapper"]["blob_digest"]
                        or blobs[bindings["audit_wrapper"]["blob_digest"]]
                        != Path(
                            "referee/package/reproduction/Audit.lean"
                        ).read_bytes()
                        or blobs[execution["stdout_digest"]] != expected_audit_output
                        or blobs[execution["stderr_digest"]] != b""
                        or blobs[execution["result_blob_digest"]]
                        != expected_audit_output
                    ):
                        raise ReplayFailure(
                            "Lean audit is not the exact OLean-to-fixed-report stage"
                        )
                elif command["stage"] == "artifact_binding":
                    if (
                        command["argv_template"]
                        != [
                            "python3",
                            "{validator_program}",
                            "{artifact_envelope}",
                            "{artifact_payload}",
                            "{locked_spec}",
                            "{build_output}",
                            "{validator_context}",
                        ]
                        or command["required_upstream_bindings"]
                        != {
                            "build_output": {
                                "channel": "result",
                                "stage": "lean_audit",
                            }
                        }
                        or command["result_channel"] != "stdout"
                        or command["result_protocol"]
                        != "canonical-json-inline/1"
                        or command["executable_alias"] != "python3"
                    ):
                        raise ReplayFailure("Lean artifact binder command differs")
                else:
                    raise ReplayFailure("Lean workflow contains an unknown stage")

            attempt = by_envelope.get(execution["attempt_record_digest"])
            if attempt is None or set(attempt) != ATTEMPT_KEYS:
                raise ReplayFailure("validator AttemptRecord envelope is absent")
            attempt_record_id = digest(canonical(attempt))
            if attempt["attempt_id"] != execution["attempt_id"]:
                raise ReplayFailure("validator attempt identity differs")
            reachable_records.add(attempt_record_id)
            node_record = records.get(attempt["node_spec_digest"])
            config_record = records.get(attempt["configuration_digest"])
            environment_record = records.get(attempt["environment_digest"])
            terminal_record = records.get(execution["terminal_event_digest"])
            if (
                node_record is None
                or config_record is None
                or environment_record is None
                or terminal_record is None
            ):
                raise ReplayFailure("validator runtime dependency record is absent")
            node = node_record[1]
            expected_node = {
                "schema_version": SCHEMA_VERSION,
                "id": f"core.validator-stage:{chain['capability']}:{command['stage']}",
                "version": "1",
                "implementation_digest": command["stage_implementation_digest"],
                "domain_pack_and_version": artifact["domain_pack_and_version"],
                "input_types": [artifact["kind"]],
                "output_types": [],
                "deterministic": False,
                "resource_limits": {
                    "wall_seconds": command["resource_limits"]["timeout_seconds"],
                    "memory_bytes": command["resource_limits"]["memory_bytes"],
                    "process_limit": command["resource_limits"]["process_limit"],
                },
                "network_policy": command["network_policy"],
                "required_validation_capabilities": [chain["capability"]],
                "retry_policy": {"max_attempts": 1},
                "toolchain_digest": command["stage_toolchain_digest"],
            }
            if set(node) != NODE_SPEC_KEYS or node != expected_node:
                raise ReplayFailure("validator NodeSpec differs from command spec")
            expected_command = [
                command["input_layout"][argument[1:-1]]
                if isinstance(argument, str)
                and argument.startswith("{")
                and argument.endswith("}")
                else argument
                for argument in command["argv_template"]
            ]
            expected_configuration = {
                "schema_version": SCHEMA_VERSION,
                "record_type": "RuntimeConfiguration",
                "configuration": {
                    "command": expected_command,
                    "validator_execution": {
                        "schema_version": SCHEMA_VERSION,
                        "artifact_digest": artifact["artifact_digest"],
                        "capability": chain["capability"],
                        "workflow_spec_digest": workflow["digest"],
                        "command_spec_digest": command["digest"],
                        "input_bindings": raw_bindings,
                        "resolved_executable_path": execution[
                            "resolved_executable_path"
                        ],
                        "executable_digest": execution["executable_digest"],
                        "executor_authority_digest": execution[
                            "executor_authority_digest"
                        ],
                    },
                },
            }
            expected_environment = {
                "schema_version": SCHEMA_VERSION,
                "record_type": "RuntimeEnvironment",
                "environment": command["environment"],
            }
            if config_record[1] != expected_configuration or environment_record[1] != (
                expected_environment
            ):
                raise ReplayFailure("validator runtime configuration/environment differs")
            if terminal_record[0] != "AttemptEvent":
                raise ReplayFailure("validator terminal record has the wrong kind")
            terminal = terminal_record[1]
            usage = terminal.get("resource_usage")
            expected_event = (
                "succeeded" if command["expected_exit_code"] == 0 else "failed"
            )
            expected_outputs = (
                [execution["result_blob_digest"]]
                if command["result_channel"] == "output"
                else []
            )
            terminal_checks = (
                ("schema", set(terminal) == ATTEMPT_EVENT_KEYS),
                ("attempt", terminal.get("attempt_id") == execution["attempt_id"]),
                ("event", terminal.get("event_type") == expected_event),
                ("status", terminal.get("exit_status") == expected_event),
                (
                    "diagnostics",
                    terminal.get("diagnostic_blob_digests")
                    == [execution["stdout_digest"], execution["stderr_digest"]],
                ),
                ("outputs", terminal.get("output_blob_digests") == expected_outputs),
                ("imports", terminal.get("imported_artifact_digests") is None),
                ("usage-object", isinstance(usage, dict)),
                (
                    "usage-schema",
                    isinstance(usage, dict)
                    and set(usage)
                    == {
                        "cache_hit",
                        "exit_code",
                        "isolation_backend",
                        "peak_memory_bytes",
                        "telemetry_record_digest",
                        "timed_out",
                        "wall_time_seconds",
                    },
                ),
                ("cache", isinstance(usage, dict) and usage.get("cache_hit") is False),
                (
                    "exit-code",
                    isinstance(usage, dict)
                    and usage.get("exit_code") == command["expected_exit_code"],
                ),
                ("timeout", isinstance(usage, dict) and usage.get("timed_out") is False),
                (
                    "backend-link",
                    isinstance(usage, dict)
                    and usage.get("isolation_backend")
                    == execution["isolation_backend"],
                ),
                (
                    "executor-interface",
                    execution["executor_interface_version"] == "core.executor/1",
                ),
                (
                    "isolation-backend",
                    execution["isolation_backend"]
                    == "linux-landlock-seccomp/1",
                ),
            )
            failed_terminal_checks = [
                label for label, passed in terminal_checks if not passed
            ]
            if failed_terminal_checks:
                raise ReplayFailure(
                    "validator terminal evidence differs: "
                    + ", ".join(failed_terminal_checks)
                )
            expected_parent_attempts = [
                prior_attempt_by_stage[item["stage"]]
                for item in command["required_upstream_bindings"].values()
            ]
            if attempt["parent_attempt_ids"] != expected_parent_attempts:
                raise ReplayFailure("validator attempt DAG parent set differs")
            if attempt["input_artifact_digests"] != [artifact["artifact_digest"]]:
                raise ReplayFailure("validator attempt input Artifact differs")
            activation_record = records.get(attempt["campaign_activation_digest"])
            campaign_record = records.get(attempt["campaign_spec_digest"])
            if activation_record is None or campaign_record is None:
                raise ReplayFailure("validator campaign authority records are absent")
            activation = activation_record[1]
            campaign = campaign_record[1]
            if (
                activation.get("acceptance_policy_digest") != policy["digest"]
                or activation.get("validator_registry_digest") != registry["digest"]
                or activation.get("campaign_spec_digest") != campaign["digest"]
                or campaign.get("campaign_id") != attempt["campaign_id"]
                or activation != expected_activation
                or campaign != expected_campaign
            ):
                raise ReplayFailure("validator activated campaign bindings differ")
            if (
                attempt["campaign_activation_digest"] != activation["digest"]
                or attempt["campaign_spec_digest"] != campaign["digest"]
                or attempt["scheduled_at"] != timestamp
                or execution["timestamp"] != timestamp
                or terminal.get("timestamp") != timestamp
            ):
                raise ReplayFailure("validator execution timestamp/authority differs")
            reachable_records.update(
                {
                    attempt["node_spec_digest"],
                    attempt["configuration_digest"],
                    attempt["environment_digest"],
                    execution["terminal_event_digest"],
                    attempt["campaign_activation_digest"],
                    attempt["campaign_spec_digest"],
                }
            )
            telemetry_digest = usage.get("telemetry_record_digest")
            if not isinstance(telemetry_digest, str) or telemetry_digest not in records:
                raise ReplayFailure("validator telemetry envelope is absent")
            telemetry_record = records[telemetry_digest]
            if telemetry_record[0] != "AttemptTelemetry":
                raise ReplayFailure("validator telemetry record has the wrong kind")
            telemetry_envelope = telemetry_record[1]
            if (
                not isinstance(telemetry_envelope, dict)
                or set(telemetry_envelope)
                != {"schema_version", "record_type", "telemetry"}
                or telemetry_envelope["schema_version"] != SCHEMA_VERSION
                or type(telemetry_envelope["schema_version"]) is not int
                or telemetry_envelope["record_type"] != "AttemptTelemetry"
                or not isinstance(telemetry_envelope["telemetry"], dict)
            ):
                raise ReplayFailure("validator telemetry envelope is inexact")
            telemetry = telemetry_envelope["telemetry"]
            required_platform = strict_json(
                Path("manifest.json").read_bytes(), "manifest.json"
            ).get("required_platform")
            expected_telemetry = {
                "schema_version": SCHEMA_VERSION,
                "timestamp": timestamp,
                "attempt_id": attempt["attempt_id"],
                "campaign_id": campaign["campaign_id"],
                "campaign_spec_digest": campaign["digest"],
                "problem_version": problem_manifest["version"],
                "claim_digest": route["claim_digest"],
                "domain_pack_and_version": DOMAIN_PACK_AND_VERSION,
                "problem_features": {
                    "family": "finite_simple_graph",
                    "calibration": "C5",
                },
                "problem_feature_extractor_digest": digest(b"graph-c5-features-v1"),
                "claim_features": {"root": True, "polarity": "universal"},
                "claim_feature_extractor_digest": digest(
                    b"graph-c5-claim-features-v1"
                ),
                "representation_ids": [CANDIDATE_KIND],
                "strategy_id": (
                    f"authoritative-validator:{chain['capability']}:{command['stage']}"
                ),
                "scheduler_policy_digest": digest(b"graph-c5-fixed-scheduler-v1"),
                "candidate_action_digests": [command["digest"]],
                "selected_action_digest": command["digest"],
                "selection_probability": 1.0,
                "budget_state_before": {"attempts_remaining": 1},
                "budget_state_after": {"attempts_remaining": 0},
                "node_spec_digest": attempt["node_spec_digest"],
                "tool_and_model_versions": {
                    "python": (
                        required_platform.get("python_version")
                        if isinstance(required_platform, dict)
                        else None
                    ),
                    "network": "disabled",
                    "domain_pack": DOMAIN_PACK_AND_VERSION,
                },
                "validator_digest": entry["validator_digest"],
                "random_seed": index_number,
                "input_digests": attempt["input_artifact_digests"],
                "output_digests": terminal["output_blob_digests"],
                "outcome": "succeeded",
                "diagnostic_class": "none",
                "diagnostic_classifier_digest": digest(b"graph-c5-diagnostic-v1"),
                "raw_diagnostic_digest": execution["stderr_digest"],
                "coverage_delta": {"canonical_c5": 1},
                "reused_artifacts": [],
                "human_interventions": [],
                "token_cost": 0,
                "compute_cost": 0.0,
                "wall_time": usage.get("wall_time_seconds"),
                "peak_memory": usage.get("peak_memory_bytes"),
            }
            if set(telemetry) != TELEMETRY_KEYS or telemetry != expected_telemetry:
                raise ReplayFailure("validator telemetry does not bind the exact run")
            reachable_records.add(telemetry_digest)

            result_bytes = blobs[execution["result_blob_digest"]]
            if index_number == len(receipt_ids) - 1:
                if not result_bytes.endswith(b"\n"):
                    raise ReplayFailure("validator final result lacks canonical newline")
                decoded = strict_json(result_bytes[:-1], "validator final result")
                if command["result_protocol"] == "canonical-json-accepted/1":
                    derived: Any = decoded.get("accepted") if isinstance(decoded, dict) else None
                    validate_external_output(
                        capability=chain["capability"],
                        output=decoded,
                        artifact=artifact,
                        bindings=bindings,
                        route=route,
                    )
                elif command["result_protocol"] == "canonical-json-inline/1":
                    derived = result_bytes[:-1].decode("utf-8", errors="strict")
                    validate_lean_execution_output(
                        record=validation,
                        artifact=artifact,
                        entry=entry,
                        policy=policy,
                        problem_manifest=problem_manifest,
                        command=command,
                        bindings=bindings,
                        blobs=blobs,
                    )
                else:
                    raise ReplayFailure("validator final protocol is not authoritative")
                if derived != validation["result"]:
                    raise ReplayFailure("ValidationRecord result differs from final bytes")
            prior_by_stage[command["stage"]] = execution
            prior_attempt_by_stage[command["stage"]] = execution["attempt_id"]

    if len(execution_digests) != len(set(execution_digests)):
        raise ReplayFailure("validator execution receipt is reused across validations")
    if reachable_records != set(records):
        raise ReplayFailure("validator trace contains missing or unrelated records")
    if reachable_blobs != set(blobs):
        raise ReplayFailure("validator trace contains missing or unrelated blobs")
    return sorted(execution_digests)


def replay() -> dict[str, Any]:
    route = strict_object("route-subject.json", ROUTE_KEYS)
    problem_manifest = strict_object(
        "problem-manifest.json", PROBLEM_MANIFEST_KEYS
    )
    claim = strict_object("claim.json", CLAIM_KEYS)
    edge_value = strict_json(Path("edge.json").read_bytes(), "edge.json")
    if not isinstance(edge_value, dict) or not EDGE_REQUIRED_KEYS <= set(edge_value) <= (
        EDGE_REQUIRED_KEYS | EDGE_OPTIONAL_KEYS
    ):
        raise ReplayFailure("edge.json has an inexact schema")
    edge = edge_value
    dependency = strict_object("dependency-closure.json", DEPENDENCY_KEYS)
    statement = strict_object("artifact-statement.json", ARTIFACT_KEYS)
    candidate_artifact = strict_object("artifact-candidate.json", ARTIFACT_KEYS)
    policy = strict_object("acceptance-policy.json", POLICY_KEYS)
    registry = strict_object("validator-registry.json", REGISTRY_KEYS)
    approval = strict_object(
        "referee/evidence/external-semantic-approval.json", APPROVAL_KEYS
    )
    policy_comparison = strict_object(
        "policy-comparison.json", POLICY_COMPARISON_KEYS
    )
    audit = strict_object("referee/evidence/audit.json", AUDIT_KEYS)
    validations_value = strict_json(
        Path("validations.json").read_bytes(), "validations.json"
    )
    if not isinstance(validations_value, dict) or set(validations_value) != {
        "schema_version",
        "validation_records",
    } or validations_value["schema_version"] != SCHEMA_VERSION:
        raise ReplayFailure("validations.json has an inexact schema")

    route_digest = verify_identity(route, "digest", "ClosureRouteSubject")
    problem_manifest_digest = digest(canonical(problem_manifest))
    claim_digest = verify_identity(claim, "claim_digest", "Claim")
    edge_digest = verify_identity(edge, "edge_digest", "EvidenceEdge")
    dependency_digest = verify_identity(
        dependency, "digest", "DependencyClosure"
    )
    statement_digest = verify_identity(
        statement, "artifact_digest", "statement Artifact"
    )
    candidate_digest = verify_identity(
        candidate_artifact, "artifact_digest", "candidate Artifact"
    )
    policy_digest = verify_identity(policy, "digest", "AcceptancePolicy")
    registry_digest = verify_identity(registry, "digest", "ValidatorRegistry")
    approval_digest = verify_identity(approval, "digest", "SemanticLockApproval")
    verify_identity(policy_comparison, "digest", "PolicyComparisonRecord")
    verify_identity(audit, "digest", "AuditRecord")
    if policy["validator_registry_digest"] != registry_digest:
        raise ReplayFailure("policy does not bind the supplied registry")
    observed_fingerprint = semantic_fingerprint(problem_manifest)
    if observed_fingerprint != problem_manifest["formal_target"].get(
        "specification_hash"
    ):
        raise ReplayFailure("problem semantic fingerprint was not exactly reproduced")
    if (
        approval["type"] != "proofgraph.semantic_lock.approval.v1"
        or approval["decision"] != "approve_for_search"
        or approval["problem_id"] != PACKAGE_ID
        or approval["problem_version"] != problem_manifest["version"]
        or approval["semantic_fingerprint"]
        != problem_manifest["formal_target"].get("specification_hash")
        or approval["acceptance_policy_digest"] != policy_digest
        or approval["validator_registry_digest"] != registry_digest
        or approval["approved_by"] != "abhi"
        or require_timestamp(approval["approved_at"], "approval.approved_at")
        != approval["approved_at"]
    ):
        raise ReplayFailure("semantic approval does not bind the exact locked package")
    target_region = (
        problem_manifest["parameters"].get("target_region")
        if isinstance(problem_manifest["parameters"], dict)
        else None
    )
    if (
        route["problem_manifest_digest"] != problem_manifest_digest
        or problem_manifest["version"] != claim["problem_version"]
        or problem_manifest["acceptance_policy_digest"] != policy_digest
        or problem_manifest["id"] != PACKAGE_ID
        or problem_manifest["models"]
        != {
            "executable": "executable_model.py",
            "lean": "reproduction/Verification.lean",
        }
        or problem_manifest["formal_target"].get("module")
        != "ProofGraphC5Calibration"
        or problem_manifest["formal_target"].get("theorem") != THEOREM_NAME
        or set(problem_manifest["formal_target"])
        != {"module", "specification_hash", "theorem"}
        or problem_manifest["source"]
        != {
            "citation": "Standard C5 triangle-free/non-bipartite calibration",
            "open_status_checked_at": "2026-08-12",
            "statement_snapshot": "statement.md",
        }
        or problem_manifest["parameters"] != EXPECTED_PARAMETERS
        or problem_manifest["symmetries"] != ["vertex relabeling"]
        or target_region
        != {
            "minimum_vertex_count": 0,
            "scope_type": "finite-simple-undirected-order-interval-v1",
        }
        or "maximum_vertex_count" in target_region
    ):
        raise ReplayFailure("route does not bind the exact problem manifest")

    require_exact_scope(route["logical_scope"], "route.logical_scope")
    require_exact_scope(claim["logical_scope"], "claim.logical_scope")
    if claim["kind"] != "RootConjecture":
        raise ReplayFailure("claim is not the exact C5 root conjecture")

    statement_bytes = Path("statement.md").read_bytes()
    candidate_bytes = Path("candidate.json").read_bytes()
    if digest(statement_bytes) != statement["payload_digest"]:
        raise ReplayFailure("statement payload differs from its Artifact")
    if digest(candidate_bytes) != candidate_artifact["payload_digest"]:
        raise ReplayFailure("candidate payload differs from its Artifact")
    candidate = strict_json(candidate_bytes, "candidate.json")
    if (
        not isinstance(candidate, dict)
        or set(candidate)
        != {
            "schema_version",
            "graph",
            "odd_cycle_witness",
            "canonicalization_certificate",
            "vertex_minimality_certificate",
        }
        or digest(candidate_bytes) != CANDIDATE_PAYLOAD_DIGEST
        or candidate_artifact["kind"] != CANDIDATE_KIND
        or route["derived_status"] != "disproved"
        or not isinstance(candidate.get("graph"), dict)
        or candidate["graph"].get("vertex_count") != 5
        or candidate["graph"]["vertex_count"]
        < EXPECTED_SCOPE_PAYLOAD["minimum_vertex_count"]
    ):
        raise ReplayFailure("candidate is not the exact canonical C5 counterexample")
    checker_reasons: list[str] = []
    for checker_name in (
        "verify_counterexample.py",
        "verify_counterexample_independent.py",
    ):
        checker = load_candidate_checker(checker_name)
        accepted, reason = checker(candidate)
        if accepted is not True or not isinstance(reason, str) or not reason:
            raise ReplayFailure(f"{checker_name} rejected the exact candidate")
        checker_reasons.append(reason)

    for field, expected in {
        "claim_digest": claim_digest,
        "logical_scope": claim["logical_scope"],
        "supporting_edge_digest": edge_digest,
        "dependency_closure_digest": dependency_digest,
        "acceptance_policy_digest": policy_digest,
    }.items():
        if route[field] != expected:
            raise ReplayFailure(f"route subject {field} differs")
    expected_kind = "verified_by" if route["derived_status"] == "proved" else "refutes"
    if edge["kind"] != expected_kind or edge["parent_claim_digest"] != claim_digest:
        raise ReplayFailure("edge does not have the route's exact polarity")
    if edge["child_claim_digests"] != [] or edge["evidence_artifact_digests"] != [
        candidate_digest
    ]:
        raise ReplayFailure("C5 edge does not name the exact leaf evidence")
    if set(edge) != EDGE_REQUIRED_KEYS:
        raise ReplayFailure("C5 leaf edge contains unexpected optional bindings")
    if claim["statement_artifact_digest"] != statement_digest:
        raise ReplayFailure("claim does not name the exact statement Artifact")
    for artifact in (statement, candidate_artifact):
        if (
            artifact["problem_version"] != claim["problem_version"]
            or artifact["logical_scope"] != route["logical_scope"]
            or artifact["domain_pack_and_version"] != DOMAIN_PACK_AND_VERSION
            or artifact["declared_trust_requirements"]
            != {"policy_digest": policy_digest}
            or artifact["parent_artifact_digests"] != []
            or not isinstance(artifact["provenance"], dict)
            or artifact["provenance"].get("semantic_fingerprint")
            != observed_fingerprint
        ):
            raise ReplayFailure("Artifact problem version or scope differs from route")
        require_exact_scope(artifact["logical_scope"], "Artifact.logical_scope")
    if (
        statement["kind"] != "core/FormalStatement@1"
        or statement["producer_attempt"] != "semantic-lock"
        or statement["media_type"] != "text/markdown"
        or statement["provenance"].get("approval_digest") != approval_digest
        or statement["provenance"].get("model_exit_code") != 1
        or candidate_artifact["producer_attempt"]
        != "graph-c5-calibration-discovery"
        or candidate_artifact["media_type"] != "application/json"
        or candidate_artifact["provenance"].get("producer_attempt")
        != candidate_artifact["producer_attempt"]
        or candidate_artifact["provenance"].get("quarantined_payload_digest")
        != CANDIDATE_PAYLOAD_DIGEST
    ):
        raise ReplayFailure("C5 Artifact provenance is not exact")
    expected_dependency = {
        "root_claim_digest": claim_digest,
        "claim_digests": [claim_digest],
        "edge_digests": [edge_digest],
        "artifact_digests": sorted([statement_digest, candidate_digest]),
        "child_closure_digests": [],
    }
    for field, expected in expected_dependency.items():
        if dependency[field] != expected:
            raise ReplayFailure(f"dependency closure {field} differs")
    for field in (
        "claim_digests",
        "edge_digests",
        "artifact_digests",
        "child_closure_digests",
    ):
        require_sorted_digests(dependency[field], f"dependency.{field}")

    closure_entries = [
        item
        for item in registry["validator_entries"]
        if item.get("capability") == "core.closure.validate"
    ]
    if len(closure_entries) != 1 or route["closure_validator_digest"] != closure_entries[0].get(
        "validator_digest"
    ):
        raise ReplayFailure("route subject closure validator is not registry-pinned")
    audit_entries = [
        item
        for item in registry["validator_entries"]
        if item.get("capability") == "core.audit.dependency"
    ]
    timestamp = exact_execution_timestamp(approval["approved_at"])
    if (
        len(audit_entries) != 1
        or audit["subject_digest"] != dependency_digest
        or audit["acceptance_policy_digest"] != policy_digest
        or audit["auditor_digest"] != audit_entries[0]["validator_digest"]
        or audit["toolchain_digest"] != audit_entries[0]["toolchain_digest"]
        or audit["timestamp"] != timestamp
        or audit["result"] != "audited"
        or not isinstance(audit["check_results"], list)
        or not audit["check_results"]
        or any(
            not isinstance(item, dict) or item.get("passed") is not True
            for item in audit["check_results"]
        )
        or not isinstance(audit["findings"], list)
        or any(
            not isinstance(item, dict)
            or str(item.get("severity", "")).lower()
            in {"error", "fatal", "critical"}
            for item in audit["findings"]
        )
    ):
        raise ReplayFailure("dependency audit is not exact affirmative evidence")

    entry_capabilities = {
        item.get("capability") for item in registry["validator_entries"]
    }
    if entry_capabilities != REQUIRED_CAPABILITIES:
        raise ReplayFailure("validator registry capability set is not exact for C5")
    expected_requirements = {
        "core/FormalStatement@1": [SEMANTIC_CAPABILITY, LEAN_CAPABILITY],
        CANDIDATE_KIND: [PRIMARY_CAPABILITY, INDEPENDENT_CAPABILITY, LEAN_CAPABILITY],
    }
    observed_requirements = {
        item.get("artifact_kind"): item.get("required_capabilities")
        for item in policy["artifact_validation_requirements"]
        if isinstance(item, dict)
    }
    if (
        observed_requirements != expected_requirements
        or policy["required_validation_capabilities"] != []
        or policy["minimum_trust_classification"] != "lean_kernel_verified"
        or policy["allowed_axioms"] != []
        or policy["native_decide"] != "forbidden"
        or policy["lean_version"] != "4.32.2"
        or policy["mathlib_revision"] != "not-used"
        or policy["result_verification_required"] is not True
        or policy["build_reproduction_required"] is not True
        or policy["independent_second_check_required"] is not True
    ):
        raise ReplayFailure("acceptance policy is not the exact C5 trust policy")

    validate_package_duplicates(
        problem_manifest=problem_manifest,
        policy=policy,
        registry=registry,
        approval=approval,
        policy_comparison=policy_comparison,
    )
    validator_lock, reproduction_lock, locked_commands = validate_package_locks(
        registry
    )

    validation_digests = validate_records(
        artifacts=(statement, candidate_artifact),
        validations=validations_value["validation_records"],
        policy=policy,
        registry=registry,
    )
    observed_validation_order = [
        item["digest"] for item in validations_value["validation_records"]
    ]
    if observed_validation_order != validation_digests:
        raise ReplayFailure(
            "validation records must be sorted by their exact identities"
        )
    if any(
        record["timestamp"] != timestamp
        or record["logical_scope"] != EXPECTED_SCOPE
        for record in validations_value["validation_records"]
    ):
        raise ReplayFailure("validation timestamp/scope differs from activation")
    execution_digests = validate_execution_trace(
        route=route,
        problem_manifest=problem_manifest,
        artifacts=(statement, candidate_artifact),
        validations=validations_value["validation_records"],
        policy=policy,
        registry=registry,
        approval=approval,
        policy_comparison=policy_comparison,
        locked_commands=locked_commands,
    )
    trace_index = strict_json(
        Path("validator-trace.json").read_bytes(), "validator-trace.json"
    )
    validate_bundle_manifest(
        route=route,
        problem_manifest=problem_manifest,
        policy=policy,
        approval=approval,
        reproduction_lock=reproduction_lock,
        validator_lock=validator_lock,
        trace_index=trace_index,
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "accepted": True,
        "semantic_approval_digest": approval_digest,
        "route_subject_digest": route_digest,
        "candidate_artifact_digest": candidate_digest,
        "validator_execution_digests": execution_digests,
        "validation_record_digests": validation_digests,
    }


def main() -> int:
    try:
        result = replay()
    except Exception as exc:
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
