#!/usr/bin/env python3
"""Deterministically replay one R(3,3)=6 calibration result capsule.

The script is deliberately standalone and stdlib-only. It rechecks the exact
semantic lock, exact three-claim/two-child route, independent assignment and
refutation checks, coverage, policy/registry resolution, execution receipts,
and prior child closures.  No repository import, discovery, or network access
is required.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import io
from datetime import datetime, timezone
from pathlib import Path
import re
import sys
import tarfile
from typing import Any


def validate_canonical_bundle_archive(
    archive_bytes: bytes, expected_manifest: dict[str, Any], *, label: str
) -> dict[str, bytes]:
    """Independently reparse and rebuild one normalized uncompressed USTAR."""

    if type(archive_bytes) is not bytes or len(archive_bytes) < 1536:
        raise ReplayFailure(f"{label} archive is too short")
    if (
        type(expected_manifest) is not dict
        or set(expected_manifest) != BUNDLE_MANIFEST_KEYS
        or type(expected_manifest.get("schema_version")) is not int
        or expected_manifest["schema_version"] != SCHEMA_VERSION
        or type(expected_manifest.get("files")) is not list
        or any(
            type(item) is not dict
            or set(item) != BUNDLE_FILE_KEYS
            or type(item.get("schema_version")) is not int
            or item["schema_version"] != SCHEMA_VERSION
            or type(item.get("size_bytes")) is not int
            or item["size_bytes"] < 0
            or type(item.get("executable")) is not bool
            for item in expected_manifest.get("files", [])
        )
        or type(expected_manifest.get("commands")) is not list
        or any(
            type(item) is not dict or set(item) != BUNDLE_COMMAND_KEYS
            for item in expected_manifest.get("commands", [])
        )
    ):
        raise ReplayFailure(f"{label} manifest schema is inexact")
    verify_identity(expected_manifest, "digest", f"{label} manifest")
    declared_paths = [item["path"] for item in expected_manifest["files"]]
    if declared_paths != sorted(set(declared_paths)):
        raise ReplayFailure(f"{label} manifest file order is not canonical")
    command_ids = [
        verify_identity(item, "command_digest", f"{label} command")
        for item in expected_manifest["commands"]
    ]
    if command_ids != sorted(set(command_ids)):
        raise ReplayFailure(f"{label} command order is not canonical")
    payloads: dict[str, bytes] = {}
    try:
        with tarfile.open(
            fileobj=io.BytesIO(archive_bytes), mode="r:",
            encoding="utf-8", errors="strict",
        ) as archive:
            members = archive.getmembers()
            names = [item.name for item in members]
            declared = expected_manifest["files"]
            expected_names = ["manifest.json", *[item["path"] for item in declared]]
            if names != expected_names or len(names) != len(set(names)):
                raise ReplayFailure(f"{label} archive member inventory differs")
            for position, member in enumerate(members):
                expected_path = expected_names[position]
                expected_size = (
                    len(canonical(expected_manifest))
                    if position == 0 else declared[position - 1]["size_bytes"]
                )
                expected_mode = 0o755 if (
                    position > 0 and declared[position - 1]["executable"] is True
                ) else 0o644
                if (
                    member.name != expected_path
                    or not member.isfile()
                    or member.size != expected_size
                    or member.mode != expected_mode
                    or member.uid != 0 or member.gid != 0
                    or member.uname != "" or member.gname != ""
                    or member.mtime != 0
                    or member.linkname != ""
                    or member.pax_headers != {}
                ):
                    raise ReplayFailure(f"{label} archive header differs")
                source = archive.extractfile(member)
                if source is None:
                    raise ReplayFailure(f"{label} archive member is unreadable")
                payload = source.read()
                if len(payload) != expected_size:
                    raise ReplayFailure(f"{label} archive member is truncated")
                if position == 0:
                    if payload != canonical(expected_manifest):
                        raise ReplayFailure(f"{label} embedded manifest differs")
                else:
                    descriptor = declared[position - 1]
                    if digest(payload) != descriptor["payload_digest"]:
                        raise ReplayFailure(f"{label} payload digest differs")
                    payloads[member.name] = payload
    except ReplayFailure:
        raise
    except (tarfile.TarError, UnicodeError, ValueError, OSError) as exc:
        raise ReplayFailure(f"{label} archive is invalid: {exc}") from exc

    rebuilt = io.BytesIO()
    with tarfile.open(
        fileobj=rebuilt, mode="w:", format=tarfile.USTAR_FORMAT,
        encoding="utf-8", errors="strict",
    ) as archive:
        entries = [("manifest.json", canonical(expected_manifest), False)]
        entries.extend(
            (
                descriptor["path"],
                payloads[descriptor["path"]],
                descriptor["executable"],
            )
            for descriptor in expected_manifest["files"]
        )
        for path, payload, executable in entries:
            info = tarfile.TarInfo(path)
            info.size = len(payload)
            info.mode = 0o755 if executable else 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.mtime = 0
            info.type = tarfile.REGTYPE
            archive.addfile(info, io.BytesIO(payload))
    if rebuilt.getvalue() != archive_bytes:
        raise ReplayFailure(f"{label} archive is not canonical USTAR")
    return payloads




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
    "semantic_fingerprint",
    "validator_digest",
    "validator_implementation_digest",
    "toolchain_digest",
    "policy_digest",
    "locked_spec_digest",
    "build_output_digest",
    "command_digest",
}
PACKAGE_ID = "proofgraph.ramsey.calibration.r33"
DOMAIN_PACK_AND_VERSION = "proofgraph.ramsey@1"
STATEMENT_KIND = "core/FormalStatement@1"
ASSEMBLY_KIND = "core/FormalSoundnessBridge@1"
COVERAGE_KIND = "core/CoverageCertificate@1"
ASSIGNMENT_KIND = "proofgraph.ramsey/RamseyAssignmentCertificate@1"
REFUTATION_KIND = "proofgraph.ramsey/R33RefutationCertificate@1"
ASSIGNMENT_PAYLOAD_DIGEST = (
    "sha256:df2d507c3adb6d4accbd425c2de223caccb472d0e5ee0ecfcb71f33f0b3a433d"
)
REFUTATION_PAYLOAD_DIGEST = (
    "sha256:0411f29007662887c23f26414ef73d3c8ed843b45b4f787450dd93844608aa45"
)
SEMANTIC_CAPABILITY = "proofgraph.ramsey.r33.semantic_triangle.external"
DIRECT_CAPABILITY = "proofgraph.ramsey.r33.evidence.direct"
CNF_CAPABILITY = "proofgraph.ramsey.r33.evidence.cnf"
INDEPENDENT_CAPABILITY = "proofgraph.ramsey.r33.evidence.independent"
COVERAGE_PRIMARY_CAPABILITY = "proofgraph.ramsey.r33.coverage.primary"
COVERAGE_INDEPENDENT_CAPABILITY = "proofgraph.ramsey.r33.coverage.independent"
LEAN_CAPABILITY = "proofgraph.ramsey.r33.claim.lean_kernel"
CLOSURE_CAPABILITY = "core.closure.validate"
AUDIT_CAPABILITY = "core.audit.dependency"
REQUIRED_CAPABILITIES = {
    SEMANTIC_CAPABILITY,
    DIRECT_CAPABILITY,
    CNF_CAPABILITY,
    INDEPENDENT_CAPABILITY,
    COVERAGE_PRIMARY_CAPABILITY,
    COVERAGE_INDEPENDENT_CAPABILITY,
    LEAN_CAPABILITY,
    CLOSURE_CAPABILITY,
    AUDIT_CAPABILITY,
}
ROLE_THEOREMS = {
    "root_statement": (
        "ProofGraphRamseyR33Calibration.target",
        "ProofGraphRamseyR33Calibration.IsLeastRamsey33Order 6",
    ),
    "lower_statement": (
        "ProofGraphRamseyR33Calibration.assignment220_noMonochromaticTriangle",
        "ProofGraphRamseyR33Calibration.NoMonochromaticTriangle\n"
        "    (ProofGraphRamseyR33Calibration.coloringFromAssignmentCode5 220)",
    ),
    "upper_statement": (
        "ProofGraphRamseyR33Calibration."
        "everyK6ColoringHasMonochromaticTriangle_structural",
        "(coloring : ProofGraphRamseyR33Calibration.EdgeColoring 6) :\n"
        "  ProofGraphRamseyR33Calibration.MonochromaticTriangle coloring",
    ),
    "assembly": (
        "ProofGraphRamseyR33Calibration.operationalBoundary_to_leastOrder",
        "(boundary : ProofGraphRamseyR33Calibration.Ramsey33OperationalBoundary) :\n"
        "  ProofGraphRamseyR33Calibration.IsLeastRamsey33Order 6",
    ),
}
FIXED_TIMESTAMP = "2026-08-12T12:00:00Z"
ROOT_OBLIGATIONS = ["k5_lower_boundary", "k6_upper_boundary"]
LOWER_OBLIGATIONS = ["k5_lower_boundary"]
UPPER_OBLIGATIONS = ["k6_upper_boundary"]


def _scope(obligations: list[str]) -> dict[str, Any]:
    payload = {
        "obligations": obligations,
        "schema_version": SCHEMA_VERSION,
        "scope_type": "r33-boundary-obligation-set-v1",
    }
    return {
        "domain_pack_and_version": DOMAIN_PACK_AND_VERSION,
        "normalized_scope_digest": "sha256:" + hashlib.sha256(
            json.dumps(
                payload,
                allow_nan=False,
                ensure_ascii=False,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
        ).hexdigest(),
        "schema_version": SCHEMA_VERSION,
        "scope_payload": payload,
    }


EXPECTED_SCOPES = {
    "root": _scope(ROOT_OBLIGATIONS),
    "lower": _scope(LOWER_OBLIGATIONS),
    "upper": _scope(UPPER_OBLIGATIONS),
}
EXPECTED_PARAMETERS = {
    "conventions": {
        "cnf_encoding": "triangle-order-negative-then-positive-dimacs-v1",
        "edge_order": "lexicographic-upper-triangle",
        "edge_variables": "positive-is-red",
        "finite_complete_undirected": True,
        "triangle_order": "lexicographic",
        "variable_encoding": "lex-edge-order-red-bit-lsb-first-v1",
    },
    "target_region": EXPECTED_SCOPES["root"]["scope_payload"],
    "variables": [
        {
            "name": "coloring",
            "type": "red-blue complete-graph edge coloring",
        }
    ],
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
        "validator.py",
        "lean",
        "artifact.json",
        "payload.bin",
        "claims/root.md",
        "claims/k5_lower.md",
        "claims/k6_upper.md",
        "claims/assembly.md",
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
    "artifact_role",
    "sanity_suite_digest",
    "semantic_fingerprint",
    "statement_snapshot_digest",
    "target_holds",
}
EVIDENCE_OUTPUT_KEYS = {
    "schema_version",
    "accepted",
    "artifact_digest",
    "artifact_envelope_digest",
    "checker_digest",
    "kind",
    "payload_digest",
    "reason",
}
COVERAGE_OUTPUT_KEYS = EVIDENCE_OUTPUT_KEYS - {"kind"}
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
CLOSURE_KEYS = {
    "schema_version", "digest", "claim_digest", "logical_scope",
    "acceptance_policy_digest", "derived_status", "supporting_edge_digest",
    "dependency_closure_digest", "closure_validator_digest",
    "validation_record_digests", "coverage_validation_record_digests",
    "audit_record_digests", "reproduction_record_digests", "timestamp",
}
REPRODUCTION_KEYS = {
    "schema_version", "digest", "subject_digest", "acceptance_policy_digest",
    "level", "result", "bundle_digest", "runner_digest", "command_digest",
    "log_digest", "exit_code", "environment_digest", "toolchain_digest",
    "timestamp",
}
REPRODUCTION_EXECUTION_KEYS = {
    "schema_version", "digest", "reproduction_record_digest",
    "route_subject_digest", "problem_manifest_digest", "bundle_digest", "level",
    "command_digest", "executable_digest", "resolved_executable_path",
    "runner_digest", "runner_implementation_digest", "toolchain_digest",
    "acceptance_policy_digest", "exit_code", "exit_status", "result",
    "stdout_digest", "stderr_digest", "output_blob_digests",
    "output_manifest_digest", "log_digest", "environment_digest",
    "executor_authority_digest", "issuer_authority_digest",
    "executor_interface_version", "isolation_backend", "timestamp",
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
    except (TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise ReplayFailure(f"value is not canonicalizable JSON: {exc}") from exc


def digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _core_source_authority(
    names: tuple[str, ...], header: dict[str, Any]
) -> str:
    source_digests = {
        name: digest(
            Path(f"referee/repository/src/proofgraph/{name}").read_bytes()
        )
        for name in names
    }
    return digest(canonical({**header, "source_digests": source_digests}))


def expected_executor_authority() -> str:
    return _core_source_authority(
        ("executor.py", "interfaces.py", "sandbox.py", "sandbox_worker.py"),
        {
            "schema_version": SCHEMA_VERSION,
            "executor_interface_version": "core.executor/1",
            "isolation_backend": "linux-landlock-seccomp/1",
        },
    )


def expected_reproduction_issuer_authority() -> str:
    return _core_source_authority(
        ("bundle.py", "canonical.py", "models.py", "reproduction.py"),
        {
            "schema_version": SCHEMA_VERSION,
            "authority": "proofgraph.reproduction/1",
        },
    )


def canonical_reproduction_environment(*, build: bool) -> bytes:
    environment = {
        "HOME": "/nonexistent",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "PROOFGRAPH_OUTPUT_DIR": "/proofgraph/output",
        "PYTHONHASHSEED": "0",
        "TZ": "UTC",
    }
    if build:
        environment["LEAN_NUM_THREADS"] = "1"
    return canonical(
        {
            "schema_version": SCHEMA_VERSION,
            "record_type": "ReproductionEnvironment",
            "environment": environment,
        }
    )


def _reproduction_frame(*, channel: str, payload: bytes) -> bytes:
    header = {
        "channel": channel,
        "payload_digest": digest(payload),
        "size_bytes": len(payload),
    }
    encoded = canonical(header)
    return (
        len(encoded).to_bytes(8, "big") + encoded
        + len(payload).to_bytes(8, "big") + payload
    )


def canonical_reproduction_log(*, stdout: bytes, stderr: bytes) -> bytes:
    execution = canonical(
        {
            "exit_code": 0,
            "exit_status": "succeeded",
            "result": "passed",
            "schema_version": SCHEMA_VERSION,
        }
    )
    return (
        b"proofgraph-reproduction-log/1\x00"
        + _reproduction_frame(channel="execution", payload=execution)
        + _reproduction_frame(channel="stdout", payload=stdout)
        + _reproduction_frame(channel="stderr", payload=stderr)
    )


EMPTY_OUTPUT_MANIFEST = canonical(
    {
        "schema_version": SCHEMA_VERSION,
        "record_type": "ReproductionOutputManifest",
        "outputs": [],
    }
)


def expected_audit_environment(validator_lock: dict[str, Any]) -> str:
    lean_digests = {
        item["executable_digest"]
        for item in validator_lock["command_specs"]
        if item["stage"] == "lean_build"
    }
    if len(lean_digests) != 1:
        raise ReplayFailure("validator lock does not pin one Lean executable")
    return digest(
        canonical(
            {
                "isolation": "linux-landlock-seccomp/1",
                "lean_binary_digest": next(iter(lean_digests)),
                "lean_version": (
                    "Lean (version 4.32.2, x86_64-unknown-linux-gnu, commit "
                    "f3b06c705e6c85f5314019d5d3baab0fec5b580c, Release)"
                ),
                "network": "disabled",
            }
        )
    )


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
    if type(payload) is not bytes:
        raise ReplayFailure(f"{label} must be bytes")
    if len(payload) > 64 * 1024 * 1024:
        raise ReplayFailure(f"{label} exceeds the offline replay byte limit")
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (UnicodeError, ValueError, json.JSONDecodeError, RecursionError) as exc:
        raise ReplayFailure(f"{label} is not strict JSON: {exc}") from exc
    if canonical(value) != payload:
        raise ReplayFailure(f"{label} is not exact canonical JSON")
    return value


def strict_object(path: str, expected_keys: set[str]) -> dict[str, Any]:
    value = strict_json(Path(path).read_bytes(), path)
    if type(value) is not dict or set(value) != expected_keys:
        raise ReplayFailure(f"{path} has an inexact object schema")
    return value


def require_digest(value: Any, label: str) -> str:
    if type(value) is not str or SHA256_RE.fullmatch(value) is None:
        raise ReplayFailure(f"{label} is not a canonical SHA-256 digest")
    return value


def require_schema_v1(value: Any, label: str) -> None:
    if (
        type(value) is not dict
        or type(value.get("schema_version")) is not int
        or value["schema_version"] != SCHEMA_VERSION
    ):
        raise ReplayFailure(f"{label} schema_version is not exact integer 1")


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
    if type(formal) is not dict or type(models) is not dict:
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


def require_exact_scope(value: Any, role: str, label: str) -> None:
    """Require one exact normalized R33 root or singleton child scope."""

    expected = EXPECTED_SCOPES.get(role)
    if expected is None or type(value) is not dict or value != expected:
        raise ReplayFailure(f"{label} is not the exact R33 {role} scope")
    if digest(canonical(value["scope_payload"])) != value[
        "normalized_scope_digest"
    ]:
        raise ReplayFailure(f"{label} normalized scope digest differs")


def require_timestamp(value: Any, label: str) -> str:
    if (
        type(value) is not str
        or re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value) is None
    ):
        raise ReplayFailure(f"{label} is not an exact UTC-second timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ReplayFailure(f"{label} is not a real UTC calendar timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ReplayFailure(f"{label} is not UTC")
    canonical_timestamp = (
        f"{parsed.year:04d}-{parsed.month:02d}-{parsed.day:02d}T"
        f"{parsed.hour:02d}:{parsed.minute:02d}:{parsed.second:02d}Z"
    )
    if canonical_timestamp != value:
        raise ReplayFailure(f"{label} is not canonical UTC-second syntax")
    return value


def require_nonempty_trimmed_string(value: Any, label: str) -> str:
    """Mirror ``SemanticLockApproval``'s reviewer-field validation."""

    if type(value) is not str or not value or value.strip() != value:
        raise ReplayFailure(f"{label} must be a nonempty trimmed string")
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
            type(relative) is not str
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
        (
            "Verification.lean",
            "referee/package/reproduction/Verification.lean",
            "flattened Lean verification",
        ),
        (
            "semantic-approval.json",
            "semantic-approval.json",
            "semantic approval",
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
        "evidence_artifact_kinds",
        "symmetries",
    }
    if type(source) is not dict or set(source) != source_keys:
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
        "evidence_artifact_kinds": {
            "k5_lower": ASSIGNMENT_KIND,
            "k6_upper": REFUTATION_KIND,
        },
        "symmetries": problem_manifest["symmetries"],
    }
    if source != expected_source:
        raise ReplayFailure("problem source definition differs from frozen manifest")

    package_index = strict_object(
        "referee/package-files.json", {"files", "schema_version"}
    )
    files = package_index["files"]
    if (
        type(package_index["schema_version"]) is not int
        or package_index["schema_version"] != SCHEMA_VERSION
        or type(files) is not list
        or any(type(item) is not dict or set(item) != {"digest", "path", "size"}
               for item in files)
    ):
        raise ReplayFailure("package file index has an inexact schema")
    paths = [item["path"] for item in files]
    if paths != sorted(set(paths)):
        raise ReplayFailure("package file index is not sorted and unique")
    required = {
        "problem.source.json", "problem.yaml", "acceptance_policy.yaml",
        "validator_registry.yaml", "validator_implementations.lock.json",
        "reproduction_commands.lock.json", "toolchain.lock.json",
        "statement.md", "claims/k5_lower.md", "claims/k6_upper.md",
        "claims/assembly.md", "exact_negation.md", "assignment.schema.json",
        "refutation.schema.json", "counterexample.schema.json", "literature.md",
        "executable_model.py", "sanity/examples.json", "discover_lower.py",
        "discover_upper.py", "verify_direct.py", "verify_cnf.py",
        "verify_independent.py", "_self_contained.py", "lean-toolchain",
        "reproduction/Verification.lean", "reproduction/Audit.lean",
    }
    if not required <= set(paths):
        raise ReplayFailure("package file index omits required semantic inputs")
    for item in files:
        relative = item["path"]
        if (
            type(relative) is not str
            or not relative
            or relative.startswith("/")
            or "\\" in relative
            or any(part in {"", ".", ".."} for part in relative.split("/"))
        ):
            raise ReplayFailure("package file index contains an unsafe path")
        path = Path("referee/package").joinpath(*relative.split("/"))
        if path.is_symlink() or not path.is_file():
            raise ReplayFailure(f"package mirror is absent: {relative}")
        payload = path.read_bytes()
        if (
            item["digest"] != digest(payload)
            or type(item["size"]) is not int
            or item["size"] != len(payload)
        ):
            raise ReplayFailure(f"package mirror descriptor differs: {relative}")
    actual = sorted(
        path.relative_to("referee/package").as_posix()
        for path in Path("referee/package").rglob("*")
        if path.is_file() and not path.is_symlink()
    )
    if actual != paths:
        raise ReplayFailure("package mirror has missing, extra, or symlinked files")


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
            raise ReplayFailure(f"{label} is not the exact R33 v2 lock")

    components = validator_lock["components"]
    if type(components) is not list or any(
        type(item) is not dict or set(item) != COMPONENT_KEYS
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
            type(relative) is not str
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
            type(item["role"]) is not str
            or not item["role"]
            or item["digest"] != digest(payload)
            or item["byte_length"] != len(payload)
            or type(item["byte_length"]) is not int
        ):
            raise ReplayFailure(f"validator component descriptor differs: {relative}")
        duplicate_path: Path | None = None
        package_prefix = "problems/ramsey_r33_calibration/"
        if relative.startswith(package_prefix):
            candidate = Path("referee/package") / relative.removeprefix(
                package_prefix
            )
            if candidate.is_file():
                duplicate_path = candidate
        elif relative == "tools/verify_ramsey_r33_result.py":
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
        DIRECT_CAPABILITY,
        CNF_CAPABILITY,
        INDEPENDENT_CAPABILITY,
        COVERAGE_PRIMARY_CAPABILITY,
        COVERAGE_INDEPENDENT_CAPABILITY,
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
    if len(commands) != 9 or len(workflows) != 7:
        raise ReplayFailure("validator lock does not contain the exact nine-stage set")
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
            "timeout_seconds": 60,
            "memory_bytes": 536_870_912,
            "process_limit": 1,
        },
        "build_reproduction": {
            "argv": ["lean", "-j", "1", "Verification.lean"],
            "cwd": ".",
            "expected_exit_code": 0,
            "timeout_seconds": 60,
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
        "problems/ramsey_r33_calibration/discover_lower.py",
        "problems/ramsey_r33_calibration/discover_upper.py",
    }
    if set(component_by_path) != expected_component_paths:
        raise ReplayFailure("validator component inventory has unrelated or missing paths")
    if len(reproducer_toolchains) != 1:
        raise ReplayFailure("R33 reproducers do not share one exact toolchain")
    reproduction_lock["toolchain_digest"] = next(iter(reproducer_toolchains))
    return validator_lock, reproduction_lock, commands


def validate_bundle_manifest(
    *,
    route: dict[str, Any],
    route_role: str,
    graph_index: dict[str, Any],
    package_index: dict[str, Any],
    problem_manifest: dict[str, Any],
    policy: dict[str, Any],
    approval: dict[str, Any],
    reproduction_lock: dict[str, Any],
    validator_lock: dict[str, Any],
    trace_index: dict[str, Any],
) -> None:
    """Verify the archive manifest and its complete, exact input closure."""

    manifest = strict_object("manifest.json", BUNDLE_MANIFEST_KEYS)
    verify_identity(manifest, "digest", "ReproductionBundleManifest")
    required_platform = manifest.get("required_platform")
    if (
        type(manifest.get("schema_version")) is not int
        or manifest.get("schema_version") != SCHEMA_VERSION
        or type(required_platform) is not dict
        or set(required_platform)
        != {"machine", "python_implementation", "python_version", "system"}
        or any(type(value) is not str or not value or value.strip() != value
               for value in required_platform.values())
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
    if manifest.get("provenance") != {
        "approval_digest": approval["digest"],
        "network": "disabled",
        "package_reproduction_lock_digest": reproduction_lock["digest"],
        "route_role": route_role,
    }:
        raise ReplayFailure("bundle manifest provenance differs")
    if manifest.get("citation") != {
        "citation": problem_manifest["source"].get("citation")
    } or manifest.get("license") != {
        "status": "repository license not declared",
        "use": "R(3,3)=6 calibration",
    }:
        raise ReplayFailure("bundle citation/license differs")

    files = manifest.get("files")
    if type(files) is not list or any(
        type(item) is not dict or set(item) != BUNDLE_FILE_KEYS for item in files
    ):
        raise ReplayFailure("bundle file inventory has an inexact schema")
    paths = [item["path"] for item in files]
    if paths != sorted(set(paths)):
        raise ReplayFailure("bundle file paths are not sorted and unique")
    for item in files:
        path = item["path"]
        if (
            type(path) is not str
            or not path
            or path.startswith("/")
            or "\\" in path
            or any(part in {"", ".", ".."} for part in path.split("/"))
        ):
            raise ReplayFailure("bundle contains an unsafe path")
        payload_path = Path(path)
        if payload_path.is_symlink() or not payload_path.is_file():
            raise ReplayFailure(f"bundle payload is absent: {path}")
        payload = payload_path.read_bytes()
        if (
            type(item["schema_version"]) is not int
            or item["schema_version"] != SCHEMA_VERSION
            or item["payload_digest"] != digest(payload)
            or type(item["size_bytes"]) is not int
            or item["size_bytes"] != len(payload)
            or item["media_type"] != expected_media_type(path)
            or item["executable"] is not False
        ):
            raise ReplayFailure(f"bundle descriptor differs: {path}")
    actual_paths = sorted(
        path.as_posix()
        for path in Path(".").rglob("*")
        if path.is_file() and not path.is_symlink()
    )
    if actual_paths != sorted(["manifest.json", *paths]):
        raise ReplayFailure("bundle has undeclared, missing, or symlinked files")

    expected_paths = {
        "Verification.lean",
        "acceptance-policy.json",
        "audit.json",
        "campaign-activation.json",
        "campaign-spec.json",
        "claim.json",
        "coverage-certificate.json",
        "coverage-composite.json",
        "coverage-obligation.json",
        "coverage-payload.json",
        "dependency-closure.json",
        "edge.json",
        "graph/index.json",
        "policy-comparison.json",
        "problem-manifest.json",
        "referee/package-files.json",
        "reproduction_commands.lock.json",
        "route-role.json",
        "route-subject.json",
        "semantic-approval.json",
        "toolchain.lock.json",
        "validations.json",
        "validator-registry.json",
        "validator-trace.json",
        "validator_implementations.lock.json",
        "verify_result.py",
    }
    for section in ("claims", "edges", "dependencies"):
        values = graph_index[section]
        expected_paths.update(item["path"] for item in values.values())
    for item in graph_index["artifacts"].values():
        expected_paths.update((item["envelope_path"], item["payload_path"]))
    for declaration in graph_index["prior_routes"].values():
        for key in (
            "audit", "bundle_manifest", "closure", "dependency", "edge",
            "route_subject", "bundle",
        ):
            expected_paths.add(declaration[key]["path"])
        for reproduction in declaration["reproductions"]:
            expected_paths.update(
                (reproduction["record_path"], reproduction["execution_path"])
            )
    expected_paths.update(
        "referee/package/" + item["path"] for item in package_index["files"]
    )
    expected_paths.update(item["path"] for item in trace_index["records"])
    expected_paths.update(item["path"] for item in trace_index["blobs"])
    components = validator_lock.get("components")
    if type(components) is not list:
        raise ReplayFailure("validator component inventory is absent")
    expected_paths.update(
        "referee/repository/" + item["path"] for item in components
    )
    if set(paths) != expected_paths:
        raise ReplayFailure("bundle payload set is not the exact R33 input closure")

    commands = manifest.get("commands")
    locked_commands = reproduction_lock.get("commands")
    if (
        type(commands) is not list
        or any(type(item) is not dict or set(item) != BUNDLE_COMMAND_KEYS
               for item in commands)
        or commands != sorted(commands, key=lambda item: item["command_digest"])
        or commands != sorted(locked_commands, key=lambda item: item["command_digest"])
    ):
        raise ReplayFailure("bundle command set differs from reproduction lock")

def require_sorted_digests(value: Any, label: str) -> list[str]:
    if not isinstance(value, list) or any(
        not isinstance(item, str) or SHA256_RE.fullmatch(item) is None
        for item in value
    ):
        raise ReplayFailure(f"{label} must be an array of digests")
    if value != sorted(set(value)):
        raise ReplayFailure(f"{label} must be sorted and duplicate-free")
    return value


def load_evidence_checker(filename: str):
    if filename not in {"verify_direct.py", "verify_cnf.py", "verify_independent.py"}:
        raise ReplayFailure("evidence checker is not one of the exact R33 triple")
    path = Path("referee/package") / filename
    if path.is_symlink() or not path.is_file():
        raise ReplayFailure(f"capsule omits exact evidence checker {filename}")
    module_name = "proofgraph_r33_replay_" + filename.removesuffix(".py")
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ReplayFailure("could not load candidate checker")
    module = importlib.util.module_from_spec(spec)
    package_root = str(path.parent.resolve(strict=True))
    sys.path.insert(0, package_root)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:
        raise ReplayFailure(f"could not execute {filename}: {exc}") from exc
    finally:
        if sys.path and sys.path[0] == package_root:
            del sys.path[0]
    check = getattr(module, "check", None)
    if not callable(check):
        raise ReplayFailure("evidence checker does not expose check")
    return check


def validate_exact_evidence(payload: bytes, kind: str) -> dict[str, Any]:
    value = strict_json(payload, f"{kind} payload")
    if type(value) is not dict:
        raise ReplayFailure("R33 evidence payload is not an object")
    if kind == ASSIGNMENT_KIND:
        if set(value) != {
            "algorithm", "assignment_code", "cnf_encoding",
            "formula_dimacs_digest", "schema_version", "variable_encoding",
            "vertex_count",
        } or value != {
            "algorithm": "complete-satisfying-assignment-v1",
            "assignment_code": 220,
            "cnf_encoding": "triangle-order-negative-then-positive-dimacs-v1",
            "formula_dimacs_digest": "sha256:9777c3f26ee788b44c93167eeb0d675e8aeebf02d13080f29a31d885a08e4fe8",
            "schema_version": 1,
            "variable_encoding": "lex-edge-order-red-bit-lsb-first-v1",
            "vertex_count": 5,
        } or digest(payload) != ASSIGNMENT_PAYLOAD_DIGEST:
            raise ReplayFailure("K5 evidence is not exact assignment code 220")
    elif kind == REFUTATION_KIND:
        if set(value) != {
            "algorithm", "cnf_encoding", "formula_dimacs_digest", "nodes",
            "root_node", "schema_version", "variable_encoding", "vertex_count",
        } or any((
            value.get("algorithm") != "fixed-lex-false-first-least-falsified-clause-tree-v1",
            value.get("cnf_encoding") != "triangle-order-negative-then-positive-dimacs-v1",
            value.get("formula_dimacs_digest") != "sha256:0765846f080908765797ac29ac42f795afd6c7e89bf4d1966239a7d831d8076e",
            type(value.get("root_node")) is not int or value.get("root_node") != 0,
            type(value.get("schema_version")) is not int or value.get("schema_version") != 1,
            value.get("variable_encoding") != "lex-edge-order-red-bit-lsb-first-v1",
            type(value.get("vertex_count")) is not int or value.get("vertex_count") != 6,
            type(value.get("nodes")) is not list or len(value.get("nodes", [])) != 1975,
            digest(payload) != REFUTATION_PAYLOAD_DIGEST,
        )):
            raise ReplayFailure("K6 evidence is not the exact complete refutation")
    else:
        raise ReplayFailure("unsupported R33 evidence kind")
    for filename in ("verify_direct.py", "verify_cnf.py", "verify_independent.py"):
        checked = load_evidence_checker(filename)(value)
        if (
            type(checked) is not tuple
            or len(checked) != 2
            or checked[0] is not True
            or type(checked[1]) is not str
            or not checked[1]
        ):
            raise ReplayFailure(f"{filename} rejected exact R33 evidence")
    return value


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
    """Check every semantic field emitted by the frozen R33 validators."""

    if type(output) is not dict or (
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
        role_bindings = {
            "root_statement": "root_statement",
            "lower_statement": "lower_statement",
            "upper_statement": "upper_statement",
            "assembly": "assembly_statement",
        }
        matches = [
            role for role, binding_role in role_bindings.items()
            if bindings[binding_role]["blob_digest"] == artifact["payload_digest"]
        ]
        if len(matches) != 1:
            raise ReplayFailure("semantic output does not select one exact role")
        expected = {
            **common,
            "artifact_role": matches[0],
            "executable_model_digest": bindings["executable_model"]["blob_digest"],
            "sanity_suite_digest": bindings["sanity_suite"]["blob_digest"],
            "semantic_fingerprint": artifact["provenance"]["semantic_fingerprint"],
            "statement_snapshot_digest": artifact["payload_digest"],
            "target_holds": True,
        }
        if type(output.get("target_holds")) is not bool:
            raise ReplayFailure("semantic target result is not an exact boolean")
    elif capability in {DIRECT_CAPABILITY, CNF_CAPABILITY, INDEPENDENT_CAPABILITY}:
        if set(output) != EVIDENCE_OUTPUT_KEYS:
            raise ReplayFailure("evidence validator output has an inexact schema")
        reason = output.get("reason")
        if type(reason) is not str or not reason or reason.strip() != reason:
            raise ReplayFailure("evidence validator reason is not exact text")
        checker_names = {
            DIRECT_CAPABILITY: "verify_direct.py",
            CNF_CAPABILITY: "verify_cnf.py",
            INDEPENDENT_CAPABILITY: "verify_independent.py",
        }
        checker_name = checker_names[capability]
        expected = {
            **common,
            "checker_digest": bindings["evidence_checker"]["blob_digest"],
            "kind": artifact["kind"],
        }
        if expected["checker_digest"] != digest(
            Path("referee/package", checker_name).read_bytes()
        ):
            raise ReplayFailure("evidence checker differs from package mirror")
    elif capability in {COVERAGE_PRIMARY_CAPABILITY, COVERAGE_INDEPENDENT_CAPABILITY}:
        if set(output) != COVERAGE_OUTPUT_KEYS:
            raise ReplayFailure("coverage validator output has an inexact schema")
        reason = output.get("reason")
        if type(reason) is not str or not reason or reason.strip() != reason:
            raise ReplayFailure("coverage validator reason is not exact text")
        expected = {
            **common,
            "checker_digest": bindings["coverage_checker"]["blob_digest"],
        }
    else:
        raise ReplayFailure("unrecognized external validator capability")
    if any(output.get(field) != value for field, value in expected.items()):
        raise ReplayFailure("external validator semantic bindings differ")

def _expected_audit_output() -> bytes:
    rows = []
    for role in ("lower_statement", "upper_statement", "assembly", "root_statement"):
        theorem, theorem_type = ROLE_THEOREMS[role]
        if role == "lower_statement":
            rendered = f"{theorem} :\n  {theorem_type}\n"
        elif role in {"upper_statement", "assembly"}:
            rendered = f"{theorem}\n  {theorem_type}\n"
        else:
            rendered = f"{theorem} : {theorem_type}\n"
        rows.append(rendered)
        rows.append(f"'{theorem}' does not depend on any axioms\n")
    theorem = "ProofGraphRamseyR33Calibration.not_exactNegation"
    rows.append(
        theorem
        + " : ¬ProofGraphRamseyR33Calibration.ExactNegation\n"
        + f"'{theorem}' does not depend on any axioms\n"
    )
    return "".join(rows).encode("utf-8")


EXPECTED_AUDIT_OUTPUT = _expected_audit_output()


def _formal_role(
    artifact: dict[str, Any], bindings: dict[str, dict[str, Any]]
) -> str:
    role_bindings = {
        "root_statement": "root_statement",
        "lower_statement": "lower_statement",
        "upper_statement": "upper_statement",
        "assembly": "assembly_statement",
    }
    matches = [
        role for role, binding_role in role_bindings.items()
        if bindings[binding_role]["blob_digest"] == artifact["payload_digest"]
    ]
    if len(matches) != 1:
        raise ReplayFailure("formal artifact does not select one exact role")
    role = matches[0]
    expected_kind = ASSEMBLY_KIND if role == "assembly" else STATEMENT_KIND
    if artifact["kind"] != expected_kind:
        raise ReplayFailure("formal artifact kind differs from inferred role")
    return role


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
    """Cross-bind the role-inferred Lean result to exact staged bytes."""

    output = validate_lean_result(record, artifact, entry, policy)
    required_roles = {
        "artifact_envelope", "artifact_payload", "root_statement",
        "lower_statement", "upper_statement", "assembly_statement",
        "build_output", "locked_spec", "validator_context", "validator_program",
        "semantic_source", "semantic_executable", "semantic_schema",
        "semantic_sanity",
    }
    if set(bindings) != required_roles or command["stage"] != "artifact_binding":
        raise ReplayFailure("Lean artifact-binding stage has an inexact role set")
    role = _formal_role(artifact, bindings)
    theorem_name, theorem_type = ROLE_THEOREMS[role]
    spec_digest = bindings["locked_spec"]["blob_digest"]
    build_digest = bindings["build_output"]["blob_digest"]
    context_digest = bindings["validator_context"]["blob_digest"]
    if (
        command["fixed_input_digests"].get("locked_spec") != spec_digest
        or output["locked_spec_digest"] != spec_digest
        or output["build_output_digest"] != build_digest
        or output["theorem_name"] != theorem_name
        or output["theorem_type"] != theorem_type
    ):
        raise ReplayFailure("Lean result differs from role/Spec/audit bindings")
    context = strict_json(blobs[context_digest], "Lean validator context")
    if type(context) is not dict or set(context) != LEAN_CONTEXT_KEYS:
        raise ReplayFailure("Lean validator context has an inexact schema")
    expected_context = {
        "schema_version": SCHEMA_VERSION,
        "semantic_fingerprint": problem_manifest["formal_target"]["specification_hash"],
        "validator_digest": entry["validator_digest"],
        "validator_implementation_digest": entry["implementation_digest"],
        "toolchain_digest": entry["toolchain_digest"],
        "policy_digest": policy["digest"],
        "locked_spec_digest": spec_digest,
        "build_output_digest": build_digest,
        "command_digest": digest(canonical(LEAN_BINDER_COMMAND)),
    }
    provenance = artifact.get("provenance")
    expected_provenance = {
        "schema_version": SCHEMA_VERSION,
        "locked_spec_digest": spec_digest,
        "theorem_name": theorem_name,
        "theorem_type": theorem_type,
        "build_output_digest": build_digest,
        "command_digest": expected_context["command_digest"],
    }
    if (
        context != expected_context
        or type(provenance) is not dict
        or provenance.get("semantic_fingerprint")
        != problem_manifest["formal_target"]["specification_hash"]
        or provenance.get("lean_validation") != expected_provenance
        or output["command_digest"] != expected_context["command_digest"]
    ):
        raise ReplayFailure("Lean context/provenance differs from semantic lock")
    try:
        spec_text = blobs[spec_digest].decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise ReplayFailure("staged Lean source is not UTF-8") from exc
    if blobs[build_digest] != EXPECTED_AUDIT_OUTPUT:
        raise ReplayFailure("staged Lean audit output is not exact")
    markers = {
        "root_statement": "theorem target : IsLeastRamsey33Order 6 :=",
        "lower_statement": "theorem assignment220_noMonochromaticTriangle :",
        "upper_statement": "theorem everyK6ColoringHasMonochromaticTriangle_structural",
        "assembly": "theorem operationalBoundary_to_leastOrder",
    }
    if spec_text.count(markers[role]) != 1:
        raise ReplayFailure("staged Verification source omits role theorem")
    if re.search(r"\b(?:sorry|admit|axiom|unsafe|native_decide)\b", spec_text):
        raise ReplayFailure("staged Verification source contains a proof escape")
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
    for item in validations:
        require_schema_v1(item, "ValidationRecord")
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
    artifacts: dict[str, dict[str, Any]],
    claims: dict[str, dict[str, Any]],
    validations: list[Any],
    policy: dict[str, Any],
    registry: dict[str, Any],
    approval: dict[str, Any],
    policy_comparison: dict[str, Any],
    campaign_top: dict[str, Any],
    activation_top: dict[str, Any],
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
        require_schema_v1(value, f"validator trace {item['kind']}")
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
    if campaign != campaign_top or activation != activation_top:
        raise ReplayFailure("top-level campaign/activation split view")
    expected_campaign = {
        "schema_version": SCHEMA_VERSION,
        "digest": campaign["digest"],
        "campaign_id": "ramsey-r33-calibration:least-order-six",
        "version": "phase2-r33-calibration-v1",
        "problem_version": problem_manifest["version"],
        "root_claim": {"claim_digest": claims["root"]["claim_digest"]},
        "knowledge_snapshot": {
            "semantic_fingerprint": problem_manifest["formal_target"][
                "specification_hash"
            ]
        },
        "budget": {"attempts": 4, "lower_vertices": 5, "upper_vertices": 6},
        "stop_policy": {"on_root_closure": True},
        "acceptance_policy_digest": policy["digest"],
        "tool_and_model_policy": {"llm": "forbidden", "stochastic": False},
        "network_policy": {"mode": "forbidden"},
        "human_approval_policy": {"approval_digest": approval["digest"]},
        "publication_policy": {"release_approval": False},
    }
    if campaign != expected_campaign:
        raise ReplayFailure("CampaignSpec differs from the exact approved R33 run")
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

    trace_validations = [
        item[1] for item in records.values() if item[0] == "ValidationRecord"
    ]
    validation_by_digest = {item["digest"]: item for item in trace_validations}
    if len(validation_by_digest) != len(trace_validations):
        raise ReplayFailure("validator trace repeats ValidationRecord identities")
    supplied_by_digest = {item["digest"]: item for item in validations}
    if any(validation_by_digest.get(key) != value for key, value in supplied_by_digest.items()):
        raise ReplayFailure("route validation records differ from full trace")
    artifact_by_digest = {
        item["artifact_digest"]: item for item in artifacts.values()
    }
    registry_entries = {
        item["capability"]: item for item in registry["validator_entries"]
    }
    expected_executor_authority_digest = expected_executor_authority()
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
    if chain_ids != sorted(set(chain_ids)) or set(chain_ids) != set(validation_by_digest):
        raise ReplayFailure("validator trace does not cover exact validations")

    validate_records(
        artifacts=tuple(artifacts.values()),
        validations=trace_validations,
        policy=policy,
        registry=registry,
    )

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
        artifact_roles = [
            role for role, candidate in artifacts.items()
            if candidate["artifact_digest"] == artifact["artifact_digest"]
        ]
        if len(artifact_roles) != 1:
            raise ReplayFailure("validator Artifact does not have one graph role")
        artifact_role = artifact_roles[0]
        claim_role = {
            "root_statement": "root", "lower_statement": "lower",
            "upper_statement": "upper", "assembly": "root",
            "assignment": "lower", "refutation": "upper", "coverage": "root",
        }[artifact_role]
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
                {"timeout_seconds": 60, "memory_bytes": 8_589_934_592,
                 "process_limit": 1}
                if command["stage"] in {"lean_build", "lean_audit"}
                else {"timeout_seconds": 30, "memory_bytes": 536_870_912,
                      "process_limit": 1}
                if chain["capability"] in {
                    DIRECT_CAPABILITY, CNF_CAPABILITY, INDEPENDENT_CAPABILITY
                }
                else {"timeout_seconds": 10, "memory_bytes": 268_435_456,
                      "process_limit": 1}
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
                "executor_authority_digest": expected_executor_authority_digest,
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
                    and command["dynamic_input_roles"]
                    == ["artifact_envelope", "artifact_payload"]
                    and command["stage_implementation_digest"]
                    == bindings["validator_program"]["blob_digest"]
                    and blobs[bindings["validator_program"]["blob_digest"]]
                    == Path(
                        "referee/repository/tools/validate_ramsey_r33_artifact.py"
                    ).read_bytes()
                    and blobs[execution["stderr_digest"]] == b""
                )
                if not common_external:
                    raise ReplayFailure("external validator command shape differs")
                semantic_tail = [
                    "{semantic_source}", "{semantic_root}",
                    "{semantic_executable}", "{semantic_spec}",
                    "{semantic_schema}", "{semantic_sanity}",
                ]
                if chain["capability"] == SEMANTIC_CAPABILITY:
                    expected_roles = {
                        "artifact_envelope", "artifact_payload", "root_statement",
                        "lower_statement", "upper_statement", "assembly_statement",
                        "executable_model", "sanity_suite", "semantic_source",
                        "semantic_spec", "semantic_schema", "self_contained_helper",
                        "validator_program",
                    }
                    expected_argv = [
                        "python3", "{validator_program}", "semantic",
                        "{artifact_envelope}", "{artifact_payload}",
                        "{root_statement}", "{lower_statement}",
                        "{upper_statement}", "{assembly_statement}",
                        "{executable_model}", "{sanity_suite}",
                        "{semantic_source}", "{semantic_spec}", "{semantic_schema}",
                    ]
                    package_bindings = {
                        "root_statement": "statement.md",
                        "lower_statement": "claims/k5_lower.md",
                        "upper_statement": "claims/k6_upper.md",
                        "assembly_statement": "claims/assembly.md",
                        "executable_model": "executable_model.py",
                        "sanity_suite": "sanity/examples.json",
                        "semantic_source": "problem.source.json",
                        "semantic_spec": "reproduction/Verification.lean",
                        "semantic_schema": "counterexample.schema.json",
                        "self_contained_helper": "_self_contained.py",
                    }
                elif chain["capability"] in {
                    DIRECT_CAPABILITY, CNF_CAPABILITY, INDEPENDENT_CAPABILITY
                }:
                    checker_names = {
                        DIRECT_CAPABILITY: "verify_direct.py",
                        CNF_CAPABILITY: "verify_cnf.py",
                        INDEPENDENT_CAPABILITY: "verify_independent.py",
                    }
                    checker_name = checker_names[chain["capability"]]
                    expected_roles = {
                        "artifact_envelope", "artifact_payload", "evidence_checker",
                        "self_contained_helper", "semantic_source", "semantic_root",
                        "semantic_executable", "semantic_spec", "semantic_schema",
                        "semantic_sanity", "validator_program",
                    }
                    expected_argv = [
                        "python3", "{validator_program}", "evidence",
                        "{artifact_envelope}", "{artifact_payload}",
                        "{evidence_checker}", *semantic_tail,
                    ]
                    package_bindings = {
                        "evidence_checker": checker_name,
                        "self_contained_helper": "_self_contained.py",
                        "semantic_source": "problem.source.json",
                        "semantic_root": "statement.md",
                        "semantic_executable": "executable_model.py",
                        "semantic_spec": "reproduction/Verification.lean",
                        "semantic_schema": "counterexample.schema.json",
                        "semantic_sanity": "sanity/examples.json",
                    }
                else:
                    checker_relative = (
                        "src/proofgraph_ramsey/coverage.py"
                        if chain["capability"] == COVERAGE_PRIMARY_CAPABILITY
                        else "src/proofgraph_ramsey/coverage_independent.py"
                    )
                    checker_layout = (
                        "proofgraph_ramsey/coverage.py"
                        if chain["capability"] == COVERAGE_PRIMARY_CAPABILITY
                        else "proofgraph_ramsey/coverage_independent.py"
                    )
                    support_roles = {
                        role for role in bindings if role.startswith("support_")
                    }
                    expected_roles = {
                        "artifact_envelope", "artifact_payload", "coverage_checker",
                        "semantic_source", "semantic_root", "semantic_executable",
                        "semantic_spec", "semantic_schema", "semantic_sanity",
                        "validator_program", *support_roles,
                    }
                    expected_argv = [
                        "python3", "{validator_program}", "coverage",
                        "{artifact_envelope}", "{artifact_payload}",
                        "{coverage_checker}", *semantic_tail,
                    ]
                    package_bindings = {
                        "semantic_source": "problem.source.json",
                        "semantic_root": "statement.md",
                        "semantic_executable": "executable_model.py",
                        "semantic_spec": "reproduction/Verification.lean",
                        "semantic_schema": "counterexample.schema.json",
                        "semantic_sanity": "sanity/examples.json",
                    }
                    if (
                        command["input_layout"].get("coverage_checker")
                        != checker_layout
                        or blobs[bindings["coverage_checker"]["blob_digest"]]
                        != Path("referee/repository", checker_relative).read_bytes()
                    ):
                        raise ReplayFailure("coverage checker implementation differs")
                if (
                    set(bindings) != expected_roles
                    or command["argv_template"] != expected_argv
                    or any(
                        blobs[bindings[role]["blob_digest"]]
                        != Path("referee/package", relative).read_bytes()
                        for role, relative in package_bindings.items()
                    )
                ):
                    raise ReplayFailure("external validator fixed semantic inputs differ")
            if chain["capability"] == LEAN_CAPABILITY:
                provenance = artifact.get("provenance")
                lean_provenance = (
                    provenance.get("lean_validation")
                    if type(provenance) is dict else None
                )
                if type(lean_provenance) is not dict:
                    raise ReplayFailure("Lean stage Artifact lacks locked provenance")
                expected_audit_output = EXPECTED_AUDIT_OUTPUT
                if command["stage"] == "lean_build":
                    if (
                        set(bindings) != {"locked_spec"}
                        or command["argv_template"] != [
                            "lean", "-j", "1", "-o",
                            "../output/Verification.olean", "{locked_spec}",
                        ]
                        or command["input_layout"] != {"locked_spec": "Verification.lean"}
                        or command["fixed_input_digests"]
                        != {"locked_spec": bindings["locked_spec"]["blob_digest"]}
                        or command["dynamic_input_roles"] != []
                        or command["required_upstream_bindings"] != {}
                        or command["passive_input_roles"] != []
                        or command["result_channel"] != "output"
                        or command["result_protocol"] != "opaque-success/1"
                        or command["environment"] != {"LEAN_NUM_THREADS": "1"}
                        or command["executable_alias"] != "lean"
                        or command["stage_implementation_digest"]
                        != bindings["locked_spec"]["blob_digest"]
                        or blobs[bindings["locked_spec"]["blob_digest"]]
                        != Path("Verification.lean").read_bytes()
                        or blobs[execution["stdout_digest"]] != b""
                        or blobs[execution["stderr_digest"]] != b""
                        or not blobs[execution["result_blob_digest"]]
                    ):
                        raise ReplayFailure("Lean build stage differs")
                elif command["stage"] == "lean_audit":
                    if (
                        set(bindings) != {"audit_wrapper", "compiled_spec"}
                        or command["argv_template"] != [
                            "lean", "-j", "1", "{audit_wrapper}"
                        ]
                        or command["input_layout"] != {
                            "audit_wrapper": "Audit.lean",
                            "compiled_spec": "Verification.olean",
                        }
                        or command["fixed_input_digests"]
                        != {"audit_wrapper": bindings["audit_wrapper"]["blob_digest"]}
                        or command["dynamic_input_roles"] != []
                        or command["required_upstream_bindings"] != {
                            "compiled_spec": {"channel": "result", "stage": "lean_build"}
                        }
                        or command["passive_input_roles"] != ["compiled_spec"]
                        or command["result_channel"] != "stdout"
                        or command["result_protocol"] != "opaque-success/1"
                        or command["environment"]
                        != {"LEAN_NUM_THREADS": "1", "LEAN_PATH": "."}
                        or command["executable_alias"] != "lean"
                        or command["stage_implementation_digest"]
                        != bindings["audit_wrapper"]["blob_digest"]
                        or blobs[bindings["audit_wrapper"]["blob_digest"]]
                        != Path("referee/package/reproduction/Audit.lean").read_bytes()
                        or blobs[execution["stdout_digest"]] != expected_audit_output
                        or blobs[execution["stderr_digest"]] != b""
                        or blobs[execution["result_blob_digest"]]
                        != expected_audit_output
                    ):
                        raise ReplayFailure("Lean audit stage differs")
                elif command["stage"] == "artifact_binding":
                    if (
                        command["argv_template"] != [
                            "python3", "{validator_program}", "lean",
                            "{artifact_envelope}", "{artifact_payload}",
                            "{root_statement}", "{lower_statement}",
                            "{upper_statement}", "{assembly_statement}",
                            "{locked_spec}", "{build_output}",
                            "{validator_context}", "{semantic_source}",
                            "{semantic_executable}", "{semantic_schema}",
                            "{semantic_sanity}",
                        ]
                        or command["required_upstream_bindings"] != {
                            "build_output": {"channel": "result", "stage": "lean_audit"}
                        }
                        or command["result_channel"] != "stdout"
                        or command["result_protocol"] != "canonical-json-inline/1"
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
                "claim_digest": claims[claim_role]["claim_digest"],
                "domain_pack_and_version": DOMAIN_PACK_AND_VERSION,
                "problem_features": {"family": "ramsey", "calibration": "R(3,3)=6"},
                "problem_feature_extractor_digest": digest(b"ramsey-r33-features-v1"),
                "claim_features": {
                    "role": artifact_role,
                    "polarity": "existential-lower-or-universal-upper",
                },
                "claim_feature_extractor_digest": digest(
                    b"ramsey-r33-claim-features-v1"
                ),
                "representation_ids": [artifact["kind"]],
                "strategy_id": (
                    f"{artifact_role}:authoritative-validator:"
                    f"{chain['capability']}:{command['stage']}"
                ),
                "scheduler_policy_digest": digest(b"ramsey-r33-fixed-scheduler-v1"),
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
                "diagnostic_classifier_digest": digest(b"ramsey-r33-diagnostic-v1"),
                "raw_diagnostic_digest": execution["stderr_digest"],
                "coverage_delta": {artifact_role: 0},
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


def _strict_indexed_record(
    declaration: Any,
    *,
    identity_field: str,
    keys: set[str] | None,
    label: str,
) -> dict[str, Any]:
    if type(declaration) is not dict or set(declaration) != {"digest", "path"}:
        raise ReplayFailure(f"{label} declaration has an inexact schema")
    path = declaration["path"]
    if type(path) is not str or not path.startswith("graph/"):
        raise ReplayFailure(f"{label} path is not canonical")
    value = strict_json(Path(path).read_bytes(), path)
    if type(value) is not dict or (keys is not None and set(value) != keys):
        raise ReplayFailure(f"{label} record has an inexact schema")
    require_schema_v1(value, label)
    if verify_identity(value, identity_field, label) != declaration["digest"]:
        raise ReplayFailure(f"{label} declaration identity differs")
    return value


def validate_graph_index(
    route_role: str,
) -> tuple[
    dict[str, dict[str, Any]],
    dict[str, dict[str, Any]],
    dict[str, dict[str, Any]],
    dict[str, dict[str, Any]],
    dict[str, Any],
]:
    index = strict_object(
        "graph/index.json",
        {
            "artifacts", "claims", "dependencies", "edges", "prior_routes",
            "root_claim_digest", "route_role", "schema_version",
        },
    )
    if (
        type(index["schema_version"]) is not int
        or index["schema_version"] != SCHEMA_VERSION
        or index["route_role"] != route_role
    ):
        raise ReplayFailure("graph index role/schema differs")
    role_sets = {
        "claims": {"lower", "root", "upper"},
        "edges": {"lower", "root", "upper"},
        "dependencies": (
            {"lower", "upper", "root"} if route_role == "root"
            else {"lower", "upper"}
        ),
        "artifacts": {
            "assignment", "assembly", "coverage", "lower_statement",
            "refutation", "root_statement", "upper_statement",
        },
    }
    for field, expected in role_sets.items():
        if type(index[field]) is not dict or set(index[field]) != expected:
            raise ReplayFailure(f"graph index {field} role set differs")
    claims: dict[str, dict[str, Any]] = {}
    edges: dict[str, dict[str, Any]] = {}
    dependencies: dict[str, dict[str, Any]] = {}
    for role in sorted(role_sets["claims"]):
        claims[role] = _strict_indexed_record(
            index["claims"][role], identity_field="claim_digest",
            keys=CLAIM_KEYS, label=f"{role} Claim",
        )
    for role in sorted(role_sets["edges"]):
        edge = _strict_indexed_record(
            index["edges"][role], identity_field="edge_digest",
            keys=None, label=f"{role} EvidenceEdge",
        )
        if not EDGE_REQUIRED_KEYS <= set(edge) <= EDGE_REQUIRED_KEYS | EDGE_OPTIONAL_KEYS:
            raise ReplayFailure(f"{role} EvidenceEdge has an inexact schema")
        edges[role] = edge
    for role in sorted(role_sets["dependencies"]):
        dependencies[role] = _strict_indexed_record(
            index["dependencies"][role], identity_field="digest",
            keys=DEPENDENCY_KEYS, label=f"{role} DependencyClosure",
        )
    artifacts: dict[str, dict[str, Any]] = {}
    for role, declaration in sorted(index["artifacts"].items()):
        if type(declaration) is not dict or set(declaration) != {
            "artifact_digest", "envelope_path", "payload_digest", "payload_path"
        }:
            raise ReplayFailure("graph Artifact declaration has an inexact schema")
        expected_envelope = f"graph/artifacts/{role}.json"
        expected_payload = f"graph/payloads/{role}.bin"
        if (
            declaration["envelope_path"] != expected_envelope
            or declaration["payload_path"] != expected_payload
        ):
            raise ReplayFailure("graph Artifact path differs")
        artifact = strict_object(expected_envelope, ARTIFACT_KEYS)
        require_schema_v1(artifact, f"{role} Artifact")
        payload = Path(expected_payload).read_bytes()
        if (
            verify_identity(artifact, "artifact_digest", f"{role} Artifact")
            != declaration["artifact_digest"]
            or artifact["payload_digest"] != declaration["payload_digest"]
            or digest(payload) != declaration["payload_digest"]
        ):
            raise ReplayFailure(f"{role} Artifact or payload binding differs")
        artifacts[role] = artifact
    if (
        index["root_claim_digest"] != claims["root"]["claim_digest"]
        or (set(index["prior_routes"]) != {"lower", "upper"}
            if route_role == "root" else index["prior_routes"] != {})
    ):
        raise ReplayFailure("graph root/prior route declaration differs")
    return claims, edges, dependencies, artifacts, index


def validate_coverage(
    artifacts: dict[str, dict[str, Any]],
    edges: dict[str, dict[str, Any]],
) -> None:
    obligation = strict_json(
        Path("coverage-obligation.json").read_bytes(), "coverage-obligation.json"
    )
    certificate = strict_json(
        Path("coverage-certificate.json").read_bytes(), "coverage-certificate.json"
    )
    payload = strict_json(
        Path("coverage-payload.json").read_bytes(), "coverage-payload.json"
    )
    composite = strict_json(
        Path("coverage-composite.json").read_bytes(), "coverage-composite.json"
    )
    if any(type(value) is not dict for value in (obligation, certificate, payload, composite)):
        raise ReplayFailure("coverage records must be exact objects")
    expected_obligation = {
        "schema_version": 1,
        "parent_scope": EXPECTED_SCOPES["root"],
        "child_scopes": [EXPECTED_SCOPES["lower"], EXPECTED_SCOPES["upper"]],
        "relation": "exact_union_coverage",
    }
    expected_payload = {
        "certificate_type": "proofgraph.ramsey/R33BoundaryExactUnion@1",
        "child_obligation_sets": [LOWER_OBLIGATIONS, UPPER_OBLIGATIONS],
        "child_scope_digests": [
            EXPECTED_SCOPES["lower"]["normalized_scope_digest"],
            EXPECTED_SCOPES["upper"]["normalized_scope_digest"],
        ],
        "domain_pack_and_version": DOMAIN_PACK_AND_VERSION,
        "parent_obligations": ROOT_OBLIGATIONS,
        "parent_scope_digest": EXPECTED_SCOPES["root"]["normalized_scope_digest"],
        "relation": "exact_union_coverage",
        "schema_version": 1,
    }
    expected_certificate = {
        "schema_version": 1,
        "obligation_digest": digest(canonical(expected_obligation)),
        "certificate_type": "proofgraph.ramsey/R33BoundaryExactUnion@1",
        "payload_digest": digest(canonical(expected_payload)),
    }
    if (
        obligation != expected_obligation
        or payload != expected_payload
        or certificate != expected_certificate
        or composite != {
            "certificate": expected_certificate,
            "obligation": expected_obligation,
            "payload": expected_payload,
            "schema_version": 1,
        }
        or Path("coverage-composite.json").read_bytes()
        != Path("graph/payloads/coverage.bin").read_bytes()
        or artifacts["coverage"]["kind"] != COVERAGE_KIND
        or artifacts["coverage"]["payload_digest"]
        != digest(Path("coverage-composite.json").read_bytes())
        or edges["root"].get("coverage_obligation_digest")
        != artifacts["coverage"]["artifact_digest"]
    ):
        raise ReplayFailure("coverage composite is not the exact two-child union")


def validate_prior_reproduction(
    *,
    role: str,
    record: dict[str, Any],
    execution: dict[str, Any],
    route: dict[str, Any],
    bundle_digest: str,
    bundle_manifest: dict[str, Any],
    policy: dict[str, Any],
    registry: dict[str, Any],
    problem_manifest_digest: str,
    approval_digest: str,
    reproduction_lock: dict[str, Any],
    timestamp: str,
    validation_digests: list[str],
    validator_execution_digests: list[str],
) -> None:
    """Re-derive one child reproduction record and trusted-core receipt."""

    if (
        type(record) is not dict
        or set(record) != REPRODUCTION_KEYS
        or type(execution) is not dict
        or set(execution) != REPRODUCTION_EXECUTION_KEYS
        or type(record.get("schema_version")) is not int
        or record["schema_version"] != SCHEMA_VERSION
        or type(execution.get("schema_version")) is not int
        or execution["schema_version"] != SCHEMA_VERSION
    ):
        raise ReplayFailure(f"prior {role} reproduction receipt schema is inexact")
    verify_identity(record, "digest", f"prior {role} ReproductionRecord")
    verify_identity(
        execution, "digest", f"prior {role} ReproductionExecutionRecord"
    )
    level = record.get("level")
    entries = [
        item for item in registry["reproducer_entries"]
        if item.get("level") == level
    ]
    commands = [
        item for item in bundle_manifest["commands"]
        if item.get("level") == level
    ]
    locked_commands = [
        item for item in reproduction_lock["commands"]
        if item.get("level") == level
    ]
    if (
        len(entries) != 1
        or len(commands) != 1
        or len(locked_commands) != 1
        or commands[0] != locked_commands[0]
    ):
        raise ReplayFailure(f"prior {role} reproduction level is not uniquely locked")
    entry = entries[0]
    command = commands[0]
    if (
        type(entry) is not dict
        or set(entry) != REPRODUCER_ENTRY_KEYS
        or entry["allowed_command_digests"] != [command["command_digest"]]
    ):
        raise ReplayFailure(f"prior {role} reproducer registry entry differs")

    build = level == "build_reproduction"
    if level not in {"result_verification", "build_reproduction"}:
        raise ReplayFailure(f"prior {role} reproduction level is unknown")
    if build:
        stdout = b""
    else:
        stdout = canonical(
            {
                "accepted": True,
                "route_role": role,
                "route_subject_digest": route["digest"],
                "schema_version": SCHEMA_VERSION,
                "semantic_approval_digest": approval_digest,
                "validation_record_digests": sorted(validation_digests),
                "validator_execution_digests": validator_execution_digests,
            }
        ) + b"\n"
    stderr = b""
    environment_digest = digest(canonical_reproduction_environment(build=build))
    log_digest = digest(canonical_reproduction_log(stdout=stdout, stderr=stderr))
    expected_record = {
        "schema_version": SCHEMA_VERSION,
        "subject_digest": route["digest"],
        "acceptance_policy_digest": policy["digest"],
        "level": level,
        "result": "passed",
        "bundle_digest": bundle_digest,
        "runner_digest": entry["runner_digest"],
        "command_digest": command["command_digest"],
        "log_digest": log_digest,
        "exit_code": 0,
        "environment_digest": environment_digest,
        "toolchain_digest": entry["toolchain_digest"],
        "timestamp": timestamp,
    }
    if any(record.get(key) != value for key, value in expected_record.items()):
        raise ReplayFailure(f"prior {role} reproduction record authority differs")

    resolved = execution.get("resolved_executable_path")
    if (
        type(resolved) is not str
        or not resolved.startswith("/")
        or resolved != resolved.strip()
        or "\\" in resolved
        or any(part in {"", ".", ".."} for part in resolved.split("/")[1:])
    ):
        raise ReplayFailure(f"prior {role} executable path is not canonical absolute POSIX")
    expected_receipt = {
        "schema_version": SCHEMA_VERSION,
        "reproduction_record_digest": record["digest"],
        "route_subject_digest": route["digest"],
        "problem_manifest_digest": problem_manifest_digest,
        "bundle_digest": bundle_digest,
        "level": level,
        "command_digest": command["command_digest"],
        "executable_digest": command["executable_digest"],
        "runner_digest": entry["runner_digest"],
        "runner_implementation_digest": entry["implementation_digest"],
        "toolchain_digest": entry["toolchain_digest"],
        "acceptance_policy_digest": policy["digest"],
        "exit_code": 0,
        "exit_status": "succeeded",
        "result": "passed",
        "stdout_digest": digest(stdout),
        "stderr_digest": digest(stderr),
        "output_blob_digests": [],
        "output_manifest_digest": digest(EMPTY_OUTPUT_MANIFEST),
        "log_digest": log_digest,
        "environment_digest": environment_digest,
        "executor_authority_digest": expected_executor_authority(),
        "issuer_authority_digest": expected_reproduction_issuer_authority(),
        "executor_interface_version": "core.executor/1",
        "isolation_backend": "linux-landlock-seccomp/1",
        "timestamp": timestamp,
    }
    if any(execution.get(key) != value for key, value in expected_receipt.items()):
        raise ReplayFailure(f"prior {role} reproduction execution authority differs")


def validate_nested_static_mirrors(
    *,
    role: str,
    payloads: dict[str, bytes],
    nested_files: dict[str, dict[str, Any]],
    outer_files: dict[str, dict[str, Any]],
    varying_paths: set[str],
) -> None:
    """Reject any child-bundle split view of an outer immutable authority."""

    for nested_path, payload in payloads.items():
        if nested_path in varying_paths:
            continue
        outer_path = Path(nested_path)
        if (
            not outer_path.is_file()
            or outer_path.read_bytes() != payload
            or nested_files.get(nested_path) != outer_files.get(nested_path)
        ):
            raise ReplayFailure(
                f"prior {role} nested authority split view: {nested_path}"
            )


def validate_prior_routes(
    *,
    index: dict[str, Any],
    claims: dict[str, dict[str, Any]],
    edges: dict[str, dict[str, Any]],
    dependencies: dict[str, dict[str, Any]],
    problem_manifest: dict[str, Any],
    policy: dict[str, Any],
    registry: dict[str, Any],
    approval: dict[str, Any],
    validator_lock: dict[str, Any],
    reproduction_lock: dict[str, Any],
    artifacts: dict[str, dict[str, Any]],
    timestamp: str,
    validation_by_pair: dict[tuple[str, str], str],
    validation_records: dict[str, dict[str, Any]],
    validator_execution_digests: list[str],
) -> dict[str, str]:
    closures: dict[str, str] = {}
    if index["route_role"] != "root":
        return closures
    closure_entry = next(
        item for item in registry["validator_entries"]
        if item["capability"] == CLOSURE_CAPABILITY
    )
    audit_entry = next(
        item for item in registry["validator_entries"]
        if item["capability"] == AUDIT_CAPABILITY
    )
    problem_manifest_digest = digest(canonical(problem_manifest))
    audit_environment = expected_audit_environment(validator_lock)
    for role in ("lower", "upper"):
        declaration = index["prior_routes"][role]
        if type(declaration) is not dict or set(declaration) != {
            "audit", "bundle_manifest", "closure", "dependency", "edge",
            "route_subject", "bundle", "reproductions",
        }:
            raise ReplayFailure(f"prior {role} declaration is inexact")
        prefix = f"graph/prior-routes/{role}"
        fixed_paths = {
            "audit": f"{prefix}/audit.json",
            "bundle_manifest": f"{prefix}/bundle-manifest.json",
            "closure": f"{prefix}/closure.json",
            "dependency": f"{prefix}/dependency.json",
            "edge": f"{prefix}/edge.json",
            "route_subject": f"{prefix}/route-subject.json",
            "bundle": f"{prefix}/bundle.zip",
        }
        values: dict[str, dict[str, Any]] = {}
        identity_fields = {
            "audit": "digest", "bundle_manifest": "digest", "closure": "digest",
            "dependency": "digest", "edge": "edge_digest", "route_subject": "digest",
        }
        for key, identity_field in identity_fields.items():
            desc = declaration[key]
            if type(desc) is not dict or set(desc) != {"identity", "path"}:
                raise ReplayFailure(f"prior {role} {key} declaration is inexact")
            if desc["path"] != fixed_paths[key]:
                raise ReplayFailure(f"prior {role} {key} path differs")
            value = strict_json(Path(desc["path"]).read_bytes(), desc["path"])
            require_schema_v1(value, f"prior {role} {key}")
            if (
                type(value) is not dict
                or (key == "closure" and set(value) != CLOSURE_KEYS)
                or (key == "audit" and set(value) != AUDIT_KEYS)
                or (key == "dependency" and set(value) != DEPENDENCY_KEYS)
                or (key == "route_subject" and set(value) != ROUTE_KEYS)
                or not (
                    EDGE_REQUIRED_KEYS <= set(value) <= EDGE_REQUIRED_KEYS | EDGE_OPTIONAL_KEYS
                    if key == "edge" else True
                )
                or verify_identity(
                value, identity_field, f"prior {role} {key}"
                ) != desc["identity"]
            ):
                raise ReplayFailure(f"prior {role} {key} identity differs")
            values[key] = value
        bundle_desc = declaration["bundle"]
        bundle_bytes = Path(fixed_paths["bundle"]).read_bytes()
        artifact_by_digest = {
            artifact["artifact_digest"]: artifact for artifact in artifacts.values()
        }
        capabilities_by_kind = {
            requirement["artifact_kind"]: requirement["required_capabilities"]
            for requirement in policy["artifact_validation_requirements"]
        }
        expected_validation_digests = [
            validation_by_pair[(artifact_digest, capability)]
            for artifact_digest in dependencies[role]["artifact_digests"]
            for capability in capabilities_by_kind[
                artifact_by_digest[artifact_digest]["kind"]
            ]
        ]
        if (
            type(bundle_desc) is not dict
            or set(bundle_desc) != {"digest", "path"}
            or bundle_desc["path"] != fixed_paths["bundle"]
            or bundle_desc["digest"] != digest(bundle_bytes)
        ):
            raise ReplayFailure(f"prior {role} bundle identity differs")
        bundle_payloads = validate_canonical_bundle_archive(
            bundle_bytes, values["bundle_manifest"], label=f"prior {role} bundle"
        )
        bundle_manifest = values["bundle_manifest"]
        outer_manifest = strict_json(Path("manifest.json").read_bytes(), "manifest.json")
        if (
            bundle_manifest["subject_digest"] != values["route_subject"]["digest"]
            or bundle_manifest["problem_id"] != PACKAGE_ID
            or bundle_manifest["problem_version"] != problem_manifest["version"]
            or bundle_manifest["problem_manifest_digest"] != problem_manifest_digest
            or bundle_manifest["problem_specification_hash"]
            != problem_manifest["formal_target"]["specification_hash"]
            or bundle_manifest["acceptance_policy_digest"] != policy["digest"]
            or bundle_manifest["toolchain_digest"]
            != reproduction_lock["toolchain_digest"]
            or bundle_manifest["required_platform"]
            != outer_manifest.get("required_platform")
            or bundle_manifest["commands"] != reproduction_lock["commands"]
            or bundle_manifest["provenance"] != {
                "approval_digest": approval["digest"],
                "network": "disabled",
                "package_reproduction_lock_digest": reproduction_lock["digest"],
                "route_role": role,
            }
            or bundle_manifest["citation"] != {
                "citation": problem_manifest["source"]["citation"]
            }
            or bundle_manifest["license"] != {
                "status": "repository license not declared",
                "use": "R(3,3)=6 calibration",
            }
        ):
            raise ReplayFailure(f"prior {role} bundle authority header differs")

        varying_paths = {
            "audit.json", "claim.json", "dependency-closure.json", "edge.json",
            "graph/index.json", "route-role.json", "route-subject.json",
            "validations.json",
        }
        outer_files = {
            item["path"]: item for item in outer_manifest["files"]
        }
        nested_files = {
            item["path"]: item for item in bundle_manifest["files"]
        }
        expected_nested_paths = {
            path for path in outer_files
            if path != "graph/dependencies/root.json"
            and not path.startswith("graph/prior-routes/")
        }
        if set(nested_files) != expected_nested_paths or set(bundle_payloads) != (
            expected_nested_paths
        ):
            raise ReplayFailure(f"prior {role} nested file inventory differs")
        validate_nested_static_mirrors(
            role=role,
            payloads=bundle_payloads,
            nested_files=nested_files,
            outer_files=outer_files,
            varying_paths=varying_paths,
        )
        nested_role = strict_json(bundle_payloads["route-role.json"], "nested route role")
        if nested_role != {"role": role, "schema_version": SCHEMA_VERSION}:
            raise ReplayFailure(f"prior {role} nested route role differs")
        nested_index = strict_json(bundle_payloads["graph/index.json"], "nested graph index")
        expected_nested_index = {
            **index,
            "dependencies": {
                child: index["dependencies"][child]
                for child in ("lower", "upper")
            },
            "prior_routes": {},
            "route_role": role,
        }
        if nested_index != expected_nested_index:
            raise ReplayFailure(f"prior {role} nested graph index differs")
        nested_validations = strict_json(
            bundle_payloads["validations.json"], f"prior {role} nested validations"
        )
        expected_nested_validations = {
            "schema_version": SCHEMA_VERSION,
            "validation_records": [
                validation_records[item]
                for item in sorted(expected_validation_digests)
            ],
        }
        if nested_validations != expected_nested_validations:
            raise ReplayFailure(f"prior {role} nested validation selection differs")
        for record_name, bundle_name in {
            "claim": "claim.json",
            "audit": "audit.json",
            "dependency": "dependency-closure.json",
            "edge": "edge.json",
            "route_subject": "route-subject.json",
        }.items():
            expected_value = claims[role] if record_name == "claim" else values[record_name]
            if bundle_payloads.get(bundle_name) != canonical(expected_value):
                raise ReplayFailure(
                    f"prior {role} bundle {bundle_name} split view differs"
                )
        route = values["route_subject"]
        closure = values["closure"]
        audit = values["audit"]
        if (
            route["claim_digest"] != claims[role]["claim_digest"]
            or route["logical_scope"] != EXPECTED_SCOPES[role]
            or route["derived_status"] != "proved"
            or route["supporting_edge_digest"] != edges[role]["edge_digest"]
            or route["dependency_closure_digest"] != dependencies[role]["digest"]
            or route["acceptance_policy_digest"] != policy["digest"]
            or route["closure_validator_digest"] != closure_entry["validator_digest"]
            or values["dependency"] != dependencies[role]
            or values["edge"] != edges[role]
            or closure.get("claim_digest") != claims[role]["claim_digest"]
            or closure.get("logical_scope") != EXPECTED_SCOPES[role]
            or closure.get("derived_status") != "proved"
            or closure.get("supporting_edge_digest") != edges[role]["edge_digest"]
            or closure.get("dependency_closure_digest") != dependencies[role]["digest"]
            or closure.get("acceptance_policy_digest") != policy["digest"]
            or closure.get("closure_validator_digest") != closure_entry["validator_digest"]
            or closure.get("coverage_validation_record_digests") != []
            or closure.get("validation_record_digests")
            != expected_validation_digests
            or closure.get("audit_record_digests") != [audit["digest"]]
            or closure.get("timestamp") != timestamp
            or audit.get("subject_digest") != dependencies[role]["digest"]
            or type(audit.get("schema_version")) is not int
            or audit.get("schema_version") != SCHEMA_VERSION
            or audit.get("acceptance_policy_digest") != policy["digest"]
            or audit.get("auditor_digest") != audit_entry["validator_digest"]
            or audit.get("toolchain_digest") != audit_entry["toolchain_digest"]
            or audit.get("environment_digest") != audit_environment
            or audit.get("result") != "audited"
            or type(audit.get("check_results")) is not list
            or not audit["check_results"]
            or any(
                type(item) is not dict or item.get("passed") is not True
                for item in audit["check_results"]
            )
            or type(audit.get("findings")) is not list
            or any(
                type(item) is not dict
                or str(item.get("severity", "")).lower()
                in {"error", "fatal", "critical"}
                for item in audit["findings"]
            )
            or audit.get("timestamp") != timestamp
        ):
            raise ReplayFailure(f"prior {role} closure route differs")
        reproductions = declaration["reproductions"]
        if type(reproductions) is not list or len(reproductions) != 2:
            raise ReplayFailure(f"prior {role} reproduction set differs")
        levels = []
        reproduction_ids = []
        for position, item in enumerate(reproductions):
            if type(item) is not dict or set(item) != {
                "execution_digest", "execution_path", "level",
                "record_digest", "record_path",
            }:
                raise ReplayFailure("prior reproduction declaration is inexact")
            expected_record_path = f"{prefix}/reproduction-{position:02d}.json"
            expected_execution_path = (
                f"{prefix}/reproduction-execution-{position:02d}.json"
            )
            if item["record_path"] != expected_record_path or (
                item["execution_path"] != expected_execution_path
            ):
                raise ReplayFailure("prior reproduction path differs")
            record = strict_json(Path(expected_record_path).read_bytes(), expected_record_path)
            execution = strict_json(
                Path(expected_execution_path).read_bytes(), expected_execution_path
            )
            if (
                type(record) is not dict or type(execution) is not dict
                or verify_identity(record, "digest", "ReproductionRecord")
                != item["record_digest"]
                or verify_identity(execution, "digest", "ReproductionExecutionRecord")
                != item["execution_digest"]
                or item["level"] != record.get("level")
                or execution.get("reproduction_record_digest") != record["digest"]
                or record.get("subject_digest") != route["digest"]
                or execution.get("route_subject_digest") != route["digest"]
                or record.get("bundle_digest") != bundle_desc["digest"]
                or execution.get("bundle_digest") != bundle_desc["digest"]
                or record.get("acceptance_policy_digest") != policy["digest"]
                or execution.get("acceptance_policy_digest") != policy["digest"]
                or record.get("result") != "passed"
                or execution.get("result") != "passed"
                or record.get("exit_code") != 0
                or execution.get("exit_code") != 0
                or execution.get("exit_status") != "succeeded"
                or record.get("timestamp") != timestamp
                or execution.get("timestamp") != timestamp
            ):
                raise ReplayFailure("prior reproduction authority differs")
            validate_prior_reproduction(
                role=role,
                record=record,
                execution=execution,
                route=route,
                bundle_digest=bundle_desc["digest"],
                bundle_manifest=bundle_manifest,
                policy=policy,
                registry=registry,
                problem_manifest_digest=problem_manifest_digest,
                approval_digest=approval["digest"],
                reproduction_lock=reproduction_lock,
                timestamp=timestamp,
                validation_digests=expected_validation_digests,
                validator_execution_digests=validator_execution_digests,
            )
            levels.append(record["level"])
            reproduction_ids.append(record["digest"])
        if levels != ["result_verification", "build_reproduction"]:
            raise ReplayFailure(f"prior {role} reproduction levels differ")
        if closure.get("reproduction_record_digests") != reproduction_ids:
            raise ReplayFailure(f"prior {role} closure reproduction binding differs")
        closures[role] = verify_identity(closure, "digest", f"prior {role} closure")
    return closures


def replay() -> dict[str, Any]:
    route_role_value = strict_object("route-role.json", {"role", "schema_version"})
    route_role = route_role_value["role"]
    if (
        type(route_role_value["schema_version"]) is not int
        or route_role_value["schema_version"] != SCHEMA_VERSION
        or route_role not in {"lower", "upper", "root"}
    ):
        raise ReplayFailure("route-role.json is inexact")

    route = strict_object("route-subject.json", ROUTE_KEYS)
    problem_manifest = strict_object("problem-manifest.json", PROBLEM_MANIFEST_KEYS)
    policy = strict_object("acceptance-policy.json", POLICY_KEYS)
    registry = strict_object("validator-registry.json", REGISTRY_KEYS)
    approval = strict_object("semantic-approval.json", APPROVAL_KEYS)
    policy_comparison = strict_object("policy-comparison.json", POLICY_COMPARISON_KEYS)
    campaign = strict_object("campaign-spec.json", CAMPAIGN_KEYS)
    activation = strict_object("campaign-activation.json", ACTIVATION_KEYS)
    audit = strict_object("audit.json", AUDIT_KEYS)
    claim = strict_object("claim.json", CLAIM_KEYS)
    edge_value = strict_json(Path("edge.json").read_bytes(), "edge.json")
    if type(edge_value) is not dict or not (
        EDGE_REQUIRED_KEYS <= set(edge_value) <= EDGE_REQUIRED_KEYS | EDGE_OPTIONAL_KEYS
    ):
        raise ReplayFailure("edge.json has an inexact schema")
    edge = edge_value
    dependency = strict_object("dependency-closure.json", DEPENDENCY_KEYS)
    validations_value = strict_object(
        "validations.json", {"schema_version", "validation_records"}
    )
    if (
        type(validations_value["schema_version"]) is not int
        or validations_value["schema_version"] != SCHEMA_VERSION
        or type(validations_value["validation_records"]) is not list
    ):
        raise ReplayFailure("validations.json is inexact")

    for label, value in (
        ("route subject", route),
        ("problem manifest", problem_manifest),
        ("acceptance policy", policy),
        ("validator registry", registry),
        ("semantic approval", approval),
        ("policy comparison", policy_comparison),
        ("campaign specification", campaign),
        ("campaign activation", activation),
        ("audit", audit),
        ("claim", claim),
        ("edge", edge),
        ("dependency closure", dependency),
    ):
        require_schema_v1(value, label)

    route_digest = verify_identity(route, "digest", "ClosureRouteSubject")
    manifest_digest = digest(canonical(problem_manifest))
    policy_digest = verify_identity(policy, "digest", "AcceptancePolicy")
    registry_digest = verify_identity(registry, "digest", "ValidatorRegistry")
    approval_digest = verify_identity(approval, "digest", "SemanticLockApproval")
    verify_identity(policy_comparison, "digest", "PolicyComparisonRecord")
    verify_identity(campaign, "digest", "CampaignSpec")
    verify_identity(activation, "digest", "CampaignActivationRecord")
    verify_identity(audit, "digest", "AuditRecord")
    claim_digest = verify_identity(claim, "claim_digest", "Claim")
    edge_digest = verify_identity(edge, "edge_digest", "EvidenceEdge")
    dependency_digest = verify_identity(dependency, "digest", "DependencyClosure")

    claims, edges, dependencies, artifacts, graph_index = validate_graph_index(route_role)
    if (
        claim != claims[route_role]
        or edge != edges[route_role]
        or dependency != dependencies[route_role]
    ):
        raise ReplayFailure("top-level route records differ from graph index")

    if policy["validator_registry_digest"] != registry_digest:
        raise ReplayFailure("policy does not bind supplied registry")
    observed_fingerprint = semantic_fingerprint(problem_manifest)
    if observed_fingerprint != problem_manifest["formal_target"].get("specification_hash"):
        raise ReplayFailure("problem semantic fingerprint was not exactly reproduced")
    if (
        approval["type"] != "proofgraph.semantic_lock.approval.v1"
        or approval["decision"] != "approve_for_search"
        or approval["problem_id"] != PACKAGE_ID
        or approval["problem_version"] != problem_manifest["version"]
        or approval["semantic_fingerprint"] != observed_fingerprint
        or approval["acceptance_policy_digest"] != policy_digest
        or approval["validator_registry_digest"] != registry_digest
        or require_nonempty_trimmed_string(
            approval["approved_by"], "approval.approved_by"
        )
        != approval["approved_by"]
        or require_timestamp(approval["approved_at"], "approval.approved_at")
        != approval["approved_at"]
    ):
        raise ReplayFailure("semantic approval does not bind exact R33 package")
    if (
        problem_manifest["schema_version"] != 1
        or problem_manifest["id"] != PACKAGE_ID
        or problem_manifest["version"] != "1.0.0"
        or problem_manifest["acceptance_policy_digest"] != policy_digest
        or problem_manifest["models"] != {
            "executable": "executable_model.py",
            "lean": "reproduction/Verification.lean",
        }
        or problem_manifest["formal_target"] != {
            "module": "ProofGraphRamseyR33Calibration",
            "specification_hash": observed_fingerprint,
            "theorem": ROLE_THEOREMS["root_statement"][0],
        }
        or problem_manifest["source"] != {
            "citation": "Classical diagonal Ramsey calibration R(3,3)=6",
            "open_status_checked_at": "2026-08-12",
            "statement_snapshot": "statement.md",
        }
        or problem_manifest["parameters"] != EXPECTED_PARAMETERS
        or problem_manifest["symmetries"] != ["vertex relabeling"]
    ):
        raise ReplayFailure("problem manifest is not exact R33 calibration")

    expected_requirements = {
        STATEMENT_KIND: [SEMANTIC_CAPABILITY, LEAN_CAPABILITY],
        ASSIGNMENT_KIND: [DIRECT_CAPABILITY, CNF_CAPABILITY, INDEPENDENT_CAPABILITY],
        REFUTATION_KIND: [DIRECT_CAPABILITY, CNF_CAPABILITY, INDEPENDENT_CAPABILITY],
        ASSEMBLY_KIND: [SEMANTIC_CAPABILITY, LEAN_CAPABILITY],
        COVERAGE_KIND: [COVERAGE_PRIMARY_CAPABILITY, COVERAGE_INDEPENDENT_CAPABILITY],
    }
    requirements = policy["artifact_validation_requirements"]
    if type(requirements) is not list or any(
        type(item) is not dict or set(item) != {"artifact_kind", "required_capabilities"}
        for item in requirements
    ):
        raise ReplayFailure("policy artifact requirements are malformed")
    observed_requirements = {
        item["artifact_kind"]: item["required_capabilities"] for item in requirements
    }
    if (
        len(observed_requirements) != len(requirements)
        or observed_requirements != expected_requirements
        or policy["version"] != "ramsey-r33-calibration-policy-v1"
        or policy["required_validation_capabilities"] != []
        or policy["minimum_trust_classification"] != "external_checked"
        or policy["allowed_axioms"] != []
        or policy["native_decide"] != "forbidden"
        or policy["lean_version"] != "4.32.2"
        or policy["mathlib_revision"] != "not-used"
        or policy["result_verification_required"] is not True
        or policy["build_reproduction_required"] is not True
        or policy["independent_second_check_required"] is not True
    ):
        raise ReplayFailure("acceptance policy is not exact R33 trust policy")
    entry_capabilities = {
        item.get("capability") for item in registry["validator_entries"]
    }
    if entry_capabilities != REQUIRED_CAPABILITIES:
        raise ReplayFailure("validator registry capability closure differs")

    validate_package_duplicates(
        problem_manifest=problem_manifest, policy=policy, registry=registry,
        approval=approval, policy_comparison=policy_comparison,
    )
    validator_lock, reproduction_lock, locked_commands = validate_package_locks(registry)

    timestamp = exact_execution_timestamp(approval["approved_at"])
    expected_scopes = {"root": "root", "lower": "lower", "upper": "upper"}
    statement_roles = {
        "root": "root_statement", "lower": "lower_statement", "upper": "upper_statement"
    }
    for role in ("root", "lower", "upper"):
        require_exact_scope(claims[role]["logical_scope"], expected_scopes[role],
                            f"{role} claim scope")
        if (
            claims[role]["problem_version"] != problem_manifest["version"]
            or claims[role]["kind"] != (
                "RootConjecture" if role == "root" else "BoundaryLemma"
            )
            or claims[role]["statement_artifact_digest"]
            != artifacts[statement_roles[role]]["artifact_digest"]
            or edges[role]["parent_claim_digest"] != claims[role]["claim_digest"]
        ):
            raise ReplayFailure(f"{role} claim/edge binding differs")
    if (
        edges["lower"]["kind"] != "verified_by"
        or edges["lower"]["child_claim_digests"] != []
        or edges["lower"]["evidence_artifact_digests"]
        != [artifacts["assignment"]["artifact_digest"]]
        or set(edges["lower"]) != EDGE_REQUIRED_KEYS
        or edges["upper"]["kind"] != "verified_by"
        or edges["upper"]["child_claim_digests"] != []
        or edges["upper"]["evidence_artifact_digests"]
        != [artifacts["refutation"]["artifact_digest"]]
        or set(edges["upper"]) != EDGE_REQUIRED_KEYS
        or edges["root"]["kind"] != "decomposes_into"
        or edges["root"]["child_claim_digests"]
        != [claims["lower"]["claim_digest"], claims["upper"]["claim_digest"]]
        or edges["root"]["evidence_artifact_digests"] != []
        or edges["root"].get("assembly_artifact_digest")
        != artifacts["assembly"]["artifact_digest"]
        or edges["root"].get("coverage_obligation_digest")
        != artifacts["coverage"]["artifact_digest"]
        or set(edges["root"]) != EDGE_REQUIRED_KEYS | EDGE_OPTIONAL_KEYS
    ):
        raise ReplayFailure("claim graph is not the exact two-child AND")

    role_scope = {
        "root_statement": "root", "lower_statement": "lower",
        "upper_statement": "upper", "assembly": "root", "assignment": "lower",
        "refutation": "upper", "coverage": "root",
    }
    expected_kinds = {
        "root_statement": STATEMENT_KIND, "lower_statement": STATEMENT_KIND,
        "upper_statement": STATEMENT_KIND, "assembly": ASSEMBLY_KIND,
        "assignment": ASSIGNMENT_KIND, "refutation": REFUTATION_KIND,
        "coverage": COVERAGE_KIND,
    }
    for role, artifact in artifacts.items():
        require_exact_scope(artifact["logical_scope"], role_scope[role],
                            f"{role} Artifact scope")
        if (
            artifact["kind"] != expected_kinds[role]
            or artifact["problem_version"] != problem_manifest["version"]
            or artifact["domain_pack_and_version"] != DOMAIN_PACK_AND_VERSION
            or artifact["declared_trust_requirements"]
            != {"policy_digest": policy_digest}
            or type(artifact["provenance"]) is not dict
            or artifact["provenance"].get("semantic_fingerprint")
            != observed_fingerprint
        ):
            raise ReplayFailure(f"{role} Artifact authority differs")
    for role in ("root_statement", "lower_statement", "upper_statement", "assembly"):
        artifact = artifacts[role]
        package_path = {
            "root_statement": "statement.md",
            "lower_statement": "claims/k5_lower.md",
            "upper_statement": "claims/k6_upper.md",
            "assembly": "claims/assembly.md",
        }[role]
        if (
            Path(f"referee/package/{package_path}").read_bytes()
            != Path(f"graph/payloads/{role}.bin").read_bytes()
            or artifact["producer_attempt"] != "semantic-lock"
            or artifact["media_type"] != "text/markdown"
            or artifact["parent_artifact_digests"] != []
            or artifact["provenance"].get("approval_digest") != approval_digest
            or artifact["provenance"].get("model_exit_code") != 0
            or artifact["provenance"].get("semantic_role") != role
        ):
            raise ReplayFailure(f"{role} formal Artifact differs")
    evidence_profiles = {
        "assignment": (
            ASSIGNMENT_KIND, ASSIGNMENT_PAYLOAD_DIGEST,
            "ramsey-r33-calibration-lower-discovery",
        ),
        "refutation": (
            REFUTATION_KIND, REFUTATION_PAYLOAD_DIGEST,
            "ramsey-r33-calibration-upper-discovery",
        ),
    }
    for role, (kind, payload_digest, producer_attempt) in evidence_profiles.items():
        artifact = artifacts[role]
        payload = Path(f"graph/payloads/{role}.bin").read_bytes()
        if (
            artifact["payload_digest"] != payload_digest
            or artifact["producer_attempt"] != producer_attempt
            or artifact["media_type"] != "application/json"
            or artifact["parent_artifact_digests"] != []
            or artifact["provenance"].get("producer_attempt") != producer_attempt
            or artifact["provenance"].get("quarantined_payload_digest")
            != payload_digest
        ):
            raise ReplayFailure(f"{role} evidence Artifact differs")
        validate_exact_evidence(payload, kind)
    if (
        artifacts["assembly"]["parent_artifact_digests"] != []
        or artifacts["coverage"]["producer_attempt"] != "coverage-construction"
        or artifacts["coverage"]["parent_artifact_digests"] != [
            artifacts["lower_statement"]["artifact_digest"],
            artifacts["upper_statement"]["artifact_digest"],
        ]
        or artifacts["coverage"]["media_type"] != "application/json"
    ):
        raise ReplayFailure("assembly/coverage artifact dependencies differ")
    validate_coverage(artifacts, edges)

    expected_leaf_dependencies = {
        "lower": sorted([
            artifacts["lower_statement"]["artifact_digest"],
            artifacts["assignment"]["artifact_digest"],
        ]),
        "upper": sorted([
            artifacts["upper_statement"]["artifact_digest"],
            artifacts["refutation"]["artifact_digest"],
        ]),
    }
    for role in ("lower", "upper"):
        expected = {
            "root_claim_digest": claims[role]["claim_digest"],
            "claim_digests": [claims[role]["claim_digest"]],
            "edge_digests": [edges[role]["edge_digest"]],
            "artifact_digests": expected_leaf_dependencies[role],
            "child_closure_digests": [],
        }
        if any(dependencies[role][key] != value for key, value in expected.items()):
            raise ReplayFailure(f"{role} dependency closure differs")
    trace_value = strict_json(
        Path("validator-trace.json").read_bytes(), "validator-trace.json"
    )
    trace_validation_refs = [
        item for item in trace_value["records"]
        if item.get("kind") == "ValidationRecord"
    ]
    validation_values: dict[str, dict[str, Any]] = {}
    for ref in trace_validation_refs:
        value = strict_json(Path(ref["path"]).read_bytes(), ref["path"])
        validation_digest = value.get("digest")
        if type(validation_digest) is not str or validation_digest in validation_values:
            raise ReplayFailure("validator trace repeats a ValidationRecord")
        validation_values[validation_digest] = value
    registry_by_capability = {
        entry["capability"]: entry for entry in registry["validator_entries"]
    }
    validation_by_pair: dict[tuple[str, str], str] = {}
    for chain in trace_value["validation_chains"]:
        if type(chain) is not dict:
            raise ReplayFailure("validator trace chain is not an object")
        validation_digest = chain.get("validation_record_digest")
        capability = chain.get("capability")
        value = validation_values.get(validation_digest)
        entry = registry_by_capability.get(capability)
        if (
            value is None
            or entry is None
            or value.get("artifact_digest") != chain.get("artifact_digest")
            or value.get("validator_digest") != entry.get("validator_digest")
        ):
            raise ReplayFailure("validator trace chain capability binding differs")
        pair = (chain["artifact_digest"], capability)
        if pair in validation_by_pair:
            raise ReplayFailure("validator trace repeats an artifact/capability pair")
        validation_by_pair[pair] = validation_digest
    prior_closures = validate_prior_routes(
        index=graph_index, claims=claims, edges=edges, dependencies=dependencies,
        problem_manifest=problem_manifest, policy=policy, registry=registry,
        approval=approval, validator_lock=validator_lock,
        reproduction_lock=reproduction_lock, artifacts=artifacts, timestamp=timestamp,
        validation_by_pair=validation_by_pair,
        validation_records=validation_values,
        validator_execution_digests=sorted(
            item["record_id"] for item in trace_value["records"]
            if item.get("kind") == "ValidatorExecutionRecord"
        ),
    )
    if route_role == "root":
        root_expected = {
            "root_claim_digest": claims["root"]["claim_digest"],
            "claim_digests": sorted([
                claims["lower"]["claim_digest"], claims["root"]["claim_digest"],
                claims["upper"]["claim_digest"],
            ]),
            "edge_digests": [edges["root"]["edge_digest"]],
            "artifact_digests": sorted([
                artifacts["root_statement"]["artifact_digest"],
                artifacts["lower_statement"]["artifact_digest"],
                artifacts["upper_statement"]["artifact_digest"],
                artifacts["assembly"]["artifact_digest"],
                artifacts["coverage"]["artifact_digest"],
            ]),
            "child_closure_digests": sorted(prior_closures.values()),
        }
        if any(dependencies["root"][key] != value for key, value in root_expected.items()):
            raise ReplayFailure("root dependency closure differs")

    closure_entries = [
        item for item in registry["validator_entries"]
        if item["capability"] == CLOSURE_CAPABILITY
    ]
    audit_entries = [
        item for item in registry["validator_entries"]
        if item["capability"] == AUDIT_CAPABILITY
    ]
    expected_audit_environment_digest = expected_audit_environment(validator_lock)
    if (
        len(closure_entries) != 1
        or route["closure_validator_digest"]
        != closure_entries[0]["validator_digest"]
        or len(audit_entries) != 1
        or audit["subject_digest"] != dependency_digest
        or audit["acceptance_policy_digest"] != policy_digest
        or audit["auditor_digest"] != audit_entries[0]["validator_digest"]
        or audit["toolchain_digest"] != audit_entries[0]["toolchain_digest"]
        or audit["environment_digest"] != expected_audit_environment_digest
        or audit["timestamp"] != timestamp
        or audit["result"] != "audited"
        or type(audit["check_results"]) is not list
        or not audit["check_results"]
        or any(type(item) is not dict or item.get("passed") is not True
               for item in audit["check_results"])
        or type(audit["findings"]) is not list
        or any(
            type(item) is not dict
            or str(item.get("severity", "")).lower() in {"error", "fatal", "critical"}
            for item in audit["findings"]
        )
    ):
        raise ReplayFailure("route audit is not exact affirmative evidence")
    for field, expected in {
        "problem_manifest_digest": manifest_digest,
        "claim_digest": claim_digest,
        "logical_scope": claim["logical_scope"],
        "derived_status": "proved",
        "supporting_edge_digest": edge_digest,
        "dependency_closure_digest": dependency_digest,
        "acceptance_policy_digest": policy_digest,
    }.items():
        if route[field] != expected:
            raise ReplayFailure(f"route subject {field} differs")

    route_validations = validations_value["validation_records"]
    dependency_artifacts = set(dependency["artifact_digests"])
    route_artifacts = tuple(
        artifact for artifact in artifacts.values()
        if artifact["artifact_digest"] in dependency_artifacts
    )
    validation_digests = validate_records(
        artifacts=route_artifacts, validations=route_validations,
        policy=policy, registry=registry,
    )
    if [item["digest"] for item in route_validations] != validation_digests:
        raise ReplayFailure("route validations are not sorted by identity")
    if (
        any(item["artifact_digest"] not in dependency_artifacts for item in route_validations)
        or any(item["timestamp"] != timestamp for item in route_validations)
    ):
        raise ReplayFailure("route validation selection/timestamp differs")
    execution_digests = validate_execution_trace(
        route=route, problem_manifest=problem_manifest, artifacts=artifacts,
        claims=claims, validations=route_validations, policy=policy,
        registry=registry, approval=approval, policy_comparison=policy_comparison,
        campaign_top=campaign, activation_top=activation,
        locked_commands=locked_commands,
    )
    trace_index = strict_json(
        Path("validator-trace.json").read_bytes(), "validator-trace.json"
    )
    package_index = strict_json(
        Path("referee/package-files.json").read_bytes(), "referee/package-files.json"
    )
    validate_bundle_manifest(
        route=route, route_role=route_role, graph_index=graph_index,
        package_index=package_index, problem_manifest=problem_manifest,
        policy=policy, approval=approval, reproduction_lock=reproduction_lock,
        validator_lock=validator_lock, trace_index=trace_index,
    )
    return {
        "accepted": True,
        "route_role": route_role,
        "route_subject_digest": route_digest,
        "schema_version": SCHEMA_VERSION,
        "semantic_approval_digest": approval_digest,
        "validation_record_digests": validation_digests,
        "validator_execution_digests": execution_digests,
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
