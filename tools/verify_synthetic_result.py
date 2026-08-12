#!/usr/bin/env python3
"""Deterministically replay one synthetic pre-closure result capsule.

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
LEAN_BINDER_COMMAND = {
    "argv": [
        "python3",
        "lean_artifact_validator.py",
        "artifact.json",
        "payload.bin",
        "Spec.lean",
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


def require_sorted_digests(value: Any, label: str) -> list[str]:
    if not isinstance(value, list) or any(
        not isinstance(item, str) or SHA256_RE.fullmatch(item) is None
        for item in value
    ):
        raise ReplayFailure(f"{label} must be an array of digests")
    if value != sorted(set(value)):
        raise ReplayFailure(f"{label} must be sorted and duplicate-free")
    return value


def load_candidate_checker(status: str):
    if status == "proved":
        filename = "verify_certificate.py"
    elif status == "disproved":
        filename = "check_witness.py"
    else:
        raise ReplayFailure("route has an unsupported derived status")
    if not Path(filename).is_file():
        raise ReplayFailure(f"capsule omits exact candidate checker {filename}")
    spec = importlib.util.spec_from_file_location("synthetic_candidate_checker", filename)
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
    if capability == "synthetic.semantic_triangle.external":
        if set(output) != SEMANTIC_OUTPUT_KEYS:
            raise ReplayFailure("semantic validator output has an inexact schema")
        expected = {
            **common,
            "executable_model_digest": bindings["executable_model"]["blob_digest"],
            "sanity_suite_digest": bindings["sanity_suite"]["blob_digest"],
            "statement_snapshot_digest": bindings["statement_snapshot"][
                "blob_digest"
            ],
            "predicate": (
                "certificate_semantics"
                if route["derived_status"] == "proved"
                else "is_counterexample"
            ),
            "target_holds": route["derived_status"] == "proved",
        }
        if type(output.get("target_holds")) is not bool:
            raise ReplayFailure("semantic target result is not an exact boolean")
    elif capability == "synthetic.candidate.external":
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
            "verify_certificate.py"
            if route["derived_status"] == "proved"
            else "check_witness.py"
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
    candidate_value: int | None = None
    role = "statement" if artifact["kind"] == "core/FormalStatement@1" else "candidate"
    if role == "candidate":
        candidate_bytes = blobs[artifact["payload_digest"]]
        candidate = strict_json(candidate_bytes.rstrip(b"\n"), "candidate payload")
        if (
            not isinstance(candidate, dict)
            or set(candidate) != {"schema_version", "value"}
            or candidate_bytes != canonical(candidate) + b"\n"
            or type(candidate.get("value")) is not int
        ):
            raise ReplayFailure("Lean candidate payload has an inexact schema")
        candidate_value = candidate["value"]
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
    if candidate_value is not None:
        marker = (
            f"def discoveredCertificate : Certificate := ⟨{candidate_value}⟩"
            if str(theorem_name).endswith(".target")
            else f"def discoveredCounterexample : Nat := {candidate_value}"
            if str(theorem_name).endswith(".not_target")
            else None
        )
        if marker is None or spec_text.splitlines().count(marker) != 1:
            raise ReplayFailure("staged Spec does not encode the exact candidate")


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
) -> list[str]:
    index = strict_object(
        "validator-trace.json",
        {"blobs", "records", "schema_version", "validation_chains"},
    )
    if index["schema_version"] != SCHEMA_VERSION or type(
        index["schema_version"]
    ) is not int:
        raise ReplayFailure("validator trace schema version is unsupported")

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

    reachable_records: set[str] = set()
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
            if chain["capability"] == "synthetic.claim.lean_kernel":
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
                if command["stage"] == "lean_build":
                    if (
                        set(bindings) != {"locked_spec"}
                        or command["passive_input_roles"] != []
                        or command["result_channel"] != "output"
                        or blobs[execution["stdout_digest"]] != b""
                        or blobs[execution["stderr_digest"]] != b""
                        or not blobs[execution["result_blob_digest"]]
                    ):
                        raise ReplayFailure(
                            "Lean compilation stage is not silent exact-Spec output"
                        )
                elif command["stage"] == "lean_audit":
                    expected_wrapper = (
                        f"import Spec\n\n#check {theorem_name}\n"
                        f"#print axioms {theorem_name}\n"
                    ).encode("utf-8")
                    expected_audit_output = (
                        f"{theorem_name} : {theorem_type}\n"
                        f"'{theorem_name}' does not depend on any axioms\n"
                    ).encode("utf-8")
                    if (
                        set(bindings) != {"audit_wrapper", "compiled_spec"}
                        or command["passive_input_roles"] != ["compiled_spec"]
                        or blobs[bindings["audit_wrapper"]["blob_digest"]]
                        != expected_wrapper
                        or blobs[execution["stdout_digest"]] != expected_audit_output
                        or blobs[execution["stderr_digest"]] != b""
                        or command["result_channel"] != "stdout"
                    ):
                        raise ReplayFailure(
                            "trusted Lean audit wrapper or its output differs"
                        )
                elif command["stage"] != "artifact_binding":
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
            ):
                raise ReplayFailure("validator activated campaign bindings differ")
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
    if policy["validator_registry_digest"] != registry_digest:
        raise ReplayFailure("policy does not bind the supplied registry")
    if (
        route["problem_manifest_digest"] != problem_manifest_digest
        or problem_manifest["version"] != claim["problem_version"]
        or problem_manifest["acceptance_policy_digest"] != policy_digest
    ):
        raise ReplayFailure("route does not bind the exact problem manifest")

    statement_bytes = Path("statement.md").read_bytes()
    candidate_bytes = Path("candidate.json").read_bytes()
    if digest(statement_bytes) != statement["payload_digest"]:
        raise ReplayFailure("statement payload differs from its Artifact")
    if digest(candidate_bytes) != candidate_artifact["payload_digest"]:
        raise ReplayFailure("candidate payload differs from its Artifact")
    candidate = strict_json(candidate_bytes.rstrip(b"\n"), "candidate.json")
    if candidate_bytes != canonical(candidate) + b"\n":
        raise ReplayFailure("candidate transport is not canonical plus one newline")
    checker = load_candidate_checker(route["derived_status"])
    accepted, _reason = checker(candidate)
    if accepted is not True:
        raise ReplayFailure("independent candidate checker rejected the payload")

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
        raise ReplayFailure("synthetic edge does not name the exact leaf evidence")
    if set(edge) != EDGE_REQUIRED_KEYS:
        raise ReplayFailure("synthetic leaf edge contains unexpected optional bindings")
    if claim["statement_artifact_digest"] != statement_digest:
        raise ReplayFailure("claim does not name the exact statement Artifact")
    for artifact in (statement, candidate_artifact):
        if (
            artifact["problem_version"] != claim["problem_version"]
            or artifact["logical_scope"] != route["logical_scope"]
        ):
            raise ReplayFailure("Artifact problem version or scope differs from route")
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
    execution_digests = validate_execution_trace(
        route=route,
        problem_manifest=problem_manifest,
        artifacts=(statement, candidate_artifact),
        validations=validations_value["validation_records"],
        policy=policy,
        registry=registry,
    )
    return {
        "schema_version": SCHEMA_VERSION,
        "accepted": True,
        "route_subject_digest": route_digest,
        "candidate_artifact_digest": candidate_digest,
        "validator_execution_digests": execution_digests,
        "validation_record_digests": validation_digests,
    }


def main() -> int:
    try:
        result = replay()
    except (OSError, ReplayFailure) as exc:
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
