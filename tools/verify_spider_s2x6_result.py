#!/usr/bin/env python3
"""Standalone replay verifier for an exact-S(2^6) discovery capsule.

The verifier is stdlib-only and candidate-parametric.  It never assumes the
deterministic DFS witness: it validates the submitted canonical certificate,
re-renders its exact Lean theorem, and checks the package, lifecycle, route,
validator-lock, receipt-index, and referee-mirror bindings around those bytes.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
import re
import sys
from typing import Any


sys.dont_write_bytecode = True

PACKAGE_ID = "proofgraph.spiders.discovery.calibration.s2x6"
DOMAIN = "proofgraph.spiders.discovery@1"
CANDIDATE_KIND = "proofgraph.spiders.discovery/GracefulLabelingCertificate@1"
STATEMENT_KIND = "core/FormalStatement@1"
SEMANTIC = "proofgraph.spiders.discovery.s2x6.semantic.external"
PRIMARY = "proofgraph.spiders.discovery.s2x6.certificate.primary"
INDEPENDENT = "proofgraph.spiders.discovery.s2x6.certificate.independent"
LEAN = "proofgraph.spiders.discovery.s2x6.certificate.lean_kernel"
CLOSURE = "core.closure.validate"
AUDIT = "core.audit.dependency"
INSTANCE_DIGEST = "sha256:f360cf9e02804810febdc2c091a3c472fa0163b0198ba938fc8f1e500fd05423"
GRAPH_DIGEST = "sha256:eba64b28130eddbb3c0eb6e463f9e6d114254bca685207932867312d3171b23c"
EXECUTOR_AUTHORITY = "sha256:c961f036e03addb01e56456de0943f149bd0527f7347f2b6b252aa8547ac9532"
THEOREM_NAME = "ProofGraphSpiderS2X6DiscoveryCalibration.target"
THEOREM_TYPE = "ProofGraphSpiderS2X6DiscoveryCalibration.Target"
SHA256_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")

REQUIRED_TOP = {
    "Verification.lean",
    "acceptance-policy.json",
    "artifact-candidate.json",
    "artifact-statement.json",
    "audit.json",
    "candidate.json",
    "campaign-activation-v2.json",
    "campaign-plan.json",
    "campaign-preflight.json",
    "claim.json",
    "dependency-closure.json",
    "edge.json",
    "lean-toolchain",
    "package-lock-root.json",
    "policy-comparison.json",
    "problem-manifest.json",
    "problem-profile.json",
    "reproduction_commands.lock.json",
    "route-subject.json",
    "semantic-approval.json",
    "semantic-review-approval.json",
    "semantic-review-request.json",
    "statement.md",
    "validations.json",
    "validator-registry.json",
    "validator-trace.json",
    "validator_implementations.lock.json",
}


class ReplayFailure(ValueError):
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
        raise ReplayFailure("value is not canonical JSON") from exc


def digest(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def require_digest(value: object, label: str) -> str:
    if type(value) is not str or SHA256_RE.fullmatch(value) is None:
        raise ReplayFailure(f"{label} is not a canonical SHA-256 digest")
    return value


def safe_path(value: object, label: str) -> str:
    if type(value) is not str or not value or "\\" in value or "\x00" in value:
        raise ReplayFailure(f"{label} is not a safe relative path")
    path = PurePosixPath(value)
    if path.is_absolute() or path.as_posix() != value or any(
        part in {"", ".", ".."} for part in path.parts
    ):
        raise ReplayFailure(f"{label} is not a canonical relative path")
    return value


def strict_json_bytes(payload: bytes, label: str) -> Any:
    def pairs(rows: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in rows:
            if type(key) is not str or key in result:
                raise ReplayFailure(f"{label} repeats an object key")
            result[key] = value
        return result

    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_constant=lambda token: (_ for _ in ()).throw(
                ReplayFailure(f"{label} contains {token}")
            ),
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise ReplayFailure(f"{label} is not strict JSON") from exc
    if canonical(value) != payload:
        raise ReplayFailure(f"{label} is not exact canonical JSON")
    return value


def read(path: str) -> bytes:
    safe_path(path, "capsule path")
    selected = Path(path)
    if selected.is_symlink() or not selected.is_file():
        raise ReplayFailure(f"capsule file is missing or unsafe: {path}")
    return selected.read_bytes()


def obj(path: str) -> dict[str, Any]:
    value = strict_json_bytes(read(path), path)
    if type(value) is not dict:
        raise ReplayFailure(f"{path} must contain one object")
    return value


def identity(value: dict[str, Any], field: str, label: str) -> str:
    declared = require_digest(value.get(field), f"{label}.{field}")
    material = dict(value)
    del material[field]
    if digest(canonical(material)) != declared:
        raise ReplayFailure(f"{label} identity differs from its content")
    return declared


def duplicate(left: str, right: str, label: str) -> None:
    if read(left) != read(right):
        raise ReplayFailure(f"{label} duplicate bytes differ")


def utc(value: object, label: str) -> datetime:
    if type(value) is not str or not value.endswith("Z"):
        raise ReplayFailure(f"{label} is not a canonical UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise ReplayFailure(f"{label} is not a valid timestamp") from exc
    if parsed.tzinfo != timezone.utc:
        raise ReplayFailure(f"{label} is not UTC")
    return parsed


def file_set(paths: list[str], mirrors: dict[str, bytes], label: str) -> str:
    if not paths or len(paths) != len(set(paths)):
        raise ReplayFailure(f"{label} file set is empty or repeated")
    transcript = bytearray(b"ProofGraph exact file set\x00v1\x00")
    for path in sorted(paths):
        try:
            payload = mirrors[path]
        except KeyError as exc:
            raise ReplayFailure(f"{label} omits locked bytes: {path}") from exc
        encoded = path.encode("utf-8")
        transcript.extend(len(encoded).to_bytes(8, "big"))
        transcript.extend(encoded)
        transcript.extend(len(payload).to_bytes(8, "big"))
        transcript.extend(payload)
    return digest(bytes(transcript))


def descriptor(kind: str, fields: dict[str, Any]) -> str:
    return digest(canonical({"descriptor_type": kind, "descriptor_version": 1, **fields}))


def exact_scope(value: object, label: str) -> dict[str, Any]:
    expected_payload = {
        "arm_lengths": [2, 2, 2, 2, 2, 2],
        "schema_version": 1,
        "vertex_encoding": "hub-zero-arms-contiguous-outward-v1",
    }
    expected = {
        "schema_version": 1,
        "domain_pack_and_version": DOMAIN,
        "normalized_scope_digest": INSTANCE_DIGEST,
        "scope_payload": expected_payload,
    }
    if value != expected:
        raise ReplayFailure(f"{label} differs from the exact S(2^6) singleton scope")
    return expected


def certificate(payload: bytes) -> tuple[int, ...]:
    value = strict_json_bytes(payload, "candidate.json")
    if type(value) is not dict or set(value) != {
        "graph_payload_digest", "instance_payload_digest", "schema_version", "vertex_labels"
    }:
        raise ReplayFailure("candidate schema is inexact")
    labels = value["vertex_labels"]
    if (
        type(value["schema_version"]) is not int
        or value["schema_version"] != 1
        or value["instance_payload_digest"] != INSTANCE_DIGEST
        or value["graph_payload_digest"] != GRAPH_DIGEST
        or type(labels) is not list
        or len(labels) != 13
        or any(type(item) is not int for item in labels)
        or sorted(labels) != list(range(13))
    ):
        raise ReplayFailure("candidate is not an exact-scope label bijection")
    edges = tuple(
        pair
        for start in (1, 3, 5, 7, 9, 11)
        for pair in ((0, start), (start, start + 1))
    )
    if sorted(abs(labels[left] - labels[right]) for left, right in edges) != list(range(1, 13)):
        raise ReplayFailure("candidate edge differences are not exactly 1..12")
    return tuple(labels)


def semantic_fingerprint(manifest: dict[str, Any]) -> str:
    formal = manifest.get("formal_target")
    models = manifest.get("models")
    if type(formal) is not dict or type(models) is not dict:
        raise ReplayFailure("problem formal target/models are malformed")
    components = (
        ("parameters.canonical.json", canonical(manifest["parameters"])),
        ("formal_target.canonical.json", canonical({"module": formal.get("module"), "theorem": formal.get("theorem")})),
        ("models.paths.canonical.json", canonical(models)),
        ("symmetries.canonical.json", canonical(manifest["symmetries"])),
        ("source.statement_snapshot.raw", read("referee/package/statement.md")),
        ("models.executable.raw", read("referee/package/executable_model.py")),
        ("models.lean_spec.raw", read("referee/package/reproduction/Verification.lean")),
        ("counterexample.schema.raw", read("referee/package/counterexample.schema.json")),
        ("sanity.examples.raw", read("referee/package/sanity/examples.json")),
    )
    transcript = bytearray(b"ProofGraph semantic fingerprint\x00v1\x00")
    for name, payload in components:
        encoded = name.encode("utf-8")
        transcript.extend(len(encoded).to_bytes(8, "big"))
        transcript.extend(encoded)
        transcript.extend(len(payload).to_bytes(8, "big"))
        transcript.extend(payload)
    return digest(bytes(transcript))


def validate_locks(registry: dict[str, Any]) -> tuple[dict[str, Any], dict[str, bytes]]:
    lock = obj("validator_implementations.lock.json")
    identity(lock, "digest", "validator implementation lock")
    if (
        lock.get("schema_version") != 1
        or type(lock.get("schema_version")) is not int
        or lock.get("interface_version") != "proofgraph.package-lock/2"
        or lock.get("type") != "proofgraph.validator-implementations.lock/1"
        or lock.get("package_id") != PACKAGE_ID
    ):
        raise ReplayFailure("validator implementation lock header differs")
    components = lock.get("components")
    if type(components) is not list or not components:
        raise ReplayFailure("validator component inventory is empty")
    mirrors: dict[str, bytes] = {}
    ordering: list[tuple[str, str]] = []
    for index, component in enumerate(components):
        if type(component) is not dict or set(component) != {"byte_length", "digest", "path", "role"}:
            raise ReplayFailure(f"validator component {index} schema is inexact")
        path = safe_path(component["path"], f"component {index} path")
        payload = read("referee/repository/" + path)
        if (
            type(component["byte_length"]) is not int
            or component["byte_length"] != len(payload)
            or digest(payload) != require_digest(component["digest"], "component digest")
            or type(component["role"]) is not str
            or not component["role"]
            or path in mirrors
        ):
            raise ReplayFailure(f"validator component {index} bytes or identity differ")
        mirrors[path] = payload
        ordering.append((component["role"], path))
    if ordering != sorted(ordering):
        raise ReplayFailure("validator components are not canonically ordered")

    entries = lock.get("validator_entries")
    live = registry.get("validator_entries")
    if type(entries) is not list or type(live) is not list or len(entries) != len(live):
        raise ReplayFailure("validator lock/registry cardinality differs")
    workflows = lock.get("workflow_specs")
    commands = lock.get("command_specs")
    if type(workflows) is not list or type(commands) is not list:
        raise ReplayFailure("validator workflow records are malformed")
    workflow_by_digest = {identity(item, "digest", "workflow") : item for item in workflows if type(item) is dict}
    command_by_digest = {identity(item, "digest", "command") : item for item in commands if type(item) is dict}
    if len(workflow_by_digest) != len(workflows) or len(command_by_digest) != len(commands):
        raise ReplayFailure("validator workflow/command identities repeat")
    component_digests = {digest(payload) for payload in mirrors.values()}
    for command in command_by_digest.values():
        fixed = command.get("fixed_input_digests")
        if (
            type(fixed) is not dict
            or command.get("stage_implementation_digest") not in component_digests
            or any(item not in component_digests for item in fixed.values())
        ):
            raise ReplayFailure("validator command implementation leaves its component closure")
    referenced_commands: set[str] = set()
    referenced_workflows: set[str] = set()
    for locked, observed in zip(entries, live, strict=True):
        if type(locked) is not dict or type(observed) is not dict:
            raise ReplayFailure("validator entry is malformed")
        base = {
            key: locked.get(key)
            for key in (
                "capability", "implementation_digest", "supported_trust_classification",
                "toolchain_digest", "validator_digest",
            )
        }
        if base != observed:
            raise ReplayFailure("validator lock entry differs from registry")
        paths = locked.get("implementation_paths")
        toolchain_paths = locked.get("toolchain_paths")
        if type(paths) is not list or type(toolchain_paths) is not list:
            raise ReplayFailure("validator closure paths are malformed")
        closure = file_set(paths, mirrors, f"validator {base['capability']}")
        toolchain = file_set(toolchain_paths, mirrors, f"toolchain {base['capability']}")
        if closure != locked.get("implementation_closure_digest") or toolchain != base["toolchain_digest"]:
            raise ReplayFailure("validator implementation/toolchain closure drifted")
        workflow = workflow_by_digest.get(base["implementation_digest"])
        if workflow is None:
            if base["implementation_digest"] != closure:
                raise ReplayFailure("direct validator implementation differs")
            expected = descriptor(
                "proofgraph.validator/1",
                {
                    "capability": base["capability"],
                    "implementation_digest": closure,
                    "supported_trust_classification": base["supported_trust_classification"],
                    "toolchain_digest": toolchain,
                },
            )
        else:
            referenced_workflows.add(base["implementation_digest"])
            if workflow.get("validator_digest") != base["validator_digest"] or workflow.get("toolchain_digest") != toolchain:
                raise ReplayFailure("validator workflow binding differs")
            command_ids = workflow.get("command_spec_digests")
            if type(command_ids) is not list or any(item not in command_by_digest for item in command_ids):
                raise ReplayFailure("validator workflow command binding differs")
            referenced_commands.update(command_ids)
            expected = descriptor(
                "proofgraph.validator/3",
                {
                    "capability": base["capability"],
                    "implementation_closure_digest": closure,
                    "supported_trust_classification": base["supported_trust_classification"],
                    "toolchain_digest": toolchain,
                },
            )
        if expected != base["validator_digest"]:
            raise ReplayFailure("validator descriptor digest differs")
    if referenced_workflows != set(workflow_by_digest) or referenced_commands != set(command_by_digest):
        raise ReplayFailure("validator lock contains orphan workflow material")
    return lock, mirrors


def validate_reproduction_lock(registry: dict[str, Any], mirrors: dict[str, bytes]) -> None:
    lock = obj("reproduction_commands.lock.json")
    identity(lock, "digest", "reproduction lock")
    if (
        lock.get("schema_version") != 1
        or type(lock.get("schema_version")) is not int
        or lock.get("interface_version") != "proofgraph.package-lock/2"
        or lock.get("type") != "proofgraph.reproduction-commands.lock/1"
        or lock.get("package_id") != PACKAGE_ID
    ):
        raise ReplayFailure("reproduction lock header differs")
    entries = lock.get("reproducer_entries")
    live = registry.get("reproducer_entries")
    commands = lock.get("commands")
    if type(entries) is not list or type(live) is not list or type(commands) is not list or len(entries) != len(live):
        raise ReplayFailure("reproduction lock records are malformed")
    command_ids = {identity(item, "command_digest", "bundle command") for item in commands if type(item) is dict}
    if len(command_ids) != len(commands):
        raise ReplayFailure("reproduction commands repeat")
    referenced: set[str] = set()
    for locked, observed in zip(entries, live, strict=True):
        if type(locked) is not dict or type(observed) is not dict:
            raise ReplayFailure("reproducer entry is malformed")
        base_keys = {"level", "runner_digest", "allowed_command_digests", "implementation_digest", "toolchain_digest"}
        if {key: locked.get(key) for key in base_keys} != observed:
            raise ReplayFailure("reproducer lock entry differs from registry")
        paths = locked.get("implementation_paths")
        tools = locked.get("toolchain_paths")
        if type(paths) is not list or type(tools) is not list:
            raise ReplayFailure("reproducer closure paths are malformed")
        implementation = file_set(paths, mirrors, "reproducer implementation")
        toolchain = file_set(tools, mirrors, "reproducer toolchain")
        expected = descriptor(
            "proofgraph.reproducer/1",
            {"implementation_digest": implementation, "level": locked["level"], "toolchain_digest": toolchain},
        )
        allowed = locked.get("allowed_command_digests")
        if (
            implementation != locked.get("implementation_digest")
            or toolchain != locked.get("toolchain_digest")
            or expected != locked.get("runner_digest")
            or type(allowed) is not list
            or len(allowed) != 1
            or allowed[0] not in command_ids
        ):
            raise ReplayFailure("reproducer descriptor or command differs")
        referenced.update(allowed)
    if referenced != command_ids:
        raise ReplayFailure("reproduction lock contains an orphan command")


def validate_package_lock() -> None:
    root = obj("package-lock-root.json")
    identity(root, "digest", "package lock root")
    files = root.get("files")
    if type(files) is not list or not files:
        raise ReplayFailure("package lock root file inventory is empty")
    payloads: dict[str, bytes] = {}
    for item in files:
        if type(item) is not dict or set(item) != {"byte_length", "digest", "path", "roles"}:
            raise ReplayFailure("package lock file schema differs")
        path = safe_path(item["path"], "package lock path")
        payload = read("campaign-plan.json") if path == "campaign_plan.json" else read("referee/package/" + path)
        if len(payload) != item["byte_length"] or digest(payload) != item["digest"]:
            raise ReplayFailure(f"published package payload differs: {path}")
        payloads[path] = payload
    if root.get("file_count") != len(files) or root.get("total_byte_length") != sum(len(item) for item in payloads.values()):
        raise ReplayFailure("package lock aggregate metadata differs")
    transcript = bytearray(b"ProofGraph campaign package closure\x00v1\x00")
    for path in sorted(payloads):
        encoded = path.encode("utf-8")
        payload = payloads[path]
        transcript.extend(len(encoded).to_bytes(8, "big"))
        transcript.extend(encoded)
        transcript.extend(len(payload).to_bytes(8, "big"))
        transcript.extend(payload)
    if digest(bytes(transcript)) != root.get("closure_digest"):
        raise ReplayFailure("package lock closure digest differs")


def validate_trace(
    *,
    validations: list[dict[str, Any]],
    artifacts: dict[str, dict[str, Any]],
    policy: dict[str, Any],
    registry: dict[str, Any],
    validator_lock: dict[str, Any],
    policy_comparison: dict[str, Any],
    manifest: dict[str, Any],
    claim_id: str,
    legacy_approval: dict[str, Any],
    activation_v2: dict[str, Any],
) -> None:
    """Recheck the complete RuntimeWorkspace validator receipt closure."""

    index = obj("validator-trace.json")
    if set(index) != {
        "blobs", "policy_comparison_digest", "records", "schema_version",
        "validation_chains",
    } or index["schema_version"] != 1 or type(index["schema_version"]) is not int:
        raise ReplayFailure("validator trace index schema is inexact")
    if index["policy_comparison_digest"] != policy_comparison["digest"]:
        raise ReplayFailure("validator trace policy authority differs")

    identity_fields = {
        "AttemptEvent": "digest",
        "CampaignActivationRecord": "digest",
        "CampaignSpec": "digest",
        "PolicyComparisonRecord": "digest",
        "ValidationRecord": "digest",
        "ValidatorCommandSpec": "digest",
        "ValidatorExecutionRecord": "digest",
        "ValidatorWorkflowSpec": "digest",
    }
    digestless_kinds = {
        "AttemptRecord", "AttemptTelemetry", "NodeSpec",
        "RuntimeConfiguration", "RuntimeEnvironment",
    }
    record_refs = index["records"]
    if type(record_refs) is not list or any(
        type(item) is not dict
        or set(item) != {"envelope_digest", "kind", "path", "record_id"}
        for item in record_refs
    ):
        raise ReplayFailure("validator trace record inventory is inexact")
    record_ids = [item["record_id"] for item in record_refs]
    if record_ids != sorted(set(record_ids)):
        raise ReplayFailure("validator trace record IDs are not sorted and unique")
    records: dict[str, tuple[str, dict[str, Any]]] = {}
    for item in record_refs:
        record_id = require_digest(item["record_id"], "trace record ID")
        expected_path = f"validator-trace/records/{record_id[7:]}.json"
        if item["path"] != expected_path or (
            item["kind"] not in identity_fields and item["kind"] not in digestless_kinds
        ):
            raise ReplayFailure("validator trace record kind/path differs")
        payload = read(expected_path)
        value = strict_json_bytes(payload, expected_path)
        if type(value) is not dict or value.get("schema_version") != 1 or type(value.get("schema_version")) is not int:
            raise ReplayFailure("validator trace record schema is unsupported")
        if digest(payload) != require_digest(item["envelope_digest"], "trace envelope"):
            raise ReplayFailure("validator trace record envelope digest differs")
        field = identity_fields.get(item["kind"])
        observed_id = digest(payload) if field is None else identity(value, field, item["kind"])
        if observed_id != record_id:
            raise ReplayFailure("validator trace record ID is not bound to its envelope")
        records[record_id] = (item["kind"], value)

    blob_refs = index["blobs"]
    if type(blob_refs) is not list or any(
        type(item) is not dict or set(item) != {"digest", "path"}
        for item in blob_refs
    ):
        raise ReplayFailure("validator trace blob inventory is inexact")
    blob_ids = [item["digest"] for item in blob_refs]
    if blob_ids != sorted(set(blob_ids)):
        raise ReplayFailure("validator trace blob IDs are not sorted and unique")
    blobs: dict[str, bytes] = {}
    for item in blob_refs:
        blob_id = require_digest(item["digest"], "trace blob digest")
        expected_path = f"validator-trace/blobs/{blob_id[7:]}.bin"
        if item["path"] != expected_path:
            raise ReplayFailure("validator trace blob path differs")
        payload = read(expected_path)
        if digest(payload) != blob_id:
            raise ReplayFailure("validator trace blob bytes differ")
        blobs[blob_id] = payload
    actual_paths = {
        path.as_posix()
        for path in Path("validator-trace").rglob("*") if path.is_file()
    }
    declared_paths = {item["path"] for item in (*record_refs, *blob_refs)}
    if actual_paths != declared_paths:
        raise ReplayFailure("validator trace contains unindexed or missing files")

    comparison_record = records.get(policy_comparison["digest"])
    if comparison_record != ("PolicyComparisonRecord", policy_comparison):
        raise ReplayFailure("validator trace policy comparison split view")
    trace_validations = {
        record_id: value
        for record_id, (kind, value) in records.items()
        if kind == "ValidationRecord"
    }
    supplied_validations = {item["digest"]: item for item in validations}
    if trace_validations != supplied_validations:
        raise ReplayFailure("validator trace ValidationRecords differ from capsule")

    lock_commands = {
        item["digest"]: item for item in validator_lock["command_specs"]
    }
    lock_workflows = {
        item["digest"]: item for item in validator_lock["workflow_specs"]
    }
    registry_entries = {
        item["capability"]: item for item in registry["validator_entries"]
    }
    artifact_by_id = {
        item["artifact_digest"]: item for item in artifacts.values()
    }
    campaigns = [value for kind, value in records.values() if kind == "CampaignSpec"]
    activations = [value for kind, value in records.values() if kind == "CampaignActivationRecord"]
    if len(campaigns) != 1 or len(activations) != 1:
        raise ReplayFailure("validator trace must contain one core campaign authority")
    campaign = campaigns[0]
    core_activation = activations[0]
    if (
        campaign.get("problem_version") != manifest["version"]
        or campaign.get("root_claim") != {"claim_digest": claim_id}
        or campaign.get("knowledge_snapshot") != {
            "semantic_fingerprint": manifest["formal_target"]["specification_hash"]
        }
        or campaign.get("acceptance_policy_digest") != policy["digest"]
        or campaign.get("network_policy") != {"mode": "forbidden"}
        or campaign.get("human_approval_policy") != {"approval_digest": legacy_approval["digest"]}
        or core_activation.get("campaign_spec_digest") != campaign["digest"]
        or core_activation.get("problem_manifest_digest") != digest(canonical(manifest))
        or core_activation.get("semantic_approval_digest") != legacy_approval["digest"]
        or core_activation.get("acceptance_policy_digest") != policy["digest"]
        or core_activation.get("validator_registry_digest") != registry["digest"]
        or core_activation.get("policy_comparison_digest") != policy_comparison["digest"]
    ):
        raise ReplayFailure("validator trace core campaign authority differs")
    expected_timestamp = max(
        (
            "2026-08-14T12:00:00Z",
            legacy_approval["approved_at"],
            activation_v2["activated_at"],
        ),
        key=lambda value: utc(value, "execution timestamp"),
    )
    if core_activation.get("activated_at") != expected_timestamp:
        raise ReplayFailure("validator trace core activation timestamp differs")

    chains = index["validation_chains"]
    if type(chains) is not list or any(
        type(item) is not dict
        or set(item) != {
            "artifact_digest", "capability", "execution_digests",
            "validation_record_digest", "workflow_spec_digest",
        }
        for item in chains
    ):
        raise ReplayFailure("validator trace validation chains are inexact")
    chain_ids = [item["validation_record_digest"] for item in chains]
    if chain_ids != sorted(set(chain_ids)) or set(chain_ids) != set(trace_validations):
        raise ReplayFailure("validator trace chains do not exactly cover validations")

    reachable_records = {
        policy_comparison["digest"], campaign["digest"], core_activation["digest"]
    }
    reachable_blobs: set[str] = set()
    seen_executions: set[str] = set()
    for chain in chains:
        validation = trace_validations.get(chain["validation_record_digest"])
        artifact = artifact_by_id.get(chain["artifact_digest"])
        entry = registry_entries.get(chain["capability"])
        workflow_record = records.get(chain["workflow_spec_digest"])
        if validation is None or artifact is None or entry is None or workflow_record is None:
            raise ReplayFailure("validator chain references unknown authority")
        if (
            validation["artifact_digest"] != artifact["artifact_digest"]
            or validation["validator_digest"] != entry["validator_digest"]
            or validation["logical_scope"] != artifact["logical_scope"]
            or validation["toolchain_digest"] != entry["toolchain_digest"]
            or validation["acceptance_policy_digest"] != policy["digest"]
            or workflow_record[0] != "ValidatorWorkflowSpec"
        ):
            raise ReplayFailure("validator chain outer binding differs")
        workflow = workflow_record[1]
        if workflow != lock_workflows.get(workflow["digest"]) or (
            workflow["digest"] != entry["implementation_digest"]
            or workflow["validator_digest"] != entry["validator_digest"]
            or workflow["toolchain_digest"] != entry["toolchain_digest"]
        ):
            raise ReplayFailure("validator chain workflow differs from frozen lock")
        receipt_ids = chain["execution_digests"]
        command_ids = workflow["command_spec_digests"]
        if type(receipt_ids) is not list or len(receipt_ids) != len(command_ids):
            raise ReplayFailure("validator chain stage cardinality differs")
        reachable_records.update((validation["digest"], workflow["digest"]))
        prior_by_stage: dict[str, dict[str, Any]] = {}
        prior_attempt_by_stage: dict[str, str] = {}
        ordered_stages: list[str] = []
        for stage_index, (receipt_id, command_id) in enumerate(
            zip(receipt_ids, command_ids, strict=True)
        ):
            receipt_record = records.get(receipt_id)
            command_record = records.get(command_id)
            if (
                receipt_record is None or receipt_record[0] != "ValidatorExecutionRecord"
                or command_record is None or command_record[0] != "ValidatorCommandSpec"
            ):
                raise ReplayFailure("validator receipt or command record is absent")
            execution = receipt_record[1]
            command = command_record[1]
            if command != lock_commands.get(command_id):
                raise ReplayFailure("validator trace command differs from frozen lock")
            expected_execution = {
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
                "stage_implementation_digest": command["stage_implementation_digest"],
                "stage_toolchain_digest": command["stage_toolchain_digest"],
                "executable_alias": command["executable_alias"],
                "executable_digest": command["executable_digest"],
                "executor_authority_digest": "sha256:3c18e7a4766b232d17966e0e83c554258e7e8123c8ab9dee06c70982439b6293",
                "executor_interface_version": "core.executor/1",
                "isolation_backend": "linux-landlock-seccomp/1",
                "timestamp": expected_timestamp,
            }
            if any(execution.get(key) != value for key, value in expected_execution.items()):
                raise ReplayFailure("validator execution receipt authority differs")
            if receipt_id in seen_executions:
                raise ReplayFailure("validator execution receipt is reused")
            seen_executions.add(receipt_id)
            reachable_records.update((receipt_id, command_id))

            raw_bindings = execution.get("input_bindings")
            if type(raw_bindings) is not list or any(
                type(item) is not dict
                or set(item) != {"blob_digest", "relative_path", "role", "storage_class"}
                for item in raw_bindings
            ):
                raise ReplayFailure("validator receipt input bindings are inexact")
            roles = [item["role"] for item in raw_bindings]
            bindings = {item["role"]: item for item in raw_bindings}
            if roles != sorted(command["input_layout"]) or len(bindings) != len(raw_bindings):
                raise ReplayFailure("validator receipt input ordering/layout differs")
            for role, binding in bindings.items():
                blob_id = require_digest(binding["blob_digest"], "validator input blob")
                if binding["relative_path"] != command["input_layout"].get(role) or blob_id not in blobs:
                    raise ReplayFailure("validator materialized input differs")
                reachable_blobs.add(blob_id)
                if role in command["fixed_input_digests"] and (
                    blob_id != command["fixed_input_digests"][role]
                    or binding["storage_class"] != "ordinary"
                ):
                    raise ReplayFailure("fixed validator input was substituted")
                if role in command["dynamic_input_roles"] and binding["storage_class"] != "ordinary":
                    raise ReplayFailure("dynamic validator input has wrong storage class")
                if role == "artifact_envelope" and blob_id != digest(canonical(artifact)):
                    raise ReplayFailure("validator Artifact envelope was substituted")
                if role == "artifact_payload" and blob_id != artifact["payload_digest"]:
                    raise ReplayFailure("validator Artifact payload was substituted")
            required_stages = {
                binding["stage"] for binding in command["required_upstream_bindings"].values()
            }
            expected_upstream = [
                prior_by_stage[stage]["digest"]
                for stage in ordered_stages if stage in required_stages
            ]
            if execution.get("upstream_execution_digests") != expected_upstream:
                raise ReplayFailure("validator execution DAG parents differ")
            for role, upstream in command["required_upstream_bindings"].items():
                source = prior_by_stage.get(upstream["stage"])
                if source is None:
                    raise ReplayFailure("validator upstream stage is absent")
                channel = upstream["channel"]
                source_blob = (
                    source["stdout_digest"] if channel == "stdout"
                    else source["stderr_digest"] if channel == "stderr"
                    else source["result_blob_digest"]
                )
                if bindings[role] != {
                    "blob_digest": source_blob,
                    "relative_path": command["input_layout"][role],
                    "role": role,
                    "storage_class": "quarantine",
                }:
                    raise ReplayFailure("validator upstream result was substituted")

            for field in ("stdout_digest", "stderr_digest", "result_blob_digest"):
                channel_id = require_digest(execution.get(field), f"execution.{field}")
                if channel_id not in blobs:
                    raise ReplayFailure("validator execution channel blob is absent")
                reachable_blobs.add(channel_id)
            if command["result_channel"] == "stdout" and execution["result_blob_digest"] != execution["stdout_digest"]:
                raise ReplayFailure("validator stdout result binding differs")
            if command["result_channel"] == "stderr" and execution["result_blob_digest"] != execution["stderr_digest"]:
                raise ReplayFailure("validator stderr result binding differs")

            attempt_id = execution.get("attempt_record_digest")
            attempt_record = records.get(attempt_id)
            terminal_record = records.get(execution.get("terminal_event_digest"))
            if attempt_record is None or attempt_record[0] != "AttemptRecord" or terminal_record is None or terminal_record[0] != "AttemptEvent":
                raise ReplayFailure("validator attempt or terminal record is absent")
            attempt = attempt_record[1]
            terminal = terminal_record[1]
            if attempt.get("attempt_id") != execution["attempt_id"]:
                raise ReplayFailure("validator attempt identity differs")
            dependencies = (
                attempt.get("node_spec_digest"), attempt.get("configuration_digest"),
                attempt.get("environment_digest"),
            )
            if any(item not in records for item in dependencies):
                raise ReplayFailure("validator attempt dependency record is absent")
            node = records[attempt["node_spec_digest"]][1]
            configuration = records[attempt["configuration_digest"]][1]
            environment = records[attempt["environment_digest"]][1]
            expected_node = {
                "schema_version": 1,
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
            expected_command = [
                command["input_layout"][part[1:-1]]
                if type(part) is str and part.startswith("{") and part.endswith("}")
                else part for part in command["argv_template"]
            ]
            expected_configuration = {
                "schema_version": 1,
                "record_type": "RuntimeConfiguration",
                "configuration": {
                    "command": expected_command,
                    "validator_execution": {
                        "schema_version": 1,
                        "artifact_digest": artifact["artifact_digest"],
                        "capability": chain["capability"],
                        "workflow_spec_digest": workflow["digest"],
                        "command_spec_digest": command["digest"],
                        "input_bindings": raw_bindings,
                        "resolved_executable_path": execution["resolved_executable_path"],
                        "executable_digest": execution["executable_digest"],
                        "executor_authority_digest": execution["executor_authority_digest"],
                    },
                },
            }
            expected_environment = {
                "schema_version": 1,
                "record_type": "RuntimeEnvironment",
                "environment": command["environment"],
            }
            if node != expected_node or configuration != expected_configuration or environment != expected_environment:
                raise ReplayFailure("validator node/configuration/environment differs")
            expected_outputs = [execution["result_blob_digest"]] if command["result_channel"] == "output" else []
            usage = terminal.get("resource_usage")
            if (
                terminal.get("attempt_id") != execution["attempt_id"]
                or terminal.get("event_type") != "succeeded"
                or terminal.get("exit_status") != "succeeded"
                or terminal.get("output_blob_digests") != expected_outputs
                or terminal.get("diagnostic_blob_digests") != [execution["stdout_digest"], execution["stderr_digest"]]
                or type(usage) is not dict
                or usage.get("cache_hit") is not False
                or usage.get("exit_code") != 0
                or usage.get("timed_out") is not False
                or usage.get("isolation_backend") != execution["isolation_backend"]
            ):
                raise ReplayFailure("validator terminal execution evidence differs")
            expected_parent_attempts = [
                prior_attempt_by_stage[stage]
                for stage in ordered_stages if stage in required_stages
            ]
            if (
                attempt.get("parent_attempt_ids") != expected_parent_attempts
                or attempt.get("input_artifact_digests") != [artifact["artifact_digest"]]
                or attempt.get("campaign_activation_digest") != core_activation["digest"]
                or attempt.get("campaign_spec_digest") != campaign["digest"]
                or attempt.get("campaign_id") != campaign["campaign_id"]
                or attempt.get("scheduled_at") != expected_timestamp
                or terminal.get("timestamp") != expected_timestamp
            ):
                raise ReplayFailure("validator attempt campaign/timestamp binding differs")
            telemetry_id = usage.get("telemetry_record_digest")
            telemetry_record = records.get(telemetry_id)
            if telemetry_record is None or telemetry_record[0] != "AttemptTelemetry":
                raise ReplayFailure("validator telemetry record is absent")
            telemetry_envelope = telemetry_record[1]
            telemetry = telemetry_envelope.get("telemetry")
            if (
                set(telemetry_envelope) != {"schema_version", "record_type", "telemetry"}
                or telemetry_envelope.get("record_type") != "AttemptTelemetry"
                or type(telemetry) is not dict
                or telemetry.get("attempt_id") != attempt["attempt_id"]
                or telemetry.get("campaign_id") != campaign["campaign_id"]
                or telemetry.get("campaign_spec_digest") != campaign["digest"]
                or telemetry.get("problem_version") != manifest["version"]
                or telemetry.get("claim_digest") != claim_id
                or telemetry.get("domain_pack_and_version") != DOMAIN
                or telemetry.get("node_spec_digest") != attempt["node_spec_digest"]
                or telemetry.get("validator_digest") != entry["validator_digest"]
                or telemetry.get("input_digests") != attempt["input_artifact_digests"]
                or telemetry.get("output_digests") != terminal["output_blob_digests"]
                or telemetry.get("outcome") != "succeeded"
                or telemetry.get("raw_diagnostic_digest") != execution["stderr_digest"]
                or telemetry.get("random_seed") != stage_index
                or telemetry.get("timestamp") != expected_timestamp
            ):
                raise ReplayFailure("validator telemetry authority differs")
            reachable_records.update({
                attempt_id, execution["terminal_event_digest"],
                attempt["node_spec_digest"], attempt["configuration_digest"],
                attempt["environment_digest"], core_activation["digest"],
                campaign["digest"], telemetry_id,
            })

            final = stage_index == len(receipt_ids) - 1
            result_bytes = blobs[execution["result_blob_digest"]]
            if final:
                if not result_bytes.endswith(b"\n") or b"\n" in result_bytes[:-1]:
                    raise ReplayFailure("validator final result is not one canonical line")
                decoded = strict_json_bytes(result_bytes[:-1], "validator final result")
                if command["result_protocol"] == "canonical-json-accepted/1":
                    if type(decoded) is not dict or decoded.get("accepted") is not True or validation["result"] is not True:
                        raise ReplayFailure("external ValidationRecord result differs from receipt")
                    if (
                        decoded.get("artifact_digest") != artifact["artifact_digest"]
                        or decoded.get("payload_digest") != artifact["payload_digest"]
                        or decoded.get("artifact_envelope_digest") != digest(canonical(artifact))
                    ):
                        raise ReplayFailure("external validator result binding differs")
                elif command["result_protocol"] == "canonical-json-inline/1":
                    if validation["result"] != result_bytes[:-1].decode("utf-8") or type(decoded) is not dict or decoded.get("accepted") is not True:
                        raise ReplayFailure("Lean ValidationRecord inline result differs")
                    provenance = artifact.get("provenance", {}).get("lean_validation", {})
                    if (
                        decoded.get("artifact_digest") != artifact["artifact_digest"]
                        or decoded.get("payload_digest") != artifact["payload_digest"]
                        or decoded.get("validator_digest") != entry["validator_digest"]
                        or decoded.get("validator_implementation_digest") != entry["implementation_digest"]
                        or decoded.get("toolchain_digest") != entry["toolchain_digest"]
                        or decoded.get("policy_digest") != policy["digest"]
                        or decoded.get("locked_spec_digest") != provenance.get("locked_spec_digest")
                        or decoded.get("build_output_digest") != provenance.get("build_output_digest")
                        or decoded.get("command_digest") != provenance.get("command_digest")
                        or decoded.get("theorem_name") != THEOREM_NAME
                        or decoded.get("theorem_type") != THEOREM_TYPE
                        or decoded.get("axiom_result") != []
                    ):
                        raise ReplayFailure("Lean validator result/provenance binding differs")
                else:
                    raise ReplayFailure("validator final result protocol is unsupported")
            prior_by_stage[command["stage"]] = execution
            prior_attempt_by_stage[command["stage"]] = execution["attempt_id"]
            ordered_stages.append(command["stage"])

    if reachable_records != set(records):
        raise ReplayFailure("validator trace contains unrelated or unreachable records")
    if reachable_blobs != set(blobs):
        raise ReplayFailure("validator trace contains unrelated or unreachable blobs")


def load_renderer(path: str):
    selected = Path(path)
    spec = importlib.util.spec_from_file_location("proofgraph_spider_s2x6_offline_renderer", selected)
    if spec is None or spec.loader is None:
        raise ReplayFailure("locked candidate renderer cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    render = getattr(module, "render", None)
    if not callable(render):
        raise ReplayFailure("locked candidate renderer omits render(bytes)")
    return render


def replay() -> dict[str, Any]:
    for path in REQUIRED_TOP:
        read(path)
    duplicate("acceptance-policy.json", "referee/package/acceptance_policy.yaml", "acceptance policy")
    duplicate("problem-manifest.json", "referee/package/problem.yaml", "problem manifest")
    duplicate("validator-registry.json", "referee/package/validator_registry.yaml", "validator registry")
    duplicate("validator_implementations.lock.json", "referee/package/validator_implementations.lock.json", "validator lock")
    duplicate("reproduction_commands.lock.json", "referee/package/reproduction_commands.lock.json", "reproduction lock")
    duplicate("statement.md", "referee/package/statement.md", "statement snapshot")
    duplicate("lean-toolchain", "referee/package/lean-toolchain", "Lean toolchain")

    manifest = obj("problem-manifest.json")
    policy = obj("acceptance-policy.json")
    registry = obj("validator-registry.json")
    identity(policy, "digest", "acceptance policy")
    identity(registry, "digest", "validator registry")
    if (
        manifest.get("id") != PACKAGE_ID
        or manifest.get("version") != "1.0.0"
        or manifest.get("acceptance_policy_digest") != policy["digest"]
        or policy.get("validator_registry_digest") != registry["digest"]
        or policy.get("native_decide") != "forbidden"
        or policy.get("allowed_axioms") != []
        or policy.get("lean_version") != "4.32.2"
        or policy.get("result_verification_required") is not True
        or policy.get("build_reproduction_required") is not True
        or policy.get("independent_second_check_required") is not False
    ):
        raise ReplayFailure("problem manifest or acceptance policy differs")
    fingerprint = semantic_fingerprint(manifest)
    if manifest.get("formal_target", {}).get("specification_hash") != fingerprint:
        raise ReplayFailure("problem semantic fingerprint differs")
    required_policy = {
        STATEMENT_KIND: {SEMANTIC},
        CANDIDATE_KIND: {PRIMARY, INDEPENDENT, LEAN},
    }
    requirements = policy.get("artifact_validation_requirements")
    if type(requirements) is not list or {
        item.get("artifact_kind"): set(item.get("required_capabilities", []))
        for item in requirements if type(item) is dict
    } != required_policy:
        raise ReplayFailure("artifact validation policy is not exact")
    entries_by_capability = {
        item.get("capability"): item for item in registry.get("validator_entries", [])
        if type(item) is dict
    }
    if set(entries_by_capability) != {SEMANTIC, PRIMARY, INDEPENDENT, LEAN, CLOSURE, AUDIT}:
        raise ReplayFailure("validator registry capabilities differ")
    lock, mirrors = validate_locks(registry)
    validate_reproduction_lock(registry, mirrors)
    validate_package_lock()

    candidate_payload = read("candidate.json")
    labels = certificate(candidate_payload)
    statement_payload = read("statement.md")
    candidate_artifact = obj("artifact-candidate.json")
    statement_artifact = obj("artifact-statement.json")
    candidate_id = identity(candidate_artifact, "artifact_digest", "candidate Artifact")
    statement_id = identity(statement_artifact, "artifact_digest", "statement Artifact")
    for artifact, payload, kind, label in (
        (candidate_artifact, candidate_payload, CANDIDATE_KIND, "candidate"),
        (statement_artifact, statement_payload, STATEMENT_KIND, "statement"),
    ):
        if (
            artifact.get("kind") != kind
            or artifact.get("problem_version") != "1.0.0"
            or artifact.get("domain_pack_and_version") != DOMAIN
            or artifact.get("payload_digest") != digest(payload)
        ):
            raise ReplayFailure(f"{label} Artifact binding differs")
        exact_scope(artifact.get("logical_scope"), f"{label} Artifact scope")
    if statement_artifact.get("provenance", {}).get("semantic_fingerprint") != fingerprint:
        raise ReplayFailure("statement Artifact omits semantic fingerprint")

    renderer_path = "referee/repository/problems/spider_s2x6_discovery_calibration/render_candidate_lean.py"
    duplicate(renderer_path, "referee/package/render_candidate_lean.py", "candidate renderer")
    rendered = load_renderer(renderer_path)(candidate_payload)
    if type(rendered) is not bytes or rendered != read("Verification.lean"):
        raise ReplayFailure("dynamic Verification.lean differs from submitted candidate")
    lean_provenance = candidate_artifact.get("provenance", {}).get("lean_validation")
    expected_audit = (
        f"{THEOREM_NAME} : {THEOREM_TYPE}\n"
        f"'{THEOREM_NAME}' does not depend on any axioms\n"
    ).encode("utf-8")
    if (
        type(lean_provenance) is not dict
        or lean_provenance.get("schema_version") != 1
        or lean_provenance.get("locked_spec_digest") != digest(rendered)
        or lean_provenance.get("theorem_name") != THEOREM_NAME
        or lean_provenance.get("theorem_type") != THEOREM_TYPE
        or lean_provenance.get("build_output_digest") != digest(expected_audit)
        or require_digest(lean_provenance.get("command_digest"), "Lean command digest") == ""
    ):
        raise ReplayFailure("candidate-specific Lean provenance differs")
    # Explicitly demonstrate that the source is derived from this submitted
    # certificate, without singling out any particular valid witness.
    if f"def candidateLabels : List Nat := [{', '.join(str(item) for item in labels)}]".encode() not in rendered:
        raise ReplayFailure("dynamic Lean source omits candidate labels")

    claim = obj("claim.json")
    edge = obj("edge.json")
    dependency = obj("dependency-closure.json")
    route = obj("route-subject.json")
    claim_id = identity(claim, "claim_digest", "claim")
    edge_id = identity(edge, "edge_digest", "evidence edge")
    dependency_id = identity(dependency, "digest", "dependency closure")
    route_id = identity(route, "digest", "route subject")
    exact_scope(claim.get("logical_scope"), "claim scope")
    if claim.get("kind") != "existence" or claim.get("statement_artifact_digest") != statement_id:
        raise ReplayFailure("claim is not the exact existential statement")
    if (
        edge.get("kind") != "verified_by"
        or edge.get("parent_claim_digest") != claim_id
        or edge.get("child_claim_digests") != []
        or edge.get("evidence_artifact_digests") != [candidate_id]
    ):
        raise ReplayFailure("evidence edge is not the exact positive leaf")
    if (
        dependency.get("root_claim_digest") != claim_id
        or dependency.get("claim_digests") != [claim_id]
        or dependency.get("edge_digests") != [edge_id]
        or set(dependency.get("artifact_digests", [])) != {statement_id, candidate_id}
        or dependency.get("child_closure_digests") != []
    ):
        raise ReplayFailure("dependency closure differs from the singleton leaf")
    manifest_digest = digest(canonical(manifest))
    if (
        route.get("problem_manifest_digest") != manifest_digest
        or route.get("claim_digest") != claim_id
        or route.get("derived_status") != "proved"
        or route.get("supporting_edge_digest") != edge_id
        or route.get("dependency_closure_digest") != dependency_id
        or route.get("acceptance_policy_digest") != policy["digest"]
        or route.get("closure_validator_digest") != entries_by_capability[CLOSURE]["validator_digest"]
    ):
        raise ReplayFailure("route subject binding differs")
    exact_scope(route.get("logical_scope"), "route scope")

    validations_file = obj("validations.json")
    validations = validations_file.get("validation_records")
    if type(validations) is not list or len(validations) != 4:
        raise ReplayFailure("validation record set must contain exactly four records")
    validation_ids: set[str] = set()
    observed: dict[str, set[str]] = {statement_id: set(), candidate_id: set()}
    digest_to_capability = {
        item["validator_digest"]: capability for capability, item in entries_by_capability.items()
    }
    for item in validations:
        if type(item) is not dict:
            raise ReplayFailure("validation record is malformed")
        validation_id = identity(item, "digest", "validation record")
        artifact_id = item.get("artifact_digest")
        capability = digest_to_capability.get(item.get("validator_digest"))
        artifact = (
            statement_artifact if artifact_id == statement_id
            else candidate_artifact if artifact_id == candidate_id
            else None
        )
        result = item.get("result")
        result_accepted = result is True
        if capability == LEAN and type(result) is str:
            try:
                inline = strict_json_bytes(result.encode("utf-8"), "Lean ValidationRecord result")
            except ReplayFailure:
                inline = None
            result_accepted = type(inline) is dict and inline.get("accepted") is True
        if (
            artifact_id not in observed
            or capability is None
            or artifact is None
            or item.get("logical_scope") != artifact["logical_scope"]
            or item.get("acceptance_policy_digest") != policy["digest"]
            or item.get("supported_trust_classification") != (
                "lean_kernel_verified" if capability == LEAN else "external_checked"
            )
            or result_accepted is not True
            or item.get("toolchain_digest") != entries_by_capability[capability]["toolchain_digest"]
        ):
            raise ReplayFailure("validation record authority or result differs")
        observed[artifact_id].add(capability)
        validation_ids.add(validation_id)
    if observed != {statement_id: {SEMANTIC}, candidate_id: {PRIMARY, INDEPENDENT, LEAN}}:
        raise ReplayFailure("validations do not cover the exact policy requirements")

    audit = obj("audit.json")
    audit_id = identity(audit, "digest", "audit")
    if (
        audit.get("subject_digest") != dependency_id
        or audit.get("acceptance_policy_digest") != policy["digest"]
        or audit.get("auditor_digest") != entries_by_capability[AUDIT]["validator_digest"]
        or audit.get("result") != "audited"
        or audit.get("findings") != []
    ):
        raise ReplayFailure("dependency audit differs")

    profile = obj("problem-profile.json")
    profile_id = identity(profile, "digest", "problem-profile.json")
    execution_policy = profile.get("execution_policy")
    if (
        profile.get("domain_pack_and_version") != DOMAIN
        or profile.get("root_claim_kind") != "existence"
        or type(execution_policy) is not dict
        or execution_policy.get("mode") != "production"
        or execution_policy.get("executor_authority_digest") != EXECUTOR_AUTHORITY
        or execution_policy.get("executor_interface_version") != "core.campaign-executor/1"
        or execution_policy.get("isolation_backend") != "linux-landlock-seccomp/1"
    ):
        raise ReplayFailure("problem profile or production executor binding differs")
    execution_policy_id = identity(execution_policy, "digest", "campaign execution policy")
    plan = obj("campaign-plan.json")
    plan_id = identity(plan, "digest", "campaign-plan.json")
    package_root = obj("package-lock-root.json")
    package_root_id = identity(package_root, "digest", "package-lock-root.json")
    request = obj("semantic-review-request.json")
    request_id = identity(request, "digest", "semantic-review-request.json")
    review_approval = obj("semantic-review-approval.json")
    review_approval_id = identity(review_approval, "digest", "semantic-review-approval.json")
    preflight = obj("campaign-preflight.json")
    preflight_id = identity(preflight, "digest", "campaign-preflight.json")
    activation = obj("campaign-activation-v2.json")
    identity(activation, "digest", "campaign-activation-v2.json")
    if (
        plan.get("problem_id") != PACKAGE_ID
        or plan.get("problem_version") != "1.0.0"
        or plan.get("profile_id") != profile.get("profile_id")
        or plan.get("profile_version") != profile.get("profile_version")
        or plan.get("problem_profile_digest") != profile_id
        or plan.get("semantic_fingerprint") != fingerprint
        or plan.get("problem_manifest_digest") != manifest_digest
        or plan.get("acceptance_policy_digest") != policy["digest"]
        or plan.get("validator_registry_digest") != registry["digest"]
        or plan.get("strategy_ids") != profile.get("strategy_ids")
        or plan.get("execution_policy") != execution_policy
        or plan.get("network_policy") != "disabled"
        or plan.get("root_claim") != {"claim_digest": claim_id}
    ):
        raise ReplayFailure("campaign plan differs from profile/problem authority")
    if (
        package_root.get("problem_id") != PACKAGE_ID
        or package_root.get("problem_version") != "1.0.0"
        or package_root.get("problem_profile_digest") != profile_id
        or package_root.get("campaign_plan_digest") != plan_id
        or package_root.get("semantic_fingerprint") != fingerprint
    ):
        raise ReplayFailure("package lock root control links differ")
    expected_request = {
        "problem_id": PACKAGE_ID,
        "problem_version": "1.0.0",
        "campaign_id": plan.get("campaign_id"),
        "campaign_plan_digest": plan_id,
        "problem_profile_digest": profile_id,
        "package_lock_root_digest": package_root_id,
        "domain_pack_and_version": DOMAIN,
        "semantic_fingerprint": fingerprint,
        "problem_manifest_digest": manifest_digest,
        "acceptance_policy_digest": policy["digest"],
        "validator_registry_digest": registry["digest"],
        "execution_policy_digest": execution_policy_id,
        "executor_authority_digest": EXECUTOR_AUTHORITY,
    }
    if any(request.get(name) != expected for name, expected in expected_request.items()):
        raise ReplayFailure("semantic review request control links differ")
    expected_approval = {
        "semantic_review_request_digest": request_id,
        "problem_id": PACKAGE_ID,
        "problem_version": "1.0.0",
        "campaign_plan_digest": plan_id,
        "problem_profile_digest": profile_id,
        "package_lock_root_digest": package_root_id,
        "execution_policy_digest": execution_policy_id,
        "executor_authority_digest": EXECUTOR_AUTHORITY,
    }
    if (
        review_approval.get("decision") != "approve_for_campaign_execution"
        or any(review_approval.get(name) != expected for name, expected in expected_approval.items())
        or utc(review_approval.get("approved_at"), "semantic review approval")
        < utc(request.get("requested_at"), "semantic review request")
    ):
        raise ReplayFailure("semantic review approval control links differ")
    expected_preflight = {
        "campaign_id": plan.get("campaign_id"),
        "campaign_plan_digest": plan_id,
        "problem_profile_digest": profile_id,
        "package_lock_root_digest": package_root_id,
        "semantic_review_approval_digest": review_approval_id,
        "execution_policy_digest": execution_policy_id,
        "executor_authority_digest": EXECUTOR_AUTHORITY,
    }
    expected_checks = {
        "acceptance_policy": policy["digest"],
        "campaign_plan": plan_id,
        "execution_policy": execution_policy_id,
        "executor_authority": EXECUTOR_AUTHORITY,
        "package_lock_root": package_root_id,
        "problem_profile": profile_id,
        "semantic_fingerprint": fingerprint,
        "validator_registry": registry["digest"],
    }
    checks = preflight.get("checks")
    observed_checks = {
        item.get("name"): item.get("subject_digest")
        for item in checks if type(item) is dict and item.get("passed") is True
    } if type(checks) is list else {}
    if (
        preflight.get("passed") is not True
        or any(preflight.get(name) != expected for name, expected in expected_preflight.items())
        or observed_checks != expected_checks
        or len(checks) != 8
        or utc(preflight.get("checked_at"), "campaign preflight")
        < utc(review_approval.get("approved_at"), "semantic review approval")
    ):
        raise ReplayFailure("campaign preflight control links or exact checks differ")
    expected_activation = {
        "campaign_id": plan.get("campaign_id"),
        "campaign_plan_digest": plan_id,
        "problem_profile_digest": profile_id,
        "package_lock_root_digest": package_root_id,
        "semantic_review_request_digest": request_id,
        "semantic_review_approval_digest": review_approval_id,
        "semantic_fingerprint": fingerprint,
        "problem_manifest_digest": manifest_digest,
        "acceptance_policy_digest": policy["digest"],
        "validator_registry_digest": registry["digest"],
        "preflight_receipt_digest": preflight_id,
        "execution_policy_digest": execution_policy_id,
        "executor_authority_digest": EXECUTOR_AUTHORITY,
    }
    if (
        any(activation.get(name) != expected for name, expected in expected_activation.items())
        or utc(activation.get("activated_at"), "campaign activation")
        < utc(preflight.get("checked_at"), "campaign preflight")
    ):
        raise ReplayFailure("campaign activation control links differ")
    approval = obj("semantic-approval.json")
    identity(approval, "digest", "semantic-approval.json")
    if (
        approval.get("problem_id") != PACKAGE_ID
        or approval.get("semantic_fingerprint") != fingerprint
        or approval.get("acceptance_policy_digest") != policy["digest"]
        or approval.get("validator_registry_digest") != registry["digest"]
    ):
        raise ReplayFailure("legacy semantic approval differs")
    comparison = obj("policy-comparison.json")
    identity(comparison, "digest", "policy-comparison.json")
    if comparison.get("comparison") != "equal" or comparison.get("baseline_policy_digest") != policy["digest"] or comparison.get("candidate_policy_digest") != policy["digest"]:
        raise ReplayFailure("policy activation comparison differs")
    validate_trace(
        validations=validations,
        artifacts={"statement": statement_artifact, "candidate": candidate_artifact},
        policy=policy,
        registry=registry,
        validator_lock=lock,
        policy_comparison=comparison,
        manifest=manifest,
        claim_id=claim_id,
        legacy_approval=approval,
        activation_v2=activation,
    )

    for top, mirror in (
        ("route-subject.json", "referee/evidence/route-subject.json"),
        ("artifact-statement.json", "referee/evidence/artifact-statement.json"),
        ("artifact-candidate.json", "referee/evidence/artifact-candidate.json"),
        ("claim.json", "referee/evidence/claim.json"),
        ("edge.json", "referee/evidence/edge.json"),
        ("dependency-closure.json", "referee/evidence/dependency-closure.json"),
        ("audit.json", "referee/evidence/audit.json"),
        ("policy-comparison.json", "referee/evidence/policy-comparison.json"),
        ("semantic-approval.json", "referee/evidence/external-semantic-approval.json"),
        ("semantic-review-approval.json", "referee/evidence/semantic-review-approval.json"),
        ("campaign-preflight.json", "referee/evidence/campaign-preflight.json"),
        ("campaign-activation-v2.json", "referee/evidence/campaign-activation-v2.json"),
    ):
        duplicate(top, mirror, top)
    mirrored_validations = sorted(Path("referee/evidence").glob("validation-*.json"))
    if [item.read_bytes() for item in mirrored_validations] != [
        canonical(item) for item in sorted(validations, key=lambda value: value["digest"])
    ]:
        raise ReplayFailure("referee validation mirrors differ")

    return {
        "accepted": True,
        "artifact_digest": candidate_id,
        "candidate_payload_digest": digest(candidate_payload),
        "route_subject_digest": route_id,
        "schema_version": 1,
        "semantic_fingerprint": fingerprint,
        "validation_count": len(validations),
    }


def main() -> int:
    try:
        result = replay()
    except (OSError, TypeError, ReplayFailure) as exc:
        sys.stderr.buffer.write(canonical({"accepted": False, "error": str(exc), "schema_version": 1}) + b"\n")
        return 1
    sys.stdout.buffer.write(canonical(result) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
