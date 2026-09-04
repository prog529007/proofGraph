"""Opaque, non-authoritative handoff records for open-ended research nodes.

This module structures the boundary around a research worker, not the worker's
reasoning.  A worker receives an exact node envelope and may return arbitrary
bytes.  :func:`wrap_worker_outputs` snapshots those bytes into a canonical,
digest-bound submission.  Nothing here imports or constructs proof-graph
claims, edges, closures, or statuses.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import json
import re
from typing import Any, ClassVar, Protocol, runtime_checkable

from .canonical import SCHEMA_VERSION, canonical_json_bytes, sha256_digest, validate_digest
from .errors import SchemaError


RESEARCH_NODE_PROFILE = "proofgraph.research.node-envelope/1"
RESEARCH_SUBMISSION_PROFILE = "proofgraph.research.submission/1"
RESEARCH_TELEMETRY_PROFILE = "proofgraph.research.telemetry/1"
RESEARCH_TRANSCRIPT_PROFILE = "proofgraph.research.transcript/1"
UNTRUSTED_WORKER = "untrusted-research-worker"
NO_AUTHORITY = "none"

MAX_JSON_DEPTH = 16
MAX_JSON_NODES = 100_000
MAX_WIRE_BYTES = 8 * 1024 * 1024
MAX_INSTRUCTION_BYTES = 256 * 1024
MAX_CONTEXT_DIGESTS = 256
MAX_OUTPUT_BLOBS = 64
MAX_OUTPUT_BLOB_BYTES = 1024 * 1024
MAX_TOTAL_OUTPUT_BYTES = 4 * 1024 * 1024
MAX_OUTPUT_BLOB_BASE64_CHARS = 4 * ((MAX_OUTPUT_BLOB_BYTES + 2) // 3)
MAX_TRANSCRIPT_ENTRIES = 256
MAX_LABEL_CHARS = 1024
MAX_DIAGNOSTIC_BYTES = 64 * 1024
MAX_WALL_TIME_MS = 7 * 24 * 60 * 60 * 1000
MAX_PEAK_MEMORY_BYTES = 1 << 40
MAX_TOOL_CALLS = 1_000_000
MAX_NETWORK_REQUESTS = 100_000

_TOKEN = re.compile(r"\A[a-zA-Z0-9][a-zA-Z0-9_.:/@+-]{0,127}\Z")
_HOST = re.compile(
    r"\A(?=.{1,253}\Z)"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\Z"
)


class ResearchSchemaError(SchemaError):
    """A research handoff failed its strict, authority-inert schema."""


def _fail(message: str) -> None:
    raise ResearchSchemaError(message)


def _exact_keys(value: object, fields: frozenset[str], label: str) -> dict[str, Any]:
    if type(value) is not dict:
        _fail(f"{label} must be an object")
    result = value
    actual = frozenset(result)
    if actual != fields or any(type(key) is not str for key in result):
        _fail(f"{label} has inexact fields")
    return result


def _false(value: object, label: str) -> None:
    if type(value) is not bool or value:
        _fail(f"{label} must be false")


def _none(value: object, label: str) -> None:
    if value is not None:
        _fail(f"{label} must be null")


def _version(value: object, label: str) -> None:
    if type(value) is not int or value != SCHEMA_VERSION:
        _fail(f"{label} must be integer {SCHEMA_VERSION}")


def _digest(value: object, label: str) -> str:
    if type(value) is not str:
        _fail(f"{label} must be a digest")
    try:
        return validate_digest(value)
    except (TypeError, ValueError) as exc:
        raise ResearchSchemaError(f"{label} must be a canonical digest") from exc


def _token(value: object, label: str) -> str:
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        _fail(f"{label} must be a short identifier")
    return value


def _label(value: object, label: str, *, allow_empty: bool = False) -> str:
    if type(value) is not str or len(value) > MAX_LABEL_CHARS:
        _fail(f"{label} must be a bounded string")
    if not allow_empty and (not value or value.strip() != value):
        _fail(f"{label} must be a nonempty trimmed string")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ResearchSchemaError(f"{label} must be Unicode text") from exc
    return value


def _bounded_int(value: object, label: str, maximum: int, *, positive: bool = False) -> int:
    minimum = 1 if positive else 0
    if type(value) is not int or not minimum <= value <= maximum:
        _fail(f"{label} must be an integer in {minimum}..{maximum}")
    return value


def _utf8_size(value: object, label: str, maximum: int) -> int:
    if type(value) is not str:
        _fail(f"{label} must be text")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ResearchSchemaError(f"{label} must be Unicode text") from exc
    if size > maximum:
        _fail(f"{label} exceeds its byte cap")
    return size


def _digest_tuple(value: object, label: str, *, maximum: int) -> tuple[str, ...]:
    if type(value) is not tuple or len(value) > maximum:
        _fail(f"{label} must be a bounded tuple")
    result = tuple(_digest(item, f"{label}[{index}]") for index, item in enumerate(value))
    if result != tuple(sorted(set(result))):
        _fail(f"{label} must be sorted and unique")
    return result


def _wire_array(value: object, label: str, maximum: int) -> list[Any]:
    if type(value) is not list or len(value) > maximum:
        _fail(f"{label} must be a bounded array")
    return value


def _scan_depth(payload: bytes) -> None:
    depth = 0
    in_string = False
    escaped = False
    for byte in payload:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in (0x7B, 0x5B):
            depth += 1
            if depth > MAX_JSON_DEPTH:
                _fail("wire payload exceeds its nesting-depth cap")
        elif byte in (0x7D, 0x5D):
            depth -= 1


def _decode_wire(payload: bytes, label: str, *, maximum: int = MAX_WIRE_BYTES) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= maximum:
        _fail(f"{label} payload is outside its byte boundary")
    _scan_depth(payload)
    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ResearchSchemaError(f"{label} payload must be UTF-8") from exc

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate key {key!r}")
            result[key] = value
        return result

    def no_float(value: str) -> Any:
        raise ValueError(f"non-integer number {value!r}")

    def bounded_integer(value: str) -> int:
        if len(value) > 32:
            raise ValueError("integer token is too long")
        return int(value)

    try:
        decoded = json.loads(
            text,
            object_pairs_hook=pairs,
            parse_float=no_float,
            parse_constant=no_float,
            parse_int=bounded_integer,
        )
    except (json.JSONDecodeError, UnicodeError, ValueError, RecursionError) as exc:
        raise ResearchSchemaError(f"{label} payload is not strict JSON") from exc
    if type(decoded) is not dict:
        _fail(f"{label} top level must be an object")

    nodes = 0

    def visit(item: object, depth: int) -> None:
        nonlocal nodes
        nodes += 1
        if nodes > MAX_JSON_NODES or depth > MAX_JSON_DEPTH:
            _fail(f"{label} payload exceeds its structural cap")
        if item is None or type(item) in (bool, int, str):
            return
        if type(item) is list:
            for child in item:
                visit(child, depth + 1)
            return
        if type(item) is dict:
            for key, child in item.items():
                if type(key) is not str:
                    _fail(f"{label} has a non-string key")
                visit(child, depth + 1)
            return
        _fail(f"{label} contains a forbidden JSON type")

    visit(decoded, 1)
    try:
        canonical = canonical_json_bytes(decoded)
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ResearchSchemaError(f"{label} payload is not canonical JSON") from exc
    if canonical != payload:
        _fail(f"{label} payload bytes are not canonical JSON")
    return decoded


def _encode_wire(value: dict[str, Any], label: str, *, maximum: int = MAX_WIRE_BYTES) -> bytes:
    try:
        payload = canonical_json_bytes(value)
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ResearchSchemaError(f"{label} is not canonical JSON") from exc
    if not 0 < len(payload) <= maximum:
        _fail(f"{label} exceeds its byte boundary")
    return payload


@dataclass(frozen=True, slots=True)
class ResearchResourceBudget:
    max_output_blobs: int
    max_output_blob_bytes: int
    max_total_output_bytes: int
    max_wall_time_ms: int
    max_peak_memory_bytes: int
    max_tool_calls: int
    max_network_requests: int

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"max_output_blobs", "max_output_blob_bytes", "max_total_output_bytes", "max_wall_time_ms", "max_peak_memory_bytes", "max_tool_calls", "max_network_requests"}
    )

    def __post_init__(self) -> None:
        _bounded_int(self.max_output_blobs, "budget.max_output_blobs", MAX_OUTPUT_BLOBS, positive=True)
        _bounded_int(self.max_output_blob_bytes, "budget.max_output_blob_bytes", MAX_OUTPUT_BLOB_BYTES, positive=True)
        _bounded_int(self.max_total_output_bytes, "budget.max_total_output_bytes", MAX_TOTAL_OUTPUT_BYTES, positive=True)
        if self.max_output_blob_bytes > self.max_total_output_bytes:
            _fail("per-blob budget cannot exceed aggregate budget")
        _bounded_int(self.max_wall_time_ms, "budget.max_wall_time_ms", MAX_WALL_TIME_MS, positive=True)
        _bounded_int(self.max_peak_memory_bytes, "budget.max_peak_memory_bytes", MAX_PEAK_MEMORY_BYTES, positive=True)
        _bounded_int(self.max_tool_calls, "budget.max_tool_calls", MAX_TOOL_CALLS)
        _bounded_int(self.max_network_requests, "budget.max_network_requests", MAX_NETWORK_REQUESTS)

    @classmethod
    def from_dict(cls, value: object) -> "ResearchResourceBudget":
        return cls(**_exact_keys(value, cls._FIELDS, "ResearchResourceBudget"))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {name: getattr(self, name) for name in sorted(self._FIELDS)}


@dataclass(frozen=True, slots=True)
class ResearchToolPolicy:
    sandbox_policy_digest: str
    allowed_tool_ids: tuple[str, ...] = ()

    _FIELDS: ClassVar[frozenset[str]] = frozenset({"allowed_tool_ids", "sandbox_policy_digest"})

    def __post_init__(self) -> None:
        _digest(self.sandbox_policy_digest, "tool_policy.sandbox_policy_digest")
        if type(self.allowed_tool_ids) is not tuple or len(self.allowed_tool_ids) > 256:
            _fail("tool_policy.allowed_tool_ids must be a bounded tuple")
        for index, item in enumerate(self.allowed_tool_ids):
            _token(item, f"tool_policy.allowed_tool_ids[{index}]")
        if self.allowed_tool_ids != tuple(sorted(set(self.allowed_tool_ids))):
            _fail("tool IDs must be sorted and unique")

    @classmethod
    def from_dict(cls, value: object) -> "ResearchToolPolicy":
        raw = _exact_keys(value, cls._FIELDS, "ResearchToolPolicy")
        tools = _wire_array(raw["allowed_tool_ids"], "allowed_tool_ids", 256)
        return cls(raw["sandbox_policy_digest"], tuple(tools))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {"allowed_tool_ids": list(self.allowed_tool_ids), "sandbox_policy_digest": self.sandbox_policy_digest}


@dataclass(frozen=True, slots=True)
class ResearchNetworkPolicy:
    mode: str = "disabled"
    allowed_hosts: tuple[str, ...] = ()

    _FIELDS: ClassVar[frozenset[str]] = frozenset({"allowed_hosts", "mode"})

    def __post_init__(self) -> None:
        if type(self.mode) is not str or self.mode not in {
            "disabled",
            "allowlist",
            "unrestricted",
        }:
            _fail(
                "network_policy.mode must be disabled, allowlist, or unrestricted"
            )
        if type(self.allowed_hosts) is not tuple or len(self.allowed_hosts) > 256:
            _fail("network_policy.allowed_hosts must be a bounded tuple")
        for index, host in enumerate(self.allowed_hosts):
            _label(host, f"network_policy.allowed_hosts[{index}]")
            if _HOST.fullmatch(host) is None:
                _fail("network allowlist entries must be canonical lowercase DNS host names")
        if self.allowed_hosts != tuple(sorted(set(self.allowed_hosts))):
            _fail("network hosts must be sorted and unique")
        if self.mode == "allowlist":
            if not self.allowed_hosts:
                _fail("allowlist network requires hosts")
        elif self.allowed_hosts:
            _fail("only allowlist network may name hosts")

    @classmethod
    def from_dict(cls, value: object) -> "ResearchNetworkPolicy":
        raw = _exact_keys(value, cls._FIELDS, "ResearchNetworkPolicy")
        hosts = _wire_array(raw["allowed_hosts"], "allowed_hosts", 256)
        return cls(raw["mode"], tuple(hosts))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {"allowed_hosts": list(self.allowed_hosts), "mode": self.mode}


@dataclass(frozen=True, slots=True)
class ResearchNodeEnvelope:
    node_id: str
    frontier_digest: str
    target_digest: str
    context_digests: tuple[str, ...]
    instruction: str
    budget: ResearchResourceBudget
    tool_policy: ResearchToolPolicy
    network_policy: ResearchNetworkPolicy
    schema_version: int = SCHEMA_VERSION
    profile: str = RESEARCH_NODE_PROFILE
    producer_trust: str = UNTRUSTED_WORKER
    authority_effect: str = NO_AUTHORITY
    authority: bool = False
    core_records_created: bool = False
    claim_status: None = None

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"authority", "authority_effect", "budget", "claim_status", "context_digests", "core_records_created", "frontier_digest", "instruction", "network_policy", "node_id", "producer_trust", "profile", "schema_version", "target_digest", "tool_policy"}
    )

    def __post_init__(self) -> None:
        _token(self.node_id, "ResearchNodeEnvelope.node_id")
        _digest(self.frontier_digest, "ResearchNodeEnvelope.frontier_digest")
        _digest(self.target_digest, "ResearchNodeEnvelope.target_digest")
        _digest_tuple(self.context_digests, "ResearchNodeEnvelope.context_digests", maximum=MAX_CONTEXT_DIGESTS)
        _utf8_size(self.instruction, "ResearchNodeEnvelope.instruction", MAX_INSTRUCTION_BYTES)
        for value, expected, label in (
            (self.budget, ResearchResourceBudget, "budget"),
            (self.tool_policy, ResearchToolPolicy, "tool_policy"),
            (self.network_policy, ResearchNetworkPolicy, "network_policy"),
        ):
            if type(value) is not expected:
                _fail(f"ResearchNodeEnvelope.{label} has wrong type")
            value.__post_init__()
        if not self.tool_policy.allowed_tool_ids and self.budget.max_tool_calls != 0:
            _fail("a node with no tools must have a zero tool-call budget")
        if self.network_policy.mode == "disabled" and self.budget.max_network_requests != 0:
            _fail("a network-disabled node must have a zero network-request budget")
        _version(self.schema_version, "ResearchNodeEnvelope.schema_version")
        if self.profile != RESEARCH_NODE_PROFILE or self.producer_trust != UNTRUSTED_WORKER or self.authority_effect != NO_AUTHORITY:
            _fail("ResearchNodeEnvelope authority/profile constants changed")
        _false(self.authority, "ResearchNodeEnvelope.authority")
        _false(self.core_records_created, "ResearchNodeEnvelope.core_records_created")
        _none(self.claim_status, "ResearchNodeEnvelope.claim_status")

    @classmethod
    def from_dict(cls, value: object) -> "ResearchNodeEnvelope":
        raw = _exact_keys(value, cls._FIELDS, "ResearchNodeEnvelope")
        contexts = _wire_array(raw["context_digests"], "context_digests", MAX_CONTEXT_DIGESTS)
        return cls(
            node_id=raw["node_id"], frontier_digest=raw["frontier_digest"], target_digest=raw["target_digest"],
            context_digests=tuple(contexts), instruction=raw["instruction"],
            budget=ResearchResourceBudget.from_dict(raw["budget"]), tool_policy=ResearchToolPolicy.from_dict(raw["tool_policy"]),
            network_policy=ResearchNetworkPolicy.from_dict(raw["network_policy"]), schema_version=raw["schema_version"],
            profile=raw["profile"], producer_trust=raw["producer_trust"], authority_effect=raw["authority_effect"],
            authority=raw["authority"], core_records_created=raw["core_records_created"], claim_status=raw["claim_status"],
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ResearchNodeEnvelope":
        return cls.from_dict(_decode_wire(payload, "ResearchNodeEnvelope"))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority, "authority_effect": self.authority_effect, "budget": self.budget.to_dict(),
            "claim_status": self.claim_status, "context_digests": list(self.context_digests), "core_records_created": self.core_records_created,
            "frontier_digest": self.frontier_digest, "instruction": self.instruction, "network_policy": self.network_policy.to_dict(),
            "node_id": self.node_id, "producer_trust": self.producer_trust, "profile": self.profile, "schema_version": self.schema_version,
            "target_digest": self.target_digest, "tool_policy": self.tool_policy.to_dict(),
        }

    def to_bytes(self) -> bytes:
        return _encode_wire(self.to_dict(), "ResearchNodeEnvelope")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    def proofgraph_records(self) -> tuple[()]:
        return ()


@dataclass(frozen=True, slots=True)
class ResearchOutputBlob:
    media_type: str
    payload: bytes
    payload_digest: str
    size_bytes: int

    _FIELDS: ClassVar[frozenset[str]] = frozenset({"media_type", "payload_base64", "payload_digest", "size_bytes"})

    def __post_init__(self) -> None:
        _label(self.media_type, "ResearchOutputBlob.media_type")
        if type(self.payload) is not bytes or len(self.payload) > MAX_OUTPUT_BLOB_BYTES:
            _fail("ResearchOutputBlob.payload is outside its byte cap")
        _digest(self.payload_digest, "ResearchOutputBlob.payload_digest")
        if self.payload_digest != sha256_digest(self.payload) or type(self.size_bytes) is not int or self.size_bytes != len(self.payload):
            _fail("ResearchOutputBlob byte identity does not match its payload")

    @classmethod
    def capture(cls, media_type: str, payload: bytes) -> "ResearchOutputBlob":
        if type(payload) is not bytes:
            _fail("worker output payload must be exact bytes")
        return cls(media_type, payload, sha256_digest(payload), len(payload))

    @classmethod
    def from_dict(cls, value: object) -> "ResearchOutputBlob":
        raw = _exact_keys(value, cls._FIELDS, "ResearchOutputBlob")
        encoded = raw["payload_base64"]
        if type(encoded) is not str:
            _fail("ResearchOutputBlob.payload_base64 must be a string")
        size_bytes = _bounded_int(
            raw["size_bytes"],
            "ResearchOutputBlob.size_bytes",
            MAX_OUTPUT_BLOB_BYTES,
        )
        expected_encoded_length = 4 * ((size_bytes + 2) // 3)
        if (
            len(encoded) > MAX_OUTPUT_BLOB_BASE64_CHARS
            or len(encoded) != expected_encoded_length
        ):
            _fail("ResearchOutputBlob base64 length differs from its declared size")
        try:
            payload = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ResearchSchemaError("ResearchOutputBlob has invalid base64") from exc
        if base64.b64encode(payload).decode("ascii") != encoded:
            _fail("ResearchOutputBlob base64 is not canonical")
        return cls(raw["media_type"], payload, raw["payload_digest"], size_bytes)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {"media_type": self.media_type, "payload_base64": base64.b64encode(self.payload).decode("ascii"), "payload_digest": self.payload_digest, "size_bytes": self.size_bytes}


@dataclass(frozen=True, slots=True)
class ResearchSubmission:
    node_envelope_digest: str
    worker_identity_digest: str
    outputs: tuple[ResearchOutputBlob, ...]
    dependency_digests: tuple[str, ...] = ()
    claimed_scope_digest: str | None = None
    intended_relation: str | None = None
    schema_version: int = SCHEMA_VERSION
    profile: str = RESEARCH_SUBMISSION_PROFILE
    producer_trust: str = UNTRUSTED_WORKER
    authority_effect: str = NO_AUTHORITY
    authority: bool = False
    core_records_created: bool = False
    claim_status: None = None

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"authority", "authority_effect", "claimed_scope_digest", "claim_status", "core_records_created", "dependency_digests", "intended_relation", "node_envelope_digest", "outputs", "producer_trust", "profile", "schema_version", "worker_identity_digest"}
    )

    def __post_init__(self) -> None:
        _digest(self.node_envelope_digest, "ResearchSubmission.node_envelope_digest")
        _digest(self.worker_identity_digest, "ResearchSubmission.worker_identity_digest")
        if type(self.outputs) is not tuple or not self.outputs or len(self.outputs) > MAX_OUTPUT_BLOBS:
            _fail("ResearchSubmission.outputs must be a nonempty bounded tuple")
        if any(type(item) is not ResearchOutputBlob for item in self.outputs):
            _fail("ResearchSubmission.outputs has a wrong item type")
        for item in self.outputs:
            item.__post_init__()
        if sum(item.size_bytes for item in self.outputs) > MAX_TOTAL_OUTPUT_BYTES:
            _fail("ResearchSubmission exceeds the aggregate output cap")
        _digest_tuple(self.dependency_digests, "ResearchSubmission.dependency_digests", maximum=MAX_CONTEXT_DIGESTS)
        if self.claimed_scope_digest is not None:
            _digest(self.claimed_scope_digest, "ResearchSubmission.claimed_scope_digest")
        if self.intended_relation is not None:
            _label(self.intended_relation, "ResearchSubmission.intended_relation")
        _version(self.schema_version, "ResearchSubmission.schema_version")
        if self.profile != RESEARCH_SUBMISSION_PROFILE or self.producer_trust != UNTRUSTED_WORKER or self.authority_effect != NO_AUTHORITY:
            _fail("ResearchSubmission authority/profile constants changed")
        _false(self.authority, "ResearchSubmission.authority")
        _false(self.core_records_created, "ResearchSubmission.core_records_created")
        _none(self.claim_status, "ResearchSubmission.claim_status")

    def require_for(self, envelope: ResearchNodeEnvelope) -> None:
        if type(envelope) is not ResearchNodeEnvelope:
            _fail("submission envelope has wrong type")
        envelope.__post_init__()
        self.__post_init__()
        if self.node_envelope_digest != envelope.payload_digest:
            _fail("submission is bound to another node envelope")
        if len(self.outputs) > envelope.budget.max_output_blobs:
            _fail("submission exceeds the node output-count budget")
        if any(item.size_bytes > envelope.budget.max_output_blob_bytes for item in self.outputs):
            _fail("submission exceeds the node per-blob budget")
        if sum(item.size_bytes for item in self.outputs) > envelope.budget.max_total_output_bytes:
            _fail("submission exceeds the node aggregate-output budget")

    @classmethod
    def from_dict(cls, value: object) -> "ResearchSubmission":
        raw = _exact_keys(value, cls._FIELDS, "ResearchSubmission")
        outputs = _wire_array(raw["outputs"], "outputs", MAX_OUTPUT_BLOBS)
        declared_total = 0
        for index, item in enumerate(outputs):
            output = _exact_keys(
                item, ResearchOutputBlob._FIELDS, f"ResearchSubmission.outputs[{index}]"
            )
            declared_total += _bounded_int(
                output["size_bytes"],
                f"ResearchSubmission.outputs[{index}].size_bytes",
                MAX_OUTPUT_BLOB_BYTES,
            )
            if declared_total > MAX_TOTAL_OUTPUT_BYTES:
                _fail("ResearchSubmission declared outputs exceed the aggregate byte cap")
        dependencies = _wire_array(raw["dependency_digests"], "dependency_digests", MAX_CONTEXT_DIGESTS)
        return cls(
            node_envelope_digest=raw["node_envelope_digest"], worker_identity_digest=raw["worker_identity_digest"],
            outputs=tuple(ResearchOutputBlob.from_dict(item) for item in outputs), dependency_digests=tuple(dependencies),
            claimed_scope_digest=raw["claimed_scope_digest"], intended_relation=raw["intended_relation"], schema_version=raw["schema_version"],
            profile=raw["profile"], producer_trust=raw["producer_trust"], authority_effect=raw["authority_effect"],
            authority=raw["authority"], core_records_created=raw["core_records_created"], claim_status=raw["claim_status"],
        )

    @classmethod
    def from_bytes(cls, payload: bytes, *, envelope: ResearchNodeEnvelope | None = None) -> "ResearchSubmission":
        result = cls.from_dict(_decode_wire(payload, "ResearchSubmission"))
        if envelope is not None:
            result.require_for(envelope)
        return result

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority": self.authority, "authority_effect": self.authority_effect, "claimed_scope_digest": self.claimed_scope_digest,
            "claim_status": self.claim_status, "core_records_created": self.core_records_created, "dependency_digests": list(self.dependency_digests),
            "intended_relation": self.intended_relation, "node_envelope_digest": self.node_envelope_digest,
            "outputs": [item.to_dict() for item in self.outputs], "producer_trust": self.producer_trust, "profile": self.profile,
            "schema_version": self.schema_version, "worker_identity_digest": self.worker_identity_digest,
        }

    def to_bytes(self) -> bytes:
        return _encode_wire(self.to_dict(), "ResearchSubmission")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    def proofgraph_records(self) -> tuple[()]:
        return ()


RawWorkerOutputs = tuple[tuple[str, bytes], ...]


@runtime_checkable
class ResearchWorker(Protocol):
    """Vendor-neutral worker: returned bytes are opaque until framework wrapping."""

    def __call__(self, envelope: ResearchNodeEnvelope) -> RawWorkerOutputs: ...


def wrap_worker_outputs(
    envelope: ResearchNodeEnvelope,
    worker_identity_digest: str,
    outputs: RawWorkerOutputs,
    *,
    claimed_scope_digest: str | None = None,
    intended_relation: str | None = None,
    dependency_digests: tuple[str, ...] = (),
) -> ResearchSubmission:
    """Snapshot arbitrary returned bytes without interpreting their contents."""

    if type(envelope) is not ResearchNodeEnvelope:
        _fail("envelope has wrong type")
    envelope.__post_init__()
    _digest(worker_identity_digest, "worker_identity_digest")
    if type(outputs) is not tuple or not outputs or len(outputs) > envelope.budget.max_output_blobs:
        _fail("worker outputs must be a nonempty tuple within the node budget")
    captured: list[ResearchOutputBlob] = []
    for index, item in enumerate(outputs):
        if type(item) is not tuple or len(item) != 2:
            _fail(f"worker output {index} must be an exact (media_type, bytes) tuple")
        media_type, payload = item
        captured.append(ResearchOutputBlob.capture(media_type, payload))
    submission = ResearchSubmission(
        node_envelope_digest=envelope.payload_digest,
        worker_identity_digest=worker_identity_digest,
        outputs=tuple(captured),
        dependency_digests=dependency_digests,
        claimed_scope_digest=claimed_scope_digest,
        intended_relation=intended_relation,
    )
    submission.require_for(envelope)
    return submission


@dataclass(frozen=True, slots=True)
class ResearchNodeTelemetry:
    node_envelope_digest: str
    worker_identity_digest: str
    outcome: str
    submission_digest: str | None
    diagnostic: str
    measurement_state: str
    wall_time_ms: int | None
    peak_memory_bytes: int | None
    tool_calls: int | None
    network_requests: int | None
    schema_version: int = SCHEMA_VERSION
    profile: str = RESEARCH_TELEMETRY_PROFILE
    authority: bool = False
    core_records_created: bool = False
    claim_status: None = None

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"authority", "claim_status", "core_records_created", "diagnostic", "measurement_state", "network_requests", "node_envelope_digest", "outcome", "peak_memory_bytes", "profile", "schema_version", "submission_digest", "tool_calls", "wall_time_ms", "worker_identity_digest"}
    )

    def __post_init__(self) -> None:
        _digest(self.node_envelope_digest, "ResearchNodeTelemetry.node_envelope_digest")
        _digest(self.worker_identity_digest, "ResearchNodeTelemetry.worker_identity_digest")
        if type(self.outcome) is not str or self.outcome not in {"submitted", "inconclusive", "failed"}:
            _fail("ResearchNodeTelemetry.outcome is unsupported")
        if self.submission_digest is not None:
            _digest(self.submission_digest, "ResearchNodeTelemetry.submission_digest")
        if (self.outcome == "submitted") != (self.submission_digest is not None):
            _fail("only submitted telemetry may bind a submission digest")
        _utf8_size(self.diagnostic, "ResearchNodeTelemetry.diagnostic", MAX_DIAGNOSTIC_BYTES)
        # Budget-exceeded states preserve observed values without making an
        # ordinary measured record a policy-violation escape hatch.  The exact
        # envelope-relative classification is checked below in ``require_for``.
        if type(self.measurement_state) is not str or self.measurement_state not in {
            "measured",
            "measured_budget_exceeded",
            "partially_measured_budget_exceeded",
            "partially_measured_external_import",
            "unmeasured_external_import",
        }:
            _fail("ResearchNodeTelemetry.measurement_state is unsupported")
        counters = (
            (self.wall_time_ms, "telemetry.wall_time_ms", MAX_WALL_TIME_MS),
            (self.peak_memory_bytes, "telemetry.peak_memory_bytes", MAX_PEAK_MEMORY_BYTES),
            (self.tool_calls, "telemetry.tool_calls", MAX_TOOL_CALLS),
            (self.network_requests, "telemetry.network_requests", MAX_NETWORK_REQUESTS),
        )
        if self.measurement_state in {
            "measured",
            "measured_budget_exceeded",
        }:
            for value, label, maximum in counters:
                _bounded_int(value, label, maximum)
        elif self.measurement_state in {
            "partially_measured_budget_exceeded",
            "partially_measured_external_import",
        }:
            present = 0
            for value, label, maximum in counters:
                if value is not None:
                    _bounded_int(value, label, maximum)
                    present += 1
            if present == 0 or present == len(counters):
                _fail(
                    "partially measured external telemetry must have both "
                    "measured and unmeasured counters"
                )
        elif any(value is not None for value, _, _ in counters):
            _fail("unmeasured external telemetry counters must all be null")
        _version(self.schema_version, "ResearchNodeTelemetry.schema_version")
        if self.profile != RESEARCH_TELEMETRY_PROFILE:
            _fail("ResearchNodeTelemetry.profile changed")
        _false(self.authority, "ResearchNodeTelemetry.authority")
        _false(self.core_records_created, "ResearchNodeTelemetry.core_records_created")
        _none(self.claim_status, "ResearchNodeTelemetry.claim_status")

    def require_for(self, envelope: ResearchNodeEnvelope, submission: ResearchSubmission | None) -> None:
        if type(envelope) is not ResearchNodeEnvelope:
            _fail("telemetry envelope has wrong type")
        if submission is not None and type(submission) is not ResearchSubmission:
            _fail("telemetry submission has wrong type")
        envelope.__post_init__()
        self.__post_init__()
        if self.node_envelope_digest != envelope.payload_digest:
            _fail("telemetry is bound to another envelope")
        compute_exceeded = (
            self.wall_time_ms is not None
            and self.wall_time_ms > envelope.budget.max_wall_time_ms
        ) or (
            self.peak_memory_bytes is not None
            and self.peak_memory_bytes > envelope.budget.max_peak_memory_bytes
        )
        tool_or_network_exceeded = (
            self.tool_calls is not None
            and self.tool_calls > envelope.budget.max_tool_calls
        ) or (
            self.network_requests is not None
            and self.network_requests > envelope.budget.max_network_requests
        )
        budget_exceeded = compute_exceeded or tool_or_network_exceeded
        declared_exceeded = self.measurement_state in {
            "measured_budget_exceeded",
            "partially_measured_budget_exceeded",
        }
        if declared_exceeded and not budget_exceeded:
            _fail("budget-exceeded telemetry is within the node budget")
        if (
            not declared_exceeded
            and self.measurement_state != "unmeasured_external_import"
        ):
            if compute_exceeded:
                _fail("telemetry exceeds the node compute budget")
            if tool_or_network_exceeded:
                _fail("telemetry exceeds the node tool/network budget")
        expected = None if submission is None else submission.payload_digest
        if self.submission_digest != expected:
            _fail("telemetry submission binding differs")
        if submission is not None:
            submission.require_for(envelope)
            if self.worker_identity_digest != submission.worker_identity_digest:
                _fail("telemetry worker identity differs")

    @classmethod
    def from_dict(cls, value: object) -> "ResearchNodeTelemetry":
        return cls(**_exact_keys(value, cls._FIELDS, "ResearchNodeTelemetry"))

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ResearchNodeTelemetry":
        return cls.from_dict(_decode_wire(payload, "ResearchNodeTelemetry"))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {name: getattr(self, name) for name in sorted(self._FIELDS)}

    def to_bytes(self) -> bytes:
        return _encode_wire(self.to_dict(), "ResearchNodeTelemetry")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class ResearchTranscriptEntry:
    sequence: int
    envelope: ResearchNodeEnvelope
    submission: ResearchSubmission | None
    telemetry: ResearchNodeTelemetry

    _FIELDS: ClassVar[frozenset[str]] = frozenset({"envelope", "sequence", "submission", "telemetry"})

    def __post_init__(self) -> None:
        _bounded_int(self.sequence, "ResearchTranscriptEntry.sequence", MAX_TRANSCRIPT_ENTRIES - 1)
        if type(self.envelope) is not ResearchNodeEnvelope or type(self.telemetry) is not ResearchNodeTelemetry:
            _fail("ResearchTranscriptEntry has a wrong nested type")
        if self.submission is not None and type(self.submission) is not ResearchSubmission:
            _fail("ResearchTranscriptEntry.submission has a wrong type")
        self.telemetry.require_for(self.envelope, self.submission)

    @classmethod
    def from_dict(cls, value: object) -> "ResearchTranscriptEntry":
        raw = _exact_keys(value, cls._FIELDS, "ResearchTranscriptEntry")
        return cls(raw["sequence"], ResearchNodeEnvelope.from_dict(raw["envelope"]), None if raw["submission"] is None else ResearchSubmission.from_dict(raw["submission"]), ResearchNodeTelemetry.from_dict(raw["telemetry"]))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {"envelope": self.envelope.to_dict(), "sequence": self.sequence, "submission": None if self.submission is None else self.submission.to_dict(), "telemetry": self.telemetry.to_dict()}


@dataclass(frozen=True, slots=True)
class ResearchTranscript:
    transcript_id: str
    entries: tuple[ResearchTranscriptEntry, ...] = ()
    schema_version: int = SCHEMA_VERSION
    profile: str = RESEARCH_TRANSCRIPT_PROFILE
    authority: bool = False
    core_records_created: bool = False

    _FIELDS: ClassVar[frozenset[str]] = frozenset({"authority", "core_records_created", "entries", "profile", "schema_version", "transcript_id"})

    def __post_init__(self) -> None:
        _token(self.transcript_id, "ResearchTranscript.transcript_id")
        if type(self.entries) is not tuple or len(self.entries) > MAX_TRANSCRIPT_ENTRIES or any(type(item) is not ResearchTranscriptEntry for item in self.entries):
            _fail("ResearchTranscript.entries must be a bounded tuple")
        for index, entry in enumerate(self.entries):
            entry.__post_init__()
            if entry.sequence != index:
                _fail("ResearchTranscript sequences must be contiguous")
        _version(self.schema_version, "ResearchTranscript.schema_version")
        if self.profile != RESEARCH_TRANSCRIPT_PROFILE:
            _fail("ResearchTranscript.profile changed")
        _false(self.authority, "ResearchTranscript.authority")
        _false(self.core_records_created, "ResearchTranscript.core_records_created")

    def append(self, envelope: ResearchNodeEnvelope, submission: ResearchSubmission | None, telemetry: ResearchNodeTelemetry) -> "ResearchTranscript":
        entry = ResearchTranscriptEntry(len(self.entries), envelope, submission, telemetry)
        return ResearchTranscript(self.transcript_id, self.entries + (entry,))

    @classmethod
    def from_dict(cls, value: object) -> "ResearchTranscript":
        raw = _exact_keys(value, cls._FIELDS, "ResearchTranscript")
        entries = _wire_array(raw["entries"], "entries", MAX_TRANSCRIPT_ENTRIES)
        return cls(raw["transcript_id"], tuple(ResearchTranscriptEntry.from_dict(item) for item in entries), raw["schema_version"], raw["profile"], raw["authority"], raw["core_records_created"])

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ResearchTranscript":
        return cls.from_dict(_decode_wire(payload, "ResearchTranscript"))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {"authority": self.authority, "core_records_created": self.core_records_created, "entries": [item.to_dict() for item in self.entries], "profile": self.profile, "schema_version": self.schema_version, "transcript_id": self.transcript_id}

    def to_bytes(self) -> bytes:
        return _encode_wire(self.to_dict(), "ResearchTranscript")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    def export_records(self) -> tuple[bytes, ...]:
        """Export deterministic, explicitly non-core digest-only entry records."""

        self.__post_init__()
        records: list[bytes] = []
        for entry in self.entries:
            records.append(canonical_json_bytes({
                "authority": False,
                "core_record": False,
                "envelope_digest": entry.envelope.payload_digest,
                "outcome": entry.telemetry.outcome,
                "record_profile": "proofgraph.research.transcript-entry/1",
                "schema_version": SCHEMA_VERSION,
                "sequence": entry.sequence,
                "submission_digest": None if entry.submission is None else entry.submission.payload_digest,
                "telemetry_digest": entry.telemetry.payload_digest,
                "transcript_id": self.transcript_id,
            }))
        return tuple(records)

    def proofgraph_records(self) -> tuple[()]:
        return ()


__all__ = [
    "MAX_CONTEXT_DIGESTS", "MAX_INSTRUCTION_BYTES", "MAX_OUTPUT_BLOBS", "MAX_OUTPUT_BLOB_BYTES",
    "MAX_TOTAL_OUTPUT_BYTES", "MAX_TRANSCRIPT_ENTRIES", "NO_AUTHORITY", "RawWorkerOutputs",
    "ResearchNetworkPolicy", "ResearchNodeEnvelope", "ResearchNodeTelemetry", "ResearchOutputBlob",
    "ResearchResourceBudget", "ResearchSchemaError", "ResearchSubmission", "ResearchToolPolicy",
    "ResearchTranscript", "ResearchTranscriptEntry", "ResearchWorker", "UNTRUSTED_WORKER", "wrap_worker_outputs",
]
