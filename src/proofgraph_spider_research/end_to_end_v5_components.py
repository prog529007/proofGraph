"""Deterministic coordination nodes for the decomposed FourTwos v5 DAG.

The decomposition node publishes the frozen obligation inventory after the v4
front half. The final-audit node resolves the same frozen manifest, the exact
campaign descriptor, the five semantically ordered pre-assembly receipts, the
assembly receipt, and the skeptic output. Both nodes are authority-inert:
their byte-exact checks coordinate research artifacts but create no theorem
status or ProofGraph closure.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchSubmission,
    ResearchToolPolicy,
)
from proofgraph.storage import ContentAddressedStore
from proofgraph_research.models import (
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCheckVerdict,
)
from proofgraph_sat.errors import SATError
from proofgraph_sat.wire import (
    CanonicalJSONLimits,
    decode_canonical_object,
    require_exact_keys,
)

from .end_to_end_v5_wire import (
    FOUR_TWOS_V5_ASSEMBLY_SPEC,
    FOUR_TWOS_V5_OBLIGATION_MANIFEST,
    FOUR_TWOS_V5_PREASSEMBLY_SPECS,
    CheckedLeanModuleManifest,
    FourTwosV5ObligationManifest,
)


class FourTwosV5ComponentError(ValueError):
    """A deterministic v5 coordination node is malformed."""


V5_DECOMPOSE_ACTION_KIND: Final[str] = "decompose-four-twos-v5"
V5_FINAL_AUDIT_ACTION_KIND: Final[str] = "audit-four-twos-v5"
V5_COMPONENT_ACTION_KINDS: Final[frozenset[str]] = frozenset(
    {V5_DECOMPOSE_ACTION_KIND, V5_FINAL_AUDIT_ACTION_KIND}
)

V5_DECOMPOSE_CAPABILITY: Final[str] = "check-decompose-four-twos-v5"
V5_FINAL_AUDIT_CAPABILITY: Final[str] = "check-audit-four-twos-v5"

V5_DECOMPOSITION_REQUEST_PROFILE: Final[str] = (
    "proofgraph.spiders.research/four-twos-v5-decomposition-request@1"
)
V5_DECOMPOSITION_REPORT_PROFILE: Final[str] = (
    "proofgraph.spiders.research/four-twos-v5-decomposition@1"
)
V5_DECOMPOSITION_REPORT_TYPE: Final[str] = (
    "proofgraph.spiders.research/FourTwosV5DecompositionReport@1"
)
V5_FINAL_AUDIT_REQUEST_TYPE: Final[str] = (
    "proofgraph.spiders.research/FourTwosV5FinalAuditRequest@1"
)
V5_FINAL_AUDIT_REPORT_TYPE: Final[str] = (
    "proofgraph.spiders.research/FourTwosV5FinalAuditReport@1"
)

V5_DECOMPOSITION_REPORT_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.four-twos-v5-decomposition+json"
)
V5_DECOMPOSITION_REQUEST_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.four-twos-v5-decomposition-request+json"
)
V5_FINAL_AUDIT_REQUEST_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.four-twos-v5-final-audit-request+json"
)
V5_FINAL_AUDIT_REPORT_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.four-twos-v5-final-audit+json"
)

V5_COMPONENT_MAX_WIRE_BYTES: Final[int] = 1 << 20
V5_PREASSEMBLY_RECEIPT_COUNT: Final[int] = len(
    FOUR_TWOS_V5_PREASSEMBLY_SPECS
)
V5_CHECKED_RECEIPT_COUNT: Final[int] = V5_PREASSEMBLY_RECEIPT_COUNT + 1

_WIRE_LIMITS: Final[CanonicalJSONLimits] = CanonicalJSONLimits(
    max_payload_bytes=V5_COMPONENT_MAX_WIRE_BYTES,
    max_depth=4,
    max_integer_digits=2,
)

_SOURCE_DIGEST: Final[str] = sha256_digest(Path(__file__).read_bytes())

_DECOMPOSITION_REQUEST_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "falsification_payload_digest",
        "obligation_manifest_digest",
        "profile",
        "schema_version",
        "selected_task_claim_digest",
    }
)
_DECOMPOSITION_REPORT_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "authoritative_status_created",
        "authority_effect",
        "closure_created",
        "falsification_payload_digest",
        "obligation_manifest_digest",
        "ordered_obligation_spec_digests",
        "profile",
        "schema_version",
        "selected_task_claim_digest",
        "type",
        "universal_claim_created",
    }
)
_FINAL_AUDIT_REQUEST_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "assembly_receipt_digest",
        "authoritative_status_created",
        "authority_effect",
        "campaign_descriptor_digest",
        "closure_created",
        "obligation_manifest_digest",
        "preassembly_receipt_digests",
        "schema_version",
        "skeptic_payload_digest",
        "type",
        "universal_claim_created",
    }
)
_FINAL_AUDIT_REPORT_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "authoritative_status_created",
        "authority_effect",
        "checked_receipt_digests",
        "closure_created",
        "ready_for_certification",
        "request_payload_digest",
        "schema_version",
        "type",
        "universal_claim_created",
    }
)


def _fail(message: str) -> None:
    raise FourTwosV5ComponentError(message)


def _digest(value: object, label: str) -> str:
    if type(value) is not str:
        _fail(f"{label} is not a digest")
    try:
        return validate_digest(value)
    except (TypeError, ValueError) as exc:
        raise FourTwosV5ComponentError(f"{label} is not a digest") from exc


def _action_kind(value: object) -> str:
    if type(value) is not str or value not in V5_COMPONENT_ACTION_KINDS:
        _fail("unknown v5 component action kind")
    return value


def _capability(action_kind: str) -> str:
    selected = _action_kind(action_kind)
    return (
        V5_DECOMPOSE_CAPABILITY
        if selected == V5_DECOMPOSE_ACTION_KIND
        else V5_FINAL_AUDIT_CAPABILITY
    )


def _require_constants(
    value: Mapping[str, Any], expected: Mapping[str, object], *, label: str
) -> None:
    for field_name, expected_value in expected.items():
        actual = value[field_name]
        if type(actual) is not type(expected_value) or actual != expected_value:
            _fail(f"{label} constants changed")


def _decode_record(
    payload: bytes, *, fields: frozenset[str], label: str
) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= V5_COMPONENT_MAX_WIRE_BYTES:
        _fail(f"{label} bytes are outside their bound")
    try:
        value = decode_canonical_object(payload, label=label, limits=_WIRE_LIMITS)
        require_exact_keys(value, fields, label=label)
    except (SATError, TypeError, ValueError) as exc:
        raise FourTwosV5ComponentError(str(exc)) from exc
    return value


def _exact_inputs(
    envelope: ResearchNodeEnvelope,
    resolved_inputs: Mapping[str, bytes],
) -> dict[str, bytes]:
    if type(envelope) is not ResearchNodeEnvelope:
        _fail("v5 component envelope has wrong type")
    envelope.__post_init__()
    required = {envelope.target_digest, *envelope.context_digests}
    if not isinstance(resolved_inputs, Mapping) or set(resolved_inputs) != required:
        _fail("v5 component inputs differ from its exact envelope")
    result = dict(resolved_inputs)
    for digest_value, payload in result.items():
        if type(payload) is not bytes or sha256_digest(payload) != digest_value:
            _fail("v5 component input differs from its digest")
    return result


def _exact_unique_digests(
    values: object, *, expected_count: int, label: str
) -> tuple[str, ...]:
    if type(values) is not tuple or len(values) != expected_count:
        _fail(f"{label} must contain exactly {expected_count} digests")
    result = tuple(
        _digest(item, f"{label}[{index}]") for index, item in enumerate(values)
    )
    if len(result) != len(set(result)):
        _fail(f"{label} must be duplicate-free")
    return result


def _wire_digest_tuple(
    value: object, *, expected_count: int, label: str
) -> tuple[str, ...]:
    if type(value) is not list:
        _fail(f"{label} must be an array")
    return _exact_unique_digests(
        tuple(value), expected_count=expected_count, label=label
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class V5DecompositionRequest:
    """Exact handoff from the v4 front half to the frozen v5 DAG."""

    obligation_manifest_digest: str
    falsification_payload_digest: str
    selected_task_claim_digest: str

    def __post_init__(self) -> None:
        identities = (
            _digest(self.obligation_manifest_digest, "obligation manifest"),
            _digest(self.falsification_payload_digest, "falsification"),
            _digest(self.selected_task_claim_digest, "selected task claim"),
        )
        if self.obligation_manifest_digest != (
            FOUR_TWOS_V5_OBLIGATION_MANIFEST.payload_digest
        ):
            _fail("v5 decomposition request names another manifest")
        if len(set(identities)) != len(identities):
            _fail("v5 decomposition request aliases semantic input roles")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "falsification_payload_digest": self.falsification_payload_digest,
            "obligation_manifest_digest": self.obligation_manifest_digest,
            "profile": V5_DECOMPOSITION_REQUEST_PROFILE,
            "schema_version": 1,
            "selected_task_claim_digest": self.selected_task_claim_digest,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "V5DecompositionRequest":
        value = _decode_record(
            payload,
            fields=_DECOMPOSITION_REQUEST_FIELDS,
            label="v5 decomposition request",
        )
        _require_constants(
            value,
            {
                "profile": V5_DECOMPOSITION_REQUEST_PROFILE,
                "schema_version": 1,
            },
            label="v5 decomposition request",
        )
        result = cls(
            obligation_manifest_digest=value["obligation_manifest_digest"],
            falsification_payload_digest=value["falsification_payload_digest"],
            selected_task_claim_digest=value["selected_task_claim_digest"],
        )
        if result.to_bytes() != payload:
            _fail("v5 decomposition request is not canonical")
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class V5DecompositionReport:
    """Frozen ordered obligation inventory; never a mathematical conclusion."""

    obligation_manifest_digest: str
    falsification_payload_digest: str
    selected_task_claim_digest: str

    @property
    def ordered_obligation_spec_digests(self) -> tuple[str, ...]:
        return tuple(
            item.payload_digest
            for item in (
                *FOUR_TWOS_V5_PREASSEMBLY_SPECS,
                FOUR_TWOS_V5_ASSEMBLY_SPEC,
            )
        )

    def __post_init__(self) -> None:
        V5DecompositionRequest(
            obligation_manifest_digest=self.obligation_manifest_digest,
            falsification_payload_digest=self.falsification_payload_digest,
            selected_task_claim_digest=self.selected_task_claim_digest,
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authoritative_status_created": False,
            "authority_effect": "none",
            "closure_created": False,
            "falsification_payload_digest": self.falsification_payload_digest,
            "obligation_manifest_digest": self.obligation_manifest_digest,
            "ordered_obligation_spec_digests": list(
                self.ordered_obligation_spec_digests
            ),
            "profile": V5_DECOMPOSITION_REPORT_PROFILE,
            "schema_version": 1,
            "selected_task_claim_digest": self.selected_task_claim_digest,
            "type": V5_DECOMPOSITION_REPORT_TYPE,
            "universal_claim_created": False,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "V5DecompositionReport":
        value = _decode_record(
            payload,
            fields=_DECOMPOSITION_REPORT_FIELDS,
            label="v5 decomposition report",
        )
        _require_constants(
            value,
            {
                "authoritative_status_created": False,
                "authority_effect": "none",
                "closure_created": False,
                "profile": V5_DECOMPOSITION_REPORT_PROFILE,
                "schema_version": 1,
                "type": V5_DECOMPOSITION_REPORT_TYPE,
                "universal_claim_created": False,
            },
            label="v5 decomposition report",
        )
        ordered = value["ordered_obligation_spec_digests"]
        if type(ordered) is not list or any(type(item) is not str for item in ordered):
            _fail("v5 decomposition report obligation inventory is not an array")
        result = cls(
            obligation_manifest_digest=value["obligation_manifest_digest"],
            falsification_payload_digest=value["falsification_payload_digest"],
            selected_task_claim_digest=value["selected_task_claim_digest"],
        )
        if tuple(ordered) != result.ordered_obligation_spec_digests:
            _fail("v5 decomposition report obligation inventory changed")
        if result.to_bytes() != payload:
            _fail("v5 decomposition report is not canonical")
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class V5FinalAuditRequest:
    """Exact semantic order and external inputs for the structural final audit."""

    campaign_descriptor_digest: str
    obligation_manifest_digest: str
    preassembly_receipt_digests: tuple[str, ...]
    assembly_receipt_digest: str
    skeptic_payload_digest: str

    def __post_init__(self) -> None:
        campaign = _digest(self.campaign_descriptor_digest, "v5 audit campaign")
        manifest = _digest(self.obligation_manifest_digest, "v5 audit manifest")
        preassembly = _exact_unique_digests(
            self.preassembly_receipt_digests,
            expected_count=V5_PREASSEMBLY_RECEIPT_COUNT,
            label="v5 preassembly receipts",
        )
        assembly = _digest(self.assembly_receipt_digest, "v5 assembly receipt")
        skeptic = _digest(self.skeptic_payload_digest, "v5 skeptic")
        if self.obligation_manifest_digest != (
            FOUR_TWOS_V5_OBLIGATION_MANIFEST.payload_digest
        ):
            _fail("v5 final audit names another obligation manifest")
        semantic_inputs = (campaign, manifest, *preassembly, assembly, skeptic)
        if len(semantic_inputs) != len(set(semantic_inputs)):
            _fail("v5 final audit aliases distinct semantic input roles")

    @property
    def ordered_receipt_digests(self) -> tuple[str, ...]:
        return (*self.preassembly_receipt_digests, self.assembly_receipt_digest)

    @property
    def context_digests(self) -> tuple[str, ...]:
        return tuple(
            sorted(
                (
                    self.campaign_descriptor_digest,
                    self.obligation_manifest_digest,
                    *self.preassembly_receipt_digests,
                    self.assembly_receipt_digest,
                    self.skeptic_payload_digest,
                )
            )
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "assembly_receipt_digest": self.assembly_receipt_digest,
            "authoritative_status_created": False,
            "authority_effect": "none",
            "campaign_descriptor_digest": self.campaign_descriptor_digest,
            "closure_created": False,
            "obligation_manifest_digest": self.obligation_manifest_digest,
            "preassembly_receipt_digests": list(
                self.preassembly_receipt_digests
            ),
            "schema_version": 1,
            "skeptic_payload_digest": self.skeptic_payload_digest,
            "type": V5_FINAL_AUDIT_REQUEST_TYPE,
            "universal_claim_created": False,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "V5FinalAuditRequest":
        value = _decode_record(
            payload,
            fields=_FINAL_AUDIT_REQUEST_FIELDS,
            label="v5 final audit request",
        )
        _require_constants(
            value,
            {
                "authoritative_status_created": False,
                "authority_effect": "none",
                "closure_created": False,
                "schema_version": 1,
                "type": V5_FINAL_AUDIT_REQUEST_TYPE,
                "universal_claim_created": False,
            },
            label="v5 final audit request",
        )
        preassembly = _wire_digest_tuple(
            value["preassembly_receipt_digests"],
            expected_count=V5_PREASSEMBLY_RECEIPT_COUNT,
            label="v5 preassembly receipts",
        )
        result = cls(
            campaign_descriptor_digest=value["campaign_descriptor_digest"],
            obligation_manifest_digest=value["obligation_manifest_digest"],
            preassembly_receipt_digests=preassembly,
            assembly_receipt_digest=value["assembly_receipt_digest"],
            skeptic_payload_digest=value["skeptic_payload_digest"],
        )
        if result.to_bytes() != payload:
            _fail("v5 final audit request is not canonical")
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class V5FinalAuditReport:
    """Exact ordered receipt inventory accepted by the structural audit."""

    request_payload_digest: str
    checked_receipt_digests: tuple[str, ...]

    def __post_init__(self) -> None:
        _digest(self.request_payload_digest, "v5 audit request")
        _exact_unique_digests(
            self.checked_receipt_digests,
            expected_count=V5_CHECKED_RECEIPT_COUNT,
            label="v5 checked receipts",
        )

    def require_for(self, request: V5FinalAuditRequest) -> None:
        if type(request) is not V5FinalAuditRequest:
            _fail("v5 audit report request has wrong type")
        request.__post_init__()
        self.__post_init__()
        if (
            self.request_payload_digest != request.payload_digest
            or self.checked_receipt_digests != request.ordered_receipt_digests
        ):
            _fail("v5 audit report differs from its exact ordered request")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authoritative_status_created": False,
            "authority_effect": "none",
            "checked_receipt_digests": list(self.checked_receipt_digests),
            "closure_created": False,
            "ready_for_certification": True,
            "request_payload_digest": self.request_payload_digest,
            "schema_version": 1,
            "type": V5_FINAL_AUDIT_REPORT_TYPE,
            "universal_claim_created": False,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "V5FinalAuditReport":
        value = _decode_record(
            payload,
            fields=_FINAL_AUDIT_REPORT_FIELDS,
            label="v5 final audit report",
        )
        _require_constants(
            value,
            {
                "authoritative_status_created": False,
                "authority_effect": "none",
                "closure_created": False,
                "ready_for_certification": True,
                "schema_version": 1,
                "type": V5_FINAL_AUDIT_REPORT_TYPE,
                "universal_claim_created": False,
            },
            label="v5 final audit report",
        )
        receipts = _wire_digest_tuple(
            value["checked_receipt_digests"],
            expected_count=V5_CHECKED_RECEIPT_COUNT,
            label="v5 checked receipts",
        )
        result = cls(
            request_payload_digest=value["request_payload_digest"],
            checked_receipt_digests=receipts,
        )
        if result.to_bytes() != payload:
            _fail("v5 final audit report is not canonical")
        return result


def _decomposition_context_digests(
    request: V5DecompositionRequest,
) -> tuple[str, ...]:
    request.__post_init__()
    return tuple(
        sorted(
            (
                request.obligation_manifest_digest,
                request.falsification_payload_digest,
            )
        )
    )


def _decomposition_report(
    envelope: ResearchNodeEnvelope, inputs: Mapping[str, bytes]
) -> V5DecompositionReport:
    request = V5DecompositionRequest.from_bytes(inputs[envelope.target_digest])
    manifest = FourTwosV5ObligationManifest.from_bytes(
        inputs[request.obligation_manifest_digest]
    )
    if manifest != FOUR_TWOS_V5_OBLIGATION_MANIFEST:
        _fail("v5 decomposition manifest bytes changed")
    if envelope.context_digests != _decomposition_context_digests(request):
        _fail("v5 decomposition inputs changed")
    return V5DecompositionReport(
        obligation_manifest_digest=request.obligation_manifest_digest,
        falsification_payload_digest=request.falsification_payload_digest,
        selected_task_claim_digest=request.selected_task_claim_digest,
    )


def _require_receipt_inventory(
    preassembly: tuple[CheckedLeanModuleManifest, ...],
    assembly: CheckedLeanModuleManifest,
) -> None:
    if len(preassembly) != V5_PREASSEMBLY_RECEIPT_COUNT:
        _fail("v5 final audit receipt inventory has another length")
    expected_specs = tuple(
        spec.payload_digest for spec in FOUR_TWOS_V5_PREASSEMBLY_SPECS
    )
    if tuple(item.obligation_spec_digest for item in preassembly) != expected_specs:
        _fail("v5 final audit preassembly receipt order is cross-spliced")
    if (
        assembly.obligation_spec_digest
        != FOUR_TWOS_V5_ASSEMBLY_SPEC.payload_digest
    ):
        _fail("v5 final audit assembly receipt is cross-spliced")
    all_receipts = (*preassembly, assembly)
    if len({item.payload_digest for item in all_receipts}) != len(all_receipts):
        _fail("v5 final audit repeats a checked module receipt")
    if len({item.toolchain_digest for item in all_receipts}) != 1:
        _fail("v5 final audit mixes Lean toolchain identities")
    if len({item.base_project_payload_digest for item in all_receipts}) != 1:
        _fail("v5 final audit mixes Lean base-project identities")


def _audit_report(
    envelope: ResearchNodeEnvelope, inputs: Mapping[str, bytes]
) -> V5FinalAuditReport:
    request = V5FinalAuditRequest.from_bytes(inputs[envelope.target_digest])
    if envelope.context_digests != request.context_digests:
        _fail("v5 final audit contexts differ from its request")
    manifest = FourTwosV5ObligationManifest.from_bytes(
        inputs[request.obligation_manifest_digest]
    )
    if manifest != FOUR_TWOS_V5_OBLIGATION_MANIFEST:
        _fail("v5 final audit manifest bytes changed")
    preassembly = tuple(
        CheckedLeanModuleManifest.from_bytes(inputs[digest_value])
        for digest_value in request.preassembly_receipt_digests
    )
    assembly = CheckedLeanModuleManifest.from_bytes(
        inputs[request.assembly_receipt_digest]
    )
    _require_receipt_inventory(preassembly, assembly)
    report = V5FinalAuditReport(
        request_payload_digest=request.payload_digest,
        checked_receipt_digests=request.ordered_receipt_digests,
    )
    report.require_for(request)
    return report


def v5_component_worker_identity(action_kind: str) -> str:
    selected = _action_kind(action_kind)
    return sha256_digest(
        canonical_json_bytes(
            {
                "action_kind": selected,
                "profile": "proofgraph.spiders.research/v5-static-worker@1",
                "source_digest": _SOURCE_DIGEST,
            }
        )
    )


def v5_component_checker_identity(action_kind: str) -> str:
    selected = _action_kind(action_kind)
    return sha256_digest(
        canonical_json_bytes(
            {
                "action_kind": selected,
                "capability": _capability(selected),
                "profile": "proofgraph.spiders.research/v5-static-checker@1",
                "source_digest": _SOURCE_DIGEST,
            }
        )
    )


def _sandbox_policy_digest(action_kind: str) -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "action_kind": _action_kind(action_kind),
                "network": "disabled",
                "profile": "proofgraph.research/in-process-v5-static-node@1",
                "tools": [],
            }
        )
    )


def _action(
    *,
    adapter_id: str,
    action_kind: str,
    frontier_digest: str,
    target_digest: str,
    context_digests: tuple[str, ...],
    new_input_blobs: tuple[ResearchOutputBlob, ...],
) -> ProposedResearchAction:
    selected = _action_kind(action_kind)
    _digest(frontier_digest, "v5 component frontier")
    _digest(target_digest, "v5 component target")
    if (
        type(context_digests) is not tuple
        or context_digests != tuple(sorted(set(context_digests)))
    ):
        _fail("v5 component contexts must be a sorted unique tuple")
    for index, digest_value in enumerate(context_digests):
        _digest(digest_value, f"v5 component context[{index}]")
    if (
        type(new_input_blobs) is not tuple
        or len(new_input_blobs) != 1
        or type(new_input_blobs[0]) is not ResearchOutputBlob
        or new_input_blobs[0].payload_digest != target_digest
    ):
        _fail("v5 component action requires its exact request blob")
    envelope = ResearchNodeEnvelope(
        node_id=f"four-twos-v5-{selected}-{target_digest[7:19]}",
        frontier_digest=frontier_digest,
        target_digest=target_digest,
        context_digests=context_digests,
        instruction=f"Recompute the exact authority-inert {selected} record.",
        budget=ResearchResourceBudget(
            max_output_blobs=1,
            max_output_blob_bytes=V5_COMPONENT_MAX_WIRE_BYTES,
            max_total_output_bytes=V5_COMPONENT_MAX_WIRE_BYTES,
            max_wall_time_ms=30_000,
            max_peak_memory_bytes=512 << 20,
            max_tool_calls=0,
            max_network_requests=0,
        ),
        tool_policy=ResearchToolPolicy(_sandbox_policy_digest(selected)),
        network_policy=ResearchNetworkPolicy(),
    )
    binding = ResearchActionBinding(
        node_envelope_digest=envelope.payload_digest,
        adapter_id=adapter_id,
        action_kind=selected,
        strategy_id=f"{selected}-v1",
        worker_identity_digest=v5_component_worker_identity(selected),
        checker_capability=_capability(selected),
        checker_identity_digest=v5_component_checker_identity(selected),
    ).with_digest()
    return ProposedResearchAction(binding, envelope, new_input_blobs)


def build_v5_decomposition_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    falsification_payload_digest: str,
    selected_task_claim_digest: str,
) -> ProposedResearchAction:
    request = V5DecompositionRequest(
        obligation_manifest_digest=FOUR_TWOS_V5_OBLIGATION_MANIFEST.payload_digest,
        falsification_payload_digest=falsification_payload_digest,
        selected_task_claim_digest=selected_task_claim_digest,
    )
    blob = ResearchOutputBlob.capture(
        V5_DECOMPOSITION_REQUEST_MEDIA_TYPE, request.to_bytes()
    )
    return _action(
        adapter_id=adapter_id,
        action_kind=V5_DECOMPOSE_ACTION_KIND,
        frontier_digest=frontier_digest,
        target_digest=request.payload_digest,
        context_digests=_decomposition_context_digests(request),
        new_input_blobs=(blob,),
    )


def build_v5_final_audit_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    request: V5FinalAuditRequest,
) -> ProposedResearchAction:
    if type(request) is not V5FinalAuditRequest:
        _fail("v5 final audit action request has wrong type")
    request.__post_init__()
    blob = ResearchOutputBlob.capture(
        V5_FINAL_AUDIT_REQUEST_MEDIA_TYPE, request.to_bytes()
    )
    return _action(
        adapter_id=adapter_id,
        action_kind=V5_FINAL_AUDIT_ACTION_KIND,
        frontier_digest=frontier_digest,
        target_digest=request.payload_digest,
        context_digests=request.context_digests,
        new_input_blobs=(blob,),
    )


class V5StaticWorker:
    """Resolve exact CAS inputs and run one deterministic v5 transform."""

    interface_version = "research.worker/1"

    def __init__(self, action_kind: str, store: ContentAddressedStore) -> None:
        self.action_kind = _action_kind(action_kind)
        if not isinstance(store, ContentAddressedStore):
            _fail("v5 static worker requires a content-addressed store")
        self.store = store

    def __call__(
        self, envelope: ResearchNodeEnvelope
    ) -> tuple[tuple[str, bytes], ...]:
        if type(envelope) is not ResearchNodeEnvelope:
            _fail("v5 static worker envelope has wrong type")
        required = {envelope.target_digest, *envelope.context_digests}
        inputs = {
            digest_value: self.store.get(digest_value)
            for digest_value in required
        }
        exact = _exact_inputs(envelope, inputs)
        if self.action_kind == V5_DECOMPOSE_ACTION_KIND:
            return (
                (
                    V5_DECOMPOSITION_REPORT_MEDIA_TYPE,
                    _decomposition_report(envelope, exact).to_bytes(),
                ),
            )
        return (
            (
                V5_FINAL_AUDIT_REPORT_MEDIA_TYPE,
                _audit_report(envelope, exact).to_bytes(),
            ),
        )


class V5StaticChecker:
    """Independently recompute and byte-compare a v5 static transform."""

    interface_version = "research.checker/1"

    def __init__(self, action_kind: str) -> None:
        self.action_kind = _action_kind(action_kind)
        self.capability = _capability(self.action_kind)

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            if type(envelope) is not ResearchNodeEnvelope:
                _fail("v5 static checker envelope has wrong type")
            if type(submission) is not ResearchSubmission:
                _fail("v5 static checker submission has wrong type")
            submission.require_for(envelope)
            inputs = _exact_inputs(envelope, resolved_inputs)
            if self.action_kind == V5_DECOMPOSE_ACTION_KIND:
                expected_media = V5_DECOMPOSITION_REPORT_MEDIA_TYPE
                expected = _decomposition_report(envelope, inputs).to_bytes()
            else:
                expected_media = V5_FINAL_AUDIT_REPORT_MEDIA_TYPE
                expected = _audit_report(envelope, inputs).to_bytes()
            if (
                submission.worker_identity_digest
                != v5_component_worker_identity(self.action_kind)
                or len(submission.outputs) != 1
                or submission.outputs[0].media_type != expected_media
                or submission.outputs[0].payload != expected
            ):
                _fail("v5 static output differs")
        except Exception:
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("v5-static-output-invalid",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            (submission.outputs[0].payload_digest,),
            ("v5-static-output-exact",),
        )


__all__ = [
    "V5_COMPONENT_ACTION_KINDS",
    "V5_DECOMPOSE_ACTION_KIND",
    "V5_DECOMPOSE_CAPABILITY",
    "V5_DECOMPOSITION_REPORT_MEDIA_TYPE",
    "V5_DECOMPOSITION_REQUEST_MEDIA_TYPE",
    "V5_FINAL_AUDIT_ACTION_KIND",
    "V5_FINAL_AUDIT_CAPABILITY",
    "V5_FINAL_AUDIT_REPORT_MEDIA_TYPE",
    "V5_FINAL_AUDIT_REQUEST_MEDIA_TYPE",
    "FourTwosV5ComponentError",
    "V5DecompositionReport",
    "V5DecompositionRequest",
    "V5FinalAuditReport",
    "V5FinalAuditRequest",
    "V5StaticChecker",
    "V5StaticWorker",
    "build_v5_decomposition_action",
    "build_v5_final_audit_action",
    "v5_component_checker_identity",
    "v5_component_worker_identity",
]
