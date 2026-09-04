"""Authority-inert workflow wire for the exact three-spider batch POC.

This module fixes the causal shape before any target is selected or searched:

``live exploration -> exact promotion OR bounded DFS fallback -> Lean leaf``

is executed independently for each of three ordered leaves, followed by one
three-leaf assembly, a skeptic pass, and a final audit.  These records coordinate
research work only.  Even a positive receipt here creates neither core proof
authority nor a universal graceful-spider claim.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar, Final

from proofgraph.canonical import SCHEMA_VERSION, canonical_json_bytes, sha256_digest
from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys

from .package import (
    EXACT_SPIDER_BATCH_SIZE,
    EXACT_SPIDER_BATCH_WORKFLOW_PROFILE,
    ExactSpiderBatchManifest,
)


class ExactSpiderBatchWireError(ValueError):
    """An exact-spider-batch workflow record is malformed or inconsistent."""


EXACT_SPIDER_BATCH_WORKFLOW_TYPE: Final[str] = (
    "proofgraph.spiders.exact-batch/Workflow@1"
)
EXACT_SPIDER_BATCH_STAGE_REQUEST_TYPE: Final[str] = (
    "proofgraph.spiders.exact-batch/StageRequest@1"
)
EXACT_SPIDER_CANDIDATE_ROUTE_TYPE: Final[str] = (
    "proofgraph.spiders.exact-batch/CandidateRoute@1"
)
EXACT_SPIDER_FINAL_AUDIT_REQUEST_TYPE: Final[str] = (
    "proofgraph.spiders.exact-batch/FinalAuditRequest@1"
)

EXACT_SPIDER_BATCH_WORKFLOW_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.exact-spider-batch-workflow+json"
)
EXACT_SPIDER_BATCH_STAGE_REQUEST_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.exact-spider-batch-stage-request+json"
)
EXACT_SPIDER_CANDIDATE_ROUTE_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.exact-spider-candidate-route+json"
)
EXACT_SPIDER_FINAL_AUDIT_REQUEST_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.exact-spider-final-audit-request+json"
)

STAGE_LIVE_EXPLORATION: Final[str] = "live-exploration"
STAGE_EXACT_CANDIDATE_PROMOTION: Final[str] = "exact-candidate-promotion"
STAGE_BOUNDED_DFS_FALLBACK: Final[str] = "bounded-dfs-fallback"
STAGE_LEAN_LEAF: Final[str] = "lean-leaf"
STAGE_THREE_LEAF_ASSEMBLY: Final[str] = "three-leaf-assembly"
STAGE_SKEPTIC: Final[str] = "skeptic"
STAGE_FINAL_AUDIT: Final[str] = "final-audit"

LEAF_ROUTE_PROMOTION: Final[str] = "promoted-live-candidate"
LEAF_ROUTE_DFS_FALLBACK: Final[str] = "bounded-dfs-fallback-candidate"
LEAF_ROUTES: Final[frozenset[str]] = frozenset(
    {LEAF_ROUTE_PROMOTION, LEAF_ROUTE_DFS_FALLBACK}
)

LEAF_SCOPES: Final[tuple[str, ...]] = tuple(
    f"leaf-{ordinal}" for ordinal in range(EXACT_SPIDER_BATCH_SIZE)
)
BATCH_SCOPE: Final[str] = "batch"

INSTANCE_STAGES: Final[frozenset[str]] = frozenset(
    {
        STAGE_LIVE_EXPLORATION,
        STAGE_EXACT_CANDIDATE_PROMOTION,
        STAGE_BOUNDED_DFS_FALLBACK,
        STAGE_LEAN_LEAF,
    }
)
CAMPAIGN_STAGES: Final[frozenset[str]] = frozenset(
    {STAGE_THREE_LEAF_ASSEMBLY, STAGE_SKEPTIC, STAGE_FINAL_AUDIT}
)
STAGES: Final[frozenset[str]] = INSTANCE_STAGES | CAMPAIGN_STAGES

LEAF_STAGE_ORDER: Final[tuple[str, ...]] = (
    STAGE_LIVE_EXPLORATION,
    "candidate-promotion-or-bounded-dfs-fallback",
    STAGE_LEAN_LEAF,
)
CANDIDATE_ROUTE_STAGES: Final[tuple[str, ...]] = (
    STAGE_EXACT_CANDIDATE_PROMOTION,
    STAGE_BOUNDED_DFS_FALLBACK,
)
CAMPAIGN_STAGE_ORDER: Final[tuple[str, ...]] = (
    STAGE_THREE_LEAF_ASSEMBLY,
    STAGE_SKEPTIC,
    STAGE_FINAL_AUDIT,
)
CANDIDATE_ROUTE_PROFILE: Final[str] = (
    "promote-byte-identical-dual-checked-live-candidate-else-bounded-dfs-v1"
)

MAX_DFS_NODE_LIMIT: Final[int] = 100_000_000
MAX_WIRE_BYTES: Final[int] = 1024 * 1024
MAX_STAGE_INPUTS: Final[int] = 64
MAX_EXPLORATION_STRATEGIES: Final[int] = 8

# Every stage begins with (manifest, workflow).  Leaf stages then name their
# exact instance.  The assembly's remaining three inputs are exactly the three
# ordered Lean leaf receipts.  Later skeptic/audit inventories stay bounded but
# are left extensible until their independent checkers are implemented.
_STAGE_INPUT_BOUNDS: Final[Mapping[str, tuple[int, int]]] = {
    STAGE_LIVE_EXPLORATION: (3, 3 + MAX_EXPLORATION_STRATEGIES),
    STAGE_EXACT_CANDIDATE_PROMOTION: (5, 5),
    # The fourth input is always the exploration memo.  A fifth input may be
    # its separately hashed, memo-bound structured near-labeling hint.
    STAGE_BOUNDED_DFS_FALLBACK: (4, 5),
    STAGE_LEAN_LEAF: (5, 8),
    STAGE_THREE_LEAF_ASSEMBLY: (2 + EXACT_SPIDER_BATCH_SIZE,) * 2,
    STAGE_SKEPTIC: (8, MAX_STAGE_INPUTS),
    STAGE_FINAL_AUDIT: (8, MAX_STAGE_INPUTS),
}

_INERT_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "authoritative_status_created",
        "authority_effect",
        "closure_created",
        "universal_claim_created",
    }
)


def _fail(message: str) -> None:
    raise ExactSpiderBatchWireError(message)


def _digest(value: object, *, label: str) -> str:
    if (
        type(value) is not str
        or len(value) != 71
        or not value.startswith("sha256:")
        or any(character not in "0123456789abcdef" for character in value[7:])
    ):
        _fail(f"{label} must be a canonical digest")
    return value


def _integer(
    value: object,
    *,
    label: str,
    minimum: int = 0,
    maximum: int = 1_000_000_000,
) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        _fail(f"{label} must be an integer in {minimum}..{maximum}")
    return value


def _scope(value: object) -> str:
    if type(value) is not str or value not in {*LEAF_SCOPES, BATCH_SCOPE}:
        _fail("stage scope is unsupported")
    return value


def _leaf_ordinal(value: object, *, label: str = "leaf ordinal") -> int:
    return _integer(
        value,
        label=label,
        minimum=0,
        maximum=EXACT_SPIDER_BATCH_SIZE - 1,
    )


def _digest_tuple(
    value: object,
    *,
    label: str,
    minimum_count: int,
    maximum_count: int,
) -> tuple[str, ...]:
    if type(value) is not tuple or not minimum_count <= len(value) <= maximum_count:
        _fail(
            f"{label} must contain {minimum_count}..{maximum_count} exact digests"
        )
    result = tuple(
        _digest(item, label=f"{label}[{ordinal}]")
        for ordinal, item in enumerate(value)
    )
    if len(result) != len(set(result)):
        _fail(f"{label} must be duplicate-free")
    return result


def _wire_digest_tuple(
    value: object,
    *,
    label: str,
    minimum_count: int,
    maximum_count: int,
) -> tuple[str, ...]:
    if type(value) is not list:
        _fail(f"{label} must be an array")
    return _digest_tuple(
        tuple(value),
        label=label,
        minimum_count=minimum_count,
        maximum_count=maximum_count,
    )


def _require_constants(
    value: Mapping[str, Any],
    *,
    label: str,
    expected_type: str,
) -> None:
    expected: dict[str, object] = {
        "authoritative_status_created": False,
        "authority_effect": "none",
        "closure_created": False,
        "schema_version": SCHEMA_VERSION,
        "type": expected_type,
        "universal_claim_created": False,
    }
    if any(
        type(value.get(name)) is not type(expected_value)
        or value.get(name) != expected_value
        for name, expected_value in expected.items()
    ):
        _fail(f"{label} constants changed")


def _inert_dict() -> dict[str, object]:
    return {
        "authoritative_status_created": False,
        "authority_effect": "none",
        "closure_created": False,
        "universal_claim_created": False,
    }


def _decode(payload: bytes, *, fields: frozenset[str], label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_WIRE_BYTES:
        _fail(f"{label} bytes are outside their bound")
    try:
        value = decode_canonical_object(payload, label=label)
        require_exact_keys(value, fields, label=label)
    except (GraphSchemaError, TypeError, ValueError) as exc:
        raise ExactSpiderBatchWireError(str(exc)) from exc
    return value


def _encode(value: Mapping[str, Any], *, label: str) -> bytes:
    try:
        payload = canonical_json_bytes(value)
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ExactSpiderBatchWireError(f"{label} is not canonical JSON") from exc
    if not 0 < len(payload) <= MAX_WIRE_BYTES:
        _fail(f"{label} bytes are outside their bound")
    return payload


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderBatchWorkflow:
    """Prospective finite workflow, including the precommitted DFS bound."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            *_INERT_FIELDS,
            "campaign_stage_order",
            "candidate_route_profile",
            "candidate_route_stages",
            "coordinator_derivation_identity_digest",
            "dfs_node_limit",
            "leaf_stage_order",
            "manifest_payload_digest",
            "ordered_instance_payload_digests",
            "profile",
            "schema_version",
            "selection_payload_digest",
            "selection_pool_payload_digest",
            "type",
        }
    )

    manifest_payload_digest: str
    selection_pool_payload_digest: str
    selection_payload_digest: str
    ordered_instance_payload_digests: tuple[str, ...]
    dfs_node_limit: int
    coordinator_derivation_identity_digest: str
    schema_version: int = SCHEMA_VERSION
    type: str = EXACT_SPIDER_BATCH_WORKFLOW_TYPE
    profile: str = EXACT_SPIDER_BATCH_WORKFLOW_PROFILE
    candidate_route_profile: str = CANDIDATE_ROUTE_PROFILE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            _fail("workflow schema_version is unsupported")
        if self.type != EXACT_SPIDER_BATCH_WORKFLOW_TYPE:
            _fail("workflow type is unsupported")
        if self.profile != EXACT_SPIDER_BATCH_WORKFLOW_PROFILE:
            _fail("workflow profile is unsupported")
        if self.candidate_route_profile != CANDIDATE_ROUTE_PROFILE:
            _fail("workflow candidate route profile is unsupported")
        if (
            self.authority_effect != "none"
            or type(self.authoritative_status_created) is not bool
            or self.authoritative_status_created
            or type(self.closure_created) is not bool
            or self.closure_created
            or type(self.universal_claim_created) is not bool
            or self.universal_claim_created
        ):
            _fail("workflow cannot create authority or a universal claim")
        _digest(self.manifest_payload_digest, label="workflow manifest")
        _digest(self.selection_pool_payload_digest, label="workflow selection pool")
        _digest(self.selection_payload_digest, label="workflow selection")
        _digest(
            self.coordinator_derivation_identity_digest,
            label="workflow coordinator derivation identity",
        )
        _digest_tuple(
            self.ordered_instance_payload_digests,
            label="workflow ordered instances",
            minimum_count=EXACT_SPIDER_BATCH_SIZE,
            maximum_count=EXACT_SPIDER_BATCH_SIZE,
        )
        _integer(
            self.dfs_node_limit,
            label="workflow DFS node limit",
            minimum=1,
            maximum=MAX_DFS_NODE_LIMIT,
        )

    @classmethod
    def from_manifest(
        cls,
        manifest: ExactSpiderBatchManifest,
        *,
        dfs_node_limit: int,
        coordinator_derivation_identity_digest: str,
    ) -> "ExactSpiderBatchWorkflow":
        if type(manifest) is not ExactSpiderBatchManifest:
            _fail("workflow requires an exact batch manifest")
        manifest.__post_init__()
        return cls(
            manifest_payload_digest=manifest.payload_digest,
            selection_pool_payload_digest=manifest.selection_pool_payload_digest,
            selection_payload_digest=manifest.selection_payload_digest,
            ordered_instance_payload_digests=(
                manifest.ordered_instance_payload_digests
            ),
            dfs_node_limit=dfs_node_limit,
            coordinator_derivation_identity_digest=(
                coordinator_derivation_identity_digest
            ),
        )

    def require_matches(self, manifest: ExactSpiderBatchManifest) -> None:
        expected = type(self).from_manifest(
            manifest,
            dfs_node_limit=self.dfs_node_limit,
            coordinator_derivation_identity_digest=(
                self.coordinator_derivation_identity_digest
            ),
        )
        if self != expected:
            _fail("workflow does not match its exact manifest")

    @classmethod
    def from_dict(cls, value: object) -> "ExactSpiderBatchWorkflow":
        if type(value) is not dict:
            _fail("workflow must be exactly an object")
        try:
            require_exact_keys(value, cls._FIELDS, label="exact spider batch workflow")
        except GraphSchemaError as exc:
            raise ExactSpiderBatchWireError(str(exc)) from exc
        _require_constants(
            value,
            label="exact spider batch workflow",
            expected_type=EXACT_SPIDER_BATCH_WORKFLOW_TYPE,
        )
        fixed = {
            "campaign_stage_order": list(CAMPAIGN_STAGE_ORDER),
            "candidate_route_profile": CANDIDATE_ROUTE_PROFILE,
            "candidate_route_stages": list(CANDIDATE_ROUTE_STAGES),
            "leaf_stage_order": list(LEAF_STAGE_ORDER),
            "profile": EXACT_SPIDER_BATCH_WORKFLOW_PROFILE,
        }
        if any(
            type(value.get(name)) is not type(expected)
            or value.get(name) != expected
            for name, expected in fixed.items()
        ):
            _fail("workflow stage contract changed")
        raw_instances = value.get("ordered_instance_payload_digests")
        selected_instances = _wire_digest_tuple(
            raw_instances,
            label="workflow ordered instances",
            minimum_count=EXACT_SPIDER_BATCH_SIZE,
            maximum_count=EXACT_SPIDER_BATCH_SIZE,
        )
        try:
            return cls(
                manifest_payload_digest=value["manifest_payload_digest"],
                selection_pool_payload_digest=value[
                    "selection_pool_payload_digest"
                ],
                selection_payload_digest=value["selection_payload_digest"],
                ordered_instance_payload_digests=selected_instances,
                dfs_node_limit=value["dfs_node_limit"],
                coordinator_derivation_identity_digest=value[
                    "coordinator_derivation_identity_digest"
                ],
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, ExactSpiderBatchWireError):
                raise
            raise ExactSpiderBatchWireError("workflow fields are malformed") from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ExactSpiderBatchWorkflow":
        value = _decode(payload, fields=cls._FIELDS, label="exact spider batch workflow")
        result = cls.from_dict(value)
        if result.to_bytes() != payload:
            _fail("workflow is not canonical")
        return result

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            **_inert_dict(),
            "campaign_stage_order": list(CAMPAIGN_STAGE_ORDER),
            "candidate_route_profile": self.candidate_route_profile,
            "candidate_route_stages": list(CANDIDATE_ROUTE_STAGES),
            "coordinator_derivation_identity_digest": (
                self.coordinator_derivation_identity_digest
            ),
            "dfs_node_limit": self.dfs_node_limit,
            "leaf_stage_order": list(LEAF_STAGE_ORDER),
            "manifest_payload_digest": self.manifest_payload_digest,
            "ordered_instance_payload_digests": list(
                self.ordered_instance_payload_digests
            ),
            "profile": self.profile,
            "schema_version": self.schema_version,
            "selection_payload_digest": self.selection_payload_digest,
            "selection_pool_payload_digest": self.selection_pool_payload_digest,
            "type": self.type,
        }

    def to_bytes(self) -> bytes:
        return _encode(self.to_dict(), label="exact spider batch workflow")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderBatchStageRequest:
    """One digest-bound request in the fixed leaf-or-campaign workflow."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            *_INERT_FIELDS,
            "manifest_payload_digest",
            "ordered_input_digests",
            "schema_version",
            "scope",
            "stage",
            "subject_claim_digest",
            "subject_payload_digest",
            "type",
            "workflow_payload_digest",
        }
    )

    stage: str
    scope: str
    subject_claim_digest: str
    subject_payload_digest: str
    manifest_payload_digest: str
    workflow_payload_digest: str
    ordered_input_digests: tuple[str, ...]
    schema_version: int = SCHEMA_VERSION
    type: str = EXACT_SPIDER_BATCH_STAGE_REQUEST_TYPE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            _fail("stage request schema_version is unsupported")
        if self.type != EXACT_SPIDER_BATCH_STAGE_REQUEST_TYPE:
            _fail("stage request type is unsupported")
        if (
            self.authority_effect != "none"
            or type(self.authoritative_status_created) is not bool
            or self.authoritative_status_created
            or type(self.closure_created) is not bool
            or self.closure_created
            or type(self.universal_claim_created) is not bool
            or self.universal_claim_created
        ):
            _fail("stage request cannot create authority or a universal claim")
        if type(self.stage) is not str or self.stage not in STAGES:
            _fail("stage request stage is unsupported")
        selected_scope = _scope(self.scope)
        if (self.stage in INSTANCE_STAGES) != (selected_scope in LEAF_SCOPES):
            _fail("stage request scope and stage disagree")
        _digest(self.subject_claim_digest, label="stage request subject claim")
        _digest(self.subject_payload_digest, label="stage request subject payload")
        _digest(self.manifest_payload_digest, label="stage request manifest")
        _digest(self.workflow_payload_digest, label="stage request workflow")
        minimum, maximum = _STAGE_INPUT_BOUNDS[self.stage]
        inputs = _digest_tuple(
            self.ordered_input_digests,
            label="stage request inputs",
            minimum_count=minimum,
            maximum_count=maximum,
        )
        if inputs[:2] != (
            self.manifest_payload_digest,
            self.workflow_payload_digest,
        ):
            _fail("stage request must begin with manifest and workflow")
        if self.stage in INSTANCE_STAGES and inputs[2] != self.subject_payload_digest:
            _fail("leaf stage request third input must be its exact instance")
        if self.stage == STAGE_LIVE_EXPLORATION and inputs[3:] != tuple(
            sorted(inputs[3:])
        ):
            _fail("exploration strategy inputs must be digest-sorted")

    def require_matches(self, workflow: ExactSpiderBatchWorkflow) -> None:
        if type(workflow) is not ExactSpiderBatchWorkflow:
            _fail("stage request requires an exact workflow")
        workflow.__post_init__()
        if (
            self.manifest_payload_digest != workflow.manifest_payload_digest
            or self.workflow_payload_digest != workflow.payload_digest
        ):
            _fail("stage request names another manifest or workflow")
        if self.scope == BATCH_SCOPE:
            if self.subject_payload_digest != workflow.manifest_payload_digest:
                _fail("campaign stage subject must be the exact manifest")
            return
        ordinal = LEAF_SCOPES.index(self.scope)
        if (
            self.subject_payload_digest
            != workflow.ordered_instance_payload_digests[ordinal]
        ):
            _fail("leaf stage subject differs from its ordered instance")

    @classmethod
    def from_dict(cls, value: object) -> "ExactSpiderBatchStageRequest":
        if type(value) is not dict:
            _fail("stage request must be exactly an object")
        try:
            require_exact_keys(value, cls._FIELDS, label="exact spider stage request")
        except GraphSchemaError as exc:
            raise ExactSpiderBatchWireError(str(exc)) from exc
        _require_constants(
            value,
            label="exact spider stage request",
            expected_type=EXACT_SPIDER_BATCH_STAGE_REQUEST_TYPE,
        )
        stage = value.get("stage")
        if type(stage) is not str or stage not in STAGES:
            _fail("stage request stage is unsupported")
        minimum, maximum = _STAGE_INPUT_BOUNDS[stage]
        inputs = _wire_digest_tuple(
            value.get("ordered_input_digests"),
            label="stage request inputs",
            minimum_count=minimum,
            maximum_count=maximum,
        )
        try:
            return cls(
                stage=stage,
                scope=value["scope"],
                subject_claim_digest=value["subject_claim_digest"],
                subject_payload_digest=value["subject_payload_digest"],
                manifest_payload_digest=value["manifest_payload_digest"],
                workflow_payload_digest=value["workflow_payload_digest"],
                ordered_input_digests=inputs,
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, ExactSpiderBatchWireError):
                raise
            raise ExactSpiderBatchWireError(
                "stage request fields are malformed"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ExactSpiderBatchStageRequest":
        value = _decode(payload, fields=cls._FIELDS, label="exact spider stage request")
        result = cls.from_dict(value)
        if result.to_bytes() != payload:
            _fail("stage request is not canonical")
        return result

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            **_inert_dict(),
            "manifest_payload_digest": self.manifest_payload_digest,
            "ordered_input_digests": list(self.ordered_input_digests),
            "schema_version": self.schema_version,
            "scope": self.scope,
            "stage": self.stage,
            "subject_claim_digest": self.subject_claim_digest,
            "subject_payload_digest": self.subject_payload_digest,
            "type": self.type,
            "workflow_payload_digest": self.workflow_payload_digest,
        }

    def to_bytes(self) -> bytes:
        return _encode(self.to_dict(), label="exact spider stage request")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderCandidateRoute:
    """Causal identity of the exact certificate consumed by one Lean leaf."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            *_INERT_FIELDS,
            "candidate_payload_digest",
            "configured_dfs_node_limit",
            "dfs_nodes_visited",
            "exploration_memo_payload_digest",
            "instance_payload_digest",
            "leaf_ordinal",
            "manifest_payload_digest",
            "route",
            "route_receipt_payload_digest",
            "schema_version",
            "type",
            "workflow_payload_digest",
        }
    )

    manifest_payload_digest: str
    workflow_payload_digest: str
    leaf_ordinal: int
    instance_payload_digest: str
    exploration_memo_payload_digest: str
    candidate_payload_digest: str
    route: str
    route_receipt_payload_digest: str
    configured_dfs_node_limit: int
    dfs_nodes_visited: int
    schema_version: int = SCHEMA_VERSION
    type: str = EXACT_SPIDER_CANDIDATE_ROUTE_TYPE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            _fail("candidate route schema_version is unsupported")
        if self.type != EXACT_SPIDER_CANDIDATE_ROUTE_TYPE:
            _fail("candidate route type is unsupported")
        if (
            self.authority_effect != "none"
            or type(self.authoritative_status_created) is not bool
            or self.authoritative_status_created
            or type(self.closure_created) is not bool
            or self.closure_created
            or type(self.universal_claim_created) is not bool
            or self.universal_claim_created
        ):
            _fail("candidate route cannot create authority or a universal claim")
        for value, label in (
            (self.manifest_payload_digest, "candidate route manifest"),
            (self.workflow_payload_digest, "candidate route workflow"),
            (self.instance_payload_digest, "candidate route instance"),
            (self.exploration_memo_payload_digest, "candidate route exploration memo"),
            (self.candidate_payload_digest, "candidate route candidate"),
            (self.route_receipt_payload_digest, "candidate route receipt"),
        ):
            _digest(value, label=label)
        _leaf_ordinal(self.leaf_ordinal, label="candidate route leaf ordinal")
        if type(self.route) is not str or self.route not in LEAF_ROUTES:
            _fail("candidate route is unsupported")
        _integer(
            self.configured_dfs_node_limit,
            label="candidate route configured DFS node limit",
            minimum=1,
            maximum=MAX_DFS_NODE_LIMIT,
        )
        _integer(
            self.dfs_nodes_visited,
            label="candidate route DFS nodes visited",
            minimum=0,
            maximum=self.configured_dfs_node_limit,
        )
        if self.route == LEAF_ROUTE_PROMOTION and self.dfs_nodes_visited != 0:
            _fail("promoted live candidate cannot claim DFS work")
        if self.route == LEAF_ROUTE_DFS_FALLBACK and self.dfs_nodes_visited == 0:
            _fail("successful DFS fallback must visit at least one node")

    def require_matches(self, workflow: ExactSpiderBatchWorkflow) -> None:
        if type(workflow) is not ExactSpiderBatchWorkflow:
            _fail("candidate route requires an exact workflow")
        if (
            self.manifest_payload_digest != workflow.manifest_payload_digest
            or self.workflow_payload_digest != workflow.payload_digest
            or self.instance_payload_digest
            != workflow.ordered_instance_payload_digests[self.leaf_ordinal]
            or self.configured_dfs_node_limit != workflow.dfs_node_limit
        ):
            _fail("candidate route differs from its exact workflow")

    @classmethod
    def from_dict(cls, value: object) -> "ExactSpiderCandidateRoute":
        if type(value) is not dict:
            _fail("candidate route must be exactly an object")
        try:
            require_exact_keys(value, cls._FIELDS, label="exact spider candidate route")
        except GraphSchemaError as exc:
            raise ExactSpiderBatchWireError(str(exc)) from exc
        _require_constants(
            value,
            label="exact spider candidate route",
            expected_type=EXACT_SPIDER_CANDIDATE_ROUTE_TYPE,
        )
        try:
            return cls(
                manifest_payload_digest=value["manifest_payload_digest"],
                workflow_payload_digest=value["workflow_payload_digest"],
                leaf_ordinal=value["leaf_ordinal"],
                instance_payload_digest=value["instance_payload_digest"],
                exploration_memo_payload_digest=value[
                    "exploration_memo_payload_digest"
                ],
                candidate_payload_digest=value["candidate_payload_digest"],
                route=value["route"],
                route_receipt_payload_digest=value[
                    "route_receipt_payload_digest"
                ],
                configured_dfs_node_limit=value["configured_dfs_node_limit"],
                dfs_nodes_visited=value["dfs_nodes_visited"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, ExactSpiderBatchWireError):
                raise
            raise ExactSpiderBatchWireError(
                "candidate route fields are malformed"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ExactSpiderCandidateRoute":
        value = _decode(payload, fields=cls._FIELDS, label="exact spider candidate route")
        result = cls.from_dict(value)
        if result.to_bytes() != payload:
            _fail("candidate route is not canonical")
        return result

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            **_inert_dict(),
            "candidate_payload_digest": self.candidate_payload_digest,
            "configured_dfs_node_limit": self.configured_dfs_node_limit,
            "dfs_nodes_visited": self.dfs_nodes_visited,
            "exploration_memo_payload_digest": (
                self.exploration_memo_payload_digest
            ),
            "instance_payload_digest": self.instance_payload_digest,
            "leaf_ordinal": self.leaf_ordinal,
            "manifest_payload_digest": self.manifest_payload_digest,
            "route": self.route,
            "route_receipt_payload_digest": self.route_receipt_payload_digest,
            "schema_version": self.schema_version,
            "type": self.type,
            "workflow_payload_digest": self.workflow_payload_digest,
        }

    def to_bytes(self) -> bytes:
        return _encode(self.to_dict(), label="exact spider candidate route")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderFinalAuditRequest:
    """Exact three-leaf inventory consumed by the deterministic final audit."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            *_INERT_FIELDS,
            "assembly_receipt_payload_digest",
            "candidate_route_payload_digests",
            "lean_leaf_receipt_payload_digests",
            "manifest_payload_digest",
            "schema_version",
            "selection_payload_digest",
            "selection_pool_payload_digest",
            "skeptic_report_payload_digest",
            "type",
            "workflow_payload_digest",
        }
    )

    manifest_payload_digest: str
    selection_pool_payload_digest: str
    selection_payload_digest: str
    workflow_payload_digest: str
    candidate_route_payload_digests: tuple[str, ...]
    lean_leaf_receipt_payload_digests: tuple[str, ...]
    assembly_receipt_payload_digest: str
    skeptic_report_payload_digest: str
    schema_version: int = SCHEMA_VERSION
    type: str = EXACT_SPIDER_FINAL_AUDIT_REQUEST_TYPE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            _fail("final audit request schema_version is unsupported")
        if self.type != EXACT_SPIDER_FINAL_AUDIT_REQUEST_TYPE:
            _fail("final audit request type is unsupported")
        if (
            self.authority_effect != "none"
            or type(self.authoritative_status_created) is not bool
            or self.authoritative_status_created
            or type(self.closure_created) is not bool
            or self.closure_created
            or type(self.universal_claim_created) is not bool
            or self.universal_claim_created
        ):
            _fail("final audit request cannot create authority or a universal claim")
        for value, label in (
            (self.manifest_payload_digest, "final audit manifest"),
            (self.selection_pool_payload_digest, "final audit selection pool"),
            (self.selection_payload_digest, "final audit selection"),
            (self.workflow_payload_digest, "final audit workflow"),
            (self.assembly_receipt_payload_digest, "final audit assembly receipt"),
            (self.skeptic_report_payload_digest, "final audit skeptic report"),
        ):
            _digest(value, label=label)
        _digest_tuple(
            self.candidate_route_payload_digests,
            label="final audit candidate routes",
            minimum_count=EXACT_SPIDER_BATCH_SIZE,
            maximum_count=EXACT_SPIDER_BATCH_SIZE,
        )
        _digest_tuple(
            self.lean_leaf_receipt_payload_digests,
            label="final audit Lean leaf receipts",
            minimum_count=EXACT_SPIDER_BATCH_SIZE,
            maximum_count=EXACT_SPIDER_BATCH_SIZE,
        )

    def require_matches(self, workflow: ExactSpiderBatchWorkflow) -> None:
        if type(workflow) is not ExactSpiderBatchWorkflow:
            _fail("final audit request requires an exact workflow")
        if (
            self.manifest_payload_digest != workflow.manifest_payload_digest
            or self.selection_pool_payload_digest
            != workflow.selection_pool_payload_digest
            or self.selection_payload_digest != workflow.selection_payload_digest
            or self.workflow_payload_digest != workflow.payload_digest
        ):
            _fail("final audit request names another package or workflow")

    @classmethod
    def from_dict(cls, value: object) -> "ExactSpiderFinalAuditRequest":
        if type(value) is not dict:
            _fail("final audit request must be exactly an object")
        try:
            require_exact_keys(
                value,
                cls._FIELDS,
                label="exact spider final audit request",
            )
        except GraphSchemaError as exc:
            raise ExactSpiderBatchWireError(str(exc)) from exc
        _require_constants(
            value,
            label="exact spider final audit request",
            expected_type=EXACT_SPIDER_FINAL_AUDIT_REQUEST_TYPE,
        )
        routes = _wire_digest_tuple(
            value.get("candidate_route_payload_digests"),
            label="final audit candidate routes",
            minimum_count=EXACT_SPIDER_BATCH_SIZE,
            maximum_count=EXACT_SPIDER_BATCH_SIZE,
        )
        leaves = _wire_digest_tuple(
            value.get("lean_leaf_receipt_payload_digests"),
            label="final audit Lean leaf receipts",
            minimum_count=EXACT_SPIDER_BATCH_SIZE,
            maximum_count=EXACT_SPIDER_BATCH_SIZE,
        )
        try:
            return cls(
                manifest_payload_digest=value["manifest_payload_digest"],
                selection_pool_payload_digest=value[
                    "selection_pool_payload_digest"
                ],
                selection_payload_digest=value["selection_payload_digest"],
                workflow_payload_digest=value["workflow_payload_digest"],
                candidate_route_payload_digests=routes,
                lean_leaf_receipt_payload_digests=leaves,
                assembly_receipt_payload_digest=value[
                    "assembly_receipt_payload_digest"
                ],
                skeptic_report_payload_digest=value[
                    "skeptic_report_payload_digest"
                ],
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, ExactSpiderBatchWireError):
                raise
            raise ExactSpiderBatchWireError(
                "final audit request fields are malformed"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ExactSpiderFinalAuditRequest":
        value = _decode(
            payload,
            fields=cls._FIELDS,
            label="exact spider final audit request",
        )
        result = cls.from_dict(value)
        if result.to_bytes() != payload:
            _fail("final audit request is not canonical")
        return result

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            **_inert_dict(),
            "assembly_receipt_payload_digest": self.assembly_receipt_payload_digest,
            "candidate_route_payload_digests": list(
                self.candidate_route_payload_digests
            ),
            "lean_leaf_receipt_payload_digests": list(
                self.lean_leaf_receipt_payload_digests
            ),
            "manifest_payload_digest": self.manifest_payload_digest,
            "schema_version": self.schema_version,
            "selection_payload_digest": self.selection_payload_digest,
            "selection_pool_payload_digest": self.selection_pool_payload_digest,
            "skeptic_report_payload_digest": self.skeptic_report_payload_digest,
            "type": self.type,
            "workflow_payload_digest": self.workflow_payload_digest,
        }

    def to_bytes(self) -> bytes:
        return _encode(self.to_dict(), label="exact spider final audit request")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


__all__ = [
    "BATCH_SCOPE",
    "CAMPAIGN_STAGES",
    "CAMPAIGN_STAGE_ORDER",
    "CANDIDATE_ROUTE_PROFILE",
    "CANDIDATE_ROUTE_STAGES",
    "EXACT_SPIDER_BATCH_STAGE_REQUEST_MEDIA_TYPE",
    "EXACT_SPIDER_BATCH_STAGE_REQUEST_TYPE",
    "EXACT_SPIDER_BATCH_WORKFLOW_MEDIA_TYPE",
    "EXACT_SPIDER_BATCH_WORKFLOW_TYPE",
    "EXACT_SPIDER_CANDIDATE_ROUTE_MEDIA_TYPE",
    "EXACT_SPIDER_CANDIDATE_ROUTE_TYPE",
    "EXACT_SPIDER_FINAL_AUDIT_REQUEST_MEDIA_TYPE",
    "EXACT_SPIDER_FINAL_AUDIT_REQUEST_TYPE",
    "ExactSpiderBatchStageRequest",
    "ExactSpiderBatchWireError",
    "ExactSpiderBatchWorkflow",
    "ExactSpiderCandidateRoute",
    "ExactSpiderFinalAuditRequest",
    "INSTANCE_STAGES",
    "LEAF_ROUTES",
    "LEAF_ROUTE_DFS_FALLBACK",
    "LEAF_ROUTE_PROMOTION",
    "LEAF_SCOPES",
    "LEAF_STAGE_ORDER",
    "MAX_DFS_NODE_LIMIT",
    "MAX_EXPLORATION_STRATEGIES",
    "MAX_STAGE_INPUTS",
    "MAX_WIRE_BYTES",
    "STAGES",
    "STAGE_BOUNDED_DFS_FALLBACK",
    "STAGE_EXACT_CANDIDATE_PROMOTION",
    "STAGE_FINAL_AUDIT",
    "STAGE_LEAN_LEAF",
    "STAGE_LIVE_EXPLORATION",
    "STAGE_SKEPTIC",
    "STAGE_THREE_LEAF_ASSEMBLY",
]
