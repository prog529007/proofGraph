"""Deterministic, authority-inert components for one exact spider batch.

The package and workflow records fix *which* three instances may be handled.
This module fixes how candidate bytes cross the executable boundaries:

* a live candidate is promoted only after canonical parsing and two semantic
  verifiers agree;
* an injected deterministic DFS is run at the workflow's precommitted node
  limit, with only a checked ``found`` result producing a candidate route;
* ``node_limit`` and producer-reported ``exhausted`` results remain explicitly
  inconclusive and create no negative evidence;
* Lean preparation transports the exact generated source archive together with
  its bound coordination goal, so the next step does not depend on a shared
  worker/coordinator CAS;
* assembly requires three ordered, passing leaf-check receipts; and
* the final audit replays the complete package and receipt ancestry.

Every record and checker result here is research-only.  No function constructs
core ProofGraph records, closes a claim, or generalizes beyond the selected
three instances.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any, ClassVar, Final, Protocol

from proofgraph.canonical import SCHEMA_VERSION, canonical_json_bytes, sha256_digest
from proofgraph.research import (
    ResearchNodeEnvelope,
    ResearchOutputBlob,
    ResearchSubmission,
)
from proofgraph.storage import ContentAddressedStore
from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys
from proofgraph_research.models import (
    RawResearchCheckOutcome,
    ResearchCheckVerdict,
)
from proofgraph_spiders.graceful import verify_graceful_labeling
from proofgraph_spiders.graphs import spider_graph
from proofgraph_spiders.independent import verify_graceful_labeling_independent
from proofgraph_spiders.models import (
    GracefulLabelingCertificate,
    SixArmSpiderInstance,
)
from proofgraph_spiders.search import SpiderSearchResult, SpiderSearchStatus
import proofgraph_spiders.graphs as graph_derivation_module
import proofgraph_spiders.models as spider_models_module
import proofgraph_spiders.search as spider_search_module
import proofgraph_spider_exact_batch.hints as exact_batch_hints_module
import proofgraph_spider_research.end_to_end_lean as generic_lean_module
import proofgraph_spider_research.end_to_end_sources as generic_sources_module
import proofgraph_spider_research.end_to_end_wire as generic_wire_module
from proofgraph_spider_research.end_to_end_wire import (
    LEAN_GOAL_MEDIA_TYPE,
    LeanCheckObservation,
    LeanGoal,
)
from proofgraph_spider_research.end_to_end_lean import (
    LEAN_SOURCE_ARCHIVE_MEDIA_TYPE,
    build_deterministic_lean_audit_source,
    build_lean_source_archive,
    deterministic_lean_checker_identity,
)
from proofgraph_spider_research.end_to_end_sources import (
    SPIDER_LEAN_CANDIDATE_CHECK_COMMAND,
)

import proofgraph_spiders.graceful as primary_verifier_module
import proofgraph_spiders.independent as independent_verifier_module

from .package import (
    EXACT_SPIDER_BATCH_SIZE,
    ExactSpiderBatchManifest,
    ExactSpiderHashSelection,
    ExactSpiderSelectionPool,
)
from .hints import ExactSpiderNearLabelingHint
from .lean import (
    EXACT_SPIDER_LEAN_ALLOWED_AXIOMS,
    EXACT_SPIDER_LEAN_AUDIT_MODULE_NAME,
    EXACT_SPIDER_LEAN_AUDIT_PATH,
    EXACT_SPIDER_LEAN_MODULE_NAME,
    EXACT_SPIDER_LEAN_NAMESPACE,
    EXACT_SPIDER_LEAN_SOURCE_PATH,
    exact_spider_assembly_expected_type,
    exact_spider_assembly_theorem_name,
    prepare_exact_spider_assembly_lean_goal,
    prepare_exact_spider_leaf_lean_goal,
    render_exact_spider_assembly_source,
    render_exact_spider_leaf_source,
)
import proofgraph_spider_exact_batch.lean as exact_batch_lean_module
from .wire import (
    BATCH_SCOPE,
    LEAF_ROUTE_DFS_FALLBACK,
    LEAF_ROUTE_PROMOTION,
    LEAF_SCOPES,
    MAX_DFS_NODE_LIMIT,
    STAGE_BOUNDED_DFS_FALLBACK,
    STAGE_EXACT_CANDIDATE_PROMOTION,
    STAGE_LIVE_EXPLORATION,
    STAGE_LEAN_LEAF,
    STAGE_SKEPTIC,
    STAGE_THREE_LEAF_ASSEMBLY,
    ExactSpiderBatchStageRequest,
    ExactSpiderBatchWorkflow,
    ExactSpiderCandidateRoute,
    ExactSpiderFinalAuditRequest,
)


class ExactSpiderBatchComponentError(ValueError):
    """A component input, output, or package binding is inconsistent."""


PROMOTION_ACTION_KIND: Final[str] = "promote-exact-spider-candidate"
BOUNDED_DFS_ACTION_KIND: Final[str] = "bounded-dfs-exact-spider"
LEAN_PREPARATION_ACTION_KIND: Final[str] = "prepare-exact-spider-lean-goal"
ASSEMBLY_ACTION_KIND: Final[str] = "assemble-exact-spider-three-leaf"
FINAL_AUDIT_ACTION_KIND: Final[str] = "audit-exact-spider-batch"
ACTION_KINDS: Final[frozenset[str]] = frozenset(
    {
        PROMOTION_ACTION_KIND,
        BOUNDED_DFS_ACTION_KIND,
        LEAN_PREPARATION_ACTION_KIND,
        ASSEMBLY_ACTION_KIND,
        FINAL_AUDIT_ACTION_KIND,
    }
)

CANDIDATE_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.graceful-labeling-certificate+json"
)
CANDIDATE_CHECK_RECEIPT_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.exact-spider-candidate-check-receipt+json"
)
DFS_OBSERVATION_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.exact-spider-dfs-observation+json"
)
CANDIDATE_ROUTE_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.exact-spider-candidate-route+json"
)
LEAN_GOAL_PREPARATION_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.exact-spider-lean-goal-preparation+json"
)
CHECKED_LEAN_RECEIPT_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.exact-spider-checked-lean-receipt+json"
)
# Backward-compatible spelling used by the leaf coordinator.  The canonical
# record also represents the checked batch assembly, so the generic name above
# is the normative one.
LEAN_LEAF_RECEIPT_MEDIA_TYPE: Final[str] = CHECKED_LEAN_RECEIPT_MEDIA_TYPE
ASSEMBLY_RECEIPT_MEDIA_TYPE: Final[str] = CHECKED_LEAN_RECEIPT_MEDIA_TYPE
SKEPTIC_REPORT_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.exact-spider-skeptic-report+json"
)
FINAL_AUDIT_REPORT_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.exact-spider-final-audit-report+json"
)

EXACT_SPIDER_CANDIDATE_CHECK_RECEIPT_TYPE: Final[str] = (
    "proofgraph.spiders.exact-batch/CandidateCheckReceipt@1"
)
EXACT_SPIDER_DFS_OBSERVATION_TYPE: Final[str] = (
    "proofgraph.spiders.exact-batch/DFSObservation@2"
)
EXACT_SPIDER_LEAN_GOAL_PREPARATION_TYPE: Final[str] = (
    "proofgraph.spiders.exact-batch/LeanGoalPreparation@1"
)
EXACT_SPIDER_CHECKED_LEAN_RECEIPT_TYPE: Final[str] = (
    "proofgraph.spiders.exact-batch/CheckedLeanReceipt@1"
)
EXACT_SPIDER_LEAN_LEAF_RECEIPT_TYPE: Final[str] = (
    EXACT_SPIDER_CHECKED_LEAN_RECEIPT_TYPE
)
EXACT_SPIDER_ASSEMBLY_RECEIPT_TYPE: Final[str] = (
    EXACT_SPIDER_CHECKED_LEAN_RECEIPT_TYPE
)
EXACT_SPIDER_SKEPTIC_REPORT_TYPE: Final[str] = (
    "proofgraph.spiders.exact-batch/SkepticReport@1"
)
EXACT_SPIDER_FINAL_AUDIT_REPORT_TYPE: Final[str] = (
    "proofgraph.spiders.exact-batch/FinalAuditReport@1"
)

LEAN_GOAL_PREPARATION_PROFILE: Final[str] = (
    "exact-instance-candidate-route-to-lean-renderer-input-v1"
)
ASSEMBLY_PROFILE: Final[str] = "ordered-three-passing-lean-leaves-v1"
FINAL_AUDIT_PROFILE: Final[str] = (
    "package-route-lean-assembly-skeptic-replay-v1"
)
SKEPTIC_DISPOSITION_CLEAR: Final[str] = "clear"
SKEPTIC_DISPOSITION_BLOCKED: Final[str] = "blocked"
SKEPTIC_DISPOSITIONS: Final[frozenset[str]] = frozenset(
    {SKEPTIC_DISPOSITION_CLEAR, SKEPTIC_DISPOSITION_BLOCKED}
)
FINAL_AUDIT_RESULTS: Final[frozenset[str]] = frozenset(
    {"pass", "inconclusive"}
)

_ACTION_STAGE: Final[Mapping[str, str]] = {
    PROMOTION_ACTION_KIND: STAGE_EXACT_CANDIDATE_PROMOTION,
    BOUNDED_DFS_ACTION_KIND: STAGE_BOUNDED_DFS_FALLBACK,
    LEAN_PREPARATION_ACTION_KIND: STAGE_LEAN_LEAF,
    ASSEMBLY_ACTION_KIND: STAGE_THREE_LEAF_ASSEMBLY,
}
_CAPABILITY: Final[Mapping[str, str]] = {
    PROMOTION_ACTION_KIND: "check-exact-spider-live-candidate",
    BOUNDED_DFS_ACTION_KIND: "check-exact-spider-bounded-dfs-result",
    LEAN_PREPARATION_ACTION_KIND: "check-exact-spider-lean-goal-binding",
    ASSEMBLY_ACTION_KIND: "check-exact-spider-three-leaf-assembly",
    FINAL_AUDIT_ACTION_KIND: "check-exact-spider-final-audit",
}
_INERT_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "authoritative_status_created",
        "authority_effect",
        "closure_created",
        "universal_claim_created",
    }
)
_MAX_COMPONENT_BYTES: Final[int] = 1024 * 1024
_ISSUE = re.compile(r"\A[a-z][a-z0-9-]{0,127}\Z")
_EXPLORATION_MEMO_TYPE: Final[str] = (
    "proofgraph.spiders.exact-batch/ExplorationMemo@2"
)
_EXPLORATION_MEMO_FIELDS: Final[frozenset[str]] = frozenset(
    {
        *_INERT_FIELDS,
        "body",
        "candidate_certificate_payload_digest",
        "instance_payload_digest",
        "leaf_ordinal",
        "manifest_payload_digest",
        "near_labeling_hint_payload_digest",
        "ordered_input_digests",
        "request_payload_digest",
        "schema_version",
        "subject_claim_digest",
        "type",
        "workflow_payload_digest",
    }
)


def _fail(message: str) -> None:
    raise ExactSpiderBatchComponentError(message)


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


def _leaf(value: object, *, label: str = "leaf ordinal") -> int:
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
    count: int,
) -> tuple[str, ...]:
    if type(value) is not tuple or len(value) != count:
        _fail(f"{label} must contain exactly {count} digests")
    result = tuple(
        _digest(item, label=f"{label}[{ordinal}]")
        for ordinal, item in enumerate(value)
    )
    if len(set(result)) != len(result):
        _fail(f"{label} must be duplicate-free")
    return result


def _wire_digest_tuple(value: object, *, label: str, count: int) -> tuple[str, ...]:
    if type(value) is not list:
        _fail(f"{label} must be an array")
    return _digest_tuple(tuple(value), label=label, count=count)


def _issues(value: object) -> tuple[str, ...]:
    if type(value) is not tuple or len(value) > 32:
        _fail("skeptic blocking issues must be a bounded tuple")
    for issue in value:
        if type(issue) is not str or _ISSUE.fullmatch(issue) is None:
            _fail("skeptic blocking issues must be lowercase tokens")
    if value != tuple(sorted(set(value))):
        _fail("skeptic blocking issues must be sorted and unique")
    return value


def _inert_dict() -> dict[str, object]:
    return {
        "authoritative_status_created": False,
        "authority_effect": "none",
        "closure_created": False,
        "universal_claim_created": False,
    }


def _require_constants(
    value: Mapping[str, Any], *, label: str, expected_type: str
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


def _require_inert(record: object, *, label: str) -> None:
    if (
        getattr(record, "schema_version", None) != SCHEMA_VERSION
        or getattr(record, "authority_effect", None) != "none"
        or type(getattr(record, "authoritative_status_created", None)) is not bool
        or getattr(record, "authoritative_status_created")
        or type(getattr(record, "closure_created", None)) is not bool
        or getattr(record, "closure_created")
        or type(getattr(record, "universal_claim_created", None)) is not bool
        or getattr(record, "universal_claim_created")
    ):
        _fail(f"{label} cannot create authority or a universal claim")


def _decode(payload: bytes, *, fields: frozenset[str], label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= _MAX_COMPONENT_BYTES:
        _fail(f"{label} bytes are outside their bound")
    try:
        value = decode_canonical_object(payload, label=label)
        require_exact_keys(value, fields, label=label)
    except (GraphSchemaError, TypeError, ValueError) as exc:
        raise ExactSpiderBatchComponentError(str(exc)) from exc
    return value


def _encode(value: Mapping[str, Any], *, label: str) -> bytes:
    try:
        payload = canonical_json_bytes(value)
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ExactSpiderBatchComponentError(
            f"{label} is not canonical JSON"
        ) from exc
    if not 0 < len(payload) <= _MAX_COMPONENT_BYTES:
        _fail(f"{label} bytes are outside their bound")
    return payload


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderCandidateCheckReceipt:
    """Dual-verifier receipt for one exact positive certificate."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            *_INERT_FIELDS,
            "candidate_payload_digest",
            "configured_dfs_node_limit",
            "dfs_nodes_visited",
            "exploration_memo_payload_digest",
            "graph_payload_digest",
            "independent_verified",
            "instance_payload_digest",
            "leaf_ordinal",
            "manifest_payload_digest",
            "primary_verified",
            "request_payload_digest",
            "route",
            "schema_version",
            "type",
            "workflow_payload_digest",
        }
    )

    request_payload_digest: str
    manifest_payload_digest: str
    workflow_payload_digest: str
    leaf_ordinal: int
    instance_payload_digest: str
    graph_payload_digest: str
    exploration_memo_payload_digest: str
    candidate_payload_digest: str
    route: str
    configured_dfs_node_limit: int
    dfs_nodes_visited: int
    primary_verified: bool = True
    independent_verified: bool = True
    schema_version: int = SCHEMA_VERSION
    type: str = EXACT_SPIDER_CANDIDATE_CHECK_RECEIPT_TYPE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        _require_inert(self, label="candidate check receipt")
        if self.type != EXACT_SPIDER_CANDIDATE_CHECK_RECEIPT_TYPE:
            _fail("candidate check receipt type is unsupported")
        for value, label in (
            (self.request_payload_digest, "candidate receipt request"),
            (self.manifest_payload_digest, "candidate receipt manifest"),
            (self.workflow_payload_digest, "candidate receipt workflow"),
            (self.instance_payload_digest, "candidate receipt instance"),
            (self.graph_payload_digest, "candidate receipt graph"),
            (
                self.exploration_memo_payload_digest,
                "candidate receipt exploration memo",
            ),
            (self.candidate_payload_digest, "candidate receipt candidate"),
        ):
            _digest(value, label=label)
        _leaf(self.leaf_ordinal)
        _integer(
            self.configured_dfs_node_limit,
            label="candidate receipt configured DFS node limit",
            minimum=1,
            maximum=MAX_DFS_NODE_LIMIT,
        )
        _integer(
            self.dfs_nodes_visited,
            label="candidate receipt DFS nodes visited",
            maximum=self.configured_dfs_node_limit,
        )
        if type(self.primary_verified) is not bool or not self.primary_verified:
            _fail("candidate receipt requires the primary verifier")
        if (
            type(self.independent_verified) is not bool
            or not self.independent_verified
        ):
            _fail("candidate receipt requires the independent verifier")
        if self.route == LEAF_ROUTE_PROMOTION:
            if self.dfs_nodes_visited != 0:
                _fail("promoted candidate receipt cannot claim DFS work")
        elif self.route == LEAF_ROUTE_DFS_FALLBACK:
            if self.dfs_nodes_visited == 0:
                _fail("fallback candidate receipt must visit a search node")
        else:
            _fail("candidate check receipt route is unsupported")

    @classmethod
    def from_dict(cls, value: object) -> "ExactSpiderCandidateCheckReceipt":
        if type(value) is not dict:
            _fail("candidate check receipt must be exactly an object")
        try:
            require_exact_keys(value, cls._FIELDS, label="candidate check receipt")
        except GraphSchemaError as exc:
            raise ExactSpiderBatchComponentError(str(exc)) from exc
        _require_constants(
            value,
            label="candidate check receipt",
            expected_type=EXACT_SPIDER_CANDIDATE_CHECK_RECEIPT_TYPE,
        )
        try:
            return cls(
                request_payload_digest=value["request_payload_digest"],
                manifest_payload_digest=value["manifest_payload_digest"],
                workflow_payload_digest=value["workflow_payload_digest"],
                leaf_ordinal=value["leaf_ordinal"],
                instance_payload_digest=value["instance_payload_digest"],
                graph_payload_digest=value["graph_payload_digest"],
                exploration_memo_payload_digest=value[
                    "exploration_memo_payload_digest"
                ],
                candidate_payload_digest=value["candidate_payload_digest"],
                route=value["route"],
                configured_dfs_node_limit=value["configured_dfs_node_limit"],
                dfs_nodes_visited=value["dfs_nodes_visited"],
                primary_verified=value["primary_verified"],
                independent_verified=value["independent_verified"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, ExactSpiderBatchComponentError):
                raise
            raise ExactSpiderBatchComponentError(
                "candidate check receipt fields are malformed"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ExactSpiderCandidateCheckReceipt":
        value = _decode(payload, fields=cls._FIELDS, label="candidate check receipt")
        result = cls.from_dict(value)
        if result.to_bytes() != payload:
            _fail("candidate check receipt is not canonical")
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
            "graph_payload_digest": self.graph_payload_digest,
            "independent_verified": self.independent_verified,
            "instance_payload_digest": self.instance_payload_digest,
            "leaf_ordinal": self.leaf_ordinal,
            "manifest_payload_digest": self.manifest_payload_digest,
            "primary_verified": self.primary_verified,
            "request_payload_digest": self.request_payload_digest,
            "route": self.route,
            "schema_version": self.schema_version,
            "type": self.type,
            "workflow_payload_digest": self.workflow_payload_digest,
        }

    def to_bytes(self) -> bytes:
        return _encode(self.to_dict(), label="candidate check receipt")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderDFSObservation:
    """Bound telemetry for a DFS run that produced no positive candidate."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            *_INERT_FIELDS,
            "configured_dfs_node_limit",
            "dfs_nodes_visited",
            "exploration_memo_payload_digest",
            "graph_payload_digest",
            "instance_payload_digest",
            "leaf_ordinal",
            "manifest_payload_digest",
            "near_labeling_hint_payload_digest",
            "request_payload_digest",
            "schema_version",
            "status",
            "type",
            "workflow_payload_digest",
        }
    )

    request_payload_digest: str
    manifest_payload_digest: str
    workflow_payload_digest: str
    leaf_ordinal: int
    instance_payload_digest: str
    graph_payload_digest: str
    exploration_memo_payload_digest: str
    configured_dfs_node_limit: int
    dfs_nodes_visited: int
    status: str
    near_labeling_hint_payload_digest: str | None = None
    schema_version: int = SCHEMA_VERSION
    type: str = EXACT_SPIDER_DFS_OBSERVATION_TYPE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        _require_inert(self, label="DFS observation")
        if self.type != EXACT_SPIDER_DFS_OBSERVATION_TYPE:
            _fail("DFS observation type is unsupported")
        for value, label in (
            (self.request_payload_digest, "DFS observation request"),
            (self.manifest_payload_digest, "DFS observation manifest"),
            (self.workflow_payload_digest, "DFS observation workflow"),
            (self.instance_payload_digest, "DFS observation instance"),
            (self.graph_payload_digest, "DFS observation graph"),
            (
                self.exploration_memo_payload_digest,
                "DFS observation exploration memo",
            ),
        ):
            _digest(value, label=label)
        if self.near_labeling_hint_payload_digest is not None:
            _digest(
                self.near_labeling_hint_payload_digest,
                label="DFS observation near-labeling hint",
            )
        _leaf(self.leaf_ordinal)
        _integer(
            self.configured_dfs_node_limit,
            label="DFS observation configured node limit",
            minimum=1,
            maximum=MAX_DFS_NODE_LIMIT,
        )
        _integer(
            self.dfs_nodes_visited,
            label="DFS observation nodes visited",
            maximum=self.configured_dfs_node_limit,
        )
        if self.status == SpiderSearchStatus.NODE_LIMIT.value:
            if self.dfs_nodes_visited != self.configured_dfs_node_limit:
                _fail("node-limit observation must consume its exact node limit")
        elif self.status == SpiderSearchStatus.EXHAUSTED.value:
            if self.dfs_nodes_visited == 0:
                _fail("exhausted observation must visit at least one node")
        else:
            _fail("DFS non-candidate observation status is unsupported")

    @classmethod
    def from_dict(cls, value: object) -> "ExactSpiderDFSObservation":
        if type(value) is not dict:
            _fail("DFS observation must be exactly an object")
        try:
            require_exact_keys(value, cls._FIELDS, label="DFS observation")
        except GraphSchemaError as exc:
            raise ExactSpiderBatchComponentError(str(exc)) from exc
        _require_constants(
            value,
            label="DFS observation",
            expected_type=EXACT_SPIDER_DFS_OBSERVATION_TYPE,
        )
        try:
            return cls(
                request_payload_digest=value["request_payload_digest"],
                manifest_payload_digest=value["manifest_payload_digest"],
                workflow_payload_digest=value["workflow_payload_digest"],
                leaf_ordinal=value["leaf_ordinal"],
                instance_payload_digest=value["instance_payload_digest"],
                graph_payload_digest=value["graph_payload_digest"],
                exploration_memo_payload_digest=value[
                    "exploration_memo_payload_digest"
                ],
                near_labeling_hint_payload_digest=value[
                    "near_labeling_hint_payload_digest"
                ],
                configured_dfs_node_limit=value["configured_dfs_node_limit"],
                dfs_nodes_visited=value["dfs_nodes_visited"],
                status=value["status"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, ExactSpiderBatchComponentError):
                raise
            raise ExactSpiderBatchComponentError(
                "DFS observation fields are malformed"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ExactSpiderDFSObservation":
        value = _decode(payload, fields=cls._FIELDS, label="DFS observation")
        result = cls.from_dict(value)
        if result.to_bytes() != payload:
            _fail("DFS observation is not canonical")
        return result

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            **_inert_dict(),
            "configured_dfs_node_limit": self.configured_dfs_node_limit,
            "dfs_nodes_visited": self.dfs_nodes_visited,
            "exploration_memo_payload_digest": (
                self.exploration_memo_payload_digest
            ),
            "graph_payload_digest": self.graph_payload_digest,
            "instance_payload_digest": self.instance_payload_digest,
            "leaf_ordinal": self.leaf_ordinal,
            "manifest_payload_digest": self.manifest_payload_digest,
            "near_labeling_hint_payload_digest": (
                self.near_labeling_hint_payload_digest
            ),
            "request_payload_digest": self.request_payload_digest,
            "schema_version": self.schema_version,
            "status": self.status,
            "type": self.type,
            "workflow_payload_digest": self.workflow_payload_digest,
        }

    def to_bytes(self) -> bytes:
        return _encode(self.to_dict(), label="DFS observation")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


class DeterministicSpiderFinder(Protocol):
    """Injected deterministic finder used only by the bounded fallback."""

    def __call__(
        self,
        instance: SixArmSpiderInstance,
        *,
        node_limit: int,
        preferred_vertex_labels: tuple[int, ...] | None = None,
    ) -> SpiderSearchResult: ...


def _source_digest(path: str) -> str:
    return sha256_digest(Path(path).read_bytes())


_COMPONENT_CLOSURE_DIGEST: Final[str] = sha256_digest(
    canonical_json_bytes(
        {
            "component_source": _source_digest(__file__),
            "graph_derivation_source": _source_digest(
                graph_derivation_module.__file__
            ),
            "generic_lean_boundary_source": _source_digest(
                generic_lean_module.__file__
            ),
            "generic_lean_sources_source": _source_digest(
                generic_sources_module.__file__
            ),
            "generic_lean_wire_source": _source_digest(
                generic_wire_module.__file__
            ),
            "independent_verifier_source": _source_digest(
                independent_verifier_module.__file__
            ),
            "near_labeling_hint_source": _source_digest(
                exact_batch_hints_module.__file__
            ),
            "lean_derivation_source": _source_digest(
                exact_batch_lean_module.__file__
            ),
            "package_source": _source_digest(
                str(Path(__file__).with_name("package.py"))
            ),
            "primary_verifier_source": _source_digest(
                primary_verifier_module.__file__
            ),
            "spider_models_source": _source_digest(
                spider_models_module.__file__
            ),
            "spider_search_schema_source": _source_digest(
                spider_search_module.__file__
            ),
            "wire_source": _source_digest(str(Path(__file__).with_name("wire.py"))),
        }
    )
)
EXACT_SPIDER_COMPONENT_SOURCE_CLOSURE_DIGEST: Final[str] = (
    _COMPONENT_CLOSURE_DIGEST
)


def exact_spider_component_worker_identity(
    action_kind: str,
    workflow: ExactSpiderBatchWorkflow,
    *,
    implementation_identity_digest: str | None = None,
) -> str:
    """Bind a worker implementation to one exact workflow and package."""

    if type(action_kind) is not str or action_kind not in ACTION_KINDS:
        _fail("exact spider component action kind is unsupported")
    if type(workflow) is not ExactSpiderBatchWorkflow:
        _fail("exact spider component worker requires an exact workflow")
    workflow.__post_init__()
    if action_kind == BOUNDED_DFS_ACTION_KIND:
        implementation = _digest(
            implementation_identity_digest,
            label="bounded DFS implementation identity",
        )
    else:
        if implementation_identity_digest is not None:
            _fail("static exact spider component rejects injected identity")
        implementation = _COMPONENT_CLOSURE_DIGEST
    return sha256_digest(
        canonical_json_bytes(
            {
                "action_kind": action_kind,
                "component_closure_digest": _COMPONENT_CLOSURE_DIGEST,
                "coordinator_derivation_identity_digest": (
                    workflow.coordinator_derivation_identity_digest
                ),
                "implementation_identity_digest": implementation,
                "manifest_payload_digest": workflow.manifest_payload_digest,
                "profile": "proofgraph.spiders.exact-batch/component-worker/1",
                "workflow_payload_digest": workflow.payload_digest,
            }
        )
    )


def exact_spider_component_checker_identity(
    action_kind: str,
    workflow: ExactSpiderBatchWorkflow,
    worker_identity_digest: str,
) -> str:
    if type(action_kind) is not str or action_kind not in ACTION_KINDS:
        _fail("exact spider component action kind is unsupported")
    if type(workflow) is not ExactSpiderBatchWorkflow:
        _fail("exact spider component checker requires an exact workflow")
    workflow.__post_init__()
    worker = _digest(worker_identity_digest, label="checked worker identity")
    return sha256_digest(
        canonical_json_bytes(
            {
                "action_kind": action_kind,
                "capability": _CAPABILITY[action_kind],
                "component_closure_digest": _COMPONENT_CLOSURE_DIGEST,
                "manifest_payload_digest": workflow.manifest_payload_digest,
                "profile": "proofgraph.spiders.exact-batch/component-checker/1",
                "worker_identity_digest": worker,
                "workflow_payload_digest": workflow.payload_digest,
            }
        )
    )


def _exact_inputs(
    envelope: ResearchNodeEnvelope,
    resolved_inputs: Mapping[str, bytes],
) -> dict[str, bytes]:
    if type(envelope) is not ResearchNodeEnvelope:
        _fail("exact spider component envelope has the wrong type")
    envelope.__post_init__()
    required = {envelope.target_digest, *envelope.context_digests}
    if not isinstance(resolved_inputs, Mapping) or set(resolved_inputs) != required:
        _fail("exact spider component inputs differ from its exact envelope")
    result = dict(resolved_inputs)
    for digest_value, payload in result.items():
        if type(payload) is not bytes or sha256_digest(payload) != digest_value:
            _fail("exact spider component input bytes differ from their digest")
    return result


def _store_inputs(
    store: ContentAddressedStore, envelope: ResearchNodeEnvelope
) -> dict[str, bytes]:
    return _exact_inputs(
        envelope,
        {
            digest_value: store.get(digest_value)
            for digest_value in {
                envelope.target_digest,
                *envelope.context_digests,
            }
        },
    )


def _stage_material(
    *,
    envelope: ResearchNodeEnvelope,
    inputs: Mapping[str, bytes],
    workflow: ExactSpiderBatchWorkflow,
    action_kind: str,
) -> tuple[
    ExactSpiderBatchStageRequest,
    ExactSpiderBatchManifest,
    SixArmSpiderInstance | None,
    int | None,
]:
    request = ExactSpiderBatchStageRequest.from_bytes(inputs[envelope.target_digest])
    expected_stage = _ACTION_STAGE[action_kind]
    if request.stage != expected_stage:
        _fail("exact spider component received another stage")
    if envelope.context_digests != tuple(sorted(request.ordered_input_digests)):
        _fail("exact spider component context differs from stage inputs")
    if request.workflow_payload_digest != workflow.payload_digest:
        _fail("exact spider component received another workflow")
    request.require_matches(workflow)
    manifest_payload = inputs[request.ordered_input_digests[0]]
    workflow_payload = inputs[request.ordered_input_digests[1]]
    manifest = ExactSpiderBatchManifest.from_bytes(manifest_payload)
    observed_workflow = ExactSpiderBatchWorkflow.from_bytes(workflow_payload)
    if observed_workflow != workflow:
        _fail("exact spider component workflow bytes changed")
    workflow.require_matches(manifest)
    if request.scope == BATCH_SCOPE:
        return request, manifest, None, None
    ordinal = LEAF_SCOPES.index(request.scope)
    instance_payload = inputs[request.ordered_input_digests[2]]
    instance = SixArmSpiderInstance.from_bytes(instance_payload)
    expected_instance = manifest.instances[ordinal]
    if (
        instance != expected_instance
        or instance.to_bytes() != instance_payload
        or instance.payload_digest != request.subject_payload_digest
    ):
        _fail("exact spider component resolved another exact instance")
    return request, manifest, instance, ordinal


def _current_exploration_memo(payload: bytes) -> dict[str, Any]:
    """Parse the current memo shape without importing the cyclic Codex module."""

    try:
        memo = decode_canonical_object(
            payload, label="bounded DFS exploration memo"
        )
        require_exact_keys(
            memo,
            _EXPLORATION_MEMO_FIELDS,
            label="bounded DFS exploration memo",
        )
    except (GraphSchemaError, KeyError, TypeError, ValueError) as exc:
        raise ExactSpiderBatchComponentError(
            "bounded DFS structured hint requires its exact exploration memo"
        ) from exc
    memo_constants: dict[str, object] = {
        "authoritative_status_created": False,
        "authority_effect": "none",
        "closure_created": False,
        "schema_version": SCHEMA_VERSION,
        "type": _EXPLORATION_MEMO_TYPE,
        "universal_claim_created": False,
    }
    if any(
        type(memo.get(name)) is not type(expected)
        or memo.get(name) != expected
        for name, expected in memo_constants.items()
    ):
        _fail("bounded DFS exploration memo constants changed")
    return memo


def _bound_exploration_source_request(
    *,
    memo: Mapping[str, Any],
    request: ExactSpiderBatchStageRequest,
    workflow: ExactSpiderBatchWorkflow,
    instance: SixArmSpiderInstance,
    ordinal: int,
    expected_candidate_digest: str | None,
    expected_hint_digest: str | None,
) -> ExactSpiderBatchStageRequest:
    """Replay one current memo's live request and fallback-route bindings."""

    raw_inputs = memo.get("ordered_input_digests")
    if type(raw_inputs) is not list:
        _fail("bounded DFS exploration memo inputs must be an array")
    try:
        source_request = ExactSpiderBatchStageRequest(
            stage=STAGE_LIVE_EXPLORATION,
            scope=LEAF_SCOPES[ordinal],
            subject_claim_digest=memo["subject_claim_digest"],
            subject_payload_digest=memo["instance_payload_digest"],
            manifest_payload_digest=memo["manifest_payload_digest"],
            workflow_payload_digest=memo["workflow_payload_digest"],
            ordered_input_digests=tuple(raw_inputs),
        )
        source_request.require_matches(workflow)
    except (KeyError, TypeError, ValueError) as exc:
        raise ExactSpiderBatchComponentError(
            "bounded DFS exploration memo request binding is malformed"
        ) from exc
    expected_memo_bindings = (
        source_request.payload_digest,
        request.manifest_payload_digest,
        request.workflow_payload_digest,
        ordinal,
        instance.payload_digest,
        request.subject_claim_digest,
    )
    observed_memo_bindings = (
        memo.get("request_payload_digest"),
        memo.get("manifest_payload_digest"),
        memo.get("workflow_payload_digest"),
        memo.get("leaf_ordinal"),
        memo.get("instance_payload_digest"),
        memo.get("subject_claim_digest"),
    )
    if observed_memo_bindings != expected_memo_bindings:
        _fail("bounded DFS exploration memo was cross-spliced")
    if memo.get("candidate_certificate_payload_digest") != expected_candidate_digest:
        if expected_candidate_digest is None:
            _fail(
                "bounded DFS exploration memo names a live candidate for promotion"
            )
        _fail("promotion exploration memo or candidate was cross-spliced")
    if memo.get("near_labeling_hint_payload_digest") != expected_hint_digest:
        if expected_hint_digest is None:
            _fail("bounded DFS request omitted its memo-bound near-labeling hint")
        _fail("bounded DFS exploration memo or hint was cross-spliced")
    return source_request


def _bounded_dfs_hint(
    *,
    request: ExactSpiderBatchStageRequest,
    workflow: ExactSpiderBatchWorkflow,
    instance: SixArmSpiderInstance,
    ordinal: int,
    inputs: Mapping[str, bytes],
) -> ExactSpiderNearLabelingHint | None:
    """Replay the optional memo-bound hint without importing the Codex module."""

    memo_digest = request.ordered_input_digests[3]
    if len(request.ordered_input_digests) == 4:
        # Old/opaque memos remain valid inputs for the original fallback route.
        # A current canonical memo, however, is the sole binder of its separate
        # hint blob and therefore cannot silently lose a non-null hint digest.
        try:
            decoded = decode_canonical_object(
                inputs[memo_digest], label="bounded DFS exploration memo"
            )
        except (GraphSchemaError, TypeError, ValueError):
            return None
        if decoded.get("type") != _EXPLORATION_MEMO_TYPE:
            return None
        memo = _current_exploration_memo(inputs[memo_digest])
        _bound_exploration_source_request(
            memo=memo,
            request=request,
            workflow=workflow,
            instance=instance,
            ordinal=ordinal,
            expected_candidate_digest=None,
            expected_hint_digest=None,
        )
        return None
    if len(request.ordered_input_digests) != 5:
        _fail("bounded DFS request must name one memo and at most one hint")
    _, hint_digest = request.ordered_input_digests[3:]
    memo = _current_exploration_memo(inputs[memo_digest])
    source_request = _bound_exploration_source_request(
        memo=memo,
        request=request,
        workflow=workflow,
        instance=instance,
        ordinal=ordinal,
        expected_candidate_digest=None,
        expected_hint_digest=hint_digest,
    )
    try:
        hint = ExactSpiderNearLabelingHint.from_bytes(inputs[hint_digest])
        hint.require_for(source_request, workflow, instance)
    except Exception as exc:
        raise ExactSpiderBatchComponentError(
            "bounded DFS near-labeling hint failed exact replay"
        ) from exc
    return hint


def _require_promotion_memo(
    *,
    request: ExactSpiderBatchStageRequest,
    workflow: ExactSpiderBatchWorkflow,
    instance: SixArmSpiderInstance,
    ordinal: int,
    memo_payload: bytes,
    candidate_digest: str,
) -> None:
    """Bind current memos while preserving the legacy opaque promotion route."""

    try:
        decoded = decode_canonical_object(
            memo_payload, label="promotion exploration memo"
        )
    except (GraphSchemaError, TypeError, ValueError):
        return
    if decoded.get("type") != _EXPLORATION_MEMO_TYPE:
        return
    memo = _current_exploration_memo(memo_payload)
    _bound_exploration_source_request(
        memo=memo,
        request=request,
        workflow=workflow,
        instance=instance,
        ordinal=ordinal,
        expected_candidate_digest=candidate_digest,
        expected_hint_digest=None,
    )


def _dual_verify(
    instance: SixArmSpiderInstance, payload: bytes
) -> GracefulLabelingCertificate:
    if type(payload) is not bytes:
        _fail("exact spider candidate must be bytes")
    try:
        candidate = GracefulLabelingCertificate.from_bytes(payload)
    except (GraphSchemaError, TypeError, ValueError) as exc:
        raise ExactSpiderBatchComponentError(
            "exact spider candidate is malformed"
        ) from exc
    if candidate.to_bytes() != payload:
        _fail("exact spider candidate is not canonical")
    graph = spider_graph(instance)
    if (
        candidate.instance_payload_digest != instance.payload_digest
        or candidate.graph_payload_digest != graph.payload_digest
    ):
        _fail("exact spider candidate names another instance or graph")
    try:
        primary = verify_graceful_labeling(instance, candidate)
        independent = verify_graceful_labeling_independent(instance, candidate)
    except Exception as exc:
        raise ExactSpiderBatchComponentError(
            "exact spider candidate verifier raised"
        ) from exc
    if not primary or not independent:
        _fail("exact spider candidate failed dual semantic replay")
    return candidate


def _candidate_receipt_and_route(
    *,
    request: ExactSpiderBatchStageRequest,
    workflow: ExactSpiderBatchWorkflow,
    instance: SixArmSpiderInstance,
    ordinal: int,
    exploration_memo_payload_digest: str,
    candidate_payload: bytes,
    route: str,
    dfs_nodes_visited: int,
) -> tuple[ExactSpiderCandidateCheckReceipt, ExactSpiderCandidateRoute]:
    candidate = _dual_verify(instance, candidate_payload)
    receipt = ExactSpiderCandidateCheckReceipt(
        request_payload_digest=request.payload_digest,
        manifest_payload_digest=workflow.manifest_payload_digest,
        workflow_payload_digest=workflow.payload_digest,
        leaf_ordinal=ordinal,
        instance_payload_digest=instance.payload_digest,
        graph_payload_digest=candidate.graph_payload_digest,
        exploration_memo_payload_digest=exploration_memo_payload_digest,
        candidate_payload_digest=sha256_digest(candidate_payload),
        route=route,
        configured_dfs_node_limit=workflow.dfs_node_limit,
        dfs_nodes_visited=dfs_nodes_visited,
    )
    candidate_route = ExactSpiderCandidateRoute(
        manifest_payload_digest=workflow.manifest_payload_digest,
        workflow_payload_digest=workflow.payload_digest,
        leaf_ordinal=ordinal,
        instance_payload_digest=instance.payload_digest,
        exploration_memo_payload_digest=exploration_memo_payload_digest,
        candidate_payload_digest=receipt.candidate_payload_digest,
        route=route,
        route_receipt_payload_digest=receipt.payload_digest,
        configured_dfs_node_limit=workflow.dfs_node_limit,
        dfs_nodes_visited=dfs_nodes_visited,
    )
    candidate_route.require_matches(workflow)
    return receipt, candidate_route


def _valid(*digests: str, reason: str) -> RawResearchCheckOutcome:
    return RawResearchCheckOutcome(
        ResearchCheckVerdict.VALID_CANDIDATE,
        tuple(sorted(set(digests))),
        (reason,),
    )


def _invalid(reason: str) -> RawResearchCheckOutcome:
    return RawResearchCheckOutcome(
        ResearchCheckVerdict.INVALID_CANDIDATE,
        (),
        (reason,),
    )


def _inconclusive(digest: str, reason: str) -> RawResearchCheckOutcome:
    return RawResearchCheckOutcome(
        ResearchCheckVerdict.INCONCLUSIVE,
        (_digest(digest, label="inconclusive output"),),
        (reason,),
    )


class ExactSpiderCandidatePromotionWorker:
    """Byte-promote a live candidate only after local dual verification."""

    interface_version = "research.worker/1"

    def __init__(
        self, store: ContentAddressedStore, workflow: ExactSpiderBatchWorkflow
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("promotion worker requires a content-addressed store")
        self.store = store
        self.workflow = workflow
        self.worker_identity_digest = exact_spider_component_worker_identity(
            PROMOTION_ACTION_KIND, workflow
        )

    def __call__(
        self, envelope: ResearchNodeEnvelope
    ) -> tuple[tuple[str, bytes], ...]:
        inputs = _store_inputs(self.store, envelope)
        request, _, instance, ordinal = _stage_material(
            envelope=envelope,
            inputs=inputs,
            workflow=self.workflow,
            action_kind=PROMOTION_ACTION_KIND,
        )
        assert instance is not None and ordinal is not None
        if len(request.ordered_input_digests) != 5:
            _fail("promotion request must name memo and candidate bytes")
        memo_digest, candidate_digest = request.ordered_input_digests[3:]
        _require_promotion_memo(
            request=request,
            workflow=self.workflow,
            instance=instance,
            ordinal=ordinal,
            memo_payload=inputs[memo_digest],
            candidate_digest=candidate_digest,
        )
        candidate_payload = inputs[candidate_digest]
        receipt, route = _candidate_receipt_and_route(
            request=request,
            workflow=self.workflow,
            instance=instance,
            ordinal=ordinal,
            exploration_memo_payload_digest=memo_digest,
            candidate_payload=candidate_payload,
            route=LEAF_ROUTE_PROMOTION,
            dfs_nodes_visited=0,
        )
        return (
            (CANDIDATE_MEDIA_TYPE, candidate_payload),
            (CANDIDATE_CHECK_RECEIPT_MEDIA_TYPE, receipt.to_bytes()),
            (CANDIDATE_ROUTE_MEDIA_TYPE, route.to_bytes()),
        )


class ExactSpiderCandidatePromotionChecker:
    """Independently replay exact promotion output and both verifiers."""

    interface_version = "research.checker/1"
    capability = _CAPABILITY[PROMOTION_ACTION_KIND]

    def __init__(self, workflow: ExactSpiderBatchWorkflow) -> None:
        self.workflow = workflow
        self.expected_worker_identity_digest = (
            exact_spider_component_worker_identity(PROMOTION_ACTION_KIND, workflow)
        )
        self.checker_identity_digest = exact_spider_component_checker_identity(
            PROMOTION_ACTION_KIND,
            workflow,
            self.expected_worker_identity_digest,
        )

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            submission.require_for(envelope)
            inputs = _exact_inputs(envelope, resolved_inputs)
            request, _, instance, ordinal = _stage_material(
                envelope=envelope,
                inputs=inputs,
                workflow=self.workflow,
                action_kind=PROMOTION_ACTION_KIND,
            )
            assert instance is not None and ordinal is not None
            if (
                submission.worker_identity_digest
                != self.expected_worker_identity_digest
                or tuple(output.media_type for output in submission.outputs)
                != (
                    CANDIDATE_MEDIA_TYPE,
                    CANDIDATE_CHECK_RECEIPT_MEDIA_TYPE,
                    CANDIDATE_ROUTE_MEDIA_TYPE,
                )
                or len(request.ordered_input_digests) != 5
            ):
                _fail("promotion submission routing changed")
            memo_digest, candidate_digest = request.ordered_input_digests[3:]
            _require_promotion_memo(
                request=request,
                workflow=self.workflow,
                instance=instance,
                ordinal=ordinal,
                memo_payload=inputs[memo_digest],
                candidate_digest=candidate_digest,
            )
            candidate_output, receipt_output, route_output = submission.outputs
            if (
                candidate_output.payload != inputs[candidate_digest]
                or candidate_output.payload_digest != candidate_digest
            ):
                _fail("promotion did not preserve the live candidate bytes")
            expected_receipt, expected_route = _candidate_receipt_and_route(
                request=request,
                workflow=self.workflow,
                instance=instance,
                ordinal=ordinal,
                exploration_memo_payload_digest=memo_digest,
                candidate_payload=candidate_output.payload,
                route=LEAF_ROUTE_PROMOTION,
                dfs_nodes_visited=0,
            )
            if (
                receipt_output.payload != expected_receipt.to_bytes()
                or route_output.payload != expected_route.to_bytes()
            ):
                _fail("promotion receipts differ from exact replay")
        except Exception:
            return _invalid("exact-spider-promotion-invalid")
        return _valid(
            *(output.payload_digest for output in submission.outputs),
            reason="exact-spider-promotion-dual-checked",
        )


class ExactSpiderBoundedDFSWorker:
    """Run an injected finder at exactly the workflow's precommitted limit."""

    interface_version = "research.worker/1"

    def __init__(
        self,
        store: ContentAddressedStore,
        workflow: ExactSpiderBatchWorkflow,
        finder: DeterministicSpiderFinder,
        finder_identity_digest: str,
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("bounded DFS worker requires a content-addressed store")
        if not callable(finder):
            _fail("bounded DFS worker requires a callable finder")
        self.store = store
        self.workflow = workflow
        self.finder = finder
        self.finder_identity_digest = _digest(
            finder_identity_digest, label="bounded DFS finder identity"
        )
        self.worker_identity_digest = exact_spider_component_worker_identity(
            BOUNDED_DFS_ACTION_KIND,
            workflow,
            implementation_identity_digest=self.finder_identity_digest,
        )

    def __call__(
        self, envelope: ResearchNodeEnvelope
    ) -> tuple[tuple[str, bytes], ...]:
        inputs = _store_inputs(self.store, envelope)
        request, _, instance, ordinal = _stage_material(
            envelope=envelope,
            inputs=inputs,
            workflow=self.workflow,
            action_kind=BOUNDED_DFS_ACTION_KIND,
        )
        assert instance is not None and ordinal is not None
        memo_digest = request.ordered_input_digests[3]
        hint = _bounded_dfs_hint(
            request=request,
            workflow=self.workflow,
            instance=instance,
            ordinal=ordinal,
            inputs=inputs,
        )
        if hint is None:
            result = self.finder(
                instance, node_limit=self.workflow.dfs_node_limit
            )
        else:
            result = self.finder(
                instance,
                node_limit=self.workflow.dfs_node_limit,
                preferred_vertex_labels=hint.vertex_labels,
            )
        if type(result) is not SpiderSearchResult:
            _fail("bounded DFS finder returned another result type")
        result.__post_init__()
        if (
            result.instance != instance
            or result.node_limit != self.workflow.dfs_node_limit
        ):
            _fail("bounded DFS finder changed its instance or node limit")
        if result.status is SpiderSearchStatus.FOUND:
            assert result.certificate is not None
            candidate_payload = result.certificate.to_bytes()
            receipt, route = _candidate_receipt_and_route(
                request=request,
                workflow=self.workflow,
                instance=instance,
                ordinal=ordinal,
                exploration_memo_payload_digest=memo_digest,
                candidate_payload=candidate_payload,
                route=LEAF_ROUTE_DFS_FALLBACK,
                dfs_nodes_visited=result.nodes_visited,
            )
            return (
                (CANDIDATE_MEDIA_TYPE, candidate_payload),
                (CANDIDATE_CHECK_RECEIPT_MEDIA_TYPE, receipt.to_bytes()),
                (CANDIDATE_ROUTE_MEDIA_TYPE, route.to_bytes()),
            )
        observation = ExactSpiderDFSObservation(
            request_payload_digest=request.payload_digest,
            manifest_payload_digest=self.workflow.manifest_payload_digest,
            workflow_payload_digest=self.workflow.payload_digest,
            leaf_ordinal=ordinal,
            instance_payload_digest=instance.payload_digest,
            graph_payload_digest=spider_graph(instance).payload_digest,
            exploration_memo_payload_digest=memo_digest,
            configured_dfs_node_limit=self.workflow.dfs_node_limit,
            dfs_nodes_visited=result.nodes_visited,
            status=result.status.value,
            near_labeling_hint_payload_digest=(
                None if hint is None else hint.payload_digest
            ),
        )
        return ((DFS_OBSERVATION_MEDIA_TYPE, observation.to_bytes()),)


class ExactSpiderBoundedDFSChecker:
    """Check positive output; retain all non-found output as inconclusive."""

    interface_version = "research.checker/1"
    capability = _CAPABILITY[BOUNDED_DFS_ACTION_KIND]

    def __init__(
        self,
        workflow: ExactSpiderBatchWorkflow,
        finder_identity_digest: str,
    ) -> None:
        self.workflow = workflow
        self.finder_identity_digest = _digest(
            finder_identity_digest, label="bounded DFS finder identity"
        )
        self.expected_worker_identity_digest = (
            exact_spider_component_worker_identity(
                BOUNDED_DFS_ACTION_KIND,
                workflow,
                implementation_identity_digest=self.finder_identity_digest,
            )
        )
        self.checker_identity_digest = exact_spider_component_checker_identity(
            BOUNDED_DFS_ACTION_KIND,
            workflow,
            self.expected_worker_identity_digest,
        )

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            submission.require_for(envelope)
            inputs = _exact_inputs(envelope, resolved_inputs)
            request, _, instance, ordinal = _stage_material(
                envelope=envelope,
                inputs=inputs,
                workflow=self.workflow,
                action_kind=BOUNDED_DFS_ACTION_KIND,
            )
            assert instance is not None and ordinal is not None
            if (
                submission.worker_identity_digest
                != self.expected_worker_identity_digest
            ):
                _fail("bounded DFS submission routing changed")
            memo_digest = request.ordered_input_digests[3]
            hint = _bounded_dfs_hint(
                request=request,
                workflow=self.workflow,
                instance=instance,
                ordinal=ordinal,
                inputs=inputs,
            )
            hint_digest = None if hint is None else hint.payload_digest
            media = tuple(output.media_type for output in submission.outputs)
            if media == (DFS_OBSERVATION_MEDIA_TYPE,):
                observation = ExactSpiderDFSObservation.from_bytes(
                    submission.outputs[0].payload
                )
                expected_common = (
                    request.payload_digest,
                    self.workflow.manifest_payload_digest,
                    self.workflow.payload_digest,
                    ordinal,
                    instance.payload_digest,
                    spider_graph(instance).payload_digest,
                    memo_digest,
                    self.workflow.dfs_node_limit,
                    hint_digest,
                )
                observed_common = (
                    observation.request_payload_digest,
                    observation.manifest_payload_digest,
                    observation.workflow_payload_digest,
                    observation.leaf_ordinal,
                    observation.instance_payload_digest,
                    observation.graph_payload_digest,
                    observation.exploration_memo_payload_digest,
                    observation.configured_dfs_node_limit,
                    observation.near_labeling_hint_payload_digest,
                )
                if observed_common != expected_common:
                    _fail("bounded DFS observation changed package bindings")
                return _inconclusive(
                    submission.outputs[0].payload_digest,
                    "exact-spider-dfs-inconclusive",
                )
            if media != (
                CANDIDATE_MEDIA_TYPE,
                CANDIDATE_CHECK_RECEIPT_MEDIA_TYPE,
                CANDIDATE_ROUTE_MEDIA_TYPE,
            ):
                _fail("bounded DFS submission output shape changed")
            candidate_output, receipt_output, route_output = submission.outputs
            receipt = ExactSpiderCandidateCheckReceipt.from_bytes(
                receipt_output.payload
            )
            route = ExactSpiderCandidateRoute.from_bytes(route_output.payload)
            expected_receipt, expected_route = _candidate_receipt_and_route(
                request=request,
                workflow=self.workflow,
                instance=instance,
                ordinal=ordinal,
                exploration_memo_payload_digest=memo_digest,
                candidate_payload=candidate_output.payload,
                route=LEAF_ROUTE_DFS_FALLBACK,
                dfs_nodes_visited=receipt.dfs_nodes_visited,
            )
            if receipt != expected_receipt or route != expected_route:
                _fail("bounded DFS positive receipts differ from exact replay")
        except Exception:
            return _invalid("exact-spider-dfs-invalid")
        return _valid(
            *(output.payload_digest for output in submission.outputs),
            reason="exact-spider-dfs-found-dual-checked",
        )


def _leaf_expected_type(leaf_ordinal: int) -> str:
    ordinal = _leaf(leaf_ordinal)
    namespace = EXACT_SPIDER_LEAN_NAMESPACE
    return (
        "∃ certificate : ProofGraphSpiders.GracefulCertificate, "
        "ProofGraphSpiders.IsGraceful "
        f"{namespace}.leaf{ordinal}Spider certificate"
    )


def _expected_source_archive_digest(
    *,
    candidate_source: bytes,
    theorem_name: str,
    expected_type: str,
) -> str:
    audit_source = build_deterministic_lean_audit_source(
        module_name=EXACT_SPIDER_LEAN_MODULE_NAME,
        theorem_name=theorem_name,
        expected_rendered_type=expected_type,
    )
    return sha256_digest(
        build_lean_source_archive(
            {
                EXACT_SPIDER_LEAN_SOURCE_PATH: candidate_source,
                EXACT_SPIDER_LEAN_AUDIT_PATH: audit_source,
            }
        )
    )


def _require_goal_surface(
    goal: LeanGoal,
    *,
    theorem_name: str,
    expected_type: str,
    source_payload_digest: str,
) -> None:
    goal.__post_init__()
    if (
        goal.module_name != EXACT_SPIDER_LEAN_MODULE_NAME
        or goal.audit_module_name != EXACT_SPIDER_LEAN_AUDIT_MODULE_NAME
        or goal.source_path != EXACT_SPIDER_LEAN_SOURCE_PATH
        or goal.audit_path != EXACT_SPIDER_LEAN_AUDIT_PATH
        or goal.theorem_name != theorem_name
        or goal.expected_rendered_type != expected_type
        or goal.source_payload_digest != source_payload_digest
        or goal.command != SPIDER_LEAN_CANDIDATE_CHECK_COMMAND
        or goal.allowed_axioms != EXACT_SPIDER_LEAN_ALLOWED_AXIOMS
    ):
        _fail("checked Lean receipt goal differs from exact source derivation")


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderCheckedLeanReceipt:
    """Self-contained coordination receipt for one passing exact Lean goal.

    The nested certificate and route values make the three-leaf assembly
    derivable from its three declared receipt inputs alone.  ``from_valid_check``
    additionally requires the generic Lean checker verdict that admitted the
    nested observation.  The receipt remains authority-inert even after a pass.
    """

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            *_INERT_FIELDS,
            "candidate_routes",
            "certificates",
            "generic_checker_identity_digest",
            "generic_checked_output_digests",
            "generic_check_verdict",
            "lean_goal",
            "lean_observation",
            "manifest_payload_digest",
            "schema_version",
            "scope",
            "supporting_leaf_receipt_payload_digests",
            "type",
            "workflow_payload_digest",
        }
    )

    manifest_payload_digest: str
    workflow_payload_digest: str
    scope: str
    candidate_routes: tuple[ExactSpiderCandidateRoute, ...]
    certificates: tuple[GracefulLabelingCertificate, ...]
    lean_goal: LeanGoal
    lean_observation: LeanCheckObservation
    generic_checker_identity_digest: str
    generic_checked_output_digests: tuple[str, ...]
    supporting_leaf_receipt_payload_digests: tuple[str, ...] = ()
    generic_check_verdict: str = ResearchCheckVerdict.VALID_CANDIDATE.value
    schema_version: int = SCHEMA_VERSION
    type: str = EXACT_SPIDER_LEAN_LEAF_RECEIPT_TYPE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        _require_inert(self, label="checked Lean receipt")
        if self.type != EXACT_SPIDER_LEAN_LEAF_RECEIPT_TYPE:
            _fail("checked Lean receipt type is unsupported")
        _digest(self.manifest_payload_digest, label="checked Lean manifest")
        _digest(self.workflow_payload_digest, label="checked Lean workflow")
        _digest(
            self.generic_checker_identity_digest,
            label="checked Lean generic checker identity",
        )
        if self.generic_checker_identity_digest != deterministic_lean_checker_identity():
            _fail("checked Lean receipt names another generic checker")
        if (
            type(self.generic_checked_output_digests) is not tuple
            or not 1 <= len(self.generic_checked_output_digests) <= 8
        ):
            _fail("checked Lean generic outputs must contain 1..8 digests")
        for ordinal, digest_value in enumerate(
            self.generic_checked_output_digests
        ):
            _digest(digest_value, label=f"checked Lean generic output[{ordinal}]")
        if self.generic_checked_output_digests != tuple(
            sorted(set(self.generic_checked_output_digests))
        ):
            _fail("checked Lean generic outputs must be sorted and unique")
        if self.scope not in {*LEAF_SCOPES, BATCH_SCOPE}:
            _fail("checked Lean receipt scope is unsupported")
        expected_count = 3 if self.scope == BATCH_SCOPE else 1
        expected_support_count = 3 if self.scope == BATCH_SCOPE else 0
        _digest_tuple(
            self.supporting_leaf_receipt_payload_digests,
            label="checked Lean supporting leaf receipts",
            count=expected_support_count,
        )
        if (
            type(self.candidate_routes) is not tuple
            or len(self.candidate_routes) != expected_count
            or any(
                type(route) is not ExactSpiderCandidateRoute
                for route in self.candidate_routes
            )
        ):
            _fail("checked Lean receipt has the wrong candidate-route arity")
        if (
            type(self.certificates) is not tuple
            or len(self.certificates) != expected_count
            or any(
                type(certificate) is not GracefulLabelingCertificate
                for certificate in self.certificates
            )
        ):
            _fail("checked Lean receipt has the wrong certificate arity")
        for route, certificate in zip(
            self.candidate_routes, self.certificates, strict=True
        ):
            route.__post_init__()
            certificate.__post_init__()
            if route.candidate_payload_digest != certificate.payload_digest:
                _fail("checked Lean receipt route names another certificate")
        if type(self.lean_goal) is not LeanGoal:
            _fail("checked Lean receipt goal has the wrong type")
        if type(self.lean_observation) is not LeanCheckObservation:
            _fail("checked Lean receipt observation has the wrong type")
        self.lean_observation.require_for(self.lean_goal)
        if self.lean_observation.result != "pass":
            _fail("checked Lean receipt requires a passing observation")
        if (
            self.lean_observation.payload_digest
            not in self.generic_checked_output_digests
        ):
            _fail("checked Lean generic outputs omit the passing observation")
        if self.generic_check_verdict != ResearchCheckVerdict.VALID_CANDIDATE.value:
            _fail("checked Lean receipt requires a generic valid verdict")

    @classmethod
    def from_valid_check(
        cls,
        *,
        manifest: ExactSpiderBatchManifest,
        workflow: ExactSpiderBatchWorkflow,
        scope: str,
        candidate_routes: tuple[ExactSpiderCandidateRoute, ...],
        certificates: tuple[GracefulLabelingCertificate, ...],
        lean_goal: LeanGoal,
        lean_observation: LeanCheckObservation,
        generic_checker_identity_digest: str,
        generic_outcome: RawResearchCheckOutcome,
        supporting_leaf_receipt_payload_digests: tuple[str, ...] = (),
    ) -> "ExactSpiderCheckedLeanReceipt":
        if type(generic_outcome) is not RawResearchCheckOutcome:
            _fail("checked Lean receipt requires an exact generic outcome")
        generic_outcome.__post_init__()
        if (
            generic_outcome.verdict is not ResearchCheckVerdict.VALID_CANDIDATE
            or lean_observation.payload_digest
            not in generic_outcome.checked_output_digests
        ):
            _fail("generic Lean checker did not admit this observation")
        receipt = cls(
            manifest_payload_digest=manifest.payload_digest,
            workflow_payload_digest=workflow.payload_digest,
            scope=scope,
            candidate_routes=candidate_routes,
            certificates=certificates,
            lean_goal=lean_goal,
            lean_observation=lean_observation,
            generic_checker_identity_digest=generic_checker_identity_digest,
            generic_checked_output_digests=(
                generic_outcome.checked_output_digests
            ),
            supporting_leaf_receipt_payload_digests=(
                supporting_leaf_receipt_payload_digests
            ),
        )
        receipt.require_matches(manifest=manifest, workflow=workflow)
        return receipt

    def require_matches(
        self,
        *,
        manifest: ExactSpiderBatchManifest,
        workflow: ExactSpiderBatchWorkflow,
    ) -> None:
        if type(manifest) is not ExactSpiderBatchManifest:
            _fail("checked Lean receipt requires an exact manifest")
        if type(workflow) is not ExactSpiderBatchWorkflow:
            _fail("checked Lean receipt requires an exact workflow")
        workflow.require_matches(manifest)
        self.__post_init__()
        if (
            self.manifest_payload_digest != manifest.payload_digest
            or self.workflow_payload_digest != workflow.payload_digest
        ):
            _fail("checked Lean receipt names another package or workflow")
        expected_ordinals = (
            tuple(range(EXACT_SPIDER_BATCH_SIZE))
            if self.scope == BATCH_SCOPE
            else (LEAF_SCOPES.index(self.scope),)
        )
        if tuple(route.leaf_ordinal for route in self.candidate_routes) != (
            expected_ordinals
        ):
            _fail("checked Lean receipt candidate routes changed order")
        for ordinal, route, certificate in zip(
            expected_ordinals,
            self.candidate_routes,
            self.certificates,
            strict=True,
        ):
            instance = manifest.instances[ordinal]
            route.require_matches(workflow)
            if (
                route.instance_payload_digest != instance.payload_digest
                or route.candidate_payload_digest != certificate.payload_digest
            ):
                _fail("checked Lean receipt changed an exact leaf binding")
            _dual_verify(instance, certificate.to_bytes())
        if self.scope == BATCH_SCOPE:
            theorem_name = exact_spider_assembly_theorem_name()
            expected_type = exact_spider_assembly_expected_type()
            candidate_source = render_exact_spider_assembly_source(
                manifest.instances,
                self.certificates,
                causal_comment_digests=(
                    manifest.payload_digest,
                    workflow.payload_digest,
                    *(certificate.payload_digest for certificate in self.certificates),
                    *(route.payload_digest for route in self.candidate_routes),
                    *self.supporting_leaf_receipt_payload_digests,
                ),
            )
        else:
            ordinal = expected_ordinals[0]
            theorem_name = (
                f"{EXACT_SPIDER_LEAN_NAMESPACE}.leaf{ordinal}Graceful"
            )
            expected_type = _leaf_expected_type(ordinal)
            candidate_source = render_exact_spider_leaf_source(
                manifest.instances[ordinal],
                self.certificates[0],
                leaf_ordinal=ordinal,
                causal_comment_digests=(
                    manifest.payload_digest,
                    workflow.payload_digest,
                    manifest.instances[ordinal].payload_digest,
                    self.certificates[0].payload_digest,
                    self.candidate_routes[0].payload_digest,
                ),
            )
        _require_goal_surface(
            self.lean_goal,
            theorem_name=theorem_name,
            expected_type=expected_type,
            source_payload_digest=_expected_source_archive_digest(
                candidate_source=candidate_source,
                theorem_name=theorem_name,
                expected_type=expected_type,
            ),
        )

    @classmethod
    def from_dict(cls, value: object) -> "ExactSpiderCheckedLeanReceipt":
        if type(value) is not dict:
            _fail("checked Lean receipt must be exactly an object")
        try:
            require_exact_keys(value, cls._FIELDS, label="checked Lean receipt")
        except GraphSchemaError as exc:
            raise ExactSpiderBatchComponentError(str(exc)) from exc
        _require_constants(
            value,
            label="checked Lean receipt",
            expected_type=EXACT_SPIDER_LEAN_LEAF_RECEIPT_TYPE,
        )
        routes = value.get("candidate_routes")
        certificates = value.get("certificates")
        checked_outputs = value.get("generic_checked_output_digests")
        supports = value.get("supporting_leaf_receipt_payload_digests")
        if (
            type(routes) is not list
            or type(certificates) is not list
            or type(checked_outputs) is not list
            or type(supports) is not list
        ):
            _fail("checked Lean tuple fields must be arrays")
        try:
            return cls(
                manifest_payload_digest=value["manifest_payload_digest"],
                workflow_payload_digest=value["workflow_payload_digest"],
                scope=value["scope"],
                candidate_routes=tuple(
                    ExactSpiderCandidateRoute.from_dict(route) for route in routes
                ),
                certificates=tuple(
                    GracefulLabelingCertificate.from_dict(certificate)
                    for certificate in certificates
                ),
                lean_goal=LeanGoal.from_dict(value["lean_goal"]),
                lean_observation=LeanCheckObservation.from_dict(
                    value["lean_observation"]
                ),
                generic_checker_identity_digest=value[
                    "generic_checker_identity_digest"
                ],
                generic_checked_output_digests=tuple(checked_outputs),
                supporting_leaf_receipt_payload_digests=tuple(supports),
                generic_check_verdict=value["generic_check_verdict"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, ExactSpiderBatchComponentError):
                raise
            raise ExactSpiderBatchComponentError(
                "checked Lean receipt fields are malformed"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ExactSpiderCheckedLeanReceipt":
        value = _decode(payload, fields=cls._FIELDS, label="checked Lean receipt")
        result = cls.from_dict(value)
        if result.to_bytes() != payload:
            _fail("checked Lean receipt is not canonical")
        return result

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            **_inert_dict(),
            "candidate_routes": [route.to_dict() for route in self.candidate_routes],
            "certificates": [
                certificate.to_dict() for certificate in self.certificates
            ],
            "generic_checker_identity_digest": (
                self.generic_checker_identity_digest
            ),
            "generic_checked_output_digests": list(
                self.generic_checked_output_digests
            ),
            "generic_check_verdict": self.generic_check_verdict,
            "lean_goal": self.lean_goal.to_dict(),
            "lean_observation": self.lean_observation.to_dict(),
            "manifest_payload_digest": self.manifest_payload_digest,
            "schema_version": self.schema_version,
            "scope": self.scope,
            "supporting_leaf_receipt_payload_digests": list(
                self.supporting_leaf_receipt_payload_digests
            ),
            "type": self.type,
            "workflow_payload_digest": self.workflow_payload_digest,
        }

    def to_bytes(self) -> bytes:
        return _encode(self.to_dict(), label="checked Lean receipt")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


def _route_and_candidate_inputs(
    request: ExactSpiderBatchStageRequest,
    inputs: Mapping[str, bytes],
    workflow: ExactSpiderBatchWorkflow,
    instance: SixArmSpiderInstance,
    ordinal: int,
) -> tuple[ExactSpiderCandidateRoute, GracefulLabelingCertificate, str]:
    if len(request.ordered_input_digests) != 6:
        _fail("Lean preparation requires route, candidate, and base project")
    route_digest, candidate_digest, base_digest = request.ordered_input_digests[3:]
    route = ExactSpiderCandidateRoute.from_bytes(inputs[route_digest])
    route.require_matches(workflow)
    certificate = _dual_verify(instance, inputs[candidate_digest])
    if (
        route.payload_digest != route_digest
        or route.leaf_ordinal != ordinal
        or route.instance_payload_digest != instance.payload_digest
        or route.candidate_payload_digest != candidate_digest
        or certificate.payload_digest != candidate_digest
    ):
        _fail("Lean preparation route/candidate differs from its exact leaf")
    # The Lean helper reopens and verifies these retained base bytes.
    if sha256_digest(inputs[base_digest]) != base_digest:
        _fail("Lean preparation base project bytes changed")
    return route, certificate, base_digest


def _prepare_leaf_goal(
    *,
    store: ContentAddressedStore,
    request: ExactSpiderBatchStageRequest,
    manifest: ExactSpiderBatchManifest,
    workflow: ExactSpiderBatchWorkflow,
    instance: SixArmSpiderInstance,
    ordinal: int,
    inputs: Mapping[str, bytes],
) -> LeanGoal:
    route, certificate, base_digest = _route_and_candidate_inputs(
        request, inputs, workflow, instance, ordinal
    )
    return prepare_exact_spider_leaf_lean_goal(
        store,
        manifest=manifest,
        workflow=workflow,
        leaf_ordinal=ordinal,
        task_claim_digest=request.subject_claim_digest,
        certificate=certificate,
        candidate_route=route,
        base_project_payload_digest=base_digest,
    )


def _transportable_lean_goal_outputs(
    store: ContentAddressedStore,
    goal: LeanGoal,
) -> tuple[tuple[str, bytes], ...]:
    """Return every generated byte needed to execute ``goal`` elsewhere."""

    if not isinstance(store, ContentAddressedStore) or type(goal) is not LeanGoal:
        _fail("Lean goal transport requires an exact goal and CAS")
    goal.__post_init__()
    try:
        source_archive = store.get(goal.source_payload_digest)
    except Exception as exc:
        raise ExactSpiderBatchComponentError(
            "generated Lean source archive is absent from worker CAS"
        ) from exc
    if sha256_digest(source_archive) != goal.source_payload_digest:
        _fail("generated Lean source archive bytes changed")
    return (
        (LEAN_SOURCE_ARCHIVE_MEDIA_TYPE, source_archive),
        (LEAN_GOAL_MEDIA_TYPE, goal.to_bytes()),
    )


class ExactSpiderLeanPreparationWorker:
    """Prepare a deterministic Lean goal; do not execute Lean here."""

    interface_version = "research.worker/1"

    def __init__(
        self, store: ContentAddressedStore, workflow: ExactSpiderBatchWorkflow
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("Lean preparation worker requires a content-addressed store")
        self.store = store
        self.workflow = workflow
        self.worker_identity_digest = exact_spider_component_worker_identity(
            LEAN_PREPARATION_ACTION_KIND, workflow
        )

    def __call__(
        self, envelope: ResearchNodeEnvelope
    ) -> tuple[tuple[str, bytes], ...]:
        inputs = _store_inputs(self.store, envelope)
        request, manifest, instance, ordinal = _stage_material(
            envelope=envelope,
            inputs=inputs,
            workflow=self.workflow,
            action_kind=LEAN_PREPARATION_ACTION_KIND,
        )
        assert instance is not None and ordinal is not None
        goal = _prepare_leaf_goal(
            store=self.store,
            request=request,
            manifest=manifest,
            workflow=self.workflow,
            instance=instance,
            ordinal=ordinal,
            inputs=inputs,
        )
        return _transportable_lean_goal_outputs(self.store, goal)


class ExactSpiderLeanPreparationChecker:
    """Recompute a package- and route-bound Lean goal byte-for-byte."""

    interface_version = "research.checker/1"
    capability = _CAPABILITY[LEAN_PREPARATION_ACTION_KIND]

    def __init__(
        self, store: ContentAddressedStore, workflow: ExactSpiderBatchWorkflow
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("Lean preparation checker requires a content-addressed store")
        self.store = store
        self.workflow = workflow
        self.expected_worker_identity_digest = (
            exact_spider_component_worker_identity(
                LEAN_PREPARATION_ACTION_KIND, workflow
            )
        )
        self.checker_identity_digest = exact_spider_component_checker_identity(
            LEAN_PREPARATION_ACTION_KIND,
            workflow,
            self.expected_worker_identity_digest,
        )

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            submission.require_for(envelope)
            inputs = _exact_inputs(envelope, resolved_inputs)
            request, manifest, instance, ordinal = _stage_material(
                envelope=envelope,
                inputs=inputs,
                workflow=self.workflow,
                action_kind=LEAN_PREPARATION_ACTION_KIND,
            )
            assert instance is not None and ordinal is not None
            expected = _prepare_leaf_goal(
                store=self.store,
                request=request,
                manifest=manifest,
                workflow=self.workflow,
                instance=instance,
                ordinal=ordinal,
                inputs=inputs,
            )
            expected_source = self.store.get(expected.source_payload_digest)
            if (
                submission.worker_identity_digest
                != self.expected_worker_identity_digest
                or tuple(output.media_type for output in submission.outputs)
                != (LEAN_SOURCE_ARCHIVE_MEDIA_TYPE, LEAN_GOAL_MEDIA_TYPE)
                or submission.outputs[0].payload != expected_source
                or submission.outputs[0].payload_digest
                != expected.source_payload_digest
                or submission.outputs[1].payload != expected.to_bytes()
            ):
                _fail("Lean preparation output differs from exact replay")
        except Exception:
            return _invalid("exact-spider-lean-preparation-invalid")
        return _valid(
            *(output.payload_digest for output in submission.outputs),
            reason="exact-spider-lean-goal-bound",
        )


def _prepare_assembly_goal(
    *,
    store: ContentAddressedStore,
    request: ExactSpiderBatchStageRequest,
    manifest: ExactSpiderBatchManifest,
    workflow: ExactSpiderBatchWorkflow,
    inputs: Mapping[str, bytes],
) -> LeanGoal:
    if len(request.ordered_input_digests) != 5:
        _fail("three-leaf assembly requires exactly three checked receipts")
    receipt_digests = request.ordered_input_digests[2:]
    receipts = tuple(
        ExactSpiderCheckedLeanReceipt.from_bytes(inputs[digest])
        for digest in receipt_digests
    )
    routes: list[ExactSpiderCandidateRoute] = []
    certificates: list[GracefulLabelingCertificate] = []
    base_digests: list[str] = []
    for ordinal, receipt in enumerate(receipts):
        receipt.require_matches(manifest=manifest, workflow=workflow)
        if receipt.scope != LEAF_SCOPES[ordinal]:
            _fail("three-leaf assembly receipt order differs from manifest order")
        routes.append(receipt.candidate_routes[0])
        certificates.append(receipt.certificates[0])
        base_digests.append(receipt.lean_goal.base_project_payload_digest)
    if len(set(base_digests)) != 1:
        _fail("three-leaf assembly leaves use different Lean base projects")
    return prepare_exact_spider_assembly_lean_goal(
        store,
        manifest=manifest,
        workflow=workflow,
        task_claim_digest=request.subject_claim_digest,
        certificates=tuple(certificates),
        candidate_routes=tuple(routes),
        leaf_receipt_payload_digests=receipt_digests,
        base_project_payload_digest=base_digests[0],
    )


class ExactSpiderThreeLeafAssemblyWorker:
    """Prepare the one exact three-leaf conjunction goal."""

    interface_version = "research.worker/1"

    def __init__(
        self, store: ContentAddressedStore, workflow: ExactSpiderBatchWorkflow
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("assembly worker requires a content-addressed store")
        self.store = store
        self.workflow = workflow
        self.worker_identity_digest = exact_spider_component_worker_identity(
            ASSEMBLY_ACTION_KIND, workflow
        )

    def __call__(
        self, envelope: ResearchNodeEnvelope
    ) -> tuple[tuple[str, bytes], ...]:
        inputs = _store_inputs(self.store, envelope)
        request, manifest, instance, ordinal = _stage_material(
            envelope=envelope,
            inputs=inputs,
            workflow=self.workflow,
            action_kind=ASSEMBLY_ACTION_KIND,
        )
        if instance is not None or ordinal is not None:
            _fail("assembly unexpectedly resolved a leaf subject")
        goal = _prepare_assembly_goal(
            store=self.store,
            request=request,
            manifest=manifest,
            workflow=self.workflow,
            inputs=inputs,
        )
        return _transportable_lean_goal_outputs(self.store, goal)


class ExactSpiderThreeLeafAssemblyChecker:
    """Byte-recompute the exact ordered three-leaf Lean goal."""

    interface_version = "research.checker/1"
    capability = _CAPABILITY[ASSEMBLY_ACTION_KIND]

    def __init__(
        self, store: ContentAddressedStore, workflow: ExactSpiderBatchWorkflow
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("assembly checker requires a content-addressed store")
        self.store = store
        self.workflow = workflow
        self.expected_worker_identity_digest = (
            exact_spider_component_worker_identity(ASSEMBLY_ACTION_KIND, workflow)
        )
        self.checker_identity_digest = exact_spider_component_checker_identity(
            ASSEMBLY_ACTION_KIND,
            workflow,
            self.expected_worker_identity_digest,
        )

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            submission.require_for(envelope)
            inputs = _exact_inputs(envelope, resolved_inputs)
            request, manifest, _, _ = _stage_material(
                envelope=envelope,
                inputs=inputs,
                workflow=self.workflow,
                action_kind=ASSEMBLY_ACTION_KIND,
            )
            expected = _prepare_assembly_goal(
                store=self.store,
                request=request,
                manifest=manifest,
                workflow=self.workflow,
                inputs=inputs,
            )
            expected_source = self.store.get(expected.source_payload_digest)
            if (
                submission.worker_identity_digest
                != self.expected_worker_identity_digest
                or tuple(output.media_type for output in submission.outputs)
                != (LEAN_SOURCE_ARCHIVE_MEDIA_TYPE, LEAN_GOAL_MEDIA_TYPE)
                or submission.outputs[0].payload != expected_source
                or submission.outputs[0].payload_digest
                != expected.source_payload_digest
                or submission.outputs[1].payload != expected.to_bytes()
            ):
                _fail("assembly output differs from exact replay")
        except Exception:
            return _invalid("exact-spider-three-leaf-assembly-invalid")
        return _valid(
            *(output.payload_digest for output in submission.outputs),
            reason="exact-spider-three-leaf-assembly-bound",
        )


def _bounded_text(value: object, *, label: str, maximum_bytes: int) -> str:
    if type(value) is not str:
        _fail(f"{label} must be text")
    try:
        encoded = value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ExactSpiderBatchComponentError(f"{label} is not UTF-8 text") from exc
    if len(encoded) > maximum_bytes:
        _fail(f"{label} exceeds its byte bound")
    return value


def _skeptic_issues(value: object) -> tuple[str, ...]:
    if type(value) is not tuple or len(value) > 64:
        _fail("skeptic blocking issues must be a bounded tuple")
    result = tuple(
        _bounded_text(
            issue,
            label=f"skeptic blocking issue[{ordinal}]",
            maximum_bytes=4096,
        )
        for ordinal, issue in enumerate(value)
    )
    if any(not issue.strip() for issue in result):
        _fail("skeptic blocking issues must contain substantive text")
    if len(set(result)) != len(result):
        _fail("skeptic blocking issues must be duplicate-free")
    return result


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderSkepticReport:
    """Structured authority-inert disposition for one exact skeptic request."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            *_INERT_FIELDS,
            "blocking_issues",
            "body",
            "disposition",
            "ordered_input_digests",
            "request_payload_digest",
            "schema_version",
            "subject_claim_digest",
            "type",
        }
    )

    request_payload_digest: str
    subject_claim_digest: str
    ordered_input_digests: tuple[str, ...]
    disposition: str
    blocking_issues: tuple[str, ...]
    body: str
    schema_version: int = SCHEMA_VERSION
    type: str = EXACT_SPIDER_SKEPTIC_REPORT_TYPE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        _require_inert(self, label="exact spider skeptic report")
        if self.type != EXACT_SPIDER_SKEPTIC_REPORT_TYPE:
            _fail("exact spider skeptic report type is unsupported")
        _digest(self.request_payload_digest, label="skeptic report request")
        _digest(self.subject_claim_digest, label="skeptic report subject claim")
        if (
            type(self.ordered_input_digests) is not tuple
            or not 8 <= len(self.ordered_input_digests) <= 64
        ):
            _fail("skeptic report inputs must contain 8..64 exact digests")
        for ordinal, digest in enumerate(self.ordered_input_digests):
            _digest(digest, label=f"skeptic report input[{ordinal}]")
        if len(set(self.ordered_input_digests)) != len(
            self.ordered_input_digests
        ):
            _fail("skeptic report inputs must be duplicate-free")
        if self.disposition not in SKEPTIC_DISPOSITIONS:
            _fail("skeptic report disposition is unsupported")
        issues = _skeptic_issues(self.blocking_issues)
        if (
            self.disposition == SKEPTIC_DISPOSITION_CLEAR and issues
        ) or (
            self.disposition == SKEPTIC_DISPOSITION_BLOCKED and not issues
        ):
            _fail("skeptic report disposition contradicts its blocking issues")
        _bounded_text(self.body, label="skeptic report body", maximum_bytes=256 * 1024)

    @classmethod
    def for_request(
        cls,
        request: ExactSpiderBatchStageRequest,
        *,
        disposition: str,
        blocking_issues: tuple[str, ...],
        body: str,
    ) -> "ExactSpiderSkepticReport":
        if (
            type(request) is not ExactSpiderBatchStageRequest
            or request.stage != STAGE_SKEPTIC
            or request.scope != BATCH_SCOPE
        ):
            _fail("skeptic report requires an exact batch skeptic request")
        request.__post_init__()
        return cls(
            request_payload_digest=request.payload_digest,
            subject_claim_digest=request.subject_claim_digest,
            ordered_input_digests=request.ordered_input_digests,
            disposition=disposition,
            blocking_issues=blocking_issues,
            body=body,
        )

    def require_for(self, request: ExactSpiderBatchStageRequest) -> None:
        if (
            type(request) is not ExactSpiderBatchStageRequest
            or request.stage != STAGE_SKEPTIC
            or request.scope != BATCH_SCOPE
        ):
            _fail("skeptic report request has wrong type, stage, or scope")
        request.__post_init__()
        self.__post_init__()
        if (
            self.request_payload_digest != request.payload_digest
            or self.subject_claim_digest != request.subject_claim_digest
            or self.ordered_input_digests != request.ordered_input_digests
        ):
            _fail("skeptic report differs from its exact request")

    @classmethod
    def from_dict(cls, value: object) -> "ExactSpiderSkepticReport":
        if type(value) is not dict:
            _fail("skeptic report must be exactly an object")
        try:
            require_exact_keys(value, cls._FIELDS, label="exact spider skeptic report")
        except GraphSchemaError as exc:
            raise ExactSpiderBatchComponentError(str(exc)) from exc
        _require_constants(
            value,
            label="exact spider skeptic report",
            expected_type=EXACT_SPIDER_SKEPTIC_REPORT_TYPE,
        )
        inputs = value.get("ordered_input_digests")
        issues = value.get("blocking_issues")
        if type(inputs) is not list or type(issues) is not list:
            _fail("skeptic report inputs and blocking issues must be arrays")
        try:
            return cls(
                request_payload_digest=value["request_payload_digest"],
                subject_claim_digest=value["subject_claim_digest"],
                ordered_input_digests=tuple(inputs),
                disposition=value["disposition"],
                blocking_issues=tuple(issues),
                body=value["body"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, ExactSpiderBatchComponentError):
                raise
            raise ExactSpiderBatchComponentError(
                "skeptic report fields are malformed"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ExactSpiderSkepticReport":
        value = _decode(payload, fields=cls._FIELDS, label="exact spider skeptic report")
        result = cls.from_dict(value)
        if result.to_bytes() != payload:
            _fail("skeptic report is not canonical")
        return result

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            **_inert_dict(),
            "blocking_issues": list(self.blocking_issues),
            "body": self.body,
            "disposition": self.disposition,
            "ordered_input_digests": list(self.ordered_input_digests),
            "request_payload_digest": self.request_payload_digest,
            "schema_version": self.schema_version,
            "subject_claim_digest": self.subject_claim_digest,
            "type": self.type,
        }

    def to_bytes(self) -> bytes:
        return _encode(self.to_dict(), label="exact spider skeptic report")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


def _final_audit_inventory(
    request: ExactSpiderFinalAuditRequest,
) -> tuple[str, ...]:
    request.__post_init__()
    inventory = (
        request.selection_pool_payload_digest,
        request.selection_payload_digest,
        request.manifest_payload_digest,
        request.workflow_payload_digest,
        *request.candidate_route_payload_digests,
        *request.lean_leaf_receipt_payload_digests,
        request.assembly_receipt_payload_digest,
        request.skeptic_report_payload_digest,
    )
    if len(inventory) != 12 or len(set(inventory)) != len(inventory):
        _fail("final audit inventory must contain 12 unique exact inputs")
    return inventory


def _skeptic_request_for_audit(
    *,
    manifest: ExactSpiderBatchManifest,
    workflow: ExactSpiderBatchWorkflow,
    routes: tuple[ExactSpiderCandidateRoute, ...],
    leaf_receipts: tuple[ExactSpiderCheckedLeanReceipt, ...],
    assembly_receipt: ExactSpiderCheckedLeanReceipt,
    skeptic_report: ExactSpiderSkepticReport,
) -> ExactSpiderBatchStageRequest:
    return ExactSpiderBatchStageRequest(
        stage=STAGE_SKEPTIC,
        scope=BATCH_SCOPE,
        subject_claim_digest=skeptic_report.subject_claim_digest,
        subject_payload_digest=manifest.payload_digest,
        manifest_payload_digest=manifest.payload_digest,
        workflow_payload_digest=workflow.payload_digest,
        ordered_input_digests=(
            manifest.payload_digest,
            workflow.payload_digest,
            *(route.payload_digest for route in routes),
            *(
                receipt.certificates[0].payload_digest
                for receipt in leaf_receipts
            ),
            *(receipt.payload_digest for receipt in leaf_receipts),
            assembly_receipt.payload_digest,
        ),
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderFinalAuditReport:
    """Deterministic replay result for one exact finite conjunction.

    A ``pass`` means only that this research inventory is structurally complete,
    dual-checked, kernel-checked, and skeptic-clear.  It remains authority-inert
    and says nothing about an unselected spider.
    """

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            *_INERT_FIELDS,
            "checked_input_digests",
            "formal_chain_checked",
            "manifest_payload_digest",
            "profile",
            "request_payload_digest",
            "result",
            "schema_version",
            "skeptic_disposition",
            "structurally_complete",
            "type",
            "workflow_payload_digest",
        }
    )

    request_payload_digest: str
    checked_input_digests: tuple[str, ...]
    manifest_payload_digest: str
    workflow_payload_digest: str
    skeptic_disposition: str
    result: str
    schema_version: int = SCHEMA_VERSION
    type: str = EXACT_SPIDER_FINAL_AUDIT_REPORT_TYPE
    profile: str = FINAL_AUDIT_PROFILE
    formal_chain_checked: bool = True
    structurally_complete: bool = True
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        _require_inert(self, label="exact spider final audit report")
        if self.type != EXACT_SPIDER_FINAL_AUDIT_REPORT_TYPE:
            _fail("final audit report type is unsupported")
        if self.profile != FINAL_AUDIT_PROFILE:
            _fail("final audit report profile is unsupported")
        if type(self.formal_chain_checked) is not bool or not self.formal_chain_checked:
            _fail("final audit report must have replayed the formal chain")
        if type(self.structurally_complete) is not bool or not self.structurally_complete:
            _fail("final audit report must be structurally complete")
        _digest(self.request_payload_digest, label="final audit report request")
        _digest(self.manifest_payload_digest, label="final audit report manifest")
        _digest(self.workflow_payload_digest, label="final audit report workflow")
        _digest_tuple(
            self.checked_input_digests,
            label="final audit report checked inputs",
            count=12,
        )
        if self.skeptic_disposition not in SKEPTIC_DISPOSITIONS:
            _fail("final audit report skeptic disposition is unsupported")
        if self.result not in FINAL_AUDIT_RESULTS:
            _fail("final audit report result is unsupported")
        expected_result = (
            "pass"
            if self.skeptic_disposition == SKEPTIC_DISPOSITION_CLEAR
            else "inconclusive"
        )
        if self.result != expected_result:
            _fail("final audit report contradicts its skeptic disposition")

    @classmethod
    def for_request(
        cls,
        request: ExactSpiderFinalAuditRequest,
        skeptic_report: ExactSpiderSkepticReport,
    ) -> "ExactSpiderFinalAuditReport":
        if type(request) is not ExactSpiderFinalAuditRequest:
            _fail("final audit report requires an exact audit request")
        if type(skeptic_report) is not ExactSpiderSkepticReport:
            _fail("final audit report requires an exact skeptic report")
        request.__post_init__()
        skeptic_report.__post_init__()
        return cls(
            request_payload_digest=request.payload_digest,
            checked_input_digests=_final_audit_inventory(request),
            manifest_payload_digest=request.manifest_payload_digest,
            workflow_payload_digest=request.workflow_payload_digest,
            skeptic_disposition=skeptic_report.disposition,
            result=(
                "pass"
                if skeptic_report.disposition == SKEPTIC_DISPOSITION_CLEAR
                else "inconclusive"
            ),
        )

    def require_for(
        self,
        request: ExactSpiderFinalAuditRequest,
        skeptic_report: ExactSpiderSkepticReport,
    ) -> None:
        expected = type(self).for_request(request, skeptic_report)
        if self != expected:
            _fail("final audit report differs from its request or skeptic")
        if skeptic_report.payload_digest != request.skeptic_report_payload_digest:
            _fail("final audit report skeptic differs from the audit request")

    @classmethod
    def from_dict(cls, value: object) -> "ExactSpiderFinalAuditReport":
        if type(value) is not dict:
            _fail("final audit report must be exactly an object")
        try:
            require_exact_keys(value, cls._FIELDS, label="exact spider final audit report")
        except GraphSchemaError as exc:
            raise ExactSpiderBatchComponentError(str(exc)) from exc
        _require_constants(
            value,
            label="exact spider final audit report",
            expected_type=EXACT_SPIDER_FINAL_AUDIT_REPORT_TYPE,
        )
        if (
            value.get("profile") != FINAL_AUDIT_PROFILE
            or type(value.get("formal_chain_checked")) is not bool
            or value.get("formal_chain_checked") is not True
            or type(value.get("structurally_complete")) is not bool
            or value.get("structurally_complete") is not True
        ):
            _fail("final audit report constants changed")
        checked = value.get("checked_input_digests")
        if type(checked) is not list:
            _fail("final audit report checked inputs must be an array")
        try:
            return cls(
                request_payload_digest=value["request_payload_digest"],
                checked_input_digests=tuple(checked),
                manifest_payload_digest=value["manifest_payload_digest"],
                workflow_payload_digest=value["workflow_payload_digest"],
                skeptic_disposition=value["skeptic_disposition"],
                result=value["result"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, ExactSpiderBatchComponentError):
                raise
            raise ExactSpiderBatchComponentError(
                "final audit report fields are malformed"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ExactSpiderFinalAuditReport":
        value = _decode(payload, fields=cls._FIELDS, label="final audit report")
        result = cls.from_dict(value)
        if result.to_bytes() != payload:
            _fail("final audit report is not canonical")
        return result

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            **_inert_dict(),
            "checked_input_digests": list(self.checked_input_digests),
            "formal_chain_checked": self.formal_chain_checked,
            "manifest_payload_digest": self.manifest_payload_digest,
            "profile": self.profile,
            "request_payload_digest": self.request_payload_digest,
            "result": self.result,
            "schema_version": self.schema_version,
            "skeptic_disposition": self.skeptic_disposition,
            "structurally_complete": self.structurally_complete,
            "type": self.type,
            "workflow_payload_digest": self.workflow_payload_digest,
        }

    def to_bytes(self) -> bytes:
        return _encode(self.to_dict(), label="final audit report")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


def _replay_final_audit(
    *,
    envelope: ResearchNodeEnvelope,
    inputs: Mapping[str, bytes],
    workflow: ExactSpiderBatchWorkflow,
) -> ExactSpiderFinalAuditReport:
    request = ExactSpiderFinalAuditRequest.from_bytes(
        inputs[envelope.target_digest]
    )
    request.require_matches(workflow)
    inventory = _final_audit_inventory(request)
    if envelope.context_digests != tuple(sorted(inventory)):
        _fail("final audit contexts differ from its exact inventory")

    pool = ExactSpiderSelectionPool.from_bytes(
        inputs[request.selection_pool_payload_digest]
    )
    selection = ExactSpiderHashSelection.from_bytes(
        inputs[request.selection_payload_digest]
    )
    manifest = ExactSpiderBatchManifest.from_bytes(
        inputs[request.manifest_payload_digest]
    )
    observed_workflow = ExactSpiderBatchWorkflow.from_bytes(
        inputs[request.workflow_payload_digest]
    )
    selection.require_matches(pool)
    manifest.require_matches(pool=pool, selection=selection)
    observed_workflow.require_matches(manifest)
    if observed_workflow != workflow:
        _fail("final audit workflow differs from its configured workflow")

    routes = tuple(
        ExactSpiderCandidateRoute.from_bytes(inputs[digest_value])
        for digest_value in request.candidate_route_payload_digests
    )
    if tuple(route.leaf_ordinal for route in routes) != tuple(
        range(EXACT_SPIDER_BATCH_SIZE)
    ):
        _fail("final audit candidate route order changed")
    for ordinal, route in enumerate(routes):
        route.require_matches(workflow)
        if route.instance_payload_digest != manifest.instances[ordinal].payload_digest:
            _fail("final audit candidate route names another selected instance")

    leaf_receipts = tuple(
        ExactSpiderCheckedLeanReceipt.from_bytes(inputs[digest_value])
        for digest_value in request.lean_leaf_receipt_payload_digests
    )
    for ordinal, (route, receipt) in enumerate(
        zip(routes, leaf_receipts, strict=True)
    ):
        receipt.require_matches(manifest=manifest, workflow=workflow)
        if (
            receipt.scope != LEAF_SCOPES[ordinal]
            or receipt.candidate_routes != (route,)
            or receipt.supporting_leaf_receipt_payload_digests
        ):
            _fail("final audit Lean leaf receipt order or route changed")

    assembly_receipt = ExactSpiderCheckedLeanReceipt.from_bytes(
        inputs[request.assembly_receipt_payload_digest]
    )
    assembly_receipt.require_matches(manifest=manifest, workflow=workflow)
    if (
        assembly_receipt.scope != BATCH_SCOPE
        or assembly_receipt.candidate_routes != routes
        or assembly_receipt.supporting_leaf_receipt_payload_digests
        != request.lean_leaf_receipt_payload_digests
        or assembly_receipt.lean_goal.base_project_payload_digest
        != leaf_receipts[0].lean_goal.base_project_payload_digest
        or any(
            receipt.lean_goal.base_project_payload_digest
            != leaf_receipts[0].lean_goal.base_project_payload_digest
            for receipt in leaf_receipts[1:]
        )
    ):
        _fail("final audit assembly differs from its three checked leaves")

    skeptic_report = ExactSpiderSkepticReport.from_bytes(
        inputs[request.skeptic_report_payload_digest]
    )
    skeptic_request = _skeptic_request_for_audit(
        manifest=manifest,
        workflow=workflow,
        routes=routes,
        leaf_receipts=leaf_receipts,
        assembly_receipt=assembly_receipt,
        skeptic_report=skeptic_report,
    )
    skeptic_request.require_matches(workflow)
    skeptic_report.require_for(skeptic_request)
    if assembly_receipt.lean_goal.task_claim_digest != skeptic_report.subject_claim_digest:
        _fail("final audit assembly and skeptic name different batch claims")

    report = ExactSpiderFinalAuditReport.for_request(request, skeptic_report)
    report.require_for(request, skeptic_report)
    return report


class ExactSpiderFinalAuditWorker:
    """Replay the exact package, candidate, Lean, assembly, and skeptic chain."""

    interface_version = "research.worker/1"

    def __init__(
        self, store: ContentAddressedStore, workflow: ExactSpiderBatchWorkflow
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("final audit worker requires a content-addressed store")
        self.store = store
        self.workflow = workflow
        self.worker_identity_digest = exact_spider_component_worker_identity(
            FINAL_AUDIT_ACTION_KIND, workflow
        )

    def __call__(
        self, envelope: ResearchNodeEnvelope
    ) -> tuple[tuple[str, bytes], ...]:
        inputs = _store_inputs(self.store, envelope)
        report = _replay_final_audit(
            envelope=envelope,
            inputs=inputs,
            workflow=self.workflow,
        )
        return ((FINAL_AUDIT_REPORT_MEDIA_TYPE, report.to_bytes()),)


class ExactSpiderFinalAuditChecker:
    """Independently byte-recompute the exact final audit report."""

    interface_version = "research.checker/1"
    capability = _CAPABILITY[FINAL_AUDIT_ACTION_KIND]

    def __init__(self, workflow: ExactSpiderBatchWorkflow) -> None:
        self.workflow = workflow
        self.expected_worker_identity_digest = (
            exact_spider_component_worker_identity(
                FINAL_AUDIT_ACTION_KIND, workflow
            )
        )
        self.checker_identity_digest = exact_spider_component_checker_identity(
            FINAL_AUDIT_ACTION_KIND,
            workflow,
            self.expected_worker_identity_digest,
        )

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            submission.require_for(envelope)
            inputs = _exact_inputs(envelope, resolved_inputs)
            expected = _replay_final_audit(
                envelope=envelope,
                inputs=inputs,
                workflow=self.workflow,
            )
            if (
                submission.worker_identity_digest
                != self.expected_worker_identity_digest
                or len(submission.outputs) != 1
                or submission.outputs[0].media_type
                != FINAL_AUDIT_REPORT_MEDIA_TYPE
                or submission.outputs[0].payload != expected.to_bytes()
            ):
                _fail("final audit output differs from exact replay")
        except Exception:
            return _invalid("exact-spider-final-audit-invalid")
        if expected.result == "inconclusive":
            return _inconclusive(
                submission.outputs[0].payload_digest,
                "exact-spider-final-audit-skeptic-blocked",
            )
        return _valid(
            submission.outputs[0].payload_digest,
            reason="exact-spider-final-audit-formal-chain",
        )


__all__ = [
    "ACTION_KINDS",
    "ASSEMBLY_ACTION_KIND",
    "ASSEMBLY_RECEIPT_MEDIA_TYPE",
    "ASSEMBLY_PROFILE",
    "BOUNDED_DFS_ACTION_KIND",
    "CANDIDATE_CHECK_RECEIPT_MEDIA_TYPE",
    "CANDIDATE_MEDIA_TYPE",
    "CANDIDATE_ROUTE_MEDIA_TYPE",
    "CHECKED_LEAN_RECEIPT_MEDIA_TYPE",
    "DFS_OBSERVATION_MEDIA_TYPE",
    "EXACT_SPIDER_ASSEMBLY_RECEIPT_TYPE",
    "EXACT_SPIDER_CANDIDATE_CHECK_RECEIPT_TYPE",
    "EXACT_SPIDER_CHECKED_LEAN_RECEIPT_TYPE",
    "EXACT_SPIDER_COMPONENT_SOURCE_CLOSURE_DIGEST",
    "EXACT_SPIDER_DFS_OBSERVATION_TYPE",
    "EXACT_SPIDER_FINAL_AUDIT_REPORT_TYPE",
    "EXACT_SPIDER_LEAN_GOAL_PREPARATION_TYPE",
    "EXACT_SPIDER_LEAN_LEAF_RECEIPT_TYPE",
    "EXACT_SPIDER_SKEPTIC_REPORT_TYPE",
    "FINAL_AUDIT_ACTION_KIND",
    "FINAL_AUDIT_PROFILE",
    "FINAL_AUDIT_REPORT_MEDIA_TYPE",
    "LEAN_GOAL_PREPARATION_MEDIA_TYPE",
    "LEAN_GOAL_PREPARATION_PROFILE",
    "LEAN_LEAF_RECEIPT_MEDIA_TYPE",
    "LEAN_PREPARATION_ACTION_KIND",
    "PROMOTION_ACTION_KIND",
    "SKEPTIC_DISPOSITION_BLOCKED",
    "SKEPTIC_DISPOSITION_CLEAR",
    "SKEPTIC_DISPOSITIONS",
    "SKEPTIC_REPORT_MEDIA_TYPE",
    "DeterministicSpiderFinder",
    "ExactSpiderBatchComponentError",
    "ExactSpiderBoundedDFSChecker",
    "ExactSpiderBoundedDFSWorker",
    "ExactSpiderCandidateCheckReceipt",
    "ExactSpiderCandidatePromotionChecker",
    "ExactSpiderCandidatePromotionWorker",
    "ExactSpiderCheckedLeanReceipt",
    "ExactSpiderDFSObservation",
    "ExactSpiderFinalAuditChecker",
    "ExactSpiderFinalAuditReport",
    "ExactSpiderFinalAuditWorker",
    "ExactSpiderLeanPreparationChecker",
    "ExactSpiderLeanPreparationWorker",
    "ExactSpiderSkepticReport",
    "ExactSpiderThreeLeafAssemblyChecker",
    "ExactSpiderThreeLeafAssemblyWorker",
    "exact_spider_component_checker_identity",
    "exact_spider_component_worker_identity",
]
