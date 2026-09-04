"""Deterministic root summary for a terminal, incomplete exact-spider batch.

This module is deliberately an authority-inert coordination boundary.  It
summarizes the case where all three ordered leaf routes are terminal but at
least one leaf lacks a checked Lean receipt.  The summary is neither a proof
artifact nor a negative mathematical result, and it creates no claim status or
closure.

The adapter integration is intentionally kept outside this module.  A caller
constructs one exact request from retained campaign state, supplies the three
terminal-record payloads to :func:`build_exact_spider_inconclusive_action`, and
registers the worker and checker defined below.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any, ClassVar, Final

from proofgraph.canonical import (
    SCHEMA_VERSION,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchSubmission,
    ResearchToolPolicy,
)
from proofgraph.storage import ContentAddressedStore
from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys
from proofgraph_research.models import (
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchAssessment,
    ResearchAssessmentKind,
    ResearchCheckVerdict,
)
from proofgraph_spiders.models import SixArmSpiderInstance

import proofgraph.research as research_wire_module
import proofgraph_research.models as research_models_module
import proofgraph_spider_exact_batch.components as component_module
import proofgraph_spiders.models as spider_models_module

from .components import ExactSpiderCheckedLeanReceipt
from .package import EXACT_SPIDER_BATCH_SIZE, ExactSpiderBatchManifest
from .wire import ExactSpiderBatchWorkflow, LEAF_SCOPES


class ExactSpiderInconclusiveError(ValueError):
    """A terminal exact-spider summary binding is malformed or inconsistent."""


EXACT_SPIDER_INCONCLUSIVE_SUMMARY_ACTION_KIND: Final[str] = (
    "summarize-exact-spider-inconclusive"
)
EXACT_SPIDER_INCONCLUSIVE_SUMMARY_CHECKER_CAPABILITY: Final[str] = (
    "check-exact-spider-inconclusive-summary"
)
EXACT_SPIDER_INCONCLUSIVE_SUMMARY_STRATEGY_ID: Final[str] = (
    "exact-spider-inconclusive-summary-v1"
)

EXACT_SPIDER_LEAF_TERMINAL_BINDING_TYPE: Final[str] = (
    "proofgraph.spiders.exact-batch/LeafTerminalBinding@1"
)
EXACT_SPIDER_INCONCLUSIVE_SUMMARY_REQUEST_TYPE: Final[str] = (
    "proofgraph.spiders.exact-batch/InconclusiveSummaryRequest@1"
)
EXACT_SPIDER_INCONCLUSIVE_SUMMARY_REPORT_TYPE: Final[str] = (
    "proofgraph.spiders.exact-batch/InconclusiveSummaryReport@1"
)
EXACT_SPIDER_INCONCLUSIVE_SUMMARY_PROFILE: Final[str] = (
    "all-three-leaves-terminal-at-least-one-blocked-v1"
)

EXACT_SPIDER_INCONCLUSIVE_SUMMARY_REQUEST_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.exact-spider-inconclusive-request+json"
)
EXACT_SPIDER_INCONCLUSIVE_SUMMARY_REPORT_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.exact-spider-inconclusive-report+json"
)
EXACT_SPIDER_LEAF_TERMINAL_RECORD_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.exact-spider-leaf-terminal+json"
)

EXACT_SPIDER_LEAF_TERMINAL_LEAN_CHECKED: Final[str] = "lean-checked"
EXACT_SPIDER_LEAF_TERMINAL_BLOCKED: Final[str] = "blocked"
EXACT_SPIDER_LEAF_TERMINAL_DISPOSITIONS: Final[frozenset[str]] = frozenset(
    {
        EXACT_SPIDER_LEAF_TERMINAL_LEAN_CHECKED,
        EXACT_SPIDER_LEAF_TERMINAL_BLOCKED,
    }
)

EXACT_SPIDER_ROOT_INCONCLUSIVE_RESULT: Final[str] = "inconclusive"
EXACT_SPIDER_ROOT_INCONCLUSIVE_REASON: Final[str] = (
    "exact-spider-root-inconclusive-summary"
)

_MAX_SUMMARY_BYTES: Final[int] = 1024 * 1024
_INERT_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "authoritative_status_created",
        "authority_effect",
        "closure_created",
        "universal_claim_created",
    }
)

# A failed live producer is not terminal: the exact adapter still has its
# deterministic fallback.  These are the leaf-local diagnostics after which
# that leaf has no remaining declared route in the current workflow.
_TERMINAL_FAILURE_ROUTES: Final[frozenset[tuple[str, str]]] = frozenset(
    {
        ("live-exploration", "fallback"),
        ("live-exploration", "refinement"),
        ("exact-candidate-promotion", "promotion"),
        ("exact-candidate-promotion", "promotion-refinement"),
        ("bounded-dfs-fallback", "bounded-dfs"),
        ("bounded-dfs-fallback", "bounded-dfs-refinement"),
        ("lean-leaf", "preparation"),
        ("lean-execution", "generic-lean"),
    }
)
_DIAGNOSTIC_TOKEN = re.compile(r"\A[a-z][a-z0-9-]*\Z")
_INITIAL_DFS_TERMINAL_SUFFIXES: Final[frozenset[str]] = frozenset(
    {"honest-exhausted"}
)
_REFINEMENT_DFS_TERMINAL_SUFFIXES: Final[frozenset[str]] = frozenset(
    {"honest-exhausted", "honest-node_limit"}
)


def _fail(message: str) -> None:
    raise ExactSpiderInconclusiveError(message)


def _digest(value: object, *, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ExactSpiderInconclusiveError(
            f"{label} must be a canonical digest"
        ) from exc


def _digest_tuple(value: object, *, label: str) -> tuple[str, ...]:
    if type(value) is not tuple:
        _fail(f"{label} must be a tuple")
    result = tuple(
        _digest(item, label=f"{label}[{ordinal}]")
        for ordinal, item in enumerate(value)
    )
    if result != tuple(sorted(set(result))):
        _fail(f"{label} must be digest-sorted and duplicate-free")
    return result


def _require_inert(value: object, *, label: str) -> None:
    if (
        getattr(value, "schema_version", None) != SCHEMA_VERSION
        or getattr(value, "authority_effect", None) != "none"
        or type(getattr(value, "authoritative_status_created", None)) is not bool
        or getattr(value, "authoritative_status_created", True)
        or type(getattr(value, "closure_created", None)) is not bool
        or getattr(value, "closure_created", True)
        or type(getattr(value, "universal_claim_created", None)) is not bool
        or getattr(value, "universal_claim_created", True)
    ):
        _fail(f"{label} cannot create authority, closure, or a universal claim")


def _inert_dict() -> dict[str, object]:
    return {
        "authoritative_status_created": False,
        "authority_effect": "none",
        "closure_created": False,
        "universal_claim_created": False,
    }


def _require_wire_constants(
    value: Mapping[str, Any], *, label: str, expected_type: str
) -> None:
    expected: dict[str, object] = {
        **_inert_dict(),
        "schema_version": SCHEMA_VERSION,
        "type": expected_type,
    }
    if any(
        type(value.get(name)) is not type(expected_value)
        or value.get(name) != expected_value
        for name, expected_value in expected.items()
    ):
        _fail(f"{label} constants changed")


def _decode(
    payload: bytes, *, fields: frozenset[str], label: str
) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= _MAX_SUMMARY_BYTES:
        _fail(f"{label} bytes are outside their bound")
    try:
        value = decode_canonical_object(payload, label=label)
        require_exact_keys(value, fields, label=label)
    except (GraphSchemaError, TypeError, ValueError) as exc:
        raise ExactSpiderInconclusiveError(str(exc)) from exc
    return value


def _encode(value: Mapping[str, Any], *, label: str) -> bytes:
    try:
        payload = canonical_json_bytes(value)
    except (TypeError, ValueError, UnicodeError) as exc:
        raise ExactSpiderInconclusiveError(
            f"{label} is not canonical JSON"
        ) from exc
    if not 0 < len(payload) <= _MAX_SUMMARY_BYTES:
        _fail(f"{label} bytes are outside their bound")
    return payload


def _wire_digest_array(value: object, *, label: str) -> tuple[str, ...]:
    if type(value) is not list:
        _fail(f"{label} must be an array")
    return _digest_tuple(tuple(value), label=label)


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderLeafTerminalBinding:
    """One ordered leaf's exact successful or blocked terminal record."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            *_INERT_FIELDS,
            "disposition",
            "instance_payload_digest",
            "leaf_claim_digest",
            "leaf_ordinal",
            "observation_payload_digests",
            "schema_version",
            "scope",
            "terminal_record_payload_digest",
            "type",
        }
    )

    leaf_ordinal: int
    scope: str
    instance_payload_digest: str
    leaf_claim_digest: str
    disposition: str
    terminal_record_payload_digest: str
    observation_payload_digests: tuple[str, ...] = ()
    schema_version: int = SCHEMA_VERSION
    type: str = EXACT_SPIDER_LEAF_TERMINAL_BINDING_TYPE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        _require_inert(self, label="exact spider leaf terminal binding")
        if self.type != EXACT_SPIDER_LEAF_TERMINAL_BINDING_TYPE:
            _fail("leaf terminal binding type is unsupported")
        if (
            type(self.leaf_ordinal) is not int
            or not 0 <= self.leaf_ordinal < EXACT_SPIDER_BATCH_SIZE
        ):
            _fail("leaf terminal ordinal is outside the exact batch")
        if self.scope != LEAF_SCOPES[self.leaf_ordinal]:
            _fail("leaf terminal scope differs from its ordinal")
        _digest(self.instance_payload_digest, label="leaf terminal instance")
        _digest(self.leaf_claim_digest, label="leaf terminal claim")
        _digest(
            self.terminal_record_payload_digest,
            label="leaf terminal record",
        )
        _digest_tuple(
            self.observation_payload_digests,
            label="leaf terminal observations",
        )
        if self.disposition not in EXACT_SPIDER_LEAF_TERMINAL_DISPOSITIONS:
            _fail("leaf terminal disposition is unsupported")
        if (
            self.disposition == EXACT_SPIDER_LEAF_TERMINAL_LEAN_CHECKED
            and self.observation_payload_digests
        ):
            _fail("checked Lean terminal bindings cannot add observations")

    @classmethod
    def from_dict(cls, value: object) -> "ExactSpiderLeafTerminalBinding":
        if type(value) is not dict:
            _fail("leaf terminal binding must be exactly an object")
        try:
            require_exact_keys(value, cls._FIELDS, label="leaf terminal binding")
        except GraphSchemaError as exc:
            raise ExactSpiderInconclusiveError(str(exc)) from exc
        _require_wire_constants(
            value,
            label="leaf terminal binding",
            expected_type=EXACT_SPIDER_LEAF_TERMINAL_BINDING_TYPE,
        )
        try:
            return cls(
                leaf_ordinal=value["leaf_ordinal"],
                scope=value["scope"],
                instance_payload_digest=value["instance_payload_digest"],
                leaf_claim_digest=value["leaf_claim_digest"],
                disposition=value["disposition"],
                terminal_record_payload_digest=value[
                    "terminal_record_payload_digest"
                ],
                observation_payload_digests=_wire_digest_array(
                    value["observation_payload_digests"],
                    label="leaf terminal observations",
                ),
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, ExactSpiderInconclusiveError):
                raise
            raise ExactSpiderInconclusiveError(
                "leaf terminal binding fields are malformed"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ExactSpiderLeafTerminalBinding":
        value = _decode(payload, fields=cls._FIELDS, label="leaf terminal binding")
        result = cls.from_dict(value)
        if result.to_bytes() != payload:
            _fail("leaf terminal binding is not canonical")
        return result

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            **_inert_dict(),
            "disposition": self.disposition,
            "instance_payload_digest": self.instance_payload_digest,
            "leaf_claim_digest": self.leaf_claim_digest,
            "leaf_ordinal": self.leaf_ordinal,
            "observation_payload_digests": list(
                self.observation_payload_digests
            ),
            "schema_version": self.schema_version,
            "scope": self.scope,
            "terminal_record_payload_digest": (
                self.terminal_record_payload_digest
            ),
            "type": self.type,
        }

    def to_bytes(self) -> bytes:
        return _encode(self.to_dict(), label="leaf terminal binding")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


def _require_leaf_terminals(
    terminals: object, *, label: str
) -> tuple[ExactSpiderLeafTerminalBinding, ...]:
    if (
        type(terminals) is not tuple
        or len(terminals) != EXACT_SPIDER_BATCH_SIZE
        or any(type(item) is not ExactSpiderLeafTerminalBinding for item in terminals)
    ):
        _fail(f"{label} must contain exactly three exact leaf bindings")
    result = terminals
    for item in result:
        item.__post_init__()
    if tuple(item.leaf_ordinal for item in result) != tuple(
        range(EXACT_SPIDER_BATCH_SIZE)
    ):
        _fail(f"{label} must be in exact leaf order")
    if not any(
        item.disposition == EXACT_SPIDER_LEAF_TERMINAL_BLOCKED
        for item in result
    ):
        _fail(f"{label} requires at least one blocked leaf")
    for attribute in (
        "instance_payload_digest",
        "leaf_claim_digest",
        "terminal_record_payload_digest",
    ):
        values = tuple(getattr(item, attribute) for item in result)
        if len(set(values)) != EXACT_SPIDER_BATCH_SIZE:
            _fail(f"{label} contains duplicate {attribute} values")
    all_observations = tuple(
        digest
        for item in result
        for digest in item.observation_payload_digests
    )
    terminal_records = {
        item.terminal_record_payload_digest for item in result
    }
    if terminal_records.intersection(all_observations):
        _fail(f"{label} uses a terminal record as an observation")
    return result


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderInconclusiveSummaryRequest:
    """Exact root request after every ordered leaf route is terminal."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            *_INERT_FIELDS,
            "frontier_digest",
            "leaf_terminals",
            "manifest_payload_digest",
            "profile",
            "root_claim_digest",
            "schema_version",
            "type",
            "workflow_payload_digest",
        }
    )

    manifest_payload_digest: str
    workflow_payload_digest: str
    root_claim_digest: str
    frontier_digest: str
    leaf_terminals: tuple[ExactSpiderLeafTerminalBinding, ...]
    schema_version: int = SCHEMA_VERSION
    type: str = EXACT_SPIDER_INCONCLUSIVE_SUMMARY_REQUEST_TYPE
    profile: str = EXACT_SPIDER_INCONCLUSIVE_SUMMARY_PROFILE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        _require_inert(self, label="exact spider inconclusive request")
        if self.type != EXACT_SPIDER_INCONCLUSIVE_SUMMARY_REQUEST_TYPE:
            _fail("inconclusive summary request type is unsupported")
        if self.profile != EXACT_SPIDER_INCONCLUSIVE_SUMMARY_PROFILE:
            _fail("inconclusive summary request profile is unsupported")
        _digest(self.manifest_payload_digest, label="summary request manifest")
        _digest(self.workflow_payload_digest, label="summary request workflow")
        _digest(self.root_claim_digest, label="summary request root claim")
        _digest(self.frontier_digest, label="summary request frontier")
        _require_leaf_terminals(
            self.leaf_terminals,
            label="summary request leaf terminals",
        )

    @property
    def context_digests(self) -> tuple[str, ...]:
        self.__post_init__()
        return tuple(
            sorted(
                {
                    self.manifest_payload_digest,
                    self.workflow_payload_digest,
                    *(item.instance_payload_digest for item in self.leaf_terminals),
                    *(
                        item.terminal_record_payload_digest
                        for item in self.leaf_terminals
                    ),
                    *(
                        digest
                        for item in self.leaf_terminals
                        for digest in item.observation_payload_digests
                    ),
                }
            )
        )

    def require_matches(self, workflow: ExactSpiderBatchWorkflow) -> None:
        if type(workflow) is not ExactSpiderBatchWorkflow:
            _fail("summary request requires an exact workflow")
        workflow.__post_init__()
        self.__post_init__()
        if (
            self.manifest_payload_digest != workflow.manifest_payload_digest
            or self.workflow_payload_digest != workflow.payload_digest
            or tuple(
                item.instance_payload_digest for item in self.leaf_terminals
            )
            != workflow.ordered_instance_payload_digests
        ):
            _fail("summary request names another package or workflow")

    @classmethod
    def from_dict(cls, value: object) -> "ExactSpiderInconclusiveSummaryRequest":
        if type(value) is not dict:
            _fail("inconclusive summary request must be exactly an object")
        try:
            require_exact_keys(
                value, cls._FIELDS, label="exact spider inconclusive request"
            )
        except GraphSchemaError as exc:
            raise ExactSpiderInconclusiveError(str(exc)) from exc
        _require_wire_constants(
            value,
            label="exact spider inconclusive request",
            expected_type=EXACT_SPIDER_INCONCLUSIVE_SUMMARY_REQUEST_TYPE,
        )
        if value.get("profile") != EXACT_SPIDER_INCONCLUSIVE_SUMMARY_PROFILE:
            _fail("inconclusive summary request profile changed")
        raw_terminals = value.get("leaf_terminals")
        if type(raw_terminals) is not list:
            _fail("inconclusive summary request leaf terminals must be an array")
        try:
            return cls(
                manifest_payload_digest=value["manifest_payload_digest"],
                workflow_payload_digest=value["workflow_payload_digest"],
                root_claim_digest=value["root_claim_digest"],
                frontier_digest=value["frontier_digest"],
                leaf_terminals=tuple(
                    ExactSpiderLeafTerminalBinding.from_dict(item)
                    for item in raw_terminals
                ),
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, ExactSpiderInconclusiveError):
                raise
            raise ExactSpiderInconclusiveError(
                "inconclusive summary request fields are malformed"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ExactSpiderInconclusiveSummaryRequest":
        value = _decode(
            payload,
            fields=cls._FIELDS,
            label="exact spider inconclusive request",
        )
        result = cls.from_dict(value)
        if result.to_bytes() != payload:
            _fail("inconclusive summary request is not canonical")
        return result

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            **_inert_dict(),
            "frontier_digest": self.frontier_digest,
            "leaf_terminals": [item.to_dict() for item in self.leaf_terminals],
            "manifest_payload_digest": self.manifest_payload_digest,
            "profile": self.profile,
            "root_claim_digest": self.root_claim_digest,
            "schema_version": self.schema_version,
            "type": self.type,
            "workflow_payload_digest": self.workflow_payload_digest,
        }

    def to_bytes(self) -> bytes:
        return _encode(self.to_dict(), label="exact spider inconclusive request")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderInconclusiveSummaryReport:
    """Deterministic root report for a complete terminal-leaf inventory."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            *_INERT_FIELDS,
            "checked_input_digests",
            "formal_chain_complete",
            "frontier_digest",
            "leaf_terminals",
            "manifest_payload_digest",
            "profile",
            "request_payload_digest",
            "result",
            "root_claim_digest",
            "schema_version",
            "terminal_inventory_complete",
            "type",
            "workflow_payload_digest",
        }
    )

    request_payload_digest: str
    manifest_payload_digest: str
    workflow_payload_digest: str
    root_claim_digest: str
    frontier_digest: str
    leaf_terminals: tuple[ExactSpiderLeafTerminalBinding, ...]
    checked_input_digests: tuple[str, ...]
    result: str = EXACT_SPIDER_ROOT_INCONCLUSIVE_RESULT
    terminal_inventory_complete: bool = True
    formal_chain_complete: bool = False
    schema_version: int = SCHEMA_VERSION
    type: str = EXACT_SPIDER_INCONCLUSIVE_SUMMARY_REPORT_TYPE
    profile: str = EXACT_SPIDER_INCONCLUSIVE_SUMMARY_PROFILE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        _require_inert(self, label="exact spider inconclusive report")
        if self.type != EXACT_SPIDER_INCONCLUSIVE_SUMMARY_REPORT_TYPE:
            _fail("inconclusive summary report type is unsupported")
        if self.profile != EXACT_SPIDER_INCONCLUSIVE_SUMMARY_PROFILE:
            _fail("inconclusive summary report profile is unsupported")
        for value, label in (
            (self.request_payload_digest, "summary report request"),
            (self.manifest_payload_digest, "summary report manifest"),
            (self.workflow_payload_digest, "summary report workflow"),
            (self.root_claim_digest, "summary report root claim"),
            (self.frontier_digest, "summary report frontier"),
        ):
            _digest(value, label=label)
        _require_leaf_terminals(
            self.leaf_terminals,
            label="summary report leaf terminals",
        )
        _digest_tuple(
            self.checked_input_digests,
            label="summary report checked inputs",
        )
        if self.result != EXACT_SPIDER_ROOT_INCONCLUSIVE_RESULT:
            _fail("inconclusive summary report result changed")
        if (
            type(self.terminal_inventory_complete) is not bool
            or not self.terminal_inventory_complete
            or type(self.formal_chain_complete) is not bool
            or self.formal_chain_complete
        ):
            _fail("inconclusive summary report completion flags changed")

    @classmethod
    def for_request(
        cls, request: ExactSpiderInconclusiveSummaryRequest
    ) -> "ExactSpiderInconclusiveSummaryReport":
        if type(request) is not ExactSpiderInconclusiveSummaryRequest:
            _fail("inconclusive report requires its exact request")
        request.__post_init__()
        return cls(
            request_payload_digest=request.payload_digest,
            manifest_payload_digest=request.manifest_payload_digest,
            workflow_payload_digest=request.workflow_payload_digest,
            root_claim_digest=request.root_claim_digest,
            frontier_digest=request.frontier_digest,
            leaf_terminals=request.leaf_terminals,
            checked_input_digests=request.context_digests,
        )

    def require_for(self, request: ExactSpiderInconclusiveSummaryRequest) -> None:
        if type(request) is not ExactSpiderInconclusiveSummaryRequest:
            _fail("inconclusive report requires its exact request")
        if self != type(self).for_request(request):
            _fail("inconclusive report differs from exact request replay")

    @classmethod
    def from_dict(cls, value: object) -> "ExactSpiderInconclusiveSummaryReport":
        if type(value) is not dict:
            _fail("inconclusive summary report must be exactly an object")
        try:
            require_exact_keys(
                value, cls._FIELDS, label="exact spider inconclusive report"
            )
        except GraphSchemaError as exc:
            raise ExactSpiderInconclusiveError(str(exc)) from exc
        _require_wire_constants(
            value,
            label="exact spider inconclusive report",
            expected_type=EXACT_SPIDER_INCONCLUSIVE_SUMMARY_REPORT_TYPE,
        )
        if value.get("profile") != EXACT_SPIDER_INCONCLUSIVE_SUMMARY_PROFILE:
            _fail("inconclusive summary report profile changed")
        raw_terminals = value.get("leaf_terminals")
        if type(raw_terminals) is not list:
            _fail("inconclusive summary report leaf terminals must be an array")
        try:
            return cls(
                request_payload_digest=value["request_payload_digest"],
                manifest_payload_digest=value["manifest_payload_digest"],
                workflow_payload_digest=value["workflow_payload_digest"],
                root_claim_digest=value["root_claim_digest"],
                frontier_digest=value["frontier_digest"],
                leaf_terminals=tuple(
                    ExactSpiderLeafTerminalBinding.from_dict(item)
                    for item in raw_terminals
                ),
                checked_input_digests=_wire_digest_array(
                    value["checked_input_digests"],
                    label="summary report checked inputs",
                ),
                result=value["result"],
                terminal_inventory_complete=value[
                    "terminal_inventory_complete"
                ],
                formal_chain_complete=value["formal_chain_complete"],
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, ExactSpiderInconclusiveError):
                raise
            raise ExactSpiderInconclusiveError(
                "inconclusive summary report fields are malformed"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ExactSpiderInconclusiveSummaryReport":
        value = _decode(
            payload,
            fields=cls._FIELDS,
            label="exact spider inconclusive report",
        )
        result = cls.from_dict(value)
        if result.to_bytes() != payload:
            _fail("inconclusive summary report is not canonical")
        return result

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            **_inert_dict(),
            "checked_input_digests": list(self.checked_input_digests),
            "formal_chain_complete": self.formal_chain_complete,
            "frontier_digest": self.frontier_digest,
            "leaf_terminals": [item.to_dict() for item in self.leaf_terminals],
            "manifest_payload_digest": self.manifest_payload_digest,
            "profile": self.profile,
            "request_payload_digest": self.request_payload_digest,
            "result": self.result,
            "root_claim_digest": self.root_claim_digest,
            "schema_version": self.schema_version,
            "terminal_inventory_complete": self.terminal_inventory_complete,
            "type": self.type,
            "workflow_payload_digest": self.workflow_payload_digest,
        }

    def to_bytes(self) -> bytes:
        return _encode(self.to_dict(), label="exact spider inconclusive report")

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


def _source_digest(path: str) -> str:
    return sha256_digest(Path(path).read_bytes())


_INCONCLUSIVE_SOURCE_CLOSURE_DIGEST: Final[str] = sha256_digest(
    canonical_json_bytes(
        {
            "component_source": _source_digest(component_module.__file__),
            "component_source_closure": (
                component_module.EXACT_SPIDER_COMPONENT_SOURCE_CLOSURE_DIGEST
            ),
            "inconclusive_source": _source_digest(__file__),
            "package_source": _source_digest(
                str(Path(__file__).with_name("package.py"))
            ),
            "research_models_source": _source_digest(
                research_models_module.__file__
            ),
            "research_wire_source": _source_digest(research_wire_module.__file__),
            "spider_models_source": _source_digest(spider_models_module.__file__),
            "wire_source": _source_digest(str(Path(__file__).with_name("wire.py"))),
        }
    )
)


def exact_spider_inconclusive_worker_identity(
    workflow: ExactSpiderBatchWorkflow,
) -> str:
    """Bind the deterministic summary worker to one exact workflow."""

    if type(workflow) is not ExactSpiderBatchWorkflow:
        _fail("inconclusive worker identity requires an exact workflow")
    workflow.__post_init__()
    return sha256_digest(
        canonical_json_bytes(
            {
                "action_kind": EXACT_SPIDER_INCONCLUSIVE_SUMMARY_ACTION_KIND,
                "coordinator_derivation_identity_digest": (
                    workflow.coordinator_derivation_identity_digest
                ),
                "manifest_payload_digest": workflow.manifest_payload_digest,
                "profile": "proofgraph.spiders.exact-batch/inconclusive-worker/1",
                "source_closure_digest": _INCONCLUSIVE_SOURCE_CLOSURE_DIGEST,
                "workflow_payload_digest": workflow.payload_digest,
            }
        )
    )


def exact_spider_inconclusive_checker_identity(
    workflow: ExactSpiderBatchWorkflow,
    worker_identity_digest: str,
) -> str:
    """Bind the replay checker to one workflow and worker implementation."""

    if type(workflow) is not ExactSpiderBatchWorkflow:
        _fail("inconclusive checker identity requires an exact workflow")
    workflow.__post_init__()
    worker = _digest(worker_identity_digest, label="inconclusive worker identity")
    return sha256_digest(
        canonical_json_bytes(
            {
                "capability": (
                    EXACT_SPIDER_INCONCLUSIVE_SUMMARY_CHECKER_CAPABILITY
                ),
                "manifest_payload_digest": workflow.manifest_payload_digest,
                "profile": "proofgraph.spiders.exact-batch/inconclusive-checker/1",
                "source_closure_digest": _INCONCLUSIVE_SOURCE_CLOSURE_DIGEST,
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
        _fail("inconclusive summary envelope has the wrong type")
    envelope.__post_init__()
    required = {envelope.target_digest, *envelope.context_digests}
    if not isinstance(resolved_inputs, Mapping) or set(resolved_inputs) != required:
        _fail("inconclusive summary inputs differ from its exact envelope")
    result = dict(resolved_inputs)
    for digest_value, payload in result.items():
        if type(payload) is not bytes or sha256_digest(payload) != digest_value:
            _fail("inconclusive summary input bytes differ from their digest")
    return result


def _parse_assessment(payload: bytes) -> ResearchAssessment:
    try:
        value = decode_canonical_object(payload, label="leaf terminal assessment")
        assessment = ResearchAssessment.from_dict(value)
        assessment.require_valid_digest()
    except Exception as exc:
        raise ExactSpiderInconclusiveError(
            "blocked leaf terminal is not a digest-valid ResearchAssessment"
        ) from exc
    if canonical_json_bytes(assessment.to_dict()) != payload:
        _fail("blocked leaf terminal assessment bytes are not canonical")
    return assessment


def _require_terminal_diagnostic(diagnostic: str, *, scope: str) -> None:
    if type(diagnostic) is not str:
        _fail("blocked leaf terminal diagnostic must be text")
    parts = diagnostic.split(":")
    if (
        len(parts) not in {4, 5}
        or parts[0] != "exact-spider-stage-failure"
        or parts[2] != scope
        or _DIAGNOSTIC_TOKEN.fullmatch(parts[1]) is None
        or _DIAGNOSTIC_TOKEN.fullmatch(parts[3]) is None
        or (parts[1], parts[3]) not in _TERMINAL_FAILURE_ROUTES
    ):
        _fail("blocked leaf assessment lacks a recognized terminal diagnostic")
    if len(parts) == 5:
        route = (parts[1], parts[3])
        if route == ("live-exploration", "refinement"):
            if parts[4] != "no-new-route":
                _fail("blocked leaf refinement has an unsupported suffix")
        elif route == ("bounded-dfs-fallback", "bounded-dfs"):
            if parts[4] not in _INITIAL_DFS_TERMINAL_SUFFIXES:
                _fail("blocked leaf DFS has an unsupported suffix")
        elif route == (
            "bounded-dfs-fallback",
            "bounded-dfs-refinement",
        ):
            if parts[4] not in _REFINEMENT_DFS_TERMINAL_SUFFIXES:
                _fail("blocked leaf refinement DFS has an unsupported suffix")
        else:
            _fail("blocked leaf assessment has an unsupported diagnostic suffix")


def replay_exact_spider_inconclusive_summary(
    *,
    envelope: ResearchNodeEnvelope,
    resolved_inputs: Mapping[str, bytes],
    workflow: ExactSpiderBatchWorkflow,
) -> ExactSpiderInconclusiveSummaryReport:
    """Replay every available package, leaf, and terminal-record binding."""

    inputs = _exact_inputs(envelope, resolved_inputs)
    request = ExactSpiderInconclusiveSummaryRequest.from_bytes(
        inputs[envelope.target_digest]
    )
    request.require_matches(workflow)
    if request.frontier_digest != envelope.frontier_digest:
        _fail("inconclusive request names another frontier")
    if request.context_digests != envelope.context_digests:
        _fail("inconclusive request contexts differ from the exact envelope")

    manifest = ExactSpiderBatchManifest.from_bytes(
        inputs[request.manifest_payload_digest]
    )
    observed_workflow = ExactSpiderBatchWorkflow.from_bytes(
        inputs[request.workflow_payload_digest]
    )
    if observed_workflow != workflow:
        _fail("inconclusive inputs contain another workflow")
    observed_workflow.require_matches(manifest)

    for binding in request.leaf_terminals:
        ordinal = binding.leaf_ordinal
        instance = SixArmSpiderInstance.from_bytes(
            inputs[binding.instance_payload_digest]
        )
        if (
            instance != manifest.instances[ordinal]
            or binding.instance_payload_digest
            != manifest.instances[ordinal].payload_digest
        ):
            _fail("leaf terminal instance differs from the exact manifest")

        terminal_payload = inputs[binding.terminal_record_payload_digest]
        if binding.disposition == EXACT_SPIDER_LEAF_TERMINAL_LEAN_CHECKED:
            receipt = ExactSpiderCheckedLeanReceipt.from_bytes(terminal_payload)
            receipt.require_matches(manifest=manifest, workflow=observed_workflow)
            if (
                receipt.scope != binding.scope
                or receipt.lean_goal.task_claim_digest
                != binding.leaf_claim_digest
            ):
                _fail("checked Lean terminal changed its leaf or task claim")
            continue

        assessment = _parse_assessment(terminal_payload)
        if (
            assessment.kind
            not in {
                ResearchAssessmentKind.INCONCLUSIVE,
                ResearchAssessmentKind.REJECTED,
            }
            or assessment.subject_claim_digest != binding.leaf_claim_digest
            or assessment.evidence_artifact_digests
            or assessment.observation_payload_digests
            != binding.observation_payload_digests
        ):
            _fail("blocked leaf assessment changed its exact terminal binding")
        _require_terminal_diagnostic(
            assessment.diagnostic,
            scope=binding.scope,
        )

    report = ExactSpiderInconclusiveSummaryReport.for_request(request)
    report.require_for(request)
    return report


class ExactSpiderInconclusiveSummaryWorker:
    """Zero-tool worker emitting one deterministic authority-inert report."""

    interface_version = "research.worker/1"

    def __init__(
        self,
        store: ContentAddressedStore,
        workflow: ExactSpiderBatchWorkflow,
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("inconclusive summary worker requires a content-addressed store")
        if type(workflow) is not ExactSpiderBatchWorkflow:
            _fail("inconclusive summary worker requires an exact workflow")
        workflow.__post_init__()
        self.store = store
        self.workflow = workflow
        self.worker_identity_digest = exact_spider_inconclusive_worker_identity(
            workflow
        )

    def __call__(
        self, envelope: ResearchNodeEnvelope
    ) -> tuple[tuple[str, bytes], ...]:
        resolved = {
            digest: self.store.get(digest)
            for digest in {envelope.target_digest, *envelope.context_digests}
        }
        report = replay_exact_spider_inconclusive_summary(
            envelope=envelope,
            resolved_inputs=resolved,
            workflow=self.workflow,
        )
        return (
            (EXACT_SPIDER_INCONCLUSIVE_SUMMARY_REPORT_MEDIA_TYPE, report.to_bytes()),
        )


class ExactSpiderInconclusiveSummaryChecker:
    """Independently replay and admit exactly one inconclusive report."""

    interface_version = "research.checker/1"
    capability = EXACT_SPIDER_INCONCLUSIVE_SUMMARY_CHECKER_CAPABILITY

    def __init__(self, workflow: ExactSpiderBatchWorkflow) -> None:
        if type(workflow) is not ExactSpiderBatchWorkflow:
            _fail("inconclusive summary checker requires an exact workflow")
        workflow.__post_init__()
        self.workflow = workflow
        self.expected_worker_identity_digest = (
            exact_spider_inconclusive_worker_identity(workflow)
        )
        self.checker_identity_digest = exact_spider_inconclusive_checker_identity(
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
            expected = replay_exact_spider_inconclusive_summary(
                envelope=envelope,
                resolved_inputs=resolved_inputs,
                workflow=self.workflow,
            )
            if (
                submission.worker_identity_digest
                != self.expected_worker_identity_digest
                or len(submission.outputs) != 1
                or submission.outputs[0].media_type
                != EXACT_SPIDER_INCONCLUSIVE_SUMMARY_REPORT_MEDIA_TYPE
                or submission.outputs[0].payload != expected.to_bytes()
            ):
                _fail("inconclusive summary output differs from exact replay")
        except Exception:
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("exact-spider-root-inconclusive-summary-invalid",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.INCONCLUSIVE,
            (submission.outputs[0].payload_digest,),
            (EXACT_SPIDER_ROOT_INCONCLUSIVE_REASON,),
        )


def build_exact_spider_inconclusive_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    request: ExactSpiderInconclusiveSummaryRequest,
    workflow: ExactSpiderBatchWorkflow,
    terminal_record_payloads: Mapping[str, bytes],
) -> ProposedResearchAction:
    """Build the static summary action and transport its terminal records."""

    if type(request) is not ExactSpiderInconclusiveSummaryRequest:
        _fail("inconclusive action requires its exact request")
    request.require_matches(workflow)
    frontier = _digest(frontier_digest, label="inconclusive action frontier")
    if frontier != request.frontier_digest:
        _fail("inconclusive action request names another frontier")

    expected_terminal_digests = {
        item.terminal_record_payload_digest for item in request.leaf_terminals
    }
    if (
        not isinstance(terminal_record_payloads, Mapping)
        or set(terminal_record_payloads) != expected_terminal_digests
    ):
        _fail("inconclusive action requires exactly three terminal payloads")
    terminal_payloads = dict(terminal_record_payloads)
    for digest_value, payload in terminal_payloads.items():
        if type(payload) is not bytes or sha256_digest(payload) != digest_value:
            _fail("inconclusive action terminal bytes differ from their digest")

    worker_identity = exact_spider_inconclusive_worker_identity(workflow)
    checker_identity = exact_spider_inconclusive_checker_identity(
        workflow,
        worker_identity,
    )
    envelope = ResearchNodeEnvelope(
        node_id=(
            "exact-spider-root-inconclusive-"
            f"{request.payload_digest[7:19]}"
        ),
        frontier_digest=frontier,
        target_digest=request.payload_digest,
        context_digests=request.context_digests,
        instruction=(
            "Replay the exact three-leaf terminal inventory and return only "
            "its canonical authority-inert inconclusive report."
        ),
        budget=ResearchResourceBudget(
            max_output_blobs=1,
            max_output_blob_bytes=_MAX_SUMMARY_BYTES,
            max_total_output_bytes=_MAX_SUMMARY_BYTES,
            max_wall_time_ms=30_000,
            max_peak_memory_bytes=512 * 1024 * 1024,
            max_tool_calls=0,
            max_network_requests=0,
        ),
        tool_policy=ResearchToolPolicy(
            sha256_digest(
                canonical_json_bytes(
                    {
                        "action_kind": (
                            EXACT_SPIDER_INCONCLUSIVE_SUMMARY_ACTION_KIND
                        ),
                        "profile": (
                            "proofgraph.spiders.exact-batch/"
                            "inconclusive-zero-tool/1"
                        ),
                        "workflow_payload_digest": workflow.payload_digest,
                    }
                )
            )
        ),
        network_policy=ResearchNetworkPolicy(),
    )
    binding = ResearchActionBinding(
        node_envelope_digest=envelope.payload_digest,
        adapter_id=adapter_id,
        action_kind=EXACT_SPIDER_INCONCLUSIVE_SUMMARY_ACTION_KIND,
        strategy_id=EXACT_SPIDER_INCONCLUSIVE_SUMMARY_STRATEGY_ID,
        worker_identity_digest=worker_identity,
        checker_capability=(
            EXACT_SPIDER_INCONCLUSIVE_SUMMARY_CHECKER_CAPABILITY
        ),
        checker_identity_digest=checker_identity,
    ).with_digest()
    blobs = [
        ResearchOutputBlob.capture(
            EXACT_SPIDER_INCONCLUSIVE_SUMMARY_REQUEST_MEDIA_TYPE,
            request.to_bytes(),
        ),
        *(
            ResearchOutputBlob.capture(
                EXACT_SPIDER_LEAF_TERMINAL_RECORD_MEDIA_TYPE,
                payload,
            )
            for payload in terminal_payloads.values()
        ),
    ]
    return ProposedResearchAction(
        binding,
        envelope,
        tuple(sorted(blobs, key=lambda item: item.payload_digest)),
    )


__all__ = [
    "EXACT_SPIDER_INCONCLUSIVE_SUMMARY_ACTION_KIND",
    "EXACT_SPIDER_INCONCLUSIVE_SUMMARY_CHECKER_CAPABILITY",
    "EXACT_SPIDER_INCONCLUSIVE_SUMMARY_PROFILE",
    "EXACT_SPIDER_INCONCLUSIVE_SUMMARY_REPORT_MEDIA_TYPE",
    "EXACT_SPIDER_INCONCLUSIVE_SUMMARY_REQUEST_MEDIA_TYPE",
    "EXACT_SPIDER_INCONCLUSIVE_SUMMARY_STRATEGY_ID",
    "EXACT_SPIDER_LEAF_TERMINAL_BLOCKED",
    "EXACT_SPIDER_LEAF_TERMINAL_LEAN_CHECKED",
    "EXACT_SPIDER_LEAF_TERMINAL_RECORD_MEDIA_TYPE",
    "EXACT_SPIDER_ROOT_INCONCLUSIVE_REASON",
    "ExactSpiderInconclusiveError",
    "ExactSpiderInconclusiveSummaryChecker",
    "ExactSpiderInconclusiveSummaryReport",
    "ExactSpiderInconclusiveSummaryRequest",
    "ExactSpiderInconclusiveSummaryWorker",
    "ExactSpiderLeafTerminalBinding",
    "build_exact_spider_inconclusive_action",
    "exact_spider_inconclusive_checker_identity",
    "exact_spider_inconclusive_worker_identity",
    "replay_exact_spider_inconclusive_summary",
]
