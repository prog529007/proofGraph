"""Checked, authority-inert research packets for adaptive ProofGraph nodes.

An adaptive research worker may report progress and suggest successor work, but
it may not create nodes, select a worker or checker, choose a child campaign,
or claim proof authority.  This module defines that narrow output packet and a
``ResearchChecker`` implementation which validates exact causal bindings.

Successor intents are deliberately less powerful than
``AdaptiveNodeSpec``.  The coordinator owns semantic deduplication, concrete
budgets, checker/worker routing, campaign identity, expansion decisions, and
activation.  Local sibling IDs are only backward references within the
ordered packet; they make critic-to-repair and join proposals graph-native
without allowing the worker to mutate the graph.

The packet intentionally does not repeat ``ResearchActionBinding.action_digest``.
The checked-attempt journal already binds submission, check result, and action;
asking the model to emit the action digest would create a cycle because the
action identity itself contains the checker identity.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
import json
import re
from typing import Any, ClassVar
from urllib.parse import urlsplit

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.research import (
    NO_AUTHORITY,
    ResearchNodeEnvelope,
    ResearchOutputBlob,
    ResearchSubmission,
)

from .adaptive_codex import AdaptiveWorkspaceCheckpointManifest
from .models import (
    RawResearchCheckOutcome,
    ResearchCheckVerdict,
)


ADAPTIVE_RESEARCH_PACKET_PROFILE = "proofgraph.research.adaptive.packet/1"
ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE = (
    "application/vnd.proofgraph.adaptive-research-packet+json;version=1"
)
ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE = (
    "application/vnd.proofgraph.adaptive-workspace-checkpoint+json;version=1"
)
ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE = (
    "application/vnd.proofgraph.adaptive-workspace-blob;version=1"
)
ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY = "adaptive_research_packet"
ADAPTIVE_RESEARCH_PACKET_CHECKER_PROFILE = (
    "proofgraph.research.adaptive.packet-checker/1"
)
ADAPTIVE_EXECUTION_BINDING_PROFILE = (
    "proofgraph.research.adaptive.execution-binding/1"
)
ADAPTIVE_PACKET_SCHEMA_VERSION = 1

MAX_PACKET_BYTES = 1024 * 1024
MAX_SUMMARY_BYTES = 64 * 1024
MAX_TEXT_BYTES = 32 * 1024
MAX_OBJECTIVE_BYTES = 64 * 1024
MAX_EXPECTED_OUTPUT_BYTES = 32 * 1024
MAX_RATIONALE_BYTES = 64 * 1024
MAX_PROGRESS_CLAIMS = 128
MAX_BLOCKERS = 128
MAX_CITATIONS = 256
MAX_SUCCESSOR_INTENTS = 64
MAX_REFERENCES = 256
MAX_URL_BYTES = 8 * 1024
MAX_CHECKPOINT_OUTPUT_BYTES = 1024 * 1024
MAX_EXECUTION_BINDING_BYTES = 128 * 1024

_TOKEN = re.compile(r"\A[a-z][a-z0-9_]{0,63}\Z")


class AdaptivePacketError(ValueError):
    """An adaptive packet or checker binding is malformed."""


class AdaptivePacketStatus(str, Enum):
    """Research-only node status; no member is a ProofGraph claim status."""

    PROGRESS = "progress"
    CANDIDATE = "candidate"
    COUNTEREXAMPLE = "counterexample"
    BLOCKED = "blocked"
    EXHAUSTED = "exhausted"
    INCONCLUSIVE = "inconclusive"


class AdaptiveSuccessorIntentKind(str, Enum):
    """Kinds a worker may request for coordinator consideration."""

    CRITIC = "critic"
    REPAIR = "repair"
    CONTINUATION = "continuation"
    ALTERNATIVE = "alternative"
    COUNTEREXAMPLE = "counterexample"
    FORMALIZATION = "formalization"
    JOIN = "join"
    DEEPEN = "deepen"
    VERIFY = "verify"
    ASSUMPTION_ANALYSIS = "assumption_analysis"
    LITERATURE = "literature"
    GENERALIZE = "generalize"
    SYNTHESIZE = "synthesize"


def _fail(message: str) -> None:
    raise AdaptivePacketError(message)


def _digest(value: object, label: str) -> str:
    if type(value) is not str:
        _fail(f"{label} must be a canonical digest")
    try:
        return validate_digest(value)
    except (TypeError, ValueError) as exc:
        raise AdaptivePacketError(f"{label} must be a canonical digest") from exc


def _optional_digest(value: object, label: str) -> str | None:
    if value is None:
        return None
    return _digest(value, label)


def _token(value: object, label: str) -> str:
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        _fail(f"{label} must match [a-z][a-z0-9_]{{0,63}}")
    return value


def _text(
    value: object,
    label: str,
    maximum_bytes: int,
    *,
    allow_empty: bool = False,
) -> str:
    if type(value) is not str or value.strip() != value:
        _fail(f"{label} must be trimmed text")
    if not allow_empty and not value:
        _fail(f"{label} cannot be empty")
    if "\x00" in value:
        _fail(f"{label} cannot contain NUL")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise AdaptivePacketError(f"{label} must be Unicode text") from exc
    if size > maximum_bytes:
        _fail(f"{label} exceeds its byte cap")
    return value


def _bounded_int(
    value: object,
    label: str,
    minimum: int,
    maximum: int,
) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        _fail(f"{label} must be an integer in {minimum}..{maximum}")
    return value


def _digest_tuple(
    value: object,
    label: str,
    *,
    maximum: int = MAX_REFERENCES,
) -> tuple[str, ...]:
    if type(value) is not tuple or len(value) > maximum:
        _fail(f"{label} must be a bounded tuple")
    result = tuple(_digest(item, f"{label}[{index}]") for index, item in enumerate(value))
    if result != tuple(sorted(set(result))):
        _fail(f"{label} must be sorted and duplicate-free")
    return result


def _token_tuple(
    value: object,
    label: str,
    *,
    maximum: int = MAX_REFERENCES,
) -> tuple[str, ...]:
    if type(value) is not tuple or len(value) > maximum:
        _fail(f"{label} must be a bounded tuple")
    result = tuple(_token(item, f"{label}[{index}]") for index, item in enumerate(value))
    if result != tuple(sorted(set(result))):
        _fail(f"{label} must be sorted and duplicate-free")
    return result


def _exact_fields(
    value: object,
    fields: frozenset[str],
    label: str,
) -> dict[str, Any]:
    if type(value) is not dict or frozenset(value) != fields:
        _fail(f"{label} has inexact fields")
    return value


def _strict_canonical_object(
    payload: bytes,
    *,
    label: str = "adaptive packet",
    maximum: int = MAX_PACKET_BYTES,
) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= maximum:
        _fail(f"{label} bytes are outside their cap")

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError(f"duplicate key {key!r}")
            result[key] = value
        return result

    def reject_number(value: str) -> Any:
        raise ValueError(f"non-integer number {value!r}")

    try:
        decoded = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=pairs,
            parse_float=reject_number,
            parse_constant=reject_number,
            parse_int=lambda value: int(value) if len(value) <= 32 else reject_number(value),
        )
    except (UnicodeError, ValueError, json.JSONDecodeError, RecursionError) as exc:
        raise AdaptivePacketError(f"{label} is not strict JSON") from exc
    if type(decoded) is not dict:
        _fail(f"{label} must be a JSON object")
    try:
        canonical = canonical_json_bytes(decoded)
    except (TypeError, ValueError, UnicodeError) as exc:
        raise AdaptivePacketError(f"{label} is not canonical JSON") from exc
    if canonical != payload:
        _fail(f"{label} bytes are not canonical JSON")
    return decoded


@dataclass(frozen=True, slots=True)
class AdaptiveExecutionBinding:
    """Dynamic node/campaign facts carried as one exact action context.

    This record is created after node activation materializes the child
    campaign.  It is input to, rather than identity of, the static packet
    checker.  Consequently one checker route can serve every adaptive node.
    """

    exploration_digest: str
    node_digest: str
    child_campaign_digest: str
    allowed_dependency_node_digests: tuple[str, ...]
    schema_version: int = ADAPTIVE_PACKET_SCHEMA_VERSION
    profile: str = ADAPTIVE_EXECUTION_BINDING_PROFILE
    authority_effect: str = NO_AUTHORITY
    authority: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "allowed_dependency_node_digests",
            "authoritative_status_created",
            "authority",
            "authority_effect",
            "child_campaign_digest",
            "closure_created",
            "exploration_digest",
            "node_digest",
            "profile",
            "schema_version",
        }
    )

    def __post_init__(self) -> None:
        _digest(self.exploration_digest, "execution binding exploration_digest")
        _digest(self.node_digest, "execution binding node_digest")
        _digest(
            self.child_campaign_digest,
            "execution binding child_campaign_digest",
        )
        _digest_tuple(
            self.allowed_dependency_node_digests,
            "execution binding allowed_dependency_node_digests",
            maximum=1280,
        )
        if (
            type(self.schema_version) is not int
            or self.schema_version != ADAPTIVE_PACKET_SCHEMA_VERSION
            or self.profile != ADAPTIVE_EXECUTION_BINDING_PROFILE
            or self.authority_effect != NO_AUTHORITY
            or type(self.authority) is not bool
            or self.authority
            or type(self.closure_created) is not bool
            or self.closure_created
            or type(self.authoritative_status_created) is not bool
            or self.authoritative_status_created
        ):
            _fail("adaptive execution binding profile/authority constants changed")

    @classmethod
    def from_dict(cls, value: object) -> "AdaptiveExecutionBinding":
        raw = _exact_fields(value, cls._FIELDS, "AdaptiveExecutionBinding")
        dependencies = raw["allowed_dependency_node_digests"]
        if type(dependencies) is not list:
            _fail("execution binding dependency digests must be an array")
        return cls(
            exploration_digest=raw["exploration_digest"],
            node_digest=raw["node_digest"],
            child_campaign_digest=raw["child_campaign_digest"],
            allowed_dependency_node_digests=tuple(dependencies),
            schema_version=raw["schema_version"],
            profile=raw["profile"],
            authority_effect=raw["authority_effect"],
            authority=raw["authority"],
            closure_created=raw["closure_created"],
            authoritative_status_created=raw["authoritative_status_created"],
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "AdaptiveExecutionBinding":
        return cls.from_dict(
            _strict_canonical_object(
                payload,
                label="adaptive execution binding",
                maximum=MAX_EXECUTION_BINDING_BYTES,
            )
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "allowed_dependency_node_digests": list(
                self.allowed_dependency_node_digests
            ),
            "authoritative_status_created": self.authoritative_status_created,
            "authority": self.authority,
            "authority_effect": self.authority_effect,
            "child_campaign_digest": self.child_campaign_digest,
            "closure_created": self.closure_created,
            "exploration_digest": self.exploration_digest,
            "node_digest": self.node_digest,
            "profile": self.profile,
            "schema_version": self.schema_version,
        }

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > MAX_EXECUTION_BINDING_BYTES:
            _fail("adaptive execution binding exceeds its byte cap")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class AdaptiveIntentBudgetHint:
    """A model suggestion which the coordinator may clamp or ignore."""

    max_wall_time_ms: int
    max_tool_calls: int
    max_search_events: int
    max_output_bytes: int

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "max_output_bytes",
            "max_search_events",
            "max_tool_calls",
            "max_wall_time_ms",
        }
    )

    def __post_init__(self) -> None:
        _bounded_int(
            self.max_wall_time_ms,
            "intent budget max_wall_time_ms",
            1,
            7 * 24 * 60 * 60 * 1000,
        )
        _bounded_int(
            self.max_tool_calls,
            "intent budget max_tool_calls",
            0,
            100_000,
        )
        _bounded_int(
            self.max_search_events,
            "intent budget max_search_events",
            0,
            100_000,
        )
        _bounded_int(
            self.max_output_bytes,
            "intent budget max_output_bytes",
            1,
            256 * 1024 * 1024,
        )

    @classmethod
    def from_dict(cls, value: object) -> "AdaptiveIntentBudgetHint":
        return cls(**_exact_fields(value, cls._FIELDS, "AdaptiveIntentBudgetHint"))

    def to_dict(self) -> dict[str, int]:
        self.__post_init__()
        return {
            "max_output_bytes": self.max_output_bytes,
            "max_search_events": self.max_search_events,
            "max_tool_calls": self.max_tool_calls,
            "max_wall_time_ms": self.max_wall_time_ms,
        }


@dataclass(frozen=True, slots=True)
class AdaptiveProgressClaim:
    """A worker's bounded research assertion, never a certified claim."""

    claim_id: str
    statement: str
    basis: str
    related_input_digests: tuple[str, ...] = ()
    citation_ids: tuple[str, ...] = ()

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"basis", "citation_ids", "claim_id", "related_input_digests", "statement"}
    )

    def __post_init__(self) -> None:
        _token(self.claim_id, "progress claim_id")
        _text(self.statement, "progress statement", MAX_TEXT_BYTES)
        _text(self.basis, "progress basis", MAX_TEXT_BYTES)
        _digest_tuple(self.related_input_digests, "progress related_input_digests")
        _token_tuple(self.citation_ids, "progress citation_ids")

    @classmethod
    def from_dict(cls, value: object) -> "AdaptiveProgressClaim":
        raw = _exact_fields(value, cls._FIELDS, "AdaptiveProgressClaim")
        related = raw["related_input_digests"]
        citations = raw["citation_ids"]
        if type(related) is not list or type(citations) is not list:
            _fail("progress claim references must be arrays")
        return cls(
            claim_id=raw["claim_id"],
            statement=raw["statement"],
            basis=raw["basis"],
            related_input_digests=tuple(related),
            citation_ids=tuple(citations),
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "basis": self.basis,
            "citation_ids": list(self.citation_ids),
            "claim_id": self.claim_id,
            "related_input_digests": list(self.related_input_digests),
            "statement": self.statement,
        }


@dataclass(frozen=True, slots=True)
class AdaptiveBlocker:
    """An honest impediment reported by the worker."""

    code: str
    description: str
    related_input_digests: tuple[str, ...] = ()

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"code", "description", "related_input_digests"}
    )

    def __post_init__(self) -> None:
        _token(self.code, "blocker code")
        _text(self.description, "blocker description", MAX_TEXT_BYTES)
        _digest_tuple(self.related_input_digests, "blocker related_input_digests")

    @classmethod
    def from_dict(cls, value: object) -> "AdaptiveBlocker":
        raw = _exact_fields(value, cls._FIELDS, "AdaptiveBlocker")
        related = raw["related_input_digests"]
        if type(related) is not list:
            _fail("blocker related inputs must be an array")
        return cls(raw["code"], raw["description"], tuple(related))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "code": self.code,
            "description": self.description,
            "related_input_digests": list(self.related_input_digests),
        }


@dataclass(frozen=True, slots=True)
class AdaptiveCitation:
    """A research citation; its presence is not an endorsement or proof."""

    citation_id: str
    title: str
    url: str
    locator: str
    retrieved_payload_digest: str | None = None

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {"citation_id", "locator", "retrieved_payload_digest", "title", "url"}
    )

    def __post_init__(self) -> None:
        _token(self.citation_id, "citation_id")
        _text(self.title, "citation title", MAX_TEXT_BYTES)
        _text(self.locator, "citation locator", MAX_TEXT_BYTES)
        _text(self.url, "citation url", MAX_URL_BYTES)
        try:
            parsed = urlsplit(self.url)
        except ValueError as exc:
            raise AdaptivePacketError("citation URL is invalid") from exc
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.netloc
            or parsed.username is not None
            or parsed.password is not None
            or any(character.isspace() for character in self.url)
        ):
            _fail("citation URL must be an unauthenticated HTTP(S) URL")
        _optional_digest(
            self.retrieved_payload_digest,
            "citation retrieved_payload_digest",
        )

    @classmethod
    def from_dict(cls, value: object) -> "AdaptiveCitation":
        return cls(**_exact_fields(value, cls._FIELDS, "AdaptiveCitation"))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "citation_id": self.citation_id,
            "locator": self.locator,
            "retrieved_payload_digest": self.retrieved_payload_digest,
            "title": self.title,
            "url": self.url,
        }


@dataclass(frozen=True, slots=True)
class AdaptiveSuccessorIntent:
    """Ordered, non-materializing request for one possible successor node."""

    local_id: str
    kind: AdaptiveSuccessorIntentKind
    objective: str
    expected_output: str
    rationale: str
    priority_hint: int
    budget_hint: AdaptiveIntentBudgetHint | None
    existing_dependency_node_digests: tuple[str, ...] = ()
    local_sibling_dependency_ids: tuple[str, ...] = ()

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "budget_hint",
            "existing_dependency_node_digests",
            "expected_output",
            "kind",
            "local_id",
            "local_sibling_dependency_ids",
            "objective",
            "priority_hint",
            "rationale",
        }
    )

    def __post_init__(self) -> None:
        _token(self.local_id, "successor local_id")
        if type(self.kind) is not AdaptiveSuccessorIntentKind:
            _fail("successor kind is unsupported")
        _text(self.objective, "successor objective", MAX_OBJECTIVE_BYTES)
        _text(
            self.expected_output,
            "successor expected_output",
            MAX_EXPECTED_OUTPUT_BYTES,
        )
        _text(self.rationale, "successor rationale", MAX_RATIONALE_BYTES)
        _bounded_int(self.priority_hint, "successor priority_hint", 0, 1_000)
        if self.budget_hint is not None:
            if type(self.budget_hint) is not AdaptiveIntentBudgetHint:
                _fail("successor budget_hint has wrong type")
            self.budget_hint.__post_init__()
        _digest_tuple(
            self.existing_dependency_node_digests,
            "successor existing_dependency_node_digests",
        )
        _token_tuple(
            self.local_sibling_dependency_ids,
            "successor local_sibling_dependency_ids",
        )
        if self.kind is AdaptiveSuccessorIntentKind.JOIN and (
            len(self.existing_dependency_node_digests)
            + len(self.local_sibling_dependency_ids)
            < 2
        ):
            _fail("join successor requires at least two dependencies")

    @classmethod
    def from_dict(cls, value: object) -> "AdaptiveSuccessorIntent":
        raw = _exact_fields(value, cls._FIELDS, "AdaptiveSuccessorIntent")
        existing = raw["existing_dependency_node_digests"]
        siblings = raw["local_sibling_dependency_ids"]
        if type(existing) is not list or type(siblings) is not list:
            _fail("successor dependency references must be arrays")
        try:
            kind = AdaptiveSuccessorIntentKind(raw["kind"])
        except (TypeError, ValueError) as exc:
            raise AdaptivePacketError("successor kind is unsupported") from exc
        budget = raw["budget_hint"]
        return cls(
            local_id=raw["local_id"],
            kind=kind,
            objective=raw["objective"],
            expected_output=raw["expected_output"],
            rationale=raw["rationale"],
            priority_hint=raw["priority_hint"],
            budget_hint=(
                None if budget is None else AdaptiveIntentBudgetHint.from_dict(budget)
            ),
            existing_dependency_node_digests=tuple(existing),
            local_sibling_dependency_ids=tuple(siblings),
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "budget_hint": (
                None if self.budget_hint is None else self.budget_hint.to_dict()
            ),
            "existing_dependency_node_digests": list(
                self.existing_dependency_node_digests
            ),
            "expected_output": self.expected_output,
            "kind": self.kind.value,
            "local_id": self.local_id,
            "local_sibling_dependency_ids": list(
                self.local_sibling_dependency_ids
            ),
            "objective": self.objective,
            "priority_hint": self.priority_hint,
            "rationale": self.rationale,
        }


@dataclass(frozen=True, slots=True)
class AdaptiveResearchPacket:
    """The sole checked structured output of an adaptive research action."""

    exploration_digest: str
    node_digest: str
    child_campaign_digest: str
    node_envelope_digest: str
    target_input_digest: str
    context_input_digests: tuple[str, ...]
    status: AdaptivePacketStatus
    summary: str
    progress_claims: tuple[AdaptiveProgressClaim, ...]
    blockers: tuple[AdaptiveBlocker, ...]
    citations: tuple[AdaptiveCitation, ...]
    workspace_checkpoint_output_digest: str | None
    successor_intents: tuple[AdaptiveSuccessorIntent, ...]
    schema_version: int = ADAPTIVE_PACKET_SCHEMA_VERSION
    profile: str = ADAPTIVE_RESEARCH_PACKET_PROFILE
    authority_effect: str = NO_AUTHORITY
    authority: bool = False
    closure_created: bool = False
    authoritative_status_created: bool = False

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authoritative_status_created",
            "authority",
            "authority_effect",
            "blockers",
            "child_campaign_digest",
            "citations",
            "closure_created",
            "context_input_digests",
            "exploration_digest",
            "node_digest",
            "node_envelope_digest",
            "profile",
            "progress_claims",
            "schema_version",
            "status",
            "successor_intents",
            "summary",
            "target_input_digest",
            "workspace_checkpoint_output_digest",
        }
    )

    def __post_init__(self) -> None:
        for value, label in (
            (self.exploration_digest, "packet exploration_digest"),
            (self.node_digest, "packet node_digest"),
            (self.child_campaign_digest, "packet child_campaign_digest"),
            (self.node_envelope_digest, "packet node_envelope_digest"),
            (self.target_input_digest, "packet target_input_digest"),
        ):
            _digest(value, label)
        _digest_tuple(self.context_input_digests, "packet context_input_digests")
        if self.target_input_digest in self.context_input_digests:
            _fail("packet target cannot also be a context input")
        if type(self.status) is not AdaptivePacketStatus:
            _fail("packet status is unsupported")
        _text(self.summary, "packet summary", MAX_SUMMARY_BYTES)
        self._require_record_tuple(
            self.progress_claims,
            AdaptiveProgressClaim,
            MAX_PROGRESS_CLAIMS,
            "progress claims",
        )
        self._require_record_tuple(
            self.blockers,
            AdaptiveBlocker,
            MAX_BLOCKERS,
            "blockers",
        )
        self._require_record_tuple(
            self.citations,
            AdaptiveCitation,
            MAX_CITATIONS,
            "citations",
        )
        self._require_record_tuple(
            self.successor_intents,
            AdaptiveSuccessorIntent,
            MAX_SUCCESSOR_INTENTS,
            "successor intents",
        )
        _optional_digest(
            self.workspace_checkpoint_output_digest,
            "packet workspace_checkpoint_output_digest",
        )

        claim_ids = tuple(item.claim_id for item in self.progress_claims)
        blocker_codes = tuple(item.code for item in self.blockers)
        citation_ids = tuple(item.citation_id for item in self.citations)
        intent_ids = tuple(item.local_id for item in self.successor_intents)
        for values, label in (
            (claim_ids, "progress claim IDs"),
            (blocker_codes, "blocker codes"),
            (citation_ids, "citation IDs"),
            (intent_ids, "successor local IDs"),
        ):
            if len(values) != len(set(values)):
                _fail(f"packet {label} must be duplicate-free")

        exact_inputs = {self.target_input_digest, *self.context_input_digests}
        known_citations = set(citation_ids)
        for claim in self.progress_claims:
            if not set(claim.related_input_digests).issubset(exact_inputs):
                _fail("progress claim names an unbound input")
            if not set(claim.citation_ids).issubset(known_citations):
                _fail("progress claim names an unknown citation")
        for blocker in self.blockers:
            if not set(blocker.related_input_digests).issubset(exact_inputs):
                _fail("blocker names an unbound input")

        prior_intents: dict[str, AdaptiveSuccessorIntentKind] = {}
        for intent in self.successor_intents:
            sibling_ids = set(intent.local_sibling_dependency_ids)
            if not sibling_ids.issubset(prior_intents):
                _fail("successor sibling dependencies must reference prior intents")
            if intent.kind is AdaptiveSuccessorIntentKind.REPAIR and sibling_ids:
                if not any(
                    prior_intents[identifier] is AdaptiveSuccessorIntentKind.CRITIC
                    for identifier in sibling_ids
                ):
                    _fail("local repair dependency must include a prior critic")
            prior_intents[intent.local_id] = intent.kind

        if self.status in {
            AdaptivePacketStatus.BLOCKED,
            AdaptivePacketStatus.EXHAUSTED,
            AdaptivePacketStatus.INCONCLUSIVE,
        } and not self.blockers:
            _fail("blocked/exhausted/inconclusive packet requires blockers")
        if self.status in {
            AdaptivePacketStatus.CANDIDATE,
            AdaptivePacketStatus.COUNTEREXAMPLE,
        } and not self.progress_claims:
            _fail("candidate/counterexample packet requires progress claims")
        if self.status is AdaptivePacketStatus.PROGRESS and not (
            self.progress_claims or self.successor_intents
        ):
            _fail("progress packet requires claims or successor intents")
        if (
            type(self.schema_version) is not int
            or self.schema_version != ADAPTIVE_PACKET_SCHEMA_VERSION
            or self.profile != ADAPTIVE_RESEARCH_PACKET_PROFILE
            or self.authority_effect != NO_AUTHORITY
            or type(self.authority) is not bool
            or self.authority
            or type(self.closure_created) is not bool
            or self.closure_created
            or type(self.authoritative_status_created) is not bool
            or self.authoritative_status_created
        ):
            _fail("adaptive packet profile/authority constants changed")

    @staticmethod
    def _require_record_tuple(
        values: object,
        expected_type: type,
        maximum: int,
        label: str,
    ) -> None:
        if type(values) is not tuple or len(values) > maximum:
            _fail(f"packet {label} must be a bounded tuple")
        for value in values:
            if type(value) is not expected_type:
                _fail(f"packet {label} contain a wrong record type")
            value.__post_init__()

    @classmethod
    def from_dict(cls, value: object) -> "AdaptiveResearchPacket":
        raw = _exact_fields(value, cls._FIELDS, "AdaptiveResearchPacket")
        arrays = (
            "blockers",
            "citations",
            "context_input_digests",
            "progress_claims",
            "successor_intents",
        )
        if any(type(raw[name]) is not list for name in arrays):
            _fail("adaptive packet repeated fields must be arrays")
        try:
            status = AdaptivePacketStatus(raw["status"])
        except (TypeError, ValueError) as exc:
            raise AdaptivePacketError("packet status is unsupported") from exc
        return cls(
            exploration_digest=raw["exploration_digest"],
            node_digest=raw["node_digest"],
            child_campaign_digest=raw["child_campaign_digest"],
            node_envelope_digest=raw["node_envelope_digest"],
            target_input_digest=raw["target_input_digest"],
            context_input_digests=tuple(raw["context_input_digests"]),
            status=status,
            summary=raw["summary"],
            progress_claims=tuple(
                AdaptiveProgressClaim.from_dict(item) for item in raw["progress_claims"]
            ),
            blockers=tuple(AdaptiveBlocker.from_dict(item) for item in raw["blockers"]),
            citations=tuple(AdaptiveCitation.from_dict(item) for item in raw["citations"]),
            workspace_checkpoint_output_digest=raw[
                "workspace_checkpoint_output_digest"
            ],
            successor_intents=tuple(
                AdaptiveSuccessorIntent.from_dict(item)
                for item in raw["successor_intents"]
            ),
            schema_version=raw["schema_version"],
            profile=raw["profile"],
            authority_effect=raw["authority_effect"],
            authority=raw["authority"],
            closure_created=raw["closure_created"],
            authoritative_status_created=raw["authoritative_status_created"],
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "AdaptiveResearchPacket":
        return cls.from_dict(_strict_canonical_object(payload))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authoritative_status_created": self.authoritative_status_created,
            "authority": self.authority,
            "authority_effect": self.authority_effect,
            "blockers": [item.to_dict() for item in self.blockers],
            "child_campaign_digest": self.child_campaign_digest,
            "citations": [item.to_dict() for item in self.citations],
            "closure_created": self.closure_created,
            "context_input_digests": list(self.context_input_digests),
            "exploration_digest": self.exploration_digest,
            "node_digest": self.node_digest,
            "node_envelope_digest": self.node_envelope_digest,
            "profile": self.profile,
            "progress_claims": [item.to_dict() for item in self.progress_claims],
            "schema_version": self.schema_version,
            "status": self.status.value,
            "successor_intents": [item.to_dict() for item in self.successor_intents],
            "summary": self.summary,
            "target_input_digest": self.target_input_digest,
            "workspace_checkpoint_output_digest": (
                self.workspace_checkpoint_output_digest
            ),
        }

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > MAX_PACKET_BYTES:
            _fail("adaptive packet exceeds its byte cap")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    def require_bindings(
        self,
        *,
        execution_binding: AdaptiveExecutionBinding,
        envelope: ResearchNodeEnvelope,
        delivered_dependency_node_digests: tuple[str, ...] = (),
    ) -> None:
        """Check coordinator-owned bindings without materializing any intent."""

        self.__post_init__()
        if type(execution_binding) is not AdaptiveExecutionBinding:
            _fail("adaptive packet execution binding has wrong type")
        execution_binding.__post_init__()
        if type(envelope) is not ResearchNodeEnvelope:
            _fail("adaptive packet envelope has wrong type")
        envelope.__post_init__()
        expected = (
            execution_binding.exploration_digest,
            execution_binding.node_digest,
            execution_binding.child_campaign_digest,
            envelope.payload_digest,
            envelope.target_digest,
            envelope.context_digests,
        )
        observed = (
            self.exploration_digest,
            self.node_digest,
            self.child_campaign_digest,
            self.node_envelope_digest,
            self.target_input_digest,
            self.context_input_digests,
        )
        if observed != expected:
            _fail("adaptive packet exact causal binding differs")
        allowed = set(
            execution_binding.allowed_dependency_node_digests
        )
        for digest in delivered_dependency_node_digests:
            allowed.add(_digest(digest, "delivered source node"))
        for intent in self.successor_intents:
            if not set(intent.existing_dependency_node_digests).issubset(allowed):
                _fail("successor intent names a non-existing dependency node")


def _outcome(
    verdict: ResearchCheckVerdict,
    checked: tuple[str, ...],
    reason: str,
) -> RawResearchCheckOutcome:
    return RawResearchCheckOutcome(verdict, tuple(sorted(set(checked))), (reason,))


def adaptive_research_packet_checker_identity(
    *,
    implementation_identity_digest: str,
    expected_worker_identity_digest: str,
) -> str:
    """Return the one static checker identity for an implementation/worker."""

    implementation = _digest(
        implementation_identity_digest,
        "checker implementation_identity_digest",
    )
    worker = _digest(
        expected_worker_identity_digest,
        "checker expected_worker_identity_digest",
    )
    return sha256_digest(
        canonical_json_bytes(
            {
                "expected_worker_identity_digest": worker,
                "implementation_identity_digest": implementation,
                "profile": ADAPTIVE_RESEARCH_PACKET_CHECKER_PROFILE,
            }
        )
    )


def _execution_binding_from_contexts(
    envelope: ResearchNodeEnvelope,
    resolved_inputs: Mapping[str, bytes],
) -> AdaptiveExecutionBinding:
    candidates: list[bytes] = []
    for digest in envelope.context_digests:
        payload = resolved_inputs[digest]
        if not 0 < len(payload) <= MAX_EXECUTION_BINDING_BYTES:
            continue
        try:
            decoded = json.loads(payload.decode("utf-8", errors="strict"))
        except (UnicodeError, ValueError, json.JSONDecodeError, RecursionError):
            continue
        if (
            type(decoded) is dict
            and decoded.get("profile") == ADAPTIVE_EXECUTION_BINDING_PROFILE
        ):
            candidates.append(payload)
    if len(candidates) != 1:
        _fail("adaptive action requires exactly one execution binding context")
    return AdaptiveExecutionBinding.from_bytes(candidates[0])


class AdaptiveResearchPacketChecker:
    """Validate a single adaptive packet and optional checkpoint manifest."""

    interface_version = "research.checker/1"
    capability = ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY

    def __init__(
        self,
        *,
        expected_worker_identity_digest: str,
        implementation_identity_digest: str,
        discovery_store=None,
    ) -> None:
        self.discovery_store = discovery_store
        self.expected_worker_identity_digest = _digest(
            expected_worker_identity_digest,
            "checker expected_worker_identity_digest",
        )
        self.checker_identity_digest = adaptive_research_packet_checker_identity(
            implementation_identity_digest=implementation_identity_digest,
            expected_worker_identity_digest=self.expected_worker_identity_digest,
        )

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            if type(envelope) is not ResearchNodeEnvelope:
                _fail("adaptive checker envelope has wrong type")
            envelope.__post_init__()
            if type(submission) is not ResearchSubmission:
                _fail("adaptive checker submission has wrong type")
            submission.require_for(envelope)
        except Exception:
            return _outcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                "adaptive-packet-submission-invalid",
            )

        if submission.worker_identity_digest != self.expected_worker_identity_digest:
            return _outcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                "adaptive-packet-worker-binding-invalid",
            )

        try:
            required_inputs = {envelope.target_digest, *envelope.context_digests}
            if (
                not isinstance(resolved_inputs, Mapping)
                or set(resolved_inputs) != required_inputs
                or any(type(key) is not str for key in resolved_inputs)
            ):
                _fail("adaptive checker input inventory differs")
            for digest, payload in resolved_inputs.items():
                if type(payload) is not bytes or sha256_digest(payload) != digest:
                    _fail("adaptive checker input bytes differ")
        except Exception:
            return _outcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                "adaptive-packet-input-binding-invalid",
            )

        try:
            execution_binding = _execution_binding_from_contexts(
                envelope,
                resolved_inputs,
            )
        except Exception:
            return _outcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                "adaptive-packet-execution-binding-invalid",
            )

        packet_outputs = tuple(
            output
            for output in submission.outputs
            if output.media_type == ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE
        )
        checkpoint_manifest_outputs = tuple(
            output
            for output in submission.outputs
            if output.media_type == ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE
        )
        checkpoint_blob_outputs = tuple(
            output
            for output in submission.outputs
            if output.media_type
            == ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE
        )
        if (
            len(packet_outputs) != 1
            or len(checkpoint_manifest_outputs) > 1
        ):
            return _outcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                "adaptive-packet-output-shape-invalid",
            )
        packet_output = packet_outputs[0]
        try:
            packet = AdaptiveResearchPacket.from_bytes(packet_output.payload)
        except Exception:
            return _outcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                "adaptive-packet-schema-invalid",
            )
        try:
            delivered = ()
            requested = {digest for intent in packet.successor_intents
                         for digest in intent.existing_dependency_node_digests}
            if self.discovery_store is not None and requested - set(execution_binding.allowed_dependency_node_digests):
                from .discovery_updates import delivered_dependency_nodes
                delivered = delivered_dependency_nodes(self.discovery_store, submission,
                    execution_binding, self.checker_identity_digest)
            packet.require_bindings(
                execution_binding=execution_binding,
                envelope=envelope,
                delivered_dependency_node_digests=delivered,
            )
        except Exception:
            return _outcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                "adaptive-packet-causal-binding-invalid",
            )

        checkpoint_output: ResearchOutputBlob | None = (
            None
            if not checkpoint_manifest_outputs
            else checkpoint_manifest_outputs[0]
        )
        if packet.workspace_checkpoint_output_digest is None:
            if checkpoint_output is not None or checkpoint_blob_outputs:
                return _outcome(
                    ResearchCheckVerdict.INVALID_CANDIDATE,
                    (),
                    "adaptive-packet-unbound-checkpoint-output",
                )
        elif (
            checkpoint_output is None
            or checkpoint_output.payload_digest
            != packet.workspace_checkpoint_output_digest
            or checkpoint_output.size_bytes > MAX_CHECKPOINT_OUTPUT_BYTES
        ):
            return _outcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                "adaptive-packet-checkpoint-output-missing",
            )
        else:
            try:
                checkpoint = AdaptiveWorkspaceCheckpointManifest.from_bytes(
                    checkpoint_output.payload
                )
                if checkpoint.source_node_digest != execution_binding.node_digest:
                    _fail("workspace checkpoint belongs to another adaptive node")
            except Exception:
                return _outcome(
                    ResearchCheckVerdict.INVALID_CANDIDATE,
                    (),
                    "adaptive-packet-checkpoint-invalid",
                )

            expected_blob_sizes: dict[str, int] = {}
            conflicting_size = False
            for item in checkpoint.files:
                previous = expected_blob_sizes.setdefault(
                    item.payload_digest,
                    item.size_bytes,
                )
                if previous != item.size_bytes:
                    conflicting_size = True
            expected_blob_digests = set(expected_blob_sizes)
            observed_blob_digests = tuple(
                output.payload_digest for output in checkpoint_blob_outputs
            )
            if (
                conflicting_size
                or len(observed_blob_digests) != len(expected_blob_digests)
                or set(observed_blob_digests) != expected_blob_digests
                or any(
                    output.size_bytes
                    != expected_blob_sizes.get(output.payload_digest)
                    for output in checkpoint_blob_outputs
                )
            ):
                return _outcome(
                    ResearchCheckVerdict.INVALID_CANDIDATE,
                    (),
                    "adaptive-packet-checkpoint-blob-inventory-invalid",
                )

        checked = [packet_output.payload_digest]
        if checkpoint_output is not None:
            checked.append(checkpoint_output.payload_digest)
            checked.extend(
                output.payload_digest for output in checkpoint_blob_outputs
            )
        if packet.status in {
            AdaptivePacketStatus.BLOCKED,
            AdaptivePacketStatus.EXHAUSTED,
            AdaptivePacketStatus.INCONCLUSIVE,
        }:
            return _outcome(
                ResearchCheckVerdict.INCONCLUSIVE,
                tuple(checked),
                f"adaptive-packet-{packet.status.value}",
            )
        return _outcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            tuple(checked),
            "adaptive-research-packet-valid",
        )


__all__ = [
    "ADAPTIVE_EXECUTION_BINDING_PROFILE",
    "ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY",
    "ADAPTIVE_RESEARCH_PACKET_CHECKER_PROFILE",
    "ADAPTIVE_RESEARCH_PACKET_MEDIA_TYPE",
    "ADAPTIVE_RESEARCH_PACKET_PROFILE",
    "ADAPTIVE_WORKSPACE_CHECKPOINT_BLOB_OUTPUT_MEDIA_TYPE",
    "ADAPTIVE_WORKSPACE_CHECKPOINT_OUTPUT_MEDIA_TYPE",
    "AdaptiveBlocker",
    "AdaptiveCitation",
    "AdaptiveExecutionBinding",
    "AdaptiveIntentBudgetHint",
    "AdaptivePacketError",
    "AdaptivePacketStatus",
    "AdaptiveProgressClaim",
    "AdaptiveResearchPacket",
    "AdaptiveResearchPacketChecker",
    "AdaptiveSuccessorIntent",
    "AdaptiveSuccessorIntentKind",
    "adaptive_research_packet_checker_identity",
]
