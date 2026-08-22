"""Strict wire records for the heterogeneous spider research campaign.

These records are coordination and observation payloads only.  They bind the
adaptive campaign cursor and Lean feedback loop to exact bytes, but never
create mathematical authority, closure, or a core claim status.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import PurePosixPath
import re
from typing import Any, ClassVar, Final

from proofgraph_sat.errors import SATError
from proofgraph_sat.wire import (
    SCHEMA_VERSION,
    CanonicalJSONLimits,
    decode_canonical_object,
    encode_canonical_object,
    require_digest,
    require_exact_int,
    require_exact_keys,
    require_schema_version,
    sha256_digest,
)


class EndToEndResearchWireError(ValueError):
    """An end-to-end research cursor or Lean record is malformed."""


SPIDER_CAMPAIGN_STATE_TYPE: Final[str] = (
    "proofgraph.spiders.research/SpiderCampaignState@1"
)
SPIDER_CAMPAIGN_STATE_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.spider-campaign-state+json"
)
LEAN_GOAL_TYPE: Final[str] = "proofgraph.spiders.research/LeanGoal@1"
LEAN_GOAL_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.spider-lean-goal+json"
)
LEAN_CHECK_OBSERVATION_TYPE: Final[str] = (
    "proofgraph.spiders.research/LeanCheckObservation@1"
)
LEAN_CHECK_OBSERVATION_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.spider-lean-check-observation+json"
)
LEAN_COMMAND_PROFILE: Final[str] = (
    "proofgraph.spiders.research/LeanCommand@1"
)

CAMPAIGN_STATE_MAX_BYTES: Final[int] = 256 * 1024
CAMPAIGN_STATE_MAX_DIGESTS: Final[int] = 256
CAMPAIGN_STATE_MAX_ORDINAL: Final[int] = 100_000
CAMPAIGN_STATE_MAX_ROUND: Final[int] = 64
LEAN_GOAL_MAX_BYTES: Final[int] = 128 * 1024
LEAN_CHECK_OBSERVATION_MAX_BYTES: Final[int] = 512 * 1024
LEAN_MAX_PATH_BYTES: Final[int] = 512
LEAN_MAX_NAME_BYTES: Final[int] = 512
LEAN_MAX_TYPE_BYTES: Final[int] = 32 * 1024
LEAN_MAX_COMMAND_ARGUMENTS: Final[int] = 64
LEAN_MAX_COMMAND_ARGUMENT_BYTES: Final[int] = 4 * 1024
LEAN_MAX_COMMAND_BYTES: Final[int] = 32 * 1024
LEAN_MAX_AXIOMS: Final[int] = 64
LEAN_MAX_SURFACES: Final[int] = 16
LEAN_MAX_STREAM_BYTES: Final[int] = 4 * 1024 * 1024
LEAN_MAX_DIAGNOSTIC_BYTES: Final[int] = 1 * 1024 * 1024
LEAN_MAX_WALL_TIME_MS: Final[int] = 7 * 24 * 60 * 60 * 1000

CAMPAIGN_PHASE_BOUNDED_SEARCH: Final[str] = "bounded-instance-search"
CAMPAIGN_PHASE_SYNTHESIS: Final[str] = "synthesize-patterns"
CAMPAIGN_PHASE_ARCHITECTURE: Final[str] = "map-proof-architecture"
CAMPAIGN_PHASE_RECONSTRUCTION: Final[str] = "reconstruct-four-twos"
CAMPAIGN_PHASE_FALSIFICATION: Final[str] = "falsify-four-twos"
CAMPAIGN_PHASE_EXPLORATION: Final[str] = "explore-four-twos"
CAMPAIGN_PHASE_FORMALIZATION: Final[str] = "formalize-four-twos"
CAMPAIGN_PHASE_LEAN_CHECK: Final[str] = "lean-check-four-twos"
CAMPAIGN_PHASE_REPAIR: Final[str] = "repair-four-twos"
CAMPAIGN_PHASE_AUDIT: Final[str] = "audit-four-twos"
CAMPAIGN_PHASE_COMPLETE: Final[str] = "complete"
CAMPAIGN_PHASE_STOPPED: Final[str] = "stopped"

CAMPAIGN_PHASES: Final[frozenset[str]] = frozenset(
    {
        CAMPAIGN_PHASE_ARCHITECTURE,
        CAMPAIGN_PHASE_AUDIT,
        CAMPAIGN_PHASE_BOUNDED_SEARCH,
        CAMPAIGN_PHASE_COMPLETE,
        CAMPAIGN_PHASE_EXPLORATION,
        CAMPAIGN_PHASE_FALSIFICATION,
        CAMPAIGN_PHASE_FORMALIZATION,
        CAMPAIGN_PHASE_LEAN_CHECK,
        CAMPAIGN_PHASE_RECONSTRUCTION,
        CAMPAIGN_PHASE_REPAIR,
        CAMPAIGN_PHASE_STOPPED,
        CAMPAIGN_PHASE_SYNTHESIS,
    }
)
CAMPAIGN_OUTCOMES: Final[frozenset[str]] = frozenset(
    {"advanced", "failed", "inconclusive", "pending", "stopped", "succeeded"}
)
CAMPAIGN_EXPLORATION_ROLES: Final[frozenset[str]] = frozenset(
    {"constructor", "falsifier", "skeptic"}
)
LEAN_CHECK_RESULTS: Final[frozenset[str]] = frozenset(
    {"compile_error", "partial", "pass", "timeout"}
)
LEAN_EXIT_STATUSES: Final[frozenset[str]] = frozenset(
    {"failed", "succeeded", "timed_out"}
)
DEFAULT_FORBIDDEN_LEAN_TOKENS: Final[tuple[str, ...]] = (
    "admit",
    "axiom",
    "native_decide",
    "sorry",
    "unsafe",
)

_TOKEN = re.compile(r"\A[a-z][a-z0-9_.:/@+-]{0,127}\Z")
_LEAN_NAME = re.compile(
    r"\A[A-Za-z_][A-Za-z0-9_']*(?:\.[A-Za-z_][A-Za-z0-9_']*)*\Z"
)
_LEAN_MODULE = re.compile(
    r"\A[A-Z][A-Za-z0-9_]*(?:\.[A-Z][A-Za-z0-9_]*)*\Z"
)

_CAMPAIGN_JSON_LIMITS: Final[CanonicalJSONLimits] = CanonicalJSONLimits(
    max_payload_bytes=CAMPAIGN_STATE_MAX_BYTES,
    max_depth=3,
    max_integer_digits=7,
)
_LEAN_GOAL_JSON_LIMITS: Final[CanonicalJSONLimits] = CanonicalJSONLimits(
    max_payload_bytes=LEAN_GOAL_MAX_BYTES,
    max_depth=3,
    max_integer_digits=9,
)
_LEAN_OBSERVATION_JSON_LIMITS: Final[CanonicalJSONLimits] = CanonicalJSONLimits(
    max_payload_bytes=LEAN_CHECK_OBSERVATION_MAX_BYTES,
    max_depth=4,
    max_integer_digits=10,
)


def _fail(message: str) -> None:
    raise EndToEndResearchWireError(message)


def _schema(value: object, *, label: str) -> int:
    try:
        return require_schema_version(value, label=label)
    except SATError as exc:
        raise EndToEndResearchWireError(str(exc)) from exc


def _exact_keys(
    value: object,
    expected: frozenset[str],
    *,
    label: str,
) -> dict[str, Any]:
    try:
        require_exact_keys(value, expected, label=label)  # type: ignore[arg-type]
    except SATError as exc:
        raise EndToEndResearchWireError(str(exc)) from exc
    assert type(value) is dict
    return value


def _digest(value: object, *, label: str) -> str:
    try:
        return require_digest(value, label=label)
    except SATError as exc:
        raise EndToEndResearchWireError(str(exc)) from exc


def _optional_digest(value: object, *, label: str) -> str | None:
    if value is None:
        return None
    return _digest(value, label=label)


def _integer(
    value: object,
    *,
    label: str,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    try:
        return require_exact_int(
            value,
            label=label,
            minimum=minimum,
            maximum=maximum,
        )
    except SATError as exc:
        raise EndToEndResearchWireError(str(exc)) from exc


def _exact_bool(value: object, expected: bool, *, label: str) -> bool:
    if type(value) is not bool or value is not expected:
        _fail(f"{label} must be exact boolean {str(expected).lower()}")
    return value


def _exact_string(value: object, expected: str, *, label: str) -> str:
    if type(value) is not str or value != expected:
        _fail(f"{label} must equal {expected!r}")
    return value


def _token(value: object, *, label: str) -> str:
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        _fail(f"{label} must be a bounded lowercase token")
    return value


def _bounded_text(
    value: object,
    *,
    label: str,
    maximum_bytes: int,
    allow_empty: bool = False,
) -> str:
    if type(value) is not str or "\x00" in value:
        _fail(f"{label} must be exact NUL-free text")
    if (not allow_empty and not value) or value.strip() != value:
        suffix = " text" if allow_empty else " nonempty text"
        _fail(f"{label} must be trimmed{suffix}")
    try:
        size = len(value.encode("utf-8", errors="strict"))
    except UnicodeEncodeError as exc:
        raise EndToEndResearchWireError(f"{label} must be Unicode text") from exc
    if size > maximum_bytes:
        _fail(f"{label} exceeds its byte cap")
    return value


def _digest_tuple(
    value: object,
    *,
    label: str,
    nonempty: bool = False,
) -> tuple[str, ...]:
    if type(value) is not tuple:
        _fail(f"{label} must be an exact tuple")
    if len(value) > CAMPAIGN_STATE_MAX_DIGESTS:
        _fail(f"{label} exceeds its count cap")
    result = tuple(
        _digest(item, label=f"{label}[{index}]")
        for index, item in enumerate(value)
    )
    if nonempty and not result:
        _fail(f"{label} cannot be empty")
    if len(result) != len(set(result)):
        _fail(f"{label} must be duplicate-free")
    return result


def _wire_digest_tuple(
    value: object,
    *,
    label: str,
    nonempty: bool = False,
) -> tuple[str, ...]:
    if type(value) is not list:
        _fail(f"{label} must be an array")
    return _digest_tuple(tuple(value), label=label, nonempty=nonempty)


def _lean_name(value: object, *, label: str, module: bool = False) -> str:
    result = _bounded_text(
        value,
        label=label,
        maximum_bytes=LEAN_MAX_NAME_BYTES,
    )
    pattern = _LEAN_MODULE if module else _LEAN_NAME
    if pattern.fullmatch(result) is None:
        _fail(f"{label} is not a canonical Lean {'module' if module else 'name'}")
    return result


def _safe_lean_path(value: object, *, label: str) -> str:
    result = _bounded_text(
        value,
        label=label,
        maximum_bytes=LEAN_MAX_PATH_BYTES,
    )
    if "\\" in result:
        _fail(f"{label} must use POSIX separators")
    candidate = PurePosixPath(result)
    if (
        candidate.is_absolute()
        or candidate.as_posix() != result
        or any(part in {"", ".", ".."} for part in candidate.parts)
        or candidate.suffix != ".lean"
    ):
        _fail(f"{label} must be a canonical relative .lean path")
    return result


def _command(value: object, *, label: str) -> tuple[str, ...]:
    if type(value) is not tuple or not value:
        _fail(f"{label} must be a nonempty exact tuple")
    if len(value) > LEAN_MAX_COMMAND_ARGUMENTS:
        _fail(f"{label} exceeds its argument-count cap")
    result = tuple(
        _bounded_text(
            item,
            label=f"{label}[{index}]",
            maximum_bytes=LEAN_MAX_COMMAND_ARGUMENT_BYTES,
        )
        for index, item in enumerate(value)
    )
    if sum(len(item.encode("utf-8")) for item in result) > LEAN_MAX_COMMAND_BYTES:
        _fail(f"{label} exceeds its aggregate byte cap")
    return result


def lean_command_digest(command: tuple[str, ...]) -> str:
    """Return the canonical identity of one exact Lean command argv."""

    checked = _command(command, label="Lean command")
    try:
        payload = encode_canonical_object(
            {
                "argv": list(checked),
                "profile": LEAN_COMMAND_PROFILE,
                "schema_version": SCHEMA_VERSION,
            },
            label="Lean command identity",
            limits=_LEAN_GOAL_JSON_LIMITS,
        )
        return sha256_digest(payload)
    except SATError as exc:
        raise EndToEndResearchWireError(str(exc)) from exc


@dataclass(frozen=True, slots=True, kw_only=True)
class SpiderCampaignState:
    """One parent-linked, phase-discriminated semantic campaign cursor."""

    _COMMON_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authoritative_status_created",
            "authority_effect",
            "blocker",
            "campaign_descriptor_digest",
            "closure_created",
            "ordinal",
            "outcome",
            "parent_state_digest",
            "phase",
            "round",
            "schema_version",
            "transition_action_digest",
            "type",
            "universal_claim_created",
        }
    )
    _PHASE_FIELDS: ClassVar[dict[str, frozenset[str]]] = {
        CAMPAIGN_PHASE_BOUNDED_SEARCH: frozenset(
            {
                "completed_target_payload_digests",
                "observation_payload_digests",
                "ordered_target_payload_digests",
                "plan_payload_digest",
            }
        ),
        CAMPAIGN_PHASE_SYNTHESIS: frozenset({"source_payload_digests"}),
        CAMPAIGN_PHASE_ARCHITECTURE: frozenset(
            {"corpus_payload_digest", "synthesis_payload_digest"}
        ),
        CAMPAIGN_PHASE_RECONSTRUCTION: frozenset(
            {"architecture_payload_digest", "selected_task_claim_digest"}
        ),
        CAMPAIGN_PHASE_FALSIFICATION: frozenset(
            {
                "architecture_payload_digest",
                "reconstruction_payload_digest",
                "selected_task_claim_digest",
            }
        ),
        CAMPAIGN_PHASE_EXPLORATION: frozenset(
            {
                "architecture_payload_digest",
                "falsification_payload_digest",
                "reconstruction_payload_digest",
                "role",
                "role_payload_digests",
                "selected_task_claim_digest",
            }
        ),
        CAMPAIGN_PHASE_FORMALIZATION: frozenset(
            {
                "lean_goal_payload_digest",
                "lean_source_payload_digest",
                "role_payload_digests",
                "selected_task_claim_digest",
            }
        ),
        CAMPAIGN_PHASE_LEAN_CHECK: frozenset(
            {
                "lean_check_payload_digest",
                "lean_goal_payload_digest",
                "lean_source_payload_digest",
                "role_payload_digests",
                "selected_task_claim_digest",
            }
        ),
        CAMPAIGN_PHASE_REPAIR: frozenset(
            {
                "lean_check_payload_digest",
                "lean_goal_payload_digest",
                "lean_source_payload_digest",
                "role_payload_digests",
                "selected_task_claim_digest",
            }
        ),
        CAMPAIGN_PHASE_AUDIT: frozenset(
            {
                "lean_check_payload_digest",
                "lean_goal_payload_digest",
                "lean_source_payload_digest",
                "review_payload_digest",
                "role_payload_digests",
                "selected_task_claim_digest",
            }
        ),
        CAMPAIGN_PHASE_COMPLETE: frozenset(
            {
                "audit_payload_digest",
                "lean_goal_payload_digest",
                "lean_source_payload_digest",
                "selected_task_claim_digest",
            }
        ),
        CAMPAIGN_PHASE_STOPPED: frozenset({"subject_payload_digests"}),
    }
    _DIGEST_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "architecture_payload_digest",
            "audit_payload_digest",
            "corpus_payload_digest",
            "falsification_payload_digest",
            "lean_check_payload_digest",
            "lean_goal_payload_digest",
            "lean_source_payload_digest",
            "plan_payload_digest",
            "reconstruction_payload_digest",
            "review_payload_digest",
            "selected_task_claim_digest",
            "synthesis_payload_digest",
        }
    )
    _DIGEST_TUPLE_FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "completed_target_payload_digests",
            "observation_payload_digests",
            "ordered_target_payload_digests",
            "role_payload_digests",
            "source_payload_digests",
            "subject_payload_digests",
        }
    )

    campaign_descriptor_digest: str
    ordinal: int
    phase: str
    round: int
    outcome: str
    blocker: str | None
    parent_state_digest: str | None = None
    transition_action_digest: str | None = None

    plan_payload_digest: str | None = None
    ordered_target_payload_digests: tuple[str, ...] = ()
    completed_target_payload_digests: tuple[str, ...] = ()
    observation_payload_digests: tuple[str, ...] = ()
    source_payload_digests: tuple[str, ...] = ()
    corpus_payload_digest: str | None = None
    synthesis_payload_digest: str | None = None
    architecture_payload_digest: str | None = None
    selected_task_claim_digest: str | None = None
    reconstruction_payload_digest: str | None = None
    falsification_payload_digest: str | None = None
    role: str | None = None
    role_payload_digests: tuple[str, ...] = ()
    lean_goal_payload_digest: str | None = None
    lean_source_payload_digest: str | None = None
    lean_check_payload_digest: str | None = None
    review_payload_digest: str | None = None
    audit_payload_digest: str | None = None
    subject_payload_digests: tuple[str, ...] = ()

    schema_version: int = SCHEMA_VERSION
    type: str = SPIDER_CAMPAIGN_STATE_TYPE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        _schema(self.schema_version, label="SpiderCampaignState.schema_version")
        _exact_string(
            self.type,
            SPIDER_CAMPAIGN_STATE_TYPE,
            label="SpiderCampaignState.type",
        )
        _exact_string(
            self.authority_effect,
            "none",
            label="SpiderCampaignState.authority_effect",
        )
        for field_name in (
            "authoritative_status_created",
            "closure_created",
            "universal_claim_created",
        ):
            _exact_bool(
                getattr(self, field_name),
                False,
                label=f"SpiderCampaignState.{field_name}",
            )
        _digest(
            self.campaign_descriptor_digest,
            label="SpiderCampaignState.campaign_descriptor_digest",
        )
        _integer(
            self.ordinal,
            label="SpiderCampaignState.ordinal",
            minimum=0,
            maximum=CAMPAIGN_STATE_MAX_ORDINAL,
        )
        _integer(
            self.round,
            label="SpiderCampaignState.round",
            minimum=0,
            maximum=CAMPAIGN_STATE_MAX_ROUND,
        )
        if type(self.phase) is not str or self.phase not in CAMPAIGN_PHASES:
            _fail("SpiderCampaignState.phase is unsupported")
        if type(self.outcome) is not str or self.outcome not in CAMPAIGN_OUTCOMES:
            _fail("SpiderCampaignState.outcome is unsupported")
        if self.blocker is not None:
            _token(self.blocker, label="SpiderCampaignState.blocker")

        parent = _optional_digest(
            self.parent_state_digest,
            label="SpiderCampaignState.parent_state_digest",
        )
        action = _optional_digest(
            self.transition_action_digest,
            label="SpiderCampaignState.transition_action_digest",
        )
        if self.ordinal == 0:
            if parent is not None or action is not None:
                _fail("initial SpiderCampaignState cannot name a parent or action")
            if (
                self.phase != CAMPAIGN_PHASE_BOUNDED_SEARCH
                or self.round != 0
                or self.outcome != "pending"
                or self.blocker is not None
                or self.completed_target_payload_digests
                or self.observation_payload_digests
            ):
                _fail(
                    "initial SpiderCampaignState must be the pending, unblocked "
                    "round-zero bounded search with no completed work"
                )
        elif parent is None or action is None:
            _fail("noninitial SpiderCampaignState must name its parent and action")

        for field_name in self._DIGEST_FIELDS:
            value = getattr(self, field_name)
            if value is not None:
                _digest(value, label=f"SpiderCampaignState.{field_name}")
        for field_name in self._DIGEST_TUPLE_FIELDS:
            _digest_tuple(
                getattr(self, field_name),
                label=f"SpiderCampaignState.{field_name}",
            )

        used = self._PHASE_FIELDS[self.phase]
        for field_name in self._DIGEST_FIELDS:
            value = getattr(self, field_name)
            if field_name in used:
                if value is None:
                    _fail(
                        f"SpiderCampaignState.{field_name} is required for "
                        f"{self.phase}"
                    )
            elif value is not None:
                _fail(f"SpiderCampaignState.{field_name} is forbidden for {self.phase}")
        for field_name in self._DIGEST_TUPLE_FIELDS:
            value = getattr(self, field_name)
            if field_name not in used and value:
                _fail(f"SpiderCampaignState.{field_name} is forbidden for {self.phase}")

        if "role" in used:
            if self.role not in CAMPAIGN_EXPLORATION_ROLES:
                _fail("SpiderCampaignState.role is unsupported")
        elif self.role is not None:
            _fail(f"SpiderCampaignState.role is forbidden for {self.phase}")

        if self.phase == CAMPAIGN_PHASE_BOUNDED_SEARCH:
            ordered = _digest_tuple(
                self.ordered_target_payload_digests,
                label="SpiderCampaignState.ordered_target_payload_digests",
                nonempty=True,
            )
            completed = self.completed_target_payload_digests
            if completed != ordered[: len(completed)]:
                _fail("completed search targets must be an ordered target prefix")
            if len(self.observation_payload_digests) != len(completed):
                _fail(
                    "search observations must correspond one-for-one with "
                    "completed targets"
                )
        elif self.phase == CAMPAIGN_PHASE_SYNTHESIS:
            _digest_tuple(
                self.source_payload_digests,
                label="SpiderCampaignState.source_payload_digests",
                nonempty=True,
            )
        elif self.phase in {
            CAMPAIGN_PHASE_FORMALIZATION,
            CAMPAIGN_PHASE_LEAN_CHECK,
            CAMPAIGN_PHASE_REPAIR,
            CAMPAIGN_PHASE_AUDIT,
        }:
            _digest_tuple(
                self.role_payload_digests,
                label="SpiderCampaignState.role_payload_digests",
                nonempty=True,
            )
        elif self.phase == CAMPAIGN_PHASE_STOPPED:
            if not self.blocker:
                _fail("stopped SpiderCampaignState requires a blocker")

        if self.phase == CAMPAIGN_PHASE_COMPLETE:
            if self.outcome != "succeeded" or self.blocker is not None:
                _fail("complete SpiderCampaignState must be unblocked and succeeded")
        elif self.phase == CAMPAIGN_PHASE_STOPPED:
            if self.outcome != "stopped":
                _fail("stopped SpiderCampaignState must have stopped outcome")
        elif self.outcome in {"succeeded", "stopped"}:
            _fail("only terminal SpiderCampaignState phases may use terminal outcomes")
        if self.outcome in {"failed", "inconclusive"} and self.blocker is None:
            _fail("failed or inconclusive SpiderCampaignState requires a blocker")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SpiderCampaignState":
        if type(value) is not dict:
            _fail("SpiderCampaignState must be exactly an object")
        phase = value.get("phase")
        if type(phase) is not str or phase not in CAMPAIGN_PHASES:
            _fail("SpiderCampaignState.phase is unsupported")
        expected = cls._COMMON_FIELDS | cls._PHASE_FIELDS[phase]
        raw = _exact_keys(value, expected, label="SpiderCampaignState")
        kwargs: dict[str, Any] = {}
        for field_name in cls._PHASE_FIELDS[phase]:
            item = raw[field_name]
            if field_name in cls._DIGEST_TUPLE_FIELDS:
                kwargs[field_name] = _wire_digest_tuple(
                    item,
                    label=f"SpiderCampaignState.{field_name}",
                )
            else:
                kwargs[field_name] = item
        try:
            return cls(
                schema_version=raw["schema_version"],
                type=raw["type"],
                campaign_descriptor_digest=raw["campaign_descriptor_digest"],
                parent_state_digest=raw["parent_state_digest"],
                transition_action_digest=raw["transition_action_digest"],
                ordinal=raw["ordinal"],
                phase=raw["phase"],
                round=raw["round"],
                outcome=raw["outcome"],
                blocker=raw["blocker"],
                authority_effect=raw["authority_effect"],
                authoritative_status_created=raw[
                    "authoritative_status_created"
                ],
                closure_created=raw["closure_created"],
                universal_claim_created=raw["universal_claim_created"],
                **kwargs,
            )
        except KeyError as exc:
            raise EndToEndResearchWireError(
                "SpiderCampaignState is missing a required field"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "SpiderCampaignState":
        try:
            value = decode_canonical_object(
                payload,
                label="SpiderCampaignState",
                limits=_CAMPAIGN_JSON_LIMITS,
            )
        except SATError as exc:
            raise EndToEndResearchWireError(str(exc)) from exc
        return cls.from_dict(value)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        result: dict[str, Any] = {
            "authoritative_status_created": self.authoritative_status_created,
            "authority_effect": self.authority_effect,
            "blocker": self.blocker,
            "campaign_descriptor_digest": self.campaign_descriptor_digest,
            "closure_created": self.closure_created,
            "ordinal": self.ordinal,
            "outcome": self.outcome,
            "parent_state_digest": self.parent_state_digest,
            "phase": self.phase,
            "round": self.round,
            "schema_version": self.schema_version,
            "transition_action_digest": self.transition_action_digest,
            "type": self.type,
            "universal_claim_created": self.universal_claim_created,
        }
        for field_name in self._PHASE_FIELDS[self.phase]:
            value = getattr(self, field_name)
            result[field_name] = list(value) if type(value) is tuple else value
        return result

    def to_bytes(self) -> bytes:
        try:
            return encode_canonical_object(
                self.to_dict(),
                label="SpiderCampaignState",
                limits=_CAMPAIGN_JSON_LIMITS,
            )
        except SATError as exc:
            raise EndToEndResearchWireError(str(exc)) from exc

    @property
    def payload_digest(self) -> str:
        try:
            return sha256_digest(self.to_bytes())
        except SATError as exc:
            raise EndToEndResearchWireError(str(exc)) from exc


@dataclass(frozen=True, slots=True, kw_only=True)
class LeanGoal:
    """Exact theorem, source, project, toolchain, and command target for Lean."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "allowed_axioms",
            "audit_module_name",
            "audit_path",
            "authoritative_status_created",
            "authority_effect",
            "base_project_payload_digest",
            "closure_created",
            "command",
            "command_digest",
            "expected_rendered_type",
            "forbidden_tokens",
            "module_name",
            "schema_version",
            "source_path",
            "source_payload_digest",
            "task_claim_digest",
            "theorem_name",
            "toolchain_digest",
            "type",
            "universal_claim_created",
        }
    )

    task_claim_digest: str
    module_name: str
    audit_module_name: str
    theorem_name: str
    expected_rendered_type: str
    source_path: str
    audit_path: str
    base_project_payload_digest: str
    source_payload_digest: str
    toolchain_digest: str
    command: tuple[str, ...]
    command_digest: str
    allowed_axioms: tuple[str, ...] = ()
    forbidden_tokens: tuple[str, ...] = DEFAULT_FORBIDDEN_LEAN_TOKENS
    schema_version: int = SCHEMA_VERSION
    type: str = LEAN_GOAL_TYPE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        _schema(self.schema_version, label="LeanGoal.schema_version")
        _exact_string(self.type, LEAN_GOAL_TYPE, label="LeanGoal.type")
        _exact_string(
            self.authority_effect,
            "none",
            label="LeanGoal.authority_effect",
        )
        _exact_bool(
            self.authoritative_status_created,
            False,
            label="LeanGoal.authoritative_status_created",
        )
        _exact_bool(
            self.closure_created,
            False,
            label="LeanGoal.closure_created",
        )
        _exact_bool(
            self.universal_claim_created,
            False,
            label="LeanGoal.universal_claim_created",
        )
        for field_name in (
            "task_claim_digest",
            "base_project_payload_digest",
            "source_payload_digest",
            "toolchain_digest",
            "command_digest",
        ):
            _digest(getattr(self, field_name), label=f"LeanGoal.{field_name}")
        module = _lean_name(self.module_name, label="LeanGoal.module_name", module=True)
        audit_module = _lean_name(
            self.audit_module_name,
            label="LeanGoal.audit_module_name",
            module=True,
        )
        if module == audit_module:
            _fail("LeanGoal source and audit modules must differ")
        _lean_name(self.theorem_name, label="LeanGoal.theorem_name")
        _bounded_text(
            self.expected_rendered_type,
            label="LeanGoal.expected_rendered_type",
            maximum_bytes=LEAN_MAX_TYPE_BYTES,
        )
        source_path = _safe_lean_path(self.source_path, label="LeanGoal.source_path")
        audit_path = _safe_lean_path(self.audit_path, label="LeanGoal.audit_path")
        if source_path == audit_path:
            _fail("LeanGoal source and audit paths must differ")
        if source_path != module.replace(".", "/") + ".lean":
            _fail("LeanGoal.source_path differs from module_name")
        if audit_path != audit_module.replace(".", "/") + ".lean":
            _fail("LeanGoal.audit_path differs from audit_module_name")
        checked_command = _command(self.command, label="LeanGoal.command")
        if self.command_digest != lean_command_digest(checked_command):
            _fail("LeanGoal.command_digest differs from command")
        if type(self.allowed_axioms) is not tuple:
            _fail("LeanGoal.allowed_axioms must be an exact tuple")
        if len(self.allowed_axioms) > LEAN_MAX_AXIOMS:
            _fail("LeanGoal.allowed_axioms exceeds its count cap")
        for index, axiom in enumerate(self.allowed_axioms):
            _lean_name(axiom, label=f"LeanGoal.allowed_axioms[{index}]")
        if self.allowed_axioms != tuple(sorted(set(self.allowed_axioms))):
            _fail("LeanGoal.allowed_axioms must be sorted and duplicate-free")
        if type(self.forbidden_tokens) is not tuple or not self.forbidden_tokens:
            _fail("LeanGoal.forbidden_tokens must be a nonempty exact tuple")
        if len(self.forbidden_tokens) > LEAN_MAX_AXIOMS:
            _fail("LeanGoal.forbidden_tokens exceeds its count cap")
        for index, token in enumerate(self.forbidden_tokens):
            _token(token, label=f"LeanGoal.forbidden_tokens[{index}]")
        if self.forbidden_tokens != tuple(sorted(set(self.forbidden_tokens))):
            _fail("LeanGoal.forbidden_tokens must be sorted and duplicate-free")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "LeanGoal":
        raw = _exact_keys(value, cls._FIELDS, label="LeanGoal")
        for field_name in ("allowed_axioms", "command", "forbidden_tokens"):
            if type(raw[field_name]) is not list:
                _fail(f"LeanGoal.{field_name} must be an array")
        try:
            return cls(
                schema_version=raw["schema_version"],
                type=raw["type"],
                task_claim_digest=raw["task_claim_digest"],
                module_name=raw["module_name"],
                audit_module_name=raw["audit_module_name"],
                theorem_name=raw["theorem_name"],
                expected_rendered_type=raw["expected_rendered_type"],
                source_path=raw["source_path"],
                audit_path=raw["audit_path"],
                base_project_payload_digest=raw["base_project_payload_digest"],
                source_payload_digest=raw["source_payload_digest"],
                toolchain_digest=raw["toolchain_digest"],
                command=tuple(raw["command"]),
                command_digest=raw["command_digest"],
                allowed_axioms=tuple(raw["allowed_axioms"]),
                forbidden_tokens=tuple(raw["forbidden_tokens"]),
                authority_effect=raw["authority_effect"],
                authoritative_status_created=raw[
                    "authoritative_status_created"
                ],
                closure_created=raw["closure_created"],
                universal_claim_created=raw["universal_claim_created"],
            )
        except KeyError as exc:
            raise EndToEndResearchWireError(
                "LeanGoal is missing a required field"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LeanGoal":
        try:
            value = decode_canonical_object(
                payload,
                label="LeanGoal",
                limits=_LEAN_GOAL_JSON_LIMITS,
            )
        except SATError as exc:
            raise EndToEndResearchWireError(str(exc)) from exc
        return cls.from_dict(value)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "allowed_axioms": list(self.allowed_axioms),
            "audit_module_name": self.audit_module_name,
            "audit_path": self.audit_path,
            "authoritative_status_created": self.authoritative_status_created,
            "authority_effect": self.authority_effect,
            "base_project_payload_digest": self.base_project_payload_digest,
            "closure_created": self.closure_created,
            "command": list(self.command),
            "command_digest": self.command_digest,
            "expected_rendered_type": self.expected_rendered_type,
            "forbidden_tokens": list(self.forbidden_tokens),
            "module_name": self.module_name,
            "schema_version": self.schema_version,
            "source_path": self.source_path,
            "source_payload_digest": self.source_payload_digest,
            "task_claim_digest": self.task_claim_digest,
            "theorem_name": self.theorem_name,
            "toolchain_digest": self.toolchain_digest,
            "type": self.type,
            "universal_claim_created": self.universal_claim_created,
        }

    def to_bytes(self) -> bytes:
        try:
            return encode_canonical_object(
                self.to_dict(),
                label="LeanGoal",
                limits=_LEAN_GOAL_JSON_LIMITS,
            )
        except SATError as exc:
            raise EndToEndResearchWireError(str(exc)) from exc

    @property
    def payload_digest(self) -> str:
        try:
            return sha256_digest(self.to_bytes())
        except SATError as exc:
            raise EndToEndResearchWireError(str(exc)) from exc


def _text_tuple(
    value: object,
    *,
    label: str,
    maximum_count: int,
    maximum_item_bytes: int,
) -> tuple[str, ...]:
    if type(value) is not tuple:
        _fail(f"{label} must be an exact tuple")
    if len(value) > maximum_count:
        _fail(f"{label} exceeds its count cap")
    return tuple(
        _bounded_text(
            item,
            label=f"{label}[{index}]",
            maximum_bytes=maximum_item_bytes,
        )
        for index, item in enumerate(value)
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class LeanCheckObservation:
    """Exact bounded Lean process facts and parsed theorem/audit surfaces."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authoritative_status_created",
            "authority_effect",
            "base_project_payload_digest",
            "closure_created",
            "command_digest",
            "diagnostic_digest",
            "diagnostic_size_bytes",
            "escape_hatch_tokens",
            "escape_hatches_absent",
            "goal_payload_digest",
            "module_name",
            "raw_exit_code",
            "raw_exit_status",
            "reported_axiom_surfaces",
            "reported_theorem_types",
            "result",
            "schema_version",
            "source_payload_digest",
            "stderr_digest",
            "stderr_size_bytes",
            "stdout_digest",
            "stdout_size_bytes",
            "theorem_name",
            "toolchain_digest",
            "type",
            "universal_claim_created",
            "wall_time_ms",
        }
    )

    goal_payload_digest: str
    module_name: str
    theorem_name: str
    base_project_payload_digest: str
    source_payload_digest: str
    toolchain_digest: str
    command_digest: str
    result: str
    raw_exit_status: str
    raw_exit_code: int | None
    wall_time_ms: int
    stdout_digest: str
    stdout_size_bytes: int
    stderr_digest: str
    stderr_size_bytes: int
    diagnostic_digest: str
    diagnostic_size_bytes: int
    reported_theorem_types: tuple[str, ...]
    reported_axiom_surfaces: tuple[tuple[str, ...], ...]
    escape_hatches_absent: bool
    escape_hatch_tokens: tuple[str, ...]
    schema_version: int = SCHEMA_VERSION
    type: str = LEAN_CHECK_OBSERVATION_TYPE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        _schema(self.schema_version, label="LeanCheckObservation.schema_version")
        _exact_string(
            self.type,
            LEAN_CHECK_OBSERVATION_TYPE,
            label="LeanCheckObservation.type",
        )
        _exact_string(
            self.authority_effect,
            "none",
            label="LeanCheckObservation.authority_effect",
        )
        _exact_bool(
            self.authoritative_status_created,
            False,
            label="LeanCheckObservation.authoritative_status_created",
        )
        _exact_bool(
            self.closure_created,
            False,
            label="LeanCheckObservation.closure_created",
        )
        _exact_bool(
            self.universal_claim_created,
            False,
            label="LeanCheckObservation.universal_claim_created",
        )
        for field_name in (
            "goal_payload_digest",
            "base_project_payload_digest",
            "source_payload_digest",
            "toolchain_digest",
            "command_digest",
            "stdout_digest",
            "stderr_digest",
            "diagnostic_digest",
        ):
            _digest(
                getattr(self, field_name),
                label=f"LeanCheckObservation.{field_name}",
            )
        _lean_name(
            self.module_name,
            label="LeanCheckObservation.module_name",
            module=True,
        )
        _lean_name(self.theorem_name, label="LeanCheckObservation.theorem_name")
        if type(self.result) is not str or self.result not in LEAN_CHECK_RESULTS:
            _fail("LeanCheckObservation.result is unsupported")
        if (
            type(self.raw_exit_status) is not str
            or self.raw_exit_status not in LEAN_EXIT_STATUSES
        ):
            _fail("LeanCheckObservation.raw_exit_status is unsupported")
        _integer(
            self.wall_time_ms,
            label="LeanCheckObservation.wall_time_ms",
            minimum=0,
            maximum=LEAN_MAX_WALL_TIME_MS,
        )
        for field_name, maximum in (
            ("stdout_size_bytes", LEAN_MAX_STREAM_BYTES),
            ("stderr_size_bytes", LEAN_MAX_STREAM_BYTES),
            ("diagnostic_size_bytes", LEAN_MAX_DIAGNOSTIC_BYTES),
        ):
            _integer(
                getattr(self, field_name),
                label=f"LeanCheckObservation.{field_name}",
                minimum=0,
                maximum=maximum,
            )

        if self.result in {"pass", "partial"}:
            if (
                self.raw_exit_status != "succeeded"
                or type(self.raw_exit_code) is not int
                or self.raw_exit_code != 0
            ):
                _fail("passing or partial Lean result requires successful exit 0")
        elif self.result == "compile_error":
            if self.raw_exit_status != "failed":
                _fail("compile_error Lean result requires failed exit status")
            _integer(
                self.raw_exit_code,
                label="LeanCheckObservation.raw_exit_code",
                minimum=-255,
                maximum=255,
            )
            if self.raw_exit_code == 0:
                _fail("compile_error Lean result requires a nonzero exit code")
        else:
            if self.raw_exit_status != "timed_out" or self.raw_exit_code is not None:
                _fail(
                    "timeout Lean result requires timed_out status and null "
                    "exit code"
                )

        theorem_types = _text_tuple(
            self.reported_theorem_types,
            label="LeanCheckObservation.reported_theorem_types",
            maximum_count=LEAN_MAX_SURFACES,
            maximum_item_bytes=LEAN_MAX_TYPE_BYTES,
        )
        if type(self.reported_axiom_surfaces) is not tuple:
            _fail("LeanCheckObservation.reported_axiom_surfaces must be an exact tuple")
        if len(self.reported_axiom_surfaces) > LEAN_MAX_SURFACES:
            _fail("LeanCheckObservation.reported_axiom_surfaces exceeds its count cap")
        if len(self.reported_axiom_surfaces) != len(theorem_types):
            _fail(
                "Lean theorem types and axiom surfaces must correspond "
                "one-for-one"
            )
        for surface_index, surface in enumerate(self.reported_axiom_surfaces):
            if type(surface) is not tuple or len(surface) > LEAN_MAX_AXIOMS:
                _fail(
                    "LeanCheckObservation.reported_axiom_surfaces contains "
                    "an invalid surface"
                )
            for axiom_index, axiom in enumerate(surface):
                _lean_name(
                    axiom,
                    label=(
                        "LeanCheckObservation.reported_axiom_surfaces"
                        f"[{surface_index}][{axiom_index}]"
                    ),
                )
            if surface != tuple(sorted(set(surface))):
                _fail(
                    "each reported Lean axiom surface must be sorted and "
                    "duplicate-free"
                )
        if type(self.escape_hatches_absent) is not bool:
            _fail("LeanCheckObservation.escape_hatches_absent must be an exact boolean")
        if type(self.escape_hatch_tokens) is not tuple:
            _fail("LeanCheckObservation.escape_hatch_tokens must be an exact tuple")
        if len(self.escape_hatch_tokens) > LEAN_MAX_AXIOMS:
            _fail("LeanCheckObservation.escape_hatch_tokens exceeds its count cap")
        for index, token in enumerate(self.escape_hatch_tokens):
            _token(token, label=f"LeanCheckObservation.escape_hatch_tokens[{index}]")
        if self.escape_hatch_tokens != tuple(sorted(set(self.escape_hatch_tokens))):
            _fail("LeanCheckObservation.escape_hatch_tokens must be sorted and unique")
        if self.escape_hatches_absent != (not self.escape_hatch_tokens):
            _fail("Lean escape-hatch boolean differs from the reported token set")
        if self.result == "pass" and (
            len(theorem_types) != 1
            or len(self.reported_axiom_surfaces) != 1
            or not self.escape_hatches_absent
        ):
            _fail(
                "pass Lean result requires one theorem and axiom surface and "
                "no escape hatch"
            )

    def require_for(self, goal: LeanGoal) -> None:
        """Bind these observed facts to an exact goal and its audit policy."""

        if type(goal) is not LeanGoal:
            _fail("LeanCheckObservation goal has wrong type")
        goal.__post_init__()
        self.__post_init__()
        if (
            self.goal_payload_digest != goal.payload_digest
            or self.module_name != goal.module_name
            or self.theorem_name != goal.theorem_name
            or self.base_project_payload_digest
            != goal.base_project_payload_digest
            or self.source_payload_digest != goal.source_payload_digest
            or self.toolchain_digest != goal.toolchain_digest
            or self.command_digest != goal.command_digest
        ):
            _fail("LeanCheckObservation differs from its exact LeanGoal")
        if not set(self.escape_hatch_tokens).issubset(goal.forbidden_tokens):
            _fail(
                "LeanCheckObservation reports an escape token outside its "
                "goal policy"
            )
        audit_passed = (
            self.reported_theorem_types == (goal.expected_rendered_type,)
            and len(self.reported_axiom_surfaces) == 1
            and set(self.reported_axiom_surfaces[0]).issubset(goal.allowed_axioms)
            and self.escape_hatches_absent
        )
        if self.result == "pass" and not audit_passed:
            _fail("LeanCheckObservation pass differs from the exact goal audit")
        if self.result == "partial" and audit_passed:
            _fail(
                "LeanCheckObservation partial result actually satisfies the "
                "goal audit"
            )

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "LeanCheckObservation":
        raw = _exact_keys(value, cls._FIELDS, label="LeanCheckObservation")
        for field_name in (
            "escape_hatch_tokens",
            "reported_axiom_surfaces",
            "reported_theorem_types",
        ):
            if type(raw[field_name]) is not list:
                _fail(f"LeanCheckObservation.{field_name} must be an array")
        raw_surfaces = raw["reported_axiom_surfaces"]
        surfaces: list[tuple[str, ...]] = []
        for index, surface in enumerate(raw_surfaces):
            if type(surface) is not list:
                _fail(
                    "LeanCheckObservation.reported_axiom_surfaces"
                    f"[{index}] must be an array"
                )
            surfaces.append(tuple(surface))
        try:
            return cls(
                schema_version=raw["schema_version"],
                type=raw["type"],
                goal_payload_digest=raw["goal_payload_digest"],
                module_name=raw["module_name"],
                theorem_name=raw["theorem_name"],
                base_project_payload_digest=raw[
                    "base_project_payload_digest"
                ],
                source_payload_digest=raw["source_payload_digest"],
                toolchain_digest=raw["toolchain_digest"],
                command_digest=raw["command_digest"],
                result=raw["result"],
                raw_exit_status=raw["raw_exit_status"],
                raw_exit_code=raw["raw_exit_code"],
                wall_time_ms=raw["wall_time_ms"],
                stdout_digest=raw["stdout_digest"],
                stdout_size_bytes=raw["stdout_size_bytes"],
                stderr_digest=raw["stderr_digest"],
                stderr_size_bytes=raw["stderr_size_bytes"],
                diagnostic_digest=raw["diagnostic_digest"],
                diagnostic_size_bytes=raw["diagnostic_size_bytes"],
                reported_theorem_types=tuple(raw["reported_theorem_types"]),
                reported_axiom_surfaces=tuple(surfaces),
                escape_hatches_absent=raw["escape_hatches_absent"],
                escape_hatch_tokens=tuple(raw["escape_hatch_tokens"]),
                authority_effect=raw["authority_effect"],
                authoritative_status_created=raw[
                    "authoritative_status_created"
                ],
                closure_created=raw["closure_created"],
                universal_claim_created=raw["universal_claim_created"],
            )
        except KeyError as exc:
            raise EndToEndResearchWireError(
                "LeanCheckObservation is missing a required field"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "LeanCheckObservation":
        try:
            value = decode_canonical_object(
                payload,
                label="LeanCheckObservation",
                limits=_LEAN_OBSERVATION_JSON_LIMITS,
            )
        except SATError as exc:
            raise EndToEndResearchWireError(str(exc)) from exc
        return cls.from_dict(value)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authoritative_status_created": self.authoritative_status_created,
            "authority_effect": self.authority_effect,
            "base_project_payload_digest": self.base_project_payload_digest,
            "closure_created": self.closure_created,
            "command_digest": self.command_digest,
            "diagnostic_digest": self.diagnostic_digest,
            "diagnostic_size_bytes": self.diagnostic_size_bytes,
            "escape_hatch_tokens": list(self.escape_hatch_tokens),
            "escape_hatches_absent": self.escape_hatches_absent,
            "goal_payload_digest": self.goal_payload_digest,
            "module_name": self.module_name,
            "raw_exit_code": self.raw_exit_code,
            "raw_exit_status": self.raw_exit_status,
            "reported_axiom_surfaces": [
                list(surface) for surface in self.reported_axiom_surfaces
            ],
            "reported_theorem_types": list(self.reported_theorem_types),
            "result": self.result,
            "schema_version": self.schema_version,
            "source_payload_digest": self.source_payload_digest,
            "stderr_digest": self.stderr_digest,
            "stderr_size_bytes": self.stderr_size_bytes,
            "stdout_digest": self.stdout_digest,
            "stdout_size_bytes": self.stdout_size_bytes,
            "theorem_name": self.theorem_name,
            "toolchain_digest": self.toolchain_digest,
            "type": self.type,
            "universal_claim_created": self.universal_claim_created,
            "wall_time_ms": self.wall_time_ms,
        }

    def to_bytes(self) -> bytes:
        try:
            return encode_canonical_object(
                self.to_dict(),
                label="LeanCheckObservation",
                limits=_LEAN_OBSERVATION_JSON_LIMITS,
            )
        except SATError as exc:
            raise EndToEndResearchWireError(str(exc)) from exc

    @property
    def payload_digest(self) -> str:
        try:
            return sha256_digest(self.to_bytes())
        except SATError as exc:
            raise EndToEndResearchWireError(str(exc)) from exc


__all__ = [
    "CAMPAIGN_EXPLORATION_ROLES",
    "CAMPAIGN_OUTCOMES",
    "CAMPAIGN_PHASES",
    "CAMPAIGN_PHASE_ARCHITECTURE",
    "CAMPAIGN_PHASE_AUDIT",
    "CAMPAIGN_PHASE_BOUNDED_SEARCH",
    "CAMPAIGN_PHASE_COMPLETE",
    "CAMPAIGN_PHASE_EXPLORATION",
    "CAMPAIGN_PHASE_FALSIFICATION",
    "CAMPAIGN_PHASE_FORMALIZATION",
    "CAMPAIGN_PHASE_LEAN_CHECK",
    "CAMPAIGN_PHASE_RECONSTRUCTION",
    "CAMPAIGN_PHASE_REPAIR",
    "CAMPAIGN_PHASE_STOPPED",
    "CAMPAIGN_PHASE_SYNTHESIS",
    "CAMPAIGN_STATE_MAX_BYTES",
    "CAMPAIGN_STATE_MAX_DIGESTS",
    "CAMPAIGN_STATE_MAX_ORDINAL",
    "CAMPAIGN_STATE_MAX_ROUND",
    "DEFAULT_FORBIDDEN_LEAN_TOKENS",
    "EndToEndResearchWireError",
    "LEAN_CHECK_OBSERVATION_MAX_BYTES",
    "LEAN_CHECK_OBSERVATION_MEDIA_TYPE",
    "LEAN_CHECK_OBSERVATION_TYPE",
    "LEAN_CHECK_RESULTS",
    "LEAN_COMMAND_PROFILE",
    "LEAN_EXIT_STATUSES",
    "LEAN_GOAL_MAX_BYTES",
    "LEAN_GOAL_MEDIA_TYPE",
    "LEAN_GOAL_TYPE",
    "LEAN_MAX_AXIOMS",
    "LEAN_MAX_COMMAND_ARGUMENTS",
    "LEAN_MAX_COMMAND_ARGUMENT_BYTES",
    "LEAN_MAX_COMMAND_BYTES",
    "LEAN_MAX_DIAGNOSTIC_BYTES",
    "LEAN_MAX_NAME_BYTES",
    "LEAN_MAX_PATH_BYTES",
    "LEAN_MAX_STREAM_BYTES",
    "LEAN_MAX_SURFACES",
    "LEAN_MAX_TYPE_BYTES",
    "LEAN_MAX_WALL_TIME_MS",
    "SPIDER_CAMPAIGN_STATE_MEDIA_TYPE",
    "SPIDER_CAMPAIGN_STATE_TYPE",
    "LeanCheckObservation",
    "LeanGoal",
    "SpiderCampaignState",
    "lean_command_digest",
]
