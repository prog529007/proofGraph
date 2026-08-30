"""Minimal reusable theorem-discovery stages for Total Coloring.

This module deliberately does not invent a general theorem language.  It
defines two authority-inert, canonical records: a recoloring-lemma proposal
bound to checked finite-instance handoffs, and a skeptic/generalization report
bound to that exact structured proposal.  Checkers establish syntax and causal
input identity only; they do not certify the proposed mathematics.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any, ClassVar, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchSubmission,
    ResearchToolPolicy,
)
from proofgraph_graphs.wire import decode_canonical_object
from proofgraph_research.codex_executor import CODEX_RUN_OBSERVATION_MEDIA_TYPE
from proofgraph_research.codex_worker import (
    CODEX_COMMAND_TOOL,
    CODEX_FILE_CHANGE_TOOL,
    CODEX_WEB_SEARCH_TOOL,
    CodexOutputRoleSpec,
)
from proofgraph_research.models import (
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCheckVerdict,
)

from .research import TotalColoringRecoloringHandoff


LEMMA_STAGE: Final[str] = "lemma"
SKEPTIC_STAGE: Final[str] = "skeptic"
TOTAL_COLORING_LEMMA_ACTION_KIND: Final[str] = "total-coloring-lemma"
TOTAL_COLORING_SKEPTIC_ACTION_KIND: Final[str] = "total-coloring-skeptic"
TOTAL_COLORING_LEMMA_CAPABILITY: Final[str] = "total-coloring-lemma-structure"
TOTAL_COLORING_SKEPTIC_CAPABILITY: Final[str] = "total-coloring-skeptic-structure"

TOTAL_COLORING_LEMMA_TASK_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.total-coloring-lemma-task+json"
)
TOTAL_COLORING_LEMMA_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.total-coloring-lemma-candidate+json"
)
TOTAL_COLORING_SKEPTIC_TASK_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.total-coloring-skeptic-task+json"
)
TOTAL_COLORING_SKEPTIC_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.total-coloring-skeptic-report+json"
)
TOTAL_COLORING_TARGET_CONTEXT_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.total-coloring-target+json"
)
TOTAL_COLORING_HANDOFF_CONTEXT_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.total-coloring-recoloring-handoff+json"
)

TOTAL_COLORING_LEMMA_OUTPUT_ROLE: Final[str] = "total_coloring_lemma_candidate"
TOTAL_COLORING_LEMMA_OUTPUT_PATH: Final[str] = "recoloring_lemma.json"
TOTAL_COLORING_SKEPTIC_OUTPUT_ROLE: Final[str] = "total_coloring_skeptic_report"
TOTAL_COLORING_SKEPTIC_OUTPUT_PATH: Final[str] = "skeptic_report.json"

_LEMMA_TASK_PROFILE = "proofgraph.targets/TotalColoringLemmaTask@2"
_FOCUSED_LEMMA_TASK_PROFILE = "proofgraph.targets/TotalColoringLemmaTask@3"
_LEMMA_PROFILE = "proofgraph.targets/TotalColoringLemmaCandidate@1"
_SKEPTIC_TASK_PROFILE = "proofgraph.targets/TotalColoringSkepticTask@2"
_FOCUSED_SKEPTIC_TASK_PROFILE = "proofgraph.targets/TotalColoringSkepticTask@3"
_SKEPTIC_PROFILE = "proofgraph.targets/TotalColoringSkepticReport@1"
_TOKEN = re.compile(r"\A[a-z][a-z0-9_.:/@+-]{0,127}\Z")
_LIVE_TOOLS = tuple(
    sorted((CODEX_COMMAND_TOOL, CODEX_FILE_CHANGE_TOOL, CODEX_WEB_SEARCH_TOOL))
)
_STAGES = frozenset((LEMMA_STAGE, SKEPTIC_STAGE))


class TotalColoringTheoremError(ValueError):
    """One structured theorem-discovery object or route is malformed."""


def _digest(value: object, *, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise TotalColoringTheoremError(f"{label} is not a canonical digest") from exc


def _text(value: object, *, label: str, maximum: int = 16 * 1024) -> str:
    if (
        type(value) is not str
        or not value
        or value.strip() != value
        or "\x00" in value
        or len(value.encode("utf-8")) > maximum
    ):
        raise TotalColoringTheoremError(f"{label} is not bounded trimmed text")
    return value


def _digest_tuple(value: object, *, label: str, nonempty: bool) -> tuple[str, ...]:
    if type(value) is not tuple or (nonempty and not value):
        raise TotalColoringTheoremError(f"{label} is not a valid digest tuple")
    result = tuple(_digest(item, label=f"{label}[{index}]") for index, item in enumerate(value))
    if result != tuple(sorted(set(result))):
        raise TotalColoringTheoremError(f"{label} must be sorted and unique")
    return result


def _text_tuple(value: object, *, label: str, nonempty: bool) -> tuple[str, ...]:
    if type(value) is not tuple or (nonempty and not value) or len(value) > 64:
        raise TotalColoringTheoremError(f"{label} is not a bounded tuple")
    result = tuple(
        _text(item, label=f"{label}[{index}]", maximum=4096)
        for index, item in enumerate(value)
    )
    if len(set(result)) != len(result):
        raise TotalColoringTheoremError(f"{label} contains duplicates")
    return result


def _exact_dict(value: object, fields: frozenset[str], *, label: str) -> dict[str, Any]:
    if type(value) is not dict or frozenset(value) != fields:
        raise TotalColoringTheoremError(f"{label} has inexact fields")
    if any(type(key) is not str for key in value):
        raise TotalColoringTheoremError(f"{label} has a non-text key")
    return value


def _json_digest_tuple(value: object, *, label: str, nonempty: bool) -> tuple[str, ...]:
    if type(value) is not list:
        raise TotalColoringTheoremError(f"{label} must be an array")
    return _digest_tuple(tuple(value), label=label, nonempty=nonempty)


def _json_text_tuple(value: object, *, label: str, nonempty: bool) -> tuple[str, ...]:
    if type(value) is not list:
        raise TotalColoringTheoremError(f"{label} must be an array")
    return _text_tuple(tuple(value), label=label, nonempty=nonempty)


@dataclass(frozen=True, slots=True)
class TotalColoringLemmaTask:
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "profile",
            "root_claim_digest",
            "schema_version",
            "source_extension_obligation_payload_digests",
            "source_handoff_payload_digests",
            "target_snapshot_digest",
        }
    )
    _FOCUSED_FIELDS: ClassVar[frozenset[str]] = _FIELDS | frozenset(
        {"campaign_objective", "configuration_kind_focus"}
    )

    root_claim_digest: str
    target_snapshot_digest: str
    source_handoff_payload_digests: tuple[str, ...]
    source_extension_obligation_payload_digests: tuple[str, ...]
    profile: str = _LEMMA_TASK_PROFILE
    schema_version: int = 2
    campaign_objective: str | None = None
    configuration_kind_focus: str | None = None

    def __post_init__(self) -> None:
        _digest(self.root_claim_digest, label="lemma task root claim")
        _digest(self.target_snapshot_digest, label="lemma task target snapshot")
        _digest_tuple(
            self.source_handoff_payload_digests,
            label="lemma task handoffs",
            nonempty=True,
        )
        _digest_tuple(
            self.source_extension_obligation_payload_digests,
            label="lemma task extension obligations",
            nonempty=True,
        )
        focused = self.campaign_objective is not None or self.configuration_kind_focus is not None
        if focused:
            _text(self.campaign_objective, label="lemma campaign objective")
            if (
                type(self.configuration_kind_focus) is not str
                or _TOKEN.fullmatch(self.configuration_kind_focus) is None
            ):
                raise TotalColoringTheoremError(
                    "lemma configuration-kind focus is invalid"
                )
            if (
                self.profile != _FOCUSED_LEMMA_TASK_PROFILE
                or self.schema_version != 3
            ):
                raise TotalColoringTheoremError("focused lemma task profile is unsupported")
        elif self.profile != _LEMMA_TASK_PROFILE or self.schema_version != 2:
            raise TotalColoringTheoremError("lemma task profile is unsupported")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        result = {
            "profile": self.profile,
            "root_claim_digest": self.root_claim_digest,
            "schema_version": self.schema_version,
            "source_extension_obligation_payload_digests": list(
                self.source_extension_obligation_payload_digests
            ),
            "source_handoff_payload_digests": list(
                self.source_handoff_payload_digests
            ),
            "target_snapshot_digest": self.target_snapshot_digest,
        }
        if self.campaign_objective is not None:
            result["campaign_objective"] = self.campaign_objective
            result["configuration_kind_focus"] = self.configuration_kind_focus
        return result

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TotalColoringLemmaTask":
        decoded = decode_canonical_object(payload, label="TotalColoringLemmaTask")
        focused = (
            type(decoded) is dict
            and decoded.get("profile") == _FOCUSED_LEMMA_TASK_PROFILE
            and decoded.get("schema_version") == 3
        )
        raw = _exact_dict(
            decoded,
            cls._FOCUSED_FIELDS if focused else cls._FIELDS,
            label="TotalColoringLemmaTask",
        )
        result = cls(
            root_claim_digest=raw["root_claim_digest"],
            target_snapshot_digest=raw["target_snapshot_digest"],
            source_handoff_payload_digests=_json_digest_tuple(
                raw["source_handoff_payload_digests"],
                label="source_handoff_payload_digests",
                nonempty=True,
            ),
            source_extension_obligation_payload_digests=_json_digest_tuple(
                raw["source_extension_obligation_payload_digests"],
                label="source_extension_obligation_payload_digests",
                nonempty=True,
            ),
            profile=raw["profile"],
            schema_version=raw["schema_version"],
            campaign_objective=raw.get("campaign_objective"),
            configuration_kind_focus=raw.get("configuration_kind_focus"),
        )
        if result.to_bytes() != payload:
            raise TotalColoringTheoremError("lemma task bytes are not canonical")
        return result


@dataclass(frozen=True, slots=True)
class TotalColoringLemmaCandidate:
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authoritative_status_created",
            "authority_effect",
            "candidate_id",
            "closure_created",
            "conclusion",
            "hypotheses",
            "mechanism",
            "profile",
            "proof_obligations",
            "schema_version",
            "source_handoff_payload_digests",
            "task_payload_digest",
        }
    )

    task_payload_digest: str
    source_handoff_payload_digests: tuple[str, ...]
    candidate_id: str
    hypotheses: tuple[str, ...]
    conclusion: str
    mechanism: str
    proof_obligations: tuple[str, ...]
    profile: str = _LEMMA_PROFILE
    schema_version: int = 1
    authority_effect: str = "none"
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        _digest(self.task_payload_digest, label="lemma candidate task")
        _digest_tuple(
            self.source_handoff_payload_digests,
            label="lemma candidate handoffs",
            nonempty=True,
        )
        if type(self.candidate_id) is not str or _TOKEN.fullmatch(self.candidate_id) is None:
            raise TotalColoringTheoremError("lemma candidate id is invalid")
        _text_tuple(self.hypotheses, label="lemma hypotheses", nonempty=True)
        _text(self.conclusion, label="lemma conclusion")
        _text(self.mechanism, label="lemma mechanism", maximum=64 * 1024)
        _text_tuple(
            self.proof_obligations, label="lemma proof obligations", nonempty=True
        )
        if (
            self.profile != _LEMMA_PROFILE
            or self.schema_version != 1
            or self.authority_effect != "none"
            or self.closure_created is not False
            or self.authoritative_status_created is not False
        ):
            raise TotalColoringTheoremError("lemma authority/profile constants changed")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authoritative_status_created": self.authoritative_status_created,
            "authority_effect": self.authority_effect,
            "candidate_id": self.candidate_id,
            "closure_created": self.closure_created,
            "conclusion": self.conclusion,
            "hypotheses": list(self.hypotheses),
            "mechanism": self.mechanism,
            "profile": self.profile,
            "proof_obligations": list(self.proof_obligations),
            "schema_version": self.schema_version,
            "source_handoff_payload_digests": list(
                self.source_handoff_payload_digests
            ),
            "task_payload_digest": self.task_payload_digest,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TotalColoringLemmaCandidate":
        raw = _exact_dict(
            decode_canonical_object(payload, label="TotalColoringLemmaCandidate"),
            cls._FIELDS,
            label="TotalColoringLemmaCandidate",
        )
        result = cls(
            task_payload_digest=raw["task_payload_digest"],
            source_handoff_payload_digests=_json_digest_tuple(
                raw["source_handoff_payload_digests"],
                label="source_handoff_payload_digests",
                nonempty=True,
            ),
            candidate_id=raw["candidate_id"],
            hypotheses=_json_text_tuple(
                raw["hypotheses"], label="hypotheses", nonempty=True
            ),
            conclusion=raw["conclusion"],
            mechanism=raw["mechanism"],
            proof_obligations=_json_text_tuple(
                raw["proof_obligations"],
                label="proof_obligations",
                nonempty=True,
            ),
            profile=raw["profile"],
            schema_version=raw["schema_version"],
            authority_effect=raw["authority_effect"],
            closure_created=raw["closure_created"],
            authoritative_status_created=raw["authoritative_status_created"],
        )
        if result.to_bytes() != payload:
            raise TotalColoringTheoremError("lemma candidate bytes are not canonical")
        return result


@dataclass(frozen=True, slots=True)
class TotalColoringSkepticTask:
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "lemma_candidate_payload_digest",
            "profile",
            "root_claim_digest",
            "schema_version",
            "source_extension_obligation_payload_digests",
            "source_handoff_payload_digests",
            "target_snapshot_digest",
        }
    )
    _FOCUSED_FIELDS: ClassVar[frozenset[str]] = _FIELDS | frozenset(
        {"campaign_objective", "configuration_kind_focus"}
    )

    root_claim_digest: str
    target_snapshot_digest: str
    lemma_candidate_payload_digest: str
    source_handoff_payload_digests: tuple[str, ...]
    source_extension_obligation_payload_digests: tuple[str, ...]
    profile: str = _SKEPTIC_TASK_PROFILE
    schema_version: int = 2
    campaign_objective: str | None = None
    configuration_kind_focus: str | None = None

    def __post_init__(self) -> None:
        _digest(self.root_claim_digest, label="skeptic task root claim")
        _digest(self.target_snapshot_digest, label="skeptic task snapshot")
        _digest(self.lemma_candidate_payload_digest, label="skeptic task lemma")
        _digest_tuple(
            self.source_handoff_payload_digests,
            label="skeptic task handoffs",
            nonempty=True,
        )
        _digest_tuple(
            self.source_extension_obligation_payload_digests,
            label="skeptic task extension obligations",
            nonempty=True,
        )
        focused = self.campaign_objective is not None or self.configuration_kind_focus is not None
        if focused:
            _text(self.campaign_objective, label="skeptic campaign objective")
            if (
                type(self.configuration_kind_focus) is not str
                or _TOKEN.fullmatch(self.configuration_kind_focus) is None
            ):
                raise TotalColoringTheoremError(
                    "skeptic configuration-kind focus is invalid"
                )
            if (
                self.profile != _FOCUSED_SKEPTIC_TASK_PROFILE
                or self.schema_version != 3
            ):
                raise TotalColoringTheoremError(
                    "focused skeptic task profile is unsupported"
                )
        elif self.profile != _SKEPTIC_TASK_PROFILE or self.schema_version != 2:
            raise TotalColoringTheoremError("skeptic task profile is unsupported")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        result = {
            "lemma_candidate_payload_digest": self.lemma_candidate_payload_digest,
            "profile": self.profile,
            "root_claim_digest": self.root_claim_digest,
            "schema_version": self.schema_version,
            "source_extension_obligation_payload_digests": list(
                self.source_extension_obligation_payload_digests
            ),
            "source_handoff_payload_digests": list(
                self.source_handoff_payload_digests
            ),
            "target_snapshot_digest": self.target_snapshot_digest,
        }
        if self.campaign_objective is not None:
            result["campaign_objective"] = self.campaign_objective
            result["configuration_kind_focus"] = self.configuration_kind_focus
        return result

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TotalColoringSkepticTask":
        decoded = decode_canonical_object(payload, label="TotalColoringSkepticTask")
        focused = (
            type(decoded) is dict
            and decoded.get("profile") == _FOCUSED_SKEPTIC_TASK_PROFILE
            and decoded.get("schema_version") == 3
        )
        raw = _exact_dict(
            decoded,
            cls._FOCUSED_FIELDS if focused else cls._FIELDS,
            label="TotalColoringSkepticTask",
        )
        result = cls(
            root_claim_digest=raw["root_claim_digest"],
            target_snapshot_digest=raw["target_snapshot_digest"],
            lemma_candidate_payload_digest=raw["lemma_candidate_payload_digest"],
            source_handoff_payload_digests=_json_digest_tuple(
                raw["source_handoff_payload_digests"],
                label="source_handoff_payload_digests",
                nonempty=True,
            ),
            source_extension_obligation_payload_digests=_json_digest_tuple(
                raw["source_extension_obligation_payload_digests"],
                label="source_extension_obligation_payload_digests",
                nonempty=True,
            ),
            profile=raw["profile"],
            schema_version=raw["schema_version"],
            campaign_objective=raw.get("campaign_objective"),
            configuration_kind_focus=raw.get("configuration_kind_focus"),
        )
        if result.to_bytes() != payload:
            raise TotalColoringTheoremError("skeptic task bytes are not canonical")
        return result


@dataclass(frozen=True, slots=True)
class TotalColoringSkepticReport:
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authoritative_status_created",
            "authority_effect",
            "blocking_obligations",
            "closure_created",
            "disposition",
            "generalization_risks",
            "lemma_candidate_payload_digest",
            "profile",
            "recommended_next_actions",
            "schema_version",
            "task_payload_digest",
        }
    )

    task_payload_digest: str
    lemma_candidate_payload_digest: str
    disposition: str
    blocking_obligations: tuple[str, ...]
    generalization_risks: tuple[str, ...]
    recommended_next_actions: tuple[str, ...]
    profile: str = _SKEPTIC_PROFILE
    schema_version: int = 1
    authority_effect: str = "none"
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        _digest(self.task_payload_digest, label="skeptic report task")
        _digest(self.lemma_candidate_payload_digest, label="skeptic report lemma")
        if self.disposition not in ("blocked", "promising"):
            raise TotalColoringTheoremError("skeptic disposition is unsupported")
        _text_tuple(
            self.blocking_obligations,
            label="skeptic blocking obligations",
            nonempty=self.disposition == "blocked",
        )
        _text_tuple(
            self.generalization_risks,
            label="skeptic generalization risks",
            nonempty=True,
        )
        _text_tuple(
            self.recommended_next_actions,
            label="skeptic next actions",
            nonempty=True,
        )
        if (
            self.profile != _SKEPTIC_PROFILE
            or self.schema_version != 1
            or self.authority_effect != "none"
            or self.closure_created is not False
            or self.authoritative_status_created is not False
        ):
            raise TotalColoringTheoremError("skeptic authority/profile constants changed")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authoritative_status_created": self.authoritative_status_created,
            "authority_effect": self.authority_effect,
            "blocking_obligations": list(self.blocking_obligations),
            "closure_created": self.closure_created,
            "disposition": self.disposition,
            "generalization_risks": list(self.generalization_risks),
            "lemma_candidate_payload_digest": self.lemma_candidate_payload_digest,
            "profile": self.profile,
            "recommended_next_actions": list(self.recommended_next_actions),
            "schema_version": self.schema_version,
            "task_payload_digest": self.task_payload_digest,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TotalColoringSkepticReport":
        raw = _exact_dict(
            decode_canonical_object(payload, label="TotalColoringSkepticReport"),
            cls._FIELDS,
            label="TotalColoringSkepticReport",
        )
        result = cls(
            task_payload_digest=raw["task_payload_digest"],
            lemma_candidate_payload_digest=raw[
                "lemma_candidate_payload_digest"
            ],
            disposition=raw["disposition"],
            blocking_obligations=_json_text_tuple(
                raw["blocking_obligations"],
                label="blocking_obligations",
                nonempty=raw["disposition"] == "blocked",
            ),
            generalization_risks=_json_text_tuple(
                raw["generalization_risks"],
                label="generalization_risks",
                nonempty=True,
            ),
            recommended_next_actions=_json_text_tuple(
                raw["recommended_next_actions"],
                label="recommended_next_actions",
                nonempty=True,
            ),
            profile=raw["profile"],
            schema_version=raw["schema_version"],
            authority_effect=raw["authority_effect"],
            closure_created=raw["closure_created"],
            authoritative_status_created=raw["authoritative_status_created"],
        )
        if result.to_bytes() != payload:
            raise TotalColoringTheoremError("skeptic report bytes are not canonical")
        return result


def build_total_coloring_lemma_task(
    *,
    root_claim_digest: str,
    target_snapshot_payload: bytes,
    handoff_payloads: tuple[bytes, ...],
    campaign_objective: str | None = None,
    configuration_kind_focus: str | None = None,
) -> TotalColoringLemmaTask:
    if type(target_snapshot_payload) is not bytes or type(handoff_payloads) is not tuple:
        raise TotalColoringTheoremError("lemma task inputs have the wrong type")
    handoffs = tuple(
        TotalColoringRecoloringHandoff.from_bytes(payload)
        for payload in handoff_payloads
    )
    digests = tuple(sorted(item.handoff_digest for item in handoffs))
    if len(digests) != len(set(digests)) or not digests:
        raise TotalColoringTheoremError("lemma task handoffs must be unique and nonempty")
    extension_digests = tuple(
        sorted(
            {
                obligation.payload_digest
                for handoff in handoffs
                for obligation in handoff.local_extension_obligations
            }
        )
    )
    if not extension_digests:
        raise TotalColoringTheoremError(
            "lemma task needs at least one checked local-extension obligation"
        )
    focused = campaign_objective is not None or configuration_kind_focus is not None
    return TotalColoringLemmaTask(
        root_claim_digest=_digest(root_claim_digest, label="lemma root claim"),
        target_snapshot_digest=sha256_digest(target_snapshot_payload),
        source_handoff_payload_digests=digests,
        source_extension_obligation_payload_digests=extension_digests,
        profile=_FOCUSED_LEMMA_TASK_PROFILE if focused else _LEMMA_TASK_PROFILE,
        schema_version=3 if focused else 2,
        campaign_objective=campaign_objective,
        configuration_kind_focus=configuration_kind_focus,
    )


def build_total_coloring_skeptic_task(
    *,
    root_claim_digest: str,
    target_snapshot_payload: bytes,
    lemma_candidate_payload: bytes,
    handoff_payloads: tuple[bytes, ...],
    campaign_objective: str | None = None,
    configuration_kind_focus: str | None = None,
) -> TotalColoringSkepticTask:
    lemma = TotalColoringLemmaCandidate.from_bytes(lemma_candidate_payload)
    lemma_task = build_total_coloring_lemma_task(
        root_claim_digest=root_claim_digest,
        target_snapshot_payload=target_snapshot_payload,
        handoff_payloads=handoff_payloads,
        campaign_objective=campaign_objective,
        configuration_kind_focus=configuration_kind_focus,
    )
    if (
        lemma.task_payload_digest != lemma_task.payload_digest
        or lemma.source_handoff_payload_digests
        != lemma_task.source_handoff_payload_digests
    ):
        raise TotalColoringTheoremError("skeptic lemma differs from checked inputs")
    return TotalColoringSkepticTask(
        root_claim_digest=lemma_task.root_claim_digest,
        target_snapshot_digest=lemma_task.target_snapshot_digest,
        lemma_candidate_payload_digest=lemma.payload_digest,
        source_handoff_payload_digests=lemma_task.source_handoff_payload_digests,
        source_extension_obligation_payload_digests=(
            lemma_task.source_extension_obligation_payload_digests
        ),
        profile=(
            _FOCUSED_SKEPTIC_TASK_PROFILE
            if lemma_task.campaign_objective is not None
            else _SKEPTIC_TASK_PROFILE
        ),
        schema_version=3 if lemma_task.campaign_objective is not None else 2,
        campaign_objective=lemma_task.campaign_objective,
        configuration_kind_focus=lemma_task.configuration_kind_focus,
    )


def total_coloring_theorem_checker_identity(stage: str) -> str:
    if stage not in _STAGES:
        raise TotalColoringTheoremError("theorem checker stage is unsupported")
    directory = Path(__file__).parent
    return sha256_digest(
        canonical_json_bytes(
            {
                "profile": f"proofgraph.total-coloring/{stage}-checker-closure@1",
                "sources": [
                    sha256_digest(Path(__file__).read_bytes()),
                    sha256_digest((directory / "research.py").read_bytes()),
                ],
                "stage": stage,
            }
        )
    )


def total_coloring_theorem_output_role_specs(
    stage: str,
) -> tuple[CodexOutputRoleSpec, ...]:
    if stage == LEMMA_STAGE:
        role, media_type = (
            TOTAL_COLORING_LEMMA_OUTPUT_ROLE,
            TOTAL_COLORING_LEMMA_MEDIA_TYPE,
        )
    elif stage == SKEPTIC_STAGE:
        role, media_type = (
            TOTAL_COLORING_SKEPTIC_OUTPUT_ROLE,
            TOTAL_COLORING_SKEPTIC_MEDIA_TYPE,
        )
    else:
        raise TotalColoringTheoremError("theorem output stage is unsupported")
    return (CodexOutputRoleSpec(role, 1, 1, (media_type,)),)


def _lemma_instruction(task: TotalColoringLemmaTask) -> str:
    focus = (
        ""
        if task.campaign_objective is None
        else (
            "Your exact campaign objective is: "
            f"{task.campaign_objective!r}. Concentrate specifically on the "
            "configuration kind "
            f"{task.configuration_kind_focus!r}; do not substitute a neighboring "
            "local configuration or a broader generic goal. "
        )
    )
    return (
        "Develop one reusable recoloring or extension lemma relevant to the "
        "maximum-degree-six Total Coloring target. "
        f"{focus}The exact target snapshot "
        "and all checked finite-instance recoloring handoffs named by the task "
        "are supplied as contexts. Each handoff embeds the exact graph, direct "
        "certificate, checked-candidate record, and typed vertex-star partial-"
        "extension obligations. Inspect those exact local configurations and "
        "their boundary/extension assignments rather than relying only on "
        "palette summaries. The task binds the obligation digests "
        f"{task.source_extension_obligation_payload_digests!r}. Research "
        "existing total-coloring methods "
        "online when useful, cite them inside the mechanism, and distinguish "
        "known results from your proposal. Generalize from the checked local "
        "extension witnesses; do not claim the finite examples prove a "
        "universal lemma.\n\n"
        f"Create exactly outputs/{TOTAL_COLORING_LEMMA_OUTPUT_PATH} with role "
        f"{TOTAL_COLORING_LEMMA_OUTPUT_ROLE!r} and media type "
        f"{TOTAL_COLORING_LEMMA_MEDIA_TYPE!r}. Emit one canonical "
        "TotalColoringLemmaCandidate JSON object. The only permitted top-level "
        "keys are "
        f"{tuple(sorted(TotalColoringLemmaCandidate._FIELDS))!r}. The task-only "
        "source_extension_obligation_payload_digests field must not appear in "
        "the output, and no additional keys are allowed. Set "
        "task_payload_digest to "
        f"{task.payload_digest!r}; copy source_handoff_payload_digests exactly. "
        "candidate_id must match the exact token pattern "
        "[a-z][a-z0-9_.:/@+-]{0,127}. hypotheses and proof_obligations "
        "must each contain 1 through 64 unique strings; every array string "
        "must be nonempty, trimmed, NUL-free, and at most 4096 UTF-8 bytes. "
        "conclusion must be nonempty, trimmed, NUL-free, and at most 16384 "
        "UTF-8 bytes; mechanism has the same rules with a 65536-byte cap. "
        "schema_version 1; authority_effect 'none'; closure_created false; "
        "authoritative_status_created false; and the exact profile "
        f"{_LEMMA_PROFILE!r}. Serialize sorted/compact UTF-8 with no trailing "
        "newline. This is a structured research proposal, not a proof."
    )


def _skeptic_instruction(task: TotalColoringSkepticTask) -> str:
    focus = (
        ""
        if task.campaign_objective is None
        else (
            "The proposal was commissioned for the exact campaign objective "
            f"{task.campaign_objective!r} and configuration kind "
            f"{task.configuration_kind_focus!r}. Explicitly audit whether the "
            "lemma actually addresses that focus, including any hypothesis or "
            "mechanism that quietly shifts to a different configuration. "
        )
    )
    return (
        "Audit and stress-test the exact structured recoloring-lemma candidate "
        "named by this task against the target snapshot and checked handoff "
        f"contexts. {focus}Audit the embedded exact graphs, certificates, partial-"
        "coloring identities, and local boundary/extension assignments bound "
        f"by {task.source_extension_obligation_payload_digests!r}. Search for "
        "missing hypotheses, circularity, known "
        "counterexamples, and failures to generalize beyond sampled graphs. "
        "You receive no free-form predecessor memo: only canonical, "
        "coordinator-checked structured records.\n\n"
        f"Create exactly outputs/{TOTAL_COLORING_SKEPTIC_OUTPUT_PATH} with role "
        f"{TOTAL_COLORING_SKEPTIC_OUTPUT_ROLE!r} and media type "
        f"{TOTAL_COLORING_SKEPTIC_MEDIA_TYPE!r}. Emit one canonical "
        "TotalColoringSkepticReport JSON object. The only permitted top-level "
        "keys are "
        f"{tuple(sorted(TotalColoringSkepticReport._FIELDS))!r}. Task-only "
        "source_handoff_payload_digests, "
        "source_extension_obligation_payload_digests, root_claim_digest, "
        "target_snapshot_digest, campaign_objective, and "
        "configuration_kind_focus fields must not appear in the output, and "
        "no additional keys are allowed. Set task_payload_digest to "
        f"{task.payload_digest!r} and lemma_candidate_payload_digest to "
        f"{task.lemma_candidate_payload_digest!r}. Disposition is only "
        "'blocked' or 'promising'—never 'proved' or 'clear'. Each of "
        "blocking_obligations, generalization_risks, and "
        "recommended_next_actions must be an array of at most 64 unique "
        "strings; every string must be nonempty, trimmed, NUL-free, and at "
        "most 4096 UTF-8 bytes. generalization_risks and "
        "recommended_next_actions must be nonempty; blocking_obligations must "
        "be nonempty when disposition is 'blocked' and may be empty only when "
        "it is 'promising'. Set schema_version 1, "
        "authority_effect 'none', closure_created false, "
        "authoritative_status_created false, and profile "
        f"{_SKEPTIC_PROFILE!r}. Serialize sorted/compact UTF-8 without a "
        "trailing newline."
    )


def _live_budget(
    *, max_wall_time_ms: int, max_tool_calls: int, max_network_requests: int
) -> ResearchResourceBudget:
    if (
        type(max_wall_time_ms) is not int
        or not 1 <= max_wall_time_ms <= 2 * 60 * 60 * 1000
        or type(max_tool_calls) is not int
        or not 1 <= max_tool_calls <= 4096
        or type(max_network_requests) is not int
        or not 1 <= max_network_requests <= 4096
    ):
        raise TotalColoringTheoremError("theorem route budget is outside its cap")
    return ResearchResourceBudget(
        max_output_blobs=2,
        max_output_blob_bytes=1024 * 1024,
        max_total_output_bytes=2 * 1024 * 1024,
        max_wall_time_ms=max_wall_time_ms,
        max_peak_memory_bytes=4 << 30,
        max_tool_calls=max_tool_calls,
        max_network_requests=max_network_requests,
    )


@dataclass(frozen=True, slots=True)
class TotalColoringTheoremRoute:
    stage: str
    strategy_id: str
    worker_identity_digest: str
    checker_identity_digest: str
    instruction: str
    budget: ResearchResourceBudget
    tool_policy: ResearchToolPolicy
    network_policy: ResearchNetworkPolicy

    def __post_init__(self) -> None:
        if self.stage not in _STAGES:
            raise TotalColoringTheoremError("theorem route stage is unsupported")
        if type(self.strategy_id) is not str or _TOKEN.fullmatch(self.strategy_id) is None:
            raise TotalColoringTheoremError("theorem route strategy is invalid")
        _digest(self.worker_identity_digest, label="theorem route worker")
        _digest(self.checker_identity_digest, label="theorem route checker")
        _text(self.instruction, label="theorem route instruction", maximum=128 * 1024)
        self.budget.__post_init__()
        self.tool_policy.__post_init__()
        self.network_policy.__post_init__()

    @classmethod
    def live_codex(
        cls,
        task: TotalColoringLemmaTask | TotalColoringSkepticTask,
        *,
        worker_identity_digest: str,
        strategy_id: str,
        boundary_manifest_digest: str,
        max_wall_time_ms: int = 60 * 60 * 1000,
        max_tool_calls: int = 256,
        max_network_requests: int = 256,
    ) -> "TotalColoringTheoremRoute":
        if type(task) is TotalColoringLemmaTask:
            stage, instruction = LEMMA_STAGE, _lemma_instruction(task)
        elif type(task) is TotalColoringSkepticTask:
            stage, instruction = SKEPTIC_STAGE, _skeptic_instruction(task)
        else:
            raise TotalColoringTheoremError("theorem route task has the wrong type")
        boundary = _digest(boundary_manifest_digest, label="Codex boundary manifest")
        sandbox = sha256_digest(
            canonical_json_bytes(
                {
                    "allowed_tools": list(_LIVE_TOOLS),
                    "boundary_manifest_digest": boundary,
                    "profile": "proofgraph.total-coloring/theorem-live-tools@1",
                    "stage": stage,
                }
            )
        )
        return cls(
            stage=stage,
            strategy_id=strategy_id,
            worker_identity_digest=_digest(
                worker_identity_digest, label="theorem route worker"
            ),
            checker_identity_digest=total_coloring_theorem_checker_identity(stage),
            instruction=instruction,
            budget=_live_budget(
                max_wall_time_ms=max_wall_time_ms,
                max_tool_calls=max_tool_calls,
                max_network_requests=max_network_requests,
            ),
            tool_policy=ResearchToolPolicy(sandbox, _LIVE_TOOLS),
            network_policy=ResearchNetworkPolicy(mode="unrestricted"),
        )

    def identity_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "budget": self.budget.to_dict(),
            "checker_identity_digest": self.checker_identity_digest,
            "instruction_digest": sha256_digest(self.instruction.encode("utf-8")),
            "network_policy": self.network_policy.to_dict(),
            "stage": self.stage,
            "strategy_id": self.strategy_id,
            "tool_policy": self.tool_policy.to_dict(),
            "worker_identity_digest": self.worker_identity_digest,
        }


@dataclass(frozen=True, slots=True)
class TotalColoringTheoremRouteTemplate:
    """A task-independent route that the adaptive adapter can instantiate."""

    stage: str
    strategy_id: str
    worker_identity_digest: str
    checker_identity_digest: str
    budget: ResearchResourceBudget
    tool_policy: ResearchToolPolicy
    network_policy: ResearchNetworkPolicy
    live_research: bool

    def __post_init__(self) -> None:
        if self.stage not in _STAGES:
            raise TotalColoringTheoremError("theorem route template stage is unsupported")
        if type(self.strategy_id) is not str or _TOKEN.fullmatch(self.strategy_id) is None:
            raise TotalColoringTheoremError("theorem route template strategy is invalid")
        _digest(self.worker_identity_digest, label="theorem template worker")
        if (
            self.checker_identity_digest
            != total_coloring_theorem_checker_identity(self.stage)
        ):
            raise TotalColoringTheoremError("theorem template checker changed")
        self.budget.__post_init__()
        self.tool_policy.__post_init__()
        self.network_policy.__post_init__()
        if type(self.live_research) is not bool:
            raise TotalColoringTheoremError("theorem template live flag is invalid")

    @classmethod
    def live_codex(
        cls,
        *,
        stage: str,
        worker_identity_digest: str,
        strategy_id: str,
        boundary_manifest_digest: str,
        max_wall_time_ms: int = 60 * 60 * 1000,
        max_tool_calls: int = 256,
        max_network_requests: int = 256,
    ) -> "TotalColoringTheoremRouteTemplate":
        if stage not in _STAGES:
            raise TotalColoringTheoremError("theorem template stage is unsupported")
        boundary = _digest(boundary_manifest_digest, label="Codex boundary manifest")
        sandbox = sha256_digest(
            canonical_json_bytes(
                {
                    "allowed_tools": list(_LIVE_TOOLS),
                    "boundary_manifest_digest": boundary,
                    "profile": "proofgraph.total-coloring/theorem-live-tools@1",
                    "stage": stage,
                }
            )
        )
        return cls(
            stage=stage,
            strategy_id=strategy_id,
            worker_identity_digest=_digest(
                worker_identity_digest, label="theorem template worker"
            ),
            checker_identity_digest=total_coloring_theorem_checker_identity(stage),
            budget=_live_budget(
                max_wall_time_ms=max_wall_time_ms,
                max_tool_calls=max_tool_calls,
                max_network_requests=max_network_requests,
            ),
            tool_policy=ResearchToolPolicy(sandbox, _LIVE_TOOLS),
            network_policy=ResearchNetworkPolicy(mode="unrestricted"),
            live_research=True,
        )

    def for_task(
        self, task: TotalColoringLemmaTask | TotalColoringSkepticTask
    ) -> TotalColoringTheoremRoute:
        self.__post_init__()
        if self.stage == LEMMA_STAGE and type(task) is TotalColoringLemmaTask:
            live_instruction = _lemma_instruction(task)
        elif self.stage == SKEPTIC_STAGE and type(task) is TotalColoringSkepticTask:
            live_instruction = _skeptic_instruction(task)
        else:
            raise TotalColoringTheoremError("theorem template received another task")
        instruction = (
            live_instruction
            if self.live_research or task.campaign_objective is not None
            else f"Return one exact structured Total Coloring {self.stage} record."
        )
        return TotalColoringTheoremRoute(
            stage=self.stage,
            strategy_id=self.strategy_id,
            worker_identity_digest=self.worker_identity_digest,
            checker_identity_digest=self.checker_identity_digest,
            instruction=instruction,
            budget=self.budget,
            tool_policy=self.tool_policy,
            network_policy=self.network_policy,
        )

    def identity_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "budget": self.budget.to_dict(),
            "checker_identity_digest": self.checker_identity_digest,
            "live_research": self.live_research,
            "network_policy": self.network_policy.to_dict(),
            "stage": self.stage,
            "strategy_id": self.strategy_id,
            "tool_policy": self.tool_policy.to_dict(),
            "worker_identity_digest": self.worker_identity_digest,
        }


def fixture_total_coloring_theorem_route(
    *, stage: str, worker_identity_digest: str
) -> TotalColoringTheoremRoute:
    if stage not in _STAGES:
        raise TotalColoringTheoremError("fixture theorem stage is unsupported")
    return TotalColoringTheoremRoute(
        stage=stage,
        strategy_id=f"fixture-total-coloring-{stage}-v1",
        worker_identity_digest=_digest(
            worker_identity_digest, label="fixture theorem worker"
        ),
        checker_identity_digest=total_coloring_theorem_checker_identity(stage),
        instruction=f"Return one exact structured Total Coloring {stage} record.",
        budget=ResearchResourceBudget(
            max_output_blobs=1,
            max_output_blob_bytes=1024 * 1024,
            max_total_output_bytes=1024 * 1024,
            max_wall_time_ms=10_000,
            max_peak_memory_bytes=256 * 1024 * 1024,
            max_tool_calls=0,
            max_network_requests=0,
        ),
        tool_policy=ResearchToolPolicy(
            sha256_digest(f"total-coloring-{stage}-fixture".encode("ascii"))
        ),
        network_policy=ResearchNetworkPolicy(),
    )


def fixture_total_coloring_theorem_route_template(
    *, stage: str, worker_identity_digest: str
) -> TotalColoringTheoremRouteTemplate:
    route = fixture_total_coloring_theorem_route(
        stage=stage, worker_identity_digest=worker_identity_digest
    )
    return TotalColoringTheoremRouteTemplate(
        stage=route.stage,
        strategy_id=route.strategy_id,
        worker_identity_digest=route.worker_identity_digest,
        checker_identity_digest=route.checker_identity_digest,
        budget=route.budget,
        tool_policy=route.tool_policy,
        network_policy=route.network_policy,
        live_research=False,
    )


def _blobs(values: tuple[tuple[str, bytes], ...]) -> tuple[ResearchOutputBlob, ...]:
    by_digest: dict[str, ResearchOutputBlob] = {}
    for media_type, payload in values:
        blob = ResearchOutputBlob.capture(media_type, payload)
        by_digest[blob.payload_digest] = blob
    return tuple(by_digest[key] for key in sorted(by_digest))


def _build_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    action_kind: str,
    capability: str,
    target_media_type: str,
    target_payload: bytes,
    contexts: tuple[tuple[str, bytes], ...],
    route: TotalColoringTheoremRoute,
    bundle_input_bytes: bool,
) -> ProposedResearchAction:
    _digest(frontier_digest, label="theorem action frontier")
    context_digests = tuple(sorted(sha256_digest(payload) for _, payload in contexts))
    if len(context_digests) != len(set(context_digests)):
        raise TotalColoringTheoremError("theorem action contexts collide")
    envelope = ResearchNodeEnvelope(
        node_id=(
            f"total-coloring-{route.stage}-{route.strategy_id}-"
            f"{sha256_digest(target_payload)[7:17]}"
        ),
        frontier_digest=frontier_digest,
        target_digest=sha256_digest(target_payload),
        context_digests=context_digests,
        instruction=route.instruction,
        budget=route.budget,
        tool_policy=route.tool_policy,
        network_policy=route.network_policy,
    )
    binding = ResearchActionBinding(
        node_envelope_digest=envelope.payload_digest,
        adapter_id=adapter_id,
        action_kind=action_kind,
        strategy_id=route.strategy_id,
        worker_identity_digest=route.worker_identity_digest,
        checker_capability=capability,
        checker_identity_digest=route.checker_identity_digest,
    ).with_digest()
    input_blobs = (
        _blobs(((target_media_type, target_payload), *contexts))
        if bundle_input_bytes
        else ()
    )
    return ProposedResearchAction(binding, envelope, input_blobs)


def build_total_coloring_lemma_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    task_payload: bytes,
    target_snapshot_payload: bytes,
    handoff_payloads: tuple[bytes, ...],
    route: TotalColoringTheoremRoute,
    bundle_input_bytes: bool = True,
) -> ProposedResearchAction:
    if route.stage != LEMMA_STAGE:
        raise TotalColoringTheoremError("lemma action route has another stage")
    task = TotalColoringLemmaTask.from_bytes(task_payload)
    if (
        task.campaign_objective is not None
        and route.instruction != _lemma_instruction(task)
    ):
        raise TotalColoringTheoremError("lemma route instruction crosswires task focus")
    expected = build_total_coloring_lemma_task(
        root_claim_digest=task.root_claim_digest,
        target_snapshot_payload=target_snapshot_payload,
        handoff_payloads=handoff_payloads,
        campaign_objective=task.campaign_objective,
        configuration_kind_focus=task.configuration_kind_focus,
    )
    if task != expected:
        raise TotalColoringTheoremError("lemma action inputs differ from task")
    contexts = (
        (TOTAL_COLORING_TARGET_CONTEXT_MEDIA_TYPE, target_snapshot_payload),
        *tuple(
            (TOTAL_COLORING_HANDOFF_CONTEXT_MEDIA_TYPE, payload)
            for payload in handoff_payloads
        ),
    )
    return _build_action(
        adapter_id=adapter_id,
        frontier_digest=frontier_digest,
        action_kind=TOTAL_COLORING_LEMMA_ACTION_KIND,
        capability=TOTAL_COLORING_LEMMA_CAPABILITY,
        target_media_type=TOTAL_COLORING_LEMMA_TASK_MEDIA_TYPE,
        target_payload=task_payload,
        contexts=contexts,
        route=route,
        bundle_input_bytes=bundle_input_bytes,
    )


def build_total_coloring_skeptic_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    task_payload: bytes,
    target_snapshot_payload: bytes,
    lemma_candidate_payload: bytes,
    handoff_payloads: tuple[bytes, ...],
    route: TotalColoringTheoremRoute,
    bundle_input_bytes: bool = True,
) -> ProposedResearchAction:
    if route.stage != SKEPTIC_STAGE:
        raise TotalColoringTheoremError("skeptic action route has another stage")
    task = TotalColoringSkepticTask.from_bytes(task_payload)
    if (
        task.campaign_objective is not None
        and route.instruction != _skeptic_instruction(task)
    ):
        raise TotalColoringTheoremError(
            "skeptic route instruction crosswires task focus"
        )
    expected = build_total_coloring_skeptic_task(
        root_claim_digest=task.root_claim_digest,
        target_snapshot_payload=target_snapshot_payload,
        lemma_candidate_payload=lemma_candidate_payload,
        handoff_payloads=handoff_payloads,
        campaign_objective=task.campaign_objective,
        configuration_kind_focus=task.configuration_kind_focus,
    )
    if task != expected:
        raise TotalColoringTheoremError("skeptic action inputs differ from task")
    contexts = (
        (TOTAL_COLORING_TARGET_CONTEXT_MEDIA_TYPE, target_snapshot_payload),
        (TOTAL_COLORING_LEMMA_MEDIA_TYPE, lemma_candidate_payload),
        *tuple(
            (TOTAL_COLORING_HANDOFF_CONTEXT_MEDIA_TYPE, payload)
            for payload in handoff_payloads
        ),
    )
    return _build_action(
        adapter_id=adapter_id,
        frontier_digest=frontier_digest,
        action_kind=TOTAL_COLORING_SKEPTIC_ACTION_KIND,
        capability=TOTAL_COLORING_SKEPTIC_CAPABILITY,
        target_media_type=TOTAL_COLORING_SKEPTIC_TASK_MEDIA_TYPE,
        target_payload=task_payload,
        contexts=contexts,
        route=route,
        bundle_input_bytes=bundle_input_bytes,
    )


def _inputs(
    envelope: ResearchNodeEnvelope, resolved_inputs: Mapping[str, bytes]
) -> dict[str, bytes]:
    required = {envelope.target_digest, *envelope.context_digests}
    if not isinstance(resolved_inputs, Mapping) or set(resolved_inputs) != required:
        raise TotalColoringTheoremError("theorem resolved inputs differ from envelope")
    result = dict(resolved_inputs)
    for digest_value, payload in result.items():
        if type(payload) is not bytes or sha256_digest(payload) != digest_value:
            raise TotalColoringTheoremError("theorem resolved input bytes changed")
    return result


def _single_output(
    submission: ResearchSubmission, media_type: str
) -> ResearchOutputBlob:
    matching = tuple(item for item in submission.outputs if item.media_type == media_type)
    other = tuple(item for item in submission.outputs if item.media_type != media_type)
    if len(matching) != 1 or any(
        item.media_type != CODEX_RUN_OBSERVATION_MEDIA_TYPE for item in other
    ):
        raise TotalColoringTheoremError("theorem output inventory changed")
    return matching[0]


class TotalColoringLemmaChecker:
    """Check canonical structure and causal input binding, not lemma truth."""

    interface_version = "research.checker/1"
    capability = TOTAL_COLORING_LEMMA_CAPABILITY

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            inputs = _inputs(envelope, resolved_inputs)
            task = TotalColoringLemmaTask.from_bytes(inputs[envelope.target_digest])
            target_payload = inputs[task.target_snapshot_digest]
            handoff_payloads = tuple(inputs[item] for item in task.source_handoff_payload_digests)
            if task != build_total_coloring_lemma_task(
                root_claim_digest=task.root_claim_digest,
                target_snapshot_payload=target_payload,
                handoff_payloads=handoff_payloads,
                campaign_objective=task.campaign_objective,
                configuration_kind_focus=task.configuration_kind_focus,
            ):
                raise TotalColoringTheoremError("lemma checker task changed")
            output = _single_output(submission, TOTAL_COLORING_LEMMA_MEDIA_TYPE)
            candidate = TotalColoringLemmaCandidate.from_bytes(output.payload)
            if (
                candidate.task_payload_digest != task.payload_digest
                or candidate.source_handoff_payload_digests
                != task.source_handoff_payload_digests
            ):
                raise TotalColoringTheoremError("lemma candidate causal binding changed")
        except (KeyError, TypeError, ValueError):
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("total-coloring-lemma-structure-invalid",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            (output.payload_digest,),
            ("total-coloring-lemma-structure-valid",),
        )


class TotalColoringSkepticChecker:
    """Check a skeptic report against an already structured lemma candidate."""

    interface_version = "research.checker/1"
    capability = TOTAL_COLORING_SKEPTIC_CAPABILITY

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            inputs = _inputs(envelope, resolved_inputs)
            task = TotalColoringSkepticTask.from_bytes(inputs[envelope.target_digest])
            target_payload = inputs[task.target_snapshot_digest]
            lemma_payload = inputs[task.lemma_candidate_payload_digest]
            handoff_payloads = tuple(inputs[item] for item in task.source_handoff_payload_digests)
            if task != build_total_coloring_skeptic_task(
                root_claim_digest=task.root_claim_digest,
                target_snapshot_payload=target_payload,
                lemma_candidate_payload=lemma_payload,
                handoff_payloads=handoff_payloads,
                campaign_objective=task.campaign_objective,
                configuration_kind_focus=task.configuration_kind_focus,
            ):
                raise TotalColoringTheoremError("skeptic checker task changed")
            output = _single_output(submission, TOTAL_COLORING_SKEPTIC_MEDIA_TYPE)
            report = TotalColoringSkepticReport.from_bytes(output.payload)
            if (
                report.task_payload_digest != task.payload_digest
                or report.lemma_candidate_payload_digest
                != task.lemma_candidate_payload_digest
            ):
                raise TotalColoringTheoremError("skeptic causal binding changed")
        except (KeyError, TypeError, ValueError):
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("total-coloring-skeptic-structure-invalid",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            (output.payload_digest,),
            ("total-coloring-skeptic-structure-valid",),
        )


__all__ = [
    "LEMMA_STAGE",
    "SKEPTIC_STAGE",
    "TOTAL_COLORING_LEMMA_ACTION_KIND",
    "TOTAL_COLORING_LEMMA_CAPABILITY",
    "TOTAL_COLORING_LEMMA_MEDIA_TYPE",
    "TOTAL_COLORING_LEMMA_OUTPUT_PATH",
    "TOTAL_COLORING_LEMMA_OUTPUT_ROLE",
    "TOTAL_COLORING_LEMMA_TASK_MEDIA_TYPE",
    "TOTAL_COLORING_SKEPTIC_ACTION_KIND",
    "TOTAL_COLORING_SKEPTIC_CAPABILITY",
    "TOTAL_COLORING_SKEPTIC_MEDIA_TYPE",
    "TOTAL_COLORING_SKEPTIC_OUTPUT_PATH",
    "TOTAL_COLORING_SKEPTIC_OUTPUT_ROLE",
    "TOTAL_COLORING_SKEPTIC_TASK_MEDIA_TYPE",
    "TotalColoringLemmaCandidate",
    "TotalColoringLemmaChecker",
    "TotalColoringLemmaTask",
    "TotalColoringSkepticChecker",
    "TotalColoringSkepticReport",
    "TotalColoringSkepticTask",
    "TotalColoringTheoremError",
    "TotalColoringTheoremRoute",
    "TotalColoringTheoremRouteTemplate",
    "build_total_coloring_lemma_action",
    "build_total_coloring_lemma_task",
    "build_total_coloring_skeptic_action",
    "build_total_coloring_skeptic_task",
    "fixture_total_coloring_theorem_route",
    "fixture_total_coloring_theorem_route_template",
    "total_coloring_theorem_checker_identity",
    "total_coloring_theorem_output_role_specs",
]
