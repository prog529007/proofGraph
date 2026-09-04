"""Authority-inert four-stage synthesis campaign for Total Coloring.

This is deliberately a target-specific research seam, not a theorem language
or a second generic campaign framework.  It imports exact checked handoffs and
structured lemma/skeptic records, freezes one campaign plan, and permits only
the following canonical causal chain::

    proposal -> independent critic 1 -> bound revision -> independent critic 2

Checkers establish canonical structure and exact predecessor identity.  They
do not validate the mathematical content and cannot create theorem authority.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
import re
from typing import Any, ClassVar, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.models import Artifact
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchSubmission,
    ResearchToolPolicy,
)
from proofgraph.storage import ContentAddressedStore
from proofgraph_graphs.wire import decode_canonical_object
from proofgraph_research.codex_executor import CODEX_RUN_OBSERVATION_MEDIA_TYPE
from proofgraph_research.codex_worker import (
    CODEX_COMMAND_TOOL,
    CODEX_FILE_CHANGE_TOOL,
    CODEX_WEB_SEARCH_TOOL,
    CodexOutputRoleSpec,
)
from proofgraph_research.components import (
    InProcessResearchExecutor,
    ResearchComponentRegistry,
)
from proofgraph_research.journal import ResearchCampaignSpec, ResearchInitialGraph
from proofgraph_research.models import (
    CheckedResearchAttempt,
    DerivedResearchDelta,
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCampaignLimits,
    ResearchCheckVerdict,
    ResearchGraphDelta,
    ResearchStateView,
)

from .research import TotalColoringRecoloringHandoff
from .theorem import TotalColoringLemmaCandidate, TotalColoringSkepticReport


SYNTHESIS_PROPOSAL_STAGE: Final[str] = "proposal"
SYNTHESIS_CRITIC1_STAGE: Final[str] = "critic1"
SYNTHESIS_REVISION_STAGE: Final[str] = "revision"
SYNTHESIS_CRITIC2_STAGE: Final[str] = "critic2"
SYNTHESIS_STAGES: Final[tuple[str, ...]] = (
    SYNTHESIS_PROPOSAL_STAGE,
    SYNTHESIS_CRITIC1_STAGE,
    SYNTHESIS_REVISION_STAGE,
    SYNTHESIS_CRITIC2_STAGE,
)

TOTAL_COLORING_SYNTHESIS_ADAPTER_ID: Final[str] = (
    "total-coloring-theorem-synthesis"
)
TOTAL_COLORING_SYNTHESIS_DOMAIN_PACK: Final[str] = (
    "proofgraph.total-coloring-synthesis-poc@1"
)
TOTAL_COLORING_SYNTHESIS_PROPOSAL_ACTION_KIND: Final[str] = (
    "total-coloring-synthesis-proposal"
)
TOTAL_COLORING_SYNTHESIS_CRITIC1_ACTION_KIND: Final[str] = (
    "total-coloring-synthesis-critic1"
)
TOTAL_COLORING_SYNTHESIS_REVISION_ACTION_KIND: Final[str] = (
    "total-coloring-synthesis-revision"
)
TOTAL_COLORING_SYNTHESIS_CRITIC2_ACTION_KIND: Final[str] = (
    "total-coloring-synthesis-critic2"
)

TOTAL_COLORING_SYNTHESIS_PLAN_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.total-coloring-synthesis-plan+json"
)
TOTAL_COLORING_SYNTHESIS_TASK_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.total-coloring-synthesis-task+json"
)
TOTAL_COLORING_SYNTHESIS_HANDOFF_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.total-coloring-recoloring-handoff+json"
)
TOTAL_COLORING_SYNTHESIS_LEMMA_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.total-coloring-lemma-candidate+json"
)
TOTAL_COLORING_SYNTHESIS_SKEPTIC_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.total-coloring-skeptic-report+json"
)
TOTAL_COLORING_SYNTHESIS_PROPOSAL_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.total-coloring-synthesis-proposal+json"
)
TOTAL_COLORING_SYNTHESIS_CRITIQUE_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.total-coloring-synthesis-critique+json"
)
TOTAL_COLORING_SYNTHESIS_REVISION_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.total-coloring-synthesis-revision+json"
)

TOTAL_COLORING_SYNTHESIS_PROPOSAL_OUTPUT_ROLE: Final[str] = (
    "total_coloring_synthesis_proposal"
)
TOTAL_COLORING_SYNTHESIS_CRITIC1_OUTPUT_ROLE: Final[str] = (
    "total_coloring_synthesis_critic1"
)
TOTAL_COLORING_SYNTHESIS_REVISION_OUTPUT_ROLE: Final[str] = (
    "total_coloring_synthesis_revision"
)
TOTAL_COLORING_SYNTHESIS_CRITIC2_OUTPUT_ROLE: Final[str] = (
    "total_coloring_synthesis_critic2"
)

TOTAL_COLORING_SYNTHESIS_PROPOSAL_OUTPUT_PATH: Final[str] = (
    "synthesis_proposal.json"
)
TOTAL_COLORING_SYNTHESIS_CRITIC1_OUTPUT_PATH: Final[str] = "critic1.json"
TOTAL_COLORING_SYNTHESIS_REVISION_OUTPUT_PATH: Final[str] = "revision.json"
TOTAL_COLORING_SYNTHESIS_CRITIC2_OUTPUT_PATH: Final[str] = "critic2.json"

_ACTION_KIND = {
    SYNTHESIS_PROPOSAL_STAGE: TOTAL_COLORING_SYNTHESIS_PROPOSAL_ACTION_KIND,
    SYNTHESIS_CRITIC1_STAGE: TOTAL_COLORING_SYNTHESIS_CRITIC1_ACTION_KIND,
    SYNTHESIS_REVISION_STAGE: TOTAL_COLORING_SYNTHESIS_REVISION_ACTION_KIND,
    SYNTHESIS_CRITIC2_STAGE: TOTAL_COLORING_SYNTHESIS_CRITIC2_ACTION_KIND,
}
_CAPABILITY = {
    stage: f"total-coloring-synthesis-{stage}-structure"
    for stage in SYNTHESIS_STAGES
}
_OUTPUT_MEDIA_TYPE = {
    SYNTHESIS_PROPOSAL_STAGE: TOTAL_COLORING_SYNTHESIS_PROPOSAL_MEDIA_TYPE,
    SYNTHESIS_CRITIC1_STAGE: TOTAL_COLORING_SYNTHESIS_CRITIQUE_MEDIA_TYPE,
    SYNTHESIS_REVISION_STAGE: TOTAL_COLORING_SYNTHESIS_REVISION_MEDIA_TYPE,
    SYNTHESIS_CRITIC2_STAGE: TOTAL_COLORING_SYNTHESIS_CRITIQUE_MEDIA_TYPE,
}
_OUTPUT_ROLE = {
    SYNTHESIS_PROPOSAL_STAGE: TOTAL_COLORING_SYNTHESIS_PROPOSAL_OUTPUT_ROLE,
    SYNTHESIS_CRITIC1_STAGE: TOTAL_COLORING_SYNTHESIS_CRITIC1_OUTPUT_ROLE,
    SYNTHESIS_REVISION_STAGE: TOTAL_COLORING_SYNTHESIS_REVISION_OUTPUT_ROLE,
    SYNTHESIS_CRITIC2_STAGE: TOTAL_COLORING_SYNTHESIS_CRITIC2_OUTPUT_ROLE,
}
_OUTPUT_PATH = {
    SYNTHESIS_PROPOSAL_STAGE: TOTAL_COLORING_SYNTHESIS_PROPOSAL_OUTPUT_PATH,
    SYNTHESIS_CRITIC1_STAGE: TOTAL_COLORING_SYNTHESIS_CRITIC1_OUTPUT_PATH,
    SYNTHESIS_REVISION_STAGE: TOTAL_COLORING_SYNTHESIS_REVISION_OUTPUT_PATH,
    SYNTHESIS_CRITIC2_STAGE: TOTAL_COLORING_SYNTHESIS_CRITIC2_OUTPUT_PATH,
}

_PLAN_PROFILE = "proofgraph.targets/TotalColoringSynthesisPlan@1"
_TASK_PROFILE = "proofgraph.targets/TotalColoringSynthesisStageTask@1"
_PROPOSAL_PROFILE = "proofgraph.targets/TotalColoringSynthesisProposal@1"
_CRITIQUE_PROFILE = "proofgraph.targets/TotalColoringSynthesisCritique@1"
_REVISION_PROFILE = "proofgraph.targets/TotalColoringSynthesisRevision@1"

_PLAN_ARTIFACT_KIND = "proofgraph.research/TotalColoringSynthesisPlan@1"
_HANDOFF_ARTIFACT_KIND = "proofgraph.research/TotalColoringHandoffImport@1"
_LEMMA_ARTIFACT_KIND = "proofgraph.research/TotalColoringLemmaImport@1"
_SKEPTIC_ARTIFACT_KIND = "proofgraph.research/TotalColoringSkepticImport@1"
_REVISION_IMPORT_ARTIFACT_KIND = (
    "proofgraph.research/TotalColoringSynthesisRevisionImport@1"
)
_CRITIQUE_IMPORT_ARTIFACT_KIND = (
    "proofgraph.research/TotalColoringSynthesisCritiqueImport@1"
)
_PROPOSAL_ARTIFACT_KIND = "proofgraph.research/TotalColoringSynthesisProposal@1"
_CRITIC1_ARTIFACT_KIND = "proofgraph.research/TotalColoringSynthesisCriticOne@1"
_REVISION_ARTIFACT_KIND = "proofgraph.research/TotalColoringSynthesisRevision@1"
_CRITIC2_ARTIFACT_KIND = "proofgraph.research/TotalColoringSynthesisCriticTwo@1"
_STAGE_ARTIFACT_KIND = {
    SYNTHESIS_PROPOSAL_STAGE: _PROPOSAL_ARTIFACT_KIND,
    SYNTHESIS_CRITIC1_STAGE: _CRITIC1_ARTIFACT_KIND,
    SYNTHESIS_REVISION_STAGE: _REVISION_ARTIFACT_KIND,
    SYNTHESIS_CRITIC2_STAGE: _CRITIC2_ARTIFACT_KIND,
}

_TOKEN = re.compile(r"\A[a-z][a-z0-9_.:/@+-]{0,127}\Z")
_LIVE_TOOLS = tuple(
    sorted((CODEX_COMMAND_TOOL, CODEX_FILE_CHANGE_TOOL, CODEX_WEB_SEARCH_TOOL))
)


class TotalColoringSynthesisError(ValueError):
    """One synthesis record, route, or causal transition is malformed."""


def _digest(value: object, *, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise TotalColoringSynthesisError(
            f"{label} must be a canonical digest"
        ) from exc


def _token(value: object, *, label: str) -> str:
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        raise TotalColoringSynthesisError(f"{label} must be a lowercase token")
    return value


def _text(value: object, *, label: str, maximum: int = 64 * 1024) -> str:
    if (
        type(value) is not str
        or not value
        or value.strip() != value
        or "\x00" in value
        or len(value.encode("utf-8")) > maximum
    ):
        raise TotalColoringSynthesisError(f"{label} must be bounded trimmed text")
    return value


def _text_tuple(value: object, *, label: str, nonempty: bool) -> tuple[str, ...]:
    if type(value) is not tuple or (nonempty and not value) or len(value) > 128:
        raise TotalColoringSynthesisError(f"{label} must be a bounded tuple")
    result = tuple(
        _text(item, label=f"{label}[{index}]", maximum=4096)
        for index, item in enumerate(value)
    )
    if len(set(result)) != len(result):
        raise TotalColoringSynthesisError(f"{label} contains duplicates")
    return result


def _digest_tuple(value: object, *, label: str, nonempty: bool) -> tuple[str, ...]:
    if type(value) is not tuple or (nonempty and not value) or len(value) > 4096:
        raise TotalColoringSynthesisError(f"{label} must be a bounded digest tuple")
    result = tuple(
        _digest(item, label=f"{label}[{index}]")
        for index, item in enumerate(value)
    )
    if result != tuple(sorted(set(result))):
        raise TotalColoringSynthesisError(f"{label} must be sorted and unique")
    return result


def _exact_dict(value: object, fields: frozenset[str], *, label: str) -> dict[str, Any]:
    if type(value) is not dict or frozenset(value) != fields:
        raise TotalColoringSynthesisError(f"{label} has inexact fields")
    if any(type(key) is not str for key in value):
        raise TotalColoringSynthesisError(f"{label} has a non-text key")
    return value


def _json_text_tuple(value: object, *, label: str, nonempty: bool) -> tuple[str, ...]:
    if type(value) is not list:
        raise TotalColoringSynthesisError(f"{label} must be an array")
    return _text_tuple(tuple(value), label=label, nonempty=nonempty)


def _json_digest_tuple(value: object, *, label: str, nonempty: bool) -> tuple[str, ...]:
    if type(value) is not list:
        raise TotalColoringSynthesisError(f"{label} must be an array")
    return _digest_tuple(tuple(value), label=label, nonempty=nonempty)


def _optional_digest(value: object, *, label: str) -> str | None:
    return None if value is None else _digest(value, label=label)


def _authority_constants(
    *,
    profile: object,
    expected_profile: str,
    schema_version: object,
    authority_effect: object,
    closure_created: object,
    authoritative_status_created: object,
) -> None:
    if (
        profile != expected_profile
        or schema_version != 1
        or authority_effect != "none"
        or closure_created is not False
        or authoritative_status_created is not False
    ):
        raise TotalColoringSynthesisError(
            "synthesis authority/profile constants changed"
        )


@dataclass(frozen=True, slots=True)
class TotalColoringSynthesisPlan:
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authoritative_status_created",
            "authority_effect",
            "campaign_id",
            "closure_created",
            "objective",
            "profile",
            "required_nonclaims",
            "required_synthesis_questions",
            "root_claim_digest",
            "schema_version",
            "target_snapshot_digest",
        }
    )

    campaign_id: str
    root_claim_digest: str
    target_snapshot_digest: str
    objective: str
    required_synthesis_questions: tuple[str, ...]
    required_nonclaims: tuple[str, ...]
    profile: str = _PLAN_PROFILE
    schema_version: int = 1
    authority_effect: str = "none"
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        _token(self.campaign_id, label="synthesis campaign id")
        _digest(self.root_claim_digest, label="synthesis root claim")
        _digest(self.target_snapshot_digest, label="synthesis target snapshot")
        _text(self.objective, label="synthesis objective")
        _text_tuple(
            self.required_synthesis_questions,
            label="required synthesis questions",
            nonempty=True,
        )
        nonclaims = _text_tuple(
            self.required_nonclaims,
            label="required synthesis nonclaims",
            nonempty=True,
        )
        if not any("finite" in item.lower() and "proof" in item.lower() for item in nonclaims):
            raise TotalColoringSynthesisError(
                "synthesis plan must disclaim finite evidence as universal proof"
            )
        _authority_constants(
            profile=self.profile,
            expected_profile=_PLAN_PROFILE,
            schema_version=self.schema_version,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authoritative_status_created": self.authoritative_status_created,
            "authority_effect": self.authority_effect,
            "campaign_id": self.campaign_id,
            "closure_created": self.closure_created,
            "objective": self.objective,
            "profile": self.profile,
            "required_nonclaims": list(self.required_nonclaims),
            "required_synthesis_questions": list(
                self.required_synthesis_questions
            ),
            "root_claim_digest": self.root_claim_digest,
            "schema_version": self.schema_version,
            "target_snapshot_digest": self.target_snapshot_digest,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TotalColoringSynthesisPlan":
        raw = _exact_dict(
            decode_canonical_object(payload, label="TotalColoringSynthesisPlan"),
            cls._FIELDS,
            label="TotalColoringSynthesisPlan",
        )
        result = cls(
            campaign_id=raw["campaign_id"],
            root_claim_digest=raw["root_claim_digest"],
            target_snapshot_digest=raw["target_snapshot_digest"],
            objective=raw["objective"],
            required_synthesis_questions=_json_text_tuple(
                raw["required_synthesis_questions"],
                label="required_synthesis_questions",
                nonempty=True,
            ),
            required_nonclaims=_json_text_tuple(
                raw["required_nonclaims"],
                label="required_nonclaims",
                nonempty=True,
            ),
            profile=raw["profile"],
            schema_version=raw["schema_version"],
            authority_effect=raw["authority_effect"],
            closure_created=raw["closure_created"],
            authoritative_status_created=raw["authoritative_status_created"],
        )
        if result.to_bytes() != payload:
            raise TotalColoringSynthesisError("synthesis plan is not canonical")
        return result


@dataclass(frozen=True, slots=True)
class TotalColoringSynthesisStageTask:
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "critic1_payload_digest",
            "imported_source_payload_digests",
            "objective_plan_payload_digest",
            "profile",
            "proposal_payload_digest",
            "revision_payload_digest",
            "schema_version",
            "stage",
        }
    )

    stage: str
    objective_plan_payload_digest: str
    imported_source_payload_digests: tuple[str, ...]
    proposal_payload_digest: str | None = None
    critic1_payload_digest: str | None = None
    revision_payload_digest: str | None = None
    profile: str = _TASK_PROFILE
    schema_version: int = 1

    def __post_init__(self) -> None:
        if self.stage not in SYNTHESIS_STAGES:
            raise TotalColoringSynthesisError("synthesis task stage is unsupported")
        _digest(self.objective_plan_payload_digest, label="synthesis plan digest")
        _digest_tuple(
            self.imported_source_payload_digests,
            label="imported source digests",
            nonempty=True,
        )
        proposal = _optional_digest(
            self.proposal_payload_digest, label="synthesis proposal digest"
        )
        critic1 = _optional_digest(
            self.critic1_payload_digest, label="synthesis critic1 digest"
        )
        revision = _optional_digest(
            self.revision_payload_digest, label="synthesis revision digest"
        )
        expected_presence = {
            SYNTHESIS_PROPOSAL_STAGE: (False, False, False),
            SYNTHESIS_CRITIC1_STAGE: (True, False, False),
            SYNTHESIS_REVISION_STAGE: (True, True, False),
            SYNTHESIS_CRITIC2_STAGE: (True, True, True),
        }[self.stage]
        if tuple(item is not None for item in (proposal, critic1, revision)) != expected_presence:
            raise TotalColoringSynthesisError(
                "synthesis task upstream inventory does not match its stage"
            )
        if self.profile != _TASK_PROFILE or self.schema_version != 1:
            raise TotalColoringSynthesisError("synthesis task profile is unsupported")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "critic1_payload_digest": self.critic1_payload_digest,
            "imported_source_payload_digests": list(
                self.imported_source_payload_digests
            ),
            "objective_plan_payload_digest": self.objective_plan_payload_digest,
            "profile": self.profile,
            "proposal_payload_digest": self.proposal_payload_digest,
            "revision_payload_digest": self.revision_payload_digest,
            "schema_version": self.schema_version,
            "stage": self.stage,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TotalColoringSynthesisStageTask":
        raw = _exact_dict(
            decode_canonical_object(
                payload, label="TotalColoringSynthesisStageTask"
            ),
            cls._FIELDS,
            label="TotalColoringSynthesisStageTask",
        )
        result = cls(
            stage=raw["stage"],
            objective_plan_payload_digest=raw["objective_plan_payload_digest"],
            imported_source_payload_digests=_json_digest_tuple(
                raw["imported_source_payload_digests"],
                label="imported_source_payload_digests",
                nonempty=True,
            ),
            proposal_payload_digest=_optional_digest(
                raw["proposal_payload_digest"], label="proposal_payload_digest"
            ),
            critic1_payload_digest=_optional_digest(
                raw["critic1_payload_digest"], label="critic1_payload_digest"
            ),
            revision_payload_digest=_optional_digest(
                raw["revision_payload_digest"], label="revision_payload_digest"
            ),
            profile=raw["profile"],
            schema_version=raw["schema_version"],
        )
        if result.to_bytes() != payload:
            raise TotalColoringSynthesisError("synthesis task is not canonical")
        return result


@dataclass(frozen=True, slots=True)
class TotalColoringSynthesisProposal:
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authoritative_status_created",
            "authority_effect",
            "closure_created",
            "falsification_tests",
            "hypotheses",
            "imported_source_payload_digests",
            "objective_plan_payload_digest",
            "profile",
            "proof_obligations",
            "proposal_id",
            "proposed_statement",
            "schema_version",
            "synthesis_mechanism",
            "task_payload_digest",
        }
    )

    task_payload_digest: str
    objective_plan_payload_digest: str
    imported_source_payload_digests: tuple[str, ...]
    proposal_id: str
    proposed_statement: str
    hypotheses: tuple[str, ...]
    synthesis_mechanism: str
    proof_obligations: tuple[str, ...]
    falsification_tests: tuple[str, ...]
    profile: str = _PROPOSAL_PROFILE
    schema_version: int = 1
    authority_effect: str = "none"
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        _digest(self.task_payload_digest, label="proposal task digest")
        _digest(self.objective_plan_payload_digest, label="proposal plan digest")
        _digest_tuple(
            self.imported_source_payload_digests,
            label="proposal source imports",
            nonempty=True,
        )
        _token(self.proposal_id, label="synthesis proposal id")
        _text(self.proposed_statement, label="proposed statement")
        _text_tuple(self.hypotheses, label="proposal hypotheses", nonempty=True)
        _text(self.synthesis_mechanism, label="synthesis mechanism")
        _text_tuple(
            self.proof_obligations,
            label="proposal proof obligations",
            nonempty=True,
        )
        _text_tuple(
            self.falsification_tests,
            label="proposal falsification tests",
            nonempty=True,
        )
        _authority_constants(
            profile=self.profile,
            expected_profile=_PROPOSAL_PROFILE,
            schema_version=self.schema_version,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authoritative_status_created": self.authoritative_status_created,
            "authority_effect": self.authority_effect,
            "closure_created": self.closure_created,
            "falsification_tests": list(self.falsification_tests),
            "hypotheses": list(self.hypotheses),
            "imported_source_payload_digests": list(
                self.imported_source_payload_digests
            ),
            "objective_plan_payload_digest": self.objective_plan_payload_digest,
            "profile": self.profile,
            "proof_obligations": list(self.proof_obligations),
            "proposal_id": self.proposal_id,
            "proposed_statement": self.proposed_statement,
            "schema_version": self.schema_version,
            "synthesis_mechanism": self.synthesis_mechanism,
            "task_payload_digest": self.task_payload_digest,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TotalColoringSynthesisProposal":
        raw = _exact_dict(
            decode_canonical_object(
                payload, label="TotalColoringSynthesisProposal"
            ),
            cls._FIELDS,
            label="TotalColoringSynthesisProposal",
        )
        result = cls(
            task_payload_digest=raw["task_payload_digest"],
            objective_plan_payload_digest=raw["objective_plan_payload_digest"],
            imported_source_payload_digests=_json_digest_tuple(
                raw["imported_source_payload_digests"],
                label="imported_source_payload_digests",
                nonempty=True,
            ),
            proposal_id=raw["proposal_id"],
            proposed_statement=raw["proposed_statement"],
            hypotheses=_json_text_tuple(
                raw["hypotheses"], label="hypotheses", nonempty=True
            ),
            synthesis_mechanism=raw["synthesis_mechanism"],
            proof_obligations=_json_text_tuple(
                raw["proof_obligations"],
                label="proof_obligations",
                nonempty=True,
            ),
            falsification_tests=_json_text_tuple(
                raw["falsification_tests"],
                label="falsification_tests",
                nonempty=True,
            ),
            profile=raw["profile"],
            schema_version=raw["schema_version"],
            authority_effect=raw["authority_effect"],
            closure_created=raw["closure_created"],
            authoritative_status_created=raw["authoritative_status_created"],
        )
        if result.to_bytes() != payload:
            raise TotalColoringSynthesisError("synthesis proposal is not canonical")
        return result


@dataclass(frozen=True, slots=True)
class TotalColoringSynthesisCritique:
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authoritative_status_created",
            "authority_effect",
            "closure_created",
            "counterexample_searches",
            "critic_round",
            "disposition",
            "objections",
            "profile",
            "required_changes",
            "schema_version",
            "subject_payload_digest",
            "surviving_strengths",
            "task_payload_digest",
        }
    )

    task_payload_digest: str
    subject_payload_digest: str
    critic_round: int
    disposition: str
    objections: tuple[str, ...]
    counterexample_searches: tuple[str, ...]
    required_changes: tuple[str, ...]
    surviving_strengths: tuple[str, ...]
    profile: str = _CRITIQUE_PROFILE
    schema_version: int = 1
    authority_effect: str = "none"
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        _digest(self.task_payload_digest, label="critique task digest")
        _digest(self.subject_payload_digest, label="critique subject digest")
        if type(self.critic_round) is not int or self.critic_round not in (1, 2):
            raise TotalColoringSynthesisError("critic round must be one or two")
        if self.disposition not in ("blocked", "promising"):
            raise TotalColoringSynthesisError("critique disposition is unsupported")
        _text_tuple(self.objections, label="critique objections", nonempty=True)
        _text_tuple(
            self.counterexample_searches,
            label="critique counterexample searches",
            nonempty=True,
        )
        _text_tuple(
            self.required_changes,
            label="critique required changes",
            nonempty=self.disposition == "blocked",
        )
        _text_tuple(
            self.surviving_strengths,
            label="critique surviving strengths",
            nonempty=True,
        )
        _authority_constants(
            profile=self.profile,
            expected_profile=_CRITIQUE_PROFILE,
            schema_version=self.schema_version,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authoritative_status_created": self.authoritative_status_created,
            "authority_effect": self.authority_effect,
            "closure_created": self.closure_created,
            "counterexample_searches": list(self.counterexample_searches),
            "critic_round": self.critic_round,
            "disposition": self.disposition,
            "objections": list(self.objections),
            "profile": self.profile,
            "required_changes": list(self.required_changes),
            "schema_version": self.schema_version,
            "subject_payload_digest": self.subject_payload_digest,
            "surviving_strengths": list(self.surviving_strengths),
            "task_payload_digest": self.task_payload_digest,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TotalColoringSynthesisCritique":
        raw = _exact_dict(
            decode_canonical_object(
                payload, label="TotalColoringSynthesisCritique"
            ),
            cls._FIELDS,
            label="TotalColoringSynthesisCritique",
        )
        result = cls(
            task_payload_digest=raw["task_payload_digest"],
            subject_payload_digest=raw["subject_payload_digest"],
            critic_round=raw["critic_round"],
            disposition=raw["disposition"],
            objections=_json_text_tuple(
                raw["objections"], label="objections", nonempty=True
            ),
            counterexample_searches=_json_text_tuple(
                raw["counterexample_searches"],
                label="counterexample_searches",
                nonempty=True,
            ),
            required_changes=_json_text_tuple(
                raw["required_changes"],
                label="required_changes",
                nonempty=raw["disposition"] == "blocked",
            ),
            surviving_strengths=_json_text_tuple(
                raw["surviving_strengths"],
                label="surviving_strengths",
                nonempty=True,
            ),
            profile=raw["profile"],
            schema_version=raw["schema_version"],
            authority_effect=raw["authority_effect"],
            closure_created=raw["closure_created"],
            authoritative_status_created=raw["authoritative_status_created"],
        )
        if result.to_bytes() != payload:
            raise TotalColoringSynthesisError("synthesis critique is not canonical")
        return result


@dataclass(frozen=True, slots=True)
class TotalColoringSynthesisRevision:
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "addressed_objections",
            "authoritative_status_created",
            "authority_effect",
            "closure_created",
            "critic1_payload_digest",
            "falsification_tests",
            "hypotheses",
            "profile",
            "proposal_payload_digest",
            "remaining_obligations",
            "revised_mechanism",
            "revised_statement",
            "revision_id",
            "schema_version",
            "task_payload_digest",
        }
    )

    task_payload_digest: str
    proposal_payload_digest: str
    critic1_payload_digest: str
    revision_id: str
    revised_statement: str
    hypotheses: tuple[str, ...]
    revised_mechanism: str
    addressed_objections: tuple[str, ...]
    remaining_obligations: tuple[str, ...]
    falsification_tests: tuple[str, ...]
    profile: str = _REVISION_PROFILE
    schema_version: int = 1
    authority_effect: str = "none"
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        _digest(self.task_payload_digest, label="revision task digest")
        _digest(self.proposal_payload_digest, label="revision proposal digest")
        _digest(self.critic1_payload_digest, label="revision critic1 digest")
        _token(self.revision_id, label="synthesis revision id")
        _text(self.revised_statement, label="revised statement")
        _text_tuple(self.hypotheses, label="revision hypotheses", nonempty=True)
        _text(self.revised_mechanism, label="revised mechanism")
        _text_tuple(
            self.addressed_objections,
            label="addressed objections",
            nonempty=True,
        )
        _text_tuple(
            self.remaining_obligations,
            label="remaining obligations",
            nonempty=True,
        )
        _text_tuple(
            self.falsification_tests,
            label="revision falsification tests",
            nonempty=True,
        )
        _authority_constants(
            profile=self.profile,
            expected_profile=_REVISION_PROFILE,
            schema_version=self.schema_version,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "addressed_objections": list(self.addressed_objections),
            "authoritative_status_created": self.authoritative_status_created,
            "authority_effect": self.authority_effect,
            "closure_created": self.closure_created,
            "critic1_payload_digest": self.critic1_payload_digest,
            "falsification_tests": list(self.falsification_tests),
            "hypotheses": list(self.hypotheses),
            "profile": self.profile,
            "proposal_payload_digest": self.proposal_payload_digest,
            "remaining_obligations": list(self.remaining_obligations),
            "revised_mechanism": self.revised_mechanism,
            "revised_statement": self.revised_statement,
            "revision_id": self.revision_id,
            "schema_version": self.schema_version,
            "task_payload_digest": self.task_payload_digest,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TotalColoringSynthesisRevision":
        raw = _exact_dict(
            decode_canonical_object(
                payload, label="TotalColoringSynthesisRevision"
            ),
            cls._FIELDS,
            label="TotalColoringSynthesisRevision",
        )
        result = cls(
            task_payload_digest=raw["task_payload_digest"],
            proposal_payload_digest=raw["proposal_payload_digest"],
            critic1_payload_digest=raw["critic1_payload_digest"],
            revision_id=raw["revision_id"],
            revised_statement=raw["revised_statement"],
            hypotheses=_json_text_tuple(
                raw["hypotheses"], label="hypotheses", nonempty=True
            ),
            revised_mechanism=raw["revised_mechanism"],
            addressed_objections=_json_text_tuple(
                raw["addressed_objections"],
                label="addressed_objections",
                nonempty=True,
            ),
            remaining_obligations=_json_text_tuple(
                raw["remaining_obligations"],
                label="remaining_obligations",
                nonempty=True,
            ),
            falsification_tests=_json_text_tuple(
                raw["falsification_tests"],
                label="falsification_tests",
                nonempty=True,
            ),
            profile=raw["profile"],
            schema_version=raw["schema_version"],
            authority_effect=raw["authority_effect"],
            closure_created=raw["closure_created"],
            authoritative_status_created=raw["authoritative_status_created"],
        )
        if result.to_bytes() != payload:
            raise TotalColoringSynthesisError("synthesis revision is not canonical")
        return result


@dataclass(frozen=True, slots=True)
class _ValidatedSynthesisSources:
    payloads: tuple[bytes, ...]
    payload_digests: tuple[str, ...]
    source_kind: str


def _validated_source_payloads(
    source_payloads: tuple[bytes, ...],
) -> _ValidatedSynthesisSources:
    if type(source_payloads) is not tuple or not source_payloads:
        raise TotalColoringSynthesisError(
            "synthesis sources must be a nonempty tuple"
        )
    by_digest: dict[str, bytes] = {}
    decoded: list[tuple[str, object, str]] = []
    for index, payload in enumerate(source_payloads):
        if type(payload) is not bytes:
            raise TotalColoringSynthesisError(
                f"synthesis source[{index}] must be exact bytes"
            )
        digest = sha256_digest(payload)
        if digest in by_digest:
            raise TotalColoringSynthesisError("synthesis source bytes are duplicated")
        parsers = (
            ("handoff", TotalColoringRecoloringHandoff.from_bytes),
            ("lemma", TotalColoringLemmaCandidate.from_bytes),
            ("skeptic", TotalColoringSkepticReport.from_bytes),
            ("revision", TotalColoringSynthesisRevision.from_bytes),
            ("critique", TotalColoringSynthesisCritique.from_bytes),
        )
        matches: list[tuple[str, object]] = []
        for kind, parser in parsers:
            try:
                matches.append((kind, parser(payload)))
            except (TypeError, ValueError):
                continue
        if len(matches) != 1:
            raise TotalColoringSynthesisError(
                "synthesis source is not one exact supported typed record"
            )
        kind, record = matches[0]
        by_digest[digest] = payload
        decoded.append((kind, record, digest))

    kinds = {kind for kind, _record, _digest_value in decoded}
    if kinds <= {"handoff", "lemma", "skeptic"}:
        if kinds != {"handoff", "lemma", "skeptic"}:
            raise TotalColoringSynthesisError(
                "base synthesis sources need handoff, lemma, and skeptic records"
            )
        handoff_digests = {
            digest
            for kind, _record, digest in decoded
            if kind == "handoff"
        }
        lemma_digests = {
            digest
            for kind, _record, digest in decoded
            if kind == "lemma"
        }
        for kind, record, _digest_value in decoded:
            if kind == "lemma" and not set(
                record.source_handoff_payload_digests  # type: ignore[union-attr]
            ).issubset(handoff_digests):
                raise TotalColoringSynthesisError(
                    "imported lemma names an absent rich handoff"
                )
            if (
                kind == "skeptic"
                and record.lemma_candidate_payload_digest  # type: ignore[union-attr]
                not in lemma_digests
            ):
                raise TotalColoringSynthesisError(
                    "imported skeptic names an absent lemma"
                )
        source_kind = "checked-theorem-evidence"
    elif kinds <= {"revision", "critique"}:
        if kinds != {"revision", "critique"}:
            raise TotalColoringSynthesisError(
                "aggregate synthesis sources need revisions and critiques"
            )
        revision_digests = {
            digest
            for kind, _record, digest in decoded
            if kind == "revision"
        }
        for kind, record, _digest_value in decoded:
            if kind != "critique":
                continue
            critique = record
            if (
                critique.critic_round != 2  # type: ignore[union-attr]
                or critique.subject_payload_digest  # type: ignore[union-attr]
                not in revision_digests
            ):
                raise TotalColoringSynthesisError(
                    "aggregate source critique must be round two and bind a revision"
                )
        source_kind = "revised-synthesis-evidence"
    else:
        raise TotalColoringSynthesisError(
            "base and aggregate synthesis source families cannot be mixed"
        )

    ordered_digests = tuple(sorted(by_digest))
    return _ValidatedSynthesisSources(
        payloads=tuple(by_digest[digest] for digest in ordered_digests),
        payload_digests=ordered_digests,
        source_kind=source_kind,
    )


def _require_proposal_for_task(
    proposal_payload: bytes,
    expected_task: TotalColoringSynthesisStageTask,
) -> TotalColoringSynthesisProposal:
    proposal = TotalColoringSynthesisProposal.from_bytes(proposal_payload)
    if (
        proposal.task_payload_digest != expected_task.payload_digest
        or proposal.objective_plan_payload_digest
        != expected_task.objective_plan_payload_digest
        or proposal.imported_source_payload_digests
        != expected_task.imported_source_payload_digests
    ):
        raise TotalColoringSynthesisError(
            "synthesis proposal differs from its exact source task"
        )
    return proposal


def build_total_coloring_synthesis_stage_task(
    *,
    stage: str,
    objective_plan_payload: bytes,
    source_payloads: tuple[bytes, ...],
    proposal_payload: bytes | None = None,
    critic1_payload: bytes | None = None,
    revision_payload: bytes | None = None,
) -> TotalColoringSynthesisStageTask:
    """Build one exact stage target and replay every predecessor binding."""

    if type(objective_plan_payload) is not bytes:
        raise TotalColoringSynthesisError("synthesis plan input must be bytes")
    plan = TotalColoringSynthesisPlan.from_bytes(objective_plan_payload)
    sources = _validated_source_payloads(source_payloads)
    if stage not in SYNTHESIS_STAGES:
        raise TotalColoringSynthesisError("synthesis stage is unsupported")

    proposal: TotalColoringSynthesisProposal | None = None
    critic1: TotalColoringSynthesisCritique | None = None
    revision: TotalColoringSynthesisRevision | None = None
    proposal_task = TotalColoringSynthesisStageTask(
        stage=SYNTHESIS_PROPOSAL_STAGE,
        objective_plan_payload_digest=plan.payload_digest,
        imported_source_payload_digests=sources.payload_digests,
    )
    if stage != SYNTHESIS_PROPOSAL_STAGE:
        if type(proposal_payload) is not bytes:
            raise TotalColoringSynthesisError(
                "post-proposal stage requires exact proposal bytes"
            )
        proposal = _require_proposal_for_task(proposal_payload, proposal_task)
    elif any(item is not None for item in (proposal_payload, critic1_payload, revision_payload)):
        raise TotalColoringSynthesisError("proposal task cannot receive predecessors")

    critic1_task: TotalColoringSynthesisStageTask | None = None
    if stage in (SYNTHESIS_REVISION_STAGE, SYNTHESIS_CRITIC2_STAGE):
        if proposal is None or type(critic1_payload) is not bytes:
            raise TotalColoringSynthesisError(
                "revision path requires proposal and critic-one bytes"
            )
        critic1_task = TotalColoringSynthesisStageTask(
            stage=SYNTHESIS_CRITIC1_STAGE,
            objective_plan_payload_digest=plan.payload_digest,
            imported_source_payload_digests=sources.payload_digests,
            proposal_payload_digest=proposal.payload_digest,
        )
        critic1 = TotalColoringSynthesisCritique.from_bytes(critic1_payload)
        if (
            critic1.task_payload_digest != critic1_task.payload_digest
            or critic1.subject_payload_digest != proposal.payload_digest
            or critic1.critic_round != 1
        ):
            raise TotalColoringSynthesisError(
                "critic one differs from the exact proposal task"
            )
    elif stage == SYNTHESIS_CRITIC1_STAGE and any(
        item is not None for item in (critic1_payload, revision_payload)
    ):
        raise TotalColoringSynthesisError("critic one task has extra predecessors")

    if stage == SYNTHESIS_CRITIC2_STAGE:
        if (
            proposal is None
            or critic1 is None
            or critic1_task is None
            or type(revision_payload) is not bytes
        ):
            raise TotalColoringSynthesisError(
                "critic two requires proposal, critic one, and revision bytes"
            )
        revision_task = TotalColoringSynthesisStageTask(
            stage=SYNTHESIS_REVISION_STAGE,
            objective_plan_payload_digest=plan.payload_digest,
            imported_source_payload_digests=sources.payload_digests,
            proposal_payload_digest=proposal.payload_digest,
            critic1_payload_digest=critic1.payload_digest,
        )
        revision = TotalColoringSynthesisRevision.from_bytes(revision_payload)
        if (
            revision.task_payload_digest != revision_task.payload_digest
            or revision.proposal_payload_digest != proposal.payload_digest
            or revision.critic1_payload_digest != critic1.payload_digest
        ):
            raise TotalColoringSynthesisError(
                "revision differs from its exact proposal/critic task"
            )
    elif stage != SYNTHESIS_PROPOSAL_STAGE and stage != SYNTHESIS_CRITIC1_STAGE:
        if revision_payload is not None:
            raise TotalColoringSynthesisError("revision task cannot consume a revision")

    return TotalColoringSynthesisStageTask(
        stage=stage,
        objective_plan_payload_digest=plan.payload_digest,
        imported_source_payload_digests=sources.payload_digests,
        proposal_payload_digest=(
            None if proposal is None else proposal.payload_digest
        ),
        critic1_payload_digest=(None if critic1 is None else critic1.payload_digest),
        revision_payload_digest=(None if revision is None else revision.payload_digest),
    )


def total_coloring_synthesis_output_media_type(stage: str) -> str:
    try:
        return _OUTPUT_MEDIA_TYPE[stage]
    except KeyError as exc:
        raise TotalColoringSynthesisError("synthesis output stage is unsupported") from exc


def total_coloring_synthesis_output_role(stage: str) -> str:
    try:
        return _OUTPUT_ROLE[stage]
    except KeyError as exc:
        raise TotalColoringSynthesisError("synthesis output stage is unsupported") from exc


def total_coloring_synthesis_output_path(stage: str) -> str:
    try:
        return _OUTPUT_PATH[stage]
    except KeyError as exc:
        raise TotalColoringSynthesisError("synthesis output stage is unsupported") from exc


def total_coloring_synthesis_output_role_specs(
    stage: str,
) -> tuple[CodexOutputRoleSpec, ...]:
    return (
        CodexOutputRoleSpec(
            total_coloring_synthesis_output_role(stage),
            1,
            1,
            (total_coloring_synthesis_output_media_type(stage),),
        ),
    )


def total_coloring_synthesis_checker_identity(stage: str) -> str:
    if stage not in SYNTHESIS_STAGES:
        raise TotalColoringSynthesisError("synthesis checker stage is unsupported")
    directory = Path(__file__).parent
    return sha256_digest(
        canonical_json_bytes(
            {
                "profile": "proofgraph.total-coloring/synthesis-checker-closure@1",
                "sources": [
                    sha256_digest(Path(__file__).read_bytes()),
                    sha256_digest((directory / "research.py").read_bytes()),
                    sha256_digest((directory / "theorem.py").read_bytes()),
                ],
                "stage": stage,
            }
        )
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
        raise TotalColoringSynthesisError("live synthesis budget is outside its cap")
    return ResearchResourceBudget(
        max_output_blobs=2,
        max_output_blob_bytes=1024 * 1024,
        max_total_output_bytes=2 * 1024 * 1024,
        max_wall_time_ms=max_wall_time_ms,
        max_peak_memory_bytes=4 << 30,
        max_tool_calls=max_tool_calls,
        max_network_requests=max_network_requests,
    )


def _semantic_text_contract(*, maximum_utf8_bytes: int) -> dict[str, Any]:
    return {
        "minLength": 1,
        "type": "string",
        "x-forbidNul": True,
        "x-maxUtf8Bytes": maximum_utf8_bytes,
        "x-trimmed": True,
    }


def _semantic_text_array_contract(*, nonempty: bool) -> dict[str, Any]:
    return {
        "items": _semantic_text_contract(maximum_utf8_bytes=4096),
        "maxItems": 128,
        "minItems": 1 if nonempty else 0,
        "type": "array",
        "uniqueItems": True,
    }


def total_coloring_synthesis_output_contract(
    task: TotalColoringSynthesisStageTask,
) -> bytes:
    """Return the exact semantic JSON contract supplied to one live stage."""

    if type(task) is not TotalColoringSynthesisStageTask:
        raise TypeError("synthesis output contract requires an exact stage task")
    task.__post_init__()
    common: dict[str, dict[str, Any]] = {
        "authoritative_status_created": {"const": False},
        "authority_effect": {"const": "none"},
        "closure_created": {"const": False},
        "schema_version": {"const": 1},
        "task_payload_digest": {"const": task.payload_digest},
    }
    conditional: list[dict[str, Any]] = []
    if task.stage == SYNTHESIS_PROPOSAL_STAGE:
        record_name = "TotalColoringSynthesisProposal"
        expected_fields = TotalColoringSynthesisProposal._FIELDS
        properties: dict[str, dict[str, Any]] = {
            **common,
            "falsification_tests": _semantic_text_array_contract(nonempty=True),
            "hypotheses": _semantic_text_array_contract(nonempty=True),
            "imported_source_payload_digests": {
                "const": list(task.imported_source_payload_digests)
            },
            "objective_plan_payload_digest": {
                "const": task.objective_plan_payload_digest
            },
            "profile": {"const": _PROPOSAL_PROFILE},
            "proof_obligations": _semantic_text_array_contract(nonempty=True),
            "proposal_id": {
                "pattern": "^[a-z][a-z0-9_.:/@+-]{0,127}$",
                "type": "string",
            },
            "proposed_statement": _semantic_text_contract(
                maximum_utf8_bytes=64 * 1024
            ),
            "synthesis_mechanism": _semantic_text_contract(
                maximum_utf8_bytes=64 * 1024
            ),
        }
    elif task.stage in (SYNTHESIS_CRITIC1_STAGE, SYNTHESIS_CRITIC2_STAGE):
        record_name = "TotalColoringSynthesisCritique"
        expected_fields = TotalColoringSynthesisCritique._FIELDS
        round_number = 1 if task.stage == SYNTHESIS_CRITIC1_STAGE else 2
        subject_digest = (
            task.proposal_payload_digest
            if round_number == 1
            else task.revision_payload_digest
        )
        if subject_digest is None:
            raise TotalColoringSynthesisError(
                "synthesis critique contract has no exact subject"
            )
        properties = {
            **common,
            "counterexample_searches": _semantic_text_array_contract(nonempty=True),
            "critic_round": {"const": round_number},
            "disposition": {"enum": ["blocked", "promising"]},
            "objections": _semantic_text_array_contract(nonempty=True),
            "profile": {"const": _CRITIQUE_PROFILE},
            "required_changes": _semantic_text_array_contract(nonempty=False),
            "subject_payload_digest": {"const": subject_digest},
            "surviving_strengths": _semantic_text_array_contract(nonempty=True),
        }
        conditional = [
            {
                "if": {
                    "properties": {"disposition": {"const": "blocked"}},
                    "required": ["disposition"],
                },
                "then": {
                    "properties": {"required_changes": {"minItems": 1}}
                },
            }
        ]
    else:
        record_name = "TotalColoringSynthesisRevision"
        expected_fields = TotalColoringSynthesisRevision._FIELDS
        if (
            task.proposal_payload_digest is None
            or task.critic1_payload_digest is None
        ):
            raise TotalColoringSynthesisError(
                "synthesis revision contract has incomplete predecessors"
            )
        properties = {
            **common,
            "addressed_objections": _semantic_text_array_contract(nonempty=True),
            "critic1_payload_digest": {"const": task.critic1_payload_digest},
            "falsification_tests": _semantic_text_array_contract(nonempty=True),
            "hypotheses": _semantic_text_array_contract(nonempty=True),
            "profile": {"const": _REVISION_PROFILE},
            "proposal_payload_digest": {"const": task.proposal_payload_digest},
            "remaining_obligations": _semantic_text_array_contract(nonempty=True),
            "revised_mechanism": _semantic_text_contract(
                maximum_utf8_bytes=64 * 1024
            ),
            "revised_statement": _semantic_text_contract(
                maximum_utf8_bytes=64 * 1024
            ),
            "revision_id": {
                "pattern": "^[a-z][a-z0-9_.:/@+-]{0,127}$",
                "type": "string",
            },
        }
    if frozenset(properties) != expected_fields:
        raise TotalColoringSynthesisError(
            "synthesis output contract differs from its strict parser fields"
        )
    contract: dict[str, Any] = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "additionalProperties": False,
        "properties": properties,
        "required": sorted(expected_fields),
        "title": record_name,
        "type": "object",
        "x-canonicalSerialization": {
            "encoding": "utf-8",
            "keyOrder": "sorted",
            "separators": [",", ":"],
            "trailingNewline": False,
        },
        "x-causalBindings": {
            "critic1_payload_digest": task.critic1_payload_digest,
            "imported_source_payload_digests": list(
                task.imported_source_payload_digests
            ),
            "objective_plan_payload_digest": task.objective_plan_payload_digest,
            "proposal_payload_digest": task.proposal_payload_digest,
            "revision_payload_digest": task.revision_payload_digest,
            "stage": task.stage,
            "task_payload_digest": task.payload_digest,
        },
    }
    if conditional:
        contract["allOf"] = conditional
    return canonical_json_bytes(contract)


def _stage_instruction(task: TotalColoringSynthesisStageTask) -> str:
    common = (
        "The target is one immutable canonical synthesis task. The frozen plan, "
        "every exact typed source record, and every stage predecessor named by "
        "that task are supplied as digest-bound contexts. Do not use free-form "
        "predecessor prose or silently change the objective. Mathematical text "
        "you emit remains an authority-inert research proposal; finite examples, "
        "schema validation, and critic dispositions do not prove a theorem. "
    )
    if task.stage == SYNTHESIS_PROPOSAL_STAGE:
        specific = (
            "Synthesize one global reduction/reducible-configuration architecture "
            "from the exact sources. Separate observations, conjectural mechanism, "
            "proof obligations, and explicit falsification tests. Emit exactly the "
            "fields of TotalColoringSynthesisProposal. Copy task, plan, and source "
            "digests exactly."
        )
    elif task.stage in (SYNTHESIS_CRITIC1_STAGE, SYNTHESIS_CRITIC2_STAGE):
        round_number = 1 if task.stage == SYNTHESIS_CRITIC1_STAGE else 2
        subject = (
            task.proposal_payload_digest
            if round_number == 1
            else task.revision_payload_digest
        )
        specific = (
            f"Act as independent critic round {round_number}. Audit only subject "
            f"{subject!r}; search for missing hypotheses, circular reductions, "
            "uncovered configurations, and counterexamples. Emit exactly the "
            "fields of TotalColoringSynthesisCritique with the matching round, "
            "task digest, and subject digest. A disposition is only blocked or "
            "promising, never proved."
        )
    else:
        specific = (
            "Revise the exact proposal in direct response to exact critic one. "
            "Keep their payload digests, enumerate addressed objections, retain "
            "remaining obligations and falsification tests, and emit exactly the "
            "fields of TotalColoringSynthesisRevision."
        )
    contract = total_coloring_synthesis_output_contract(task).decode("utf-8")
    return (
        common
        + specific
        + f" Write exactly outputs/{total_coloring_synthesis_output_path(task.stage)} "
        + f"with role {total_coloring_synthesis_output_role(task.stage)!r}, media "
        + f"type {total_coloring_synthesis_output_media_type(task.stage)!r}, "
        + "canonical sorted compact UTF-8 JSON, and no trailing newline. Set "
        + "schema_version 1, authority_effect 'none', closure_created false, and "
        + "authoritative_status_created false. The payload itself (not the outer "
        + "worker manifest) must satisfy the exact contract between these literal "
        + "delimiters; do not copy contract metadata into the payload.\n"
        + "<semantic_output_contract>\n"
        + contract
        + "\n</semantic_output_contract>"
    )


@dataclass(frozen=True, slots=True)
class TotalColoringSynthesisRoute:
    stage: str
    strategy_id: str
    worker_identity_digest: str
    checker_identity_digest: str
    instruction: str
    budget: ResearchResourceBudget
    tool_policy: ResearchToolPolicy
    network_policy: ResearchNetworkPolicy

    def __post_init__(self) -> None:
        if self.stage not in SYNTHESIS_STAGES:
            raise TotalColoringSynthesisError("synthesis route stage is unsupported")
        _token(self.strategy_id, label="synthesis strategy id")
        _digest(self.worker_identity_digest, label="synthesis worker identity")
        if self.checker_identity_digest != total_coloring_synthesis_checker_identity(
            self.stage
        ):
            raise TotalColoringSynthesisError("synthesis checker identity changed")
        _text(self.instruction, label="synthesis instruction", maximum=128 * 1024)
        self.budget.__post_init__()
        self.tool_policy.__post_init__()
        self.network_policy.__post_init__()


@dataclass(frozen=True, slots=True)
class TotalColoringSynthesisRouteTemplate:
    stage: str
    strategy_id: str
    worker_identity_digest: str
    checker_identity_digest: str
    budget: ResearchResourceBudget
    tool_policy: ResearchToolPolicy
    network_policy: ResearchNetworkPolicy
    live_research: bool

    def __post_init__(self) -> None:
        if self.stage not in SYNTHESIS_STAGES:
            raise TotalColoringSynthesisError(
                "synthesis route-template stage is unsupported"
            )
        _token(self.strategy_id, label="synthesis template strategy")
        _digest(self.worker_identity_digest, label="synthesis template worker")
        if self.checker_identity_digest != total_coloring_synthesis_checker_identity(
            self.stage
        ):
            raise TotalColoringSynthesisError(
                "synthesis template checker identity changed"
            )
        self.budget.__post_init__()
        self.tool_policy.__post_init__()
        self.network_policy.__post_init__()
        if type(self.live_research) is not bool:
            raise TotalColoringSynthesisError("synthesis template live flag changed")

    @classmethod
    def live_codex(
        cls,
        *,
        stage: str,
        worker_identity_digest: str,
        strategy_id: str,
        boundary_manifest_digest: str,
        max_wall_time_ms: int = 45 * 60 * 1000,
        max_tool_calls: int = 64,
        max_network_requests: int = 64,
    ) -> "TotalColoringSynthesisRouteTemplate":
        if stage not in SYNTHESIS_STAGES:
            raise TotalColoringSynthesisError("live synthesis stage is unsupported")
        boundary = _digest(
            boundary_manifest_digest, label="synthesis boundary manifest"
        )
        sandbox = sha256_digest(
            canonical_json_bytes(
                {
                    "allowed_tools": list(_LIVE_TOOLS),
                    "boundary_manifest_digest": boundary,
                    "profile": "proofgraph.total-coloring/synthesis-live-tools@1",
                    "stage": stage,
                }
            )
        )
        return cls(
            stage=stage,
            strategy_id=strategy_id,
            worker_identity_digest=_digest(
                worker_identity_digest, label="synthesis live worker"
            ),
            checker_identity_digest=total_coloring_synthesis_checker_identity(stage),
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
        self, task: TotalColoringSynthesisStageTask
    ) -> TotalColoringSynthesisRoute:
        self.__post_init__()
        if type(task) is not TotalColoringSynthesisStageTask or task.stage != self.stage:
            raise TotalColoringSynthesisError(
                "synthesis template received another stage task"
            )
        task.__post_init__()
        instruction = (
            _stage_instruction(task)
            if self.live_research
            else f"Return one exact fixture synthesis {self.stage} record."
        )
        return TotalColoringSynthesisRoute(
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


def fixture_total_coloring_synthesis_route_template(
    *, stage: str, worker_identity_digest: str
) -> TotalColoringSynthesisRouteTemplate:
    if stage not in SYNTHESIS_STAGES:
        raise TotalColoringSynthesisError("fixture synthesis stage is unsupported")
    return TotalColoringSynthesisRouteTemplate(
        stage=stage,
        strategy_id=f"fixture-total-coloring-synthesis-{stage}-v1",
        worker_identity_digest=_digest(
            worker_identity_digest, label="fixture synthesis worker"
        ),
        checker_identity_digest=total_coloring_synthesis_checker_identity(stage),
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
            sha256_digest(f"synthesis-fixture-{stage}".encode("ascii"))
        ),
        network_policy=ResearchNetworkPolicy(),
        live_research=False,
    )


def _source_media_type(payload: bytes) -> str:
    parsers = (
        (
            TOTAL_COLORING_SYNTHESIS_HANDOFF_MEDIA_TYPE,
            TotalColoringRecoloringHandoff.from_bytes,
        ),
        (TOTAL_COLORING_SYNTHESIS_LEMMA_MEDIA_TYPE, TotalColoringLemmaCandidate.from_bytes),
        (TOTAL_COLORING_SYNTHESIS_SKEPTIC_MEDIA_TYPE, TotalColoringSkepticReport.from_bytes),
        (TOTAL_COLORING_SYNTHESIS_REVISION_MEDIA_TYPE, TotalColoringSynthesisRevision.from_bytes),
        (TOTAL_COLORING_SYNTHESIS_CRITIQUE_MEDIA_TYPE, TotalColoringSynthesisCritique.from_bytes),
    )
    matches: list[str] = []
    for media_type, parser in parsers:
        try:
            parser(payload)
        except (TypeError, ValueError):
            continue
        matches.append(media_type)
    if len(matches) != 1:
        raise TotalColoringSynthesisError("synthesis source media type is ambiguous")
    return matches[0]


def _input_blobs(
    entries: tuple[tuple[str, bytes], ...]
) -> tuple[ResearchOutputBlob, ...]:
    by_digest: dict[str, ResearchOutputBlob] = {}
    for media_type, payload in entries:
        blob = ResearchOutputBlob.capture(media_type, payload)
        previous = by_digest.get(blob.payload_digest)
        if previous is not None and previous != blob:
            raise TotalColoringSynthesisError(
                "one synthesis input digest has conflicting media"
            )
        by_digest[blob.payload_digest] = blob
    return tuple(by_digest[digest] for digest in sorted(by_digest))


def build_total_coloring_synthesis_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    task_payload: bytes,
    objective_plan_payload: bytes,
    source_payloads: tuple[bytes, ...],
    route: TotalColoringSynthesisRoute,
    proposal_payload: bytes | None = None,
    critic1_payload: bytes | None = None,
    revision_payload: bytes | None = None,
    bundle_input_bytes: bool = True,
) -> ProposedResearchAction:
    _token(adapter_id, label="synthesis adapter id")
    _digest(frontier_digest, label="synthesis frontier")
    task = TotalColoringSynthesisStageTask.from_bytes(task_payload)
    route.__post_init__()
    if route.stage != task.stage:
        raise TotalColoringSynthesisError("synthesis route differs from task stage")
    expected = build_total_coloring_synthesis_stage_task(
        stage=task.stage,
        objective_plan_payload=objective_plan_payload,
        source_payloads=source_payloads,
        proposal_payload=proposal_payload,
        critic1_payload=critic1_payload,
        revision_payload=revision_payload,
    )
    if expected != task:
        raise TotalColoringSynthesisError("synthesis action inputs differ from task")
    entries: list[tuple[str, bytes]] = [
        (TOTAL_COLORING_SYNTHESIS_TASK_MEDIA_TYPE, task_payload),
        (TOTAL_COLORING_SYNTHESIS_PLAN_MEDIA_TYPE, objective_plan_payload),
    ]
    entries.extend((_source_media_type(payload), payload) for payload in source_payloads)
    for media_type, payload in (
        (TOTAL_COLORING_SYNTHESIS_PROPOSAL_MEDIA_TYPE, proposal_payload),
        (TOTAL_COLORING_SYNTHESIS_CRITIQUE_MEDIA_TYPE, critic1_payload),
        (TOTAL_COLORING_SYNTHESIS_REVISION_MEDIA_TYPE, revision_payload),
    ):
        if payload is not None:
            entries.append((media_type, payload))
    blobs = _input_blobs(tuple(entries))
    context_digests = tuple(
        item.payload_digest
        for item in blobs
        if item.payload_digest != task.payload_digest
    )
    envelope = ResearchNodeEnvelope(
        node_id=(
            f"total-coloring-synthesis-{task.stage}-"
            f"{task.payload_digest[7:17]}"
        ),
        frontier_digest=frontier_digest,
        target_digest=task.payload_digest,
        context_digests=context_digests,
        instruction=route.instruction,
        budget=route.budget,
        tool_policy=route.tool_policy,
        network_policy=route.network_policy,
    )
    binding = ResearchActionBinding(
        node_envelope_digest=envelope.payload_digest,
        adapter_id=adapter_id,
        action_kind=_ACTION_KIND[task.stage],
        strategy_id=route.strategy_id,
        worker_identity_digest=route.worker_identity_digest,
        checker_capability=_CAPABILITY[task.stage],
        checker_identity_digest=route.checker_identity_digest,
    ).with_digest()
    return ProposedResearchAction(
        binding,
        envelope,
        blobs if bundle_input_bytes else (),
    )


def _exact_inputs(
    envelope: ResearchNodeEnvelope, resolved_inputs: Mapping[str, bytes]
) -> dict[str, bytes]:
    required = {envelope.target_digest, *envelope.context_digests}
    if not isinstance(resolved_inputs, Mapping) or set(resolved_inputs) != required:
        raise TotalColoringSynthesisError(
            "synthesis resolved inputs differ from the envelope"
        )
    result = dict(resolved_inputs)
    for digest_value, payload in result.items():
        if type(payload) is not bytes or sha256_digest(payload) != digest_value:
            raise TotalColoringSynthesisError("synthesis resolved input bytes changed")
    return result


def _task_predecessor_payloads(
    task: TotalColoringSynthesisStageTask,
    inputs: Mapping[str, bytes],
) -> tuple[bytes | None, bytes | None, bytes | None]:
    def lookup(value: str | None) -> bytes | None:
        return None if value is None else inputs[value]

    return (
        lookup(task.proposal_payload_digest),
        lookup(task.critic1_payload_digest),
        lookup(task.revision_payload_digest),
    )


def _validate_stage_output(
    task: TotalColoringSynthesisStageTask, payload: bytes
) -> (
    TotalColoringSynthesisProposal
    | TotalColoringSynthesisCritique
    | TotalColoringSynthesisRevision
):
    if task.stage == SYNTHESIS_PROPOSAL_STAGE:
        proposal = TotalColoringSynthesisProposal.from_bytes(payload)
        if (
            proposal.task_payload_digest != task.payload_digest
            or proposal.objective_plan_payload_digest
            != task.objective_plan_payload_digest
            or proposal.imported_source_payload_digests
            != task.imported_source_payload_digests
        ):
            raise TotalColoringSynthesisError("proposal causal binding changed")
        return proposal
    if task.stage == SYNTHESIS_CRITIC1_STAGE:
        critique = TotalColoringSynthesisCritique.from_bytes(payload)
        if (
            critique.task_payload_digest != task.payload_digest
            or critique.subject_payload_digest != task.proposal_payload_digest
            or critique.critic_round != 1
        ):
            raise TotalColoringSynthesisError("critic-one causal binding changed")
        return critique
    if task.stage == SYNTHESIS_REVISION_STAGE:
        revision = TotalColoringSynthesisRevision.from_bytes(payload)
        if (
            revision.task_payload_digest != task.payload_digest
            or revision.proposal_payload_digest != task.proposal_payload_digest
            or revision.critic1_payload_digest != task.critic1_payload_digest
        ):
            raise TotalColoringSynthesisError("revision causal binding changed")
        return revision
    critique = TotalColoringSynthesisCritique.from_bytes(payload)
    if (
        critique.task_payload_digest != task.payload_digest
        or critique.subject_payload_digest != task.revision_payload_digest
        or critique.critic_round != 2
    ):
        raise TotalColoringSynthesisError("critic-two causal binding changed")
    return critique


def _single_stage_output(
    submission: ResearchSubmission, stage: str
) -> ResearchOutputBlob:
    media_type = total_coloring_synthesis_output_media_type(stage)
    matching = tuple(item for item in submission.outputs if item.media_type == media_type)
    other = tuple(item for item in submission.outputs if item.media_type != media_type)
    if len(matching) != 1 or any(
        item.media_type != CODEX_RUN_OBSERVATION_MEDIA_TYPE for item in other
    ):
        raise TotalColoringSynthesisError("synthesis output inventory changed")
    return matching[0]


class TotalColoringSynthesisChecker:
    """Check structured causal bytes only; never validate mathematical truth."""

    interface_version = "research.checker/1"

    def __init__(self, stage: str) -> None:
        if stage not in SYNTHESIS_STAGES:
            raise TotalColoringSynthesisError("synthesis checker stage is unsupported")
        self.stage = stage
        self.capability = _CAPABILITY[stage]

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            inputs = _exact_inputs(envelope, resolved_inputs)
            task = TotalColoringSynthesisStageTask.from_bytes(
                inputs[envelope.target_digest]
            )
            if task.stage != self.stage:
                raise TotalColoringSynthesisError("checker received another stage")
            plan_payload = inputs[task.objective_plan_payload_digest]
            source_payloads = tuple(
                inputs[digest]
                for digest in task.imported_source_payload_digests
            )
            proposal_payload, critic1_payload, revision_payload = (
                _task_predecessor_payloads(task, inputs)
            )
            expected = build_total_coloring_synthesis_stage_task(
                stage=task.stage,
                objective_plan_payload=plan_payload,
                source_payloads=source_payloads,
                proposal_payload=proposal_payload,
                critic1_payload=critic1_payload,
                revision_payload=revision_payload,
            )
            if task != expected:
                raise TotalColoringSynthesisError("synthesis checker task changed")
            output = _single_stage_output(submission, task.stage)
            _validate_stage_output(task, output.payload)
        except (KeyError, TypeError, ValueError):
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                (f"total-coloring-synthesis-{self.stage}-invalid",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            (output.payload_digest,),
            (f"total-coloring-synthesis-{self.stage}-structure-valid",),
        )


def _seed_artifact(
    *,
    payload_digest: str,
    kind: str,
    media_type: str,
    plan: TotalColoringSynthesisPlan,
    role: str,
) -> Artifact:
    return Artifact(
        payload_digest=payload_digest,
        kind=kind,
        problem_version=f"total-coloring-synthesis/{plan.campaign_id}",
        domain_pack_and_version=TOTAL_COLORING_SYNTHESIS_DOMAIN_PACK,
        logical_scope=None,
        producer_attempt=plan.payload_digest,
        parent_artifact_digests=(),
        declared_trust_requirements={
            "authority_effect": "none",
            "classification": "imported-structured-research-only",
        },
        provenance={"role": role},
        media_type=media_type,
    ).with_digest()


def _source_artifact_description(payload: bytes) -> tuple[str, str, str]:
    candidates = (
        (
            _HANDOFF_ARTIFACT_KIND,
            TOTAL_COLORING_SYNTHESIS_HANDOFF_MEDIA_TYPE,
            "rich-handoff-import",
            TotalColoringRecoloringHandoff.from_bytes,
        ),
        (
            _LEMMA_ARTIFACT_KIND,
            TOTAL_COLORING_SYNTHESIS_LEMMA_MEDIA_TYPE,
            "lemma-import",
            TotalColoringLemmaCandidate.from_bytes,
        ),
        (
            _SKEPTIC_ARTIFACT_KIND,
            TOTAL_COLORING_SYNTHESIS_SKEPTIC_MEDIA_TYPE,
            "skeptic-import",
            TotalColoringSkepticReport.from_bytes,
        ),
        (
            _REVISION_IMPORT_ARTIFACT_KIND,
            TOTAL_COLORING_SYNTHESIS_REVISION_MEDIA_TYPE,
            "revision-import",
            TotalColoringSynthesisRevision.from_bytes,
        ),
        (
            _CRITIQUE_IMPORT_ARTIFACT_KIND,
            TOTAL_COLORING_SYNTHESIS_CRITIQUE_MEDIA_TYPE,
            "critic-two-import",
            TotalColoringSynthesisCritique.from_bytes,
        ),
    )
    matches: list[tuple[str, str, str]] = []
    for kind, media_type, role, parser in candidates:
        try:
            parser(payload)
        except (TypeError, ValueError):
            continue
        matches.append((kind, media_type, role))
    if len(matches) != 1:
        raise TotalColoringSynthesisError("source artifact type is ambiguous")
    return matches[0]


@dataclass(frozen=True, slots=True)
class TotalColoringSynthesisCampaignSeed:
    plan: TotalColoringSynthesisPlan
    plan_payload: bytes
    source_payloads: tuple[bytes, ...]
    source_kind: str
    plan_artifact: Artifact
    source_artifacts: tuple[Artifact, ...]
    initial_graph: ResearchInitialGraph
    spec: ResearchCampaignSpec

    def __post_init__(self) -> None:
        if (
            type(self.plan) is not TotalColoringSynthesisPlan
            or type(self.plan_payload) is not bytes
            or self.plan.to_bytes() != self.plan_payload
            or type(self.source_payloads) is not tuple
            or type(self.plan_artifact) is not Artifact
            or type(self.source_artifacts) is not tuple
            or type(self.initial_graph) is not ResearchInitialGraph
            or type(self.spec) is not ResearchCampaignSpec
        ):
            raise TotalColoringSynthesisError("synthesis seed fields are malformed")
        sources = _validated_source_payloads(self.source_payloads)
        if sources.source_kind != self.source_kind:
            raise TotalColoringSynthesisError("synthesis seed source kind changed")
        if tuple(sha256_digest(item) for item in self.source_payloads) != (
            sources.payload_digests
        ):
            raise TotalColoringSynthesisError("synthesis seed sources are not ordered")
        for artifact in (self.plan_artifact, *self.source_artifacts):
            artifact.__post_init__()
            artifact.require_valid_digest()
        if (
            self.plan_artifact.payload_digest != self.plan.payload_digest
            or tuple(item.payload_digest for item in self.source_artifacts)
            != sources.payload_digests
            or self.initial_graph.root_question_digest
            != self.plan.root_claim_digest
            or self.spec.root_question_digest != self.plan.root_claim_digest
            or self.spec.initial_state_digest
            != self.initial_graph.initial_state_digest
            or self.spec.adapter_id != TOTAL_COLORING_SYNTHESIS_ADAPTER_ID
        ):
            raise TotalColoringSynthesisError("synthesis seed bindings changed")


def prepare_total_coloring_synthesis_campaign_seed(
    *,
    objective_plan_payload: bytes,
    source_payloads: tuple[bytes, ...],
    store: ContentAddressedStore,
    max_steps: int = 8,
    max_failures: int = 4,
    max_wall_time_ms: int = 4 * 60 * 60 * 1000,
    max_total_output_bytes: int = 32 * 1024 * 1024,
) -> TotalColoringSynthesisCampaignSeed:
    if type(objective_plan_payload) is not bytes:
        raise TotalColoringSynthesisError("synthesis plan must be exact bytes")
    if not isinstance(store, ContentAddressedStore):
        raise TotalColoringSynthesisError("synthesis seed requires a content store")
    plan = TotalColoringSynthesisPlan.from_bytes(objective_plan_payload)
    sources = _validated_source_payloads(source_payloads)
    for payload in (objective_plan_payload, *sources.payloads):
        if store.put(payload) != sha256_digest(payload):
            raise TotalColoringSynthesisError("content store changed synthesis bytes")

    plan_artifact = _seed_artifact(
        payload_digest=plan.payload_digest,
        kind=_PLAN_ARTIFACT_KIND,
        media_type=TOTAL_COLORING_SYNTHESIS_PLAN_MEDIA_TYPE,
        plan=plan,
        role="frozen-objective-plan",
    )
    source_artifacts = tuple(
        _seed_artifact(
            payload_digest=sha256_digest(payload),
            kind=_source_artifact_description(payload)[0],
            media_type=_source_artifact_description(payload)[1],
            plan=plan,
            role=_source_artifact_description(payload)[2],
        )
        for payload in sources.payloads
    )
    source_artifacts = tuple(
        sorted(source_artifacts, key=lambda item: item.payload_digest)
    )
    artifacts = tuple(
        sorted((plan_artifact, *source_artifacts), key=lambda item: item.artifact_digest)
    )
    initial_graph = ResearchInitialGraph(
        root_question_digest=plan.root_claim_digest,
        artifacts=artifacts,
        claims=(),
        edges=(),
        assessments=(),
        opaque_observation_digests=tuple(
            sorted((plan.payload_digest, *sources.payload_digests))
        ),
    ).with_digest()
    spec = ResearchCampaignSpec(
        root_question_digest=plan.root_claim_digest,
        initial_state_digest=initial_graph.initial_state_digest,
        initial_frontier_digest=initial_graph.initial_state_digest,
        adapter_id=TOTAL_COLORING_SYNTHESIS_ADAPTER_ID,
        limits=ResearchCampaignLimits(
            max_steps=max_steps,
            max_failures=max_failures,
            max_wall_time_ms=max_wall_time_ms,
            max_total_output_bytes=max_total_output_bytes,
        ),
    ).with_digest()
    return TotalColoringSynthesisCampaignSeed(
        plan=plan,
        plan_payload=objective_plan_payload,
        source_payloads=sources.payloads,
        source_kind=sources.source_kind,
        plan_artifact=plan_artifact,
        source_artifacts=source_artifacts,
        initial_graph=initial_graph,
        spec=spec,
    )


class TotalColoringSynthesisCampaignAdapter:
    """One fixed four-stage ResearchDomainAdapter-compatible causal chain."""

    interface_version = "research.domain-adapter/1"
    adapter_id = TOTAL_COLORING_SYNTHESIS_ADAPTER_ID

    def __init__(
        self,
        seed: TotalColoringSynthesisCampaignSeed,
        *,
        proposal_route_templates: tuple[TotalColoringSynthesisRouteTemplate, ...],
        critic1_route_templates: tuple[TotalColoringSynthesisRouteTemplate, ...],
        revision_route_templates: tuple[TotalColoringSynthesisRouteTemplate, ...],
        critic2_route_templates: tuple[TotalColoringSynthesisRouteTemplate, ...],
    ) -> None:
        if type(seed) is not TotalColoringSynthesisCampaignSeed:
            raise TotalColoringSynthesisError("synthesis adapter seed has wrong type")
        seed.__post_init__()
        routes_by_stage = {
            SYNTHESIS_PROPOSAL_STAGE: proposal_route_templates,
            SYNTHESIS_CRITIC1_STAGE: critic1_route_templates,
            SYNTHESIS_REVISION_STAGE: revision_route_templates,
            SYNTHESIS_CRITIC2_STAGE: critic2_route_templates,
        }
        for stage, routes in routes_by_stage.items():
            if (
                type(routes) is not tuple
                or not routes
                or any(type(item) is not TotalColoringSynthesisRouteTemplate for item in routes)
            ):
                raise TotalColoringSynthesisError(
                    f"synthesis {stage} route templates are malformed"
                )
            for item in routes:
                item.__post_init__()
                if item.stage != stage:
                    raise TotalColoringSynthesisError(
                        f"synthesis {stage} route has another stage"
                    )
            if len({item.strategy_id for item in routes}) != len(routes):
                raise TotalColoringSynthesisError(
                    f"synthesis {stage} strategies must be unique"
                )

        proposal_workers = {
            item.worker_identity_digest for item in proposal_route_templates
        }
        critic1_workers = {
            item.worker_identity_digest for item in critic1_route_templates
        }
        revision_workers = {
            item.worker_identity_digest for item in revision_route_templates
        }
        critic2_workers = {
            item.worker_identity_digest for item in critic2_route_templates
        }
        if (
            proposal_workers.intersection(critic1_workers)
            or revision_workers.intersection(critic2_workers)
            or critic1_workers.intersection(critic2_workers)
        ):
            raise TotalColoringSynthesisError(
                "critic workers must be independent from authors and each other"
            )
        self.seed = seed
        self.routes_by_stage = routes_by_stage

    @property
    def coordinator_derivation_identity_digest(self) -> str:
        return sha256_digest(
            canonical_json_bytes(
                {
                    "adapter_id": self.adapter_id,
                    "adapter_source_digest": sha256_digest(
                        Path(__file__).read_bytes()
                    ),
                    "initial_state_digest": self.seed.initial_graph.initial_state_digest,
                    "plan_payload_digest": self.seed.plan.payload_digest,
                    "profile": (
                        "proofgraph.research.coordinator-derivation-source-closure/1"
                    ),
                    "routes": {
                        stage: [item.identity_dict() for item in routes]
                        for stage, routes in sorted(self.routes_by_stage.items())
                    },
                    "source_payload_digests": [
                        sha256_digest(item) for item in self.seed.source_payloads
                    ],
                }
            )
        )

    def _require_state(self, state: ResearchStateView) -> None:
        if type(state) is not ResearchStateView:
            raise TotalColoringSynthesisError("synthesis state has wrong type")
        state.__post_init__()
        initial_artifacts = {
            self.seed.plan_artifact.artifact_digest,
            *(item.artifact_digest for item in self.seed.source_artifacts),
        }
        if (
            state.campaign_digest != self.seed.spec.campaign_digest
            or state.root_question_digest != self.seed.plan.root_claim_digest
            or not initial_artifacts.issubset(
                item.artifact_digest for item in state.artifacts
            )
        ):
            raise TotalColoringSynthesisError(
                "synthesis adapter received another campaign state"
            )

    @staticmethod
    def _artifact_for_stage(
        state: ResearchStateView, stage: str
    ) -> Artifact | None:
        kind = _STAGE_ARTIFACT_KIND[stage]
        matches = tuple(item for item in state.artifacts if item.kind == kind)
        if len(matches) > 1:
            raise TotalColoringSynthesisError(
                f"synthesis state has duplicate {stage} artifacts"
            )
        return None if not matches else matches[0]

    @staticmethod
    def _failure_count(state: ResearchStateView, stage: str) -> int:
        return sum(
            item.action_kind == _ACTION_KIND[stage]
            for item in state.completed_actions
        )

    def _predecessor_bytes(
        self,
        state: ResearchStateView,
        observations: Mapping[str, bytes],
    ) -> tuple[bytes | None, bytes | None, bytes | None]:
        values: list[bytes | None] = []
        for stage in (
            SYNTHESIS_PROPOSAL_STAGE,
            SYNTHESIS_CRITIC1_STAGE,
            SYNTHESIS_REVISION_STAGE,
        ):
            artifact = self._artifact_for_stage(state, stage)
            if artifact is None:
                values.append(None)
                continue
            try:
                values.append(observations[artifact.payload_digest])
            except KeyError as exc:
                raise TotalColoringSynthesisError(
                    f"synthesis {stage} bytes are unavailable"
                ) from exc
        return values[0], values[1], values[2]

    def propose_actions(
        self,
        state: ResearchStateView,
        resolved_observations: Mapping[str, bytes],
    ) -> tuple[ProposedResearchAction, ...]:
        self._require_state(state)
        if not isinstance(resolved_observations, Mapping) or set(
            resolved_observations
        ) != set(state.opaque_observation_digests):
            raise TotalColoringSynthesisError(
                "synthesis resolved observations differ from state"
            )
        for digest_value, payload in resolved_observations.items():
            if type(payload) is not bytes or sha256_digest(payload) != digest_value:
                raise TotalColoringSynthesisError(
                    "synthesis resolved observation bytes changed"
                )
        proposal_payload, critic1_payload, revision_payload = self._predecessor_bytes(
            state, resolved_observations
        )
        if proposal_payload is None:
            stage = SYNTHESIS_PROPOSAL_STAGE
        elif critic1_payload is None:
            stage = SYNTHESIS_CRITIC1_STAGE
        elif revision_payload is None:
            stage = SYNTHESIS_REVISION_STAGE
        elif self._artifact_for_stage(state, SYNTHESIS_CRITIC2_STAGE) is None:
            stage = SYNTHESIS_CRITIC2_STAGE
        else:
            return ()
        task = build_total_coloring_synthesis_stage_task(
            stage=stage,
            objective_plan_payload=self.seed.plan_payload,
            source_payloads=self.seed.source_payloads,
            proposal_payload=proposal_payload,
            critic1_payload=critic1_payload,
            revision_payload=revision_payload,
        )
        routes = self.routes_by_stage[stage]
        offset = min(self._failure_count(state, stage), len(routes))
        return tuple(
            build_total_coloring_synthesis_action(
                adapter_id=self.adapter_id,
                frontier_digest=state.frontier_digest,
                task_payload=task.to_bytes(),
                objective_plan_payload=self.seed.plan_payload,
                source_payloads=self.seed.source_payloads,
                proposal_payload=proposal_payload,
                critic1_payload=critic1_payload,
                revision_payload=revision_payload,
                route=template.for_task(task),
            )
            for template in routes[offset:]
        )

    @staticmethod
    def _delta(
        attempt: CheckedResearchAttempt,
        *,
        artifacts: tuple[Artifact, ...] = (),
        observations: tuple[str, ...] = (),
    ) -> DerivedResearchDelta:
        check_digest = (
            None
            if attempt.check_result is None
            else attempt.check_result.check_digest
        )
        delta = ResearchGraphDelta(
            action_digest=attempt.action.binding.action_digest,
            check_result_digest=check_digest,
            artifacts=tuple(sorted(artifacts, key=lambda item: item.artifact_digest)),
            claims=(),
            edges=(),
            assessments=(),
            opaque_observation_digests=tuple(sorted(set(observations))),
        ).with_digest()
        return DerivedResearchDelta(delta, ())

    @staticmethod
    def _failure_delta(
        attempt: CheckedResearchAttempt, *, stage: str
    ) -> DerivedResearchDelta:
        observations = (
            ()
            if attempt.submission is None
            else tuple(
                sorted(item.payload_digest for item in attempt.submission.outputs)
            )
        )
        # No graph record or mathematical judgment is created.  The diagnostic
        # is carried by a deliberately empty delta only through the terminal;
        # retries are indexed by completed action kinds below.
        return TotalColoringSynthesisCampaignAdapter._delta(
            attempt, observations=observations
        )

    def derive_delta(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta:
        self._require_state(state)
        if type(attempt) is not CheckedResearchAttempt:
            raise TotalColoringSynthesisError("synthesis attempt has wrong type")
        attempt.__post_init__()
        if attempt.action.binding.adapter_id != self.adapter_id:
            raise TotalColoringSynthesisError("synthesis attempt has another adapter")
        inputs = _exact_inputs(attempt.action.envelope, resolved_inputs)
        try:
            stage = next(
                item
                for item in SYNTHESIS_STAGES
                if _ACTION_KIND[item] == attempt.action.binding.action_kind
            )
        except StopIteration as exc:
            raise TotalColoringSynthesisError(
                "synthesis attempt action kind is unsupported"
            ) from exc
        task = TotalColoringSynthesisStageTask.from_bytes(
            inputs[attempt.action.envelope.target_digest]
        )
        if task.stage != stage:
            raise TotalColoringSynthesisError("synthesis attempt stage changed")
        template = next(
            (
                item
                for item in self.routes_by_stage[stage]
                if item.strategy_id == attempt.action.binding.strategy_id
                and item.worker_identity_digest
                == attempt.action.binding.worker_identity_digest
            ),
            None,
        )
        if template is None:
            raise TotalColoringSynthesisError("synthesis attempt route changed")
        proposal_payload, critic1_payload, revision_payload = (
            _task_predecessor_payloads(task, inputs)
        )
        expected = build_total_coloring_synthesis_action(
            adapter_id=self.adapter_id,
            frontier_digest=state.frontier_digest,
            task_payload=task.to_bytes(),
            objective_plan_payload=inputs[task.objective_plan_payload_digest],
            source_payloads=tuple(
                inputs[digest] for digest in task.imported_source_payload_digests
            ),
            proposal_payload=proposal_payload,
            critic1_payload=critic1_payload,
            revision_payload=revision_payload,
            route=template.for_task(task),
        )
        if (
            attempt.action.binding != expected.binding
            or attempt.action.envelope != expected.envelope
        ):
            raise TotalColoringSynthesisError(
                "synthesis attempt differs from proposed action"
            )
        if (
            attempt.submission is None
            or attempt.check_result is None
            or attempt.check_result.verdict
            is not ResearchCheckVerdict.VALID_CANDIDATE
        ):
            return self._failure_delta(attempt, stage=stage)
        output = _single_stage_output(attempt.submission, stage)
        if output.payload_digest not in attempt.check_result.checked_output_digests:
            raise TotalColoringSynthesisError("synthesis checker binding changed")
        structured = _validate_stage_output(task, output.payload)

        parent_artifacts = (
            self.seed.plan_artifact,
            *self.seed.source_artifacts,
        )
        for prior_stage in (
            SYNTHESIS_PROPOSAL_STAGE,
            SYNTHESIS_CRITIC1_STAGE,
            SYNTHESIS_REVISION_STAGE,
        ):
            prior = self._artifact_for_stage(state, prior_stage)
            if prior is not None:
                parent_artifacts = (*parent_artifacts, prior)
        artifact = Artifact(
            payload_digest=output.payload_digest,
            kind=_STAGE_ARTIFACT_KIND[stage],
            problem_version=f"total-coloring-synthesis/{self.seed.plan.campaign_id}",
            domain_pack_and_version=TOTAL_COLORING_SYNTHESIS_DOMAIN_PACK,
            logical_scope=None,
            producer_attempt=attempt.action.binding.action_digest,
            parent_artifact_digests=tuple(
                sorted(item.artifact_digest for item in parent_artifacts)
            ),
            declared_trust_requirements={
                "authority_effect": "none",
                "classification": "structured-causal-research-only",
                "semantic_validation": "not-performed",
            },
            provenance={
                "objective_plan_payload_digest": task.objective_plan_payload_digest,
                "role": total_coloring_synthesis_output_role(stage),
                "source_kind": self.seed.source_kind,
                "stage": stage,
                "structured_profile": structured.profile,
                "task_payload_digest": task.payload_digest,
            },
            media_type=total_coloring_synthesis_output_media_type(stage),
        ).with_digest()
        return self._delta(
            attempt,
            artifacts=(artifact,),
            observations=(output.payload_digest,),
        )


def _fixture_stage_payload(task: TotalColoringSynthesisStageTask) -> bytes:
    if task.stage == SYNTHESIS_PROPOSAL_STAGE:
        return TotalColoringSynthesisProposal(
            task_payload_digest=task.payload_digest,
            objective_plan_payload_digest=task.objective_plan_payload_digest,
            imported_source_payload_digests=task.imported_source_payload_digests,
            proposal_id="fixture-reducible-configuration-architecture",
            proposed_statement=(
                "A minimal counterexample contains a bounded local configuration "
                "whose every boundary total coloring extends."
            ),
            hypotheses=(
                "The graph is a minimal maximum-degree-six counterexample.",
                "The selected local configuration satisfies a finite boundary condition.",
            ),
            synthesis_mechanism=(
                "Use the exact imported extension witnesses to propose a finite "
                "configuration catalogue, then reduce a minimal counterexample "
                "to one catalogue member. This fixture checks causal shape only."
            ),
            proof_obligations=(
                "Prove every minimal counterexample contains a catalogue member.",
                "Prove every boundary coloring of each member extends.",
            ),
            falsification_tests=(
                "Enumerate small boundary assignments that violate extension.",
                "Search for a minimal graph avoiding the proposed catalogue.",
            ),
        ).to_bytes()
    if task.stage == SYNTHESIS_CRITIC1_STAGE:
        if task.proposal_payload_digest is None:
            raise TotalColoringSynthesisError("fixture critic one lost proposal")
        return TotalColoringSynthesisCritique(
            task_payload_digest=task.payload_digest,
            subject_payload_digest=task.proposal_payload_digest,
            critic_round=1,
            disposition="blocked",
            objections=(
                "The proposed finite configuration catalogue is not exhaustive.",
                "Witnessed extensions do not cover every boundary coloring.",
            ),
            counterexample_searches=(
                "Search exact boundary colorings outside the witnessed assignments.",
            ),
            required_changes=(
                "State an explicit coverage invariant and universal extension obligation.",
            ),
            surviving_strengths=(
                "The proposal separates containment from local extension.",
            ),
        ).to_bytes()
    if task.stage == SYNTHESIS_REVISION_STAGE:
        if task.proposal_payload_digest is None or task.critic1_payload_digest is None:
            raise TotalColoringSynthesisError("fixture revision lost predecessors")
        return TotalColoringSynthesisRevision(
            task_payload_digest=task.payload_digest,
            proposal_payload_digest=task.proposal_payload_digest,
            critic1_payload_digest=task.critic1_payload_digest,
            revision_id="fixture-explicit-boundary-catalogue",
            revised_statement=(
                "A minimal counterexample contains one explicitly enumerated local "
                "configuration, and every proper boundary coloring of each listed "
                "configuration admits a checked extension."
            ),
            hypotheses=(
                "A finite unavoidable catalogue is supplied.",
                "Boundary colorings are normalized under exact color permutations.",
            ),
            revised_mechanism=(
                "Split the architecture into an unavoidable-set lemma and one "
                "universal extension lemma per normalized configuration."
            ),
            addressed_objections=(
                "Made catalogue coverage an explicit independent obligation.",
                "Replaced witnessed extension with all normalized boundary colorings.",
            ),
            remaining_obligations=(
                "Construct and prove the unavoidable catalogue.",
                "Certify all normalized boundary extension cases.",
            ),
            falsification_tests=(
                "Exhaustively search normalized nonextendable boundary assignments.",
            ),
        ).to_bytes()
    if task.revision_payload_digest is None:
        raise TotalColoringSynthesisError("fixture critic two lost revision")
    return TotalColoringSynthesisCritique(
        task_payload_digest=task.payload_digest,
        subject_payload_digest=task.revision_payload_digest,
        critic_round=2,
        disposition="promising",
        objections=(
            "The unavoidable catalogue and universal extension checks remain unproved.",
        ),
        counterexample_searches=(
            "Test whether catalogue avoidance persists in larger planar patches.",
        ),
        required_changes=(),
        surviving_strengths=(
            "The revision exposes two falsifiable and separately checkable lemmas.",
        ),
    ).to_bytes()


class DeterministicTotalColoringSynthesisFixtureExecutor:
    """Zero-tool deterministic executor for full causal-chain rehearsals."""

    def execute(
        self,
        action: ProposedResearchAction,
        resolved_inputs: Mapping[str, bytes],
    ) -> CheckedResearchAttempt:
        if type(action) is not ProposedResearchAction:
            raise TotalColoringSynthesisError("fixture action has wrong type")
        inputs = _exact_inputs(action.envelope, resolved_inputs)
        task = TotalColoringSynthesisStageTask.from_bytes(
            inputs[action.envelope.target_digest]
        )
        if (
            action.binding.action_kind != _ACTION_KIND[task.stage]
            or action.binding.checker_identity_digest
            != total_coloring_synthesis_checker_identity(task.stage)
            or action.envelope.network_policy.mode != "disabled"
            or action.envelope.tool_policy.allowed_tool_ids
        ):
            raise TotalColoringSynthesisError(
                "fixture executor received a non-fixture synthesis route"
            )
        payload = _fixture_stage_payload(task)
        media_type = total_coloring_synthesis_output_media_type(task.stage)

        def worker(_envelope: ResearchNodeEnvelope) -> tuple[tuple[str, bytes], ...]:
            return ((media_type, payload),)

        executor = InProcessResearchExecutor(
            ResearchComponentRegistry(
                workers={action.binding.worker_identity_digest: worker},
                checkers={
                    action.binding.checker_identity_digest: (
                        TotalColoringSynthesisChecker(task.stage)
                    )
                },
            )
        )
        return executor.execute(action, inputs)


__all__ = [
    "SYNTHESIS_CRITIC1_STAGE",
    "SYNTHESIS_CRITIC2_STAGE",
    "SYNTHESIS_PROPOSAL_STAGE",
    "SYNTHESIS_REVISION_STAGE",
    "SYNTHESIS_STAGES",
    "TOTAL_COLORING_SYNTHESIS_ADAPTER_ID",
    "TOTAL_COLORING_SYNTHESIS_CRITIC1_ACTION_KIND",
    "TOTAL_COLORING_SYNTHESIS_CRITIC1_OUTPUT_PATH",
    "TOTAL_COLORING_SYNTHESIS_CRITIC1_OUTPUT_ROLE",
    "TOTAL_COLORING_SYNTHESIS_CRITIC2_OUTPUT_PATH",
    "TOTAL_COLORING_SYNTHESIS_CRITIC2_OUTPUT_ROLE",
    "TOTAL_COLORING_SYNTHESIS_CRITIC2_ACTION_KIND",
    "TOTAL_COLORING_SYNTHESIS_CRITIQUE_MEDIA_TYPE",
    "TOTAL_COLORING_SYNTHESIS_HANDOFF_MEDIA_TYPE",
    "TOTAL_COLORING_SYNTHESIS_LEMMA_MEDIA_TYPE",
    "TOTAL_COLORING_SYNTHESIS_PLAN_MEDIA_TYPE",
    "TOTAL_COLORING_SYNTHESIS_PROPOSAL_MEDIA_TYPE",
    "TOTAL_COLORING_SYNTHESIS_PROPOSAL_ACTION_KIND",
    "TOTAL_COLORING_SYNTHESIS_PROPOSAL_OUTPUT_PATH",
    "TOTAL_COLORING_SYNTHESIS_PROPOSAL_OUTPUT_ROLE",
    "TOTAL_COLORING_SYNTHESIS_REVISION_MEDIA_TYPE",
    "TOTAL_COLORING_SYNTHESIS_REVISION_ACTION_KIND",
    "TOTAL_COLORING_SYNTHESIS_REVISION_OUTPUT_PATH",
    "TOTAL_COLORING_SYNTHESIS_REVISION_OUTPUT_ROLE",
    "TOTAL_COLORING_SYNTHESIS_SKEPTIC_MEDIA_TYPE",
    "TOTAL_COLORING_SYNTHESIS_TASK_MEDIA_TYPE",
    "DeterministicTotalColoringSynthesisFixtureExecutor",
    "TotalColoringSynthesisCampaignAdapter",
    "TotalColoringSynthesisCampaignSeed",
    "TotalColoringSynthesisChecker",
    "TotalColoringSynthesisCritique",
    "TotalColoringSynthesisError",
    "TotalColoringSynthesisPlan",
    "TotalColoringSynthesisProposal",
    "TotalColoringSynthesisRevision",
    "TotalColoringSynthesisRoute",
    "TotalColoringSynthesisRouteTemplate",
    "TotalColoringSynthesisStageTask",
    "build_total_coloring_synthesis_action",
    "build_total_coloring_synthesis_stage_task",
    "fixture_total_coloring_synthesis_route_template",
    "prepare_total_coloring_synthesis_campaign_seed",
    "total_coloring_synthesis_checker_identity",
    "total_coloring_synthesis_output_contract",
    "total_coloring_synthesis_output_media_type",
    "total_coloring_synthesis_output_path",
    "total_coloring_synthesis_output_role",
    "total_coloring_synthesis_output_role_specs",
]
