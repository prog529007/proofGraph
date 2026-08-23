"""Strict authority-inert wire records for the exact cubic 3DC campaign."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import re
from typing import Any, ClassVar, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys

class Cubic3DCResearchWireError(ValueError):
    """A cubic 3-decomposition research record is malformed."""


CUBIC3DC_STAGE_REQUEST_TYPE: Final[str] = (
    "proofgraph.cubic3dc.research/StageRequest@2"
)
CUBIC3DC_STAGE_MEMO_TYPE: Final[str] = (
    "proofgraph.cubic3dc.research/StageMemo@2"
)
CUBIC3DC_SKEPTIC_REPORT_TYPE: Final[str] = (
    "proofgraph.cubic3dc.research/SkepticReport@1"
)
CUBIC3DC_FINAL_AUDIT_REQUEST_TYPE: Final[str] = (
    "proofgraph.cubic3dc.research/FinalAuditRequest@2"
)
CUBIC3DC_FINAL_AUDIT_REPORT_TYPE: Final[str] = (
    "proofgraph.cubic3dc.research/FinalAuditReport@2"
)
CUBIC3DC_RESEARCH_PROFILE: Final[str] = (
    "proofgraph.cubic3dc.research/exact-hog-44-batch2-poc@2"
)

STAGE_EXPLORATION: Final[str] = "exploration"
STAGE_CERTIFICATE_PROMOTION: Final[str] = "certificate-promotion"
STAGE_CERTIFICATE_FALLBACK: Final[str] = "certificate-fallback"
STAGE_LEAF_FORMALIZATION: Final[str] = "leaf-formalization"
STAGE_LEAF_CHECK_PLACEHOLDER: Final[str] = "leaf-check-placeholder"
STAGE_ASSEMBLY: Final[str] = "assembly"
STAGE_SKEPTIC: Final[str] = "skeptic"

INSTANCE_STAGES: Final[frozenset[str]] = frozenset(
    {
        STAGE_EXPLORATION,
        STAGE_CERTIFICATE_PROMOTION,
        STAGE_CERTIFICATE_FALLBACK,
        STAGE_LEAF_FORMALIZATION,
        STAGE_LEAF_CHECK_PLACEHOLDER,
    }
)
CAMPAIGN_STAGES: Final[frozenset[str]] = frozenset(
    {STAGE_ASSEMBLY, STAGE_SKEPTIC}
)
STAGES: Final[frozenset[str]] = INSTANCE_STAGES | CAMPAIGN_STAGES

CAMPAIGN_SCOPE: Final[str] = "campaign"
MAX_WIRE_BYTES: Final[int] = 512 * 1024
MAX_MEMO_BODY_BYTES: Final[int] = 256 * 1024
MAX_SKEPTIC_BLOCKING_ISSUES: Final[int] = 32
MAX_SKEPTIC_BLOCKING_ISSUE_BYTES: Final[int] = 4096
MAX_EXPLORATION_STRATEGIES: Final[int] = 8

SKEPTIC_DISPOSITION_CLEAR: Final[str] = "clear"
SKEPTIC_DISPOSITION_BLOCKED: Final[str] = "blocked"
SKEPTIC_DISPOSITIONS: Final[frozenset[str]] = frozenset(
    {SKEPTIC_DISPOSITION_CLEAR, SKEPTIC_DISPOSITION_BLOCKED}
)

_STAGE_INPUT_COUNTS: Final[Mapping[str, int]] = {
    # Exploration always receives manifest + graph and may additionally
    # consume bounded reusable method capsules from causally earlier nodes.
    STAGE_EXPLORATION: 2,
    # Promotion consumes the exact candidate bytes named by the exploration
    # memo.  The separate fallback stage is the only route that runs a finder.
    STAGE_CERTIFICATE_PROMOTION: 4,
    STAGE_CERTIFICATE_FALLBACK: 3,
    STAGE_LEAF_FORMALIZATION: 3,
    STAGE_LEAF_CHECK_PLACEHOLDER: 1,
    STAGE_ASSEMBLY: 3,
    # The skeptic receives the proof-bearing bytes themselves, not merely
    # receipt pointers: manifest, three exploration memos, three graphs,
    # three certificates, the Lean base, three leaf sources, three leaf
    # goals, three leaf observations, three leaf receipts, and the assembly
    # source/goal/observation.
    STAGE_SKEPTIC: 26,
}
_STAGE_RESULT_KINDS: Final[Mapping[str, str]] = {
    STAGE_EXPLORATION: "exploration-memo",
    STAGE_LEAF_FORMALIZATION: "lean-source-candidate",
    STAGE_LEAF_CHECK_PLACEHOLDER: "lean-check-placeholder",
    STAGE_ASSEMBLY: "assembly-candidate",
}
MEMO_STAGES: Final[frozenset[str]] = frozenset(_STAGE_RESULT_KINDS)

_INSTANCE_SCOPE = re.compile(r"\Ahog-([1-9][0-9]*)\Z")

_INERT_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "authoritative_status_created",
        "authority_effect",
        "closure_created",
        "universal_claim_created",
    }
)
_STAGE_REQUEST_FIELDS: Final[frozenset[str]] = frozenset(
    {
        *_INERT_FIELDS,
        "ordered_input_digests",
        "profile",
        "schema_version",
        "scope",
        "stage",
        "subject_claim_digest",
        "type",
    }
)
_STAGE_MEMO_FIELDS: Final[frozenset[str]] = frozenset(
    {
        *_INERT_FIELDS,
        "body",
        "candidate_certificate_payload_digest",
        "ordered_input_digests",
        "request_payload_digest",
        "result_kind",
        "schema_version",
        "scope",
        "stage",
        "subject_claim_digest",
        "type",
    }
)
_SKEPTIC_REPORT_FIELDS: Final[frozenset[str]] = frozenset(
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
_FINAL_AUDIT_REQUEST_FIELDS: Final[frozenset[str]] = frozenset(
    {
        *_INERT_FIELDS,
        "assembly_goal_payload_digest",
        "assembly_observation_payload_digest",
        "certificate_payload_digests",
        "exploration_memo_digests",
        "leaf_goal_payload_digests",
        "leaf_observation_payload_digests",
        "leaf_receipt_payload_digests",
        "manifest_payload_digest",
        "schema_version",
        "skeptic_report_payload_digest",
        "subject_claim_digest",
        "type",
    }
)
_FINAL_AUDIT_REPORT_FIELDS: Final[frozenset[str]] = frozenset(
    {
        *_INERT_FIELDS,
        "checked_input_digests",
        "formal_proof_checked",
        "ready_for_certification",
        "request_payload_digest",
        "schema_version",
        "skeptic_disposition",
        "structurally_complete",
        "type",
    }
)


def _fail(message: str) -> None:
    raise Cubic3DCResearchWireError(message)


def _digest(value: object, *, label: str) -> str:
    if type(value) is not str:
        _fail(f"{label} must be a canonical digest")
    try:
        return validate_digest(value)
    except (TypeError, ValueError) as exc:
        raise Cubic3DCResearchWireError(
            f"{label} must be a canonical digest"
        ) from exc


def _text(value: object, *, label: str, maximum_bytes: int) -> str:
    if type(value) is not str or not value or "\x00" in value:
        _fail(f"{label} must be nonempty NUL-free text")
    try:
        size = len(value.encode("utf-8", errors="strict"))
    except UnicodeEncodeError as exc:
        raise Cubic3DCResearchWireError(f"{label} must be Unicode text") from exc
    if size > maximum_bytes:
        _fail(f"{label} exceeds its byte cap")
    return value


def _scope(value: object) -> str:
    if type(value) is not str or (
        value != CAMPAIGN_SCOPE and _INSTANCE_SCOPE.fullmatch(value) is None
    ):
        _fail("cubic 3DC scope is unsupported")
    return value


def _digest_tuple(
    value: object, *, label: str, expected_count: int
) -> tuple[str, ...]:
    if type(value) is not tuple or len(value) != expected_count:
        _fail(f"{label} must contain exactly {expected_count} digests")
    result = tuple(
        _digest(item, label=f"{label}[{index}]")
        for index, item in enumerate(value)
    )
    if len(result) != len(set(result)):
        _fail(f"{label} must be duplicate-free")
    return result


def _wire_digest_tuple(
    value: object, *, label: str, expected_count: int
) -> tuple[str, ...]:
    if type(value) is not list:
        _fail(f"{label} must be an array")
    return _digest_tuple(tuple(value), label=label, expected_count=expected_count)


def _stage_input_digests(value: object, *, stage: str, label: str) -> tuple[str, ...]:
    """Validate the fixed stage inventory or bounded exploration extension."""

    if stage != STAGE_EXPLORATION:
        return _digest_tuple(
            value,
            label=label,
            expected_count=_STAGE_INPUT_COUNTS[stage],
        )
    if (
        type(value) is not tuple
        or not 2 <= len(value) <= 2 + MAX_EXPLORATION_STRATEGIES
    ):
        _fail(
            "exploration inputs must contain manifest, graph, and at most "
            f"{MAX_EXPLORATION_STRATEGIES} strategy capsules"
        )
    result = tuple(
        _digest(item, label=f"{label}[{index}]")
        for index, item in enumerate(value)
    )
    if len(result) != len(set(result)):
        _fail(f"{label} must be duplicate-free")
    if result[2:] != tuple(sorted(result[2:])):
        _fail("exploration strategy capsule digests must be sorted")
    return result


def _wire_stage_input_digests(
    value: object, *, stage: str, label: str
) -> tuple[str, ...]:
    if type(value) is not list:
        _fail(f"{label} must be an array")
    return _stage_input_digests(tuple(value), stage=stage, label=label)


def _decode(
    payload: bytes, *, fields: frozenset[str], label: str
) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= MAX_WIRE_BYTES:
        _fail(f"{label} bytes are outside their bound")
    try:
        result = decode_canonical_object(payload, label=label)
        require_exact_keys(result, fields, label=label)
    except (GraphSchemaError, TypeError, ValueError) as exc:
        raise Cubic3DCResearchWireError(str(exc)) from exc
    return result


def _require_inert_constants(value: Mapping[str, Any], *, label: str) -> None:
    expected = {
        "authoritative_status_created": False,
        "authority_effect": "none",
        "closure_created": False,
        "universal_claim_created": False,
    }
    if any(
        type(value[name]) is not type(expected_value)
        or value[name] != expected_value
        for name, expected_value in expected.items()
    ):
        _fail(f"{label} authority constants changed")


def _inert_dict() -> dict[str, object]:
    return {
        "authoritative_status_created": False,
        "authority_effect": "none",
        "closure_created": False,
        "universal_claim_created": False,
    }


def scope_for_hog_id(house_of_graphs_id: int) -> str:
    if type(house_of_graphs_id) is not int or house_of_graphs_id <= 0:
        _fail("House of Graphs id must be a positive exact integer")
    return f"hog-{house_of_graphs_id}"


def hog_id_for_scope(scope: str) -> int:
    selected = _scope(scope)
    if selected == CAMPAIGN_SCOPE:
        _fail("campaign scope has no House of Graphs id")
    result = int(selected.removeprefix("hog-"))
    return result


def expected_graph_digest(scope: str) -> str:
    """Return the batch-2 digest for compatibility-only callers.

    Package-bound research components use their selected problem package
    directly; the generic wire format deliberately does not call this helper.
    """

    from .problem import default_cubic3dc_problem_package

    package = default_cubic3dc_problem_package()
    return package.graph_for_house_of_graphs_id(
        hog_id_for_scope(scope)
    ).payload_digest


@dataclass(frozen=True, slots=True, kw_only=True)
class Cubic3DCStageRequest:
    """One exact stage request; semantic input order is retained explicitly."""

    stage: str
    scope: str
    subject_claim_digest: str
    ordered_input_digests: tuple[str, ...]

    def __post_init__(self) -> None:
        if type(self.stage) is not str or self.stage not in STAGES:
            _fail("cubic 3DC request stage is unsupported")
        selected_scope = _scope(self.scope)
        if (self.stage in INSTANCE_STAGES) != (selected_scope != CAMPAIGN_SCOPE):
            _fail("cubic 3DC request stage and scope disagree")
        _digest(self.subject_claim_digest, label="stage request subject claim")
        inputs = _stage_input_digests(
            self.ordered_input_digests,
            stage=self.stage,
            label="stage request inputs",
        )
        # Manifest and graph membership are package-specific semantic checks.
        # They intentionally live in the explicitly package-bound components,
        # not in this syntactic wire record.

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            **_inert_dict(),
            "ordered_input_digests": list(self.ordered_input_digests),
            "profile": CUBIC3DC_RESEARCH_PROFILE,
            "schema_version": 2,
            "scope": self.scope,
            "stage": self.stage,
            "subject_claim_digest": self.subject_claim_digest,
            "type": CUBIC3DC_STAGE_REQUEST_TYPE,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "Cubic3DCStageRequest":
        value = _decode(
            payload, fields=_STAGE_REQUEST_FIELDS, label="cubic 3DC stage request"
        )
        _require_inert_constants(value, label="cubic 3DC stage request")
        if (
            type(value["schema_version"]) is not int
            or value["schema_version"] != 2
            or value["type"] != CUBIC3DC_STAGE_REQUEST_TYPE
            or value["profile"] != CUBIC3DC_RESEARCH_PROFILE
        ):
            _fail("cubic 3DC stage request constants changed")
        stage = value["stage"]
        if type(stage) is not str or stage not in STAGES:
            _fail("cubic 3DC request stage is unsupported")
        result = cls(
            stage=stage,
            scope=value["scope"],
            subject_claim_digest=value["subject_claim_digest"],
            ordered_input_digests=_wire_stage_input_digests(
                value["ordered_input_digests"],
                stage=stage,
                label="stage request inputs",
            ),
        )
        if result.to_bytes() != payload:
            _fail("cubic 3DC stage request is not canonical")
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class Cubic3DCStageMemo:
    """A bound research memo/candidate; never a theorem or checked proof."""

    request_payload_digest: str
    stage: str
    scope: str
    subject_claim_digest: str
    ordered_input_digests: tuple[str, ...]
    body: str
    result_kind: str
    candidate_certificate_payload_digest: str | None = None

    def __post_init__(self) -> None:
        _digest(self.request_payload_digest, label="stage memo request")
        if type(self.stage) is not str or self.stage not in MEMO_STAGES:
            _fail("cubic 3DC memo stage is unsupported")
        if self.result_kind != _STAGE_RESULT_KINDS[self.stage]:
            _fail("cubic 3DC memo result kind differs from its stage")
        request = Cubic3DCStageRequest(
            stage=self.stage,
            scope=self.scope,
            subject_claim_digest=self.subject_claim_digest,
            ordered_input_digests=self.ordered_input_digests,
        )
        request.__post_init__()
        if self.request_payload_digest != request.payload_digest:
            _fail("cubic 3DC memo request digest contradicts its request fields")
        _text(self.body, label="stage memo body", maximum_bytes=MAX_MEMO_BODY_BYTES)
        candidate = self.candidate_certificate_payload_digest
        if candidate is not None:
            _digest(candidate, label="stage memo candidate certificate")
            if self.stage != STAGE_EXPLORATION:
                _fail(
                    "only an exploration memo may bind a candidate certificate"
                )

    @classmethod
    def for_request(
        cls,
        request: Cubic3DCStageRequest,
        *,
        body: str,
        candidate_certificate_payload_digest: str | None = None,
    ) -> "Cubic3DCStageMemo":
        if (
            type(request) is not Cubic3DCStageRequest
            or request.stage not in MEMO_STAGES
        ):
            _fail("memo construction requires an exact memo-stage request")
        request.__post_init__()
        return cls(
            request_payload_digest=request.payload_digest,
            stage=request.stage,
            scope=request.scope,
            subject_claim_digest=request.subject_claim_digest,
            ordered_input_digests=request.ordered_input_digests,
            body=body,
            result_kind=_STAGE_RESULT_KINDS[request.stage],
            candidate_certificate_payload_digest=(
                candidate_certificate_payload_digest
            ),
        )

    def require_for(self, request: Cubic3DCStageRequest) -> None:
        if type(request) is not Cubic3DCStageRequest:
            _fail("stage memo request has wrong type")
        request.__post_init__()
        self.__post_init__()
        if (
            request.stage not in MEMO_STAGES
            or self.request_payload_digest != request.payload_digest
            or self.stage != request.stage
            or self.scope != request.scope
            or self.subject_claim_digest != request.subject_claim_digest
            or self.ordered_input_digests != request.ordered_input_digests
        ):
            _fail("stage memo differs from its exact request")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            **_inert_dict(),
            "body": self.body,
            "candidate_certificate_payload_digest": (
                self.candidate_certificate_payload_digest
            ),
            "ordered_input_digests": list(self.ordered_input_digests),
            "request_payload_digest": self.request_payload_digest,
            "result_kind": self.result_kind,
            "schema_version": 2,
            "scope": self.scope,
            "stage": self.stage,
            "subject_claim_digest": self.subject_claim_digest,
            "type": CUBIC3DC_STAGE_MEMO_TYPE,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "Cubic3DCStageMemo":
        value = _decode(
            payload, fields=_STAGE_MEMO_FIELDS, label="cubic 3DC stage memo"
        )
        _require_inert_constants(value, label="cubic 3DC stage memo")
        if (
            type(value["schema_version"]) is not int
            or value["schema_version"] != 2
            or value["type"] != CUBIC3DC_STAGE_MEMO_TYPE
        ):
            _fail("cubic 3DC stage memo constants changed")
        stage = value["stage"]
        if type(stage) is not str or stage not in MEMO_STAGES:
            _fail("cubic 3DC memo stage is unsupported")
        result = cls(
            request_payload_digest=value["request_payload_digest"],
            stage=stage,
            scope=value["scope"],
            subject_claim_digest=value["subject_claim_digest"],
            ordered_input_digests=_wire_stage_input_digests(
                value["ordered_input_digests"],
                stage=stage,
                label="stage memo inputs",
            ),
            body=value["body"],
            result_kind=value["result_kind"],
            candidate_certificate_payload_digest=value[
                "candidate_certificate_payload_digest"
            ],
        )
        if result.to_bytes() != payload:
            _fail("cubic 3DC stage memo is not canonical")
        return result


def _skeptic_blocking_issues(value: object) -> tuple[str, ...]:
    if type(value) is not tuple or len(value) > MAX_SKEPTIC_BLOCKING_ISSUES:
        _fail(
            "skeptic blocking issues must be a bounded tuple of issue text"
        )
    result = tuple(
        _text(
            item,
            label=f"skeptic blocking issue[{index}]",
            maximum_bytes=MAX_SKEPTIC_BLOCKING_ISSUE_BYTES,
        )
        for index, item in enumerate(value)
    )
    if any(not item.strip() for item in result):
        _fail("skeptic blocking issues must contain substantive text")
    if len(result) != len(set(result)):
        _fail("skeptic blocking issues must be duplicate-free")
    return result


@dataclass(frozen=True, slots=True, kw_only=True)
class Cubic3DCSkepticReport:
    """A structured, authority-inert gate over one exact skeptic request."""

    request_payload_digest: str
    subject_claim_digest: str
    ordered_input_digests: tuple[str, ...]
    disposition: str
    blocking_issues: tuple[str, ...]
    body: str

    def __post_init__(self) -> None:
        request = Cubic3DCStageRequest(
            stage=STAGE_SKEPTIC,
            scope=CAMPAIGN_SCOPE,
            subject_claim_digest=self.subject_claim_digest,
            ordered_input_digests=self.ordered_input_digests,
        )
        request.__post_init__()
        if self.request_payload_digest != request.payload_digest:
            _fail(
                "skeptic report request digest contradicts its request fields"
            )
        if (
            type(self.disposition) is not str
            or self.disposition not in SKEPTIC_DISPOSITIONS
        ):
            _fail("skeptic report disposition is unsupported")
        issues = _skeptic_blocking_issues(self.blocking_issues)
        if (
            self.disposition == SKEPTIC_DISPOSITION_CLEAR and issues
        ) or (
            self.disposition == SKEPTIC_DISPOSITION_BLOCKED and not issues
        ):
            _fail("skeptic report disposition contradicts its blocking issues")
        _text(
            self.body,
            label="skeptic report body",
            maximum_bytes=MAX_MEMO_BODY_BYTES,
        )

    @classmethod
    def for_request(
        cls,
        request: Cubic3DCStageRequest,
        *,
        disposition: str,
        blocking_issues: tuple[str, ...],
        body: str,
    ) -> "Cubic3DCSkepticReport":
        if (
            type(request) is not Cubic3DCStageRequest
            or request.stage != STAGE_SKEPTIC
            or request.scope != CAMPAIGN_SCOPE
        ):
            _fail("skeptic report requires an exact campaign skeptic request")
        request.__post_init__()
        return cls(
            request_payload_digest=request.payload_digest,
            subject_claim_digest=request.subject_claim_digest,
            ordered_input_digests=request.ordered_input_digests,
            disposition=disposition,
            blocking_issues=blocking_issues,
            body=body,
        )

    def require_for(self, request: Cubic3DCStageRequest) -> None:
        if (
            type(request) is not Cubic3DCStageRequest
            or request.stage != STAGE_SKEPTIC
            or request.scope != CAMPAIGN_SCOPE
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

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            **_inert_dict(),
            "blocking_issues": list(self.blocking_issues),
            "body": self.body,
            "disposition": self.disposition,
            "ordered_input_digests": list(self.ordered_input_digests),
            "request_payload_digest": self.request_payload_digest,
            "schema_version": 1,
            "subject_claim_digest": self.subject_claim_digest,
            "type": CUBIC3DC_SKEPTIC_REPORT_TYPE,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "Cubic3DCSkepticReport":
        value = _decode(
            payload,
            fields=_SKEPTIC_REPORT_FIELDS,
            label="cubic 3DC skeptic report",
        )
        _require_inert_constants(value, label="cubic 3DC skeptic report")
        if (
            type(value["schema_version"]) is not int
            or value["schema_version"] != 1
            or value["type"] != CUBIC3DC_SKEPTIC_REPORT_TYPE
        ):
            _fail("cubic 3DC skeptic report constants changed")
        blocking_issues = value["blocking_issues"]
        if type(blocking_issues) is not list:
            _fail("skeptic blocking issues must be an array")
        result = cls(
            request_payload_digest=value["request_payload_digest"],
            subject_claim_digest=value["subject_claim_digest"],
            ordered_input_digests=_wire_digest_tuple(
                value["ordered_input_digests"],
                label="skeptic report inputs",
                expected_count=_STAGE_INPUT_COUNTS[STAGE_SKEPTIC],
            ),
            disposition=value["disposition"],
            blocking_issues=_skeptic_blocking_issues(tuple(blocking_issues)),
            body=value["body"],
        )
        if result.to_bytes() != payload:
            _fail("cubic 3DC skeptic report is not canonical")
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class Cubic3DCFinalAuditRequest:
    """Ordered inventory for the authority-inert checked aggregate audit."""

    subject_claim_digest: str
    manifest_payload_digest: str
    exploration_memo_digests: tuple[str, ...]
    certificate_payload_digests: tuple[str, ...]
    leaf_goal_payload_digests: tuple[str, ...]
    leaf_observation_payload_digests: tuple[str, ...]
    leaf_receipt_payload_digests: tuple[str, ...]
    assembly_goal_payload_digest: str
    assembly_observation_payload_digest: str
    skeptic_report_payload_digest: str

    def __post_init__(self) -> None:
        _digest(self.subject_claim_digest, label="audit subject claim")
        _digest(self.manifest_payload_digest, label="audit manifest")
        exploration = _digest_tuple(
            self.exploration_memo_digests,
            label="audit exploration memos",
            expected_count=3,
        )
        certificates = _digest_tuple(
            self.certificate_payload_digests,
            label="audit certificates",
            expected_count=3,
        )
        leaf_goals = _digest_tuple(
            self.leaf_goal_payload_digests,
            label="audit leaf goals",
            expected_count=3,
        )
        leaf_observations = _digest_tuple(
            self.leaf_observation_payload_digests,
            label="audit leaf observations",
            expected_count=3,
        )
        leaf_receipts = _digest_tuple(
            self.leaf_receipt_payload_digests,
            label="audit leaf receipts",
            expected_count=3,
        )
        assembly_goal = _digest(
            self.assembly_goal_payload_digest, label="audit assembly goal"
        )
        assembly_observation = _digest(
            self.assembly_observation_payload_digest,
            label="audit assembly observation",
        )
        skeptic = _digest(
            self.skeptic_report_payload_digest,
            label="audit skeptic report",
        )
        semantic = (
            self.manifest_payload_digest,
            *exploration,
            *certificates,
            *leaf_goals,
            *leaf_observations,
            *leaf_receipts,
            assembly_goal,
            assembly_observation,
            skeptic,
        )
        if len(semantic) != len(set(semantic)):
            _fail("final audit aliases distinct semantic input roles")

    @property
    def ordered_input_digests(self) -> tuple[str, ...]:
        return (
            self.manifest_payload_digest,
            *self.exploration_memo_digests,
            *self.certificate_payload_digests,
            *self.leaf_goal_payload_digests,
            *self.leaf_observation_payload_digests,
            *self.leaf_receipt_payload_digests,
            self.assembly_goal_payload_digest,
            self.assembly_observation_payload_digest,
            self.skeptic_report_payload_digest,
        )

    @property
    def context_digests(self) -> tuple[str, ...]:
        return tuple(sorted(self.ordered_input_digests))

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            **_inert_dict(),
            "assembly_goal_payload_digest": self.assembly_goal_payload_digest,
            "assembly_observation_payload_digest": (
                self.assembly_observation_payload_digest
            ),
            "certificate_payload_digests": list(
                self.certificate_payload_digests
            ),
            "exploration_memo_digests": list(self.exploration_memo_digests),
            "leaf_goal_payload_digests": list(self.leaf_goal_payload_digests),
            "leaf_observation_payload_digests": list(
                self.leaf_observation_payload_digests
            ),
            "leaf_receipt_payload_digests": list(
                self.leaf_receipt_payload_digests
            ),
            "manifest_payload_digest": self.manifest_payload_digest,
            "schema_version": 2,
            "skeptic_report_payload_digest": (
                self.skeptic_report_payload_digest
            ),
            "subject_claim_digest": self.subject_claim_digest,
            "type": CUBIC3DC_FINAL_AUDIT_REQUEST_TYPE,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "Cubic3DCFinalAuditRequest":
        value = _decode(
            payload,
            fields=_FINAL_AUDIT_REQUEST_FIELDS,
            label="cubic 3DC final audit request",
        )
        _require_inert_constants(value, label="cubic 3DC final audit request")
        if (
            type(value["schema_version"]) is not int
            or value["schema_version"] != 2
            or value["type"] != CUBIC3DC_FINAL_AUDIT_REQUEST_TYPE
        ):
            _fail("cubic 3DC final audit request constants changed")
        result = cls(
            subject_claim_digest=value["subject_claim_digest"],
            manifest_payload_digest=value["manifest_payload_digest"],
            exploration_memo_digests=_wire_digest_tuple(
                value["exploration_memo_digests"],
                label="audit exploration memos",
                expected_count=3,
            ),
            certificate_payload_digests=_wire_digest_tuple(
                value["certificate_payload_digests"],
                label="audit certificates",
                expected_count=3,
            ),
            leaf_goal_payload_digests=_wire_digest_tuple(
                value["leaf_goal_payload_digests"],
                label="audit leaf goals",
                expected_count=3,
            ),
            leaf_observation_payload_digests=_wire_digest_tuple(
                value["leaf_observation_payload_digests"],
                label="audit leaf observations",
                expected_count=3,
            ),
            leaf_receipt_payload_digests=_wire_digest_tuple(
                value["leaf_receipt_payload_digests"],
                label="audit leaf receipts",
                expected_count=3,
            ),
            assembly_goal_payload_digest=value["assembly_goal_payload_digest"],
            assembly_observation_payload_digest=value[
                "assembly_observation_payload_digest"
            ],
            skeptic_report_payload_digest=value[
                "skeptic_report_payload_digest"
            ],
        )
        if result.to_bytes() != payload:
            _fail("cubic 3DC final audit request is not canonical")
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class Cubic3DCFinalAuditReport:
    """Aggregate audit over certificates and exact passing Lean receipts."""

    request_payload_digest: str
    checked_input_digests: tuple[str, ...]
    skeptic_disposition: str

    def __post_init__(self) -> None:
        _digest(self.request_payload_digest, label="audit report request")
        _digest_tuple(
            self.checked_input_digests,
            label="audit report checked inputs",
            expected_count=19,
        )
        if (
            type(self.skeptic_disposition) is not str
            or self.skeptic_disposition not in SKEPTIC_DISPOSITIONS
        ):
            _fail("audit report skeptic disposition is unsupported")

    def require_for(
        self,
        request: Cubic3DCFinalAuditRequest,
        skeptic_report: Cubic3DCSkepticReport,
    ) -> None:
        if type(request) is not Cubic3DCFinalAuditRequest:
            _fail("audit report request has wrong type")
        if type(skeptic_report) is not Cubic3DCSkepticReport:
            _fail("audit report skeptic input has wrong type")
        request.__post_init__()
        skeptic_report.__post_init__()
        self.__post_init__()
        if (
            self.request_payload_digest != request.payload_digest
            or self.checked_input_digests != request.ordered_input_digests
            or skeptic_report.payload_digest
            != request.skeptic_report_payload_digest
            or self.skeptic_disposition != skeptic_report.disposition
        ):
            _fail("audit report differs from its exact request or skeptic")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            **_inert_dict(),
            "checked_input_digests": list(self.checked_input_digests),
            "formal_proof_checked": True,
            "ready_for_certification": (
                self.skeptic_disposition == SKEPTIC_DISPOSITION_CLEAR
            ),
            "request_payload_digest": self.request_payload_digest,
            "schema_version": 2,
            "skeptic_disposition": self.skeptic_disposition,
            "structurally_complete": True,
            "type": CUBIC3DC_FINAL_AUDIT_REPORT_TYPE,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "Cubic3DCFinalAuditReport":
        value = _decode(
            payload,
            fields=_FINAL_AUDIT_REPORT_FIELDS,
            label="cubic 3DC final audit report",
        )
        _require_inert_constants(value, label="cubic 3DC final audit report")
        constants = {
            "formal_proof_checked": True,
            "schema_version": 2,
            "structurally_complete": True,
            "type": CUBIC3DC_FINAL_AUDIT_REPORT_TYPE,
        }
        if any(
            type(value[name]) is not type(expected) or value[name] != expected
            for name, expected in constants.items()
        ):
            _fail("cubic 3DC final audit report constants changed")
        checked = value["checked_input_digests"]
        if type(checked) is not list:
            _fail("audit report checked inputs must be an array")
        disposition = value["skeptic_disposition"]
        if type(disposition) is not str or disposition not in SKEPTIC_DISPOSITIONS:
            _fail("audit report skeptic disposition is unsupported")
        expected_ready = disposition == SKEPTIC_DISPOSITION_CLEAR
        if (
            type(value["ready_for_certification"]) is not bool
            or value["ready_for_certification"] is not expected_ready
        ):
            _fail("audit report readiness contradicts skeptic disposition")
        result = cls(
            request_payload_digest=value["request_payload_digest"],
            checked_input_digests=_digest_tuple(
                tuple(checked),
                label="audit report checked inputs",
                expected_count=19,
            ),
            skeptic_disposition=disposition,
        )
        if result.to_bytes() != payload:
            _fail("cubic 3DC final audit report is not canonical")
        return result


__all__ = [
    "CAMPAIGN_SCOPE",
    "CAMPAIGN_STAGES",
    "CUBIC3DC_FINAL_AUDIT_REPORT_TYPE",
    "CUBIC3DC_FINAL_AUDIT_REQUEST_TYPE",
    "CUBIC3DC_RESEARCH_PROFILE",
    "CUBIC3DC_SKEPTIC_REPORT_TYPE",
    "CUBIC3DC_STAGE_MEMO_TYPE",
    "CUBIC3DC_STAGE_REQUEST_TYPE",
    "INSTANCE_STAGES",
    "MEMO_STAGES",
    "SKEPTIC_DISPOSITION_BLOCKED",
    "SKEPTIC_DISPOSITION_CLEAR",
    "SKEPTIC_DISPOSITIONS",
    "STAGES",
    "STAGE_ASSEMBLY",
    "STAGE_CERTIFICATE_FALLBACK",
    "STAGE_CERTIFICATE_PROMOTION",
    "STAGE_EXPLORATION",
    "STAGE_LEAF_CHECK_PLACEHOLDER",
    "STAGE_LEAF_FORMALIZATION",
    "STAGE_SKEPTIC",
    "Cubic3DCFinalAuditReport",
    "Cubic3DCFinalAuditRequest",
    "Cubic3DCResearchWireError",
    "Cubic3DCSkepticReport",
    "Cubic3DCStageMemo",
    "Cubic3DCStageRequest",
    "expected_graph_digest",
    "hog_id_for_scope",
    "scope_for_hog_id",
]
