"""Deterministic, authority-inert final audit for the FourTwos experiment.

The audit is deliberately smaller than a certification boundary.  It binds an
exact Lean goal, Lean observation, candidate source archive, and skeptic review
and reports whether those already-retained bytes are ready to be handed to a
separate certification process.  Neither the worker nor the checker creates a
mathematical status or closes a claim.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.research import (
    MAX_OUTPUT_BLOB_BYTES,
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

from .end_to_end_lean import LEAN_ARCHIVE_MAX_BYTES
from .end_to_end_wire import (
    LEAN_CHECK_RESULTS,
    EndToEndResearchWireError,
    LeanCheckObservation,
    LeanGoal,
)


class FourTwosFinalAuditError(ValueError):
    """An audit request, retained input, or report is malformed."""


AUDIT_FOUR_TWOS: Final[str] = "audit-four-twos"
FOUR_TWOS_AUDIT_CHECKER_CAPABILITY: Final[str] = "check-audit-four-twos"
FOUR_TWOS_AUDIT_REQUEST_TYPE: Final[str] = (
    "proofgraph.spiders.research/FourTwosFinalAuditRequest@1"
)
FOUR_TWOS_AUDIT_REQUEST_PROFILE: Final[str] = (
    "proofgraph.spiders.research.four-twos-final-audit-request/1"
)
FOUR_TWOS_AUDIT_REQUEST_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.spider-four-twos-final-audit-request+json"
)
FOUR_TWOS_AUDIT_REPORT_TYPE: Final[str] = (
    "proofgraph.spiders.research/FourTwosFinalAuditReport@1"
)
FOUR_TWOS_AUDIT_REPORT_PROFILE: Final[str] = (
    "proofgraph.spiders.research.four-twos-final-audit/1"
)
FOUR_TWOS_AUDIT_REPORT_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.spider-four-twos-final-audit+json"
)
SKEPTIC_REVIEW_MEDIA_TYPE: Final[str] = (
    "text/markdown; charset=utf-8; role=skeptic-review"
)

FOUR_TWOS_AUDIT_REQUEST_MAX_BYTES: Final[int] = 16 * 1024
FOUR_TWOS_AUDIT_REPORT_MAX_BYTES: Final[int] = 64 * 1024
SKEPTIC_REVIEW_MAX_BYTES: Final[int] = MAX_OUTPUT_BLOB_BYTES

_REQUEST_JSON_LIMITS: Final[CanonicalJSONLimits] = CanonicalJSONLimits(
    max_payload_bytes=FOUR_TWOS_AUDIT_REQUEST_MAX_BYTES,
    max_depth=2,
    max_integer_digits=10,
)
_REPORT_JSON_LIMITS: Final[CanonicalJSONLimits] = CanonicalJSONLimits(
    max_payload_bytes=FOUR_TWOS_AUDIT_REPORT_MAX_BYTES,
    max_depth=2,
    max_integer_digits=20,
)

_REQUEST_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "authoritative_status_created",
        "authority_effect",
        "closure_created",
        "goal_payload_digest",
        "lean_check_observation_payload_digest",
        "profile",
        "schema_version",
        "skeptic_review_payload_digest",
        "source_archive_payload_digest",
        "type",
        "universal_claim_created",
    }
)
_REPORT_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "audit_request_payload_digest",
        "authoritative_status_created",
        "authority_effect",
        "certification_created",
        "closure_created",
        "goal_observation_binding_valid",
        "goal_payload_digest",
        "lean_check_observation_payload_digest",
        "lean_result",
        "profile",
        "ready_for_certification",
        "result",
        "schema_version",
        "skeptic_review_nonempty_utf8",
        "skeptic_review_payload_digest",
        "skeptic_review_size_bytes",
        "source_archive_payload_digest",
        "source_archive_size_bytes",
        "source_bindings_match",
        "task_claim_digest",
        "type",
        "universal_claim_created",
    }
)


def _fail(message: str) -> None:
    raise FourTwosFinalAuditError(message)


def _digest(value: object, *, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise FourTwosFinalAuditError(f"{label} must be a canonical digest") from exc


def _exact_bool(value: object, *, label: str) -> bool:
    if type(value) is not bool:
        _fail(f"{label} must be an exact boolean")
    return value


def _bounded_size(value: object, *, label: str, maximum: int) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        _fail(f"{label} is outside its byte bound")
    return value


def _decode(
    payload: bytes,
    *,
    label: str,
    maximum: int,
    limits: CanonicalJSONLimits,
) -> dict[str, Any]:
    if type(payload) is not bytes or not payload or len(payload) > maximum:
        _fail(f"{label} bytes are outside their bound")
    try:
        return decode_canonical_object(payload, label=label, limits=limits)
    except SATError as exc:
        raise FourTwosFinalAuditError(str(exc)) from exc


@dataclass(frozen=True, slots=True)
class FourTwosFinalAuditRequest:
    """Canonical role binding for the four exact retained audit inputs."""

    goal_payload_digest: str
    lean_check_observation_payload_digest: str
    source_archive_payload_digest: str
    skeptic_review_payload_digest: str

    def __post_init__(self) -> None:
        values = tuple(
            _digest(getattr(self, name), label=f"audit request {name}")
            for name in (
                "goal_payload_digest",
                "lean_check_observation_payload_digest",
                "source_archive_payload_digest",
                "skeptic_review_payload_digest",
            )
        )
        if len(set(values)) != len(values):
            _fail("audit request roles must bind four distinct payloads")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authoritative_status_created": False,
            "authority_effect": "none",
            "closure_created": False,
            "goal_payload_digest": self.goal_payload_digest,
            "lean_check_observation_payload_digest": (
                self.lean_check_observation_payload_digest
            ),
            "profile": FOUR_TWOS_AUDIT_REQUEST_PROFILE,
            "schema_version": 1,
            "skeptic_review_payload_digest": self.skeptic_review_payload_digest,
            "source_archive_payload_digest": self.source_archive_payload_digest,
            "type": FOUR_TWOS_AUDIT_REQUEST_TYPE,
            "universal_claim_created": False,
        }

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > FOUR_TWOS_AUDIT_REQUEST_MAX_BYTES:
            _fail("audit request exceeds its byte bound")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "FourTwosFinalAuditRequest":
        value = _decode(
            payload,
            label="FourTwos final audit request",
            maximum=FOUR_TWOS_AUDIT_REQUEST_MAX_BYTES,
            limits=_REQUEST_JSON_LIMITS,
        )
        try:
            require_exact_keys(
                value,
                _REQUEST_FIELDS,
                label="FourTwos final audit request",
            )
        except ValueError as exc:
            raise FourTwosFinalAuditError(str(exc)) from exc
        fixed: dict[str, object] = {
            "authoritative_status_created": False,
            "authority_effect": "none",
            "closure_created": False,
            "profile": FOUR_TWOS_AUDIT_REQUEST_PROFILE,
            "schema_version": 1,
            "type": FOUR_TWOS_AUDIT_REQUEST_TYPE,
            "universal_claim_created": False,
        }
        if any(
            type(value.get(name)) is not type(expected)
            or value.get(name) != expected
            for name, expected in fixed.items()
        ):
            _fail("FourTwos final audit request constants changed")
        result = cls(
            value.get("goal_payload_digest"),  # type: ignore[arg-type]
            value.get("lean_check_observation_payload_digest"),  # type: ignore[arg-type]
            value.get("source_archive_payload_digest"),  # type: ignore[arg-type]
            value.get("skeptic_review_payload_digest"),  # type: ignore[arg-type]
        )
        if result.to_bytes() != payload:
            _fail("FourTwos final audit request is not canonical")
        return result


@dataclass(frozen=True, slots=True)
class FourTwosFinalAuditReport:
    """Canonical readiness facts with no certification or authority effect."""

    audit_request_payload_digest: str
    goal_payload_digest: str
    lean_check_observation_payload_digest: str
    source_archive_payload_digest: str
    skeptic_review_payload_digest: str
    task_claim_digest: str
    lean_result: str
    goal_observation_binding_valid: bool
    source_bindings_match: bool
    skeptic_review_nonempty_utf8: bool
    source_archive_size_bytes: int
    skeptic_review_size_bytes: int

    def __post_init__(self) -> None:
        for name in (
            "audit_request_payload_digest",
            "goal_payload_digest",
            "lean_check_observation_payload_digest",
            "source_archive_payload_digest",
            "skeptic_review_payload_digest",
            "task_claim_digest",
        ):
            _digest(getattr(self, name), label=f"audit report {name}")
        if type(self.lean_result) is not str or self.lean_result not in LEAN_CHECK_RESULTS:
            _fail("audit report lean_result is unsupported")
        for name in (
            "goal_observation_binding_valid",
            "source_bindings_match",
            "skeptic_review_nonempty_utf8",
        ):
            _exact_bool(getattr(self, name), label=f"audit report {name}")
        _bounded_size(
            self.source_archive_size_bytes,
            label="audit report source_archive_size_bytes",
            maximum=LEAN_ARCHIVE_MAX_BYTES,
        )
        _bounded_size(
            self.skeptic_review_size_bytes,
            label="audit report skeptic_review_size_bytes",
            maximum=SKEPTIC_REVIEW_MAX_BYTES,
        )

    @property
    def ready_for_certification(self) -> bool:
        return (
            self.goal_observation_binding_valid
            and self.lean_result == "pass"
            and self.source_bindings_match
            and self.skeptic_review_nonempty_utf8
        )

    @property
    def result(self) -> str:
        return "ready-for-certification" if self.ready_for_certification else "not-ready"

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "audit_request_payload_digest": self.audit_request_payload_digest,
            "authoritative_status_created": False,
            "authority_effect": "none",
            "certification_created": False,
            "closure_created": False,
            "goal_observation_binding_valid": self.goal_observation_binding_valid,
            "goal_payload_digest": self.goal_payload_digest,
            "lean_check_observation_payload_digest": (
                self.lean_check_observation_payload_digest
            ),
            "lean_result": self.lean_result,
            "profile": FOUR_TWOS_AUDIT_REPORT_PROFILE,
            "ready_for_certification": self.ready_for_certification,
            "result": self.result,
            "schema_version": 1,
            "skeptic_review_nonempty_utf8": self.skeptic_review_nonempty_utf8,
            "skeptic_review_payload_digest": self.skeptic_review_payload_digest,
            "skeptic_review_size_bytes": self.skeptic_review_size_bytes,
            "source_archive_payload_digest": self.source_archive_payload_digest,
            "source_archive_size_bytes": self.source_archive_size_bytes,
            "source_bindings_match": self.source_bindings_match,
            "task_claim_digest": self.task_claim_digest,
            "type": FOUR_TWOS_AUDIT_REPORT_TYPE,
            "universal_claim_created": False,
        }

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > FOUR_TWOS_AUDIT_REPORT_MAX_BYTES:
            _fail("audit report exceeds its byte bound")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "FourTwosFinalAuditReport":
        value = _decode(
            payload,
            label="FourTwos final audit report",
            maximum=FOUR_TWOS_AUDIT_REPORT_MAX_BYTES,
            limits=_REPORT_JSON_LIMITS,
        )
        try:
            require_exact_keys(
                value,
                _REPORT_FIELDS,
                label="FourTwos final audit report",
            )
        except ValueError as exc:
            raise FourTwosFinalAuditError(str(exc)) from exc
        fixed: dict[str, object] = {
            "authoritative_status_created": False,
            "authority_effect": "none",
            "certification_created": False,
            "closure_created": False,
            "profile": FOUR_TWOS_AUDIT_REPORT_PROFILE,
            "schema_version": 1,
            "type": FOUR_TWOS_AUDIT_REPORT_TYPE,
            "universal_claim_created": False,
        }
        if any(
            type(value.get(name)) is not type(expected)
            or value.get(name) != expected
            for name, expected in fixed.items()
        ):
            _fail("FourTwos final audit report constants changed")
        report = cls(
            audit_request_payload_digest=value.get(
                "audit_request_payload_digest"
            ),  # type: ignore[arg-type]
            goal_payload_digest=value.get("goal_payload_digest"),  # type: ignore[arg-type]
            lean_check_observation_payload_digest=value.get(
                "lean_check_observation_payload_digest"
            ),  # type: ignore[arg-type]
            source_archive_payload_digest=value.get(
                "source_archive_payload_digest"
            ),  # type: ignore[arg-type]
            skeptic_review_payload_digest=value.get(
                "skeptic_review_payload_digest"
            ),  # type: ignore[arg-type]
            task_claim_digest=value.get("task_claim_digest"),  # type: ignore[arg-type]
            lean_result=value.get("lean_result"),  # type: ignore[arg-type]
            goal_observation_binding_valid=_exact_bool(
                value.get("goal_observation_binding_valid"),
                label="audit report goal_observation_binding_valid",
            ),
            source_bindings_match=_exact_bool(
                value.get("source_bindings_match"),
                label="audit report source_bindings_match",
            ),
            skeptic_review_nonempty_utf8=_exact_bool(
                value.get("skeptic_review_nonempty_utf8"),
                label="audit report skeptic_review_nonempty_utf8",
            ),
            source_archive_size_bytes=_bounded_size(
                value.get("source_archive_size_bytes"),
                label="audit report source_archive_size_bytes",
                maximum=LEAN_ARCHIVE_MAX_BYTES,
            ),
            skeptic_review_size_bytes=_bounded_size(
                value.get("skeptic_review_size_bytes"),
                label="audit report skeptic_review_size_bytes",
                maximum=SKEPTIC_REVIEW_MAX_BYTES,
            ),
        )
        if report.to_bytes() != payload:
            _fail("FourTwos final audit report summary is inconsistent")
        return report


def _request_for(
    *,
    goal: LeanGoal,
    observation: LeanCheckObservation,
    source_archive_payload_digest: str,
    skeptic_review_payload_digest: str,
) -> FourTwosFinalAuditRequest:
    if type(goal) is not LeanGoal:
        _fail("final audit goal has wrong type")
    if type(observation) is not LeanCheckObservation:
        _fail("final audit Lean observation has wrong type")
    goal.__post_init__()
    observation.__post_init__()
    return FourTwosFinalAuditRequest(
        goal.payload_digest,
        observation.payload_digest,
        _digest(source_archive_payload_digest, label="source archive digest"),
        _digest(skeptic_review_payload_digest, label="skeptic review digest"),
    )


def build_four_twos_final_audit(
    *,
    goal: LeanGoal,
    observation: LeanCheckObservation,
    source_archive_payload_digest: str,
    source_archive: bytes,
    skeptic_review_payload_digest: str,
    skeptic_review: bytes,
) -> FourTwosFinalAuditReport:
    """Audit exact retained bytes and derive only an inert readiness report."""

    request = _request_for(
        goal=goal,
        observation=observation,
        source_archive_payload_digest=source_archive_payload_digest,
        skeptic_review_payload_digest=skeptic_review_payload_digest,
    )
    if type(source_archive) is not bytes or len(source_archive) > LEAN_ARCHIVE_MAX_BYTES:
        _fail("final audit source archive is outside its byte bound")
    if sha256_digest(source_archive) != request.source_archive_payload_digest:
        _fail("final audit source archive bytes differ from their digest")
    if type(skeptic_review) is not bytes or len(skeptic_review) > SKEPTIC_REVIEW_MAX_BYTES:
        _fail("final audit skeptic review is outside its byte bound")
    if sha256_digest(skeptic_review) != request.skeptic_review_payload_digest:
        _fail("final audit skeptic review bytes differ from their digest")

    try:
        observation.require_for(goal)
        goal_observation_binding_valid = True
    except (EndToEndResearchWireError, TypeError, ValueError):
        goal_observation_binding_valid = False

    source_bindings_match = (
        request.source_archive_payload_digest
        == goal.source_payload_digest
        == observation.source_payload_digest
        == sha256_digest(source_archive)
    )
    try:
        decoded_review = skeptic_review.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        skeptic_review_nonempty_utf8 = False
    else:
        skeptic_review_nonempty_utf8 = bool(decoded_review)

    report = FourTwosFinalAuditReport(
        audit_request_payload_digest=request.payload_digest,
        goal_payload_digest=request.goal_payload_digest,
        lean_check_observation_payload_digest=(
            request.lean_check_observation_payload_digest
        ),
        source_archive_payload_digest=request.source_archive_payload_digest,
        skeptic_review_payload_digest=request.skeptic_review_payload_digest,
        task_claim_digest=goal.task_claim_digest,
        lean_result=observation.result,
        goal_observation_binding_valid=goal_observation_binding_valid,
        source_bindings_match=source_bindings_match,
        skeptic_review_nonempty_utf8=skeptic_review_nonempty_utf8,
        source_archive_size_bytes=len(source_archive),
        skeptic_review_size_bytes=len(skeptic_review),
    )
    report.__post_init__()
    return report


def _exact_inputs(
    envelope: ResearchNodeEnvelope,
    resolved_inputs: Mapping[str, bytes],
) -> tuple[
    FourTwosFinalAuditRequest,
    LeanGoal,
    LeanCheckObservation,
    bytes,
    bytes,
]:
    if type(envelope) is not ResearchNodeEnvelope:
        _fail("final audit envelope has wrong type")
    envelope.__post_init__()
    if not isinstance(resolved_inputs, Mapping):
        _fail("final audit resolved inputs must be a mapping")
    required = {envelope.target_digest, *envelope.context_digests}
    if set(resolved_inputs) != required:
        _fail("final audit resolved inputs differ from target and contexts")
    exact: dict[str, bytes] = {}
    for digest_value, payload in resolved_inputs.items():
        _digest(digest_value, label="final audit input digest")
        if type(payload) is not bytes or sha256_digest(payload) != digest_value:
            _fail("final audit input bytes differ from their digest")
        exact[digest_value] = payload

    request = FourTwosFinalAuditRequest.from_bytes(exact[envelope.target_digest])
    expected_contexts = tuple(
        sorted(
            (
                request.goal_payload_digest,
                request.lean_check_observation_payload_digest,
                request.source_archive_payload_digest,
                request.skeptic_review_payload_digest,
            )
        )
    )
    if envelope.context_digests != expected_contexts:
        _fail("final audit contexts differ from the exact role binding")
    goal = LeanGoal.from_bytes(exact[request.goal_payload_digest])
    observation = LeanCheckObservation.from_bytes(
        exact[request.lean_check_observation_payload_digest]
    )
    if goal.payload_digest != request.goal_payload_digest:
        _fail("final audit goal differs from its request digest")
    if observation.payload_digest != request.lean_check_observation_payload_digest:
        _fail("final audit Lean observation differs from its request digest")
    source_archive = exact[request.source_archive_payload_digest]
    skeptic_review = exact[request.skeptic_review_payload_digest]
    return request, goal, observation, source_archive, skeptic_review


def _transform(
    envelope: ResearchNodeEnvelope,
    resolved_inputs: Mapping[str, bytes],
) -> tuple[tuple[str, bytes], ...]:
    request, goal, observation, source_archive, skeptic_review = _exact_inputs(
        envelope,
        resolved_inputs,
    )
    report = build_four_twos_final_audit(
        goal=goal,
        observation=observation,
        source_archive_payload_digest=request.source_archive_payload_digest,
        source_archive=source_archive,
        skeptic_review_payload_digest=request.skeptic_review_payload_digest,
        skeptic_review=skeptic_review,
    )
    if report.audit_request_payload_digest != request.payload_digest:
        _fail("final audit report differs from its exact request")
    return ((FOUR_TWOS_AUDIT_REPORT_MEDIA_TYPE, report.to_bytes()),)


_COMPONENT_SOURCE_DIGEST: Final[str] = sha256_digest(Path(__file__).read_bytes())


def deterministic_four_twos_audit_worker_identity() -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "action_kind": AUDIT_FOUR_TWOS,
                "component_source_digest": _COMPONENT_SOURCE_DIGEST,
                "profile": "proofgraph.spiders.research.final-audit-worker/1",
                "runtime": "in-process-zero-tool",
            }
        )
    )


def deterministic_four_twos_audit_checker_identity() -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "action_kind": AUDIT_FOUR_TWOS,
                "capability": FOUR_TWOS_AUDIT_CHECKER_CAPABILITY,
                "component_source_digest": _COMPONENT_SOURCE_DIGEST,
                "profile": "proofgraph.spiders.research.final-audit-checker/1",
            }
        )
    )


class DeterministicFourTwosAuditWorker:
    """Resolve exact retained inputs and emit one deterministic audit report."""

    __slots__ = ("store", "_call_count")

    def __init__(self, store: ContentAddressedStore) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("final audit worker requires a content-addressed store")
        self.store = store
        self._call_count = 0

    @property
    def call_count(self) -> int:
        return self._call_count

    def __call__(self, envelope: ResearchNodeEnvelope) -> tuple[tuple[str, bytes], ...]:
        required = {envelope.target_digest, *envelope.context_digests}
        resolved = {
            digest_value: self.store.get(digest_value)
            for digest_value in required
        }
        outputs = _transform(envelope, resolved)
        self._call_count += 1
        return outputs


class DeterministicFourTwosAuditChecker:
    """Recompute the report and accept only exact canonical audit bytes."""

    interface_version = "research.checker/1"
    capability = FOUR_TWOS_AUDIT_CHECKER_CAPABILITY

    @staticmethod
    def _invalid(reason: str) -> RawResearchCheckOutcome:
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.INVALID_CANDIDATE,
            (),
            (reason,),
        )

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            envelope.__post_init__()
            submission.require_for(envelope)
        except Exception:
            return self._invalid("four-twos-audit-submission-malformed")
        if (
            submission.worker_identity_digest
            != deterministic_four_twos_audit_worker_identity()
        ):
            return self._invalid("four-twos-audit-worker-binding-mismatch")
        if (
            len(submission.outputs) != 1
            or submission.outputs[0].media_type != FOUR_TWOS_AUDIT_REPORT_MEDIA_TYPE
        ):
            return self._invalid("four-twos-audit-output-shape-mismatch")
        try:
            expected = _transform(envelope, resolved_inputs)
            actual = tuple(
                (item.media_type, item.payload) for item in submission.outputs
            )
            if actual != expected:
                return self._invalid("four-twos-audit-output-mismatch")
            report = FourTwosFinalAuditReport.from_bytes(
                submission.outputs[0].payload
            )
        except Exception:
            return self._invalid("four-twos-audit-output-invalid")
        reason = (
            "four-twos-audit-ready"
            if report.ready_for_certification
            else "four-twos-audit-not-ready"
        )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            (submission.outputs[0].payload_digest,),
            (reason,),
        )


_IN_PROCESS_AUDIT_BOUNDARY: Final[str] = sha256_digest(
    canonical_json_bytes(
        {
            "network": "disabled",
            "profile": "proofgraph.research.in-process-zero-tool-final-audit/1",
            "tools": [],
        }
    )
)


def build_four_twos_audit_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    goal: LeanGoal,
    observation: LeanCheckObservation,
    source_archive_payload_digest: str,
    skeptic_review_payload_digest: str,
    max_wall_time_ms: int = 30_000,
) -> ProposedResearchAction:
    """Build a zero-tool action over four already-retained exact inputs."""

    _digest(frontier_digest, label="final audit frontier digest")
    request = _request_for(
        goal=goal,
        observation=observation,
        source_archive_payload_digest=source_archive_payload_digest,
        skeptic_review_payload_digest=skeptic_review_payload_digest,
    )
    request_blob = ResearchOutputBlob.capture(
        FOUR_TWOS_AUDIT_REQUEST_MEDIA_TYPE,
        request.to_bytes(),
    )
    envelope = ResearchNodeEnvelope(
        node_id=f"spider-audit-four-twos-{request.payload_digest[7:19]}",
        frontier_digest=frontier_digest,
        target_digest=request.payload_digest,
        context_digests=tuple(
            sorted(
                (
                    request.goal_payload_digest,
                    request.lean_check_observation_payload_digest,
                    request.source_archive_payload_digest,
                    request.skeptic_review_payload_digest,
                )
            )
        ),
        instruction=(
            "Recompute the canonical authority-inert FourTwos final audit from "
            "the exact role-bound Lean goal, Lean observation, source archive, "
            "and skeptic review. Use no tools and create no certification."
        ),
        budget=ResearchResourceBudget(
            max_output_blobs=1,
            max_output_blob_bytes=FOUR_TWOS_AUDIT_REPORT_MAX_BYTES,
            max_total_output_bytes=FOUR_TWOS_AUDIT_REPORT_MAX_BYTES,
            max_wall_time_ms=max_wall_time_ms,
            max_peak_memory_bytes=1 << 30,
            max_tool_calls=0,
            max_network_requests=0,
        ),
        tool_policy=ResearchToolPolicy(_IN_PROCESS_AUDIT_BOUNDARY),
        network_policy=ResearchNetworkPolicy(),
    )
    binding = ResearchActionBinding(
        node_envelope_digest=envelope.payload_digest,
        adapter_id=adapter_id,
        action_kind=AUDIT_FOUR_TWOS,
        strategy_id="deterministic-four-twos-final-audit-v1",
        worker_identity_digest=deterministic_four_twos_audit_worker_identity(),
        checker_capability=FOUR_TWOS_AUDIT_CHECKER_CAPABILITY,
        checker_identity_digest=deterministic_four_twos_audit_checker_identity(),
    ).with_digest()
    return ProposedResearchAction(binding, envelope, (request_blob,))


__all__ = [
    "AUDIT_FOUR_TWOS",
    "FOUR_TWOS_AUDIT_CHECKER_CAPABILITY",
    "FOUR_TWOS_AUDIT_REPORT_MAX_BYTES",
    "FOUR_TWOS_AUDIT_REPORT_MEDIA_TYPE",
    "FOUR_TWOS_AUDIT_REPORT_PROFILE",
    "FOUR_TWOS_AUDIT_REPORT_TYPE",
    "FOUR_TWOS_AUDIT_REQUEST_MAX_BYTES",
    "FOUR_TWOS_AUDIT_REQUEST_MEDIA_TYPE",
    "FOUR_TWOS_AUDIT_REQUEST_PROFILE",
    "FOUR_TWOS_AUDIT_REQUEST_TYPE",
    "SKEPTIC_REVIEW_MAX_BYTES",
    "SKEPTIC_REVIEW_MEDIA_TYPE",
    "DeterministicFourTwosAuditChecker",
    "DeterministicFourTwosAuditWorker",
    "FourTwosFinalAuditError",
    "FourTwosFinalAuditReport",
    "FourTwosFinalAuditRequest",
    "build_four_twos_audit_action",
    "build_four_twos_final_audit",
    "deterministic_four_twos_audit_checker_identity",
    "deterministic_four_twos_audit_worker_identity",
]
