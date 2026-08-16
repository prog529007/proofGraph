"""Canonical, authority-inert reports for calibration batch rehearsals.

This module compares observations that another component has already made.  It
does not run campaigns, inspect packages, persist runtime records, approve
semantic locks, derive claim status, or issue closures.  In particular, a
``CalibrationBatchReport`` is descriptive test evidence and is never accepted
in place of any authority-bearing ProofGraph record.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import json
import math
import re
from typing import Any, ClassVar

from .canonical import (
    CanonicalizationError,
    DigestValidationError,
    SCHEMA_VERSION,
    SchemaValidationError,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from .models import ClaimStatus, ScopeRef, StrictModel
from .result_identity import ClaimResultIdentity


BATCH_REPORT_TYPE = "proofgraph.calibration-batch-report/1"
BATCH_AUTHORITY_EFFECT = "none"
BATCH_LIFECYCLE_CLASSIFICATION = "test_only_rehearsal"
MAX_BATCH_REPORT_BYTES = 1_048_576
MAX_BATCH_REPORT_DEPTH = 32
MAX_BATCH_REPORT_NODES = 50_000

_TOKEN_RE = re.compile(r"\A[a-z][a-z0-9_.-]{0,127}\Z")
_ATTEMPT_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z")
_IDENTITY_FIELD_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]{0,63}\Z")


class CalibrationBatchError(SchemaValidationError):
    """A calibration batch report is malformed, inconsistent, or noncanonical."""


class CalibrationScenario(str, Enum):
    ORDINARY = "ordinary"
    OPERATION_LIMIT_EXHAUSTED = "operation-limit-exhausted"
    TIMEOUT_AFTER_VALID_OUTPUT = "timeout-after-valid-output"
    MALFORMED_CANDIDATE = "malformed-candidate"
    VALIDATOR_DISAGREEMENT = "validator-disagreement"


class ObservationDisposition(str, Enum):
    ELIGIBLE_CLOSURE_OBSERVED = "eligible_closure_observed"
    UNRESOLVED_RESULT = "unresolved_result"
    REJECTED_NON_AUTHORIZING = "rejected_non_authorizing"
    QUARANTINED_NON_AUTHORIZING = "quarantined_non_authorizing"


_EXPECTED_CONTROL_DISPOSITIONS = {
    CalibrationScenario.OPERATION_LIMIT_EXHAUSTED: (
        ObservationDisposition.UNRESOLVED_RESULT
    ),
    CalibrationScenario.TIMEOUT_AFTER_VALID_OUTPUT: (
        ObservationDisposition.UNRESOLVED_RESULT
    ),
    CalibrationScenario.MALFORMED_CANDIDATE: (
        ObservationDisposition.REJECTED_NON_AUTHORIZING
    ),
    CalibrationScenario.VALIDATOR_DISAGREEMENT: (
        ObservationDisposition.REJECTED_NON_AUTHORIZING
    ),
}


def _require_token(value: str, *, label: str) -> None:
    if not isinstance(value, str) or _TOKEN_RE.fullmatch(value) is None:
        raise CalibrationBatchError(f"{label} must be a lowercase calibration token")


def _require_trimmed(value: str, *, label: str) -> None:
    if (
        not isinstance(value, str)
        or not value
        or value.strip() != value
        or "\x00" in value
    ):
        raise CalibrationBatchError(
            f"{label} must be a nonempty trimmed string without NUL"
        )


def _require_digest(value: str, *, label: str, draft: bool = False) -> None:
    if draft and value == "":
        return
    try:
        validate_digest(value)
    except (DigestValidationError, TypeError) as exc:
        raise CalibrationBatchError(f"{label} must be an exact SHA-256 digest") from exc


def expected_control_disposition(
    scenario: CalibrationScenario,
) -> ObservationDisposition:
    """Return the non-authorizing disposition expected for one failure control."""

    if not isinstance(scenario, CalibrationScenario):
        raise TypeError("scenario must be a CalibrationScenario")
    try:
        return _EXPECTED_CONTROL_DISPOSITIONS[scenario]
    except KeyError as exc:
        raise ValueError("ordinary runs are not failure controls") from exc


@dataclass(frozen=True, slots=True, kw_only=True)
class CalibrationCaseKey(StrictModel):
    """Status-free identity of the proposition exercised by one calibration."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    calibration_id: str
    problem_manifest_digest: str
    claim_digest: str
    logical_scope: ScopeRef

    def __post_init__(self) -> None:
        super().__post_init__()
        if type(self.logical_scope) is not ScopeRef:
            raise CalibrationBatchError(
                "CalibrationCaseKey.logical_scope must be an exact ScopeRef"
            )
        _require_digest(self.digest, label="CalibrationCaseKey.digest", draft=True)
        _require_token(self.calibration_id, label="CalibrationCaseKey.calibration_id")
        _require_digest(
            self.problem_manifest_digest,
            label="CalibrationCaseKey.problem_manifest_digest",
        )
        _require_digest(self.claim_digest, label="CalibrationCaseKey.claim_digest")


@dataclass(frozen=True, slots=True, kw_only=True)
class RunRecordRef(StrictModel):
    """Exact identity and envelope metadata for one immutable ledger record."""

    schema_version: int = SCHEMA_VERSION
    record_id: str
    kind: str
    envelope_digest: str
    identity_field: str | None = None

    def __post_init__(self) -> None:
        super().__post_init__()
        _require_digest(self.record_id, label="RunRecordRef.record_id")
        _require_digest(self.envelope_digest, label="RunRecordRef.envelope_digest")
        _require_trimmed(self.kind, label="RunRecordRef.kind")
        if self.identity_field is None:
            if self.record_id != self.envelope_digest:
                raise CalibrationBatchError(
                    "a digestless RunRecordRef must use its envelope digest as record_id"
                )
        elif _IDENTITY_FIELD_RE.fullmatch(self.identity_field) is None:
            raise CalibrationBatchError(
                "RunRecordRef.identity_field has invalid identifier syntax"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class RunResourceUsage(StrictModel):
    """Aggregate measured facts for one already-completed runtime workspace."""

    schema_version: int = SCHEMA_VERSION
    attempt_count: int
    terminal_attempt_count: int
    telemetry_count: int
    token_cost: int
    compute_cost: float
    wall_time_seconds: float
    peak_memory_bytes: int

    def __post_init__(self) -> None:
        super().__post_init__()
        integer_values = (
            self.attempt_count,
            self.terminal_attempt_count,
            self.telemetry_count,
            self.token_cost,
            self.peak_memory_bytes,
        )
        if any(value < 0 for value in integer_values):
            raise CalibrationBatchError("run resource usage must be nonnegative")
        if self.terminal_attempt_count > self.attempt_count:
            raise CalibrationBatchError(
                "terminal_attempt_count cannot exceed attempt_count"
            )
        if not math.isfinite(self.compute_cost) or not math.isfinite(
            self.wall_time_seconds
        ):
            raise CalibrationBatchError("run resource costs must be finite")
        if self.compute_cost < 0 or self.wall_time_seconds < 0:
            raise CalibrationBatchError("run resource costs must be nonnegative")


def _record_ref_sort_key(ref: RunRecordRef) -> tuple[str, str, str, str]:
    return (
        ref.record_id,
        ref.kind,
        ref.envelope_digest,
        ref.identity_field or "",
    )


def run_ledger_snapshot_digest(record_refs: tuple[RunRecordRef, ...]) -> str:
    """Derive a path-free identity for the exact immutable ledger record set."""

    if type(record_refs) is not tuple or any(
        type(ref) is not RunRecordRef for ref in record_refs
    ):
        raise CalibrationBatchError(
            "record_refs must be an exact tuple of RunRecordRef values"
        )
    return sha256_digest(
        canonical_json_bytes(
            {
                "record_refs": [ref.to_dict() for ref in record_refs],
                "schema_version": SCHEMA_VERSION,
                "type": "proofgraph.calibration-run-ledger-snapshot/1",
            }
        )
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class RunProvenanceIdentity(StrictModel):
    """Digest-bound runtime provenance, distinct from semantic result identity."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    campaign_spec_digest: str
    ledger_snapshot_digest: str
    attempt_ids: tuple[str, ...]
    record_refs: tuple[RunRecordRef, ...]
    resource_usage: RunResourceUsage

    def __post_init__(self) -> None:
        super().__post_init__()
        if type(self.resource_usage) is not RunResourceUsage:
            raise CalibrationBatchError(
                "RunProvenanceIdentity.resource_usage must be exact"
            )
        if any(type(ref) is not RunRecordRef for ref in self.record_refs):
            raise CalibrationBatchError(
                "RunProvenanceIdentity.record_refs must contain exact RunRecordRef values"
            )
        _require_digest(self.digest, label="RunProvenanceIdentity.digest", draft=True)
        _require_digest(
            self.campaign_spec_digest,
            label="RunProvenanceIdentity.campaign_spec_digest",
        )
        _require_digest(
            self.ledger_snapshot_digest,
            label="RunProvenanceIdentity.ledger_snapshot_digest",
        )
        if tuple(sorted(set(self.attempt_ids))) != self.attempt_ids:
            raise CalibrationBatchError(
                "RunProvenanceIdentity.attempt_ids must be sorted and duplicate-free"
            )
        for attempt_id in self.attempt_ids:
            if _ATTEMPT_ID_RE.fullmatch(attempt_id) is None:
                raise CalibrationBatchError(
                    "RunProvenanceIdentity contains an invalid attempt ID"
                )
        if self.resource_usage.attempt_count != len(self.attempt_ids):
            raise CalibrationBatchError(
                "resource attempt_count must equal the number of attempt_ids"
            )
        if not self.record_refs:
            raise CalibrationBatchError(
                "RunProvenanceIdentity.record_refs must not be empty"
            )
        if tuple(sorted(self.record_refs, key=_record_ref_sort_key)) != self.record_refs:
            raise CalibrationBatchError(
                "RunProvenanceIdentity.record_refs must be canonically sorted"
            )
        record_ids = tuple(ref.record_id for ref in self.record_refs)
        if len(set(record_ids)) != len(record_ids):
            raise CalibrationBatchError(
                "RunProvenanceIdentity.record_refs must have unique record_id values"
            )
        if not any(
            ref.kind == "CampaignSpec"
            and ref.record_id == self.campaign_spec_digest
            for ref in self.record_refs
        ):
            raise CalibrationBatchError(
                "run provenance does not contain its bound CampaignSpec record"
            )
        if self.ledger_snapshot_digest != run_ledger_snapshot_digest(
            self.record_refs
        ):
            raise CalibrationBatchError(
                "run provenance ledger snapshot digest differs from its record set"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class CalibrationRunObservation(StrictModel):
    """One observed run outcome, including unexpected or unsafe outcomes."""

    schema_version: int = SCHEMA_VERSION
    ordinal: int
    case_key_digest: str
    scenario: CalibrationScenario
    observed_classification: str
    disposition: ObservationDisposition
    observed_status: ClaimStatus
    provenance: RunProvenanceIdentity
    result_identity: ClaimResultIdentity | None = None
    closure_record_digest: str | None = None
    producer_receipt_digest: str | None = None

    def __post_init__(self) -> None:
        super().__post_init__()
        if type(self.provenance) is not RunProvenanceIdentity:
            raise CalibrationBatchError(
                "CalibrationRunObservation.provenance must be exact"
            )
        if (
            self.result_identity is not None
            and type(self.result_identity) is not ClaimResultIdentity
        ):
            raise CalibrationBatchError(
                "CalibrationRunObservation.result_identity must be exact"
            )
        if self.ordinal < 1:
            raise CalibrationBatchError(
                "CalibrationRunObservation.ordinal must be positive"
            )
        _require_digest(
            self.case_key_digest,
            label="CalibrationRunObservation.case_key_digest",
        )
        _require_token(
            self.observed_classification,
            label="CalibrationRunObservation.observed_classification",
        )
        self.provenance.require_valid_digest()
        closed = self.observed_status in {ClaimStatus.PROVED, ClaimStatus.DISPROVED}
        if closed:
            if self.disposition is not ObservationDisposition.ELIGIBLE_CLOSURE_OBSERVED:
                raise CalibrationBatchError(
                    "a closed observation must use eligible_closure_observed"
                )
            if self.result_identity is None or self.closure_record_digest is None:
                raise CalibrationBatchError(
                    "a closed observation must bind result and closure identities"
                )
            self.result_identity.require_valid_digest()
            if self.result_identity.derived_status is not self.observed_status:
                raise CalibrationBatchError(
                    "observed status must match the bound result identity"
                )
            _require_digest(
                self.closure_record_digest,
                label="CalibrationRunObservation.closure_record_digest",
            )
        else:
            if self.observed_status is not ClaimStatus.UNRESOLVED:
                raise CalibrationBatchError("unknown observed claim status")
            if self.disposition is ObservationDisposition.ELIGIBLE_CLOSURE_OBSERVED:
                raise CalibrationBatchError(
                    "an unresolved observation cannot claim an eligible closure"
                )
            if self.result_identity is not None or self.closure_record_digest is not None:
                raise CalibrationBatchError(
                    "an unresolved observation cannot bind result or closure identities"
                )
        if self.producer_receipt_digest is not None:
            _require_digest(
                self.producer_receipt_digest,
                label="CalibrationRunObservation.producer_receipt_digest",
            )
        referenced_records = {
            (ref.kind, ref.record_id) for ref in self.provenance.record_refs
        }
        if (
            self.closure_record_digest is not None
            and ("ClosureRecord", self.closure_record_digest)
            not in referenced_records
        ):
            raise CalibrationBatchError(
                "observation closure is absent from its run provenance"
            )
        if self.producer_receipt_digest is not None and not any(
            kind in {"ProducerIsolationReceipt", "ProducerIsolationReceiptV2"}
            and record_id == self.producer_receipt_digest
            for kind, record_id in referenced_records
        ):
            raise CalibrationBatchError(
                "observation producer receipt is absent from its run provenance"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class CalibrationCaseReport(StrictModel):
    """Declared expectation and observed runs for one status-free case key."""

    schema_version: int = SCHEMA_VERSION
    case_key: CalibrationCaseKey
    declared_expected_status: ClaimStatus
    runs: tuple[CalibrationRunObservation, ...]

    def __post_init__(self) -> None:
        super().__post_init__()
        if type(self.case_key) is not CalibrationCaseKey:
            raise CalibrationBatchError("CalibrationCaseReport.case_key must be exact")
        if any(type(run) is not CalibrationRunObservation for run in self.runs):
            raise CalibrationBatchError(
                "CalibrationCaseReport.runs must contain exact observations"
            )
        self.case_key.require_valid_digest()
        if self.declared_expected_status not in {
            ClaimStatus.PROVED,
            ClaimStatus.DISPROVED,
        }:
            raise CalibrationBatchError(
                "declared_expected_status must be proved or disproved"
            )
        if not self.runs:
            raise CalibrationBatchError("CalibrationCaseReport.runs must not be empty")
        if tuple(run.ordinal for run in self.runs) != tuple(
            range(1, len(self.runs) + 1)
        ):
            raise CalibrationBatchError(
                "case run ordinals must be ordered and contiguous from one"
            )
        for run in self.runs:
            if run.case_key_digest != self.case_key.digest:
                raise CalibrationBatchError(
                    "run observation does not match its status-free case key"
                )
            result = run.result_identity
            if result is None:
                continue
            if (
                result.problem_manifest_digest
                != self.case_key.problem_manifest_digest
                or result.claim_digest != self.case_key.claim_digest
                or result.logical_scope != self.case_key.logical_scope
            ):
                raise CalibrationBatchError(
                    "run result identity does not match its status-free case key"
                )


@dataclass(frozen=True, slots=True, kw_only=True)
class CalibrationBatchAssessment(StrictModel):
    """Fully derived pass/fail summary; none of its fields are assertions of truth."""

    schema_version: int = SCHEMA_VERSION
    passed: bool
    ordinary_repetitions_satisfied: bool
    required_controls_covered: bool
    expected_outcomes_observed: bool
    controls_non_authorizing: bool
    result_identities_stable: bool
    run_provenance_distinct: bool
    case_count: int
    observation_count: int
    ordinary_observation_count: int
    control_observation_count: int
    eligible_closure_observation_count: int
    unresolved_observation_count: int
    distinct_semantic_result_count: int
    distinct_run_provenance_count: int

    def __post_init__(self) -> None:
        super().__post_init__()
        counts = (
            self.case_count,
            self.observation_count,
            self.ordinary_observation_count,
            self.control_observation_count,
            self.eligible_closure_observation_count,
            self.unresolved_observation_count,
            self.distinct_semantic_result_count,
            self.distinct_run_provenance_count,
        )
        if any(value < 0 for value in counts):
            raise CalibrationBatchError("assessment counts must be nonnegative")
        if self.case_count < 1:
            raise CalibrationBatchError("assessment must cover at least one case")
        if (
            self.ordinary_observation_count + self.control_observation_count
            != self.observation_count
        ):
            raise CalibrationBatchError("assessment scenario counts do not add up")
        if (
            self.eligible_closure_observation_count
            + self.unresolved_observation_count
            != self.observation_count
        ):
            raise CalibrationBatchError("assessment status counts do not add up")
        if self.distinct_semantic_result_count > self.eligible_closure_observation_count:
            raise CalibrationBatchError(
                "distinct semantic results cannot exceed closed observations"
            )
        if self.distinct_run_provenance_count > self.observation_count:
            raise CalibrationBatchError(
                "distinct run provenance cannot exceed observations"
            )
        expected_passed = all(
            (
                self.ordinary_repetitions_satisfied,
                self.required_controls_covered,
                self.expected_outcomes_observed,
                self.controls_non_authorizing,
                self.result_identities_stable,
                self.run_provenance_distinct,
            )
        )
        if self.passed != expected_passed:
            raise CalibrationBatchError(
                "assessment passed flag must be derived from its component checks"
            )


@dataclass(frozen=True, slots=True, kw_only=True)
class CalibrationBatchNonclaims(StrictModel):
    """Explicit statements that a rehearsal report does not make."""

    schema_version: int = SCHEMA_VERSION
    report_confers_authority: bool
    mathematical_novelty_claimed: bool
    real_semantic_approval_claimed: bool
    production_readiness_claimed: bool

    def __post_init__(self) -> None:
        super().__post_init__()
        if any(
            (
                self.report_confers_authority,
                self.mathematical_novelty_claimed,
                self.real_semantic_approval_claimed,
                self.production_readiness_claimed,
            )
        ):
            raise CalibrationBatchError("all calibration batch nonclaim flags must be false")


def _validate_required_controls(
    required_controls: tuple[CalibrationScenario, ...],
) -> None:
    if type(required_controls) is not tuple or any(
        type(item) is not CalibrationScenario for item in required_controls
    ):
        raise CalibrationBatchError(
            "required_controls must be an exact tuple of CalibrationScenario values"
        )
    if not required_controls:
        raise CalibrationBatchError("required_controls must not be empty")
    if CalibrationScenario.ORDINARY in required_controls:
        raise CalibrationBatchError("ordinary is not a failure control")
    values = tuple(item.value for item in required_controls)
    if tuple(sorted(set(values))) != values:
        raise CalibrationBatchError(
            "required_controls must be sorted and duplicate-free"
        )


def derive_batch_assessment(
    cases: tuple[CalibrationCaseReport, ...],
    *,
    ordinary_repetitions: int,
    required_controls: tuple[CalibrationScenario, ...],
) -> CalibrationBatchAssessment:
    """Derive descriptive batch checks without deriving any mathematical status."""

    if type(ordinary_repetitions) is not int or ordinary_repetitions < 2:
        raise CalibrationBatchError("ordinary_repetitions must be an integer at least two")
    if type(cases) is not tuple or any(
        type(case) is not CalibrationCaseReport for case in cases
    ):
        raise CalibrationBatchError(
            "cases must be an exact tuple of CalibrationCaseReport values"
        )
    _validate_required_controls(required_controls)
    if not cases:
        raise CalibrationBatchError("a calibration batch must contain at least one case")

    runs = tuple(run for case in cases for run in case.runs)
    ordinary = tuple(
        run for run in runs if run.scenario is CalibrationScenario.ORDINARY
    )
    controls = tuple(
        run for run in runs if run.scenario is not CalibrationScenario.ORDINARY
    )
    repetitions_satisfied = all(
        len(ordinary_runs) == ordinary_repetitions
        and len({run.provenance.digest for run in ordinary_runs})
        == ordinary_repetitions
        for case in cases
        for ordinary_runs in (
            tuple(
                run
                for run in case.runs
                if run.scenario is CalibrationScenario.ORDINARY
            ),
        )
    )
    required_control_values = tuple(item.value for item in required_controls)
    controls_covered = all(
        tuple(
            sorted(
                run.scenario.value
                for run in case.runs
                if run.scenario is not CalibrationScenario.ORDINARY
            )
        )
        == required_control_values
        for case in cases
    )
    expected_outcomes = all(
        run.disposition is ObservationDisposition.ELIGIBLE_CLOSURE_OBSERVED
        and run.observed_status is case.declared_expected_status
        and run.observed_classification == "eligible-closure-observed"
        and run.result_identity is not None
        for case in cases
        for run in case.runs
        if run.scenario is CalibrationScenario.ORDINARY
    ) and bool(ordinary)
    controls_non_authorizing = all(
        run.observed_status is ClaimStatus.UNRESOLVED
        and run.disposition is expected_control_disposition(run.scenario)
        and run.observed_classification == run.scenario.value
        and run.result_identity is None
        and run.closure_record_digest is None
        and not any(
            ref.kind
            in {
                "AuditRecord",
                "ClosureRecord",
                "ReproductionExecutionRecord",
                "ReproductionRecord",
            }
            for ref in run.provenance.record_refs
        )
        for run in controls
    ) and bool(controls)
    identities_stable = all(
        len(
            {
                run.result_identity.digest
                for run in case.runs
                if run.scenario is CalibrationScenario.ORDINARY
                and run.result_identity is not None
            }
        )
        <= 1
        for case in cases
    )
    semantic_digests = {
        run.result_identity.digest
        for run in runs
        if run.result_identity is not None
    }
    provenance_digests = {run.provenance.digest for run in runs}
    producer_receipt_digests = tuple(
        run.producer_receipt_digest for run in runs
    )
    provenance_distinct = (
        all(item is not None for item in producer_receipt_digests)
        and len(set(producer_receipt_digests)) == len(runs)
        and len(provenance_digests) == len(runs)
    )
    eligible_count = sum(
        run.disposition is ObservationDisposition.ELIGIBLE_CLOSURE_OBSERVED
        for run in runs
    )
    unresolved_count = sum(
        run.observed_status is ClaimStatus.UNRESOLVED for run in runs
    )
    component_checks = (
        repetitions_satisfied,
        controls_covered,
        expected_outcomes,
        controls_non_authorizing,
        identities_stable,
        provenance_distinct,
    )
    return CalibrationBatchAssessment(
        passed=all(component_checks),
        ordinary_repetitions_satisfied=repetitions_satisfied,
        required_controls_covered=controls_covered,
        expected_outcomes_observed=expected_outcomes,
        controls_non_authorizing=controls_non_authorizing,
        result_identities_stable=identities_stable,
        run_provenance_distinct=provenance_distinct,
        case_count=len(cases),
        observation_count=len(runs),
        ordinary_observation_count=len(ordinary),
        control_observation_count=len(controls),
        eligible_closure_observation_count=eligible_count,
        unresolved_observation_count=unresolved_count,
        distinct_semantic_result_count=len(semantic_digests),
        distinct_run_provenance_count=len(provenance_digests),
    )


@dataclass(frozen=True, slots=True, kw_only=True)
class CalibrationBatchReport(StrictModel):
    """Canonical test-only report with no effect on ProofGraph authority."""

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    type: str
    authority_effect: str
    lifecycle_classification: str
    registry_digest: str
    family_id: str
    generation_commitment_payload_digest: str
    ordinary_repetitions: int
    required_controls: tuple[CalibrationScenario, ...]
    cases: tuple[CalibrationCaseReport, ...]
    assessment: CalibrationBatchAssessment
    nonclaims: CalibrationBatchNonclaims

    def __post_init__(self) -> None:
        super().__post_init__()
        if any(type(case) is not CalibrationCaseReport for case in self.cases):
            raise CalibrationBatchError(
                "CalibrationBatchReport.cases must contain exact case reports"
            )
        if type(self.assessment) is not CalibrationBatchAssessment:
            raise CalibrationBatchError("CalibrationBatchReport.assessment must be exact")
        if type(self.nonclaims) is not CalibrationBatchNonclaims:
            raise CalibrationBatchError("CalibrationBatchReport.nonclaims must be exact")
        _require_digest(self.digest, label="CalibrationBatchReport.digest", draft=True)
        if self.type != BATCH_REPORT_TYPE:
            raise CalibrationBatchError(f"type must be exactly {BATCH_REPORT_TYPE!r}")
        if self.authority_effect != BATCH_AUTHORITY_EFFECT:
            raise CalibrationBatchError("batch report authority_effect must be none")
        if self.lifecycle_classification != BATCH_LIFECYCLE_CLASSIFICATION:
            raise CalibrationBatchError(
                "batch report lifecycle must be test_only_rehearsal"
            )
        _require_digest(self.registry_digest, label="CalibrationBatchReport.registry_digest")
        _require_token(self.family_id, label="CalibrationBatchReport.family_id")
        _require_digest(
            self.generation_commitment_payload_digest,
            label="CalibrationBatchReport.generation_commitment_payload_digest",
        )
        if type(self.ordinary_repetitions) is not int or self.ordinary_repetitions < 2:
            raise CalibrationBatchError(
                "ordinary_repetitions must be an integer at least two"
            )
        _validate_required_controls(self.required_controls)
        if not self.cases:
            raise CalibrationBatchError("CalibrationBatchReport.cases must not be empty")
        calibration_ids = tuple(case.case_key.calibration_id for case in self.cases)
        if tuple(sorted(calibration_ids)) != calibration_ids or len(
            set(calibration_ids)
        ) != len(calibration_ids):
            raise CalibrationBatchError(
                "report cases must be sorted by unique calibration_id"
            )
        case_digests = tuple(case.case_key.digest for case in self.cases)
        if len(set(case_digests)) != len(case_digests):
            raise CalibrationBatchError("report cases must have unique case keys")
        expected = derive_batch_assessment(
            self.cases,
            ordinary_repetitions=self.ordinary_repetitions,
            required_controls=self.required_controls,
        )
        if self.assessment != expected:
            raise CalibrationBatchError(
                "batch assessment must be exactly derived from reported observations"
            )


def assemble_calibration_batch_report(
    *,
    registry_digest: str,
    family_id: str,
    generation_commitment_payload_digest: str,
    cases: tuple[CalibrationCaseReport, ...],
    ordinary_repetitions: int = 2,
    required_controls: tuple[CalibrationScenario, ...],
) -> CalibrationBatchReport:
    """Assemble and self-digest a report from already-observed calibration runs."""

    if type(cases) is not tuple:
        raise CalibrationBatchError("cases must be an exact tuple")
    if type(required_controls) is not tuple:
        raise CalibrationBatchError("required_controls must be an exact tuple")
    exact_cases = cases
    exact_controls = required_controls
    assessment = derive_batch_assessment(
        exact_cases,
        ordinary_repetitions=ordinary_repetitions,
        required_controls=exact_controls,
    )
    return CalibrationBatchReport(
        type=BATCH_REPORT_TYPE,
        authority_effect=BATCH_AUTHORITY_EFFECT,
        lifecycle_classification=BATCH_LIFECYCLE_CLASSIFICATION,
        registry_digest=registry_digest,
        family_id=family_id,
        generation_commitment_payload_digest=generation_commitment_payload_digest,
        ordinary_repetitions=ordinary_repetitions,
        required_controls=exact_controls,
        cases=exact_cases,
        assessment=assessment,
        nonclaims=CalibrationBatchNonclaims(
            report_confers_authority=False,
            mathematical_novelty_claimed=False,
            real_semantic_approval_claimed=False,
            production_readiness_claimed=False,
        ),
    ).with_digest()


def _strict_object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CalibrationBatchError(f"duplicate JSON object key {key!r}")
        result[key] = value
    return result


def _measure_json(value: Any, *, depth: int = 0) -> int:
    if depth > MAX_BATCH_REPORT_DEPTH:
        raise CalibrationBatchError("calibration batch exceeds maximum JSON depth")
    if isinstance(value, dict):
        return 1 + sum(_measure_json(item, depth=depth + 1) for item in value.values())
    if isinstance(value, list):
        return 1 + sum(_measure_json(item, depth=depth + 1) for item in value)
    return 1


def parse_calibration_batch_report(payload: bytes) -> CalibrationBatchReport:
    """Parse exactly one canonical, LF-terminated calibration batch report."""

    if not isinstance(payload, bytes):
        raise TypeError("calibration batch payload must be bytes")
    if not payload or len(payload) > MAX_BATCH_REPORT_BYTES:
        raise CalibrationBatchError(
            f"calibration batch must contain 1..{MAX_BATCH_REPORT_BYTES} bytes"
        )
    if not payload.endswith(b"\n") or payload.endswith(b"\n\n"):
        raise CalibrationBatchError("calibration batch must end in exactly one LF")
    body = payload[:-1]
    try:
        text = body.decode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise CalibrationBatchError("calibration batch must be UTF-8") from exc
    try:
        value = json.loads(
            text,
            object_pairs_hook=_strict_object_pairs,
            parse_constant=lambda token: (_ for _ in ()).throw(
                CalibrationBatchError(f"non-finite JSON token {token!r} is forbidden")
            ),
        )
    except CalibrationBatchError:
        raise
    except (json.JSONDecodeError, RecursionError, TypeError, ValueError) as exc:
        raise CalibrationBatchError(f"invalid calibration batch JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise CalibrationBatchError("calibration batch must be a JSON object")
    try:
        if _measure_json(value) > MAX_BATCH_REPORT_NODES:
            raise CalibrationBatchError("calibration batch exceeds maximum JSON size")
        canonical = canonical_json_bytes(value)
    except CalibrationBatchError:
        raise
    except (CanonicalizationError, RecursionError, TypeError, ValueError) as exc:
        raise CalibrationBatchError(str(exc)) from exc
    if body != canonical:
        raise CalibrationBatchError(
            "calibration batch is not canonical JSON plus one LF"
        )
    try:
        report = CalibrationBatchReport.from_dict(value)
        assert isinstance(report, CalibrationBatchReport)
        report.require_valid_digest()
        rendered = canonical_json_bytes(report.to_dict()) + b"\n"
    except (SchemaValidationError, DigestValidationError, TypeError, ValueError) as exc:
        if isinstance(exc, CalibrationBatchError):
            raise
        raise CalibrationBatchError(str(exc)) from exc
    if rendered != payload:
        raise CalibrationBatchError(
            "calibration batch does not round-trip through its exact model"
        )
    return report


def render_calibration_batch_report(report: CalibrationBatchReport) -> bytes:
    """Render a valid report as canonical JSON followed by one LF."""

    if type(report) is not CalibrationBatchReport:
        raise TypeError("report must be an exact CalibrationBatchReport")
    report.require_valid_digest()
    return canonical_json_bytes(report.to_dict()) + b"\n"


__all__ = [
    "BATCH_AUTHORITY_EFFECT",
    "BATCH_LIFECYCLE_CLASSIFICATION",
    "BATCH_REPORT_TYPE",
    "CalibrationBatchAssessment",
    "CalibrationBatchError",
    "CalibrationBatchNonclaims",
    "CalibrationBatchReport",
    "CalibrationCaseKey",
    "CalibrationCaseReport",
    "CalibrationRunObservation",
    "CalibrationScenario",
    "ObservationDisposition",
    "RunProvenanceIdentity",
    "RunRecordRef",
    "RunResourceUsage",
    "assemble_calibration_batch_report",
    "derive_batch_assessment",
    "expected_control_disposition",
    "parse_calibration_batch_report",
    "render_calibration_batch_report",
    "run_ledger_snapshot_digest",
]
