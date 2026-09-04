"""Post-run human credibility gate for the terminal Total Coloring wave.

The machine wave report remains immutable.  This module records only that one
named reviewer inspected the exact retained Wave C architecture and judged it
credible (or not credible) for further research.  The record creates no proof,
closure, or mathematical authority.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
from typing import Any, ClassVar, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.storage import ContentAddressedStore

from .synthesis import (
    TotalColoringSynthesisCritique,
    TotalColoringSynthesisRevision,
)
from .theorem_scale_plan import (
    WAVE_C,
    TotalColoringTheoremScalePlan,
    evaluate_total_coloring_promotion,
)
from .theorem_scale_runner import TotalColoringTheoremScaleWaveReport


TOTAL_COLORING_WAVE_C_REVIEW_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringWaveCHumanReview@1"
)
TOTAL_COLORING_WAVE_C_REVIEW_FILENAME: Final[str] = (
    "theorem-scale-wave-c-human-review.json"
)
TOTAL_COLORING_WAVE_C_REVIEW_SCOPE: Final[str] = (
    "research-followup-credibility-not-proof"
)
MAX_TOTAL_COLORING_WAVE_C_REVIEW_BYTES: Final[int] = 256 * 1024

_TOKEN = re.compile(r"\A[a-z0-9][a-z0-9_.:@+-]{0,127}\Z")
_METRIC_IDS = (
    "archive-replay-failures",
    "human-reviewed-credible-architectures",
    "infrastructure-integrity-failures",
    "revised-architectures-with-two-critic-chain",
)


class TotalColoringWaveCReviewError(ValueError):
    """A Wave C human-review record is malformed or cross-wired."""


def _fail(message: str) -> None:
    raise TotalColoringWaveCReviewError(message)


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise TotalColoringWaveCReviewError(
            f"{label} is not a canonical digest"
        ) from exc


def _text(value: object, label: str, maximum: int = 64 * 1024) -> str:
    if (
        type(value) is not str
        or not value
        or value.strip() != value
        or "\x00" in value
        or len(value.encode("utf-8")) > maximum
    ):
        _fail(f"{label} is not bounded trimmed text")
    return value


def _canonical_object(payload: bytes) -> dict[str, Any]:
    if (
        type(payload) is not bytes
        or not payload
        or len(payload) > MAX_TOTAL_COLORING_WAVE_C_REVIEW_BYTES
    ):
        _fail("Wave C review bytes are empty or oversized")

    def pairs(values: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in values:
            if key in result:
                _fail("Wave C review contains a duplicate key")
            result[key] = value
        return result

    try:
        raw = json.loads(payload.decode("utf-8"), object_pairs_hook=pairs)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise TotalColoringWaveCReviewError(
            "Wave C review is not strict JSON"
        ) from exc
    if type(raw) is not dict or canonical_json_bytes(raw) != payload:
        _fail("Wave C review is not one canonical JSON object")
    return raw


def total_coloring_wave_c_output_index_digest(
    report: TotalColoringTheoremScaleWaveReport,
) -> str:
    report.__post_init__()
    return sha256_digest(
        canonical_json_bytes(
            [
                {
                    "campaign_id": campaign,
                    "media_type": media,
                    "payload_digest": digest,
                    "role": role,
                }
                for campaign, role, media, digest in report.output_index
            ]
        )
    )


@dataclass(frozen=True, slots=True)
class TotalColoringWaveCHumanReview:
    theorem_scale_plan_digest: str
    wave_resolution_digest: str
    bootstrap_manifest_digest: str
    terminal_report_digest: str
    output_index_digest: str
    revised_architecture_payload_digest: str
    critic_two_payload_digest: str
    reviewer_id: str
    review_notes: str
    credible_for_followup: bool
    promotion_metrics: tuple[tuple[str, int], ...]
    promotion_passed: bool
    stop_rules: tuple[str, ...]
    profile: str = TOTAL_COLORING_WAVE_C_REVIEW_PROFILE
    review_scope: str = TOTAL_COLORING_WAVE_C_REVIEW_SCOPE
    schema_version: int = 1
    authority_effect: str = "none"
    mathematical_authority: bool = False
    proof_claimed: bool = False
    closure_created: bool = False
    universal_coverage_claimed: bool = False

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority_effect",
            "bootstrap_manifest_digest",
            "closure_created",
            "credible_for_followup",
            "critic_two_payload_digest",
            "mathematical_authority",
            "output_index_digest",
            "profile",
            "promotion_metrics",
            "promotion_passed",
            "proof_claimed",
            "review_notes",
            "review_scope",
            "reviewer_id",
            "revised_architecture_payload_digest",
            "schema_version",
            "stop_rules",
            "terminal_report_digest",
            "theorem_scale_plan_digest",
            "universal_coverage_claimed",
            "wave_resolution_digest",
        }
    )

    def __post_init__(self) -> None:
        for value, label in (
            (self.theorem_scale_plan_digest, "review plan"),
            (self.wave_resolution_digest, "review resolution"),
            (self.bootstrap_manifest_digest, "review bootstrap"),
            (self.terminal_report_digest, "review terminal report"),
            (self.output_index_digest, "review output index"),
            (self.revised_architecture_payload_digest, "review architecture"),
            (self.critic_two_payload_digest, "review critic two"),
        ):
            _digest(value, label)
        if type(self.reviewer_id) is not str or _TOKEN.fullmatch(self.reviewer_id) is None:
            _fail("reviewer ID is not a bounded token")
        _text(self.review_notes, "review notes")
        if type(self.credible_for_followup) is not bool:
            _fail("review credibility verdict is not boolean")
        metric_ids = tuple(item[0] for item in self.promotion_metrics)
        if (
            metric_ids != _METRIC_IDS
            or any(
                type(item) is not tuple
                or len(item) != 2
                or type(item[1]) is not int
                or item[1] < 0
                for item in self.promotion_metrics
            )
            or dict(self.promotion_metrics)[
                "human-reviewed-credible-architectures"
            ]
            != int(self.credible_for_followup)
        ):
            _fail("review promotion metrics are malformed")
        if type(self.promotion_passed) is not bool:
            _fail("review promotion decision is not boolean")
        if (
            type(self.stop_rules) is not tuple
            or self.stop_rules != tuple(sorted(set(self.stop_rules)))
            or any(type(item) is not str or not item for item in self.stop_rules)
        ):
            _fail("review stop rules are malformed")
        if (
            self.profile != TOTAL_COLORING_WAVE_C_REVIEW_PROFILE
            or self.review_scope != TOTAL_COLORING_WAVE_C_REVIEW_SCOPE
            or self.schema_version != 1
            or self.authority_effect != "none"
            or self.mathematical_authority is not False
            or self.proof_claimed is not False
            or self.closure_created is not False
            or self.universal_coverage_claimed is not False
        ):
            _fail("Wave C review authority boundary changed")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority_effect": self.authority_effect,
            "bootstrap_manifest_digest": self.bootstrap_manifest_digest,
            "closure_created": self.closure_created,
            "credible_for_followup": self.credible_for_followup,
            "critic_two_payload_digest": self.critic_two_payload_digest,
            "mathematical_authority": self.mathematical_authority,
            "output_index_digest": self.output_index_digest,
            "profile": self.profile,
            "promotion_metrics": [
                {"metric_id": metric_id, "observed": observed}
                for metric_id, observed in self.promotion_metrics
            ],
            "promotion_passed": self.promotion_passed,
            "proof_claimed": self.proof_claimed,
            "review_notes": self.review_notes,
            "review_scope": self.review_scope,
            "reviewer_id": self.reviewer_id,
            "revised_architecture_payload_digest": (
                self.revised_architecture_payload_digest
            ),
            "schema_version": self.schema_version,
            "stop_rules": list(self.stop_rules),
            "terminal_report_digest": self.terminal_report_digest,
            "theorem_scale_plan_digest": self.theorem_scale_plan_digest,
            "universal_coverage_claimed": self.universal_coverage_claimed,
            "wave_resolution_digest": self.wave_resolution_digest,
        }

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > MAX_TOTAL_COLORING_WAVE_C_REVIEW_BYTES:
            _fail("Wave C review exceeds its byte cap")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TotalColoringWaveCHumanReview":
        raw = _canonical_object(payload)
        if frozenset(raw) != cls._FIELDS:
            _fail("Wave C review has inexact fields")
        metrics = raw["promotion_metrics"]
        stops = raw["stop_rules"]
        if type(metrics) is not list or type(stops) is not list:
            _fail("Wave C review arrays are malformed")
        parsed_metrics = []
        for row in metrics:
            if type(row) is not dict or frozenset(row) != {
                "metric_id",
                "observed",
            }:
                _fail("Wave C review metric row has inexact fields")
            parsed_metrics.append((row["metric_id"], row["observed"]))
        result = cls(
            theorem_scale_plan_digest=raw["theorem_scale_plan_digest"],
            wave_resolution_digest=raw["wave_resolution_digest"],
            bootstrap_manifest_digest=raw["bootstrap_manifest_digest"],
            terminal_report_digest=raw["terminal_report_digest"],
            output_index_digest=raw["output_index_digest"],
            revised_architecture_payload_digest=raw[
                "revised_architecture_payload_digest"
            ],
            critic_two_payload_digest=raw["critic_two_payload_digest"],
            reviewer_id=raw["reviewer_id"],
            review_notes=raw["review_notes"],
            credible_for_followup=raw["credible_for_followup"],
            promotion_metrics=tuple(parsed_metrics),
            promotion_passed=raw["promotion_passed"],
            stop_rules=tuple(stops),
            profile=raw["profile"],
            review_scope=raw["review_scope"],
            schema_version=raw["schema_version"],
            authority_effect=raw["authority_effect"],
            mathematical_authority=raw["mathematical_authority"],
            proof_claimed=raw["proof_claimed"],
            closure_created=raw["closure_created"],
            universal_coverage_claimed=raw["universal_coverage_claimed"],
        )
        if result.to_bytes() != payload:
            _fail("Wave C review changed during canonical parse")
        return result


def _cas_get(store: ContentAddressedStore, digest: str, label: str) -> bytes:
    if not isinstance(store, ContentAddressedStore):
        raise TypeError("review store must implement ContentAddressedStore")
    if not store.contains(digest):
        _fail(f"{label} is absent from CAS")
    payload = store.get(digest)
    if type(payload) is not bytes or sha256_digest(payload) != digest:
        _fail(f"{label} changed in CAS")
    return payload


def _review_facts(
    plan: TotalColoringTheoremScalePlan,
    report: TotalColoringTheoremScaleWaveReport,
    store: ContentAddressedStore,
) -> tuple[str, str, dict[str, int]]:
    if type(plan) is not TotalColoringTheoremScalePlan:
        raise TypeError("review plan has another type")
    if type(report) is not TotalColoringTheoremScaleWaveReport:
        raise TypeError("review report has another type")
    plan.__post_init__()
    report.__post_init__()
    if (
        report.wave_id != WAVE_C
        or report.theorem_scale_plan_digest != plan.payload_digest
        or report.outcome != "success"
        or report.failure_reasons
    ):
        _fail("human review requires one successful exact Wave C report")
    base_metrics = dict(report.promotion_metrics)
    if len(base_metrics) != len(report.promotion_metrics):
        _fail("Wave C report has duplicate promotion metrics")
    base_decision = evaluate_total_coloring_promotion(plan, WAVE_C, base_metrics)
    if (
        base_decision.observed_metrics != report.promotion_metrics
        or base_decision.promotion_passed != report.promotion_passed
        or base_decision.stop_rules != report.stop_rules
        or tuple(sorted(base_metrics)) != _METRIC_IDS
        or base_metrics["human-reviewed-credible-architectures"] != 0
        or base_metrics["archive-replay-failures"] != 0
        or base_metrics["infrastructure-integrity-failures"] != 0
        or base_metrics["revised-architectures-with-two-critic-chain"] != 1
    ):
        _fail("Wave C machine report is not awaiting only human review")
    campaign = plan.wave(WAVE_C).campaigns[0]
    expected = tuple(
        sorted((campaign.campaign_id, role, media) for role, media in campaign.outputs)
    )
    if tuple(item[:3] for item in report.output_index) != expected:
        _fail("Wave C report does not index the exact four terminal outputs")
    output_by_role = {role: digest for _campaign, role, _media, digest in report.output_index}
    revised_digest = output_by_role["revised-reduction-architecture"]
    critic_digest = output_by_role["critic-two-report"]
    for _campaign, role, _media, digest in report.output_index:
        _cas_get(store, digest, f"Wave C {role} output")
    try:
        revision = TotalColoringSynthesisRevision.from_bytes(
            _cas_get(store, revised_digest, "reviewed revised architecture")
        )
        critic = TotalColoringSynthesisCritique.from_bytes(
            _cas_get(store, critic_digest, "reviewed critic two")
        )
    except (TypeError, ValueError) as exc:
        raise TotalColoringWaveCReviewError(
            "reviewed architecture/critic bytes are not structured Wave C outputs"
        ) from exc
    if critic.critic_round != 2 or critic.subject_payload_digest != revision.payload_digest:
        _fail("reviewed critic two does not audit the exact revised architecture")
    if _cas_get(store, report.payload_digest, "Wave C terminal report") != report.to_bytes():
        _fail("Wave C terminal report CAS bytes changed")
    return revised_digest, critic_digest, base_metrics


def create_total_coloring_wave_c_human_review(
    plan: TotalColoringTheoremScalePlan,
    report: TotalColoringTheoremScaleWaveReport,
    store: ContentAddressedStore,
    *,
    expected_terminal_report_digest: str,
    expected_revised_architecture_digest: str,
    reviewer_id: str,
    review_notes: str,
    credible_for_followup: bool,
) -> TotalColoringWaveCHumanReview:
    """Create a post-run review bound to exact retained Wave C bytes."""

    expected_report = _digest(expected_terminal_report_digest, "expected report")
    expected_revised = _digest(
        expected_revised_architecture_digest, "expected revised architecture"
    )
    if type(credible_for_followup) is not bool:
        raise TypeError("credible_for_followup must be a bool")
    revised_digest, critic_digest, metrics = _review_facts(plan, report, store)
    if report.payload_digest != expected_report or revised_digest != expected_revised:
        _fail("review expectations differ from the retained report/output")
    metrics["human-reviewed-credible-architectures"] = int(
        credible_for_followup
    )
    decision = evaluate_total_coloring_promotion(plan, WAVE_C, metrics)
    result = TotalColoringWaveCHumanReview(
        theorem_scale_plan_digest=plan.payload_digest,
        wave_resolution_digest=report.wave_resolution_digest,
        bootstrap_manifest_digest=report.bootstrap_manifest_digest,
        terminal_report_digest=report.payload_digest,
        output_index_digest=total_coloring_wave_c_output_index_digest(report),
        revised_architecture_payload_digest=revised_digest,
        critic_two_payload_digest=critic_digest,
        reviewer_id=reviewer_id,
        review_notes=review_notes,
        credible_for_followup=credible_for_followup,
        promotion_metrics=decision.observed_metrics,
        promotion_passed=decision.promotion_passed,
        stop_rules=decision.stop_rules,
    )
    result.__post_init__()
    return result


def verify_total_coloring_wave_c_human_review(
    plan: TotalColoringTheoremScalePlan,
    report: TotalColoringTheoremScaleWaveReport,
    store: ContentAddressedStore,
    payload: bytes,
) -> TotalColoringWaveCHumanReview:
    """Strictly parse and recompute one retained human-review decision."""

    observed = TotalColoringWaveCHumanReview.from_bytes(payload)
    expected = create_total_coloring_wave_c_human_review(
        plan,
        report,
        store,
        expected_terminal_report_digest=observed.terminal_report_digest,
        expected_revised_architecture_digest=(
            observed.revised_architecture_payload_digest
        ),
        reviewer_id=observed.reviewer_id,
        review_notes=observed.review_notes,
        credible_for_followup=observed.credible_for_followup,
    )
    if observed != expected:
        _fail("Wave C human review differs from exact gate replay")
    return expected


def retain_total_coloring_wave_c_human_review(
    review: TotalColoringWaveCHumanReview,
    store: ContentAddressedStore,
    path: Path,
) -> str:
    """Retain one CAS-backed owner record without allowing replacement."""

    if type(review) is not TotalColoringWaveCHumanReview:
        raise TypeError("review has another type")
    if type(path) is not type(Path()) or not path.is_absolute():
        raise TypeError("review owner path must be absolute")
    review.__post_init__()
    payload = review.to_bytes()
    if store.put(payload, expected_id=review.payload_digest) != review.payload_digest:
        _fail("CAS changed Wave C review bytes")
    if path.exists() or path.is_symlink():
        if path.is_symlink() or not path.is_file():
            _fail("retained Wave C review owner path is unsafe")
        retained = path.read_bytes()
        if len(retained) > MAX_TOTAL_COLORING_WAVE_C_REVIEW_BYTES or retained != payload:
            _fail("retained Wave C review cannot be overwritten")
        return review.payload_digest
    if path.parent.is_symlink() or not path.parent.is_dir():
        _fail("Wave C review owner directory is unsafe")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags, 0o600)
        try:
            with os.fdopen(descriptor, "wb", closefd=True) as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            try:
                os.close(descriptor)
            except OSError:
                pass
            raise
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    except FileExistsError:
        _fail("Wave C review owner record was created concurrently")
    return review.payload_digest


__all__ = [
    "MAX_TOTAL_COLORING_WAVE_C_REVIEW_BYTES",
    "TOTAL_COLORING_WAVE_C_REVIEW_FILENAME",
    "TOTAL_COLORING_WAVE_C_REVIEW_PROFILE",
    "TOTAL_COLORING_WAVE_C_REVIEW_SCOPE",
    "TotalColoringWaveCHumanReview",
    "TotalColoringWaveCReviewError",
    "create_total_coloring_wave_c_human_review",
    "retain_total_coloring_wave_c_human_review",
    "total_coloring_wave_c_output_index_digest",
    "verify_total_coloring_wave_c_human_review",
]
