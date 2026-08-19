"""Canonical edge-layer sweeps over the existing spider workbench.

This is an aggregation layer, not another solver or campaign engine.  It
builds exact layers with the existing profile enumerator and preserves every
attempt reported by :mod:`frontier_workbench`.  Only a workbench ``found``
row becomes ``checked_positive``; every other outcome remains ``unresolved``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys
from proofgraph_spiders.models import SixArmSpiderInstance
from proofgraph_spiders.search import enumerate_six_arm_profiles

from .adaptive_wire import (
    SPIDER_SEARCH_EXHAUSTED,
    SPIDER_SEARCH_FOUND,
    SPIDER_SEARCH_NODE_LIMIT,
)
from .frontier_workbench import (
    SINGLE_EXPERIMENT_HELPER_PROFILE,
    SINGLE_EXPERIMENT_SOURCE_DIGEST,
    SPIDER_FRONTIER_REPORT_TYPE,
    SPIDER_FRONTIER_SELECTION_PROFILE,
    SpiderFrontierPlan,
    SpiderFrontierWorkbenchRun,
    build_spider_frontier_workbench_report,
)


class SpiderSweepError(ValueError):
    """An exact layer or workbench report cannot be swept safely."""

SPIDER_SWEEP_REPORT_TYPE: Final[str] = "proofgraph.spider-research.edge-layer-sweep-report/1"
SPIDER_SWEEP_AGGREGATION_PROFILE: Final[str] = "exact-edge-layer-preserve-every-workbench-attempt-v1"
SPIDER_SWEEP_COMPLETE: Final[str] = "complete"
SPIDER_SWEEP_PARTIAL: Final[str] = "partial"
SPIDER_SWEEP_CHECKED_POSITIVE: Final[str] = "checked_positive"
SPIDER_SWEEP_UNRESOLVED: Final[str] = "unresolved"

_REPORT_FIELDS = frozenset(
    "authoritative_status_created authority_effect checked_instance_count "
    "classification closure_created completed_steps experiment_id failed_steps "
    "inconclusive_count mathematical_novelty_claimed measured_solver_hardness_used "
    "negative_evidence_created node_limit originality_claimed plan_payload_digest "
    "profiles protocol_completed repository_contents_withheld root_claim_kind "
    "root_question_digest schema_version selection_profile selection_role "
    "single_experiment_helper_profile single_experiment_source_digest stop_reason "
    "target_count type universal_claim_created".split()
)
_SOURCE_PROFILE_FIELDS = frozenset(
    "arm_lengths claim_digest edge_count evidence imbalance instance_payload_digest "
    "nodes_visited outcome selection_ordinal was_attempted".split()
)
_EVIDENCE_FIELDS = frozenset(
    "artifact_digest certificate_payload_digest edge_digest verification_paths".split())
_CORPUS_FIELDS = frozenset(
    "aggregation_profile all_sources_protocol_completed authoritative_status_created "
    "authority_effect checked_positive_attempt_count closure_created layer_count "
    "layers mathematical_novelty_claimed negative_evidence_created "
    "originality_claimed schema_version source_count sources total_attempt_count "
    "type universal_claim_created".split()
)
_CORPUS_SOURCE_FIELDS = frozenset(
    "classification experiment_id node_limit plan_payload_digest protocol_completed "
    "report_payload_digest source_ordinal target_count".split())
_LAYER_FIELDS = frozenset(
    "attempt_coverage attempted_profile_count checked_positive_attempt_count "
    "checked_positive_profile_count coverage edge_count expected_profile_count "
    "planned_profile_count profiles resolution".split()
)
_CORPUS_PROFILE_FIELDS = frozenset(
    "arm_lengths attempt_count attempts edge_count instance_payload_digest "
    "layer_ordinal planned planned_source_ordinals status".split()
)
_ATTEMPT_FIELDS = frozenset(
    "claim_digest evidence instance_payload_digest nodes_visited source_outcome "
    "source_plan_payload_digest source_report_payload_digest "
    "source_selection_ordinal source_ordinal status".split()
)
_OBSERVED = frozenset(
    {SPIDER_SEARCH_FOUND, SPIDER_SEARCH_NODE_LIMIT, SPIDER_SEARCH_EXHAUSTED})
_ATTEMPTED = frozenset({*_OBSERVED, "failed"})


def exact_six_arm_edge_layer(
    edge_count: int,
) -> tuple[SixArmSpiderInstance, ...]:
    """Return the complete lexicographic six-arm layer of exactly this size."""
    try:
        layer = tuple(
            item
            for item in enumerate_six_arm_profiles(edge_count)
            if item.edge_count == edge_count
        )
    except (TypeError, ValueError) as exc:
        raise SpiderSweepError(str(exc)) from exc
    if not layer:
        raise SpiderSweepError("requested exact six-arm edge layer is empty")
    if tuple(item.arm_lengths for item in layer) != tuple(
        sorted({item.arm_lengths for item in layer})
    ):
        raise SpiderSweepError("six-arm enumerator returned a noncanonical layer")
    return layer


def build_spider_edge_layer_plan(
    *,
    edge_count: int,
    node_limit: int,
    experiment_id: str,
    classification: str,
) -> SpiderFrontierPlan:
    """Build a result-free workbench plan for one complete exact layer."""
    try:
        return SpiderFrontierPlan(
            experiment_id=experiment_id,
            classification=classification,
            targets=exact_six_arm_edge_layer(edge_count),
            node_limit=node_limit,
        )
    except (TypeError, ValueError) as exc:
        if isinstance(exc, SpiderSweepError):
            raise
        raise SpiderSweepError(str(exc)) from exc


@dataclass(frozen=True, slots=True)
class SpiderSweepSource:
    """A canonical workbench report bound to its exact source plan."""
    plan: SpiderFrontierPlan
    report_payload: bytes

    def __post_init__(self) -> None:
        if type(self.plan) is not SpiderFrontierPlan:
            raise SpiderSweepError("spider sweep source plan has wrong type")
        if (
            type(self.report_payload) is not bytes
            or not self.report_payload
            or len(self.report_payload) > 16 << 20
        ):
            raise SpiderSweepError("spider sweep source report is outside its bound")
        _validate_source_report(self.plan, _decode(self.report_payload, "source report"))

    @classmethod
    def from_report(
        cls, plan: SpiderFrontierPlan, report: Mapping[str, Any]
    ) -> "SpiderSweepSource":
        if type(report) is not dict:
            raise SpiderSweepError("spider sweep source report must be an object")
        try:
            return cls(plan, canonical_json_bytes(report))
        except (TypeError, ValueError) as exc:
            if isinstance(exc, SpiderSweepError):
                raise
            raise SpiderSweepError("source report is not canonical JSON") from exc

    @classmethod
    def from_report_bytes(
        cls, plan: SpiderFrontierPlan, payload: bytes
    ) -> "SpiderSweepSource":
        return cls(plan, _strip_presentation_lf(payload, "source report"))

    @classmethod
    def from_run(
        cls, run: SpiderFrontierWorkbenchRun, runtime_root: str | Path
    ) -> "SpiderSweepSource":
        if type(run) is not SpiderFrontierWorkbenchRun:
            raise SpiderSweepError("spider sweep source run has wrong type")
        return cls.from_report(
            run.plan,
            build_spider_frontier_workbench_report(run, runtime_root),
        )

    @property
    def report_payload_digest(self) -> str:
        return sha256_digest(self.report_payload)

    def report(self) -> dict[str, Any]:
        return _decode(self.report_payload, "source report")


@dataclass(frozen=True, slots=True)
class SpiderSweepCorpus:
    """Canonical, schema-checked aggregate consumed by discovery workers."""
    payload: bytes

    def __post_init__(self) -> None:
        if type(self.payload) is not bytes or not self.payload or len(self.payload) > 64 << 20:
            raise SpiderSweepError("spider sweep corpus is outside its byte bound")
        _validate_corpus(_decode(self.payload, "corpus"))

    @classmethod
    def from_sources(
        cls, sources: tuple[SpiderSweepSource, ...]
    ) -> "SpiderSweepCorpus":
        return cls(canonical_json_bytes(build_spider_sweep_report(sources)))

    @classmethod
    def from_report(cls, report: Mapping[str, Any]) -> "SpiderSweepCorpus":
        if type(report) is not dict:
            raise SpiderSweepError("spider sweep corpus report must be an object")
        try:
            return cls(canonical_json_bytes(report))
        except (TypeError, ValueError) as exc:
            if isinstance(exc, SpiderSweepError):
                raise
            raise SpiderSweepError("corpus report is not canonical JSON") from exc

    @classmethod
    def from_report_bytes(cls, payload: bytes) -> "SpiderSweepCorpus":
        return cls(_strip_presentation_lf(payload, "corpus report"))

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.payload)

    def report(self) -> dict[str, Any]:
        return _decode(self.payload, "corpus")


def build_spider_sweep_report(
    sources: tuple[SpiderSweepSource, ...],
) -> dict[str, Any]:
    """Aggregate distinct workbench sources without collapsing attempts."""
    if type(sources) is not tuple or not sources:
        raise SpiderSweepError("spider sweep sources must be a nonempty tuple")
    if any(type(source) is not SpiderSweepSource for source in sources):
        raise SpiderSweepError("spider sweep sources have the wrong type")
    for source in sources:
        source.__post_init__()
    ordered = tuple(
        sorted(
            sources,
            key=lambda source: (
                source.plan.payload_digest,
                source.report_payload_digest,
            ),
        )
    )
    source_keys = tuple(
        (source.plan.payload_digest, source.report_payload_digest)
        for source in ordered
    )
    if len(set(source_keys)) != len(source_keys):
        raise SpiderSweepError("spider sweep sources must be distinct")
    reports = tuple(source.report() for source in ordered)
    source_rows = [
        {
            "classification": source.plan.classification,
            "experiment_id": source.plan.experiment_id,
            "node_limit": source.plan.node_limit,
            "plan_payload_digest": source.plan.payload_digest,
            "protocol_completed": report["protocol_completed"],
            "report_payload_digest": source.report_payload_digest,
            "source_ordinal": ordinal,
            "target_count": len(source.plan.targets),
        }
        for ordinal, (source, report) in enumerate(zip(ordered, reports, strict=True))
    ]

    layers: list[dict[str, Any]] = []
    total_attempts = 0
    total_checked = 0
    edge_counts = sorted(
        {target.edge_count for source in ordered for target in source.plan.targets}
    )
    for edge_count in edge_counts:
        expected = exact_six_arm_edge_layer(edge_count)
        expected_ids = {target.payload_digest for target in expected}
        planned_by_target = {target.payload_digest: [] for target in expected}
        attempts_by_target: dict[str, list[dict[str, Any]]] = {
            target.payload_digest: [] for target in expected
        }
        for source_ordinal, (source, report) in enumerate(
            zip(ordered, reports, strict=True)
        ):
            for target in source.plan.targets:
                if target.edge_count == edge_count:
                    planned_by_target[target.payload_digest].append(source_ordinal)
            for profile in report["profiles"]:
                if profile["edge_count"] != edge_count or not profile["was_attempted"]:
                    continue
                checked = profile["outcome"] == SPIDER_SEARCH_FOUND
                attempts_by_target[profile["instance_payload_digest"]].append(
                    {
                        "claim_digest": profile["claim_digest"],
                        "evidence": profile["evidence"],
                        "instance_payload_digest": profile[
                            "instance_payload_digest"
                        ],
                        "nodes_visited": profile["nodes_visited"],
                        "source_outcome": profile["outcome"],
                        "source_plan_payload_digest": source.plan.payload_digest,
                        "source_report_payload_digest": source.report_payload_digest,
                        "source_selection_ordinal": profile["selection_ordinal"],
                        "source_ordinal": source_ordinal,
                        "status": _status(checked),
                    }
                )

        planned_ids = {key for key, values in planned_by_target.items() if values}
        attempted_ids = {key for key, values in attempts_by_target.items() if values}
        checked_ids = {
            key
            for key, values in attempts_by_target.items()
            if any(item["status"] == SPIDER_SWEEP_CHECKED_POSITIVE for item in values)
        }
        profiles: list[dict[str, Any]] = []
        layer_checked_attempts = 0
        for layer_ordinal, target in enumerate(expected):
            attempts = attempts_by_target[target.payload_digest]
            attempts.sort(key=_attempt_key)
            checked_attempts = sum(
                item["status"] == SPIDER_SWEEP_CHECKED_POSITIVE for item in attempts
            )
            layer_checked_attempts += checked_attempts
            profiles.append(
                {
                    "arm_lengths": list(target.arm_lengths),
                    "attempt_count": len(attempts),
                    "attempts": attempts,
                    "edge_count": edge_count,
                    "instance_payload_digest": target.payload_digest,
                    "layer_ordinal": layer_ordinal,
                    "planned": target.payload_digest in planned_ids,
                    "planned_source_ordinals": planned_by_target[target.payload_digest],
                    "status": _status(target.payload_digest in checked_ids),
                }
            )
        layer_attempts = sum(len(values) for values in attempts_by_target.values())
        total_attempts += layer_attempts
        total_checked += layer_checked_attempts
        layers.append(
            {
                "attempt_coverage": _coverage(attempted_ids, expected_ids),
                "attempted_profile_count": len(attempted_ids),
                "checked_positive_attempt_count": layer_checked_attempts,
                "checked_positive_profile_count": len(checked_ids),
                "coverage": _coverage(planned_ids, expected_ids),
                "edge_count": edge_count,
                "expected_profile_count": len(expected),
                "planned_profile_count": len(planned_ids),
                "profiles": profiles,
                "resolution": _status(checked_ids == expected_ids),
            }
        )
    return {
        "aggregation_profile": SPIDER_SWEEP_AGGREGATION_PROFILE,
        "all_sources_protocol_completed": all(
            report["protocol_completed"] for report in reports
        ),
        "authoritative_status_created": False,
        "authority_effect": "none",
        "checked_positive_attempt_count": total_checked,
        "closure_created": False,
        "layer_count": len(layers),
        "layers": layers,
        "mathematical_novelty_claimed": False,
        "negative_evidence_created": False,
        "originality_claimed": False,
        "schema_version": 1,
        "source_count": len(ordered),
        "sources": source_rows,
        "total_attempt_count": total_attempts,
        "type": SPIDER_SWEEP_REPORT_TYPE,
        "universal_claim_created": False,
    }


def render_spider_sweep_report(sources: tuple[SpiderSweepSource, ...]) -> bytes:
    return canonical_json_bytes(build_spider_sweep_report(sources)) + b"\n"


def _validate_source_report(plan: SpiderFrontierPlan, report: dict[str, Any]) -> None:
    _exact(report, _REPORT_FIELDS, "workbench report")
    fixed = {
        "authority_effect": "none",
        "authoritative_status_created": False,
        "classification": plan.classification,
        "closure_created": False,
        "experiment_id": plan.experiment_id,
        "mathematical_novelty_claimed": False,
        "measured_solver_hardness_used": False,
        "negative_evidence_created": False,
        "node_limit": plan.node_limit,
        "originality_claimed": False,
        "plan_payload_digest": plan.payload_digest,
        "repository_contents_withheld": False,
        "root_claim_kind": "research_question",
        "schema_version": 1,
        "selection_profile": SPIDER_FRONTIER_SELECTION_PROFILE,
        "selection_role": "deterministic-structural-proxy-not-measured-hardness",
        "single_experiment_helper_profile": SINGLE_EXPERIMENT_HELPER_PROFILE,
        "single_experiment_source_digest": SINGLE_EXPERIMENT_SOURCE_DIGEST,
        "target_count": len(plan.targets),
        "type": SPIDER_FRONTIER_REPORT_TYPE,
        "universal_claim_created": False,
    }
    if not _has_exact_values(report, fixed):
        raise SpiderSweepError("workbench report differs from its source plan")
    for key in (
        "checked_instance_count",
        "completed_steps",
        "failed_steps",
        "inconclusive_count",
    ):
        _nonnegative_int(report.get(key), f"workbench {key}")
    if type(report.get("protocol_completed")) is not bool:
        raise SpiderSweepError("workbench protocol_completed must be boolean")
    if type(report.get("stop_reason")) is not str or not report["stop_reason"]:
        raise SpiderSweepError("workbench stop_reason is invalid")
    _digest(report.get("root_question_digest"), "root question")
    profiles = report.get("profiles")
    if type(profiles) is not list or len(profiles) != len(plan.targets):
        raise SpiderSweepError("workbench profiles differ from source plan")

    found = inconclusive = attempted = 0
    for ordinal, (profile, target) in enumerate(
        zip(profiles, plan.ordered_targets, strict=True)
    ):
        _exact(profile, _SOURCE_PROFILE_FIELDS, "workbench profile")
        identity = {
            "arm_lengths": list(target.arm_lengths),
            "edge_count": target.edge_count,
            "imbalance": target.arm_lengths[-1] - target.arm_lengths[0],
            "instance_payload_digest": target.payload_digest,
            "selection_ordinal": ordinal,
        }
        if not _has_exact_values(profile, identity):
            raise SpiderSweepError("workbench profile differs from source target")
        _digest(profile.get("claim_digest"), "profile claim")
        outcome = profile.get("outcome")
        was_attempted = profile.get("was_attempted")
        if outcome not in {*_ATTEMPTED, "not_attempted"}:
            raise SpiderSweepError("workbench outcome is unsupported")
        if type(was_attempted) is not bool or was_attempted != (outcome != "not_attempted"):
            raise SpiderSweepError("workbench attempted flag differs from outcome")
        attempted += was_attempted
        nodes = profile.get("nodes_visited")
        if outcome in _OBSERVED:
            if type(nodes) is not int or not 0 <= nodes <= plan.node_limit:
                raise SpiderSweepError("workbench observed node count is invalid")
            if outcome == SPIDER_SEARCH_FOUND and nodes == 0:
                raise SpiderSweepError("workbench found outcome visited no node")
            if outcome == SPIDER_SEARCH_NODE_LIMIT and nodes != plan.node_limit:
                raise SpiderSweepError("workbench node_limit did not visit exact cap")
            if outcome == SPIDER_SEARCH_EXHAUSTED and nodes == 0:
                raise SpiderSweepError("workbench exhausted outcome visited no node")
        elif nodes is not None:
            raise SpiderSweepError("workbench unobserved outcome has a node count")
        evidence = profile.get("evidence")
        if outcome == SPIDER_SEARCH_FOUND:
            found += 1
            _validate_evidence(evidence, "workbench")
        elif evidence is not None:
            raise SpiderSweepError("unresolved workbench outcome carries evidence")
        inconclusive += outcome in {SPIDER_SEARCH_NODE_LIMIT, SPIDER_SEARCH_EXHAUSTED}

    counts = {
        "checked_instance_count": found,
        "completed_steps": attempted,
        "failed_steps": attempted - found,
        "inconclusive_count": inconclusive,
    }
    if not _has_exact_values(report, counts):
        raise SpiderSweepError("workbench aggregate counts are inconsistent")
    completed = report["stop_reason"] == "no_actions" and all(
        profile["outcome"] in _OBSERVED for profile in profiles
    )
    if report["protocol_completed"] != completed:
        raise SpiderSweepError("workbench protocol completion is inconsistent")


def _validate_corpus(report: dict[str, Any]) -> None:
    """Validate the compact downstream corpus schema, not source certificates."""
    _exact(report, _CORPUS_FIELDS, "corpus")
    fixed = {
        "aggregation_profile": SPIDER_SWEEP_AGGREGATION_PROFILE,
        "authoritative_status_created": False,
        "authority_effect": "none",
        "closure_created": False,
        "mathematical_novelty_claimed": False,
        "negative_evidence_created": False,
        "originality_claimed": False,
        "schema_version": 1,
        "type": SPIDER_SWEEP_REPORT_TYPE,
        "universal_claim_created": False,
    }
    if not _has_exact_values(report, fixed):
        raise SpiderSweepError("corpus constants changed")
    sources = report.get("sources")
    layers = report.get("layers")
    if type(sources) is not list or not sources or type(layers) is not list or not layers:
        raise SpiderSweepError("corpus requires nonempty source and layer arrays")
    source_keys: list[tuple[str, str]] = []
    planned_by_source = [0] * len(sources)
    for ordinal, source in enumerate(sources):
        _exact(source, _CORPUS_SOURCE_FIELDS, "corpus source")
        _nonnegative_int(source.get("node_limit"), "corpus source node_limit")
        invalid = (
            source.get("source_ordinal") != ordinal
            or _nonnegative_int(source.get("target_count"), "source targets") < 1
            or type(source.get("protocol_completed")) is not bool
        )
        if invalid:
            raise SpiderSweepError("corpus source fields are invalid")
        source_keys.append((
            _digest(source.get("plan_payload_digest"), "source plan"),
            _digest(source.get("report_payload_digest"), "source report"),
        ))
    if source_keys != sorted(set(source_keys)):
        raise SpiderSweepError("corpus sources are not sorted and unique")

    total_attempts = total_checked = 0
    edge_counts: list[int] = []
    for layer in layers:
        _exact(layer, _LAYER_FIELDS, "corpus layer")
        edge_count = _nonnegative_int(layer.get("edge_count"), "layer edge count")
        expected = exact_six_arm_edge_layer(edge_count)
        profiles = layer.get("profiles")
        if type(profiles) is not list or len(profiles) != len(expected):
            raise SpiderSweepError("corpus layer profiles are incomplete")
        planned = attempted_profiles = checked_profiles = layer_checked = 0
        for ordinal, (profile, target) in enumerate(zip(profiles, expected, strict=True)):
            _exact(profile, _CORPUS_PROFILE_FIELDS, "corpus profile")
            identity = {
                "arm_lengths": list(target.arm_lengths),
                "edge_count": edge_count,
                "instance_payload_digest": target.payload_digest,
                "layer_ordinal": ordinal,
            }
            if not _has_exact_values(profile, identity):
                raise SpiderSweepError("corpus profile identity is inconsistent")
            ordinals = profile.get("planned_source_ordinals")
            if (
                type(ordinals) is not list
                or ordinals != sorted(set(ordinals))
                or any(type(item) is not int or not 0 <= item < len(sources) for item in ordinals)
                or type(profile.get("planned")) is not bool
                or profile["planned"] != bool(ordinals)
            ):
                raise SpiderSweepError("corpus planned sources are inconsistent")
            for source_ordinal in ordinals:
                planned_by_source[source_ordinal] += 1
            planned += bool(ordinals)
            attempts = profile.get("attempts")
            if (
                type(attempts) is not list
                or type(profile.get("attempt_count")) is not int
                or profile["attempt_count"] != len(attempts)
            ):
                raise SpiderSweepError("corpus profile attempt count is inconsistent")
            checked = 0
            attempt_keys: list[tuple[str, str, int]] = []
            for attempt in attempts:
                _exact(attempt, _ATTEMPT_FIELDS, "corpus attempt")
                source_ordinal = attempt.get("source_ordinal")
                if type(source_ordinal) is not int or source_ordinal not in ordinals:
                    raise SpiderSweepError("corpus attempt source is not planned")
                source = sources[source_ordinal]
                key = (
                    attempt.get("source_plan_payload_digest"),
                    attempt.get("source_report_payload_digest"),
                    attempt.get("source_selection_ordinal"),
                )
                if (
                    key[:2] != (source["plan_payload_digest"], source["report_payload_digest"])
                    or type(key[2]) is not int
                    or not 0 <= key[2] < source["target_count"]
                ):
                    raise SpiderSweepError("corpus attempt source binding is invalid")
                attempt_keys.append(key)
                _digest(attempt.get("claim_digest"), "attempt claim")
                if (
                    _digest(
                        attempt.get("instance_payload_digest"),
                        "attempt instance payload",
                    )
                    != target.payload_digest
                ):
                    raise SpiderSweepError(
                        "corpus attempt is attached to the wrong profile"
                    )
                outcome = attempt.get("source_outcome")
                status = _status(outcome == SPIDER_SEARCH_FOUND)
                if outcome not in _ATTEMPTED or attempt.get("status") != status:
                    raise SpiderSweepError("corpus attempt status is invalid")
                if status == SPIDER_SWEEP_CHECKED_POSITIVE:
                    _validate_evidence(attempt.get("evidence"), "corpus")
                    checked += 1
                elif attempt.get("evidence") is not None:
                    raise SpiderSweepError("unresolved corpus attempt carries evidence")
            if attempt_keys != sorted(set(attempt_keys)):
                raise SpiderSweepError("corpus attempts are not sorted and unique")
            if profile.get("status") != _status(bool(checked)):
                raise SpiderSweepError("corpus profile status is inconsistent")
            attempted_profiles += bool(attempts)
            checked_profiles += bool(checked)
            layer_checked += checked
            total_attempts += len(attempts)
        summary = {
            "attempt_coverage": _count_coverage(attempted_profiles, len(expected)),
            "attempted_profile_count": attempted_profiles,
            "checked_positive_attempt_count": layer_checked,
            "checked_positive_profile_count": checked_profiles,
            "coverage": _count_coverage(planned, len(expected)),
            "expected_profile_count": len(expected),
            "planned_profile_count": planned,
            "resolution": _status(checked_profiles == len(expected)),
        }
        if not _has_exact_values(layer, summary):
            raise SpiderSweepError("corpus layer summaries are inconsistent")
        total_checked += layer_checked
        edge_counts.append(edge_count)
    if edge_counts != sorted(set(edge_counts)):
        raise SpiderSweepError("corpus layers are not sorted and unique")
    if planned_by_source != [source["target_count"] for source in sources]:
        raise SpiderSweepError("corpus source target counts are inconsistent")
    summary = {
        "all_sources_protocol_completed": all(source["protocol_completed"] for source in sources),
        "checked_positive_attempt_count": total_checked,
        "layer_count": len(layers),
        "source_count": len(sources),
        "total_attempt_count": total_attempts,
    }
    if not _has_exact_values(report, summary):
        raise SpiderSweepError("corpus top-level summaries are inconsistent")


def _validate_evidence(value: object, label: str) -> None:
    _exact(value, _EVIDENCE_FIELDS, f"{label} evidence")
    for key in ("artifact_digest", "certificate_payload_digest", "edge_digest"):
        _digest(value.get(key), f"{label} evidence {key}")
    if value.get("verification_paths") != ["independent", "primary"]:
        raise SpiderSweepError(f"{label} evidence lacks both verification paths")


def _decode(payload: bytes, label: str) -> dict[str, Any]:
    try:
        return decode_canonical_object(payload, label=f"spider sweep {label}")
    except ValueError as exc:
        raise SpiderSweepError(str(exc)) from exc


def _strip_presentation_lf(payload: bytes, label: str) -> bytes:
    if type(payload) is not bytes:
        raise SpiderSweepError(f"spider sweep {label} must be bytes")
    if payload.endswith(b"\n"):
        if payload.endswith(b"\n\n"):
            raise SpiderSweepError(f"spider sweep {label} has more than one final LF")
        return payload[:-1]
    return payload


def _exact(value: object, fields: frozenset[str], label: str) -> None:
    try:
        require_exact_keys(value, fields, label=f"spider sweep {label}")
    except ValueError as exc:
        raise SpiderSweepError(str(exc)) from exc


def _has_exact_values(value: dict[str, Any], expected: dict[str, object]) -> bool:
    return all(
        type(value.get(key)) is type(item) and value.get(key) == item
        for key, item in expected.items()
    )


def _digest(value: object, label: str) -> str:
    if type(value) is not str:
        raise SpiderSweepError(f"spider sweep {label} digest is invalid")
    try:
        return validate_digest(value)
    except (TypeError, ValueError) as exc:
        raise SpiderSweepError(f"spider sweep {label} digest is invalid") from exc


def _nonnegative_int(value: object, label: str) -> int:
    if type(value) is not int or value < 0:
        raise SpiderSweepError(f"spider sweep {label} is invalid")
    return value


def _coverage(actual: set[str], expected: set[str]) -> str:
    if not actual.issubset(expected):
        raise SpiderSweepError("sweep contains an out-of-layer target")
    return SPIDER_SWEEP_COMPLETE if actual == expected else SPIDER_SWEEP_PARTIAL


def _count_coverage(actual: int, expected: int) -> str:
    return SPIDER_SWEEP_COMPLETE if actual == expected else SPIDER_SWEEP_PARTIAL


def _status(checked: bool) -> str:
    return SPIDER_SWEEP_CHECKED_POSITIVE if checked else SPIDER_SWEEP_UNRESOLVED


def _attempt_key(value: dict[str, Any]) -> tuple[str, str, int]:
    return (
        value["source_plan_payload_digest"],
        value["source_report_payload_digest"],
        value["source_selection_ordinal"],
    )


__all__ = [
    "SPIDER_SWEEP_AGGREGATION_PROFILE", "SPIDER_SWEEP_CHECKED_POSITIVE",
    "SPIDER_SWEEP_COMPLETE", "SPIDER_SWEEP_PARTIAL", "SPIDER_SWEEP_REPORT_TYPE",
    "SPIDER_SWEEP_UNRESOLVED", "SpiderSweepCorpus", "SpiderSweepError",
    "SpiderSweepSource", "build_spider_edge_layer_plan", "build_spider_sweep_report",
    "exact_six_arm_edge_layer", "render_spider_sweep_report",
]
