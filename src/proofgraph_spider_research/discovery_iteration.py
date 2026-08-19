"""One executable sweep -> pattern -> challenge -> sweep discovery iteration.

The iteration composes the existing corpus, pattern, frontier-workbench, and
report boundaries.  It adds no solver, checker, scheduler, closure, or claim
status.  Its trace is descriptive and permanently authority-inert.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys

from .frontier_workbench import (
    SpiderFrontierPlan,
    SpiderFrontierWorkbenchRun,
    run_spider_frontier_workbench,
)
from .patterns import (
    CHALLENGE_COMPLETE_CURRENT,
    CHALLENGE_ENUMERATION_LIMIT,
    CHALLENGE_INSUFFICIENT_SUPPORT,
    CHALLENGE_NEXT_LAYER,
    CHALLENGE_TAIL_SUCCESSORS,
    SpiderPatternSynthesis,
    build_spider_pattern_challenge_plan,
    synthesize_spider_patterns,
)
from .sweep import SpiderSweepCorpus, SpiderSweepSource


class SpiderDiscoveryIterationError(ValueError):
    """A closed-loop discovery iteration cannot be bound safely."""


DISCOVERY_ITERATION_TRACE_TYPE: Final[str] = "proofgraph.spider-research.discovery-iteration-trace/1"
_CHALLENGES = frozenset({
    CHALLENGE_COMPLETE_CURRENT, CHALLENGE_ENUMERATION_LIMIT,
    CHALLENGE_INSUFFICIENT_SUPPORT, CHALLENGE_NEXT_LAYER,
    CHALLENGE_TAIL_SUCCESSORS,
})
_EXECUTABLE_CHALLENGES = frozenset({
    CHALLENGE_COMPLETE_CURRENT, CHALLENGE_NEXT_LAYER,
    CHALLENGE_TAIL_SUCCESSORS,
})
_DELTA_FIELDS = frozenset(
    "after_support_parameter_count after_supporting_instance_count "
    "before_support_parameter_count before_supporting_instance_count "
    "pattern_payload_digest support_parameter_delta supporting_instance_delta".split()
)
_SOURCE_FIELDS = frozenset({"plan_payload_digest", "report_payload_digest"})
_TRACE_FIELDS = frozenset(
    "after_synthesis_payload_digest authoritative_status_created authority_effect "
    "before_synthesis_payload_digest candidate_support_deltas checked_instance_count "
    "closure_created completed_steps failed_steps generated_plan_payload_digest "
    "inconclusive_count input_corpus_payload_digest input_sources "
    "mathematical_novelty_claimed negative_evidence_created "
    "new_source_report_payload_digest next_challenge_kind "
    "next_complete_layer_edge_count next_target_instance_payload_digests "
    "output_corpus_payload_digest protocol_completed refutation_created "
    "schema_version stop_reason target_count type universal_claim_created".split()
)


def _fail(message: str) -> None:
    raise SpiderDiscoveryIterationError(message)


def _digest(value: object, label: str) -> str:
    if type(value) is not str:
        _fail(f"{label} must be a canonical digest")
    try:
        return validate_digest(value)
    except (TypeError, ValueError) as exc:
        raise SpiderDiscoveryIterationError(f"{label} must be a canonical digest") from exc


def _count(value: object, label: str) -> int:
    if type(value) is not int or value < 0:
        _fail(f"{label} must be a nonnegative integer")
    return value


def _exact(value: object, fields: frozenset[str], label: str) -> None:
    try:
        require_exact_keys(value, fields, label=label)
    except ValueError as exc:
        raise SpiderDiscoveryIterationError(str(exc)) from exc

@dataclass(frozen=True, slots=True)
class SpiderCandidateSupportDelta:
    """Observed support-count change for one stable pattern identity."""

    pattern_payload_digest: str
    before_supporting_instance_count: int
    after_supporting_instance_count: int
    supporting_instance_delta: int
    before_support_parameter_count: int
    after_support_parameter_count: int
    support_parameter_delta: int

    def __post_init__(self) -> None:
        _digest(self.pattern_payload_digest, "support delta pattern")
        for field in (
            "before_supporting_instance_count",
            "after_supporting_instance_count",
            "before_support_parameter_count",
            "after_support_parameter_count",
        ):
            _count(getattr(self, field), f"support delta {field}")
        if (
            type(self.supporting_instance_delta) is not int
            or self.supporting_instance_delta
            != self.after_supporting_instance_count
            - self.before_supporting_instance_count
            or type(self.support_parameter_delta) is not int
            or self.support_parameter_delta
            != self.after_support_parameter_count
            - self.before_support_parameter_count
        ):
            _fail("candidate support delta arithmetic is inconsistent")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "after_support_parameter_count": self.after_support_parameter_count,
            "after_supporting_instance_count": self.after_supporting_instance_count,
            "before_support_parameter_count": self.before_support_parameter_count,
            "before_supporting_instance_count": self.before_supporting_instance_count,
            "pattern_payload_digest": self.pattern_payload_digest,
            "support_parameter_delta": self.support_parameter_delta,
            "supporting_instance_delta": self.supporting_instance_delta,
        }

    @classmethod
    def from_dict(cls, value: object) -> "SpiderCandidateSupportDelta":
        _exact(value, _DELTA_FIELDS, "candidate support delta")
        try:
            return cls(
                value.get("pattern_payload_digest"),
                value.get("before_supporting_instance_count"),
                value.get("after_supporting_instance_count"),
                value.get("supporting_instance_delta"),
                value.get("before_support_parameter_count"),
                value.get("after_support_parameter_count"),
                value.get("support_parameter_delta"),
            )
        except (TypeError, ValueError) as exc:
            if isinstance(exc, SpiderDiscoveryIterationError):
                raise
            _fail("candidate support delta fields are invalid")

@dataclass(frozen=True, slots=True)
class SpiderDiscoveryIterationTrace:
    """Canonical identity and outcome summary for one completed iteration."""

    input_source_identities: tuple[tuple[str, str], ...]
    input_corpus_payload_digest: str
    before_synthesis_payload_digest: str
    generated_plan_payload_digest: str
    new_source_report_payload_digest: str
    output_corpus_payload_digest: str
    after_synthesis_payload_digest: str
    target_count: int
    completed_steps: int
    failed_steps: int
    checked_instance_count: int
    inconclusive_count: int
    protocol_completed: bool
    stop_reason: str
    candidate_support_deltas: tuple[SpiderCandidateSupportDelta, ...]
    next_challenge_kind: str
    next_complete_layer_edge_count: int | None
    next_target_instance_payload_digests: tuple[str, ...]

    def __post_init__(self) -> None:
        identities = self.input_source_identities
        if type(identities) is not tuple or not identities:
            _fail("iteration trace requires input source identities")
        for item in identities:
            if type(item) is not tuple or len(item) != 2:
                _fail("iteration source identity has the wrong shape")
            _digest(item[0], "input source plan")
            _digest(item[1], "input source report")
        if identities != tuple(sorted(set(identities))):
            _fail("iteration source identities must be sorted and unique")
        for field in (
            "input_corpus_payload_digest",
            "before_synthesis_payload_digest",
            "generated_plan_payload_digest",
            "new_source_report_payload_digest",
            "output_corpus_payload_digest",
            "after_synthesis_payload_digest",
        ):
            _digest(getattr(self, field), f"iteration {field}")
        for field in (
            "target_count", "completed_steps", "failed_steps",
            "checked_instance_count", "inconclusive_count",
        ):
            _count(getattr(self, field), f"iteration {field}")
        if type(self.protocol_completed) is not bool:
            _fail("iteration protocol_completed must be boolean")
        if type(self.stop_reason) is not str or not self.stop_reason:
            _fail("iteration stop_reason must be a nonempty string")
        if (
            type(self.candidate_support_deltas) is not tuple
            or any(type(item) is not SpiderCandidateSupportDelta
                   for item in self.candidate_support_deltas)
            or tuple(item.pattern_payload_digest for item in self.candidate_support_deltas)
            != tuple(sorted({item.pattern_payload_digest
                             for item in self.candidate_support_deltas}))
        ):
            _fail("candidate support deltas must be sorted and unique")
        if (type(self.next_challenge_kind) is not str
                or self.next_challenge_kind not in _CHALLENGES):
            _fail("next challenge kind is unsupported")
        if self.next_complete_layer_edge_count is not None and (
            type(self.next_complete_layer_edge_count) is not int
            or self.next_complete_layer_edge_count < 1
        ):
            _fail("next complete layer edge count is invalid")
        targets = self.next_target_instance_payload_digests
        if type(targets) is not tuple:
            _fail("next target identities must be a tuple")
        for digest in targets:
            _digest(digest, "next target instance")
        if targets != tuple(sorted(set(targets))):
            _fail("next target identities must be sorted and unique")
        layer_challenge = self.next_challenge_kind in {
            CHALLENGE_COMPLETE_CURRENT, CHALLENGE_NEXT_LAYER,
        }
        if layer_challenge != (self.next_complete_layer_edge_count is not None):
            _fail("next challenge layer binding is inconsistent")
        if layer_challenge and not targets:
            _fail("next layer challenge requires targets")
        if self.next_challenge_kind in {
            CHALLENGE_ENUMERATION_LIMIT, CHALLENGE_INSUFFICIENT_SUPPORT,
        } and targets:
            _fail("terminal next challenge cannot retain targets")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "after_synthesis_payload_digest": self.after_synthesis_payload_digest,
            "authoritative_status_created": False,
            "authority_effect": "none",
            "before_synthesis_payload_digest": self.before_synthesis_payload_digest,
            "candidate_support_deltas": [
                item.to_dict() for item in self.candidate_support_deltas
            ],
            "checked_instance_count": self.checked_instance_count,
            "closure_created": False,
            "completed_steps": self.completed_steps,
            "failed_steps": self.failed_steps,
            "generated_plan_payload_digest": self.generated_plan_payload_digest,
            "inconclusive_count": self.inconclusive_count,
            "input_corpus_payload_digest": self.input_corpus_payload_digest,
            "input_sources": [
                {"plan_payload_digest": plan, "report_payload_digest": report}
                for plan, report in self.input_source_identities
            ],
            "mathematical_novelty_claimed": False,
            "negative_evidence_created": False,
            "new_source_report_payload_digest": self.new_source_report_payload_digest,
            "next_challenge_kind": self.next_challenge_kind,
            "next_complete_layer_edge_count": self.next_complete_layer_edge_count,
            "next_target_instance_payload_digests": list(
                self.next_target_instance_payload_digests
            ),
            "output_corpus_payload_digest": self.output_corpus_payload_digest,
            "protocol_completed": self.protocol_completed,
            "refutation_created": False,
            "schema_version": 1,
            "stop_reason": self.stop_reason,
            "target_count": self.target_count,
            "type": DISCOVERY_ITERATION_TRACE_TYPE,
            "universal_claim_created": False,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "SpiderDiscoveryIterationTrace":
        """Parse one exact canonical authority-inert trace object."""

        if type(payload) is not bytes or not payload or len(payload) > 16 << 20:
            _fail("iteration trace bytes are outside their bound")
        try:
            value = decode_canonical_object(payload, label="discovery iteration trace")
        except ValueError as exc:
            raise SpiderDiscoveryIterationError(str(exc)) from exc
        _exact(value, _TRACE_FIELDS, "discovery iteration trace")
        fixed = {
            "authoritative_status_created": False, "authority_effect": "none",
            "closure_created": False, "mathematical_novelty_claimed": False,
            "negative_evidence_created": False, "refutation_created": False,
            "schema_version": 1, "type": DISCOVERY_ITERATION_TRACE_TYPE,
            "universal_claim_created": False,
        }
        if any(type(value.get(key)) is not type(expected)
               or value.get(key) != expected for key, expected in fixed.items()):
            _fail("iteration trace constants changed")
        raw_sources = value.get("input_sources")
        raw_deltas = value.get("candidate_support_deltas")
        raw_targets = value.get("next_target_instance_payload_digests")
        if (type(raw_sources) is not list or type(raw_deltas) is not list
                or type(raw_targets) is not list
                or any(type(item) is not str for item in raw_targets)):
            _fail("iteration trace arrays have the wrong shape")
        identities = []
        for row in raw_sources:
            _exact(row, _SOURCE_FIELDS, "iteration input source")
            identities.append((row.get("plan_payload_digest"),
                               row.get("report_payload_digest")))
        result = cls(
            tuple(identities), value.get("input_corpus_payload_digest"),
            value.get("before_synthesis_payload_digest"),
            value.get("generated_plan_payload_digest"),
            value.get("new_source_report_payload_digest"),
            value.get("output_corpus_payload_digest"),
            value.get("after_synthesis_payload_digest"),
            value.get("target_count"), value.get("completed_steps"),
            value.get("failed_steps"), value.get("checked_instance_count"),
            value.get("inconclusive_count"), value.get("protocol_completed"),
            value.get("stop_reason"),
            tuple(SpiderCandidateSupportDelta.from_dict(item) for item in raw_deltas),
            value.get("next_challenge_kind"),
            value.get("next_complete_layer_edge_count"), tuple(raw_targets),
        )
        if result.to_bytes() != payload:
            _fail("iteration trace is not canonical")
        return result

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

@dataclass(frozen=True, slots=True)
class SpiderDiscoveryIterationResult:
    """Typed live objects and their deterministic descriptive trace."""

    input_sources: tuple[SpiderSweepSource, ...]
    input_corpus: SpiderSweepCorpus
    before_synthesis: SpiderPatternSynthesis
    generated_plan: SpiderFrontierPlan
    workbench_run: SpiderFrontierWorkbenchRun
    new_source: SpiderSweepSource
    output_corpus: SpiderSweepCorpus
    after_synthesis: SpiderPatternSynthesis
    trace: SpiderDiscoveryIterationTrace

    def __post_init__(self) -> None:
        if (
            type(self.input_sources) is not tuple
            or not self.input_sources
            or any(type(item) is not SpiderSweepSource for item in self.input_sources)
            or self.input_sources != tuple(sorted(self.input_sources, key=_source_key))
        ):
            _fail("iteration input sources are not canonical")
        expected_types = (
            (self.input_corpus, SpiderSweepCorpus),
            (self.before_synthesis, SpiderPatternSynthesis),
            (self.generated_plan, SpiderFrontierPlan),
            (self.workbench_run, SpiderFrontierWorkbenchRun),
            (self.new_source, SpiderSweepSource),
            (self.output_corpus, SpiderSweepCorpus),
            (self.after_synthesis, SpiderPatternSynthesis),
            (self.trace, SpiderDiscoveryIterationTrace),
        )
        if any(type(value) is not expected for value, expected in expected_types):
            _fail("iteration result contains an object of the wrong type")
        expected = _rebuild(
            self.input_sources, self.new_source,
            plan_parameters=self.generated_plan,
        )
        if (
            (self.input_corpus, self.before_synthesis, self.generated_plan,
             self.output_corpus, self.after_synthesis, self.trace) != expected
            or self.workbench_run.plan != self.generated_plan
            or self.new_source.plan != self.generated_plan
        ):
            _fail("iteration result cross-bindings are inconsistent")

def _source_key(source: SpiderSweepSource) -> tuple[str, str]:
    return source.plan.payload_digest, source.report_payload_digest


def _ordered_sources(
    sources: tuple[SpiderSweepSource, ...], *, permit_reordering: bool,
) -> tuple[SpiderSweepSource, ...]:
    if type(sources) is not tuple or not sources or any(
        type(source) is not SpiderSweepSource for source in sources
    ):
        _fail("discovery iteration requires exact nonempty sweep sources")
    ordered = tuple(sorted(sources, key=_source_key))
    if len({_source_key(source) for source in ordered}) != len(ordered):
        _fail("discovery iteration input sources must be distinct")
    if not permit_reordering and sources != ordered:
        _fail("offline iteration input sources must be canonically ordered")
    return ordered


def _support_deltas(
    before: SpiderPatternSynthesis,
    after: SpiderPatternSynthesis,
) -> tuple[SpiderCandidateSupportDelta, ...]:
    old = {item.pattern.payload_digest: item for item in before.candidates}
    new = {item.pattern.payload_digest: item for item in after.candidates}
    rows = []
    for pattern_digest in sorted(set(old) | set(new)):
        before_candidate = old.get(pattern_digest)
        after_candidate = new.get(pattern_digest)
        before_instances = 0 if before_candidate is None else len(
            before_candidate.supporting_instance_payload_digests
        )
        after_instances = 0 if after_candidate is None else len(
            after_candidate.supporting_instance_payload_digests
        )
        before_parameters = 0 if before_candidate is None else len(
            before_candidate.support_parameter_values
        )
        after_parameters = 0 if after_candidate is None else len(
            after_candidate.support_parameter_values
        )
        rows.append(SpiderCandidateSupportDelta(
            pattern_digest, before_instances, after_instances,
            after_instances - before_instances,
            before_parameters, after_parameters,
            after_parameters - before_parameters,
        ))
    return tuple(rows)


def _make_trace(
    sources: tuple[SpiderSweepSource, ...],
    input_corpus: SpiderSweepCorpus,
    before: SpiderPatternSynthesis,
    plan: SpiderFrontierPlan,
    new_source: SpiderSweepSource,
    output_corpus: SpiderSweepCorpus,
    after: SpiderPatternSynthesis,
) -> SpiderDiscoveryIterationTrace:
    report = new_source.report()
    return SpiderDiscoveryIterationTrace(
        tuple(_source_key(source) for source in sources),
        input_corpus.payload_digest,
        before.payload_digest,
        plan.payload_digest,
        new_source.report_payload_digest,
        output_corpus.payload_digest,
        after.payload_digest,
        report["target_count"], report["completed_steps"], report["failed_steps"],
        report["checked_instance_count"], report["inconclusive_count"],
        report["protocol_completed"], report["stop_reason"],
        _support_deltas(before, after), after.challenge_kind,
        after.next_complete_layer_edge_count,
        tuple(sorted(item.instance.payload_digest for item in after.targets)),
    )


def _rebuild(
    sources: tuple[SpiderSweepSource, ...], new_source: SpiderSweepSource,
    *, plan_parameters: SpiderFrontierPlan | None = None,
) -> tuple[
    SpiderSweepCorpus, SpiderPatternSynthesis, SpiderFrontierPlan,
    SpiderSweepCorpus, SpiderPatternSynthesis, SpiderDiscoveryIterationTrace,
]:
    ordered = _ordered_sources(sources, permit_reordering=False)
    if type(new_source) is not SpiderSweepSource:
        _fail("offline iteration new source has the wrong type")
    input_corpus = SpiderSweepCorpus.from_sources(ordered)
    before = synthesize_spider_patterns(input_corpus)
    if before.challenge_kind not in _EXECUTABLE_CHALLENGES or not before.targets:
        _fail("discovery iteration requires an executable nonterminal challenge")
    parameters = new_source.plan if plan_parameters is None else plan_parameters
    if type(parameters) is not SpiderFrontierPlan:
        _fail("iteration plan parameters have the wrong type")
    plan = build_spider_pattern_challenge_plan(
        before, node_limit=parameters.node_limit,
        experiment_id=parameters.experiment_id,
        classification=parameters.classification,
    )
    if new_source.plan != plan:
        _fail("iteration new source plan is not the generated challenge plan")
    output_corpus = SpiderSweepCorpus.from_sources((*ordered, new_source))
    after = synthesize_spider_patterns(output_corpus)
    trace = _make_trace(
        ordered, input_corpus, before, plan, new_source, output_corpus, after
    )
    return input_corpus, before, plan, output_corpus, after, trace


def rebuild_spider_discovery_iteration_trace(
    input_sources: tuple[SpiderSweepSource, ...], new_source: SpiderSweepSource,
) -> SpiderDiscoveryIterationTrace:
    """Offline-rebuild a trace from canonical retained source records."""

    return _rebuild(input_sources, new_source)[-1]


def run_spider_discovery_iteration(
    sources: tuple[SpiderSweepSource, ...],
    runtime_root: str | Path,
    *,
    node_limit: int,
    experiment_id: str,
    classification: str,
) -> SpiderDiscoveryIterationResult:
    """Execute exactly one candidate-guided nonterminal challenge."""

    ordered = _ordered_sources(sources, permit_reordering=True)
    input_corpus = SpiderSweepCorpus.from_sources(ordered)
    before = synthesize_spider_patterns(input_corpus)
    if before.challenge_kind not in _EXECUTABLE_CHALLENGES or not before.targets:
        _fail("discovery iteration requires an executable nonterminal challenge")
    plan = build_spider_pattern_challenge_plan(
        before,
        node_limit=node_limit,
        experiment_id=experiment_id,
        classification=classification,
    )
    workbench_run = run_spider_frontier_workbench(runtime_root, plan)
    new_source = SpiderSweepSource.from_run(workbench_run, runtime_root)
    output_corpus = SpiderSweepCorpus.from_sources((*ordered, new_source))
    after = synthesize_spider_patterns(output_corpus)
    trace = _make_trace(
        ordered, input_corpus, before, plan, new_source, output_corpus, after
    )
    return SpiderDiscoveryIterationResult(
        ordered, input_corpus, before, plan, workbench_run, new_source,
        output_corpus, after, trace,
    )


def build_spider_discovery_iteration_report(
    result: SpiderDiscoveryIterationResult,
    runtime_root: str | Path,
) -> dict[str, Any]:
    """Rebuild the runtime source and return its deterministic trace."""

    if type(result) is not SpiderDiscoveryIterationResult:
        _fail("iteration report requires an exact result")
    result.__post_init__()
    try:
        runtime_source = SpiderSweepSource.from_run(result.workbench_run, runtime_root)
    except (OSError, TypeError, ValueError) as exc:
        raise SpiderDiscoveryIterationError(
            "iteration runtime cannot reproduce its sweep source"
        ) from exc
    if runtime_source != result.new_source:
        _fail("iteration retained source differs from its runtime replay")
    expected = rebuild_spider_discovery_iteration_trace(
        result.input_sources, runtime_source
    )
    if result.trace != expected:
        _fail("iteration result trace differs from its rebuilt sources")
    return result.trace.to_dict()


def render_spider_discovery_iteration_report(
    result: SpiderDiscoveryIterationResult,
    runtime_root: str | Path,
) -> bytes:
    return canonical_json_bytes(
        build_spider_discovery_iteration_report(result, runtime_root)
    ) + b"\n"


__all__ = [
    "DISCOVERY_ITERATION_TRACE_TYPE", "SpiderCandidateSupportDelta",
    "SpiderDiscoveryIterationError", "SpiderDiscoveryIterationResult",
    "SpiderDiscoveryIterationTrace", "build_spider_discovery_iteration_report",
    "rebuild_spider_discovery_iteration_trace",
    "render_spider_discovery_iteration_report", "run_spider_discovery_iteration",
]
