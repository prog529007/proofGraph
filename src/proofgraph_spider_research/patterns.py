"""Tiny positive-pattern grammar over canonical spider sweep corpora.

This is a research prioritizer, not a theorem prover or CEGIS refuter.
``checked_positive`` rows may support a hypothesis; all other rows remain open
challenges.  In particular, bounded ``exhausted`` and ``node_limit`` attempts
never become exceptions or negative evidence.  Version 1 considers only an
initial consecutive support prefix; it deliberately does not infer a stable
range after a hole or synthesize finite exceptions around one.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final, TypeAlias

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys
from proofgraph_spiders.models import SixArmSpiderInstance

from .frontier_workbench import SpiderFrontierPlan
from .sweep import (
    SPIDER_SWEEP_CHECKED_POSITIVE,
    SPIDER_SWEEP_COMPLETE,
    SpiderSweepCorpus,
    SpiderSweepError,
    build_spider_edge_layer_plan,
    exact_six_arm_edge_layer,
)


class SpiderPatternError(ValueError):
    """A pattern candidate or challenge set is malformed."""


EDGE_SUFFIX_PATTERN_TYPE: Final[str] = "proofgraph.spiders.research/EdgeCountSuffixPattern@1"
TAIL_RAY_PATTERN_TYPE: Final[str] = "proofgraph.spiders.research/FixedFiveArmTailRayPattern@1"
PATTERN_CANDIDATE_TYPE: Final[str] = "proofgraph.spiders.research/SpiderPatternCandidate@1"
PATTERN_SYNTHESIS_TYPE: Final[str] = "proofgraph.spider-research.pattern-synthesis/1"
PATTERN_GENERATION_PROFILE: Final[str] = "initial-consecutive-positive-prefixes-v1"
PATTERN_RANKING_PROFILE: Final[str] = "support-leverage-then-grammar-cost-v1"
MINIMUM_SUPPORT_PARAMETERS: Final[int] = 3

CHALLENGE_COMPLETE_CURRENT: Final[str] = "complete-current-layer"
CHALLENGE_NEXT_LAYER: Final[str] = "next-complete-layer"
CHALLENGE_TAIL_SUCCESSORS: Final[str] = "tail-successors"
CHALLENGE_INSUFFICIENT_SUPPORT: Final[str] = "insufficient-support"
CHALLENGE_ENUMERATION_LIMIT: Final[str] = "enumeration-limit"
_CHALLENGES = frozenset({
    CHALLENGE_COMPLETE_CURRENT, CHALLENGE_NEXT_LAYER,
    CHALLENGE_TAIL_SUCCESSORS, CHALLENGE_INSUFFICIENT_SUPPORT,
    CHALLENGE_ENUMERATION_LIMIT,
})
_EDGE_FIELDS = frozenset({"minimum_edge_count", "schema_version", "type"})
_TAIL_FIELDS = frozenset({"fixed_prefix", "minimum_tail_length", "schema_version", "type"})
_CANDIDATE_FIELDS = frozenset(
    "authority_effect authoritative_status_created classification corpus_payload_digest "
    "negative_evidence_created pattern refutation_created schema_version "
    "support_parameter_values supporting_instance_payload_digests type "
    "unresolved_instance_payload_digests universal_claim_created".split()
)
_TARGET_FIELDS = frozenset({"instance", "motivating_candidate_payload_digests"})
_SYNTHESIS_FIELDS = frozenset(
    "authoritative_status_created authority_effect candidates challenge_kind "
    "corpus_payload_digest generation_profile mathematical_novelty_claimed "
    "minimum_support_parameters negative_evidence_created "
    "next_complete_layer_edge_count ranking_profile refutation_created "
    "schema_version targets type universal_claim_created".split()
)


def _fail(message: str) -> None:
    raise SpiderPatternError(message)


def _exact(value: object, fields: frozenset[str], label: str) -> None:
    try:
        require_exact_keys(value, fields, label=label)
    except ValueError as exc:
        raise SpiderPatternError(str(exc)) from exc


def _digest(value: object, label: str) -> str:
    if type(value) is not str:
        _fail(f"{label} must be a canonical digest")
    try:
        return validate_digest(value)
    except (TypeError, ValueError) as exc:
        raise SpiderPatternError(f"{label} must be a canonical digest") from exc


def _positive_int(value: object, label: str) -> int:
    if type(value) is not int or value < 1:
        _fail(f"{label} must be a positive integer")
    return value


def _array(value: object, label: str, item_type: type) -> tuple[Any, ...]:
    if type(value) is not list or any(type(item) is not item_type for item in value):
        _fail(f"{label} has the wrong array shape")
    return tuple(value)


def _digest_tuple(value: object, label: str, *, nonempty: bool = False) -> tuple[str, ...]:
    if type(value) is not tuple or (nonempty and not value):
        _fail(f"{label} must be a canonical tuple")
    for item in value:
        _digest(item, label)
    if value != tuple(sorted(set(value))):
        _fail(f"{label} must be sorted and unique")
    return value


@dataclass(frozen=True, slots=True)
class EdgeCountSuffixPattern:
    minimum_edge_count: int

    def __post_init__(self) -> None:
        _positive_int(self.minimum_edge_count, "minimum_edge_count")

    def matches(self, instance: SixArmSpiderInstance) -> bool:
        if type(instance) is not SixArmSpiderInstance:
            _fail("edge suffix matching requires an exact spider instance")
        return instance.edge_count >= self.minimum_edge_count

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {"minimum_edge_count": self.minimum_edge_count, "schema_version": 1,
                "type": EDGE_SUFFIX_PATTERN_TYPE}

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_dict(cls, value: object) -> "EdgeCountSuffixPattern":
        _exact(value, _EDGE_FIELDS, "edge suffix pattern")
        if value.get("schema_version") != 1 or value.get("type") != EDGE_SUFFIX_PATTERN_TYPE:
            _fail("edge suffix pattern constants changed")
        return cls(value.get("minimum_edge_count"))


@dataclass(frozen=True, slots=True)
class FixedFiveArmTailRayPattern:
    fixed_prefix: tuple[int, int, int, int, int]
    minimum_tail_length: int

    def __post_init__(self) -> None:
        if (type(self.fixed_prefix) is not tuple or len(self.fixed_prefix) != 5
                or any(type(item) is not int or item < 2 for item in self.fixed_prefix)
                or tuple(sorted(self.fixed_prefix)) != self.fixed_prefix):
            _fail("tail ray fixed_prefix must be five sorted arm lengths")
        _positive_int(self.minimum_tail_length, "minimum_tail_length")
        if self.minimum_tail_length < self.fixed_prefix[-1]:
            _fail("tail ray lower bound violates sorted-arm semantics")

    def matches(self, instance: SixArmSpiderInstance) -> bool:
        if type(instance) is not SixArmSpiderInstance:
            _fail("tail ray matching requires an exact spider instance")
        return (instance.arm_lengths[:5] == self.fixed_prefix
                and instance.arm_lengths[5] >= self.minimum_tail_length)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {"fixed_prefix": list(self.fixed_prefix),
                "minimum_tail_length": self.minimum_tail_length,
                "schema_version": 1, "type": TAIL_RAY_PATTERN_TYPE}

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_dict(cls, value: object) -> "FixedFiveArmTailRayPattern":
        _exact(value, _TAIL_FIELDS, "tail ray pattern")
        if value.get("schema_version") != 1 or value.get("type") != TAIL_RAY_PATTERN_TYPE:
            _fail("tail ray pattern constants changed")
        return cls(_array(value.get("fixed_prefix"), "fixed_prefix", int),
                   value.get("minimum_tail_length"))


SpiderPositivePattern: TypeAlias = EdgeCountSuffixPattern | FixedFiveArmTailRayPattern


def _pattern(value: object) -> SpiderPositivePattern:
    if type(value) is not dict:
        _fail("candidate pattern must be an object")
    if value.get("type") == EDGE_SUFFIX_PATTERN_TYPE:
        return EdgeCountSuffixPattern.from_dict(value)
    if value.get("type") == TAIL_RAY_PATTERN_TYPE:
        return FixedFiveArmTailRayPattern.from_dict(value)
    _fail("candidate pattern type is unsupported")


@dataclass(frozen=True, slots=True)
class SpiderPatternCandidate:
    pattern: SpiderPositivePattern
    corpus_payload_digest: str
    support_parameter_values: tuple[int, ...]
    supporting_instance_payload_digests: tuple[str, ...]
    unresolved_instance_payload_digests: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if type(self.pattern) not in {EdgeCountSuffixPattern, FixedFiveArmTailRayPattern}:
            _fail("candidate pattern has the wrong type")
        self.pattern.__post_init__()
        _digest(self.corpus_payload_digest, "candidate corpus digest")
        values = self.support_parameter_values
        if (type(values) is not tuple or len(values) < MINIMUM_SUPPORT_PARAMETERS
                or any(type(item) is not int for item in values)
                or any(b != a + 1 for a, b in zip(values, values[1:]))):
            _fail("candidate support parameters must be consecutive")
        supporting = _digest_tuple(self.supporting_instance_payload_digests,
                                   "supporting instances", nonempty=True)
        unresolved = _digest_tuple(self.unresolved_instance_payload_digests,
                                   "unresolved instances")
        if set(supporting) & set(unresolved):
            _fail("candidate support and unresolved instances overlap")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority_effect": "none", "authoritative_status_created": False,
            "classification": "empirically_supported_candidate",
            "corpus_payload_digest": self.corpus_payload_digest,
            "negative_evidence_created": False, "pattern": self.pattern.to_dict(),
            "refutation_created": False, "schema_version": 1,
            "support_parameter_values": list(self.support_parameter_values),
            "supporting_instance_payload_digests": list(self.supporting_instance_payload_digests),
            "type": PATTERN_CANDIDATE_TYPE,
            "unresolved_instance_payload_digests": list(self.unresolved_instance_payload_digests),
            "universal_claim_created": False,
        }

    @property
    def payload_digest(self) -> str:
        return sha256_digest(canonical_json_bytes(self.to_dict()))

    @classmethod
    def from_dict(cls, value: object) -> "SpiderPatternCandidate":
        _exact(value, _CANDIDATE_FIELDS, "pattern candidate")
        fixed = {"authority_effect": "none", "authoritative_status_created": False,
                 "classification": "empirically_supported_candidate",
                 "negative_evidence_created": False, "refutation_created": False,
                 "schema_version": 1, "type": PATTERN_CANDIDATE_TYPE,
                 "universal_claim_created": False}
        if any(type(value.get(k)) is not type(v) or value.get(k) != v for k, v in fixed.items()):
            _fail("pattern candidate constants changed")
        return cls(_pattern(value.get("pattern")), value.get("corpus_payload_digest"),
                   _array(value.get("support_parameter_values"), "support parameters", int),
                   _array(value.get("supporting_instance_payload_digests"), "supporting instances", str),
                   _array(value.get("unresolved_instance_payload_digests"), "unresolved instances", str))


@dataclass(frozen=True, slots=True)
class SpiderPatternTarget:
    instance: SixArmSpiderInstance
    motivating_candidate_payload_digests: tuple[str, ...]

    def __post_init__(self) -> None:
        if type(self.instance) is not SixArmSpiderInstance:
            _fail("pattern target requires an exact spider instance")
        self.instance.__post_init__()
        _digest_tuple(self.motivating_candidate_payload_digests, "target motivations")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {"instance": self.instance.to_dict(),
                "motivating_candidate_payload_digests": list(self.motivating_candidate_payload_digests)}

    @classmethod
    def from_dict(cls, value: object) -> "SpiderPatternTarget":
        _exact(value, _TARGET_FIELDS, "pattern target")
        try:
            instance = SixArmSpiderInstance.from_dict(value.get("instance"))
        except (TypeError, ValueError) as exc:
            raise SpiderPatternError("pattern target instance is invalid") from exc
        return cls(instance, _array(value.get("motivating_candidate_payload_digests"),
                                    "target motivations", str))


def _semantic_key(pattern: SpiderPositivePattern) -> tuple[int, ...]:
    if type(pattern) is EdgeCountSuffixPattern:
        return (0, pattern.minimum_edge_count)
    return (1, *pattern.fixed_prefix, pattern.minimum_tail_length)


def _rank(candidate: SpiderPatternCandidate) -> tuple[Any, ...]:
    cost = 1 if type(candidate.pattern) is EdgeCountSuffixPattern else 6
    return (-len(candidate.supporting_instance_payload_digests),
            -len(candidate.support_parameter_values), cost, _semantic_key(candidate.pattern))


@dataclass(frozen=True, slots=True)
class SpiderPatternSynthesis:
    corpus_payload_digest: str
    candidates: tuple[SpiderPatternCandidate, ...]
    challenge_kind: str
    targets: tuple[SpiderPatternTarget, ...]
    next_complete_layer_edge_count: int | None = None

    def __post_init__(self) -> None:
        _digest(self.corpus_payload_digest, "synthesis corpus digest")
        if (type(self.candidates) is not tuple
                or any(type(item) is not SpiderPatternCandidate for item in self.candidates)
                or any(item.corpus_payload_digest != self.corpus_payload_digest for item in self.candidates)):
            _fail("synthesis candidates have the wrong type or corpus")
        candidate_ids = tuple(item.payload_digest for item in self.candidates)
        pattern_ids = tuple(item.pattern.payload_digest for item in self.candidates)
        if len(set(candidate_ids)) != len(candidate_ids) or len(set(pattern_ids)) != len(pattern_ids):
            _fail("synthesis contains duplicate candidate or pattern identities")
        if self.candidates != tuple(sorted(self.candidates, key=_rank)):
            _fail("synthesis candidates are not in canonical priority order")
        if type(self.challenge_kind) is not str or self.challenge_kind not in _CHALLENGES:
            _fail("synthesis challenge kind is unsupported")
        if type(self.targets) is not tuple or any(
            type(item) is not SpiderPatternTarget for item in self.targets
        ):
            _fail("synthesis targets have the wrong type")
        arms = tuple(item.instance.arm_lengths for item in self.targets)
        if arms != tuple(sorted(set(arms))):
            _fail("synthesis targets must be sorted and unique")
        for target in self.targets:
            expected = tuple(sorted(
                item.payload_digest for item in self.candidates
                if item.pattern.matches(target.instance)
            ))
            if target.motivating_candidate_payload_digests != expected:
                _fail("synthesis target motivations omit or add a matching candidate")
        layer_kind = self.challenge_kind in {CHALLENGE_COMPLETE_CURRENT, CHALLENGE_NEXT_LAYER}
        if layer_kind:
            edge_count = _positive_int(self.next_complete_layer_edge_count, "challenge layer")
            if not self.targets or any(item.instance.edge_count != edge_count for item in self.targets):
                _fail("layer challenge targets differ from its edge count")
            if self.challenge_kind == CHALLENGE_NEXT_LAYER:
                try:
                    exact_layer = exact_six_arm_edge_layer(edge_count)
                except SpiderSweepError as exc:
                    raise SpiderPatternError("next-layer challenge exceeds enumeration") from exc
                if tuple(item.instance for item in self.targets) != exact_layer:
                    _fail("next-layer challenge must contain the complete exact layer")
        elif self.next_complete_layer_edge_count is not None:
            _fail("non-layer challenge cannot name a complete layer")
        if self.challenge_kind == CHALLENGE_INSUFFICIENT_SUPPORT and (self.candidates or self.targets):
            _fail("insufficient-support synthesis must be empty")
        if self.challenge_kind == CHALLENGE_ENUMERATION_LIMIT and (not self.candidates or self.targets):
            _fail("enumeration-limit synthesis must preserve candidates without targets")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authoritative_status_created": False, "authority_effect": "none",
            "candidates": [item.to_dict() for item in self.candidates],
            "challenge_kind": self.challenge_kind,
            "corpus_payload_digest": self.corpus_payload_digest,
            "generation_profile": PATTERN_GENERATION_PROFILE,
            "mathematical_novelty_claimed": False,
            "minimum_support_parameters": MINIMUM_SUPPORT_PARAMETERS,
            "negative_evidence_created": False,
            "next_complete_layer_edge_count": self.next_complete_layer_edge_count,
            "ranking_profile": PATTERN_RANKING_PROFILE,
            "refutation_created": False, "schema_version": 1,
            "targets": [item.to_dict() for item in self.targets],
            "type": PATTERN_SYNTHESIS_TYPE, "universal_claim_created": False,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "SpiderPatternSynthesis":
        if type(payload) is not bytes or not payload or len(payload) > 16 << 20:
            _fail("pattern synthesis bytes are outside their bound")
        try:
            value = decode_canonical_object(payload, label="pattern synthesis")
        except ValueError as exc:
            raise SpiderPatternError(str(exc)) from exc
        _exact(value, _SYNTHESIS_FIELDS, "pattern synthesis")
        fixed = {"authoritative_status_created": False, "authority_effect": "none",
                 "generation_profile": PATTERN_GENERATION_PROFILE,
                 "mathematical_novelty_claimed": False,
                 "minimum_support_parameters": MINIMUM_SUPPORT_PARAMETERS,
                 "negative_evidence_created": False,
                 "ranking_profile": PATTERN_RANKING_PROFILE,
                 "refutation_created": False, "schema_version": 1,
                 "type": PATTERN_SYNTHESIS_TYPE, "universal_claim_created": False}
        if any(type(value.get(k)) is not type(v) or value.get(k) != v for k, v in fixed.items()):
            _fail("pattern synthesis constants changed")
        raw_candidates, raw_targets = value.get("candidates"), value.get("targets")
        if type(raw_candidates) is not list or type(raw_targets) is not list:
            _fail("pattern synthesis arrays have the wrong type")
        result = cls(value.get("corpus_payload_digest"),
                     tuple(SpiderPatternCandidate.from_dict(item) for item in raw_candidates),
                     value.get("challenge_kind"),
                     tuple(SpiderPatternTarget.from_dict(item) for item in raw_targets),
                     value.get("next_complete_layer_edge_count"))
        if result.to_bytes() != payload:
            _fail("pattern synthesis is not canonical")
        return result


def _instance(profile: dict[str, Any]) -> SixArmSpiderInstance:
    try:
        return SixArmSpiderInstance(tuple(profile["arm_lengths"]))
    except (KeyError, TypeError, ValueError) as exc:
        raise SpiderPatternError("validated corpus profile is not a spider") from exc


def _complete_positive(layer: dict[str, Any]) -> bool:
    return (layer["coverage"] == SPIDER_SWEEP_COMPLETE
            and layer["attempt_coverage"] == SPIDER_SWEEP_COMPLETE
            and layer["resolution"] == SPIDER_SWEEP_CHECKED_POSITIVE)


def _unresolved(layers: list[dict[str, Any]], pattern: SpiderPositivePattern) -> tuple[str, ...]:
    return tuple(sorted(
        profile["instance_payload_digest"] for layer in layers for profile in layer["profiles"]
        if profile["status"] != SPIDER_SWEEP_CHECKED_POSITIVE
        and pattern.matches(_instance(profile))))


def synthesize_spider_patterns(corpus: SpiderSweepCorpus) -> SpiderPatternSynthesis:
    """Synthesize conservative open patterns and the next challenge set."""
    if type(corpus) is not SpiderSweepCorpus:
        _fail("pattern synthesis requires an exact SpiderSweepCorpus")
    corpus.__post_init__()
    layers: list[dict[str, Any]] = corpus.report()["layers"]
    candidates: list[SpiderPatternCandidate] = []

    support_layers: list[dict[str, Any]] = []
    expected_edge = layers[0]["edge_count"]
    for layer in layers:
        if layer["edge_count"] != expected_edge or not _complete_positive(layer):
            break
        support_layers.append(layer)
        expected_edge += 1
    if len(support_layers) >= MINIMUM_SUPPORT_PARAMETERS:
        pattern = EdgeCountSuffixPattern(support_layers[0]["edge_count"])
        candidates.append(SpiderPatternCandidate(
            pattern, corpus.payload_digest,
            tuple(layer["edge_count"] for layer in support_layers),
            tuple(sorted(profile["instance_payload_digest"]
                         for layer in support_layers for profile in layer["profiles"])),
            _unresolved(layers, pattern)))

    grouped: dict[tuple[int, ...], list[dict[str, Any]]] = {}
    for layer in layers:
        for profile in layer["profiles"]:
            grouped.setdefault(_instance(profile).arm_lengths[:5], []).append(profile)
    for prefix, profiles in sorted(grouped.items()):
        profiles.sort(key=lambda item: item["arm_lengths"][5])
        support: list[dict[str, Any]] = []
        expected_tail = profiles[0]["arm_lengths"][5]
        for profile in profiles:
            if (profile["arm_lengths"][5] != expected_tail
                    or profile["status"] != SPIDER_SWEEP_CHECKED_POSITIVE):
                break
            support.append(profile)
            expected_tail += 1
        if len(support) < MINIMUM_SUPPORT_PARAMETERS:
            continue
        pattern = FixedFiveArmTailRayPattern(prefix, support[0]["arm_lengths"][5])
        candidates.append(SpiderPatternCandidate(
            pattern, corpus.payload_digest,
            tuple(profile["arm_lengths"][5] for profile in support),
            tuple(sorted(profile["instance_payload_digest"] for profile in support)),
            _unresolved(layers, pattern)))

    ranked = tuple(sorted(candidates, key=_rank))
    kind, layer_edge, instances = _next_targets(layers, ranked)
    targets = tuple(SpiderPatternTarget(
        instance,
        tuple(sorted(candidate.payload_digest for candidate in ranked
                     if candidate.pattern.matches(instance))))
        for instance in sorted(instances, key=lambda item: item.arm_lengths))
    return SpiderPatternSynthesis(corpus.payload_digest, ranked, kind, targets, layer_edge)


def _next_targets(
    layers: list[dict[str, Any]], candidates: tuple[SpiderPatternCandidate, ...]
) -> tuple[str, int | None, tuple[SixArmSpiderInstance, ...]]:
    cursor = layers[0]["edge_count"]
    for layer in layers:
        if layer["edge_count"] != cursor:
            return CHALLENGE_COMPLETE_CURRENT, cursor, exact_six_arm_edge_layer(cursor)
        if not _complete_positive(layer):
            targets = tuple(_instance(profile) for profile in layer["profiles"]
                            if profile["status"] != SPIDER_SWEEP_CHECKED_POSITIVE)
            return CHALLENGE_COMPLETE_CURRENT, cursor, targets
        cursor += 1
    if any(type(item.pattern) is EdgeCountSuffixPattern for item in candidates):
        try:
            return CHALLENGE_NEXT_LAYER, cursor, exact_six_arm_edge_layer(cursor)
        except SpiderSweepError:
            return CHALLENGE_ENUMERATION_LIMIT, None, ()
    rays = tuple(item for item in candidates if type(item.pattern) is FixedFiveArmTailRayPattern)
    if rays:
        targets = {SixArmSpiderInstance((*item.pattern.fixed_prefix,
                                         item.support_parameter_values[-1] + 1))
                   for item in rays}
        return CHALLENGE_TAIL_SUCCESSORS, None, tuple(sorted(targets, key=lambda item: item.arm_lengths))
    return CHALLENGE_INSUFFICIENT_SUPPORT, None, ()


def build_spider_pattern_challenge_plan(
    synthesis: SpiderPatternSynthesis, *, node_limit: int,
    experiment_id: str, classification: str,
) -> SpiderFrontierPlan:
    """Project a challenge set into the existing result-free workbench plan."""
    if type(synthesis) is not SpiderPatternSynthesis or not synthesis.targets:
        _fail("pattern synthesis has no challenge targets")
    targets = tuple(item.instance for item in synthesis.targets)
    try:
        if (synthesis.next_complete_layer_edge_count is not None
                and targets == exact_six_arm_edge_layer(synthesis.next_complete_layer_edge_count)):
            return build_spider_edge_layer_plan(
                edge_count=synthesis.next_complete_layer_edge_count,
                node_limit=node_limit, experiment_id=experiment_id,
                classification=classification)
        return SpiderFrontierPlan(experiment_id=experiment_id,
                                  classification=classification,
                                  targets=targets, node_limit=node_limit)
    except (TypeError, ValueError) as exc:
        raise SpiderPatternError(str(exc)) from exc


__all__ = [
    "CHALLENGE_COMPLETE_CURRENT", "CHALLENGE_INSUFFICIENT_SUPPORT",
    "CHALLENGE_ENUMERATION_LIMIT", "CHALLENGE_NEXT_LAYER",
    "CHALLENGE_TAIL_SUCCESSORS",
    "EdgeCountSuffixPattern", "FixedFiveArmTailRayPattern",
    "MINIMUM_SUPPORT_PARAMETERS", "SpiderPatternCandidate",
    "SpiderPatternError", "SpiderPatternSynthesis", "SpiderPatternTarget",
    "build_spider_pattern_challenge_plan", "synthesize_spider_patterns",
]
