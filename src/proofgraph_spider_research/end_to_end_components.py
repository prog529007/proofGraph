"""Deterministic transform nodes for the heterogeneous spider experiment.

These components turn the already retained corpus/synthesis/architecture
functions into ordinary research worker/checker pairs.  They intentionally do
not run nested campaigns and do not infer mathematical authority from a
byte-for-byte deterministic transformation.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchSubmission,
    ResearchToolPolicy,
)
from proofgraph.storage import ContentAddressedStore
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys
from proofgraph_research.models import (
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCheckVerdict,
)

from .four_twos import (
    SHAN_ZHONG_FORMULA_PROFILE,
    FourTwosReconstructionReport,
    build_four_twos_reconstruction,
    construct_four_twos_certificate,
    four_twos_profile,
    verify_hub_zero_five_arm_labeling,
)
from .patterns import SpiderPatternSynthesis, synthesize_spider_patterns
from .proof_architecture import build_spider_proof_architecture
from .sweep import SpiderSweepCorpus


class SpiderEndToEndComponentError(ValueError):
    """A deterministic pipeline component or its exact input is malformed."""


SYNTHESIZE_PATTERNS: Final[str] = "synthesize-patterns"
MAP_PROOF_ARCHITECTURE: Final[str] = "map-proof-architecture"
RECONSTRUCT_FOUR_TWOS: Final[str] = "reconstruct-four-twos"
FALSIFY_FOUR_TWOS: Final[str] = "falsify-four-twos"

DETERMINISTIC_STAGES: Final[tuple[str, ...]] = (
    SYNTHESIZE_PATTERNS,
    MAP_PROOF_ARCHITECTURE,
    RECONSTRUCT_FOUR_TWOS,
    FALSIFY_FOUR_TWOS,
)

CORPUS_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.spider-sweep-corpus+json"
)
SYNTHESIS_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.spider-pattern-synthesis+json"
)
ARCHITECTURE_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.spider-proof-architecture+json"
)
RECONSTRUCTION_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.spider-four-twos-reconstruction+json"
)
FALSIFICATION_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.spider-four-twos-falsification+json"
)

_OUTPUT_MEDIA_TYPES: Final[dict[str, str]] = {
    SYNTHESIZE_PATTERNS: SYNTHESIS_MEDIA_TYPE,
    MAP_PROOF_ARCHITECTURE: ARCHITECTURE_MEDIA_TYPE,
    RECONSTRUCT_FOUR_TWOS: RECONSTRUCTION_MEDIA_TYPE,
    FALSIFY_FOUR_TWOS: FALSIFICATION_MEDIA_TYPE,
}
_CAPABILITIES: Final[dict[str, str]] = {
    stage: f"check-{stage}" for stage in DETERMINISTIC_STAGES
}
_INSTRUCTIONS: Final[dict[str, str]] = {
    SYNTHESIZE_PATTERNS: (
        "Recompute the canonical empirical pattern synthesis from this exact "
        "checked spider corpus. Return only the canonical synthesis bytes."
    ),
    MAP_PROOF_ARCHITECTURE: (
        "Map this exact checked pattern synthesis through the retained "
        "reuse-first proof architecture. Return only canonical architecture bytes."
    ),
    RECONSTRUCT_FOUR_TWOS: (
        "Recompute the selected FourTwos finite formula reconstruction from "
        "the exact synthesis and architecture inputs."
    ),
    FALSIFY_FOUR_TWOS: (
        "Run the frozen finite falsification battery against the reconstructed "
        "FourTwos formula. A clean finite pass is not a quantified proof."
    ),
}

FALSIFICATION_LENGTHS: Final[tuple[int, ...]] = (
    *range(2, 257),
    1_000,
    1_001,
)
FALSIFICATION_PROFILE: Final[str] = (
    "proofgraph.spiders.research.four-twos-falsification/1"
)
FALSIFICATION_TYPE: Final[str] = (
    "proofgraph.spiders.research/FourTwosFalsificationReport@1"
)
_FALSIFICATION_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "authoritative_status_created",
        "authority_effect",
        "checked_instance_count",
        "counterexample_lengths",
        "formula_profile",
        "negative_evidence_created",
        "parities_covered",
        "profile",
        "reconstruction_payload_digest",
        "result",
        "schema_version",
        "task_claim_digest",
        "tested_lengths",
        "type",
        "universal_claim_created",
    }
)


def _stage(value: object) -> str:
    if type(value) is not str or value not in DETERMINISTIC_STAGES:
        raise SpiderEndToEndComponentError(
            "deterministic spider stage is unsupported"
        )
    return value


def _exact_inputs(
    envelope: ResearchNodeEnvelope,
    resolved_inputs: Mapping[str, bytes],
) -> dict[str, bytes]:
    if type(envelope) is not ResearchNodeEnvelope:
        raise SpiderEndToEndComponentError("component envelope has wrong type")
    envelope.__post_init__()
    if not isinstance(resolved_inputs, Mapping):
        raise SpiderEndToEndComponentError("component inputs must be a mapping")
    required = {envelope.target_digest, *envelope.context_digests}
    if set(resolved_inputs) != required:
        raise SpiderEndToEndComponentError(
            "component inputs differ from target and contexts"
        )
    result = dict(resolved_inputs)
    for digest_value, payload in result.items():
        if type(payload) is not bytes or sha256_digest(payload) != digest_value:
            raise SpiderEndToEndComponentError(
                "component input bytes differ from their digest"
            )
    return result


@dataclass(frozen=True, slots=True)
class FourTwosFalsificationReport:
    """Exact finite challenge report; it never asserts the family theorem."""

    reconstruction_payload_digest: str
    task_claim_digest: str
    tested_lengths: tuple[int, ...]
    counterexample_lengths: tuple[int, ...]

    def __post_init__(self) -> None:
        for value, label in (
            (self.reconstruction_payload_digest, "reconstruction digest"),
            (self.task_claim_digest, "task claim digest"),
        ):
            try:
                validate_digest(value)
            except (TypeError, ValueError) as exc:
                raise SpiderEndToEndComponentError(
                    f"FourTwos {label} is invalid"
                ) from exc
        if (
            type(self.tested_lengths) is not tuple
            or self.tested_lengths != tuple(sorted(set(self.tested_lengths)))
            or any(type(value) is not int or value < 2 for value in self.tested_lengths)
            or not self.tested_lengths
        ):
            raise SpiderEndToEndComponentError(
                "FourTwos tested lengths must be sorted unique integers"
            )
        if (
            type(self.counterexample_lengths) is not tuple
            or self.counterexample_lengths
            != tuple(sorted(set(self.counterexample_lengths)))
            or not set(self.counterexample_lengths).issubset(self.tested_lengths)
        ):
            raise SpiderEndToEndComponentError(
                "FourTwos counterexample lengths differ from the tested set"
            )

    @property
    def result(self) -> str:
        return "counterexample" if self.counterexample_lengths else "no-counterexample"

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authoritative_status_created": False,
            "authority_effect": "none",
            "checked_instance_count": len(self.tested_lengths),
            "counterexample_lengths": list(self.counterexample_lengths),
            "formula_profile": SHAN_ZHONG_FORMULA_PROFILE,
            "negative_evidence_created": bool(self.counterexample_lengths),
            "parities_covered": ["even", "odd"],
            "profile": FALSIFICATION_PROFILE,
            "reconstruction_payload_digest": self.reconstruction_payload_digest,
            "result": self.result,
            "schema_version": 1,
            "task_claim_digest": self.task_claim_digest,
            "tested_lengths": list(self.tested_lengths),
            "type": FALSIFICATION_TYPE,
            "universal_claim_created": False,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "FourTwosFalsificationReport":
        if type(payload) is not bytes or not payload or len(payload) > 1 << 20:
            raise SpiderEndToEndComponentError(
                "FourTwos falsification bytes are outside their bound"
            )
        try:
            value = decode_canonical_object(payload, label="FourTwos falsification")
            require_exact_keys(
                value,
                _FALSIFICATION_FIELDS,
                label="FourTwos falsification",
            )
        except ValueError as exc:
            raise SpiderEndToEndComponentError(str(exc)) from exc
        fixed = {
            "authoritative_status_created": False,
            "authority_effect": "none",
            "formula_profile": SHAN_ZHONG_FORMULA_PROFILE,
            "parities_covered": ["even", "odd"],
            "profile": FALSIFICATION_PROFILE,
            "schema_version": 1,
            "type": FALSIFICATION_TYPE,
            "universal_claim_created": False,
        }
        if any(
            type(value.get(key)) is not type(expected)
            or value.get(key) != expected
            for key, expected in fixed.items()
        ):
            raise SpiderEndToEndComponentError(
                "FourTwos falsification constants changed"
            )
        tested = value.get("tested_lengths")
        failures = value.get("counterexample_lengths")
        if (
            type(tested) is not list
            or type(failures) is not list
            or any(type(item) is not int for item in (*tested, *failures))
        ):
            raise SpiderEndToEndComponentError(
                "FourTwos falsification arrays are malformed"
            )
        result = cls(
            value.get("reconstruction_payload_digest"),
            value.get("task_claim_digest"),
            tuple(tested),
            tuple(failures),
        )
        expected_result = "counterexample" if failures else "no-counterexample"
        if (
            value.get("checked_instance_count") != len(tested)
            or value.get("negative_evidence_created") != bool(failures)
            or value.get("result") != expected_result
            or result.to_bytes() != payload
        ):
            raise SpiderEndToEndComponentError(
                "FourTwos falsification summary is inconsistent"
            )
        return result


def build_four_twos_falsification(
    reconstruction: FourTwosReconstructionReport,
    *,
    tested_lengths: tuple[int, ...] = FALSIFICATION_LENGTHS,
) -> FourTwosFalsificationReport:
    """Replay the frozen exact finite challenge set against the formula."""

    if type(reconstruction) is not FourTwosReconstructionReport:
        raise SpiderEndToEndComponentError(
            "FourTwos falsification requires an exact reconstruction"
        )
    reconstruction.__post_init__()
    failures = []
    for length in tested_lengths:
        profile = four_twos_profile(length)
        certificate = construct_four_twos_certificate(length)
        if not verify_hub_zero_five_arm_labeling(profile, certificate):
            failures.append(length)
    report = FourTwosFalsificationReport(
        reconstruction.payload_digest,
        reconstruction.task_claim_digest,
        tested_lengths,
        tuple(failures),
    )
    report.__post_init__()
    return report


def _transform(
    stage: str,
    envelope: ResearchNodeEnvelope,
    resolved_inputs: Mapping[str, bytes],
) -> tuple[tuple[str, bytes], ...]:
    selected = _stage(stage)
    inputs = _exact_inputs(envelope, resolved_inputs)
    target = inputs[envelope.target_digest]
    contexts = tuple(inputs[digest] for digest in envelope.context_digests)
    if selected == SYNTHESIZE_PATTERNS:
        if contexts:
            raise SpiderEndToEndComponentError(
                "pattern synthesis accepts only its corpus target"
            )
        corpus = SpiderSweepCorpus.from_report_bytes(target)
        payload = synthesize_spider_patterns(corpus).to_bytes()
    elif selected == MAP_PROOF_ARCHITECTURE:
        if contexts:
            raise SpiderEndToEndComponentError(
                "proof architecture accepts only its synthesis target"
            )
        synthesis = SpiderPatternSynthesis.from_bytes(target)
        payload = build_spider_proof_architecture(synthesis).to_bytes()
    elif selected == RECONSTRUCT_FOUR_TWOS:
        if len(contexts) != 1:
            raise SpiderEndToEndComponentError(
                "FourTwos reconstruction requires one architecture context"
            )
        synthesis = SpiderPatternSynthesis.from_bytes(target)
        architecture = build_spider_proof_architecture(synthesis)
        if contexts[0] != architecture.to_bytes():
            raise SpiderEndToEndComponentError(
                "FourTwos architecture context differs from the synthesis"
            )
        payload = build_four_twos_reconstruction(architecture).to_bytes()
    else:
        if len(contexts) != 1:
            raise SpiderEndToEndComponentError(
                "FourTwos falsification requires one synthesis context"
            )
        synthesis = SpiderPatternSynthesis.from_bytes(contexts[0])
        architecture = build_spider_proof_architecture(synthesis)
        reconstruction = build_four_twos_reconstruction(architecture)
        if target != reconstruction.to_bytes():
            raise SpiderEndToEndComponentError(
                "FourTwos reconstruction target differs from the synthesis"
            )
        payload = build_four_twos_falsification(reconstruction).to_bytes()
    return ((_OUTPUT_MEDIA_TYPES[selected], payload),)


_COMPONENT_SOURCE_DIGEST: Final[str] = sha256_digest(Path(__file__).read_bytes())


def deterministic_stage_worker_identity(stage: str) -> str:
    selected = _stage(stage)
    return sha256_digest(
        canonical_json_bytes(
            {
                "component_source_digest": _COMPONENT_SOURCE_DIGEST,
                "profile": "proofgraph.spiders.research.deterministic-transform-worker/1",
                "stage": selected,
            }
        )
    )


def deterministic_stage_checker_identity(stage: str) -> str:
    selected = _stage(stage)
    return sha256_digest(
        canonical_json_bytes(
            {
                "capability": _CAPABILITIES[selected],
                "component_source_digest": _COMPONENT_SOURCE_DIGEST,
                "profile": "proofgraph.spiders.research.exact-transform-checker/1",
                "stage": selected,
            }
        )
    )


class DeterministicSpiderStageWorker:
    """Resolve exact CAS inputs and execute one deterministic transformation."""

    __slots__ = ("stage", "store", "_call_count")

    def __init__(self, stage: str, store: ContentAddressedStore) -> None:
        self.stage = _stage(stage)
        if not isinstance(store, ContentAddressedStore):
            raise SpiderEndToEndComponentError(
                "deterministic component requires a content-addressed store"
            )
        self.store = store
        self._call_count = 0

    @property
    def call_count(self) -> int:
        return self._call_count

    def __call__(self, envelope: ResearchNodeEnvelope) -> tuple[tuple[str, bytes], ...]:
        required = {envelope.target_digest, *envelope.context_digests}
        inputs = {digest_value: self.store.get(digest_value) for digest_value in required}
        self._call_count += 1
        return _transform(self.stage, envelope, inputs)


class DeterministicSpiderStageChecker:
    """Recompute a stage and accept only its exact expected output bytes."""

    interface_version = "research.checker/1"

    def __init__(self, stage: str) -> None:
        self.stage = _stage(stage)
        self.capability = _CAPABILITIES[self.stage]

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        envelope.__post_init__()
        submission.require_for(envelope)
        if (
            submission.worker_identity_digest
            != deterministic_stage_worker_identity(self.stage)
        ):
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("deterministic-stage-worker-binding",),
            )
        expected = _transform(self.stage, envelope, resolved_inputs)
        actual = tuple((item.media_type, item.payload) for item in submission.outputs)
        if actual != expected:
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("deterministic-stage-output-mismatch",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            tuple(sorted(item.payload_digest for item in submission.outputs)),
            ("deterministic-stage-output-exact",),
        )


_IN_PROCESS_TRANSFORM_BOUNDARY: Final[str] = sha256_digest(
    canonical_json_bytes(
        {
            "network": "disabled",
            "profile": "proofgraph.research.in-process-zero-tool-transform/1",
            "tools": [],
        }
    )
)


def build_deterministic_stage_action(
    *,
    adapter_id: str,
    stage: str,
    frontier_digest: str,
    target_digest: str,
    context_digests: tuple[str, ...] = (),
    new_input_blobs: tuple[ResearchOutputBlob, ...] = (),
    max_wall_time_ms: int = 60_000,
) -> ProposedResearchAction:
    """Build one exact zero-tool action for a deterministic stage."""

    selected = _stage(stage)
    validate_digest(frontier_digest)
    validate_digest(target_digest)
    for digest_value in context_digests:
        validate_digest(digest_value)
    if context_digests != tuple(sorted(set(context_digests))):
        raise SpiderEndToEndComponentError(
            "deterministic stage contexts must be sorted and unique"
        )
    envelope = ResearchNodeEnvelope(
        node_id=f"spider-{selected}-{target_digest[7:19]}",
        frontier_digest=frontier_digest,
        target_digest=target_digest,
        context_digests=context_digests,
        instruction=_INSTRUCTIONS[selected],
        budget=ResearchResourceBudget(
            max_output_blobs=1,
            max_output_blob_bytes=1 << 20,
            max_total_output_bytes=1 << 20,
            max_wall_time_ms=max_wall_time_ms,
            max_peak_memory_bytes=1 << 30,
            max_tool_calls=0,
            max_network_requests=0,
        ),
        tool_policy=ResearchToolPolicy(_IN_PROCESS_TRANSFORM_BOUNDARY),
        network_policy=ResearchNetworkPolicy(),
    )
    binding = ResearchActionBinding(
        node_envelope_digest=envelope.payload_digest,
        adapter_id=adapter_id,
        action_kind=selected,
        strategy_id=f"deterministic-{selected}-v1",
        worker_identity_digest=deterministic_stage_worker_identity(selected),
        checker_capability=_CAPABILITIES[selected],
        checker_identity_digest=deterministic_stage_checker_identity(selected),
    ).with_digest()
    return ProposedResearchAction(binding, envelope, new_input_blobs)


__all__ = [
    "ARCHITECTURE_MEDIA_TYPE",
    "CORPUS_MEDIA_TYPE",
    "DETERMINISTIC_STAGES",
    "DeterministicSpiderStageChecker",
    "DeterministicSpiderStageWorker",
    "FALSIFICATION_LENGTHS",
    "FALSIFICATION_MEDIA_TYPE",
    "FALSIFICATION_PROFILE",
    "FALSIFY_FOUR_TWOS",
    "FourTwosFalsificationReport",
    "MAP_PROOF_ARCHITECTURE",
    "RECONSTRUCTION_MEDIA_TYPE",
    "RECONSTRUCT_FOUR_TWOS",
    "SYNTHESIS_MEDIA_TYPE",
    "SYNTHESIZE_PATTERNS",
    "SpiderEndToEndComponentError",
    "build_deterministic_stage_action",
    "build_four_twos_falsification",
    "deterministic_stage_checker_identity",
    "deterministic_stage_worker_identity",
]
