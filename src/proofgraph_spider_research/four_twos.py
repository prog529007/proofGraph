"""Executable research construction for the selected FourTwos lemma task.

This module is deliberately smaller than a campaign adapter or evidence
package.  It transcribes the retained Shan--Zhong formula, checks the result
against the repository's existing numeric spider convention, and records four
deterministic reconstructions for the proof-architecture task that selected
it.  A successful check is still a finite research result, not a quantified
proof or an authoritative claim status.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph_graphs.models import SimpleGraph
from proofgraph_spider_universal_round8 import FiveArmProfile
from proofgraph_spiders.graphs import MATERIALIZED_SPIDER_EDGE_LIMIT
from proofgraph_spiders.models import GracefulLabelingCertificate

from .proof_architecture import (
    FOUR_TWOS_TASK_ID,
    SpiderProofArchitecture,
)


class FourTwosResearchError(ValueError):
    """The research construction or its architecture binding is malformed."""


FOUR_TWOS_RECONSTRUCTION_PROFILE: Final[str] = (
    "proofgraph.spiders.research.four-twos-reconstruction/1"
)
SHAN_ZHONG_FORMULA_PROFILE: Final[str] = (
    "shan-zhong-theorem-4-four-short-arms-specialization-v1"
)
SHAN_ZHONG_SOURCE_REF: Final[str] = (
    "problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/"
    "spider_universal_round2/five_arm_literature_verification.md"
)
RECONSTRUCTION_LENGTHS: Final[tuple[int, int, int, int]] = (2, 3, 4, 5)
_FOUR_TWOS_PREFIX: Final[tuple[int, int, int, int]] = (2, 2, 2, 2)


def _fail(message: str) -> None:
    raise FourTwosResearchError(message)


def _digest(value: object, label: str) -> str:
    if type(value) is not str:
        _fail(f"{label} must be a canonical digest")
    try:
        return validate_digest(value)
    except (TypeError, ValueError) as exc:
        raise FourTwosResearchError(
            f"{label} must be a canonical digest"
        ) from exc


def _long_arm_length(value: object) -> int:
    maximum = MATERIALIZED_SPIDER_EDGE_LIMIT - sum(_FOUR_TWOS_PREFIX)
    if type(value) is not int or not 2 <= value <= maximum:
        _fail(
            "FourTwos long-arm length must be an integer from 2 through "
            f"{maximum}"
        )
    return value


def four_twos_profile(long_arm_length: int) -> FiveArmProfile:
    """Return the canonical five-arm profile ``(2,2,2,2,L)``."""

    length = _long_arm_length(long_arm_length)
    return FiveArmProfile((*_FOUR_TWOS_PREFIX, length))


def five_arm_contiguous_graph(profile: FiveArmProfile) -> SimpleGraph:
    """Materialize the existing hub-zero, contiguous-arm vertex convention."""

    if type(profile) is not FiveArmProfile:
        _fail("five-arm graph construction requires an exact FiveArmProfile")
    profile.__post_init__()
    if profile.total > MATERIALIZED_SPIDER_EDGE_LIMIT:
        _fail("five-arm graph construction exceeds the materialized edge limit")

    edges: list[tuple[int, int]] = []
    next_vertex = 1
    for arm_length in profile.arms:
        previous = 0
        for vertex in range(next_vertex, next_vertex + arm_length):
            edges.append((previous, vertex))
            previous = vertex
        next_vertex += arm_length
    return SimpleGraph(
        vertex_count=profile.total + 1,
        edges=tuple(sorted(edges)),
    )


def shan_zhong_four_twos_labels(long_arm_length: int) -> tuple[int, ...]:
    """Transcribe the retained hub-zero formula in canonical vertex order."""

    length = _long_arm_length(long_arm_length)
    edge_count = length + sum(_FOUR_TWOS_PREFIX)
    labels = [0]

    for arm_index in range(1, 5):
        if length % 2 == 1:
            first = edge_count - (2 * arm_index - 1)
        else:
            first = edge_count - 2 * (arm_index - 1)
        labels.extend((first, 2 * arm_index - 1))

    for depth in range(1, length + 1):
        residue = depth % 4
        if length % 2 == 1:
            if residue == 0:
                label = depth // 2
            elif residue == 1:
                label = edge_count - (depth - 1) // 2
            elif residue == 2:
                label = 7 + (depth + 2) // 2
            else:
                label = edge_count - 7 - (depth + 1) // 2
        elif residue == 0:
            label = depth // 2
        elif residue == 1:
            label = edge_count - 8 - (depth - 1) // 2
        elif residue == 2:
            label = 7 + (depth + 2) // 2
        else:
            label = edge_count - 1 - (depth - 3) // 2
        labels.append(label)
    return tuple(labels)


def construct_four_twos_certificate(
    long_arm_length: int,
) -> GracefulLabelingCertificate:
    """Bind formula labels to the canonical profile and graph identities."""

    profile = four_twos_profile(long_arm_length)
    graph = five_arm_contiguous_graph(profile)
    return GracefulLabelingCertificate(
        instance_payload_digest=profile.payload_digest,
        graph_payload_digest=graph.payload_digest,
        vertex_labels=shan_zhong_four_twos_labels(long_arm_length),
    )


def verify_hub_zero_five_arm_labeling(
    profile: FiveArmProfile,
    certificate: GracefulLabelingCertificate,
) -> bool:
    """Check bindings, hub pin, exact labels, and exact edge differences."""

    if type(profile) is not FiveArmProfile:
        _fail("five-arm verification requires an exact FiveArmProfile")
    if type(certificate) is not GracefulLabelingCertificate:
        _fail(
            "five-arm verification requires an exact GracefulLabelingCertificate"
        )
    profile.__post_init__()
    certificate.__post_init__()
    graph = five_arm_contiguous_graph(profile)
    labels = certificate.vertex_labels
    edge_count = profile.total
    if (
        certificate.instance_payload_digest != profile.payload_digest
        or certificate.graph_payload_digest != graph.payload_digest
        or len(labels) != edge_count + 1
        or not labels
        or labels[0] != 0
        or any(type(label) is not int for label in labels)
        or tuple(sorted(labels)) != tuple(range(edge_count + 1))
    ):
        return False
    differences = tuple(
        abs(labels[left] - labels[right]) for left, right in graph.edges
    )
    return tuple(sorted(differences)) == tuple(range(1, edge_count + 1))


@dataclass(frozen=True, slots=True)
class FourTwosReconstructionRow:
    """One locally checked formula instance in the selected task report."""

    long_arm_length: int
    candidate_payload_digest: str | None
    profile: FiveArmProfile
    certificate: GracefulLabelingCertificate

    def __post_init__(self) -> None:
        if (
            type(self.long_arm_length) is not int
            or self.long_arm_length not in RECONSTRUCTION_LENGTHS
        ):
            _fail("reconstruction row has an unsupported long-arm length")
        if self.candidate_payload_digest is not None:
            _digest(self.candidate_payload_digest, "row candidate payload digest")
        if type(self.profile) is not FiveArmProfile:
            _fail("reconstruction row requires an exact FiveArmProfile")
        if type(self.certificate) is not GracefulLabelingCertificate:
            _fail(
                "reconstruction row requires an exact GracefulLabelingCertificate"
            )
        self.profile.__post_init__()
        self.certificate.__post_init__()
        expected_profile = four_twos_profile(self.long_arm_length)
        expected_certificate = construct_four_twos_certificate(self.long_arm_length)
        if self.profile != expected_profile or self.certificate != expected_certificate:
            _fail("reconstruction row differs from the literal formula")
        if not verify_hub_zero_five_arm_labeling(self.profile, self.certificate):
            _fail("reconstruction row fails exact five-arm semantics")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        graph = five_arm_contiguous_graph(self.profile)
        return {
            "candidate_payload_digest": self.candidate_payload_digest,
            "certificate": self.certificate.to_dict(),
            "certificate_payload_digest": self.certificate.payload_digest,
            "edge_count": self.profile.total,
            "graph_payload_digest": graph.payload_digest,
            "long_arm_length": self.long_arm_length,
            "profile": self.profile.to_dict(),
            "profile_payload_digest": self.profile.payload_digest,
            "semantic_check_passed": True,
            "vertex_count": self.profile.total + 1,
        }


def _task_and_candidate_map(
    architecture: SpiderProofArchitecture,
) -> tuple[str, tuple[str, ...], dict[int, str]]:
    if type(architecture) is not SpiderProofArchitecture:
        _fail("FourTwos reconstruction requires an exact proof architecture")
    architecture.__post_init__()
    if architecture.selected_task_id != FOUR_TWOS_TASK_ID:
        _fail("proof architecture did not select the FourTwos task")
    task = next(
        (item for item in architecture.tasks if item.task_id == FOUR_TWOS_TASK_ID),
        None,
    )
    if task is None or not task.selection_eligible:
        _fail("selected FourTwos task is absent or not open")
    candidates: dict[int, str] = {}
    for route in architecture.routes:
        if route.task_id != FOUR_TWOS_TASK_ID:
            continue
        prefix = route.fixed_prefix
        if prefix is None or prefix[:4] != _FOUR_TWOS_PREFIX:
            _fail("FourTwos route has another fixed-prefix shape")
        length = prefix[4]
        if length in candidates:
            _fail("FourTwos architecture repeats a residual length")
        candidates[length] = route.candidate_payload_digest
    if tuple(sorted(candidates)) != (3, 4, 5):
        _fail("FourTwos architecture must cover residual lengths 3, 4, and 5")
    covered = tuple(sorted(candidates.values()))
    if covered != task.covered_candidate_payload_digests:
        _fail("FourTwos task coverage differs from its candidate routes")
    return task.claim_digest, covered, candidates


def _reconstruction_rows(
    architecture: SpiderProofArchitecture,
) -> tuple[FourTwosReconstructionRow, ...]:
    _claim_digest, _covered, candidates = _task_and_candidate_map(architecture)
    return tuple(
        FourTwosReconstructionRow(
            long_arm_length=length,
            candidate_payload_digest=candidates.get(length),
            profile=four_twos_profile(length),
            certificate=construct_four_twos_certificate(length),
        )
        for length in RECONSTRUCTION_LENGTHS
    )


@dataclass(frozen=True, slots=True)
class FourTwosReconstructionReport:
    """Canonical local report bound to one selected proof-architecture task."""

    architecture: SpiderProofArchitecture
    rows: tuple[FourTwosReconstructionRow, ...]

    def __post_init__(self) -> None:
        task_claim_digest, _covered, _candidates = _task_and_candidate_map(
            self.architecture
        )
        _digest(task_claim_digest, "FourTwos task claim digest")
        if (
            type(self.rows) is not tuple
            or any(type(row) is not FourTwosReconstructionRow for row in self.rows)
            or self.rows != _reconstruction_rows(self.architecture)
        ):
            _fail("FourTwos report rows differ from deterministic reconstruction")
        for row in self.rows:
            row.__post_init__()

    @property
    def task_claim_digest(self) -> str:
        claim_digest, _covered, _candidates = _task_and_candidate_map(
            self.architecture
        )
        return claim_digest

    @property
    def covered_candidate_payload_digests(self) -> tuple[str, ...]:
        _claim_digest, covered, _candidates = _task_and_candidate_map(
            self.architecture
        )
        return covered

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "architecture_payload_digest": self.architecture.payload_digest,
            "authority_effect": "none",
            "authoritative_status_created": False,
            "checked_instance_results_created": True,
            "closure_created": False,
            "covered_candidate_payload_digests": list(
                self.covered_candidate_payload_digests
            ),
            "formula_profile": SHAN_ZHONG_FORMULA_PROFILE,
            "formula_source_ref": SHAN_ZHONG_SOURCE_REF,
            "negative_evidence_created": False,
            "originality_claimed": False,
            "profile": FOUR_TWOS_RECONSTRUCTION_PROFILE,
            "rows": [row.to_dict() for row in self.rows],
            "schema_version": 1,
            "selected_task_id": FOUR_TWOS_TASK_ID,
            "synthesis_payload_digest": self.architecture.synthesis_payload_digest,
            "task_claim_digest": self.task_claim_digest,
            "quantified_family_theorem_created": False,
            "universal_claim_created": False,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


def build_four_twos_reconstruction(
    architecture: SpiderProofArchitecture,
) -> FourTwosReconstructionReport:
    """Execute the literal four-instance reconstruction selected by the graph."""

    report = FourTwosReconstructionReport(
        architecture=architecture,
        rows=_reconstruction_rows(architecture),
    )
    report.__post_init__()
    return report


__all__ = [
    "FOUR_TWOS_RECONSTRUCTION_PROFILE",
    "FourTwosReconstructionReport",
    "FourTwosReconstructionRow",
    "FourTwosResearchError",
    "RECONSTRUCTION_LENGTHS",
    "SHAN_ZHONG_FORMULA_PROFILE",
    "SHAN_ZHONG_SOURCE_REF",
    "build_four_twos_reconstruction",
    "construct_four_twos_certificate",
    "five_arm_contiguous_graph",
    "four_twos_profile",
    "shan_zhong_four_twos_labels",
    "verify_hub_zero_five_arm_labeling",
]
