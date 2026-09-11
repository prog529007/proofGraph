"""Strict authority-inert near-labeling hints for exact spider search.

The live research boundary may suggest a complete permutation as a traversal
preference for the deterministic fallback search.  This record is deliberately
separate from the Codex boundary so both the producer-side checker and the
deterministic component can replay the same package bindings and mathematical
statistics without introducing an import cycle.

A hint is never a graceful-labeling certificate.  In particular, its collision
statistics carry no negative authority.  They are independently recomputed
from the exact :class:`~proofgraph_spiders.models.SixArmSpiderInstance` before
the hint can influence search order.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, ClassVar, Final

from proofgraph.canonical import SCHEMA_VERSION, canonical_json_bytes, sha256_digest
from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys
from proofgraph_spiders.models import SixArmSpiderInstance

from .package import EXACT_SPIDER_BATCH_SIZE
from .wire import (
    LEAF_SCOPES,
    STAGE_LIVE_EXPLORATION,
    ExactSpiderBatchStageRequest,
    ExactSpiderBatchWorkflow,
)


class ExactSpiderNearLabelingHintError(ValueError):
    """A structured exact-spider search hint is malformed or cross-bound."""


EXACT_SPIDER_NEAR_LABELING_HINT_TYPE: Final[str] = (
    "proofgraph.spiders.exact-batch/NearLabelingHint@1"
)
EXACT_SPIDER_NEAR_LABELING_HINT_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.exact-spider-near-labeling-hint+json"
)

_MAX_HINT_BYTES: Final[int] = 1024 * 1024
_INERT_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "authoritative_status_created",
        "authority_effect",
        "closure_created",
        "universal_claim_created",
    }
)


def _fail(message: str) -> None:
    raise ExactSpiderNearLabelingHintError(message)


def _digest(value: object, *, label: str) -> str:
    if (
        type(value) is not str
        or len(value) != 71
        or not value.startswith("sha256:")
        or any(character not in "0123456789abcdef" for character in value[7:])
    ):
        _fail(f"{label} must be a canonical digest")
    return value


def _integer(value: object, *, label: str, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        _fail(f"{label} must be an integer in {minimum}..{maximum}")
    return value


def _permutation(value: object) -> tuple[int, ...]:
    if type(value) is not tuple or not value:
        _fail("near-labeling hint vertex labels must be a nonempty exact tuple")
    labels = tuple(
        _integer(
            item,
            label=f"near-labeling hint vertex label[{ordinal}]",
            minimum=0,
            maximum=len(value) - 1,
        )
        for ordinal, item in enumerate(value)
    )
    if tuple(sorted(labels)) != tuple(range(len(labels))):
        _fail("near-labeling hint vertex labels must be an exact permutation")
    return labels


def _difference_tuple(
    value: object,
    *,
    label: str,
    edge_count: int,
    strictly_increasing: bool,
) -> tuple[int, ...]:
    if type(value) is not tuple:
        _fail(f"{label} must be an exact tuple")
    result = tuple(
        _integer(
            item,
            label=f"{label}[{ordinal}]",
            minimum=1,
            maximum=edge_count,
        )
        for ordinal, item in enumerate(value)
    )
    expected_order = tuple(sorted(set(result))) if strictly_increasing else tuple(
        sorted(result)
    )
    if result != expected_order:
        ordering = "strictly increasing" if strictly_increasing else "nondecreasing"
        _fail(f"{label} must be {ordering}")
    return result


def _statistics(
    instance: SixArmSpiderInstance,
    vertex_labels: tuple[int, ...],
) -> tuple[int, tuple[int, ...], tuple[int, ...]]:
    """Independently derive collision telemetry from one exact permutation."""

    if type(instance) is not SixArmSpiderInstance:
        _fail("near-labeling statistics require an exact SixArmSpiderInstance")
    instance.__post_init__()
    labels = _permutation(vertex_labels)
    if len(labels) != instance.vertex_count:
        _fail("near-labeling hint label count differs from its exact instance")

    multiplicities = [0] * (instance.edge_count + 1)
    for arm_index in range(6):
        parent = 0
        for vertex in instance.arm_vertices(arm_index):
            difference = abs(labels[parent] - labels[vertex])
            # A permutation assigns distinct labels to adjacent vertices, and
            # its range is 0..M, so every edge difference is in 1..M.
            multiplicities[difference] += 1
            parent = vertex

    missing = tuple(
        difference
        for difference in range(1, instance.edge_count + 1)
        if multiplicities[difference] == 0
    )
    # Preserve multiplicity: a difference occurring three times contributes
    # two entries.  Thus the three reported quantities satisfy the useful
    # invariant collision_count == len(missing) == len(repeated).
    repeated = tuple(
        difference
        for difference in range(1, instance.edge_count + 1)
        for _ in range(max(0, multiplicities[difference] - 1))
    )
    return len(repeated), missing, repeated


def _require_context(
    request: ExactSpiderBatchStageRequest,
    workflow: ExactSpiderBatchWorkflow,
    instance: SixArmSpiderInstance,
) -> int:
    if type(request) is not ExactSpiderBatchStageRequest:
        _fail("near-labeling hint requires an exact stage request")
    if type(workflow) is not ExactSpiderBatchWorkflow:
        _fail("near-labeling hint requires an exact workflow")
    if type(instance) is not SixArmSpiderInstance:
        _fail("near-labeling hint requires an exact SixArmSpiderInstance")
    try:
        request.require_matches(workflow)
        instance.__post_init__()
    except (GraphSchemaError, TypeError, ValueError) as exc:
        raise ExactSpiderNearLabelingHintError(
            "near-labeling hint request, workflow, or instance is malformed"
        ) from exc
    if request.stage != STAGE_LIVE_EXPLORATION or request.scope not in LEAF_SCOPES:
        _fail("near-labeling hint request is not one live leaf exploration")
    ordinal = LEAF_SCOPES.index(request.scope)
    if (
        request.subject_payload_digest != instance.payload_digest
        or workflow.ordered_instance_payload_digests[ordinal]
        != instance.payload_digest
    ):
        _fail("near-labeling hint request names another exact instance")
    return ordinal


@dataclass(frozen=True, slots=True, kw_only=True)
class ExactSpiderNearLabelingHint:
    """One package-bound complete permutation used only as a search preference."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            *_INERT_FIELDS,
            "collision_count",
            "instance_payload_digest",
            "leaf_ordinal",
            "manifest_payload_digest",
            "missing_differences",
            "repeated_differences",
            "request_payload_digest",
            "schema_version",
            "type",
            "vertex_labels",
            "workflow_payload_digest",
        }
    )

    request_payload_digest: str
    manifest_payload_digest: str
    workflow_payload_digest: str
    leaf_ordinal: int
    instance_payload_digest: str
    vertex_labels: tuple[int, ...]
    collision_count: int
    missing_differences: tuple[int, ...]
    repeated_differences: tuple[int, ...]
    schema_version: int = SCHEMA_VERSION
    type: str = EXACT_SPIDER_NEAR_LABELING_HINT_TYPE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        if (
            type(self.schema_version) is not int
            or self.schema_version != SCHEMA_VERSION
        ):
            _fail("near-labeling hint schema_version is unsupported")
        if self.type != EXACT_SPIDER_NEAR_LABELING_HINT_TYPE:
            _fail("near-labeling hint type is unsupported")
        if (
            self.authority_effect != "none"
            or type(self.authoritative_status_created) is not bool
            or self.authoritative_status_created
            or type(self.closure_created) is not bool
            or self.closure_created
            or type(self.universal_claim_created) is not bool
            or self.universal_claim_created
        ):
            _fail("near-labeling hint cannot create authority or a universal claim")
        for value, label in (
            (self.request_payload_digest, "near-labeling hint request"),
            (self.manifest_payload_digest, "near-labeling hint manifest"),
            (self.workflow_payload_digest, "near-labeling hint workflow"),
            (self.instance_payload_digest, "near-labeling hint instance"),
        ):
            _digest(value, label=label)
        _integer(
            self.leaf_ordinal,
            label="near-labeling hint leaf ordinal",
            minimum=0,
            maximum=EXACT_SPIDER_BATCH_SIZE - 1,
        )
        labels = _permutation(self.vertex_labels)
        edge_count = len(labels) - 1
        collision_count = _integer(
            self.collision_count,
            label="near-labeling hint collision count",
            minimum=0,
            maximum=edge_count,
        )
        missing = _difference_tuple(
            self.missing_differences,
            label="near-labeling hint missing differences",
            edge_count=edge_count,
            strictly_increasing=True,
        )
        repeated = _difference_tuple(
            self.repeated_differences,
            label="near-labeling hint repeated differences",
            edge_count=edge_count,
            strictly_increasing=False,
        )
        if collision_count != len(missing) or collision_count != len(repeated):
            _fail("near-labeling hint collision telemetry has inconsistent counts")

    @classmethod
    def for_request(
        cls,
        request: ExactSpiderBatchStageRequest,
        workflow: ExactSpiderBatchWorkflow,
        instance: SixArmSpiderInstance,
        *,
        vertex_labels: tuple[int, ...],
    ) -> "ExactSpiderNearLabelingHint":
        ordinal = _require_context(request, workflow, instance)
        collision_count, missing, repeated = _statistics(instance, vertex_labels)
        result = cls(
            request_payload_digest=request.payload_digest,
            manifest_payload_digest=request.manifest_payload_digest,
            workflow_payload_digest=request.workflow_payload_digest,
            leaf_ordinal=ordinal,
            instance_payload_digest=instance.payload_digest,
            vertex_labels=vertex_labels,
            collision_count=collision_count,
            missing_differences=missing,
            repeated_differences=repeated,
        )
        result.require_for(request, workflow, instance)
        return result

    def require_for(
        self,
        request: ExactSpiderBatchStageRequest,
        workflow: ExactSpiderBatchWorkflow,
        instance: SixArmSpiderInstance,
    ) -> None:
        self.__post_init__()
        ordinal = _require_context(request, workflow, instance)
        expected_bindings = (
            request.payload_digest,
            request.manifest_payload_digest,
            request.workflow_payload_digest,
            ordinal,
            instance.payload_digest,
        )
        observed_bindings = (
            self.request_payload_digest,
            self.manifest_payload_digest,
            self.workflow_payload_digest,
            self.leaf_ordinal,
            self.instance_payload_digest,
        )
        if observed_bindings != expected_bindings:
            _fail("near-labeling hint differs from its exact leaf request")
        expected_statistics = _statistics(instance, self.vertex_labels)
        observed_statistics = (
            self.collision_count,
            self.missing_differences,
            self.repeated_differences,
        )
        if observed_statistics != expected_statistics:
            _fail("near-labeling hint collision telemetry differs from exact replay")

    @classmethod
    def from_dict(cls, value: object) -> "ExactSpiderNearLabelingHint":
        if type(value) is not dict:
            _fail("near-labeling hint must be exactly an object")
        try:
            require_exact_keys(
                value,
                cls._FIELDS,
                label="exact spider near-labeling hint",
            )
        except GraphSchemaError as exc:
            raise ExactSpiderNearLabelingHintError(str(exc)) from exc
        expected_constants: dict[str, object] = {
            "authoritative_status_created": False,
            "authority_effect": "none",
            "closure_created": False,
            "schema_version": SCHEMA_VERSION,
            "type": EXACT_SPIDER_NEAR_LABELING_HINT_TYPE,
            "universal_claim_created": False,
        }
        if any(
            type(value.get(name)) is not type(expected)
            or value.get(name) != expected
            for name, expected in expected_constants.items()
        ):
            _fail("near-labeling hint constants changed")
        raw_labels = value.get("vertex_labels")
        raw_missing = value.get("missing_differences")
        raw_repeated = value.get("repeated_differences")
        if (
            type(raw_labels) is not list
            or type(raw_missing) is not list
            or type(raw_repeated) is not list
        ):
            _fail("near-labeling hint tuple fields must be arrays")
        try:
            return cls(
                request_payload_digest=value["request_payload_digest"],
                manifest_payload_digest=value["manifest_payload_digest"],
                workflow_payload_digest=value["workflow_payload_digest"],
                leaf_ordinal=value["leaf_ordinal"],
                instance_payload_digest=value["instance_payload_digest"],
                vertex_labels=tuple(raw_labels),
                collision_count=value["collision_count"],
                missing_differences=tuple(raw_missing),
                repeated_differences=tuple(raw_repeated),
            )
        except (KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, ExactSpiderNearLabelingHintError):
                raise
            raise ExactSpiderNearLabelingHintError(
                "near-labeling hint fields are malformed"
            ) from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "ExactSpiderNearLabelingHint":
        if type(payload) is not bytes or not 0 < len(payload) <= _MAX_HINT_BYTES:
            _fail("near-labeling hint bytes are outside their bound")
        try:
            value = decode_canonical_object(payload, label="near-labeling hint")
        except (GraphSchemaError, TypeError, ValueError) as exc:
            raise ExactSpiderNearLabelingHintError(str(exc)) from exc
        result = cls.from_dict(value)
        if result.to_bytes() != payload:
            _fail("near-labeling hint is not canonical")
        return result

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authoritative_status_created": self.authoritative_status_created,
            "authority_effect": self.authority_effect,
            "closure_created": self.closure_created,
            "collision_count": self.collision_count,
            "instance_payload_digest": self.instance_payload_digest,
            "leaf_ordinal": self.leaf_ordinal,
            "manifest_payload_digest": self.manifest_payload_digest,
            "missing_differences": list(self.missing_differences),
            "repeated_differences": list(self.repeated_differences),
            "request_payload_digest": self.request_payload_digest,
            "schema_version": self.schema_version,
            "type": self.type,
            "universal_claim_created": self.universal_claim_created,
            "vertex_labels": list(self.vertex_labels),
            "workflow_payload_digest": self.workflow_payload_digest,
        }

    def to_bytes(self) -> bytes:
        try:
            payload = canonical_json_bytes(self.to_dict())
        except (TypeError, ValueError, UnicodeError) as exc:
            raise ExactSpiderNearLabelingHintError(
                "near-labeling hint is not canonical JSON"
            ) from exc
        if not 0 < len(payload) <= _MAX_HINT_BYTES:
            _fail("near-labeling hint bytes are outside their bound")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


__all__ = [
    "EXACT_SPIDER_NEAR_LABELING_HINT_MEDIA_TYPE",
    "EXACT_SPIDER_NEAR_LABELING_HINT_TYPE",
    "ExactSpiderNearLabelingHint",
    "ExactSpiderNearLabelingHintError",
]


def canonical_hint_labels(instance: SixArmSpiderInstance, labels: tuple[int, ...]) -> tuple[int, ...]:
    """Identity modulo equal-length arm permutation and label complementation.

    This compares guidance, not proofs or all possible graph isomorphisms.
    It never reverses an arm: the hub fixes each arm's orientation.
    """
    if type(instance) is not SixArmSpiderInstance:
        _fail("hint symmetry requires an exact spider instance")
    instance.__post_init__()
    _permutation(labels)
    if len(labels) != instance.vertex_count:
        _fail("hint symmetry label count differs from instance")

    def canonical(values):
        result = list(values)
        for length in sorted(set(instance.arm_lengths)):
            indices = [i for i, size in enumerate(instance.arm_lengths) if size == length]
            sequences = sorted(tuple(values[v] for v in instance.arm_vertices(i)) for i in indices)
            for index, sequence in zip(indices, sequences, strict=True):
                for vertex, value in zip(instance.arm_vertices(index), sequence, strict=True):
                    result[vertex] = value
        return tuple(result)

    return min(canonical(labels), canonical(tuple(instance.edge_count - value for value in labels)))
