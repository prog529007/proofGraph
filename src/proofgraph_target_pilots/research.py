"""Deterministic candidate-checker-handoff seam for Total Coloring pilots.

These records are wired into the target-owned generic campaign adapter and the
distributed theorem-scale routes.  They make the intended causal boundary
executable: an untrusted producer yields a direct certificate, both semantic
paths accept it, and a downstream recoloring task consumes that exact accepted
certificate rather than regenerating a solution.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, ClassVar

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph_graphs.models import SimpleGraph
from proofgraph_graphs.wire import (
    decode_canonical_object,
    require_canonical_digest,
    require_exact_keys,
    require_int,
)

from .independent import verify_total_coloring_independent
from .models import TOTAL_COLOR_COUNT, TotalColoringCertificate
from .predicates import verify_total_coloring
from .total_coloring import encode_total_coloring_cnf


TASK_PROFILE = "proofgraph.targets/TotalColoringResearchTask@1"
CHECK_PROFILE = "proofgraph.targets/CheckedTotalColoringCandidate@1"
# Version two is a deliberate POC schema migration.  The first handoff carried
# only one palette summary per vertex, which was insufficient input for a
# downstream model to reconstruct the checked finite configuration it was
# supposed to generalize from.  Version two embeds the exact graph, checked
# record, direct certificate, and replayable vertex-star extension witnesses.
HANDOFF_PROFILE = "proofgraph.targets/TotalColoringRecoloringHandoff@2"
LOCAL_CONFIGURATION_PROFILE = (
    "proofgraph.targets/TotalColoringVertexStarConfiguration@1"
)
PARTIAL_EXTENSION_PROFILE = (
    "proofgraph.targets/TotalColoringPartialExtensionObligation@1"
)


class TotalColoringResearchError(ValueError):
    """One target research transition is not exactly replayable."""


def _digest(value: object, *, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise TotalColoringResearchError(f"{label} must be a canonical digest") from exc


@dataclass(frozen=True, slots=True)
class TotalColoringResearchTask:
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "color_count",
            "formula_payload_digest",
            "graph_payload_digest",
            "profile",
            "schema_version",
            "target_snapshot_digest",
        }
    )

    target_snapshot_digest: str
    graph_payload_digest: str
    formula_payload_digest: str
    color_count: int = TOTAL_COLOR_COUNT
    profile: str = TASK_PROFILE
    schema_version: int = 1

    def __post_init__(self) -> None:
        if self.profile != TASK_PROFILE or self.schema_version != 1:
            raise TotalColoringResearchError("total-color task profile is unsupported")
        _digest(self.target_snapshot_digest, label="target snapshot digest")
        _digest(self.graph_payload_digest, label="task graph digest")
        _digest(self.formula_payload_digest, label="task formula digest")
        if self.color_count != TOTAL_COLOR_COUNT:
            raise TotalColoringResearchError("target research task must use eight colors")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "color_count": self.color_count,
            "formula_payload_digest": self.formula_payload_digest,
            "graph_payload_digest": self.graph_payload_digest,
            "profile": self.profile,
            "schema_version": self.schema_version,
            "target_snapshot_digest": self.target_snapshot_digest,
        }

    @classmethod
    def from_dict(cls, value: object) -> "TotalColoringResearchTask":
        require_exact_keys(  # type: ignore[arg-type]
            value, cls._FIELDS, label="TotalColoringResearchTask"
        )
        raw = value
        return cls(
            target_snapshot_digest=require_canonical_digest(
                raw["target_snapshot_digest"],
                label="TotalColoringResearchTask.target_snapshot_digest",
            ),
            graph_payload_digest=require_canonical_digest(
                raw["graph_payload_digest"],
                label="TotalColoringResearchTask.graph_payload_digest",
            ),
            formula_payload_digest=require_canonical_digest(
                raw["formula_payload_digest"],
                label="TotalColoringResearchTask.formula_payload_digest",
            ),
            color_count=require_int(
                raw["color_count"],
                label="TotalColoringResearchTask.color_count",
                minimum=0,
            ),
            profile=raw["profile"],  # type: ignore[arg-type]
            schema_version=require_int(
                raw["schema_version"],
                label="TotalColoringResearchTask.schema_version",
                minimum=0,
            ),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TotalColoringResearchTask":
        return cls.from_dict(
            decode_canonical_object(payload, label="TotalColoringResearchTask")
        )

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def task_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class CheckedTotalColoringCandidate:
    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "certificate_payload_digest",
            "formula_payload_digest",
            "graph_payload_digest",
            "independent_accepted",
            "primary_accepted",
            "profile",
            "schema_version",
            "task_digest",
        }
    )

    task_digest: str
    graph_payload_digest: str
    formula_payload_digest: str
    certificate_payload_digest: str
    primary_accepted: bool = True
    independent_accepted: bool = True
    profile: str = CHECK_PROFILE
    schema_version: int = 1

    def __post_init__(self) -> None:
        if self.profile != CHECK_PROFILE or self.schema_version != 1:
            raise TotalColoringResearchError("checked-candidate profile is unsupported")
        for value, label in (
            (self.task_digest, "checked task digest"),
            (self.graph_payload_digest, "checked graph digest"),
            (self.formula_payload_digest, "checked formula digest"),
            (self.certificate_payload_digest, "checked certificate digest"),
        ):
            _digest(value, label=label)
        if self.primary_accepted is not True or self.independent_accepted is not True:
            raise TotalColoringResearchError(
                "a checked candidate must record both accepting replays"
            )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "certificate_payload_digest": self.certificate_payload_digest,
            "formula_payload_digest": self.formula_payload_digest,
            "graph_payload_digest": self.graph_payload_digest,
            "independent_accepted": self.independent_accepted,
            "primary_accepted": self.primary_accepted,
            "profile": self.profile,
            "schema_version": self.schema_version,
            "task_digest": self.task_digest,
        }

    @classmethod
    def from_dict(cls, value: object) -> "CheckedTotalColoringCandidate":
        require_exact_keys(
            value, cls._FIELDS, label="CheckedTotalColoringCandidate"  # type: ignore[arg-type]
        )
        raw = value
        return cls(
            task_digest=require_canonical_digest(
                raw["task_digest"],
                label="CheckedTotalColoringCandidate.task_digest",
            ),
            graph_payload_digest=require_canonical_digest(
                raw["graph_payload_digest"],
                label="CheckedTotalColoringCandidate.graph_payload_digest",
            ),
            formula_payload_digest=require_canonical_digest(
                raw["formula_payload_digest"],
                label="CheckedTotalColoringCandidate.formula_payload_digest",
            ),
            certificate_payload_digest=require_canonical_digest(
                raw["certificate_payload_digest"],
                label=(
                    "CheckedTotalColoringCandidate.certificate_payload_digest"
                ),
            ),
            primary_accepted=raw["primary_accepted"],  # type: ignore[arg-type]
            independent_accepted=raw["independent_accepted"],  # type: ignore[arg-type]
            profile=raw["profile"],  # type: ignore[arg-type]
            schema_version=require_int(
                raw["schema_version"],
                label="CheckedTotalColoringCandidate.schema_version",
                minimum=0,
            ),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "CheckedTotalColoringCandidate":
        return cls.from_dict(
            decode_canonical_object(
                payload, label="CheckedTotalColoringCandidate"
            )
        )

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def check_digest(self) -> str:
        return sha256_digest(self.to_bytes())


def _require_index_tuple(value: object, *, label: str) -> tuple[int, ...]:
    if type(value) is not tuple:
        raise TotalColoringResearchError(f"{label} must be a tuple")
    result = tuple(
        require_int(item, label=f"{label}[{index}]", minimum=0)
        for index, item in enumerate(value)
    )
    if result != tuple(sorted(set(result))):
        raise TotalColoringResearchError(f"{label} must be sorted and unique")
    return result


def _index_tuple_from_json(value: object, *, label: str) -> tuple[int, ...]:
    if type(value) is not list:
        raise TotalColoringResearchError(f"{label} must be an array")
    return _require_index_tuple(tuple(value), label=label)


def _require_color_assignments(
    value: object, *, label: str
) -> tuple[tuple[int, int], ...]:
    if type(value) is not tuple:
        raise TotalColoringResearchError(f"{label} must be a tuple")
    result: list[tuple[int, int]] = []
    for row_index, row in enumerate(value):
        if type(row) is not tuple or len(row) != 2:
            raise TotalColoringResearchError(
                f"{label}[{row_index}] must be an index/color pair"
            )
        index = require_int(
            row[0], label=f"{label}[{row_index}][0]", minimum=0
        )
        color = require_int(
            row[1], label=f"{label}[{row_index}][1]", minimum=0
        )
        if color >= TOTAL_COLOR_COUNT:
            raise TotalColoringResearchError(
                f"{label}[{row_index}] color is outside the eight-color palette"
            )
        result.append((index, color))
    normalized = tuple(result)
    if normalized != tuple(sorted(normalized)) or len(
        {index for index, _color in normalized}
    ) != len(normalized):
        raise TotalColoringResearchError(
            f"{label} must have increasing unique object indices"
        )
    return normalized


def _assignments_from_json(
    value: object, *, label: str
) -> tuple[tuple[int, int], ...]:
    if type(value) is not list:
        raise TotalColoringResearchError(f"{label} must be an array")
    rows: list[tuple[int, int]] = []
    for row_index, row in enumerate(value):
        if type(row) is not list or len(row) != 2:
            raise TotalColoringResearchError(
                f"{label}[{row_index}] must be a two-element array"
            )
        rows.append((row[0], row[1]))  # type: ignore[arg-type]
    return _require_color_assignments(tuple(rows), label=label)


@dataclass(frozen=True, slots=True)
class TotalColoringLocalConfiguration:
    """One exact vertex-star deletion and its colored conflict boundary."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "boundary_edge_indices",
            "boundary_vertex_indices",
            "center_vertex",
            "local_edge_indices",
            "local_vertex_indices",
            "profile",
            "schema_version",
        }
    )

    center_vertex: int
    local_vertex_indices: tuple[int, ...]
    local_edge_indices: tuple[int, ...]
    boundary_vertex_indices: tuple[int, ...]
    boundary_edge_indices: tuple[int, ...]
    profile: str = LOCAL_CONFIGURATION_PROFILE
    schema_version: int = 1

    def __post_init__(self) -> None:
        center = require_int(
            self.center_vertex,
            label="TotalColoringLocalConfiguration.center_vertex",
            minimum=0,
        )
        local_vertices = _require_index_tuple(
            self.local_vertex_indices, label="local vertex indices"
        )
        local_edges = _require_index_tuple(
            self.local_edge_indices, label="local edge indices"
        )
        boundary_vertices = _require_index_tuple(
            self.boundary_vertex_indices, label="boundary vertex indices"
        )
        boundary_edges = _require_index_tuple(
            self.boundary_edge_indices, label="boundary edge indices"
        )
        if local_vertices != (center,):
            raise TotalColoringResearchError(
                "the local configuration must delete exactly its center vertex"
            )
        if set(local_vertices).intersection(boundary_vertices) or set(
            local_edges
        ).intersection(boundary_edges):
            raise TotalColoringResearchError(
                "local and boundary objects must be disjoint"
            )
        if self.profile != LOCAL_CONFIGURATION_PROFILE or self.schema_version != 1:
            raise TotalColoringResearchError(
                "local-configuration profile is unsupported"
            )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "boundary_edge_indices": list(self.boundary_edge_indices),
            "boundary_vertex_indices": list(self.boundary_vertex_indices),
            "center_vertex": self.center_vertex,
            "local_edge_indices": list(self.local_edge_indices),
            "local_vertex_indices": list(self.local_vertex_indices),
            "profile": self.profile,
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, value: object) -> "TotalColoringLocalConfiguration":
        require_exact_keys(  # type: ignore[arg-type]
            value, cls._FIELDS, label="TotalColoringLocalConfiguration"
        )
        raw = value
        return cls(
            center_vertex=require_int(
                raw["center_vertex"],
                label="TotalColoringLocalConfiguration.center_vertex",
                minimum=0,
            ),
            local_vertex_indices=_index_tuple_from_json(
                raw["local_vertex_indices"], label="local_vertex_indices"
            ),
            local_edge_indices=_index_tuple_from_json(
                raw["local_edge_indices"], label="local_edge_indices"
            ),
            boundary_vertex_indices=_index_tuple_from_json(
                raw["boundary_vertex_indices"], label="boundary_vertex_indices"
            ),
            boundary_edge_indices=_index_tuple_from_json(
                raw["boundary_edge_indices"], label="boundary_edge_indices"
            ),
            profile=raw["profile"],  # type: ignore[arg-type]
            schema_version=require_int(
                raw["schema_version"],
                label="TotalColoringLocalConfiguration.schema_version",
                minimum=0,
            ),
        )

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TotalColoringLocalConfiguration":
        return cls.from_dict(
            decode_canonical_object(
                payload, label="TotalColoringLocalConfiguration"
            )
        )

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class TotalColoringPartialColoringProjection:
    """Exact partial coloring obtained by deleting typed local objects."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "certificate_payload_digest",
            "colored_edge_colors",
            "colored_vertex_colors",
            "graph_payload_digest",
            "profile",
            "schema_version",
            "uncolored_edge_indices",
            "uncolored_vertex_indices",
        }
    )

    graph_payload_digest: str
    certificate_payload_digest: str
    uncolored_vertex_indices: tuple[int, ...]
    uncolored_edge_indices: tuple[int, ...]
    colored_vertex_colors: tuple[tuple[int, int], ...]
    colored_edge_colors: tuple[tuple[int, int], ...]
    profile: str = "proofgraph.targets/PartialTotalColoringProjection@1"
    schema_version: int = 1

    def __post_init__(self) -> None:
        _digest(self.graph_payload_digest, label="partial projection graph digest")
        _digest(
            self.certificate_payload_digest,
            label="partial projection certificate digest",
        )
        uncolored_vertices = _require_index_tuple(
            self.uncolored_vertex_indices,
            label="partial projection uncolored vertices",
        )
        uncolored_edges = _require_index_tuple(
            self.uncolored_edge_indices,
            label="partial projection uncolored edges",
        )
        colored_vertices = _require_color_assignments(
            self.colored_vertex_colors,
            label="partial projection colored vertices",
        )
        colored_edges = _require_color_assignments(
            self.colored_edge_colors,
            label="partial projection colored edges",
        )
        if set(uncolored_vertices).intersection(
            index for index, _color in colored_vertices
        ) or set(uncolored_edges).intersection(
            index for index, _color in colored_edges
        ):
            raise TotalColoringResearchError(
                "partial projection colored and uncolored objects overlap"
            )
        if (
            self.profile
            != "proofgraph.targets/PartialTotalColoringProjection@1"
            or self.schema_version != 1
        ):
            raise TotalColoringResearchError(
                "partial-coloring projection profile is unsupported"
            )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "certificate_payload_digest": self.certificate_payload_digest,
            "colored_edge_colors": [list(row) for row in self.colored_edge_colors],
            "colored_vertex_colors": [
                list(row) for row in self.colored_vertex_colors
            ],
            "graph_payload_digest": self.graph_payload_digest,
            "profile": self.profile,
            "schema_version": self.schema_version,
            "uncolored_edge_indices": list(self.uncolored_edge_indices),
            "uncolored_vertex_indices": list(self.uncolored_vertex_indices),
        }

    @classmethod
    def from_dict(
        cls, value: object
    ) -> "TotalColoringPartialColoringProjection":
        require_exact_keys(  # type: ignore[arg-type]
            value,
            cls._FIELDS,
            label="TotalColoringPartialColoringProjection",
        )
        raw = value
        return cls(
            graph_payload_digest=require_canonical_digest(
                raw["graph_payload_digest"],
                label=(
                    "TotalColoringPartialColoringProjection.graph_payload_digest"
                ),
            ),
            certificate_payload_digest=require_canonical_digest(
                raw["certificate_payload_digest"],
                label=(
                    "TotalColoringPartialColoringProjection."
                    "certificate_payload_digest"
                ),
            ),
            uncolored_vertex_indices=_index_tuple_from_json(
                raw["uncolored_vertex_indices"],
                label="uncolored_vertex_indices",
            ),
            uncolored_edge_indices=_index_tuple_from_json(
                raw["uncolored_edge_indices"],
                label="uncolored_edge_indices",
            ),
            colored_vertex_colors=_assignments_from_json(
                raw["colored_vertex_colors"], label="colored_vertex_colors"
            ),
            colored_edge_colors=_assignments_from_json(
                raw["colored_edge_colors"], label="colored_edge_colors"
            ),
            profile=raw["profile"],  # type: ignore[arg-type]
            schema_version=require_int(
                raw["schema_version"],
                label="TotalColoringPartialColoringProjection.schema_version",
                minimum=0,
            ),
        )

    @classmethod
    def from_bytes(
        cls, payload: bytes
    ) -> "TotalColoringPartialColoringProjection":
        return cls.from_dict(
            decode_canonical_object(
                payload, label="TotalColoringPartialColoringProjection"
            )
        )

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class TotalColoringPartialExtensionObligation:
    """A witnessed extension of one exact partial total coloring.

    The full partial coloring is recoverable from the embedded graph and
    certificate in the enclosing handoff by deleting ``configuration``'s
    local objects.  Its canonical digest prevents a consumer from silently
    changing any nonlocal assignment.  Boundary and extension assignments are
    repeated explicitly because they are the useful local state for synthesis.
    """

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "boundary_edge_colors",
            "boundary_vertex_colors",
            "certificate_payload_digest",
            "configuration",
            "extension_edge_colors",
            "extension_vertex_colors",
            "graph_payload_digest",
            "independent_replay_accepted",
            "partial_coloring_payload_digest",
            "primary_replay_accepted",
            "profile",
            "schema_version",
        }
    )

    graph_payload_digest: str
    certificate_payload_digest: str
    configuration: TotalColoringLocalConfiguration
    partial_coloring_payload_digest: str
    boundary_vertex_colors: tuple[tuple[int, int], ...]
    boundary_edge_colors: tuple[tuple[int, int], ...]
    extension_vertex_colors: tuple[tuple[int, int], ...]
    extension_edge_colors: tuple[tuple[int, int], ...]
    primary_replay_accepted: bool = True
    independent_replay_accepted: bool = True
    profile: str = PARTIAL_EXTENSION_PROFILE
    schema_version: int = 1

    def __post_init__(self) -> None:
        _digest(self.graph_payload_digest, label="extension graph digest")
        _digest(
            self.certificate_payload_digest, label="extension certificate digest"
        )
        _digest(
            self.partial_coloring_payload_digest,
            label="partial coloring digest",
        )
        if type(self.configuration) is not TotalColoringLocalConfiguration:
            raise TotalColoringResearchError(
                "extension configuration has the wrong type"
            )
        self.configuration.__post_init__()
        boundary_vertices = _require_color_assignments(
            self.boundary_vertex_colors, label="boundary vertex colors"
        )
        boundary_edges = _require_color_assignments(
            self.boundary_edge_colors, label="boundary edge colors"
        )
        extension_vertices = _require_color_assignments(
            self.extension_vertex_colors, label="extension vertex colors"
        )
        extension_edges = _require_color_assignments(
            self.extension_edge_colors, label="extension edge colors"
        )
        if tuple(index for index, _color in boundary_vertices) != (
            self.configuration.boundary_vertex_indices
        ) or tuple(index for index, _color in boundary_edges) != (
            self.configuration.boundary_edge_indices
        ):
            raise TotalColoringResearchError(
                "boundary assignments do not cover the exact configuration boundary"
            )
        if tuple(index for index, _color in extension_vertices) != (
            self.configuration.local_vertex_indices
        ) or tuple(index for index, _color in extension_edges) != (
            self.configuration.local_edge_indices
        ):
            raise TotalColoringResearchError(
                "extension assignments do not cover the exact local configuration"
            )
        if (
            self.primary_replay_accepted is not True
            or self.independent_replay_accepted is not True
            or self.profile != PARTIAL_EXTENSION_PROFILE
            or self.schema_version != 1
        ):
            raise TotalColoringResearchError(
                "partial-extension replay/profile constants changed"
            )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "boundary_edge_colors": [list(row) for row in self.boundary_edge_colors],
            "boundary_vertex_colors": [
                list(row) for row in self.boundary_vertex_colors
            ],
            "certificate_payload_digest": self.certificate_payload_digest,
            "configuration": self.configuration.to_dict(),
            "extension_edge_colors": [
                list(row) for row in self.extension_edge_colors
            ],
            "extension_vertex_colors": [
                list(row) for row in self.extension_vertex_colors
            ],
            "graph_payload_digest": self.graph_payload_digest,
            "independent_replay_accepted": self.independent_replay_accepted,
            "partial_coloring_payload_digest": self.partial_coloring_payload_digest,
            "primary_replay_accepted": self.primary_replay_accepted,
            "profile": self.profile,
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(
        cls, value: object
    ) -> "TotalColoringPartialExtensionObligation":
        require_exact_keys(  # type: ignore[arg-type]
            value,
            cls._FIELDS,
            label="TotalColoringPartialExtensionObligation",
        )
        raw = value
        return cls(
            graph_payload_digest=require_canonical_digest(
                raw["graph_payload_digest"],
                label="TotalColoringPartialExtensionObligation.graph_payload_digest",
            ),
            certificate_payload_digest=require_canonical_digest(
                raw["certificate_payload_digest"],
                label=(
                    "TotalColoringPartialExtensionObligation."
                    "certificate_payload_digest"
                ),
            ),
            configuration=TotalColoringLocalConfiguration.from_dict(
                raw["configuration"]
            ),
            partial_coloring_payload_digest=require_canonical_digest(
                raw["partial_coloring_payload_digest"],
                label=(
                    "TotalColoringPartialExtensionObligation."
                    "partial_coloring_payload_digest"
                ),
            ),
            boundary_vertex_colors=_assignments_from_json(
                raw["boundary_vertex_colors"], label="boundary_vertex_colors"
            ),
            boundary_edge_colors=_assignments_from_json(
                raw["boundary_edge_colors"], label="boundary_edge_colors"
            ),
            extension_vertex_colors=_assignments_from_json(
                raw["extension_vertex_colors"], label="extension_vertex_colors"
            ),
            extension_edge_colors=_assignments_from_json(
                raw["extension_edge_colors"], label="extension_edge_colors"
            ),
            primary_replay_accepted=raw["primary_replay_accepted"],  # type: ignore[arg-type]
            independent_replay_accepted=raw[  # type: ignore[arg-type]
                "independent_replay_accepted"
            ],
            profile=raw["profile"],  # type: ignore[arg-type]
            schema_version=require_int(
                raw["schema_version"],
                label="TotalColoringPartialExtensionObligation.schema_version",
                minimum=0,
            ),
        )

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class TotalColoringRecoloringHandoff:
    """Exact checked evidence plus replayable local extension witnesses."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "certificate_evidence",
            "certificate_payload_digest",
            "checked_candidate_digest",
            "checked_candidate_evidence",
            "graph_evidence",
            "graph_payload_digest",
            "local_extension_obligations",
            "profile",
            "schema_version",
            "vertex_missing_colors",
            "vertex_used_colors",
        }
    )

    checked_candidate_digest: str
    graph_payload_digest: str
    certificate_payload_digest: str
    checked_candidate_evidence: CheckedTotalColoringCandidate
    graph_evidence: SimpleGraph
    certificate_evidence: TotalColoringCertificate
    local_extension_obligations: tuple[
        TotalColoringPartialExtensionObligation, ...
    ]
    vertex_used_colors: tuple[tuple[int, ...], ...]
    vertex_missing_colors: tuple[tuple[int, ...], ...]
    profile: str = HANDOFF_PROFILE
    schema_version: int = 2

    def __post_init__(self) -> None:
        if self.profile != HANDOFF_PROFILE or self.schema_version != 2:
            raise TotalColoringResearchError("recoloring-handoff profile is unsupported")
        _digest(self.checked_candidate_digest, label="handoff check digest")
        _digest(self.graph_payload_digest, label="handoff graph digest")
        _digest(self.certificate_payload_digest, label="handoff certificate digest")
        if (
            type(self.checked_candidate_evidence) is not CheckedTotalColoringCandidate
            or type(self.graph_evidence) is not SimpleGraph
            or type(self.certificate_evidence) is not TotalColoringCertificate
            or type(self.local_extension_obligations) is not tuple
        ):
            raise TotalColoringResearchError("handoff exact evidence is malformed")
        self.checked_candidate_evidence.__post_init__()
        if (
            self.checked_candidate_digest
            != self.checked_candidate_evidence.check_digest
            or self.graph_payload_digest != self.graph_evidence.payload_digest
            or self.certificate_payload_digest
            != self.certificate_evidence.payload_digest
            or self.checked_candidate_evidence.graph_payload_digest
            != self.graph_payload_digest
            or self.checked_candidate_evidence.certificate_payload_digest
            != self.certificate_payload_digest
            or self.certificate_evidence.graph_payload_digest
            != self.graph_payload_digest
            or not verify_total_coloring(
                self.graph_evidence, self.certificate_evidence
            )
            or not verify_total_coloring_independent(
                self.graph_evidence, self.certificate_evidence
            )
        ):
            raise TotalColoringResearchError(
                "handoff embedded evidence changed its checked causal binding"
            )
        expected_used, expected_missing = _vertex_palette_rows(
            self.graph_evidence, self.certificate_evidence
        )
        if (
            type(self.vertex_used_colors) is not tuple
            or type(self.vertex_missing_colors) is not tuple
            or self.vertex_used_colors != expected_used
            or self.vertex_missing_colors != expected_missing
        ):
            raise TotalColoringResearchError(
                "handoff palette summaries differ from the embedded certificate"
            )
        centers = tuple(
            item.configuration.center_vertex
            for item in self.local_extension_obligations
            if type(item) is TotalColoringPartialExtensionObligation
        )
        if centers != tuple(range(self.graph_evidence.vertex_count)) or len(
            centers
        ) != len(self.local_extension_obligations):
            raise TotalColoringResearchError(
                "handoff must contain one ordered extension obligation per vertex"
            )
        if any(
            not _verify_total_coloring_local_extension_primary_bound(
                self.graph_evidence,
                self.certificate_evidence,
                obligation,
                graph_payload_digest=self.graph_payload_digest,
                certificate_payload_digest=self.certificate_payload_digest,
            )
            or not _verify_total_coloring_local_extension_independent_bound(
                self.graph_evidence,
                self.certificate_evidence,
                obligation,
                graph_payload_digest=self.graph_payload_digest,
                certificate_payload_digest=self.certificate_payload_digest,
            )
            for obligation in self.local_extension_obligations
        ):
            raise TotalColoringResearchError(
                "handoff local extension obligation failed dual replay"
            )

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "certificate_evidence": self.certificate_evidence.to_dict(),
            "certificate_payload_digest": self.certificate_payload_digest,
            "checked_candidate_digest": self.checked_candidate_digest,
            "checked_candidate_evidence": self.checked_candidate_evidence.to_dict(),
            "graph_evidence": self.graph_evidence.to_dict(),
            "graph_payload_digest": self.graph_payload_digest,
            "local_extension_obligations": [
                item.to_dict() for item in self.local_extension_obligations
            ],
            "profile": self.profile,
            "schema_version": self.schema_version,
            "vertex_missing_colors": [list(row) for row in self.vertex_missing_colors],
            "vertex_used_colors": [list(row) for row in self.vertex_used_colors],
        }

    @staticmethod
    def _rows(value: object, *, label: str) -> tuple[tuple[int, ...], ...]:
        if type(value) is not list:
            raise TotalColoringResearchError(f"{label} must be an array")
        rows: list[tuple[int, ...]] = []
        for row_index, row in enumerate(value):
            if type(row) is not list:
                raise TotalColoringResearchError(
                    f"{label}[{row_index}] must be an array"
                )
            rows.append(
                tuple(
                    require_int(
                        item,
                        label=f"{label}[{row_index}][{index}]",
                        minimum=0,
                    )
                    for index, item in enumerate(row)
                )
            )
        return tuple(rows)

    @classmethod
    def from_dict(cls, value: object) -> "TotalColoringRecoloringHandoff":
        require_exact_keys(  # type: ignore[arg-type]
            value, cls._FIELDS, label="TotalColoringRecoloringHandoff"
        )
        raw = value
        raw_obligations = raw["local_extension_obligations"]
        if type(raw_obligations) is not list:
            raise TotalColoringResearchError(
                "local_extension_obligations must be an array"
            )
        return cls(
            checked_candidate_digest=require_canonical_digest(
                raw["checked_candidate_digest"],
                label="TotalColoringRecoloringHandoff.checked_candidate_digest",
            ),
            graph_payload_digest=require_canonical_digest(
                raw["graph_payload_digest"],
                label="TotalColoringRecoloringHandoff.graph_payload_digest",
            ),
            certificate_payload_digest=require_canonical_digest(
                raw["certificate_payload_digest"],
                label="TotalColoringRecoloringHandoff.certificate_payload_digest",
            ),
            checked_candidate_evidence=CheckedTotalColoringCandidate.from_dict(
                raw["checked_candidate_evidence"]
            ),
            graph_evidence=SimpleGraph.from_dict(raw["graph_evidence"]),  # type: ignore[arg-type]
            certificate_evidence=TotalColoringCertificate.from_dict(
                raw["certificate_evidence"]  # type: ignore[arg-type]
            ),
            local_extension_obligations=tuple(
                TotalColoringPartialExtensionObligation.from_dict(item)
                for item in raw_obligations
            ),
            vertex_used_colors=cls._rows(
                raw["vertex_used_colors"], label="vertex_used_colors"
            ),
            vertex_missing_colors=cls._rows(
                raw["vertex_missing_colors"], label="vertex_missing_colors"
            ),
            profile=raw["profile"],  # type: ignore[arg-type]
            schema_version=require_int(
                raw["schema_version"],
                label="TotalColoringRecoloringHandoff.schema_version",
                minimum=0,
            ),
        )

    @classmethod
    def from_bytes(cls, payload: bytes) -> "TotalColoringRecoloringHandoff":
        return cls.from_dict(
            decode_canonical_object(
                payload, label="TotalColoringRecoloringHandoff"
            )
        )

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def handoff_digest(self) -> str:
        return sha256_digest(self.to_bytes())


def build_total_coloring_task(
    target_snapshot_payload: bytes, graph: SimpleGraph
) -> TotalColoringResearchTask:
    if type(target_snapshot_payload) is not bytes or type(graph) is not SimpleGraph:
        raise TotalColoringResearchError("task inputs have the wrong type")
    encoding = encode_total_coloring_cnf(graph)
    return TotalColoringResearchTask(
        target_snapshot_digest=sha256_digest(target_snapshot_payload),
        graph_payload_digest=graph.payload_digest,
        formula_payload_digest=encoding.formula.payload_digest,
    )


def check_total_coloring_candidate(
    task: TotalColoringResearchTask,
    target_snapshot_payload: bytes,
    graph: SimpleGraph,
    certificate_payload: bytes,
) -> CheckedTotalColoringCandidate:
    """Replay exact inputs and bind both accepting semantic paths."""

    if (
        type(task) is not TotalColoringResearchTask
        or type(target_snapshot_payload) is not bytes
        or type(graph) is not SimpleGraph
        or type(certificate_payload) is not bytes
    ):
        raise TotalColoringResearchError("candidate-check inputs have the wrong type")
    task.__post_init__()
    encoding = encode_total_coloring_cnf(graph)
    if (
        task.target_snapshot_digest != sha256_digest(target_snapshot_payload)
        or task.graph_payload_digest != graph.payload_digest
        or task.formula_payload_digest != encoding.formula.payload_digest
    ):
        raise TotalColoringResearchError("candidate inputs differ from the task binding")
    try:
        certificate = TotalColoringCertificate.from_bytes(certificate_payload)
    except (TypeError, ValueError) as exc:
        raise TotalColoringResearchError("candidate certificate is malformed") from exc
    primary = verify_total_coloring(graph, certificate)
    independent = verify_total_coloring_independent(graph, certificate)
    if not primary or not independent:
        raise TotalColoringResearchError("candidate failed semantic replay")
    return CheckedTotalColoringCandidate(
        task_digest=task.task_digest,
        graph_payload_digest=graph.payload_digest,
        formula_payload_digest=encoding.formula.payload_digest,
        certificate_payload_digest=certificate.payload_digest,
        primary_accepted=primary,
        independent_accepted=independent,
    )


def _vertex_palette_rows(
    graph: SimpleGraph, certificate: TotalColoringCertificate
) -> tuple[tuple[tuple[int, ...], ...], tuple[tuple[int, ...], ...]]:
    incident: list[list[int]] = [[] for _ in range(graph.vertex_count)]
    for edge_index, (left, right) in enumerate(graph.edges):
        color = certificate.edge_colors[edge_index]
        incident[left].append(color)
        incident[right].append(color)
    palette = set(range(TOTAL_COLOR_COUNT))
    used_rows = tuple(
        tuple(sorted({certificate.vertex_colors[vertex], *incident[vertex]}))
        for vertex in range(graph.vertex_count)
    )
    missing_rows = tuple(
        tuple(sorted(palette.difference(used))) for used in used_rows
    )
    return used_rows, missing_rows


def _local_configuration(
    graph: SimpleGraph, center_vertex: int
) -> TotalColoringLocalConfiguration:
    local_edges = tuple(
        edge_index
        for edge_index, edge in enumerate(graph.edges)
        if center_vertex in edge
    )
    neighbors = tuple(
        sorted(
            right if left == center_vertex else left
            for left, right in (graph.edges[index] for index in local_edges)
        )
    )
    local_edge_set = set(local_edges)
    neighbor_set = set(neighbors)
    boundary_edges = tuple(
        edge_index
        for edge_index, (left, right) in enumerate(graph.edges)
        if edge_index not in local_edge_set
        and (left in neighbor_set or right in neighbor_set)
    )
    return TotalColoringLocalConfiguration(
        center_vertex=center_vertex,
        local_vertex_indices=(center_vertex,),
        local_edge_indices=local_edges,
        boundary_vertex_indices=neighbors,
        boundary_edge_indices=boundary_edges,
    )


def _derive_total_coloring_partial_projection_checked(
    graph: SimpleGraph,
    certificate: TotalColoringCertificate,
    configuration: TotalColoringLocalConfiguration,
    *,
    graph_payload_digest: str | None = None,
    certificate_payload_digest: str | None = None,
) -> TotalColoringPartialColoringProjection:
    local_vertices = set(configuration.local_vertex_indices)
    local_edges = set(configuration.local_edge_indices)
    return TotalColoringPartialColoringProjection(
        graph_payload_digest=(
            graph.payload_digest
            if graph_payload_digest is None
            else graph_payload_digest
        ),
        certificate_payload_digest=(
            certificate.payload_digest
            if certificate_payload_digest is None
            else certificate_payload_digest
        ),
        uncolored_vertex_indices=configuration.local_vertex_indices,
        uncolored_edge_indices=configuration.local_edge_indices,
        colored_vertex_colors=tuple(
            (index, color)
            for index, color in enumerate(certificate.vertex_colors)
            if index not in local_vertices
        ),
        colored_edge_colors=tuple(
            (index, color)
            for index, color in enumerate(certificate.edge_colors)
            if index not in local_edges
        ),
    )


def derive_total_coloring_partial_coloring_projection(
    graph: SimpleGraph,
    certificate: TotalColoringCertificate,
    configuration: TotalColoringLocalConfiguration,
) -> TotalColoringPartialColoringProjection:
    """Materialize exact canonical partial-coloring bytes for one configuration."""

    if (
        type(graph) is not SimpleGraph
        or type(certificate) is not TotalColoringCertificate
        or type(configuration) is not TotalColoringLocalConfiguration
        or not verify_total_coloring(graph, certificate)
        or not verify_total_coloring_independent(graph, certificate)
    ):
        raise TotalColoringResearchError(
            "partial-coloring projection inputs are not checked"
        )
    expected_configuration = _local_configuration(
        graph, configuration.center_vertex
    )
    if configuration != expected_configuration:
        raise TotalColoringResearchError(
            "partial-coloring projection configuration changed"
        )
    return _derive_total_coloring_partial_projection_checked(
        graph, certificate, configuration
    )


def verify_total_coloring_partial_coloring_projection(
    graph: SimpleGraph,
    certificate: TotalColoringCertificate,
    configuration: TotalColoringLocalConfiguration,
    projection: TotalColoringPartialColoringProjection,
) -> bool:
    if (
        type(graph) is not SimpleGraph
        or type(certificate) is not TotalColoringCertificate
        or type(configuration) is not TotalColoringLocalConfiguration
        or type(projection) is not TotalColoringPartialColoringProjection
        or not verify_total_coloring(graph, certificate)
    ):
        return False
    try:
        configuration.__post_init__()
        projection.__post_init__()
        expected = _derive_total_coloring_partial_projection_checked(
            graph, certificate, configuration
        )
    except (TypeError, ValueError):
        return False
    return (
        configuration == _local_configuration(graph, configuration.center_vertex)
        and projection == expected
    )


def verify_total_coloring_partial_coloring_projection_independent(
    graph: SimpleGraph,
    certificate: TotalColoringCertificate,
    configuration: TotalColoringLocalConfiguration,
    projection: TotalColoringPartialColoringProjection,
) -> bool:
    if (
        type(graph) is not SimpleGraph
        or type(certificate) is not TotalColoringCertificate
        or type(configuration) is not TotalColoringLocalConfiguration
        or type(projection) is not TotalColoringPartialColoringProjection
        or not verify_total_coloring_independent(graph, certificate)
    ):
        return False
    try:
        configuration.__post_init__()
        projection.__post_init__()
    except (TypeError, ValueError):
        return False
    center = configuration.center_vertex
    if center >= graph.vertex_count:
        return False
    incident_edges: list[list[int]] = [
        [] for _vertex in range(graph.vertex_count)
    ]
    neighbors: set[int] = set()
    for edge_index, (left, right) in enumerate(graph.edges):
        incident_edges[left].append(edge_index)
        incident_edges[right].append(edge_index)
        if left == center:
            neighbors.add(right)
        elif right == center:
            neighbors.add(left)
    local_edges = tuple(incident_edges[center])
    boundary_edges = tuple(
        sorted(
            {
                edge_index
                for neighbor in neighbors
                for edge_index in incident_edges[neighbor]
                if edge_index not in set(local_edges)
            }
        )
    )
    expected_configuration = TotalColoringLocalConfiguration(
        center_vertex=center,
        local_vertex_indices=(center,),
        local_edge_indices=local_edges,
        boundary_vertex_indices=tuple(sorted(neighbors)),
        boundary_edge_indices=boundary_edges,
    )
    if configuration != expected_configuration:
        return False
    local_edge_set = set(local_edges)
    expected = TotalColoringPartialColoringProjection(
        graph_payload_digest=graph.payload_digest,
        certificate_payload_digest=certificate.payload_digest,
        uncolored_vertex_indices=(center,),
        uncolored_edge_indices=local_edges,
        colored_vertex_colors=tuple(
            (vertex, certificate.vertex_colors[vertex])
            for vertex in range(graph.vertex_count)
            if vertex != center
        ),
        colored_edge_colors=tuple(
            (edge_index, certificate.edge_colors[edge_index])
            for edge_index in range(len(graph.edges))
            if edge_index not in local_edge_set
        ),
    )
    return projection == expected


def derive_total_coloring_local_extension(
    graph: SimpleGraph,
    certificate: TotalColoringCertificate,
    *,
    center_vertex: int,
) -> TotalColoringPartialExtensionObligation:
    """Derive one witnessed vertex-star extension from exact accepted bytes."""

    if (
        type(graph) is not SimpleGraph
        or type(certificate) is not TotalColoringCertificate
        or type(center_vertex) is not int
        or center_vertex < 0
        or center_vertex >= graph.vertex_count
        or not verify_total_coloring(graph, certificate)
        or not verify_total_coloring_independent(graph, certificate)
    ):
        raise TotalColoringResearchError(
            "local-extension inputs are not one checked graph coloring"
        )
    return _derive_total_coloring_local_extension_checked(
        graph, certificate, center_vertex=center_vertex
    )


def _derive_total_coloring_local_extension_checked(
    graph: SimpleGraph,
    certificate: TotalColoringCertificate,
    *,
    center_vertex: int,
    graph_payload_digest: str | None = None,
    certificate_payload_digest: str | None = None,
) -> TotalColoringPartialExtensionObligation:
    """Construct after the caller has replayed the shared graph certificate."""

    configuration = _local_configuration(graph, center_vertex)
    graph_digest = (
        graph.payload_digest
        if graph_payload_digest is None
        else graph_payload_digest
    )
    certificate_digest = (
        certificate.payload_digest
        if certificate_payload_digest is None
        else certificate_payload_digest
    )
    partial_projection = _derive_total_coloring_partial_projection_checked(
        graph,
        certificate,
        configuration,
        graph_payload_digest=graph_digest,
        certificate_payload_digest=certificate_digest,
    )
    return TotalColoringPartialExtensionObligation(
        graph_payload_digest=graph_digest,
        certificate_payload_digest=certificate_digest,
        configuration=configuration,
        partial_coloring_payload_digest=partial_projection.payload_digest,
        boundary_vertex_colors=tuple(
            (index, certificate.vertex_colors[index])
            for index in configuration.boundary_vertex_indices
        ),
        boundary_edge_colors=tuple(
            (index, certificate.edge_colors[index])
            for index in configuration.boundary_edge_indices
        ),
        extension_vertex_colors=tuple(
            (index, certificate.vertex_colors[index])
            for index in configuration.local_vertex_indices
        ),
        extension_edge_colors=tuple(
            (index, certificate.edge_colors[index])
            for index in configuration.local_edge_indices
        ),
    )


def verify_total_coloring_local_extension(
    graph: SimpleGraph,
    certificate: TotalColoringCertificate,
    obligation: TotalColoringPartialExtensionObligation,
) -> bool:
    """Primary replay by deterministic reconstruction of the exact witness."""

    if (
        type(graph) is not SimpleGraph
        or type(certificate) is not TotalColoringCertificate
        or type(obligation) is not TotalColoringPartialExtensionObligation
        or not verify_total_coloring(graph, certificate)
    ):
        return False
    return _verify_total_coloring_local_extension_primary_bound(
        graph, certificate, obligation
    )


def _verify_total_coloring_local_extension_primary_bound(
    graph: SimpleGraph,
    certificate: TotalColoringCertificate,
    obligation: TotalColoringPartialExtensionObligation,
    *,
    graph_payload_digest: str | None = None,
    certificate_payload_digest: str | None = None,
) -> bool:
    try:
        obligation.__post_init__()
        expected = _derive_total_coloring_local_extension_checked(
            graph,
            certificate,
            center_vertex=obligation.configuration.center_vertex,
            graph_payload_digest=graph_payload_digest,
            certificate_payload_digest=certificate_payload_digest,
        )
    except (TypeError, ValueError):
        return False
    return obligation == expected


def verify_total_coloring_local_extension_independent(
    graph: SimpleGraph,
    certificate: TotalColoringCertificate,
    obligation: TotalColoringPartialExtensionObligation,
) -> bool:
    """Independent replay using adjacency tables and assignment partitions."""

    if (
        type(graph) is not SimpleGraph
        or type(certificate) is not TotalColoringCertificate
        or type(obligation) is not TotalColoringPartialExtensionObligation
        or not verify_total_coloring_independent(graph, certificate)
    ):
        return False
    return _verify_total_coloring_local_extension_independent_bound(
        graph, certificate, obligation
    )


def _verify_total_coloring_local_extension_independent_bound(
    graph: SimpleGraph,
    certificate: TotalColoringCertificate,
    obligation: TotalColoringPartialExtensionObligation,
    *,
    graph_payload_digest: str | None = None,
    certificate_payload_digest: str | None = None,
) -> bool:
    try:
        obligation.__post_init__()
    except (TypeError, ValueError):
        return False
    graph_digest = (
        graph.payload_digest
        if graph_payload_digest is None
        else graph_payload_digest
    )
    certificate_digest = (
        certificate.payload_digest
        if certificate_payload_digest is None
        else certificate_payload_digest
    )
    if (
        obligation.graph_payload_digest != graph_digest
        or obligation.certificate_payload_digest != certificate_digest
    ):
        return False
    center = obligation.configuration.center_vertex
    if center < 0 or center >= graph.vertex_count:
        return False

    incident_by_vertex: list[list[int]] = [
        [] for _vertex in range(graph.vertex_count)
    ]
    other_endpoint: dict[tuple[int, int], int] = {}
    for edge_index, (left, right) in enumerate(graph.edges):
        incident_by_vertex[left].append(edge_index)
        incident_by_vertex[right].append(edge_index)
        other_endpoint[(left, edge_index)] = right
        other_endpoint[(right, edge_index)] = left
    local_edges = tuple(incident_by_vertex[center])
    neighbors = tuple(
        sorted(other_endpoint[(center, edge_index)] for edge_index in local_edges)
    )
    boundary_edge_set: set[int] = set()
    for neighbor in neighbors:
        boundary_edge_set.update(incident_by_vertex[neighbor])
    boundary_edge_set.difference_update(local_edges)
    expected_configuration = TotalColoringLocalConfiguration(
        center_vertex=center,
        local_vertex_indices=(center,),
        local_edge_indices=local_edges,
        boundary_vertex_indices=neighbors,
        boundary_edge_indices=tuple(sorted(boundary_edge_set)),
    )
    if obligation.configuration != expected_configuration:
        return False

    expected_boundary_vertices = tuple(
        (index, certificate.vertex_colors[index]) for index in neighbors
    )
    expected_boundary_edges = tuple(
        (index, certificate.edge_colors[index])
        for index in sorted(boundary_edge_set)
    )
    expected_extension_vertices = ((center, certificate.vertex_colors[center]),)
    expected_extension_edges = tuple(
        (index, certificate.edge_colors[index]) for index in local_edges
    )
    if (
        obligation.boundary_vertex_colors != expected_boundary_vertices
        or obligation.boundary_edge_colors != expected_boundary_edges
        or obligation.extension_vertex_colors != expected_extension_vertices
        or obligation.extension_edge_colors != expected_extension_edges
    ):
        return False

    local_edge_set = set(local_edges)
    independent_projection = TotalColoringPartialColoringProjection(
        graph_payload_digest=graph_digest,
        certificate_payload_digest=certificate_digest,
        uncolored_vertex_indices=(center,),
        uncolored_edge_indices=local_edges,
        colored_vertex_colors=tuple(
            (vertex, certificate.vertex_colors[vertex])
            for vertex in range(graph.vertex_count)
            if vertex != center
        ),
        colored_edge_colors=tuple(
            (edge_index, certificate.edge_colors[edge_index])
            for edge_index in range(len(graph.edges))
            if edge_index not in local_edge_set
        ),
    )
    return (
        obligation.partial_coloring_payload_digest
        == independent_projection.payload_digest
    )


def derive_recoloring_handoff(
    checked: CheckedTotalColoringCandidate,
    graph: SimpleGraph,
    certificate_payload: bytes,
) -> TotalColoringRecoloringHandoff:
    """Consume exact accepted evidence into replayable local extensions."""

    if (
        type(checked) is not CheckedTotalColoringCandidate
        or type(graph) is not SimpleGraph
        or type(certificate_payload) is not bytes
    ):
        raise TotalColoringResearchError("handoff inputs have the wrong type")
    checked.__post_init__()
    certificate = TotalColoringCertificate.from_bytes(certificate_payload)
    if (
        checked.graph_payload_digest != graph.payload_digest
        or checked.certificate_payload_digest != certificate.payload_digest
        or not verify_total_coloring(graph, certificate)
        or not verify_total_coloring_independent(graph, certificate)
    ):
        raise TotalColoringResearchError("handoff differs from the checked candidate")
    graph_digest = graph.payload_digest
    certificate_digest = certificate.payload_digest
    used_rows, missing_rows = _vertex_palette_rows(graph, certificate)
    obligations = tuple(
        _derive_total_coloring_local_extension_checked(
            graph,
            certificate,
            center_vertex=vertex,
            graph_payload_digest=graph_digest,
            certificate_payload_digest=certificate_digest,
        )
        for vertex in range(graph.vertex_count)
    )
    return TotalColoringRecoloringHandoff(
        checked_candidate_digest=checked.check_digest,
        graph_payload_digest=graph_digest,
        certificate_payload_digest=certificate_digest,
        checked_candidate_evidence=checked,
        graph_evidence=graph,
        certificate_evidence=certificate,
        local_extension_obligations=obligations,
        vertex_used_colors=used_rows,
        vertex_missing_colors=missing_rows,
    )


__all__ = [
    "CHECK_PROFILE",
    "HANDOFF_PROFILE",
    "LOCAL_CONFIGURATION_PROFILE",
    "PARTIAL_EXTENSION_PROFILE",
    "TASK_PROFILE",
    "CheckedTotalColoringCandidate",
    "TotalColoringLocalConfiguration",
    "TotalColoringPartialColoringProjection",
    "TotalColoringPartialExtensionObligation",
    "TotalColoringRecoloringHandoff",
    "TotalColoringResearchError",
    "TotalColoringResearchTask",
    "build_total_coloring_task",
    "check_total_coloring_candidate",
    "derive_total_coloring_partial_coloring_projection",
    "derive_total_coloring_local_extension",
    "derive_recoloring_handoff",
    "verify_total_coloring_partial_coloring_projection",
    "verify_total_coloring_partial_coloring_projection_independent",
    "verify_total_coloring_local_extension",
    "verify_total_coloring_local_extension_independent",
]
