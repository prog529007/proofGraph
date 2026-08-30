"""Exact, solver-free Wave A corpus for the Total Coloring campaign.

The theorem-scale plan names twelve local research obligations but deliberately
does not manufacture their external inputs.  This target-owned module closes
that seam with twelve finite, replayable examples.  Each example contains an
exact maximum-degree-six graph, a hard-coded valid total eight-coloring, the
vertex-star configuration at vertex zero, and the partial coloring obtained by
deleting that star.

The configuration-kind labels copied from the plan are research hypotheses for
model exploration.  They are not classifications proved by this finite corpus,
and neither the corpus nor its publication creates mathematical authority or a
universal coverage claim.

CaDiCaL was useful while selecting the hard-coded positive colorings, but the
runtime construction and publication path below invokes no solver.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Any, ClassVar, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.storage import ContentAddressedStore
from proofgraph_graphs.models import SimpleGraph

from .independent import verify_total_coloring_independent
from .models import TotalColoringCertificate
from .predicates import verify_total_coloring
from .research import (
    derive_total_coloring_local_extension,
    derive_total_coloring_partial_coloring_projection,
    verify_total_coloring_local_extension,
    verify_total_coloring_local_extension_independent,
    verify_total_coloring_partial_coloring_projection,
    verify_total_coloring_partial_coloring_projection_independent,
)
from .theorem_scale_plan import (
    CONFIG_MEDIA,
    EXTERNAL_WAVE,
    EXTENSION_MEDIA,
    GRAPH_MEDIA,
    PARTIAL_MEDIA,
    TARGET_MEDIA,
    WAVE_A,
    ArtifactBinding,
    TotalColoringTheoremScalePlan,
    build_total_coloring_theorem_scale_plan,
    resolve_total_coloring_wave,
)


TOTAL_COLORING_THEOREM_SCALE_CORPUS_PROFILE: Final[str] = (
    "proofgraph.targets/TotalColoringTheoremScaleCorpus@1"
)
TOTAL_COLORING_THEOREM_SCALE_CORPUS_ID: Final[str] = (
    "total-coloring-delta6-wave-a-exact-corpus-v1"
)
TOTAL_COLORING_THEOREM_SCALE_TARGET_DIGEST: Final[str] = (
    "sha256:0a88c77b3f703b260967a76c543801becd17020b26cf831647667bbb848bea66"
)
CONFIGURATION_KIND_SEMANTICS: Final[str] = (
    "research-hypothesis-not-asserted-universal-fact"
)
TOTAL_COLORING_CERTIFICATE_MEDIA: Final[str] = (
    "application/vnd.proofgraph.total-coloring-certificate+json"
)

_MAX_CORPUS_BYTES: Final[int] = 2 * 1024 * 1024
_TOKEN = re.compile(r"\A[a-z][a-z0-9_.:/@+-]{0,159}\Z")
_RECORD_FIELDS = frozenset(
    {
        "center_vertex",
        "certificate_media_type",
        "certificate_payload_digest",
        "configuration_kind_hypothesis",
        "degree_sequence",
        "edge_count",
        "finite_shape_id",
        "graph_payload_digest",
        "local_configuration_payload_digest",
        "local_extension_media_type",
        "local_extension_payload_digest",
        "obligation_id",
        "partial_coloring_payload_digest",
        "synthesis_group_id",
        "vertex_count",
    }
)
_BINDING_FIELDS = frozenset(
    {
        "media_type",
        "payload_digest",
        "source_campaign_id",
        "source_role",
        "source_wave_id",
    }
)


class TotalColoringTheoremScaleCorpusError(ValueError):
    """The exact Wave A corpus or one of its retained witnesses changed."""


def _fail(message: str) -> None:
    raise TotalColoringTheoremScaleCorpusError(message)


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise TotalColoringTheoremScaleCorpusError(
            f"{label} is not a canonical SHA-256 digest"
        ) from exc


def _token(value: object, label: str) -> str:
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        _fail(f"{label} is not a canonical token")
    return value


def _exact(value: object, fields: frozenset[str], label: str) -> dict[str, Any]:
    if (
        type(value) is not dict
        or frozenset(value) != fields
        or any(type(key) is not str for key in value)
    ):
        _fail(f"{label} has inexact fields")
    return value


def _no_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _fail("corpus JSON contains a duplicate object key")
        result[key] = value
    return result


def _reject_constant(value: str) -> Any:
    raise ValueError(f"non-finite JSON constant {value}")


def _canonical_object(payload: bytes, label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not payload or len(payload) > _MAX_CORPUS_BYTES:
        _fail(f"{label} is empty or exceeds its byte cap")
    try:
        raw = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_no_duplicate_pairs,
            parse_constant=_reject_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        if isinstance(exc, TotalColoringTheoremScaleCorpusError):
            raise
        raise TotalColoringTheoremScaleCorpusError(
            f"{label} is not strict JSON"
        ) from exc
    if type(raw) is not dict or canonical_json_bytes(raw) != payload:
        _fail(f"{label} is not one canonical JSON object")
    return raw


def _target_plan(
    target_snapshot_payload: bytes,
    plan: TotalColoringTheoremScalePlan | None,
) -> TotalColoringTheoremScalePlan:
    if type(target_snapshot_payload) is not bytes:
        raise TypeError("target_snapshot_payload must be bytes")
    _canonical_object(target_snapshot_payload, "Total Coloring target snapshot")
    target_digest = sha256_digest(target_snapshot_payload)
    if target_digest != TOTAL_COLORING_THEOREM_SCALE_TARGET_DIGEST:
        _fail("target snapshot differs from the frozen theorem-scale target")
    expected = build_total_coloring_theorem_scale_plan(target_snapshot_payload)
    if plan is None:
        return expected
    if type(plan) is not TotalColoringTheoremScalePlan:
        raise TypeError("plan must be a TotalColoringTheoremScalePlan")
    plan.__post_init__()
    if plan.to_bytes() != expected.to_bytes():
        _fail("theorem-scale plan differs from the exact target-owned plan")
    return plan


@dataclass(frozen=True, slots=True)
class TotalColoringTheoremScaleCorpusRecord:
    """Digest index for one finite Wave A campaign fixture."""

    obligation_id: str
    synthesis_group_id: str
    configuration_kind_hypothesis: str
    finite_shape_id: str
    graph_payload_digest: str
    certificate_payload_digest: str
    partial_coloring_payload_digest: str
    local_configuration_payload_digest: str
    local_extension_payload_digest: str
    vertex_count: int
    edge_count: int
    center_vertex: int
    degree_sequence: tuple[int, ...]
    certificate_media_type: str = TOTAL_COLORING_CERTIFICATE_MEDIA
    local_extension_media_type: str = EXTENSION_MEDIA

    def __post_init__(self) -> None:
        _token(self.obligation_id, "corpus obligation ID")
        _token(self.synthesis_group_id, "corpus synthesis group")
        _token(
            self.configuration_kind_hypothesis,
            "corpus configuration-kind hypothesis",
        )
        _token(self.finite_shape_id, "corpus finite shape ID")
        for value, label in (
            (self.graph_payload_digest, "corpus graph"),
            (self.certificate_payload_digest, "corpus certificate"),
            (self.partial_coloring_payload_digest, "corpus partial coloring"),
            (
                self.local_configuration_payload_digest,
                "corpus local configuration",
            ),
            (self.local_extension_payload_digest, "corpus local extension"),
        ):
            _digest(value, label)
        if (
            self.certificate_media_type != TOTAL_COLORING_CERTIFICATE_MEDIA
            or self.local_extension_media_type != EXTENSION_MEDIA
            or type(self.vertex_count) is not int
            or self.vertex_count < 7
            or type(self.edge_count) is not int
            or self.edge_count < 6
            or self.center_vertex != 0
            or type(self.degree_sequence) is not tuple
            or len(self.degree_sequence) != self.vertex_count
            or any(type(value) is not int or not 0 <= value <= 6 for value in self.degree_sequence)
            or self.degree_sequence[self.center_vertex] != 6
            or sum(self.degree_sequence) != 2 * self.edge_count
        ):
            _fail("corpus finite graph summary is invalid")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "center_vertex": self.center_vertex,
            "certificate_media_type": self.certificate_media_type,
            "certificate_payload_digest": self.certificate_payload_digest,
            "configuration_kind_hypothesis": self.configuration_kind_hypothesis,
            "degree_sequence": list(self.degree_sequence),
            "edge_count": self.edge_count,
            "finite_shape_id": self.finite_shape_id,
            "graph_payload_digest": self.graph_payload_digest,
            "local_configuration_payload_digest": (
                self.local_configuration_payload_digest
            ),
            "local_extension_media_type": self.local_extension_media_type,
            "local_extension_payload_digest": self.local_extension_payload_digest,
            "obligation_id": self.obligation_id,
            "partial_coloring_payload_digest": self.partial_coloring_payload_digest,
            "synthesis_group_id": self.synthesis_group_id,
            "vertex_count": self.vertex_count,
        }

    @classmethod
    def from_dict(cls, value: object) -> "TotalColoringTheoremScaleCorpusRecord":
        raw = _exact(value, _RECORD_FIELDS, "theorem-scale corpus record")
        degrees = raw["degree_sequence"]
        if type(degrees) is not list:
            _fail("corpus degree sequence is not an array")
        return cls(
            obligation_id=raw["obligation_id"],  # type: ignore[arg-type]
            synthesis_group_id=raw["synthesis_group_id"],  # type: ignore[arg-type]
            configuration_kind_hypothesis=raw[
                "configuration_kind_hypothesis"
            ],  # type: ignore[arg-type]
            finite_shape_id=raw["finite_shape_id"],  # type: ignore[arg-type]
            graph_payload_digest=raw["graph_payload_digest"],  # type: ignore[arg-type]
            certificate_payload_digest=raw[
                "certificate_payload_digest"
            ],  # type: ignore[arg-type]
            partial_coloring_payload_digest=raw[
                "partial_coloring_payload_digest"
            ],  # type: ignore[arg-type]
            local_configuration_payload_digest=raw[
                "local_configuration_payload_digest"
            ],  # type: ignore[arg-type]
            local_extension_payload_digest=raw[
                "local_extension_payload_digest"
            ],  # type: ignore[arg-type]
            vertex_count=raw["vertex_count"],  # type: ignore[arg-type]
            edge_count=raw["edge_count"],  # type: ignore[arg-type]
            center_vertex=raw["center_vertex"],  # type: ignore[arg-type]
            degree_sequence=tuple(degrees),  # type: ignore[arg-type]
            certificate_media_type=raw["certificate_media_type"],  # type: ignore[arg-type]
            local_extension_media_type=raw[
                "local_extension_media_type"
            ],  # type: ignore[arg-type]
        )


@dataclass(frozen=True, slots=True)
class TotalColoringTheoremScaleCorpusManifest:
    """Canonical index for all exact Wave A artifacts and replay witnesses."""

    theorem_scale_plan_digest: str
    wave_plan_digest: str
    wave_resolution_digest: str
    target_snapshot_digest: str
    records: tuple[TotalColoringTheoremScaleCorpusRecord, ...]
    bindings: tuple[ArtifactBinding, ...]
    profile: str = TOTAL_COLORING_THEOREM_SCALE_CORPUS_PROFILE
    corpus_id: str = TOTAL_COLORING_THEOREM_SCALE_CORPUS_ID
    wave_id: str = WAVE_A
    configuration_kind_semantics: str = CONFIGURATION_KIND_SEMANTICS
    finite_examples_only: bool = True
    schema_version: int = 1
    authority_effect: str = "none"
    mathematical_authority: bool = False
    closure_created: bool = False
    universal_coverage_claimed: bool = False

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authority_effect",
            "bindings",
            "closure_created",
            "configuration_kind_semantics",
            "corpus_id",
            "finite_examples_only",
            "mathematical_authority",
            "profile",
            "records",
            "schema_version",
            "target_snapshot_digest",
            "theorem_scale_plan_digest",
            "universal_coverage_claimed",
            "wave_id",
            "wave_plan_digest",
            "wave_resolution_digest",
        }
    )

    def __post_init__(self) -> None:
        if (
            self.profile != TOTAL_COLORING_THEOREM_SCALE_CORPUS_PROFILE
            or self.corpus_id != TOTAL_COLORING_THEOREM_SCALE_CORPUS_ID
            or self.wave_id != WAVE_A
            or self.configuration_kind_semantics != CONFIGURATION_KIND_SEMANTICS
            or self.finite_examples_only is not True
            or self.schema_version != 1
            or self.authority_effect != "none"
            or self.mathematical_authority is not False
            or self.closure_created is not False
            or self.universal_coverage_claimed is not False
        ):
            _fail("theorem-scale corpus authority/profile constants changed")
        for value, label in (
            (self.theorem_scale_plan_digest, "corpus theorem-scale plan"),
            (self.wave_plan_digest, "corpus Wave A plan"),
            (self.wave_resolution_digest, "corpus Wave A resolution"),
            (self.target_snapshot_digest, "corpus target snapshot"),
        ):
            _digest(value, label)
        if self.target_snapshot_digest != TOTAL_COLORING_THEOREM_SCALE_TARGET_DIGEST:
            _fail("corpus target differs from the frozen theorem-scale target")
        if type(self.records) is not tuple or len(self.records) != 12:
            _fail("theorem-scale corpus does not contain twelve exact records")
        for record in self.records:
            if type(record) is not TotalColoringTheoremScaleCorpusRecord:
                _fail("theorem-scale corpus record has another type")
            record.__post_init__()
        obligation_ids = tuple(record.obligation_id for record in self.records)
        expected_ids = tuple(row[0] for row in _fixture_rows())
        if obligation_ids != expected_ids or obligation_ids != tuple(
            sorted(set(obligation_ids))
        ):
            _fail("theorem-scale corpus obligation inventory changed")
        if len({record.graph_payload_digest for record in self.records}) != 12:
            _fail("theorem-scale corpus finite graph inventory is not diverse")
        if type(self.bindings) is not tuple or len(self.bindings) != 48:
            _fail("theorem-scale corpus does not contain 48 planner bindings")
        expected_bindings: list[ArtifactBinding] = []
        role_media = {
            "distinguished-configuration": CONFIG_MEDIA,
            "graph": GRAPH_MEDIA,
            "partial-total-coloring": PARTIAL_MEDIA,
            "target-snapshot": TARGET_MEDIA,
        }
        for record in self.records:
            role_digest = {
                "distinguished-configuration": (
                    record.local_configuration_payload_digest
                ),
                "graph": record.graph_payload_digest,
                "partial-total-coloring": record.partial_coloring_payload_digest,
                "target-snapshot": self.target_snapshot_digest,
            }
            expected_bindings.extend(
                (
                    EXTERNAL_WAVE,
                    record.obligation_id,
                    role,
                    media,
                    role_digest[role],
                )
                for role, media in role_media.items()
            )
        expected = tuple(sorted(expected_bindings, key=lambda item: item[:3]))
        if self.bindings != expected:
            _fail("theorem-scale corpus bindings differ from its record index")
        keys: list[tuple[str, str, str]] = []
        for binding in self.bindings:
            if type(binding) is not tuple or len(binding) != 5:
                _fail("theorem-scale corpus binding is malformed")
            wave, campaign, role, media, digest = binding
            _token(wave, "corpus binding wave")
            _token(campaign, "corpus binding campaign")
            _token(role, "corpus binding role")
            if type(media) is not str or not media:
                _fail("corpus binding media type is empty")
            _digest(digest, "corpus binding payload")
            keys.append((wave, campaign, role))
        if tuple(keys) != tuple(sorted(set(keys))):
            _fail("theorem-scale corpus bindings are not sorted and unique")

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "authority_effect": self.authority_effect,
            "bindings": [
                {
                    "media_type": media,
                    "payload_digest": digest,
                    "source_campaign_id": campaign,
                    "source_role": role,
                    "source_wave_id": wave,
                }
                for wave, campaign, role, media, digest in self.bindings
            ],
            "closure_created": self.closure_created,
            "configuration_kind_semantics": self.configuration_kind_semantics,
            "corpus_id": self.corpus_id,
            "finite_examples_only": self.finite_examples_only,
            "mathematical_authority": self.mathematical_authority,
            "profile": self.profile,
            "records": [record.to_dict() for record in self.records],
            "schema_version": self.schema_version,
            "target_snapshot_digest": self.target_snapshot_digest,
            "theorem_scale_plan_digest": self.theorem_scale_plan_digest,
            "universal_coverage_claimed": self.universal_coverage_claimed,
            "wave_id": self.wave_id,
            "wave_plan_digest": self.wave_plan_digest,
            "wave_resolution_digest": self.wave_resolution_digest,
        }

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > _MAX_CORPUS_BYTES:
            _fail("theorem-scale corpus manifest exceeds its byte cap")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(
        cls,
        payload: bytes,
        target_snapshot_payload: bytes,
        *,
        plan: TotalColoringTheoremScalePlan | None = None,
    ) -> "TotalColoringTheoremScaleCorpusManifest":
        raw = _exact(
            _canonical_object(payload, "theorem-scale corpus manifest"),
            cls._FIELDS,
            "theorem-scale corpus manifest",
        )
        rows = raw["records"]
        binding_rows = raw["bindings"]
        if type(rows) is not list or type(binding_rows) is not list:
            _fail("theorem-scale corpus records or bindings are not arrays")
        records = tuple(
            TotalColoringTheoremScaleCorpusRecord.from_dict(row) for row in rows
        )
        bindings: list[ArtifactBinding] = []
        for row in binding_rows:
            item = _exact(row, _BINDING_FIELDS, "theorem-scale corpus binding")
            bindings.append(
                (
                    item["source_wave_id"],
                    item["source_campaign_id"],
                    item["source_role"],
                    item["media_type"],
                    item["payload_digest"],
                )  # type: ignore[arg-type]
            )
        parsed = cls(
            theorem_scale_plan_digest=raw[
                "theorem_scale_plan_digest"
            ],  # type: ignore[arg-type]
            wave_plan_digest=raw["wave_plan_digest"],  # type: ignore[arg-type]
            wave_resolution_digest=raw[
                "wave_resolution_digest"
            ],  # type: ignore[arg-type]
            target_snapshot_digest=raw[
                "target_snapshot_digest"
            ],  # type: ignore[arg-type]
            records=records,
            bindings=tuple(bindings),
            profile=raw["profile"],  # type: ignore[arg-type]
            corpus_id=raw["corpus_id"],  # type: ignore[arg-type]
            wave_id=raw["wave_id"],  # type: ignore[arg-type]
            configuration_kind_semantics=raw[
                "configuration_kind_semantics"
            ],  # type: ignore[arg-type]
            finite_examples_only=raw["finite_examples_only"],  # type: ignore[arg-type]
            schema_version=raw["schema_version"],  # type: ignore[arg-type]
            authority_effect=raw["authority_effect"],  # type: ignore[arg-type]
            mathematical_authority=raw[
                "mathematical_authority"
            ],  # type: ignore[arg-type]
            closure_created=raw["closure_created"],  # type: ignore[arg-type]
            universal_coverage_claimed=raw[
                "universal_coverage_claimed"
            ],  # type: ignore[arg-type]
        )
        expected = build_total_coloring_theorem_scale_corpus(
            target_snapshot_payload,
            plan=plan,
        )
        if payload != expected.to_bytes() or parsed != expected:
            _fail("theorem-scale corpus differs from the exact target-owned corpus")
        return expected


@dataclass(frozen=True, slots=True)
class _MaterializedCorpus:
    manifest: TotalColoringTheoremScaleCorpusManifest
    payloads: tuple[tuple[str, bytes], ...]


def _degrees(graph: SimpleGraph) -> tuple[int, ...]:
    values = [0] * graph.vertex_count
    for left, right in graph.edges:
        values[left] += 1
        values[right] += 1
    return tuple(values)


def _center_graph(extra_edges: tuple[tuple[int, int], ...]) -> SimpleGraph:
    star = tuple((0, vertex) for vertex in range(1, 7))
    return SimpleGraph(7, tuple(sorted(set(star + extra_edges))))


def _fixture_rows() -> tuple[
    tuple[str, str, SimpleGraph, tuple[int, ...], tuple[int, ...]], ...
]:
    """Return the frozen finite graphs and hard-coded positive colorings."""

    star = tuple((0, vertex) for vertex in range(1, 7))
    return (
        (
            "a-alt-fan-endpoint-kempe",
            "center-plus-neighbor-path",
            _center_graph(((1, 2), (2, 3), (3, 4), (4, 5), (5, 6))),
            (0, 1, 2, 1, 2, 1, 2),
            (2, 1, 3, 4, 5, 6, 0, 4, 0, 3, 0),
        ),
        (
            "a-alt-fan-overlap-pressure",
            "center-plus-chorded-neighbor-cycle",
            _center_graph(
                (
                    (1, 2),
                    (1, 4),
                    (1, 6),
                    (2, 3),
                    (2, 5),
                    (3, 4),
                    (3, 6),
                    (4, 5),
                    (5, 6),
                )
            ),
            (0, 1, 2, 1, 2, 1, 2),
            (2, 1, 3, 4, 5, 6, 0, 3, 4, 4, 3, 0, 5, 6, 0),
        ),
        (
            "a-alt-fan-single-rotation",
            "center-plus-neighbor-matching",
            _center_graph(((1, 2), (3, 4), (5, 6))),
            (0, 1, 2, 1, 2, 1, 2),
            (2, 1, 3, 4, 5, 6, 0, 0, 0),
        ),
        (
            "a-alt-fan-two-edge-chain",
            "center-plus-short-neighbor-chain",
            _center_graph(((1, 2), (2, 3), (4, 5))),
            (0, 1, 2, 1, 1, 2, 1),
            (2, 1, 3, 4, 5, 6, 0, 4, 0),
        ),
        (
            "a-direct-bipartite-neighborhood",
            "center-plus-k3-3-neighborhood",
            _center_graph(
                tuple((left, right) for left in (1, 2, 3) for right in (4, 5, 6))
            ),
            (0, 1, 1, 1, 2, 2, 2),
            (2, 3, 4, 1, 5, 6, 0, 3, 4, 4, 0, 5, 3, 6, 0),
        ),
        (
            "a-direct-clique-neighborhood",
            "complete-k7",
            _center_graph(
                tuple(
                    (left, right)
                    for left in range(1, 7)
                    for right in range(left + 1, 7)
                )
            ),
            (0, 1, 2, 3, 4, 5, 6),
            (
                2,
                1,
                4,
                3,
                6,
                5,
                0,
                5,
                6,
                3,
                4,
                6,
                5,
                4,
                3,
                0,
                1,
                2,
                2,
                1,
                0,
            ),
        ),
        (
            "a-direct-sparse-neighborhood",
            "subdivided-leaf-star-boundary",
            SimpleGraph(
                13,
                tuple(sorted(star + tuple((vertex, vertex + 6) for vertex in range(1, 7)))),
            ),
            (0, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0),
            (2, 3, 4, 5, 6, 7, 3, 2, 2, 2, 2, 2),
        ),
        (
            "a-direct-star-center",
            "degree-six-star",
            _center_graph(()),
            (0, 1, 1, 1, 1, 1, 1),
            (2, 3, 4, 5, 6, 7),
        ),
        (
            "a-tight-edge-palette",
            "neighbor-cycle-with-two-overlap-vertices",
            SimpleGraph(
                9,
                tuple(
                    sorted(
                        star
                        + (
                            (1, 2),
                            (1, 6),
                            (1, 7),
                            (2, 3),
                            (2, 7),
                            (3, 4),
                            (4, 5),
                            (4, 8),
                            (5, 6),
                            (5, 8),
                        )
                    )
                ),
            ),
            (0, 1, 2, 1, 2, 1, 2, 0, 0),
            (2, 1, 3, 4, 5, 6, 0, 3, 4, 4, 3, 0, 3, 1, 0, 2),
        ),
        (
            "a-tight-six-neighbor-pressure",
            "complete-bipartite-k6-6",
            SimpleGraph(
                12,
                tuple(
                    (left, right)
                    for left in range(6)
                    for right in range(6, 12)
                ),
            ),
            (3, 3, 5, 5, 7, 7, 2, 2, 4, 4, 6, 6),
            (
                0,
                1,
                6,
                7,
                4,
                5,
                1,
                0,
                7,
                6,
                5,
                4,
                6,
                7,
                0,
                1,
                2,
                3,
                7,
                6,
                1,
                0,
                3,
                2,
                4,
                5,
                2,
                3,
                0,
                1,
                5,
                4,
                3,
                2,
                1,
                0,
            ),
        ),
        (
            "a-tight-two-component-collision",
            "center-plus-two-neighbor-triangles",
            _center_graph(
                ((1, 2), (1, 3), (2, 3), (4, 5), (4, 6), (5, 6))
            ),
            (0, 1, 2, 3, 1, 2, 3),
            (2, 1, 4, 3, 5, 6, 0, 5, 6, 0, 2, 1),
        ),
        (
            "a-tight-vertex-palette",
            "center-plus-k5-and-pendant-neighbor",
            _center_graph(
                tuple(
                    (left, right)
                    for left in range(1, 6)
                    for right in range(left + 1, 6)
                )
            ),
            (0, 1, 2, 3, 4, 5, 1),
            (2, 1, 4, 3, 6, 5, 0, 5, 6, 3, 6, 5, 4, 0, 1, 2),
        ),
    )


def _add_payload(
    payloads: dict[str, bytes], payload: bytes, expected_digest: str
) -> None:
    actual = sha256_digest(payload)
    if actual != expected_digest:
        _fail("materialized corpus payload differs from its expected digest")
    prior = payloads.get(actual)
    if prior is not None and prior != payload:
        _fail("materialized corpus payload digest collision detected")
    payloads[actual] = payload


def _materialize(
    target_snapshot_payload: bytes,
    plan: TotalColoringTheoremScalePlan | None,
) -> _MaterializedCorpus:
    exact_plan = _target_plan(target_snapshot_payload, plan)
    obligation_by_id = {
        obligation.obligation_id: obligation for obligation in exact_plan.obligations
    }
    payloads: dict[str, bytes] = {}
    _add_payload(
        payloads,
        target_snapshot_payload,
        exact_plan.target_snapshot_digest,
    )
    records: list[TotalColoringTheoremScaleCorpusRecord] = []
    bindings: list[ArtifactBinding] = []
    for obligation_id, shape_id, graph, vertex_colors, edge_colors in _fixture_rows():
        obligation = obligation_by_id.get(obligation_id)
        if obligation is None:
            _fail("finite corpus obligation is absent from the exact plan")
        certificate = TotalColoringCertificate(
            graph_payload_digest=graph.payload_digest,
            vertex_colors=vertex_colors,
            edge_colors=edge_colors,
        )
        if not (
            verify_total_coloring(graph, certificate)
            and verify_total_coloring_independent(graph, certificate)
        ):
            _fail("hard-coded corpus certificate failed dual semantic replay")
        extension = derive_total_coloring_local_extension(
            graph,
            certificate,
            center_vertex=0,
        )
        configuration = extension.configuration
        projection = derive_total_coloring_partial_coloring_projection(
            graph,
            certificate,
            configuration,
        )
        if projection.payload_digest != extension.partial_coloring_payload_digest:
            _fail("corpus projection and extension are not digest-bound")
        if not (
            verify_total_coloring_partial_coloring_projection(
                graph, certificate, configuration, projection
            )
            and verify_total_coloring_partial_coloring_projection_independent(
                graph, certificate, configuration, projection
            )
            and verify_total_coloring_local_extension(graph, certificate, extension)
            and verify_total_coloring_local_extension_independent(
                graph, certificate, extension
            )
        ):
            _fail("corpus projection or local extension failed dual replay")

        graph_payload = graph.to_bytes()
        certificate_payload = certificate.to_bytes()
        configuration_payload = configuration.to_bytes()
        projection_payload = projection.to_bytes()
        extension_payload = extension.to_bytes()
        for payload, digest in (
            (graph_payload, graph.payload_digest),
            (certificate_payload, certificate.payload_digest),
            (configuration_payload, configuration.payload_digest),
            (projection_payload, projection.payload_digest),
            (extension_payload, extension.payload_digest),
        ):
            _add_payload(payloads, payload, digest)
        record = TotalColoringTheoremScaleCorpusRecord(
            obligation_id=obligation_id,
            synthesis_group_id=obligation.synthesis_group_id,
            configuration_kind_hypothesis=obligation.configuration_kind,
            finite_shape_id=shape_id,
            graph_payload_digest=graph.payload_digest,
            certificate_payload_digest=certificate.payload_digest,
            partial_coloring_payload_digest=projection.payload_digest,
            local_configuration_payload_digest=configuration.payload_digest,
            local_extension_payload_digest=extension.payload_digest,
            vertex_count=graph.vertex_count,
            edge_count=len(graph.edges),
            center_vertex=configuration.center_vertex,
            degree_sequence=_degrees(graph),
        )
        records.append(record)
        digest_by_role = {
            "distinguished-configuration": configuration.payload_digest,
            "graph": graph.payload_digest,
            "partial-total-coloring": projection.payload_digest,
            "target-snapshot": exact_plan.target_snapshot_digest,
        }
        media_by_role = dict(obligation.required_inputs)
        if media_by_role != {
            "distinguished-configuration": CONFIG_MEDIA,
            "graph": GRAPH_MEDIA,
            "partial-total-coloring": PARTIAL_MEDIA,
            "target-snapshot": TARGET_MEDIA,
        }:
            _fail("Wave A obligation input roles/media types changed")
        bindings.extend(
            (
                EXTERNAL_WAVE,
                obligation_id,
                role,
                media,
                digest_by_role[role],
            )
            for role, media in obligation.required_inputs
        )

    ordered_records = tuple(sorted(records, key=lambda item: item.obligation_id))
    ordered_bindings = tuple(sorted(bindings, key=lambda item: item[:3]))
    resolution = resolve_total_coloring_wave(exact_plan, WAVE_A, ordered_bindings)
    wave = exact_plan.wave(WAVE_A)
    manifest = TotalColoringTheoremScaleCorpusManifest(
        theorem_scale_plan_digest=exact_plan.payload_digest,
        wave_plan_digest=sha256_digest(wave.to_bytes()),
        wave_resolution_digest=resolution.payload_digest,
        target_snapshot_digest=exact_plan.target_snapshot_digest,
        records=ordered_records,
        bindings=ordered_bindings,
    )
    for payload, digest in (
        (exact_plan.to_bytes(), exact_plan.payload_digest),
        (wave.to_bytes(), sha256_digest(wave.to_bytes())),
        (resolution.to_bytes(), resolution.payload_digest),
        (manifest.to_bytes(), manifest.payload_digest),
    ):
        _add_payload(payloads, payload, digest)
    return _MaterializedCorpus(
        manifest=manifest,
        payloads=tuple(sorted(payloads.items())),
    )


def build_total_coloring_theorem_scale_corpus(
    target_snapshot_payload: bytes,
    *,
    plan: TotalColoringTheoremScalePlan | None = None,
) -> TotalColoringTheoremScaleCorpusManifest:
    """Construct and fully replay the exact twelve-record finite corpus."""

    return _materialize(target_snapshot_payload, plan).manifest


def publish_total_coloring_theorem_scale_corpus(
    store: ContentAddressedStore,
    target_snapshot_payload: bytes,
    *,
    plan: TotalColoringTheoremScalePlan | None = None,
) -> tuple[ArtifactBinding, ...]:
    """Replay then publish the exact corpus, returning its 48 planner bindings.

    Certificates and local-extension witnesses are retained as supporting CAS
    evidence but deliberately do not become extra Wave A planner inputs.
    """

    if not isinstance(store, ContentAddressedStore):
        raise TypeError("store must implement ContentAddressedStore")
    materialized = _materialize(target_snapshot_payload, plan)
    for digest, payload in materialized.payloads:
        observed = store.put(payload, expected_id=digest)
        if observed != digest:
            _fail("content store returned another corpus payload identity")
    return materialized.manifest.bindings


__all__ = [
    "CONFIGURATION_KIND_SEMANTICS",
    "TOTAL_COLORING_CERTIFICATE_MEDIA",
    "TOTAL_COLORING_THEOREM_SCALE_CORPUS_ID",
    "TOTAL_COLORING_THEOREM_SCALE_CORPUS_PROFILE",
    "TOTAL_COLORING_THEOREM_SCALE_TARGET_DIGEST",
    "TotalColoringTheoremScaleCorpusError",
    "TotalColoringTheoremScaleCorpusManifest",
    "TotalColoringTheoremScaleCorpusRecord",
    "build_total_coloring_theorem_scale_corpus",
    "publish_total_coloring_theorem_scale_corpus",
]
