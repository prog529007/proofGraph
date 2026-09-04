"""Deterministic Lean bridge for direct positive total-coloring certificates.

The bridge has no negative-result surface.  A probe may be rendered for any
structurally bound certificate so Lean can evaluate it, while a positive
source is produced only after both Python replay implementations accept the
same exact graph and certificate.  Lean then evaluates its own checker and
derives the mathematical predicate through ``checkTotalColoring_sound``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from proofgraph.canonical import sha256_digest
from proofgraph_graphs.models import SimpleGraph

from .independent import verify_total_coloring_independent
from .models import TOTAL_COLOR_COUNT, TotalColoringCertificate
from .predicates import verify_total_coloring


TOTAL_COLORING_LEAN_MODULE: Final[str] = (
    "ProofGraphTotalColoring.GeneratedPositive"
)
TOTAL_COLORING_LEAN_PACKAGE: Final[str] = "total_coloring_lean_pack"
TOTAL_COLORING_LEAN_TOOLCHAIN: Final[str] = "leanprover/lean4:v4.32.2"


class TotalColoringLeanError(ValueError):
    """A direct certificate cannot be bound to the positive Lean surface."""


@dataclass(frozen=True, slots=True)
class TotalColoringPositiveLeanSource:
    """Exact generated positive source and its two input identities."""

    graph_payload_digest: str
    certificate_payload_digest: str
    source: bytes
    module_name: str = TOTAL_COLORING_LEAN_MODULE

    @property
    def source_payload_digest(self) -> str:
        return sha256_digest(self.source)


def _require_bound_inputs(
    graph: SimpleGraph, certificate: TotalColoringCertificate
) -> tuple[SimpleGraph, TotalColoringCertificate]:
    if type(graph) is not SimpleGraph:
        raise TotalColoringLeanError("Lean bridge requires an exact SimpleGraph")
    if type(certificate) is not TotalColoringCertificate:
        raise TotalColoringLeanError(
            "Lean bridge requires an exact TotalColoringCertificate"
        )
    if certificate.graph_payload_digest != graph.payload_digest:
        raise TotalColoringLeanError("certificate is bound to a different graph")
    if certificate.color_count != TOTAL_COLOR_COUNT:
        raise TotalColoringLeanError("certificate palette differs from the Lean gate")
    if len(certificate.vertex_colors) != graph.vertex_count:
        raise TotalColoringLeanError("vertex-color vector has the wrong length")
    if len(certificate.edge_colors) != len(graph.edges):
        raise TotalColoringLeanError("edge-color vector has the wrong length")
    return graph, certificate


def _fin(value: int) -> str:
    return f"⟨{value}, by decide⟩"


def _render_cases(cases: tuple[tuple[int, int, str], ...], default: str) -> str:
    lines = [f"  | {left}, {right} => {result}" for left, right, result in cases]
    lines.append(f"  | _, _ => {default}")
    return "\n".join(lines)


def _render_source(
    graph: SimpleGraph,
    certificate: TotalColoringCertificate,
    *,
    prove_positive: bool,
) -> bytes:
    adjacency_cases = tuple(
        entry
        for left, right in graph.edges
        for entry in ((left, right, "true"), (right, left, "true"))
    )
    edge_color_cases = tuple(
        entry
        for (left, right), color in zip(
            graph.edges, certificate.edge_colors, strict=True
        )
        for entry in (
            (left, right, _fin(color)),
            (right, left, _fin(color)),
        )
    )
    vertex_cases = "\n".join(
        f"  | {vertex} => {_fin(color)}"
        for vertex, color in enumerate(certificate.vertex_colors)
    )
    if vertex_cases:
        vertex_cases += "\n"
    theorem_surface = ""
    if prove_positive:
        theorem_surface = (
            "\n"
            "/-- Kernel evaluation of the exact generated certificate. -/\n"
            "theorem generatedCertificateChecked :\n"
            "    checkTotalColoring generatedGraph generatedCertificate = true := by\n"
            "  decide\n\n"
            "/-- Sound mathematical semantics for the exact generated certificate. -/\n"
            "theorem generatedCertificateValid :\n"
            "    IsTotalColoring generatedGraph generatedCertificate :=\n"
            "  checkTotalColoring_sound generatedGraph generatedCertificate\n"
            "    generatedCertificateChecked\n\n"
            "#print axioms generatedCertificateChecked\n"
            "#print axioms generatedCertificateValid\n"
        )
    source = (
        "import ProofGraphTotalColoring.Soundness\n\n"
        f"namespace {TOTAL_COLORING_LEAN_MODULE}\n\n"
        "open ProofGraphGraphs\n"
        "open ProofGraphTotalColoring\n\n"
        f"-- graph payload: {graph.payload_digest}\n"
        f"-- certificate payload: {certificate.payload_digest}\n"
        f"def generatedAdjacent (u v : Fin {graph.vertex_count}) : Bool :=\n"
        "  match u.val, v.val with\n"
        f"{_render_cases(adjacency_cases, 'false')}\n\n"
        "def generatedGraph : FiniteSimpleGraph where\n"
        f"  vertexCount := {graph.vertex_count}\n"
        "  adjacent := generatedAdjacent\n"
        "  symmetric := by decide\n"
        "  loopless := by decide\n\n"
        f"def generatedVertexColor (vertex : Fin {graph.vertex_count}) : "
        f"Fin {TOTAL_COLOR_COUNT} :=\n"
        "  match vertex.val with\n"
        f"{vertex_cases}  | _ => {_fin(0)}\n\n"
        f"def generatedEdgeColor (u v : Fin {graph.vertex_count}) : "
        f"Fin {TOTAL_COLOR_COUNT} :=\n"
        "  match u.val, v.val with\n"
        f"{_render_cases(edge_color_cases, _fin(0))}\n\n"
        "def generatedCertificate :\n"
        f"    TotalColoringCertificate generatedGraph {TOTAL_COLOR_COUNT} where\n"
        "  vertexColor := generatedVertexColor\n"
        "  edgeColor := generatedEdgeColor\n\n"
        "#eval checkTotalColoring generatedGraph generatedCertificate\n"
        f"{theorem_surface}\n"
        f"end {TOTAL_COLORING_LEAN_MODULE}\n"
    )
    return source.encode("utf-8")


def render_total_coloring_lean_probe(
    graph: SimpleGraph, certificate: TotalColoringCertificate
) -> bytes:
    """Render an evaluator-only source; acceptance is not assumed or asserted."""

    selected_graph, selected_certificate = _require_bound_inputs(graph, certificate)
    return _render_source(
        selected_graph, selected_certificate, prove_positive=False
    )


def build_total_coloring_positive_lean_source(
    graph: SimpleGraph, certificate: TotalColoringCertificate
) -> TotalColoringPositiveLeanSource:
    """Build a theorem-bearing source for one twice-replayed positive witness."""

    selected_graph, selected_certificate = _require_bound_inputs(graph, certificate)
    if not verify_total_coloring(
        selected_graph, selected_certificate
    ) or not verify_total_coloring_independent(
        selected_graph, selected_certificate
    ):
        raise TotalColoringLeanError(
            "positive Lean source requires both semantic replays to accept"
        )
    return TotalColoringPositiveLeanSource(
        graph_payload_digest=selected_graph.payload_digest,
        certificate_payload_digest=selected_certificate.payload_digest,
        source=_render_source(
            selected_graph, selected_certificate, prove_positive=True
        ),
    )


__all__ = [
    "TOTAL_COLORING_LEAN_MODULE",
    "TOTAL_COLORING_LEAN_PACKAGE",
    "TOTAL_COLORING_LEAN_TOOLCHAIN",
    "TotalColoringLeanError",
    "TotalColoringPositiveLeanSource",
    "build_total_coloring_positive_lean_source",
    "render_total_coloring_lean_probe",
]
