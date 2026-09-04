"""Exact Total Coloring SAT encoding and authority-inert producer boundary."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import subprocess
import tempfile
import time

from proofgraph_sat.cadical import (
    OUTCOME_FOUND_ASSIGNMENT,
    CadicalResultFacts,
    parse_cadical_result,
)
from proofgraph_sat.dimacs import CanonicalDimacsCNF
from proofgraph_sat.models import SATModelCertificate
from proofgraph_graphs.models import SimpleGraph

from .independent import verify_total_coloring_independent
from .models import TOTAL_COLOR_COUNT, TotalColoringCertificate
from .predicates import verify_total_coloring


MAX_PILOT_COLOR_COUNT = TOTAL_COLOR_COUNT
PILOT_SOLVER_AUTHORITY = "untrusted-candidate-producer"
_PATH_TYPE = type(Path())


class TotalColoringPilotError(ValueError):
    """The bounded target-pilot operation is malformed or inconsistent."""


@dataclass(frozen=True, slots=True)
class TotalColoringEncoding:
    """Deterministic object-color CNF for one exact graph and palette."""

    graph_payload_digest: str
    color_count: int
    object_count: int
    conflict_pairs: tuple[tuple[int, int], ...]
    formula: CanonicalDimacsCNF

    def variable_for(self, object_index: int, color: int) -> int:
        if (
            type(object_index) is not int
            or object_index < 0
            or object_index >= self.object_count
            or type(color) is not int
            or color < 0
            or color >= self.color_count
        ):
            raise TotalColoringPilotError("object/color index is outside the encoding")
        return object_index * self.color_count + color + 1


@dataclass(frozen=True, slots=True)
class TotalColoringSolverRun:
    """Exact local producer facts; no UNSAT authority is implied."""

    result: CadicalResultFacts
    solver_path: str
    solver_version: str
    solver_binary_digest: str
    wall_time_ms: int
    stdout_digest: str
    stderr_digest: str
    producer_authority: str = PILOT_SOLVER_AUTHORITY


def _require_graph(graph: object) -> SimpleGraph:
    if type(graph) is not SimpleGraph:
        raise TotalColoringPilotError("total-color encoding requires an exact SimpleGraph")
    return graph


def _conflict_pairs(graph: SimpleGraph) -> tuple[tuple[int, int], ...]:
    vertex_count = graph.vertex_count
    incident_edges: list[list[int]] = [[] for _ in range(vertex_count)]
    pairs: set[tuple[int, int]] = set()
    for edge_index, (left, right) in enumerate(graph.edges):
        edge_object = vertex_count + edge_index
        pairs.add((left, right))
        pairs.add((left, edge_object))
        pairs.add((right, edge_object))
        incident_edges[left].append(edge_object)
        incident_edges[right].append(edge_object)
    for objects in incident_edges:
        for left_index in range(len(objects)):
            for right_index in range(left_index + 1, len(objects)):
                pairs.add((objects[left_index], objects[right_index]))
    return tuple(sorted(pairs))


def encode_total_coloring_cnf(
    graph: SimpleGraph, *, color_count: int = TOTAL_COLOR_COUNT
) -> TotalColoringEncoding:
    """Encode exact-one colors and every total-graph conflict in fixed order."""

    selected = _require_graph(graph)
    if (
        type(color_count) is not int
        or color_count < 1
        or color_count > MAX_PILOT_COLOR_COUNT
    ):
        raise TotalColoringPilotError(
            f"pilot color_count must be in 1..{MAX_PILOT_COLOR_COUNT}"
        )
    object_count = selected.vertex_count + len(selected.edges)

    def variable(object_index: int, color: int) -> int:
        return object_index * color_count + color + 1

    clauses: list[tuple[int, ...]] = []
    for object_index in range(object_count):
        clauses.append(
            tuple(variable(object_index, color) for color in range(color_count))
        )
        for left_color in range(color_count):
            for right_color in range(left_color + 1, color_count):
                clauses.append(
                    (
                        -variable(object_index, left_color),
                        -variable(object_index, right_color),
                    )
                )
    conflicts = _conflict_pairs(selected)
    for left_object, right_object in conflicts:
        for color in range(color_count):
            clauses.append(
                (-variable(left_object, color), -variable(right_object, color))
            )
    formula = CanonicalDimacsCNF.from_clauses(
        variable_count=object_count * color_count,
        clauses=tuple(clauses),
    )
    return TotalColoringEncoding(
        graph_payload_digest=selected.payload_digest,
        color_count=color_count,
        object_count=object_count,
        conflict_pairs=conflicts,
        formula=formula,
    )


def decode_target_model(
    graph: SimpleGraph,
    encoding: TotalColoringEncoding,
    model: SATModelCertificate,
) -> TotalColoringCertificate:
    """Decode a checked SAT model into the direct target certificate."""

    selected = _require_graph(graph)
    if (
        type(encoding) is not TotalColoringEncoding
        or type(model) is not SATModelCertificate
        or encoding.graph_payload_digest != selected.payload_digest
        or encoding.color_count != TOTAL_COLOR_COUNT
        or model.formula_payload_digest != encoding.formula.payload_digest
        or model.variable_count != encoding.formula.variable_count
    ):
        raise TotalColoringPilotError("SAT model is not bound to the target encoding")
    colors: list[int] = []
    for object_index in range(encoding.object_count):
        selected_colors = tuple(
            color
            for color in range(encoding.color_count)
            if model.values[encoding.variable_for(object_index, color) - 1] == "1"
        )
        if len(selected_colors) != 1:
            raise TotalColoringPilotError("SAT model does not select exactly one color")
        colors.append(selected_colors[0])
    certificate = TotalColoringCertificate(
        graph_payload_digest=selected.payload_digest,
        vertex_colors=tuple(colors[: selected.vertex_count]),
        edge_colors=tuple(colors[selected.vertex_count :]),
    )
    if not verify_total_coloring(
        selected, certificate
    ) or not verify_total_coloring_independent(selected, certificate):
        raise TotalColoringPilotError("decoded target certificate failed replay")
    return certificate


def _file_digest(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as source:
        while chunk := source.read(1024 * 1024):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def run_cadical_candidate_producer(
    encoding: TotalColoringEncoding,
    *,
    executable: Path,
    timeout_seconds: int,
) -> TotalColoringSolverRun:
    """Run one exact local CaDiCaL path and strictly parse its result file.

    This is intentionally useful for SAT candidates only.  An UNSAT marker is
    returned as ``refuted_candidate`` but has no mathematical force because
    this pilot does not request or replay LRAT.
    """

    if type(encoding) is not TotalColoringEncoding:
        raise TotalColoringPilotError("solver requires a total-color encoding")
    if type(executable) is not _PATH_TYPE or not executable.is_absolute():
        raise TotalColoringPilotError("solver executable must be an absolute Path")
    try:
        resolved = executable.resolve(strict=True)
    except OSError as exc:
        raise TotalColoringPilotError("solver executable is absent") from exc
    if resolved != executable or not executable.is_file():
        raise TotalColoringPilotError("solver executable must be a direct regular file")
    if type(timeout_seconds) is not int or timeout_seconds < 1 or timeout_seconds > 60:
        raise TotalColoringPilotError("solver timeout must be in 1..60 seconds")
    version_run = subprocess.run(
        [str(executable), "--version"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=5,
    )
    if version_run.returncode != 0:
        raise TotalColoringPilotError("solver version probe failed")
    try:
        version = version_run.stdout.decode("ascii", errors="strict").strip()
    except UnicodeDecodeError as exc:
        raise TotalColoringPilotError("solver version is not ASCII") from exc
    if not version:
        raise TotalColoringPilotError("solver version is empty")

    with tempfile.TemporaryDirectory(prefix="proofgraph-total-pilot-") as scratch:
        scratch_path = Path(scratch)
        formula_path = scratch_path / "formula.cnf"
        result_path = scratch_path / "result.txt"
        formula_path.write_bytes(encoding.formula.payload)
        started = time.monotonic_ns()
        try:
            process = subprocess.run(
                [
                    str(executable),
                    "--strict",
                    "--seed=0",
                    "--no-colors",
                    "-q",
                    "-t",
                    str(timeout_seconds),
                    "-w",
                    str(result_path),
                    str(formula_path),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
                timeout=timeout_seconds + 2,
            )
        except subprocess.TimeoutExpired as exc:
            raise TotalColoringPilotError("solver exceeded the bounded timeout") from exc
        wall_time_ms = (time.monotonic_ns() - started + 999_999) // 1_000_000
        if process.returncode not in (0, 10, 20) or not result_path.is_file():
            raise TotalColoringPilotError(
                f"solver failed without a semantic result (exit {process.returncode})"
            )
        result_payload = result_path.read_bytes()
        result = parse_cadical_result(
            encoding.formula.payload,
            result_payload,
            exit_code=process.returncode,
        )
    return TotalColoringSolverRun(
        result=result,
        solver_path=str(executable),
        solver_version=version,
        solver_binary_digest=_file_digest(executable),
        wall_time_ms=wall_time_ms,
        stdout_digest="sha256:" + sha256(process.stdout).hexdigest(),
        stderr_digest="sha256:" + sha256(process.stderr).hexdigest(),
    )


def require_found_assignment(run: TotalColoringSolverRun) -> SATModelCertificate:
    if type(run) is not TotalColoringSolverRun:
        raise TotalColoringPilotError("producer run has the wrong type")
    if run.result.outcome != OUTCOME_FOUND_ASSIGNMENT or run.result.model_certificate is None:
        raise TotalColoringPilotError("producer did not return a checked assignment")
    return run.result.model_certificate


__all__ = [
    "MAX_PILOT_COLOR_COUNT",
    "PILOT_SOLVER_AUTHORITY",
    "TotalColoringEncoding",
    "TotalColoringPilotError",
    "TotalColoringSolverRun",
    "decode_target_model",
    "encode_total_coloring_cnf",
    "require_found_assignment",
    "run_cadical_candidate_producer",
]
