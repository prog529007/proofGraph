"""Narrow Lean proof boundary for an ordered three-instance cubic 3DC package.

The public defaults preserve the frozen batch-2 surface, while every execution
is bound to an explicit package and generated directly from its canonical graph
bytes.
It turns an already doubly checked edge-colour certificate into a deterministic
Lean module, executes that module in the existing sealed Lean sandbox, and
chains the three checked leaf receipts into one aggregate assembly build.

This is experiment code, not a general Lean project service.  In particular,
the accepted module names, paths, command, toolchain, theorem statements, and
support order are constants rather than extension points.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
import math
from pathlib import Path
import tempfile
from typing import Any, ClassVar, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.interfaces import ExecutionRequest
from proofgraph.storage import ContentAddressedStore
from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_graphs.models import SimpleGraph
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys

from proofgraph_cubic3dc.independent import (
    verify_three_decomposition_independent,
)
from proofgraph_cubic3dc.models import ThreeDecompositionCertificate
from proofgraph_cubic3dc.predicates import verify_three_decomposition
from proofgraph_spider_research import end_to_end_lean as _sealed
from proofgraph_spider_research.end_to_end_wire import (
    LeanCheckObservation,
    LeanGoal,
    lean_command_digest,
)
from .problem import (
    Cubic3DCProblemPackage,
    default_cubic3dc_problem_package,
)


class Cubic3DCLeanBoundaryError(ValueError):
    """An exact cubic 3DC Lean source, goal, receipt, or replay is invalid."""


_DEFAULT_PROBLEM_PACKAGE: Final[Cubic3DCProblemPackage] = (
    default_cubic3dc_problem_package()
)


CUBIC3DC_LEAN_PROFILE: Final[str] = (
    "proofgraph.cubic3dc.research/exact-hog-44-batch2-lean-poc@2"
)
CUBIC3DC_LEAN_GOAL_TYPE: Final[str] = (
    "proofgraph.cubic3dc.research/Cubic3DCLeanGoal@1"
)
CUBIC3DC_LEAN_OBSERVATION_TYPE: Final[str] = (
    "proofgraph.cubic3dc.research/Cubic3DCLeanObservation@1"
)
CUBIC3DC_CHECKED_LEAF_RECEIPT_TYPE: Final[str] = (
    "proofgraph.cubic3dc.research/CheckedLeafReceipt@1"
)

CUBIC3DC_LEAF_GOAL_KIND: Final[str] = "leaf"
CUBIC3DC_ASSEMBLY_GOAL_KIND: Final[str] = "assembly"
CUBIC3DC_LEAN_GOAL_KINDS: Final[frozenset[str]] = frozenset(
    {CUBIC3DC_LEAF_GOAL_KIND, CUBIC3DC_ASSEMBLY_GOAL_KIND}
)

CUBIC3DC_LEAN_ROOT_MODULE: Final[str] = "ProofGraphSpiderUniversal"
CUBIC3DC_LEAN_ROOT_PATH: Final[str] = "ProofGraphSpiderUniversal.lean"
CUBIC3DC_LEAN_COMMAND: Final[tuple[str, ...]] = (
    _sealed.PINNED_LEAN_PRODUCTION_COMMAND
)
CUBIC3DC_LEAN_COMMAND_DIGEST: Final[str] = lean_command_digest(
    CUBIC3DC_LEAN_COMMAND
)
CUBIC3DC_ALLOWED_AXIOMS: Final[tuple[str, ...]] = ("propext",)
CUBIC3DC_DEFAULT_TIMEOUT_SECONDS: Final[int] = 120
CUBIC3DC_DEFAULT_MEMORY_BYTES: Final[int] = 12 * 1024 * 1024 * 1024
# The exact order-44 leaves need more than Lean's default recursion-depth
# allowance while reducing the finite `decide` proof.  Keep the relaxation
# theorem-local and finite: 10,000 is sufficient for every frozen leaf while
# leaving a clear failure bound for unexpectedly larger generated terms.
CUBIC3DC_CERTIFICATE_MAX_REC_DEPTH: Final[int] = 10_000

CUBIC3DC_LEAF_MODULES: Final[tuple[str, ...]] = tuple(
    f"ProofGraphSpiderUniversal.Hog{house_of_graphs_id}"
    for house_of_graphs_id in _DEFAULT_PROBLEM_PACKAGE.house_of_graphs_ids
)
CUBIC3DC_LEAF_PATHS: Final[tuple[str, ...]] = tuple(
    module.replace(".", "/") + ".lean" for module in CUBIC3DC_LEAF_MODULES
)
CUBIC3DC_LEAF_THEOREMS: Final[tuple[str, ...]] = tuple(
    f"ProofGraphCubic3DC.Experiment.hog{house_of_graphs_id}_hasThreeDecomposition"
    for house_of_graphs_id in _DEFAULT_PROBLEM_PACKAGE.house_of_graphs_ids
)
CUBIC3DC_ASSEMBLY_MODULE: Final[str] = (
    "ProofGraphSpiderUniversal.ExactHog44Batch2Assembly"
)
CUBIC3DC_ASSEMBLY_PATH: Final[str] = (
    CUBIC3DC_ASSEMBLY_MODULE.replace(".", "/") + ".lean"
)
CUBIC3DC_ASSEMBLY_THEOREM: Final[str] = (
    "ProofGraphCubic3DC.Experiment.exactHog44Batch2_hasThreeDecompositions"
)

_MAX_WIRE_BYTES: Final[int] = 512 * 1024
_FORBIDDEN_TOKENS: Final[tuple[str, ...]] = tuple(
    sorted(("admit", "axiom", "native_decide", "sorry", "unsafe"))
)
_BASE_LAKEFILE: Final[bytes] = b"""name = "ProofGraphSpiderUniversal"
version = "0.1.0"
defaultTargets = ["ProofGraphSpiderUniversal"]

[[lean_lib]]
name = "ProofGraphCubic3DC"
srcDir = "lean"

[[lean_lib]]
name = "ProofGraphSpiderUniversal"
srcDir = "lean"
needs = ["ProofGraphCubic3DC"]
"""
_BASE_MANIFEST: Final[bytes] = canonical_json_bytes(
    {
        "fixedToolchain": False,
        "lakeDir": ".lake",
        "name": "ProofGraphSpiderUniversal",
        "packages": [],
        "packagesDir": ".lake/packages",
        "version": "1.2.0",
    }
)
_BASE_ROOT: Final[bytes] = b"import ProofGraphCubic3DC.Checker\n"


def _fail(message: str) -> None:
    raise Cubic3DCLeanBoundaryError(message)


def _digest(value: object, *, label: str) -> str:
    if type(value) is not str:
        _fail(f"{label} must be a canonical digest")
    try:
        return validate_digest(value)
    except (TypeError, ValueError) as exc:
        raise Cubic3DCLeanBoundaryError(
            f"{label} must be a canonical digest"
        ) from exc


def _optional_digest(value: object, *, label: str) -> str | None:
    if value is None:
        return None
    return _digest(value, label=label)


def _problem_package(
    value: Cubic3DCProblemPackage | None = None,
) -> Cubic3DCProblemPackage:
    selected = _DEFAULT_PROBLEM_PACKAGE if value is None else value
    if type(selected) is not Cubic3DCProblemPackage:
        _fail("cubic Lean boundary requires an exact problem package")
    selected.__post_init__()
    return selected


def _digest_tuple(
    value: object, *, label: str, expected_count: int
) -> tuple[str, ...]:
    if type(value) is not tuple or len(value) != expected_count:
        _fail(f"{label} must contain exactly {expected_count} digests")
    result = tuple(
        _digest(item, label=f"{label}[{index}]")
        for index, item in enumerate(value)
    )
    if len(result) != len(set(result)):
        _fail(f"{label} must be duplicate-free")
    return result


def _wire_tuple(value: object, *, label: str) -> tuple[object, ...]:
    if type(value) is not list:
        _fail(f"{label} must be an array")
    return tuple(value)


def _decode(payload: bytes, *, fields: frozenset[str], label: str) -> dict[str, Any]:
    if type(payload) is not bytes or not 0 < len(payload) <= _MAX_WIRE_BYTES:
        _fail(f"{label} bytes are outside their bound")
    try:
        value = decode_canonical_object(payload, label=label)
        require_exact_keys(value, fields, label=label)
    except (GraphSchemaError, TypeError, ValueError) as exc:
        raise Cubic3DCLeanBoundaryError(str(exc)) from exc
    return value


def _require_constants(value: Mapping[str, Any], *, record_type: str) -> None:
    expected = {
        "authoritative_status_created": False,
        "authority_effect": "none",
        "closure_created": False,
        "profile": CUBIC3DC_LEAN_PROFILE,
        "schema_version": 1,
        "type": record_type,
        "universal_claim_created": False,
    }
    if any(
        type(value[name]) is not type(expected_value)
        or value[name] != expected_value
        for name, expected_value in expected.items()
    ):
        _fail("cubic 3DC Lean wire constants changed")


def _wire_constants(record_type: str) -> dict[str, object]:
    return {
        "authoritative_status_created": False,
        "authority_effect": "none",
        "closure_created": False,
        "profile": CUBIC3DC_LEAN_PROFILE,
        "schema_version": 1,
        "type": record_type,
        "universal_claim_created": False,
    }


def _leaf_index(
    house_of_graphs_id: int,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> int:
    if type(house_of_graphs_id) is not int:
        _fail("House of Graphs id must be an exact integer")
    try:
        return _problem_package(problem_package).house_of_graphs_ids.index(
            house_of_graphs_id
        )
    except ValueError as exc:
        raise Cubic3DCLeanBoundaryError(
            "House of Graphs id is outside the exact Lean campaign"
        ) from exc


def _package_token(problem_package: Cubic3DCProblemPackage) -> str:
    return problem_package.manifest_payload_digest.removeprefix("sha256:")[:16]


def _is_default_package(problem_package: Cubic3DCProblemPackage) -> bool:
    return (
        problem_package.package_identity_digest
        == _DEFAULT_PROBLEM_PACKAGE.package_identity_digest
    )


def _graph_definition_name(
    house_of_graphs_id: int,
    problem_package: Cubic3DCProblemPackage,
) -> str:
    _leaf_index(house_of_graphs_id, problem_package)
    if _is_default_package(problem_package):
        return f"hog{house_of_graphs_id}"
    return f"package{_package_token(problem_package)}Hog{house_of_graphs_id}"


def leaf_module_name(
    house_of_graphs_id: int,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> str:
    package = _problem_package(problem_package)
    _leaf_index(house_of_graphs_id, package)
    if _is_default_package(package):
        return f"ProofGraphSpiderUniversal.Hog{house_of_graphs_id}"
    return (
        "ProofGraphSpiderUniversal.Package"
        f"{_package_token(package)}.Hog{house_of_graphs_id}"
    )


def leaf_source_path(
    house_of_graphs_id: int,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> str:
    return leaf_module_name(house_of_graphs_id, problem_package).replace(
        ".", "/"
    ) + ".lean"


def leaf_theorem_name(
    house_of_graphs_id: int,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> str:
    package = _problem_package(problem_package)
    short = _graph_definition_name(house_of_graphs_id, package)
    return f"ProofGraphCubic3DC.Experiment.{short}_hasThreeDecomposition"


def _leaf_expected_type(
    house_of_graphs_id: int,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> str:
    package = _problem_package(problem_package)
    short = _graph_definition_name(house_of_graphs_id, package)
    return (
        "ProofGraphCubic3DC.HasThreeDecomposition "
        f"ProofGraphCubic3DC.Experiment.{short}"
    )


CUBIC3DC_ASSEMBLY_EXPECTED_TYPE: Final[str] = " ∧ ".join(
    _leaf_expected_type(house_of_graphs_id)
    for house_of_graphs_id in _DEFAULT_PROBLEM_PACKAGE.house_of_graphs_ids
)


def _assembly_module_name(problem_package: Cubic3DCProblemPackage) -> str:
    if _is_default_package(problem_package):
        return CUBIC3DC_ASSEMBLY_MODULE
    return (
        "ProofGraphSpiderUniversal.Package"
        f"{_package_token(problem_package)}.Assembly"
    )


def _assembly_theorem_name(problem_package: Cubic3DCProblemPackage) -> str:
    if _is_default_package(problem_package):
        return CUBIC3DC_ASSEMBLY_THEOREM
    return (
        "ProofGraphCubic3DC.Experiment.package"
        f"{_package_token(problem_package)}_hasThreeDecompositions"
    )


def _assembly_expected_type(problem_package: Cubic3DCProblemPackage) -> str:
    return " ∧ ".join(
        _leaf_expected_type(item, problem_package)
        for item in problem_package.house_of_graphs_ids
    )


@dataclass(frozen=True, slots=True)
class RankedGreenWitness:
    """Deterministic root-zero BFS witness consumed by the Lean checker."""

    parents: tuple[int, ...]
    ranks: tuple[int, ...]


def derive_ranked_green_witness(
    graph: SimpleGraph,
    certificate: ThreeDecompositionCertificate,
) -> RankedGreenWitness:
    """Derive parent/rank lists by sorted BFS over the accepted green tree."""

    if type(graph) is not SimpleGraph or type(
        certificate
    ) is not ThreeDecompositionCertificate:
        _fail("ranked witness requires exact graph and certificate models")
    if not verify_three_decomposition(
        graph, certificate
    ) or not verify_three_decomposition_independent(graph, certificate):
        _fail("ranked witness requires a certificate accepted by both checkers")

    green_neighbors: list[list[int]] = [
        [] for _ in range(graph.vertex_count)
    ]
    for (left, right), color in zip(
        graph.edges, certificate.edge_colors, strict=True
    ):
        if color == "G":
            green_neighbors[left].append(right)
            green_neighbors[right].append(left)
    for row in green_neighbors:
        row.sort()

    parents = [-1] * graph.vertex_count
    ranks = [-1] * graph.vertex_count
    parents[0] = 0
    ranks[0] = 0
    frontier = deque([0])
    while frontier:
        vertex = frontier.popleft()
        for adjacent in green_neighbors[vertex]:
            if ranks[adjacent] >= 0:
                continue
            parents[adjacent] = vertex
            ranks[adjacent] = ranks[vertex] + 1
            frontier.append(adjacent)
    if any(value < 0 for value in parents) or any(value < 0 for value in ranks):
        _fail("accepted green tree was not reached by deterministic BFS")
    return RankedGreenWitness(tuple(parents), tuple(ranks))


def _lean_list(items: tuple[str, ...], *, per_line: int = 6) -> str:
    rows = [
        ", ".join(items[offset : offset + per_line])
        for offset in range(0, len(items), per_line)
    ]
    return "[\n    " + ",\n    ".join(rows) + "\n  ]"


def render_leaf_source(
    house_of_graphs_id: int,
    certificate: ThreeDecompositionCertificate,
    *,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> bytes:
    """Render one exact Lean leaf from package-owned canonical graph bytes."""

    package = _problem_package(problem_package)
    _leaf_index(house_of_graphs_id, package)
    if type(certificate) is not ThreeDecompositionCertificate:
        _fail("leaf rendering requires an exact certificate")
    graph = package.graph_for_house_of_graphs_id(house_of_graphs_id)
    witness = derive_ranked_green_witness(graph, certificate)
    colors = {
        "G": "EdgeColor.green",
        "R": "EdgeColor.red",
        "B": "EdgeColor.blue",
    }
    rendered_colors = _lean_list(
        tuple(colors[color] for color in certificate.edge_colors), per_line=4
    )
    rendered_parents = _lean_list(
        tuple(str(value) for value in witness.parents), per_line=10
    )
    rendered_ranks = _lean_list(
        tuple(str(value) for value in witness.ranks), per_line=10
    )
    rendered_edges = _lean_list(
        tuple(f"⟨{left}, {right}⟩" for left, right in graph.edges),
        per_line=5,
    )
    short = _graph_definition_name(house_of_graphs_id, package)
    return f"""import ProofGraphCubic3DC.Checker

namespace ProofGraphCubic3DC.Experiment

def {short} : ExactGraph where
  vertexCount := {graph.vertex_count}
  edges := {rendered_edges}

def {short}Certificate : ThreeDecompositionCertificate where
  colors := {rendered_colors}
  parents := {rendered_parents}
  ranks := {rendered_ranks}

theorem {short}_certificateAccepted :
    checkThreeDecomposition {short} {short}Certificate = true := by
  set_option maxRecDepth {CUBIC3DC_CERTIFICATE_MAX_REC_DEPTH} in
    decide

theorem {short}_hasThreeDecomposition : HasThreeDecomposition {short} :=
  checked_hasThreeDecomposition
    {short} {short}Certificate {short}_certificateAccepted

end ProofGraphCubic3DC.Experiment
""".encode("utf-8")


def render_assembly_source(
    *, problem_package: Cubic3DCProblemPackage | None = None
) -> bytes:
    """Render the aggregate theorem importing exactly the three leaf modules."""

    package = _problem_package(problem_package)
    if len(package.house_of_graphs_ids) != 3:
        _fail("assembly rendering requires the exact three-leaf campaign")
    imports = "\n".join(
        f"import {leaf_module_name(item, package)}"
        for item in package.house_of_graphs_ids
    )
    claims = " ∧\n    ".join(
        "HasThreeDecomposition "
        f"{_graph_definition_name(house_of_graphs_id, package)}"
        for house_of_graphs_id in package.house_of_graphs_ids
    )
    theorem_refs = ",\n    ".join(
        _graph_definition_name(house_of_graphs_id, package)
        + "_hasThreeDecomposition"
        for house_of_graphs_id in package.house_of_graphs_ids
    )
    theorem_name = _assembly_theorem_name(package).rsplit(".", maxsplit=1)[1]
    return f"""{imports}

namespace ProofGraphCubic3DC.Experiment

theorem {theorem_name} :
    {claims} :=
    ⟨{theorem_refs}⟩

end ProofGraphCubic3DC.Experiment
""".encode("utf-8")


def _audit_module(module_name: str) -> str:
    return module_name + "Audit"


def _audit_path(module_name: str) -> str:
    return _audit_module(module_name).replace(".", "/") + ".lean"


def _root_source(audit_module_name: str) -> bytes:
    return f"import {audit_module_name}\n".encode("utf-8")


def build_cubic3dc_lean_base_archive(pack_root: Path) -> bytes:
    """Capture the checked cubic semantics under the sealed executor target."""

    if type(pack_root) is not type(Path()):
        _fail("cubic Lean pack root must be an exact Path")
    try:
        root = pack_root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise Cubic3DCLeanBoundaryError("cubic Lean pack does not resolve") from exc
    source_root = root / "lean"
    if not source_root.is_dir() or source_root.is_symlink():
        _fail("cubic Lean pack lacks a safe source directory")
    sources: dict[str, bytes] = {
        "lake-manifest.json": _BASE_MANIFEST,
        "lakefile.toml": _BASE_LAKEFILE,
        "lean-toolchain": _sealed.PINNED_LEAN_TOOLCHAIN_FILE_BYTES,
        f"lean/{CUBIC3DC_LEAN_ROOT_PATH}": _BASE_ROOT,
    }
    paths = tuple(sorted(source_root.rglob("*.lean")))
    if not paths:
        _fail("cubic Lean pack contains no Lean sources")
    for path in paths:
        if path.is_symlink() or not path.is_file():
            _fail("cubic Lean pack contains an unsafe Lean source")
        relative = path.relative_to(root).as_posix()
        if relative in sources:
            _fail("cubic Lean base path collision")
        sources[relative] = path.read_bytes()
    return _sealed.build_lean_source_archive(sources)


@dataclass(frozen=True, slots=True, kw_only=True)
class Cubic3DCLeanGoal:
    """Exact CAS contract for one leaf build or the three-leaf assembly."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authoritative_status_created",
            "authority_effect",
            "base_project_payload_digest",
            "candidate_source_payload_digest",
            "certificate_payload_digest",
            "closure_created",
            "expected_rendered_type",
            "goal_kind",
            "house_of_graphs_id",
            "module_name",
            "profile",
            "problem_package_identity_digest",
            "schema_version",
            "source_archive_payload_digest",
            "source_path",
            "support_goal_payload_digests",
            "support_observation_payload_digests",
            "support_receipt_payload_digests",
            "support_source_paths",
            "support_source_payload_digests",
            "task_claim_digest",
            "theorem_name",
            "toolchain_digest",
            "type",
            "universal_claim_created",
        }
    )

    goal_kind: str
    house_of_graphs_id: int | None
    task_claim_digest: str
    module_name: str
    theorem_name: str
    expected_rendered_type: str
    source_path: str
    candidate_source_payload_digest: str
    certificate_payload_digest: str | None
    source_archive_payload_digest: str
    base_project_payload_digest: str
    toolchain_digest: str
    problem_package_identity_digest: str = (
        _DEFAULT_PROBLEM_PACKAGE.package_identity_digest
    )
    support_source_paths: tuple[str, ...] = ()
    support_source_payload_digests: tuple[str, ...] = ()
    support_goal_payload_digests: tuple[str, ...] = ()
    support_observation_payload_digests: tuple[str, ...] = ()
    support_receipt_payload_digests: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.goal_kind not in CUBIC3DC_LEAN_GOAL_KINDS:
            _fail("cubic Lean goal kind is unsupported")
        for field_name in (
            "task_claim_digest",
            "candidate_source_payload_digest",
            "source_archive_payload_digest",
            "base_project_payload_digest",
            "toolchain_digest",
            "problem_package_identity_digest",
        ):
            _digest(getattr(self, field_name), label=f"Cubic3DCLeanGoal.{field_name}")
        _optional_digest(
            self.certificate_payload_digest,
            label="Cubic3DCLeanGoal.certificate_payload_digest",
        )
        if self.toolchain_digest != _sealed.resolved_lean_toolchain_digest(
            CUBIC3DC_LEAN_COMMAND
        ):
            _fail("cubic Lean goal names another installed toolchain")
        if any(
            type(item) is not str or not item
            for item in (
                self.module_name,
                self.theorem_name,
                self.expected_rendered_type,
                self.source_path,
            )
        ):
            _fail("cubic Lean goal surface must be nonempty text")
        if self.source_path != self.module_name.replace(".", "/") + ".lean":
            _fail("cubic Lean goal source path differs from its module")

        if self.goal_kind == CUBIC3DC_LEAF_GOAL_KIND:
            if self.house_of_graphs_id is None:
                _fail("leaf Lean goal requires a House of Graphs id")
            house_of_graphs_id = self.house_of_graphs_id
            if type(house_of_graphs_id) is not int or house_of_graphs_id <= 0:
                _fail("leaf Lean goal House of Graphs id is invalid")
            if self.certificate_payload_digest is None:
                _fail("leaf Lean goal requires its certificate digest")
            if any(
                (
                    self.support_source_paths,
                    self.support_source_payload_digests,
                    self.support_goal_payload_digests,
                    self.support_observation_payload_digests,
                    self.support_receipt_payload_digests,
                )
            ):
                _fail("leaf Lean goal accepts no prior support modules")
        else:
            if self.house_of_graphs_id is not None:
                _fail("assembly Lean goal has no single graph id")
            if self.certificate_payload_digest is not None:
                _fail("assembly Lean goal has no certificate payload")
            if (
                type(self.support_source_paths) is not tuple
                or len(self.support_source_paths) != 3
                or any(type(item) is not str or not item for item in self.support_source_paths)
            ):
                _fail("assembly Lean supports must be three source paths")
            for field_name in (
                "support_source_payload_digests",
                "support_goal_payload_digests",
                "support_observation_payload_digests",
                "support_receipt_payload_digests",
            ):
                _digest_tuple(
                    getattr(self, field_name),
                    label=f"Cubic3DCLeanGoal.{field_name}",
                    expected_count=3,
                )

    @property
    def audit_module_name(self) -> str:
        return _audit_module(self.module_name)

    @property
    def audit_path(self) -> str:
        return _audit_path(self.module_name)

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            **_wire_constants(CUBIC3DC_LEAN_GOAL_TYPE),
            "base_project_payload_digest": self.base_project_payload_digest,
            "candidate_source_payload_digest": self.candidate_source_payload_digest,
            "certificate_payload_digest": self.certificate_payload_digest,
            "expected_rendered_type": self.expected_rendered_type,
            "goal_kind": self.goal_kind,
            "house_of_graphs_id": self.house_of_graphs_id,
            "module_name": self.module_name,
            "problem_package_identity_digest": (
                self.problem_package_identity_digest
            ),
            "source_archive_payload_digest": self.source_archive_payload_digest,
            "source_path": self.source_path,
            "support_goal_payload_digests": list(self.support_goal_payload_digests),
            "support_observation_payload_digests": list(
                self.support_observation_payload_digests
            ),
            "support_receipt_payload_digests": list(
                self.support_receipt_payload_digests
            ),
            "support_source_paths": list(self.support_source_paths),
            "support_source_payload_digests": list(
                self.support_source_payload_digests
            ),
            "task_claim_digest": self.task_claim_digest,
            "theorem_name": self.theorem_name,
            "toolchain_digest": self.toolchain_digest,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "Cubic3DCLeanGoal":
        value = _decode(payload, fields=cls._FIELDS, label="cubic 3DC Lean goal")
        _require_constants(value, record_type=CUBIC3DC_LEAN_GOAL_TYPE)
        for field_name in (
            "support_goal_payload_digests",
            "support_observation_payload_digests",
            "support_receipt_payload_digests",
            "support_source_paths",
            "support_source_payload_digests",
        ):
            if type(value[field_name]) is not list:
                _fail(f"Cubic3DCLeanGoal.{field_name} must be an array")
        result = cls(
            goal_kind=value["goal_kind"],
            house_of_graphs_id=value["house_of_graphs_id"],
            task_claim_digest=value["task_claim_digest"],
            module_name=value["module_name"],
            problem_package_identity_digest=value[
                "problem_package_identity_digest"
            ],
            theorem_name=value["theorem_name"],
            expected_rendered_type=value["expected_rendered_type"],
            source_path=value["source_path"],
            candidate_source_payload_digest=value[
                "candidate_source_payload_digest"
            ],
            certificate_payload_digest=value["certificate_payload_digest"],
            source_archive_payload_digest=value[
                "source_archive_payload_digest"
            ],
            base_project_payload_digest=value["base_project_payload_digest"],
            toolchain_digest=value["toolchain_digest"],
            support_source_paths=tuple(value["support_source_paths"]),
            support_source_payload_digests=tuple(
                value["support_source_payload_digests"]
            ),
            support_goal_payload_digests=tuple(
                value["support_goal_payload_digests"]
            ),
            support_observation_payload_digests=tuple(
                value["support_observation_payload_digests"]
            ),
            support_receipt_payload_digests=tuple(
                value["support_receipt_payload_digests"]
            ),
        )
        if result.to_bytes() != payload:
            _fail("cubic 3DC Lean goal bytes are not canonical")
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class Cubic3DCLeanObservation:
    """Digest-bound process and exact-theorem audit result for one goal."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authoritative_status_created",
            "authority_effect",
            "candidate_source_payload_digest",
            "closure_created",
            "escape_hatch_tokens",
            "goal_payload_digest",
            "profile",
            "raw_exit_code",
            "raw_exit_status",
            "reported_axiom_surface",
            "result",
            "schema_version",
            "source_archive_payload_digest",
            "stderr_payload_digest",
            "stderr_size_bytes",
            "stdout_payload_digest",
            "stdout_size_bytes",
            "support_observation_payload_digests",
            "support_receipt_payload_digests",
            "support_source_payload_digests",
            "theorem_name",
            "type",
            "universal_claim_created",
            "wall_time_ms",
        }
    )

    goal_payload_digest: str
    theorem_name: str
    candidate_source_payload_digest: str
    source_archive_payload_digest: str
    support_source_payload_digests: tuple[str, ...]
    support_observation_payload_digests: tuple[str, ...]
    support_receipt_payload_digests: tuple[str, ...]
    result: str
    raw_exit_status: str
    raw_exit_code: int | None
    wall_time_ms: int
    stdout_payload_digest: str
    stdout_size_bytes: int
    stderr_payload_digest: str
    stderr_size_bytes: int
    reported_axiom_surface: tuple[str, ...]
    escape_hatch_tokens: tuple[str, ...]

    def __post_init__(self) -> None:
        for field_name in (
            "goal_payload_digest",
            "candidate_source_payload_digest",
            "source_archive_payload_digest",
            "stdout_payload_digest",
            "stderr_payload_digest",
        ):
            _digest(
                getattr(self, field_name),
                label=f"Cubic3DCLeanObservation.{field_name}",
            )
        support_count = len(self.support_source_payload_digests)
        if support_count not in {0, 3}:
            _fail("cubic Lean observation support count is unsupported")
        for field_name in (
            "support_source_payload_digests",
            "support_observation_payload_digests",
            "support_receipt_payload_digests",
        ):
            _digest_tuple(
                getattr(self, field_name),
                label=f"Cubic3DCLeanObservation.{field_name}",
                expected_count=support_count,
            )
        if self.result not in {"compile_error", "partial", "pass", "timeout"}:
            _fail("cubic Lean observation result is unsupported")
        if self.raw_exit_status not in {"failed", "succeeded", "timed_out"}:
            _fail("cubic Lean observation exit status is unsupported")
        if self.raw_exit_code is not None and (
            type(self.raw_exit_code) is not int
            or not -255 <= self.raw_exit_code <= 255
        ):
            _fail("cubic Lean observation exit code is invalid")
        if type(self.wall_time_ms) is not int or not 0 <= self.wall_time_ms <= 600_000:
            _fail("cubic Lean observation wall time is invalid")
        for field_name in ("stdout_size_bytes", "stderr_size_bytes"):
            value = getattr(self, field_name)
            if type(value) is not int or not 0 <= value <= _sealed.LEAN_TOOL_MAX_STREAM_BYTES:
                _fail(f"Cubic3DCLeanObservation.{field_name} is invalid")
        if type(self.theorem_name) is not str or not self.theorem_name:
            _fail("cubic Lean observation theorem name is invalid")
        if type(self.reported_axiom_surface) is not tuple or any(
            type(item) is not str for item in self.reported_axiom_surface
        ):
            _fail("cubic Lean observation axiom surface is invalid")
        if self.reported_axiom_surface != tuple(
            sorted(set(self.reported_axiom_surface))
        ):
            _fail("cubic Lean observation axiom surface is not canonical")
        if type(self.escape_hatch_tokens) is not tuple or any(
            type(item) is not str for item in self.escape_hatch_tokens
        ):
            _fail("cubic Lean observation escape tokens are invalid")

    def require_for(self, goal: Cubic3DCLeanGoal) -> None:
        if type(goal) is not Cubic3DCLeanGoal:
            _fail("cubic Lean observation requires an exact goal")
        goal.__post_init__()
        self.__post_init__()
        if (
            self.goal_payload_digest != goal.payload_digest
            or self.theorem_name != goal.theorem_name
            or self.candidate_source_payload_digest
            != goal.candidate_source_payload_digest
            or self.source_archive_payload_digest
            != goal.source_archive_payload_digest
            or self.support_source_payload_digests
            != goal.support_source_payload_digests
            or self.support_observation_payload_digests
            != goal.support_observation_payload_digests
            or self.support_receipt_payload_digests
            != goal.support_receipt_payload_digests
        ):
            _fail("cubic Lean observation differs from its exact goal")

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            **_wire_constants(CUBIC3DC_LEAN_OBSERVATION_TYPE),
            "candidate_source_payload_digest": self.candidate_source_payload_digest,
            "escape_hatch_tokens": list(self.escape_hatch_tokens),
            "goal_payload_digest": self.goal_payload_digest,
            "raw_exit_code": self.raw_exit_code,
            "raw_exit_status": self.raw_exit_status,
            "reported_axiom_surface": list(self.reported_axiom_surface),
            "result": self.result,
            "source_archive_payload_digest": self.source_archive_payload_digest,
            "stderr_payload_digest": self.stderr_payload_digest,
            "stderr_size_bytes": self.stderr_size_bytes,
            "stdout_payload_digest": self.stdout_payload_digest,
            "stdout_size_bytes": self.stdout_size_bytes,
            "support_observation_payload_digests": list(
                self.support_observation_payload_digests
            ),
            "support_receipt_payload_digests": list(
                self.support_receipt_payload_digests
            ),
            "support_source_payload_digests": list(
                self.support_source_payload_digests
            ),
            "theorem_name": self.theorem_name,
            "wall_time_ms": self.wall_time_ms,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "Cubic3DCLeanObservation":
        value = _decode(
            payload,
            fields=cls._FIELDS,
            label="cubic 3DC Lean observation",
        )
        _require_constants(value, record_type=CUBIC3DC_LEAN_OBSERVATION_TYPE)
        tuple_fields = (
            "escape_hatch_tokens",
            "reported_axiom_surface",
            "support_observation_payload_digests",
            "support_receipt_payload_digests",
            "support_source_payload_digests",
        )
        for field_name in tuple_fields:
            if type(value[field_name]) is not list:
                _fail(f"Cubic3DCLeanObservation.{field_name} must be an array")
        result = cls(
            goal_payload_digest=value["goal_payload_digest"],
            theorem_name=value["theorem_name"],
            candidate_source_payload_digest=value[
                "candidate_source_payload_digest"
            ],
            source_archive_payload_digest=value[
                "source_archive_payload_digest"
            ],
            support_source_payload_digests=tuple(
                value["support_source_payload_digests"]
            ),
            support_observation_payload_digests=tuple(
                value["support_observation_payload_digests"]
            ),
            support_receipt_payload_digests=tuple(
                value["support_receipt_payload_digests"]
            ),
            result=value["result"],
            raw_exit_status=value["raw_exit_status"],
            raw_exit_code=value["raw_exit_code"],
            wall_time_ms=value["wall_time_ms"],
            stdout_payload_digest=value["stdout_payload_digest"],
            stdout_size_bytes=value["stdout_size_bytes"],
            stderr_payload_digest=value["stderr_payload_digest"],
            stderr_size_bytes=value["stderr_size_bytes"],
            reported_axiom_surface=tuple(value["reported_axiom_surface"]),
            escape_hatch_tokens=tuple(value["escape_hatch_tokens"]),
        )
        if result.to_bytes() != payload:
            _fail("cubic 3DC Lean observation bytes are not canonical")
        return result


@dataclass(frozen=True, slots=True, kw_only=True)
class Cubic3DCCheckedLeafReceipt:
    """Ordered CAS receipt retained before the aggregate assembly is built."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "authoritative_status_created",
            "authority_effect",
            "base_project_payload_digest",
            "closure_created",
            "goal_payload_digest",
            "house_of_graphs_id",
            "observation_payload_digest",
            "profile",
            "problem_package_identity_digest",
            "schema_version",
            "source_path",
            "source_payload_digest",
            "toolchain_digest",
            "type",
            "universal_claim_created",
        }
    )

    house_of_graphs_id: int
    source_path: str
    source_payload_digest: str
    goal_payload_digest: str
    observation_payload_digest: str
    base_project_payload_digest: str
    toolchain_digest: str
    problem_package_identity_digest: str = (
        _DEFAULT_PROBLEM_PACKAGE.package_identity_digest
    )

    def __post_init__(self) -> None:
        if type(self.house_of_graphs_id) is not int or self.house_of_graphs_id <= 0:
            _fail("checked leaf receipt graph id is invalid")
        if type(self.source_path) is not str or not self.source_path:
            _fail("checked leaf receipt source path is invalid")
        for field_name in (
            "source_payload_digest",
            "goal_payload_digest",
            "observation_payload_digest",
            "base_project_payload_digest",
            "toolchain_digest",
            "problem_package_identity_digest",
        ):
            _digest(
                getattr(self, field_name),
                label=f"Cubic3DCCheckedLeafReceipt.{field_name}",
            )

    def require_for(
        self,
        goal: Cubic3DCLeanGoal,
        observation: Cubic3DCLeanObservation,
    ) -> None:
        if type(goal) is not Cubic3DCLeanGoal or type(
            observation
        ) is not Cubic3DCLeanObservation:
            _fail("checked leaf receipt inputs have wrong types")
        goal.__post_init__()
        observation.require_for(goal)
        self.__post_init__()
        if (
            goal.goal_kind != CUBIC3DC_LEAF_GOAL_KIND
            or goal.house_of_graphs_id != self.house_of_graphs_id
            or goal.source_path != self.source_path
            or goal.candidate_source_payload_digest
            != self.source_payload_digest
            or goal.payload_digest != self.goal_payload_digest
            or observation.payload_digest != self.observation_payload_digest
            or goal.base_project_payload_digest
            != self.base_project_payload_digest
            or goal.toolchain_digest != self.toolchain_digest
            or goal.problem_package_identity_digest
            != self.problem_package_identity_digest
            or observation.result != "pass"
            or observation.raw_exit_status != "succeeded"
            or observation.raw_exit_code != 0
            or not set(observation.reported_axiom_surface).issubset(
                CUBIC3DC_ALLOWED_AXIOMS
            )
            or observation.escape_hatch_tokens
        ):
            _fail("checked leaf receipt differs from a passing exact replay")

    @classmethod
    def for_success(
        cls,
        goal: Cubic3DCLeanGoal,
        observation: Cubic3DCLeanObservation,
    ) -> "Cubic3DCCheckedLeafReceipt":
        if goal.house_of_graphs_id is None:
            _fail("checked leaf receipt requires a leaf goal")
        result = cls(
            house_of_graphs_id=goal.house_of_graphs_id,
            source_path=goal.source_path,
            source_payload_digest=goal.candidate_source_payload_digest,
            goal_payload_digest=goal.payload_digest,
            observation_payload_digest=observation.payload_digest,
            base_project_payload_digest=goal.base_project_payload_digest,
            toolchain_digest=goal.toolchain_digest,
            problem_package_identity_digest=(
                goal.problem_package_identity_digest
            ),
        )
        result.require_for(goal, observation)
        return result

    def to_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            **_wire_constants(CUBIC3DC_CHECKED_LEAF_RECEIPT_TYPE),
            "base_project_payload_digest": self.base_project_payload_digest,
            "goal_payload_digest": self.goal_payload_digest,
            "house_of_graphs_id": self.house_of_graphs_id,
            "observation_payload_digest": self.observation_payload_digest,
            "problem_package_identity_digest": (
                self.problem_package_identity_digest
            ),
            "source_path": self.source_path,
            "source_payload_digest": self.source_payload_digest,
            "toolchain_digest": self.toolchain_digest,
        }

    def to_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_dict())

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())

    @classmethod
    def from_bytes(cls, payload: bytes) -> "Cubic3DCCheckedLeafReceipt":
        value = _decode(
            payload,
            fields=cls._FIELDS,
            label="cubic 3DC checked leaf receipt",
        )
        _require_constants(
            value, record_type=CUBIC3DC_CHECKED_LEAF_RECEIPT_TYPE
        )
        result = cls(
            house_of_graphs_id=value["house_of_graphs_id"],
            source_path=value["source_path"],
            source_payload_digest=value["source_payload_digest"],
            goal_payload_digest=value["goal_payload_digest"],
            observation_payload_digest=value["observation_payload_digest"],
            problem_package_identity_digest=value[
                "problem_package_identity_digest"
            ],
            base_project_payload_digest=value["base_project_payload_digest"],
            toolchain_digest=value["toolchain_digest"],
        )
        if result.to_bytes() != payload:
            _fail("checked leaf receipt bytes are not canonical")
        return result


def _inner_goal(goal: Cubic3DCLeanGoal) -> LeanGoal:
    return LeanGoal(
        task_claim_digest=goal.task_claim_digest,
        module_name=goal.module_name,
        audit_module_name=goal.audit_module_name,
        theorem_name=goal.theorem_name,
        expected_rendered_type=goal.expected_rendered_type,
        source_path=goal.source_path,
        audit_path=goal.audit_path,
        base_project_payload_digest=goal.base_project_payload_digest,
        source_payload_digest=goal.source_archive_payload_digest,
        toolchain_digest=goal.toolchain_digest,
        command=CUBIC3DC_LEAN_COMMAND,
        command_digest=CUBIC3DC_LEAN_COMMAND_DIGEST,
        allowed_axioms=CUBIC3DC_ALLOWED_AXIOMS,
        forbidden_tokens=_FORBIDDEN_TOKENS,
    )


def _source_mapping(
    goal: Cubic3DCLeanGoal,
    candidate_source: bytes,
    supports: tuple[bytes, ...],
) -> dict[str, bytes]:
    inner = _inner_goal(goal)
    audit = _sealed.build_deterministic_lean_audit_source(
        module_name=inner.module_name,
        theorem_name=inner.theorem_name,
        expected_rendered_type=inner.expected_rendered_type,
    )
    return {
        CUBIC3DC_LEAN_ROOT_PATH: _root_source(inner.audit_module_name),
        inner.source_path: candidate_source,
        inner.audit_path: audit,
        **dict(zip(goal.support_source_paths, supports, strict=True)),
    }


def _require_goal_for_package(
    goal: Cubic3DCLeanGoal,
    problem_package: Cubic3DCProblemPackage,
) -> None:
    goal.__post_init__()
    if (
        goal.problem_package_identity_digest
        != problem_package.package_identity_digest
    ):
        _fail("cubic Lean goal is bound to another problem package")
    if goal.goal_kind == CUBIC3DC_LEAF_GOAL_KIND:
        assert goal.house_of_graphs_id is not None
        item = goal.house_of_graphs_id
        expected = (
            leaf_module_name(item, problem_package),
            leaf_theorem_name(item, problem_package),
            _leaf_expected_type(item, problem_package),
            leaf_source_path(item, problem_package),
        )
        if (
            goal.module_name,
            goal.theorem_name,
            goal.expected_rendered_type,
            goal.source_path,
        ) != expected:
            _fail("leaf Lean goal surface differs from its package graph")
        return
    expected_paths = tuple(
        leaf_source_path(item, problem_package)
        for item in problem_package.house_of_graphs_ids
    )
    if (
        goal.module_name,
        goal.theorem_name,
        goal.expected_rendered_type,
        goal.source_path,
        goal.support_source_paths,
    ) != (
        _assembly_module_name(problem_package),
        _assembly_theorem_name(problem_package),
        _assembly_expected_type(problem_package),
        _assembly_module_name(problem_package).replace(".", "/") + ".lean",
        expected_paths,
    ):
        _fail("assembly Lean goal surface differs from its problem package")


def prepare_leaf_lean_goal(
    store: ContentAddressedStore,
    *,
    base_project_payload_digest: str,
    task_claim_digest: str,
    house_of_graphs_id: int,
    certificate: ThreeDecompositionCertificate,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> Cubic3DCLeanGoal:
    """Retain one deterministic certificate/source/archive/goal bundle in CAS."""

    if not isinstance(store, ContentAddressedStore):
        _fail("leaf Lean preparation requires a content-addressed store")
    package = _problem_package(problem_package)
    base = store.get(_digest(base_project_payload_digest, label="Lean base project"))
    _sealed._read_lean_project_archive(base)
    _digest(task_claim_digest, label="leaf task claim")
    source = render_leaf_source(
        house_of_graphs_id,
        certificate,
        problem_package=package,
    )
    certificate_digest = store.put(certificate.to_bytes())
    source_digest = store.put(source)
    module = leaf_module_name(house_of_graphs_id, package)
    provisional = Cubic3DCLeanGoal(
        goal_kind=CUBIC3DC_LEAF_GOAL_KIND,
        house_of_graphs_id=house_of_graphs_id,
        task_claim_digest=task_claim_digest,
        module_name=module,
        theorem_name=leaf_theorem_name(house_of_graphs_id, package),
        expected_rendered_type=_leaf_expected_type(
            house_of_graphs_id, package
        ),
        source_path=leaf_source_path(house_of_graphs_id, package),
        candidate_source_payload_digest=source_digest,
        certificate_payload_digest=certificate_digest,
        source_archive_payload_digest=sha256_digest(b"provisional"),
        base_project_payload_digest=base_project_payload_digest,
        toolchain_digest=_sealed.resolved_lean_toolchain_digest(
            CUBIC3DC_LEAN_COMMAND
        ),
        problem_package_identity_digest=package.package_identity_digest,
    )
    archive = _sealed.build_lean_source_archive(
        _source_mapping(provisional, source, ())
    )
    archive_digest = store.put(archive)
    goal = Cubic3DCLeanGoal(
        goal_kind=provisional.goal_kind,
        house_of_graphs_id=provisional.house_of_graphs_id,
        task_claim_digest=provisional.task_claim_digest,
        module_name=provisional.module_name,
        theorem_name=provisional.theorem_name,
        expected_rendered_type=provisional.expected_rendered_type,
        source_path=provisional.source_path,
        candidate_source_payload_digest=provisional.candidate_source_payload_digest,
        certificate_payload_digest=provisional.certificate_payload_digest,
        source_archive_payload_digest=archive_digest,
        base_project_payload_digest=provisional.base_project_payload_digest,
        toolchain_digest=provisional.toolchain_digest,
        problem_package_identity_digest=(
            provisional.problem_package_identity_digest
        ),
    )
    store.put(goal.to_bytes())
    return goal


def _load_checked_leaf_chain(
    store: ContentAddressedStore,
    receipt_digests: tuple[str, ...],
    problem_package: Cubic3DCProblemPackage,
) -> tuple[
    tuple[Cubic3DCCheckedLeafReceipt, ...],
    tuple[Cubic3DCLeanGoal, ...],
    tuple[Cubic3DCLeanObservation, ...],
]:
    _digest_tuple(
        receipt_digests,
        label="assembly checked leaf receipts",
        expected_count=3,
    )
    receipts: list[Cubic3DCCheckedLeafReceipt] = []
    goals: list[Cubic3DCLeanGoal] = []
    observations: list[Cubic3DCLeanObservation] = []
    for expected_id, receipt_digest in zip(
        problem_package.house_of_graphs_ids, receipt_digests, strict=True
    ):
        receipt = Cubic3DCCheckedLeafReceipt.from_bytes(store.get(receipt_digest))
        if receipt.payload_digest != receipt_digest:
            _fail("assembly receipt CAS identity changed")
        goal = Cubic3DCLeanGoal.from_bytes(store.get(receipt.goal_payload_digest))
        observation = Cubic3DCLeanObservation.from_bytes(
            store.get(receipt.observation_payload_digest)
        )
        receipt.require_for(goal, observation)
        if (
            receipt.house_of_graphs_id != expected_id
            or goal.problem_package_identity_digest
            != problem_package.package_identity_digest
        ):
            _fail("assembly receipt order differs from the exact HoG order")
        receipts.append(receipt)
        goals.append(goal)
        observations.append(observation)
    if len({item.base_project_payload_digest for item in receipts}) != 1:
        _fail("assembly receipts mix Lean base projects")
    if len({item.toolchain_digest for item in receipts}) != 1:
        _fail("assembly receipts mix Lean toolchains")
    return tuple(receipts), tuple(goals), tuple(observations)


def prepare_assembly_lean_goal(
    store: ContentAddressedStore,
    *,
    task_claim_digest: str,
    checked_leaf_receipt_payload_digests: tuple[str, ...],
    problem_package: Cubic3DCProblemPackage | None = None,
) -> Cubic3DCLeanGoal:
    """Build the aggregate goal from the exact ordered checked leaf receipts."""

    if not isinstance(store, ContentAddressedStore):
        _fail("assembly Lean preparation requires a content-addressed store")
    package = _problem_package(problem_package)
    _digest(task_claim_digest, label="assembly task claim")
    receipts, goals, observations = _load_checked_leaf_chain(
        store, checked_leaf_receipt_payload_digests, package
    )
    base_digest = receipts[0].base_project_payload_digest
    source_digests = tuple(item.source_payload_digest for item in receipts)
    supports = tuple(store.get(digest) for digest in source_digests)
    source = render_assembly_source(problem_package=package)
    source_digest = store.put(source)
    provisional = Cubic3DCLeanGoal(
        goal_kind=CUBIC3DC_ASSEMBLY_GOAL_KIND,
        house_of_graphs_id=None,
        task_claim_digest=task_claim_digest,
        module_name=_assembly_module_name(package),
        theorem_name=_assembly_theorem_name(package),
        expected_rendered_type=_assembly_expected_type(package),
        source_path=_assembly_module_name(package).replace(".", "/") + ".lean",
        candidate_source_payload_digest=source_digest,
        certificate_payload_digest=None,
        source_archive_payload_digest=sha256_digest(b"provisional"),
        base_project_payload_digest=base_digest,
        toolchain_digest=receipts[0].toolchain_digest,
        problem_package_identity_digest=package.package_identity_digest,
        support_source_paths=tuple(
            leaf_source_path(item, package)
            for item in package.house_of_graphs_ids
        ),
        support_source_payload_digests=source_digests,
        support_goal_payload_digests=tuple(item.payload_digest for item in goals),
        support_observation_payload_digests=tuple(
            item.payload_digest for item in observations
        ),
        support_receipt_payload_digests=checked_leaf_receipt_payload_digests,
    )
    archive = _sealed.build_lean_source_archive(
        _source_mapping(provisional, source, supports)
    )
    archive_digest = store.put(archive)
    goal = Cubic3DCLeanGoal(
        goal_kind=provisional.goal_kind,
        house_of_graphs_id=None,
        task_claim_digest=provisional.task_claim_digest,
        module_name=provisional.module_name,
        theorem_name=provisional.theorem_name,
        expected_rendered_type=provisional.expected_rendered_type,
        source_path=provisional.source_path,
        candidate_source_payload_digest=provisional.candidate_source_payload_digest,
        certificate_payload_digest=None,
        source_archive_payload_digest=archive_digest,
        base_project_payload_digest=provisional.base_project_payload_digest,
        toolchain_digest=provisional.toolchain_digest,
        problem_package_identity_digest=(
            provisional.problem_package_identity_digest
        ),
        support_source_paths=provisional.support_source_paths,
        support_source_payload_digests=provisional.support_source_payload_digests,
        support_goal_payload_digests=provisional.support_goal_payload_digests,
        support_observation_payload_digests=(
            provisional.support_observation_payload_digests
        ),
        support_receipt_payload_digests=provisional.support_receipt_payload_digests,
    )
    store.put(goal.to_bytes())
    return goal


def _resolve_exact_sources(
    store: ContentAddressedStore,
    goal: Cubic3DCLeanGoal,
    problem_package: Cubic3DCProblemPackage,
) -> tuple[bytes, tuple[_sealed._ArchiveEntry, ...]]:
    _require_goal_for_package(goal, problem_package)
    base = store.get(goal.base_project_payload_digest)
    _sealed._read_lean_project_archive(base)
    candidate = store.get(goal.candidate_source_payload_digest)

    if goal.goal_kind == CUBIC3DC_LEAF_GOAL_KIND:
        assert goal.house_of_graphs_id is not None
        assert goal.certificate_payload_digest is not None
        certificate = ThreeDecompositionCertificate.from_bytes(
            store.get(goal.certificate_payload_digest)
        )
        if render_leaf_source(
            goal.house_of_graphs_id,
            certificate,
            problem_package=problem_package,
        ) != candidate:
            _fail("leaf candidate source differs from its exact certificate")
        supports: tuple[bytes, ...] = ()
    else:
        receipts, leaf_goals, observations = _load_checked_leaf_chain(
            store, goal.support_receipt_payload_digests, problem_package
        )
        if (
            tuple(item.payload_digest for item in leaf_goals)
            != goal.support_goal_payload_digests
            or tuple(item.payload_digest for item in observations)
            != goal.support_observation_payload_digests
            or tuple(item.source_payload_digest for item in receipts)
            != goal.support_source_payload_digests
            or any(
                item.base_project_payload_digest
                != goal.base_project_payload_digest
                for item in receipts
            )
            or any(item.toolchain_digest != goal.toolchain_digest for item in receipts)
        ):
            _fail("assembly goal differs from its checked leaf chain")
        supports = tuple(
            store.get(digest) for digest in goal.support_source_payload_digests
        )
        if candidate != render_assembly_source(
            problem_package=problem_package
        ):
            _fail("assembly candidate source changed")

    expected_archive = _sealed.build_lean_source_archive(
        _source_mapping(goal, candidate, supports)
    )
    archive = store.get(goal.source_archive_payload_digest)
    if archive != expected_archive:
        _fail("cubic Lean source archive changed or was cross-spliced")
    entries = _sealed._read_lean_project_archive(archive)
    return base, entries


def _execute_exact_goal(
    store: ContentAddressedStore,
    goal: Cubic3DCLeanGoal,
    *,
    timeout_seconds: int,
    memory_bytes: int,
    problem_package: Cubic3DCProblemPackage,
) -> Cubic3DCLeanObservation:
    if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 600:
        _fail("cubic Lean timeout must be an integer from 1 through 600 seconds")
    if type(memory_bytes) is not int or not 512 * 1024 * 1024 <= memory_bytes <= (
        16 * 1024 * 1024 * 1024
    ):
        _fail("cubic Lean memory limit is outside its POC bound")
    base, entries = _resolve_exact_sources(store, goal, problem_package)
    inner = _inner_goal(goal)
    with tempfile.TemporaryDirectory(prefix="proofgraph-cubic3dc-lean-") as temporary:
        workspace = Path(temporary) / "workspace"
        _sealed.extract_lean_project_archive(base, workspace)
        source_root = workspace / _sealed.LEAN_SOURCE_ROOT
        if not source_root.is_dir() or source_root.is_symlink():
            _fail("cubic Lean base project has an unsafe source root")
        _sealed._write_entries(source_root, entries, allow_replace=True)
        build_root = workspace / ".lake"
        build_root.mkdir(mode=0o700)
        execution = _sealed._BoundedLeanExecutor().execute(
            ExecutionRequest(
                attempt_id=f"cubic3dc-{goal.payload_digest[7:19]}",
                node_spec_digest=goal.payload_digest,
                command=CUBIC3DC_LEAN_COMMAND,
                input_paths=(),
                output_directory=build_root,
                working_directory=workspace,
                environment={},
                timeout_seconds=timeout_seconds,
                memory_bytes=memory_bytes,
                process_limit=None,
                network_policy="disabled",
            )
        )
    generic = _sealed._build_observation(inner, execution, entries)
    stdout_digest = store.put(execution.stdout)
    stderr_digest = store.put(execution.stderr)
    axiom_surface = (
        generic.reported_axiom_surfaces[0]
        if len(generic.reported_axiom_surfaces) == 1
        else ()
    )
    result = Cubic3DCLeanObservation(
        goal_payload_digest=goal.payload_digest,
        theorem_name=goal.theorem_name,
        candidate_source_payload_digest=goal.candidate_source_payload_digest,
        source_archive_payload_digest=goal.source_archive_payload_digest,
        support_source_payload_digests=goal.support_source_payload_digests,
        support_observation_payload_digests=(
            goal.support_observation_payload_digests
        ),
        support_receipt_payload_digests=goal.support_receipt_payload_digests,
        result=generic.result,
        raw_exit_status=generic.raw_exit_status,
        raw_exit_code=generic.raw_exit_code,
        wall_time_ms=min(600_000, math.ceil(execution.wall_time_seconds * 1_000)),
        stdout_payload_digest=stdout_digest,
        stdout_size_bytes=len(execution.stdout),
        stderr_payload_digest=stderr_digest,
        stderr_size_bytes=len(execution.stderr),
        reported_axiom_surface=axiom_surface,
        escape_hatch_tokens=generic.escape_hatch_tokens,
    )
    result.require_for(goal)
    store.put(result.to_bytes())
    return result


class Cubic3DCLeanExecutor:
    """Execute one exact goal; no command, environment, or executor is injectable."""

    __slots__ = (
        "store",
        "timeout_seconds",
        "memory_bytes",
        "problem_package",
    )

    def __init__(
        self,
        store: ContentAddressedStore,
        *,
        timeout_seconds: int = CUBIC3DC_DEFAULT_TIMEOUT_SECONDS,
        memory_bytes: int = CUBIC3DC_DEFAULT_MEMORY_BYTES,
        problem_package: Cubic3DCProblemPackage | None = None,
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("cubic Lean executor requires a content-addressed store")
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 600:
            _fail("cubic Lean executor timeout is invalid")
        if type(memory_bytes) is not int or not 512 * 1024 * 1024 <= memory_bytes <= (
            16 * 1024 * 1024 * 1024
        ):
            _fail("cubic Lean executor memory limit is invalid")
        self.store = store
        self.problem_package = _problem_package(problem_package)
        self.timeout_seconds = timeout_seconds
        self.memory_bytes = memory_bytes

    def execute(self, goal: Cubic3DCLeanGoal) -> Cubic3DCLeanObservation:
        if type(goal) is not Cubic3DCLeanGoal:
            _fail("cubic Lean executor requires an exact goal")
        return _execute_exact_goal(
            self.store,
            goal,
            timeout_seconds=self.timeout_seconds,
            memory_bytes=self.memory_bytes,
            problem_package=self.problem_package,
        )


class Cubic3DCLeanChecker(Cubic3DCLeanExecutor):
    """Validate submitted CAS facts and independently replay the exact build."""

    @staticmethod
    def _stable(observation: Cubic3DCLeanObservation) -> tuple[object, ...]:
        return (
            observation.goal_payload_digest,
            observation.theorem_name,
            observation.candidate_source_payload_digest,
            observation.source_archive_payload_digest,
            observation.support_source_payload_digests,
            observation.support_observation_payload_digests,
            observation.support_receipt_payload_digests,
            observation.result,
            observation.raw_exit_status,
            observation.raw_exit_code,
            observation.reported_axiom_surface,
            observation.escape_hatch_tokens,
        )

    def check(
        self,
        goal: Cubic3DCLeanGoal,
        submitted: Cubic3DCLeanObservation,
    ) -> Cubic3DCLeanObservation:
        if type(goal) is not Cubic3DCLeanGoal or type(
            submitted
        ) is not Cubic3DCLeanObservation:
            _fail("cubic Lean checker inputs have wrong types")
        submitted.require_for(goal)
        stdout = self.store.get(submitted.stdout_payload_digest)
        stderr = self.store.get(submitted.stderr_payload_digest)
        if len(stdout) != submitted.stdout_size_bytes or len(
            stderr
        ) != submitted.stderr_size_bytes:
            _fail("submitted cubic Lean stream sizes changed")
        replay = self.execute(goal)
        if self._stable(submitted) != self._stable(replay):
            _fail("submitted cubic Lean result diverged on independent replay")
        return replay


def checked_leaf_receipt(
    store: ContentAddressedStore,
    goal: Cubic3DCLeanGoal,
    checked_observation: Cubic3DCLeanObservation,
) -> Cubic3DCCheckedLeafReceipt:
    """Retain the exact passing leaf receipt consumed by assembly preparation."""

    if not isinstance(store, ContentAddressedStore):
        _fail("checked leaf receipt requires a content-addressed store")
    receipt = Cubic3DCCheckedLeafReceipt.for_success(goal, checked_observation)
    store.put(goal.to_bytes())
    store.put(checked_observation.to_bytes())
    store.put(receipt.to_bytes())
    return receipt


_SOURCE_DIGEST: Final[str] = sha256_digest(Path(__file__).read_bytes())


def cubic3dc_lean_executor_identity(
    problem_package: Cubic3DCProblemPackage | None = None,
) -> str:
    package = _problem_package(problem_package)
    return sha256_digest(
        canonical_json_bytes(
            {
                "command": CUBIC3DC_LEAN_COMMAND,
                "dependency_source_digest": _sealed._SOURCE_DIGEST,
                "lean_num_threads": _sealed.PINNED_LEAN_NUM_THREADS,
                "manifest_payload_digest": package.manifest_payload_digest,
                "profile": CUBIC3DC_LEAN_PROFILE + "/executor",
                "source_digest": _SOURCE_DIGEST,
                "problem_package_identity_digest": (
                    package.package_identity_digest
                ),
                "toolchain_digest": _sealed.resolved_lean_toolchain_digest(
                    CUBIC3DC_LEAN_COMMAND
                ),
            }
        )
    )


def cubic3dc_lean_checker_identity(
    problem_package: Cubic3DCProblemPackage | None = None,
) -> str:
    package = _problem_package(problem_package)
    return sha256_digest(
        canonical_json_bytes(
            {
                "executor_identity": cubic3dc_lean_executor_identity(package),
                "manifest_payload_digest": package.manifest_payload_digest,
                "profile": CUBIC3DC_LEAN_PROFILE + "/independent-replay-checker",
                "source_digest": _SOURCE_DIGEST,
                "problem_package_identity_digest": (
                    package.package_identity_digest
                ),
            }
        )
    )


__all__ = [
    "CUBIC3DC_ALLOWED_AXIOMS",
    "CUBIC3DC_ASSEMBLY_EXPECTED_TYPE",
    "CUBIC3DC_ASSEMBLY_GOAL_KIND",
    "CUBIC3DC_ASSEMBLY_MODULE",
    "CUBIC3DC_ASSEMBLY_PATH",
    "CUBIC3DC_ASSEMBLY_THEOREM",
    "CUBIC3DC_CERTIFICATE_MAX_REC_DEPTH",
    "CUBIC3DC_CHECKED_LEAF_RECEIPT_TYPE",
    "CUBIC3DC_DEFAULT_MEMORY_BYTES",
    "CUBIC3DC_DEFAULT_TIMEOUT_SECONDS",
    "CUBIC3DC_LEAF_GOAL_KIND",
    "CUBIC3DC_LEAF_MODULES",
    "CUBIC3DC_LEAF_PATHS",
    "CUBIC3DC_LEAF_THEOREMS",
    "CUBIC3DC_LEAN_COMMAND",
    "CUBIC3DC_LEAN_GOAL_TYPE",
    "CUBIC3DC_LEAN_OBSERVATION_TYPE",
    "CUBIC3DC_LEAN_PROFILE",
    "Cubic3DCCheckedLeafReceipt",
    "Cubic3DCLeanBoundaryError",
    "Cubic3DCLeanChecker",
    "Cubic3DCLeanExecutor",
    "Cubic3DCLeanGoal",
    "Cubic3DCLeanObservation",
    "RankedGreenWitness",
    "build_cubic3dc_lean_base_archive",
    "checked_leaf_receipt",
    "cubic3dc_lean_checker_identity",
    "cubic3dc_lean_executor_identity",
    "derive_ranked_green_witness",
    "leaf_module_name",
    "leaf_source_path",
    "leaf_theorem_name",
    "prepare_assembly_lean_goal",
    "prepare_leaf_lean_goal",
    "render_assembly_source",
    "render_leaf_source",
]
