from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
from threading import local
from types import ModuleType, SimpleNamespace
import unittest
from unittest import mock

from proofgraph_graphs.models import SimpleGraph
import proofgraph_cubic3dc.independent as independent_module
from proofgraph_cubic3dc_research.adapter import (
    Cubic3DCCampaignAdapterError,
    Cubic3DCResearchCampaignAdapter,
    VerifiedLazyCubic3DCFinder,
    cubic3dc_finder_implementation_identity,
)
from proofgraph_cubic3dc_research.problem import load_cubic3dc_problem_package


ROOT = Path(__file__).resolve().parents[1]
LEGACY_FINDER_IMPLEMENTATION_IDENTITY = (
    "sha256:43817eb7121d4f9aa7e74f2e6f5a914b15fffbd9a3a6b28377823ed7216f7352"
)
PREVIOUS_PERFORMANCE_FINDER_IMPLEMENTATION_IDENTITY = (
    "sha256:51930108a3643ed2d550e83d73a509e95ff7893e43ec26edc1cdbe4f5de6b6ee"
)
FINDER_IMPLEMENTATION_IDENTITY = cubic3dc_finder_implementation_identity()


class Cubic3DCOptionalSolverImportTests(unittest.TestCase):
    def test_lazy_loader_versions_the_finder_source_closure(self) -> None:
        historical = (
            LEGACY_FINDER_IMPLEMENTATION_IDENTITY,
            PREVIOUS_PERFORMANCE_FINDER_IMPLEMENTATION_IDENTITY,
        )
        self.assertNotIn(FINDER_IMPLEMENTATION_IDENTITY, historical)
        for identity in historical:
            with self.subTest(identity=identity), self.assertRaisesRegex(
                Cubic3DCCampaignAdapterError,
                "identity differs from its source closure",
            ):
                VerifiedLazyCubic3DCFinder(identity)

    def test_lazy_finder_identity_binds_the_problem_package(self) -> None:
        alternate = load_cubic3dc_problem_package(
            ROOT,
            "problems/hoffmann_ostenhof_3dc_exact44_batch3",
        )
        alternate_identity = cubic3dc_finder_implementation_identity(alternate)
        self.assertNotEqual(alternate_identity, FINDER_IMPLEMENTATION_IDENTITY)
        VerifiedLazyCubic3DCFinder(alternate_identity, alternate)
        with self.assertRaisesRegex(
            Cubic3DCCampaignAdapterError,
            "identity differs from its source closure",
        ):
            VerifiedLazyCubic3DCFinder(FINDER_IMPLEMENTATION_IDENTITY, alternate)

    def test_observation_and_planning_import_without_numpy_or_scipy(self) -> None:
        script = f"""
import importlib.abc
import inspect
import sys

attempted = []

class BlockOptionalSolverImports(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path=None, target=None):
        if fullname == "numpy" or fullname.startswith("numpy."):
            attempted.append(fullname)
            raise ModuleNotFoundError(
                f"blocked optional solver dependency {{fullname}}", name=fullname
            )
        if fullname == "scipy" or fullname.startswith("scipy."):
            attempted.append(fullname)
            raise ModuleNotFoundError(
                f"blocked optional solver dependency {{fullname}}", name=fullname
            )
        return None

sys.meta_path.insert(0, BlockOptionalSolverImports())

import proofgraph_research.observer
import proofgraph_cubic3dc_research.experiment
import proofgraph_cubic3dc_research.adapter as adapter
import proofgraph_cubic3dc_research.launch as launch

if attempted:
    raise AssertionError(f"planning attempted optional solver imports: {{attempted!r}}")
if "proofgraph_cubic3dc.search" in sys.modules:
    raise AssertionError("planning eagerly imported the cubic 3DC solver")
expected_identity = {FINDER_IMPLEMENTATION_IDENTITY!r}
if adapter.cubic3dc_finder_implementation_identity() != expected_identity:
    raise AssertionError(
        "lazy finder source hashing changed its implementation identity"
    )
stack_source = inspect.getsource(launch._execution_stack)
if "VerifiedLazyCubic3DCFinder(" not in stack_source:
    raise AssertionError("execution-stack construction lost the lazy finder")
if "proofgraph_cubic3dc.search" in stack_source:
    raise AssertionError("execution-stack construction imports the solver")
"""
        environment = os.environ.copy()
        existing = environment.get("PYTHONPATH")
        environment["PYTHONPATH"] = str(ROOT / "src") + (
            os.pathsep + existing if existing else ""
        )
        completed = subprocess.run(
            [sys.executable, "-c", script],
            cwd=ROOT,
            env=environment,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_lazy_finder_ignores_a_source_path_spoofed_solver_module(self) -> None:
        search_path = ROOT / "src" / "proofgraph_cubic3dc" / "search.py"
        spoof_namespace = {"__name__": "proofgraph_cubic3dc.search"}
        exec(
            compile(
                "def find_three_decomposition(graph): return 'substituted'",
                str(search_path),
                "exec",
            ),
            spoof_namespace,
        )
        substituted = ModuleType("proofgraph_cubic3dc.search")
        substituted.__file__ = str(search_path)
        substituted.__spec__ = SimpleNamespace(origin=str(search_path))
        substituted.find_three_decomposition = spoof_namespace[
            "find_three_decomposition"
        ]

        numpy = ModuleType("numpy")
        scipy = ModuleType("scipy")
        scipy.__path__ = []  # type: ignore[attr-defined]
        optimize = ModuleType("scipy.optimize")
        optimize.Bounds = object
        optimize.LinearConstraint = object
        optimize.milp = object
        sparse = ModuleType("scipy.sparse")
        sparse.coo_array = object
        finder = VerifiedLazyCubic3DCFinder(
            FINDER_IMPLEMENTATION_IDENTITY
        )
        with mock.patch.dict(
            sys.modules,
            {
                "numpy": numpy,
                "proofgraph_cubic3dc.search": substituted,
                "scipy": scipy,
                "scipy.optimize": optimize,
                "scipy.sparse": sparse,
            },
        ):
            graph = SimpleGraph(
                vertex_count=3,
                edges=((0, 1), (0, 2), (1, 2)),
            )
            self.assertIsNone(finder(graph))

    def test_lazy_finder_rejects_a_substituted_closure_symbol(self) -> None:
        finder = VerifiedLazyCubic3DCFinder(FINDER_IMPLEMENTATION_IDENTITY)
        with mock.patch.object(
            independent_module,
            "verify_three_decomposition_independent",
            lambda graph, certificate: True,
        ):
            with self.assertRaisesRegex(
                Cubic3DCCampaignAdapterError,
                "closure symbol was substituted",
            ):
                finder(SimpleNamespace())

    def test_state_index_preserves_canonical_scalar_equality(self) -> None:
        plan_digest = "sha256:" + "1" * 64
        selected = SimpleNamespace(
            artifact_digest="sha256:" + "2" * 64,
            provenance={
                "plan_payload_digest": plan_digest,
                "stage": "exploration",
                "role": "memo",
                "house_of_graphs_id": 25159.0,
            },
        )
        ignored = SimpleNamespace(
            artifact_digest="sha256:" + "3" * 64,
            provenance={
                "plan_payload_digest": plan_digest,
                "stage": [],
                "role": "memo",
                "house_of_graphs_id": 25159,
            },
        )
        state = SimpleNamespace(
            artifacts=(selected, ignored),
            claims=(),
            assessments=(),
        )
        adapter = object.__new__(Cubic3DCResearchCampaignAdapter)
        adapter.plan = SimpleNamespace(payload_digest=plan_digest)
        adapter._lookup_context = local()

        self.assertIs(
            adapter._artifact(
                state,
                stage="exploration",
                role="memo",
                house_of_graphs_id=25159,
            ),
            selected,
        )


if __name__ == "__main__":
    unittest.main()
