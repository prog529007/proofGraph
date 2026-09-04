from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

from proofgraph_graphs.models import SimpleGraph
from proofgraph_target_pilots.lean_positive import (
    TOTAL_COLORING_LEAN_MODULE,
    TOTAL_COLORING_LEAN_TOOLCHAIN,
    TotalColoringLeanError,
    build_total_coloring_positive_lean_source,
    render_total_coloring_lean_probe,
)
from proofgraph_target_pilots.models import TotalColoringCertificate


ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "total_coloring_lean_pack"
LEAN_ROOT = PACK / "lean"


def _star_six() -> SimpleGraph:
    return SimpleGraph(
        vertex_count=7,
        edges=tuple((0, leaf) for leaf in range(1, 7)),
    )


def _star_six_certificate(graph: SimpleGraph) -> TotalColoringCertificate:
    return TotalColoringCertificate(
        graph_payload_digest=graph.payload_digest,
        vertex_colors=(0, 7, 7, 7, 7, 7, 7),
        edge_colors=(1, 2, 3, 4, 5, 6),
    )


class TotalColoringPositiveLeanTests(unittest.TestCase):
    def test_pinned_local_package_has_a_small_safe_surface(self) -> None:
        self.assertEqual(
            (PACK / "lean-toolchain").read_text(encoding="ascii"),
            TOTAL_COLORING_LEAN_TOOLCHAIN + "\n",
        )
        self.assertEqual(
            {
                source.relative_to(PACK).as_posix()
                for source in LEAN_ROOT.rglob("*.lean")
            },
            {
                "lean/ProofGraphTotalColoring.lean",
                "lean/ProofGraphTotalColoring/Audit.lean",
                "lean/ProofGraphTotalColoring/Example.lean",
                "lean/ProofGraphTotalColoring/Soundness.lean",
            },
        )
        forbidden = re.compile(r"\b(sorry|admit|axiom|unsafe|native_decide)\b")
        for source in LEAN_ROOT.rglob("*.lean"):
            self.assertIsNone(
                forbidden.search(source.read_text(encoding="utf-8")), source
            )
        lakefile = (PACK / "lakefile.toml").read_text(encoding="utf-8")
        self.assertIn('path = "../graph_pack"', lakefile)
        self.assertNotIn("git =", lakefile)
        self.assertNotIn("url =", lakefile)

    def test_positive_source_is_deterministic_and_exactly_bound(self) -> None:
        graph = _star_six()
        certificate = _star_six_certificate(graph)
        built = build_total_coloring_positive_lean_source(graph, certificate)
        repeated = build_total_coloring_positive_lean_source(graph, certificate)
        source = built.source.decode("utf-8")
        self.assertEqual(built, repeated)
        self.assertEqual(built.graph_payload_digest, graph.payload_digest)
        self.assertEqual(
            built.certificate_payload_digest, certificate.payload_digest
        )
        self.assertEqual(built.module_name, TOTAL_COLORING_LEAN_MODULE)
        self.assertIn(f"-- graph payload: {graph.payload_digest}", source)
        self.assertIn(
            f"-- certificate payload: {certificate.payload_digest}", source
        )
        self.assertIn("theorem generatedCertificateChecked", source)
        self.assertIn("theorem generatedCertificateValid", source)
        self.assertNotIn("Unsatisfiable", source)
        self.assertTrue(built.source_payload_digest.startswith("sha256:"))

    def test_positive_surface_rejects_mismatch_and_invalid_candidate(self) -> None:
        graph = _star_six()
        other = SimpleGraph(vertex_count=1, edges=())
        mismatch = TotalColoringCertificate(
            graph_payload_digest=other.payload_digest,
            vertex_colors=(0,),
            edge_colors=(),
        )
        with self.assertRaises(TotalColoringLeanError):
            build_total_coloring_positive_lean_source(graph, mismatch)

        invalid = TotalColoringCertificate(
            graph_payload_digest=graph.payload_digest,
            vertex_colors=(0, 0, 7, 7, 7, 7, 7),
            edge_colors=(1, 2, 3, 4, 5, 6),
        )
        probe = render_total_coloring_lean_probe(graph, invalid).decode("utf-8")
        self.assertIn("#eval checkTotalColoring", probe)
        self.assertNotIn("generatedCertificateChecked", probe)
        self.assertNotIn("generatedCertificateValid", probe)
        with self.assertRaises(TotalColoringLeanError):
            build_total_coloring_positive_lean_source(graph, invalid)

    def test_clean_offline_build_and_generated_accept_reject_probes(self) -> None:
        if shutil.which("lake") is None:
            self.skipTest("Lake is not installed")
        graph = _star_six()
        positive = _star_six_certificate(graph)
        invalid = TotalColoringCertificate(
            graph_payload_digest=graph.payload_digest,
            vertex_colors=(0, 7, 7, 7, 7, 7, 7),
            edge_colors=(0, 2, 3, 4, 5, 6),
        )
        with tempfile.TemporaryDirectory() as directory:
            sandbox = Path(directory)
            shutil.copytree(
                ROOT / "graph_pack",
                sandbox / "graph_pack",
                ignore=shutil.ignore_patterns(".lake", "lake-manifest.json"),
            )
            shutil.copytree(
                PACK,
                sandbox / "total_coloring_lean_pack",
                ignore=shutil.ignore_patterns(".lake", "lake-manifest.json"),
            )
            clean_pack = sandbox / "total_coloring_lean_pack"
            built = subprocess.run(
                ["lake", "build"],
                cwd=clean_pack,
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=60,
            )
            positive_source = sandbox / "GeneratedPositive.lean"
            positive_source.write_bytes(
                build_total_coloring_positive_lean_source(graph, positive).source
            )
            accepted = subprocess.run(
                ["lake", "-q", "env", "lean", str(positive_source)],
                cwd=clean_pack,
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=30,
            )
            invalid_source = sandbox / "GeneratedInvalid.lean"
            invalid_source.write_bytes(
                render_total_coloring_lean_probe(graph, invalid)
            )
            rejected = subprocess.run(
                ["lake", "-q", "env", "lean", str(invalid_source)],
                cwd=clean_pack,
                check=False,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=30,
            )

        self.assertEqual(built.returncode, 0, built.stdout)
        self.assertIn(
            "ProofGraphTotalColoring.checkTotalColoring_sound", built.stdout
        )
        self.assertIn(
            "ProofGraphTotalColoring.starSixValid", built.stdout
        )
        self.assertNotIn("sorryAx", built.stdout)
        self.assertNotIn("trustCompiler", built.stdout)
        self.assertEqual(accepted.returncode, 0, accepted.stdout)
        self.assertEqual(accepted.stdout.splitlines()[0], "true")
        self.assertIn(
            "generatedCertificateChecked' does not depend on any axioms",
            accepted.stdout,
        )
        self.assertIn(
            "generatedCertificateValid' depends on axioms: [propext]",
            accepted.stdout,
        )
        self.assertEqual(rejected.returncode, 0, rejected.stdout)
        self.assertEqual(rejected.stdout.strip(), "false")


if __name__ == "__main__":
    unittest.main()
