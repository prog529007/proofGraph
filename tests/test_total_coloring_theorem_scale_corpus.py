from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_graphs.models import SimpleGraph
from proofgraph_graphs.wire import decode_canonical_object
from proofgraph_target_pilots.independent import verify_total_coloring_independent
from proofgraph_target_pilots.models import TotalColoringCertificate
from proofgraph_target_pilots.predicates import verify_total_coloring
from proofgraph_target_pilots.research import (
    TotalColoringLocalConfiguration,
    TotalColoringPartialColoringProjection,
    TotalColoringPartialExtensionObligation,
    verify_total_coloring_local_extension,
    verify_total_coloring_local_extension_independent,
    verify_total_coloring_partial_coloring_projection,
    verify_total_coloring_partial_coloring_projection_independent,
)
from proofgraph_target_pilots.theorem_scale_corpus import (
    CONFIGURATION_KIND_SEMANTICS,
    TOTAL_COLORING_THEOREM_SCALE_TARGET_DIGEST,
    TotalColoringTheoremScaleCorpusError,
    TotalColoringTheoremScaleCorpusManifest,
    build_total_coloring_theorem_scale_corpus,
    publish_total_coloring_theorem_scale_corpus,
)
from proofgraph_target_pilots.theorem_scale_plan import (
    CONFIG_MEDIA,
    EXTERNAL_WAVE,
    GRAPH_MEDIA,
    PARTIAL_MEDIA,
    TARGET_MEDIA,
    WAVE_A,
    build_total_coloring_theorem_scale_plan,
    resolve_total_coloring_wave,
)


REPOSITORY = Path(__file__).resolve().parent.parent


class TotalColoringTheoremScaleCorpusTests(unittest.TestCase):
    def setUp(self) -> None:
        self.target = (
            REPOSITORY / "problems/total_coloring_delta6_pilot/target.json"
        ).read_bytes()[:-1]
        self.plan = build_total_coloring_theorem_scale_plan(self.target)
        self.corpus = build_total_coloring_theorem_scale_corpus(
            self.target,
            plan=self.plan,
        )

    def test_corpus_binds_all_exact_wave_a_inputs_and_diverse_finite_rows(self) -> None:
        self.assertEqual(self.corpus.target_snapshot_digest, sha256_digest(self.target))
        self.assertEqual(
            self.corpus.target_snapshot_digest,
            TOTAL_COLORING_THEOREM_SCALE_TARGET_DIGEST,
        )
        self.assertEqual(len(self.corpus.records), 12)
        self.assertEqual(len(self.corpus.bindings), 48)
        self.assertEqual(
            tuple(record.obligation_id for record in self.corpus.records),
            tuple(obligation.obligation_id for obligation in self.plan.obligations),
        )
        self.assertEqual(
            len({record.graph_payload_digest for record in self.corpus.records}),
            12,
        )
        self.assertGreaterEqual(
            len({record.vertex_count for record in self.corpus.records}),
            4,
        )
        self.assertGreaterEqual(
            len({record.edge_count for record in self.corpus.records}),
            8,
        )
        self.assertTrue(
            all(record.degree_sequence[record.center_vertex] == 6 for record in self.corpus.records)
        )
        self.assertEqual(
            self.corpus.configuration_kind_semantics,
            CONFIGURATION_KIND_SEMANTICS,
        )
        self.assertTrue(self.corpus.finite_examples_only)
        self.assertFalse(self.corpus.mathematical_authority)
        self.assertFalse(self.corpus.closure_created)
        self.assertFalse(self.corpus.universal_coverage_claimed)

        expected_role_media = {
            "distinguished-configuration": CONFIG_MEDIA,
            "graph": GRAPH_MEDIA,
            "partial-total-coloring": PARTIAL_MEDIA,
            "target-snapshot": TARGET_MEDIA,
        }
        campaigns: dict[str, dict[str, tuple[str, str]]] = {}
        for wave, campaign, role, media, digest in self.corpus.bindings:
            self.assertEqual(wave, EXTERNAL_WAVE)
            campaigns.setdefault(campaign, {})[role] = (media, digest)
        self.assertEqual(len(campaigns), 12)
        for record in self.corpus.records:
            self.assertEqual(
                {role: media for role, (media, _digest) in campaigns[record.obligation_id].items()},
                expected_role_media,
            )
        resolution = resolve_total_coloring_wave(
            self.plan,
            WAVE_A,
            self.corpus.bindings,
        )
        self.assertEqual(resolution.payload_digest, self.corpus.wave_resolution_digest)

    def test_publication_retains_exact_support_and_all_dual_replays_pass(self) -> None:
        with tempfile.TemporaryDirectory(prefix="proofgraph-wave-a-corpus-") as raw:
            store = FilesystemContentAddressedStore(Path(raw) / "cas")
            with mock.patch(
                "subprocess.run",
                side_effect=AssertionError("runtime corpus must not invoke a solver"),
            ):
                bindings = publish_total_coloring_theorem_scale_corpus(
                    store,
                    self.target,
                    plan=self.plan,
                )
            self.assertEqual(bindings, self.corpus.bindings)
            self.assertEqual(store.get(self.plan.target_snapshot_digest), self.target)
            self.assertEqual(store.get(self.corpus.payload_digest), self.corpus.to_bytes())

            for record in self.corpus.records:
                graph = SimpleGraph.from_bytes(store.get(record.graph_payload_digest))
                certificate = TotalColoringCertificate.from_bytes(
                    store.get(record.certificate_payload_digest)
                )
                configuration = TotalColoringLocalConfiguration.from_bytes(
                    store.get(record.local_configuration_payload_digest)
                )
                projection = TotalColoringPartialColoringProjection.from_bytes(
                    store.get(record.partial_coloring_payload_digest)
                )
                extension = TotalColoringPartialExtensionObligation.from_dict(
                    decode_canonical_object(
                        store.get(record.local_extension_payload_digest),
                        label="retained corpus local extension",
                    )
                )
                self.assertEqual(graph.vertex_count, record.vertex_count)
                self.assertEqual(len(graph.edges), record.edge_count)
                self.assertEqual(configuration, extension.configuration)
                self.assertEqual(
                    projection.payload_digest,
                    extension.partial_coloring_payload_digest,
                )
                self.assertTrue(verify_total_coloring(graph, certificate))
                self.assertTrue(
                    verify_total_coloring_independent(graph, certificate)
                )
                self.assertTrue(
                    verify_total_coloring_partial_coloring_projection(
                        graph,
                        certificate,
                        configuration,
                        projection,
                    )
                )
                self.assertTrue(
                    verify_total_coloring_partial_coloring_projection_independent(
                        graph,
                        certificate,
                        configuration,
                        projection,
                    )
                )
                self.assertTrue(
                    verify_total_coloring_local_extension(
                        graph,
                        certificate,
                        extension,
                    )
                )
                self.assertTrue(
                    verify_total_coloring_local_extension_independent(
                        graph,
                        certificate,
                        extension,
                    )
                )

    def test_manifest_round_trip_is_canonical_and_exact(self) -> None:
        payload = self.corpus.to_bytes()
        self.assertEqual(
            TotalColoringTheoremScaleCorpusManifest.from_bytes(
                payload,
                self.target,
                plan=self.plan,
            ),
            self.corpus,
        )
        self.assertEqual(payload, canonical_json_bytes(json.loads(payload)))

        with self.assertRaisesRegex(
            TotalColoringTheoremScaleCorpusError,
            "canonical JSON",
        ):
            TotalColoringTheoremScaleCorpusManifest.from_bytes(
                payload + b"\n",
                self.target,
                plan=self.plan,
            )
        duplicate = payload.replace(
            b'{"authority_effect":"none",',
            b'{"authority_effect":"none","authority_effect":"none",',
            1,
        )
        with self.assertRaisesRegex(
            TotalColoringTheoremScaleCorpusError,
            "duplicate",
        ):
            TotalColoringTheoremScaleCorpusManifest.from_bytes(
                duplicate,
                self.target,
                plan=self.plan,
            )

    def test_manifest_tampering_and_cross_wiring_fail_closed(self) -> None:
        raw = json.loads(self.corpus.to_bytes())
        raw["records"][0]["graph_payload_digest"] = sha256_digest(b"another graph")
        with self.assertRaisesRegex(
            TotalColoringTheoremScaleCorpusError,
            "bindings differ|exact target-owned corpus",
        ):
            TotalColoringTheoremScaleCorpusManifest.from_bytes(
                canonical_json_bytes(raw),
                self.target,
                plan=self.plan,
            )

        changed_target = canonical_json_bytes({"changed": True})
        with self.assertRaisesRegex(
            TotalColoringTheoremScaleCorpusError,
            "frozen theorem-scale target",
        ):
            build_total_coloring_theorem_scale_corpus(changed_target)
        other_plan = replace(
            self.plan,
            target_snapshot_digest=sha256_digest(b"cross-wired target"),
        )
        with self.assertRaisesRegex(
            TotalColoringTheoremScaleCorpusError,
            "exact target-owned plan",
        ):
            build_total_coloring_theorem_scale_corpus(
                self.target,
                plan=other_plan,
            )


if __name__ == "__main__":
    unittest.main()
