from __future__ import annotations

import ast
from dataclasses import replace
import json
from pathlib import Path, PurePosixPath
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.journal import ResearchStopReason
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_spider_research.adaptive_wire import (
    SPIDER_SEARCH_EXHAUSTED,
    SPIDER_SEARCH_FOUND,
    SPIDER_SEARCH_NODE_LIMIT,
)
from proofgraph_spider_research.end_to_end_search import (
    CANONICAL_RETAINED_SOURCE_MANIFEST,
    RetainedSpiderSourceEntry,
    RetainedSpiderSourceManifest,
    SpiderEndToEndSearchError,
    SpiderFoundEvidenceMetadata,
    build_spider_frontier_report,
    compose_spider_sweep_and_patterns,
    load_retained_spider_sources,
    load_retained_spider_sources_from_store,
)
from proofgraph_spider_research.frontier_workbench import SpiderFrontierPlan
from proofgraph_spider_research.patterns import (
    CHALLENGE_NEXT_LAYER,
    SpiderPatternSynthesis,
    synthesize_spider_patterns,
)
from proofgraph_spider_research.single_wire import (
    InProcessSpiderSearchObservation,
)
from proofgraph_spider_research.sweep import (
    SpiderSweepCorpus,
    SpiderSweepSource,
    exact_six_arm_edge_layer,
)


ROOT = Path(__file__).resolve().parents[1]
POST_RETRY_CORPUS_DIGEST = (
    "sha256:ee7f659790bedc89a0462b9bc6c417aa71b698cb32428cf7492f56d4fba34887"
)
POST_RETRY_SYNTHESIS_DIGEST = (
    "sha256:8ff995c83ed3e70575f827851b1aa50329096c7d7fbbb90be451e2aa5cc3e879"
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("ascii"))


def _claims(plan: SpiderFrontierPlan) -> dict[str, str]:
    return {
        target.payload_digest: _digest(f"claim-{target.payload_digest}")
        for target in plan.targets
    }


def _observation(
    plan: SpiderFrontierPlan,
    target_digest: str,
    status: str,
    *,
    nodes_visited: int,
) -> InProcessSpiderSearchObservation:
    return InProcessSpiderSearchObservation(
        instance_payload_digest=target_digest,
        node_limit=plan.node_limit,
        nodes_visited=nodes_visited,
        status=status,
        certificate_payload_digest=(
            _digest(f"certificate-{target_digest}")
            if status == SPIDER_SEARCH_FOUND
            else None
        ),
    )


def _evidence(
    observation: InProcessSpiderSearchObservation,
) -> SpiderFoundEvidenceMetadata:
    assert observation.certificate_payload_digest is not None
    return SpiderFoundEvidenceMetadata(
        artifact_digest=_digest(
            f"artifact-{observation.instance_payload_digest}"
        ),
        certificate_payload_digest=observation.certificate_payload_digest,
        edge_digest=_digest(f"edge-{observation.instance_payload_digest}"),
    )


class _ReadOverrideStore(FilesystemContentAddressedStore):
    """Test store that can model a dishonest or swapped CAS read."""

    def __init__(self, root: Path) -> None:
        super().__init__(root)
        self.read_overrides: dict[str, bytes] = {}

    def get(self, content_id: str) -> bytes:
        if content_id in self.read_overrides:
            return self.read_overrides[content_id]
        return super().get(content_id)


class RetainedSpiderSourceManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.manifest = CANONICAL_RETAINED_SOURCE_MANIFEST
        cls.sources = load_retained_spider_sources(ROOT)

    def test_manifest_is_canonical_fixed_and_reopenable(self) -> None:
        payload = self.manifest.to_bytes()
        self.assertEqual(
            RetainedSpiderSourceManifest.from_bytes(payload), self.manifest
        )
        self.assertEqual(canonical_json_bytes(json.loads(payload)), payload)
        self.assertEqual(
            tuple(item.source_id for item in self.manifest.sources),
            ("exact16", "exact17", "exact18", "exact19", "exact20", "retry20"),
        )
        self.assertEqual(tuple(item.edge_count for item in self.manifest.sources),
                         (16, 17, 18, 19, 20, 20))
        self.assertEqual(len(self.sources), 6)
        self.assertEqual(
            tuple(len(source.plan.targets) for source in self.sources),
            (5, 7, 11, 14, 20, 2),
        )

        reopened = self.manifest.load(ROOT)
        self.assertEqual(
            tuple(
                (source.plan.to_bytes(), source.report_payload)
                for source in reopened
            ),
            tuple(
                (source.plan.to_bytes(), source.report_payload)
                for source in self.sources
            ),
        )

    def test_manifest_digests_cover_normalized_consumer_bytes(self) -> None:
        for entry, source in zip(
            self.manifest.sources, self.sources, strict=True
        ):
            with self.subTest(source_id=entry.source_id):
                plan_raw = (ROOT / entry.plan_path).read_bytes()
                report_raw = (ROOT / entry.report_path).read_bytes()
                self.assertTrue(plan_raw.endswith(b"\n"))
                self.assertFalse(plan_raw.endswith(b"\n\n"))
                self.assertTrue(report_raw.endswith(b"\n"))
                self.assertFalse(report_raw.endswith(b"\n\n"))
                plan_body = plan_raw[:-1]
                report_body = report_raw[:-1]
                self.assertEqual(source.plan.to_bytes(), plan_body)
                self.assertEqual(source.report_payload, report_body)
                self.assertEqual(
                    sha256_digest(plan_body), entry.plan_payload_digest
                )
                self.assertEqual(
                    sha256_digest(report_body), entry.report_payload_digest
                )
                self.assertEqual(
                    SpiderFrontierPlan.from_bytes(plan_body), source.plan
                )
                self.assertEqual(
                    SpiderSweepSource.from_report_bytes(
                        source.plan, report_body
                    ),
                    source,
                )

    def test_manifest_rejects_path_digest_and_inventory_mutations(self) -> None:
        decoded = json.loads(self.manifest.to_bytes())
        unsafe = json.loads(self.manifest.to_bytes())
        unsafe["sources"][0]["plan_path"] = "../outside.json"
        changed_digest = json.loads(self.manifest.to_bytes())
        changed_digest["sources"][0]["plan_payload_digest"] = _digest("changed")
        reversed_sources = {**decoded, "sources": list(reversed(decoded["sources"]))}
        for mutation in (unsafe, changed_digest, reversed_sources):
            with self.subTest(mutation=mutation):
                with self.assertRaises(SpiderEndToEndSearchError):
                    RetainedSpiderSourceManifest.from_bytes(
                        canonical_json_bytes(mutation)
                    )
        with self.assertRaises(SpiderEndToEndSearchError):
            RetainedSpiderSourceManifest.from_bytes(self.manifest.to_bytes() + b"\n")
        with self.assertRaises(SpiderEndToEndSearchError):
            RetainedSpiderSourceEntry(
                source_id="exact16",
                edge_count=16,
                plan_path="benchmarks/poc/../escape.json",
                plan_payload_digest=_digest("plan"),
                report_path="benchmarks/poc/report.json",
                report_payload_digest=_digest("report"),
            )

    def test_loading_rejects_canonical_content_tampering(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-retained-source-tamper-"
        ) as temporary:
            temporary_root = Path(temporary)
            for entry in self.manifest.sources:
                for relative in (entry.plan_path, entry.report_path):
                    source = ROOT / relative
                    destination = temporary_root.joinpath(
                        *PurePosixPath(relative).parts
                    )
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_bytes(source.read_bytes())
            first = self.manifest.sources[0]
            plan_path = temporary_root.joinpath(
                *PurePosixPath(first.plan_path).parts
            )
            plan = json.loads(plan_path.read_bytes())
            plan["node_limit"] += 1
            plan_path.write_bytes(canonical_json_bytes(plan) + b"\n")
            with self.assertRaisesRegex(
                SpiderEndToEndSearchError, "plan payload digest changed"
            ):
                self.manifest.load(temporary_root)

    def _populate_store(
        self,
        store: FilesystemContentAddressedStore,
        *,
        omit_digest: str | None = None,
    ) -> None:
        payloads = (
            (self.manifest.payload_digest, self.manifest.to_bytes()),
            *(
                pair
                for source in self.sources
                for pair in (
                    (source.plan.payload_digest, source.plan.to_bytes()),
                    (source.report_payload_digest, source.report_payload),
                )
            ),
        )
        for digest, payload in payloads:
            if digest != omit_digest:
                store.put(payload, expected_id=digest)

    def test_cas_reopen_uses_exact_committed_bytes(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-retained-source-cas-"
        ) as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "store")
            self._populate_store(store)
            reopened = load_retained_spider_sources_from_store(store)

        self.assertEqual(
            tuple(
                (source.plan.to_bytes(), source.report_payload)
                for source in reopened
            ),
            tuple(
                (source.plan.to_bytes(), source.report_payload)
                for source in self.sources
            ),
        )

    def test_cas_reopen_fails_closed_when_one_retained_blob_is_missing(
        self,
    ) -> None:
        missing = self.manifest.sources[-1].report_payload_digest
        with tempfile.TemporaryDirectory(
            prefix="proofgraph-retained-source-cas-missing-"
        ) as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "store")
            self._populate_store(store, omit_digest=missing)
            with self.assertRaisesRegex(
                SpiderEndToEndSearchError,
                "unavailable from the content-addressed store",
            ):
                load_retained_spider_sources_from_store(store)

    def test_cas_reopen_rejects_tampered_manifest_and_swapped_source_bytes(
        self,
    ) -> None:
        first, second = self.sources[:2]
        substitutions = (
            (self.manifest.payload_digest, b"{}"),
            (first.plan.payload_digest, second.plan.to_bytes()),
            (first.report_payload_digest, second.report_payload),
        )
        for overridden_digest, wrong_payload in substitutions:
            with self.subTest(overridden_digest=overridden_digest):
                with tempfile.TemporaryDirectory(
                    prefix="proofgraph-retained-source-cas-swapped-"
                ) as temporary:
                    store = _ReadOverrideStore(Path(temporary) / "store")
                    self._populate_store(store)
                    store.read_overrides[overridden_digest] = wrong_payload
                    with self.assertRaisesRegex(
                        SpiderEndToEndSearchError,
                        "content-addressed payload digest changed",
                    ):
                        load_retained_spider_sources_from_store(store)


class SpiderFrontierReportBuilderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.plan = SpiderFrontierPlan(
            experiment_id="proofgraph.spiders.research.end-to-end-search-test/1",
            classification="synthetic-nonauthoritative-search-test",
            targets=exact_six_arm_edge_layer(16),
            node_limit=10,
        )
        self.targets = self.plan.ordered_targets
        self.claims = _claims(self.plan)
        self.found = _observation(
            self.plan,
            self.targets[0].payload_digest,
            SPIDER_SEARCH_FOUND,
            nodes_visited=3,
        )
        self.at_limit = _observation(
            self.plan,
            self.targets[1].payload_digest,
            SPIDER_SEARCH_NODE_LIMIT,
            nodes_visited=10,
        )
        self.exhausted = _observation(
            self.plan,
            self.targets[2].payload_digest,
            SPIDER_SEARCH_EXHAUSTED,
            nodes_visited=4,
        )

    def _partial_report(self) -> dict[str, object]:
        return build_spider_frontier_report(
            self.plan,
            root_question_digest=_digest("root-question"),
            target_claim_digests=self.claims,
            observations=(self.exhausted, self.found, self.at_limit),
            found_evidence={
                self.found.instance_payload_digest: _evidence(self.found)
            },
            failed_target_digests=(self.targets[3].payload_digest,),
            stop_reason=ResearchStopReason.ERROR,
        )

    def test_builder_preserves_all_five_outcomes_honestly(self) -> None:
        report = self._partial_report()
        source = SpiderSweepSource.from_report(self.plan, report)
        profiles = report["profiles"]
        self.assertIsInstance(profiles, list)
        assert isinstance(profiles, list)
        self.assertEqual(
            [profile["outcome"] for profile in profiles],
            ["found", "node_limit", "exhausted", "failed", "not_attempted"],
        )
        self.assertEqual(
            [profile["nodes_visited"] for profile in profiles],
            [3, 10, 4, None, None],
        )
        self.assertEqual(
            [profile["was_attempted"] for profile in profiles],
            [True, True, True, True, False],
        )
        self.assertIsNotNone(profiles[0]["evidence"])
        self.assertTrue(
            all(profile["evidence"] is None for profile in profiles[1:])
        )
        self.assertEqual(report["checked_instance_count"], 1)
        self.assertEqual(report["completed_steps"], 4)
        self.assertEqual(report["failed_steps"], 3)
        self.assertEqual(report["inconclusive_count"], 2)
        self.assertFalse(report["protocol_completed"])
        self.assertEqual(report["stop_reason"], "error")
        self.assertFalse(report["negative_evidence_created"])

        corpus = SpiderSweepCorpus.from_sources((source,))
        self.assertEqual(corpus.report()["total_attempt_count"], 4)
        self.assertEqual(corpus.report()["checked_positive_attempt_count"], 1)
        self.assertFalse(corpus.report()["negative_evidence_created"])

    def test_report_bytes_are_deterministic_across_input_mapping_order(self) -> None:
        first = self._partial_report()
        second = build_spider_frontier_report(
            self.plan,
            root_question_digest=_digest("root-question"),
            target_claim_digests=dict(reversed(tuple(self.claims.items()))),
            observations=(self.at_limit, self.found, self.exhausted),
            found_evidence={
                self.found.instance_payload_digest: _evidence(self.found)
            },
            failed_target_digests=(self.targets[3].payload_digest,),
            stop_reason="error",
        )
        self.assertEqual(canonical_json_bytes(first), canonical_json_bytes(second))

    def test_all_observed_no_actions_is_protocol_complete(self) -> None:
        remaining = tuple(
            _observation(
                self.plan,
                target.payload_digest,
                SPIDER_SEARCH_FOUND,
                nodes_visited=ordinal + 1,
            )
            for ordinal, target in enumerate(self.targets[3:])
        )
        observations = (self.found, self.at_limit, self.exhausted, *remaining)
        found_evidence = {
            observation.instance_payload_digest: _evidence(observation)
            for observation in observations
            if observation.status == SPIDER_SEARCH_FOUND
        }
        report = build_spider_frontier_report(
            self.plan,
            root_question_digest=_digest("complete-root-question"),
            target_claim_digests=self.claims,
            observations=observations,
            found_evidence=found_evidence,
            stop_reason=ResearchStopReason.NO_ACTIONS,
        )
        SpiderSweepSource.from_report(self.plan, report)
        self.assertTrue(report["protocol_completed"])
        self.assertEqual(report["completed_steps"], len(self.plan.targets))
        self.assertEqual(report["checked_instance_count"], 3)
        self.assertEqual(report["failed_steps"], 2)
        self.assertEqual(report["inconclusive_count"], 2)

    def test_builder_rejects_incomplete_or_cross_bound_inputs(self) -> None:
        common = {
            "root_question_digest": _digest("root-question"),
            "target_claim_digests": self.claims,
            "observations": (self.found,),
            "found_evidence": {
                self.found.instance_payload_digest: _evidence(self.found)
            },
            "stop_reason": ResearchStopReason.ERROR,
        }

        missing_claim = dict(self.claims)
        missing_claim.pop(next(iter(missing_claim)))
        with self.assertRaisesRegex(
            SpiderEndToEndSearchError, "cover the plan exactly"
        ):
            build_spider_frontier_report(
                self.plan, **{**common, "target_claim_digests": missing_claim}
            )

        wrong_limit = replace(self.found, node_limit=11)
        with self.assertRaisesRegex(
            SpiderEndToEndSearchError, "node limit differs"
        ):
            build_spider_frontier_report(
                self.plan, **{**common, "observations": (wrong_limit,)}
            )

        wrong_evidence = replace(
            _evidence(self.found),
            certificate_payload_digest=_digest("different-certificate"),
        )
        with self.assertRaisesRegex(
            SpiderEndToEndSearchError, "certificate differs"
        ):
            build_spider_frontier_report(
                self.plan,
                **{
                    **common,
                    "found_evidence": {
                        self.found.instance_payload_digest: wrong_evidence
                    },
                },
            )

        with self.assertRaisesRegex(
            SpiderEndToEndSearchError, "both observed and failed"
        ):
            build_spider_frontier_report(
                self.plan,
                **{
                    **common,
                    "failed_target_digests": (
                        self.found.instance_payload_digest,
                    ),
                },
            )
        with self.assertRaisesRegex(
            SpiderEndToEndSearchError, "stop reason is unsupported"
        ):
            build_spider_frontier_report(
                self.plan, **{**common, "stop_reason": "invented-stop"}
            )


class SpiderEndToEndCompositionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sources = load_retained_spider_sources(ROOT)

    def test_post_retry_corpus_and_synthesis_match_retained_identities(self) -> None:
        composition = compose_spider_sweep_and_patterns(
            self.sources[:-1], self.sources[-1]
        )
        expected_corpus = SpiderSweepCorpus.from_sources(self.sources)
        expected_synthesis = synthesize_spider_patterns(expected_corpus)
        self.assertEqual(composition.corpus.payload, expected_corpus.payload)
        self.assertEqual(
            composition.synthesis.to_bytes(), expected_synthesis.to_bytes()
        )
        self.assertEqual(composition.corpus.payload_digest, POST_RETRY_CORPUS_DIGEST)
        self.assertEqual(
            composition.synthesis.payload_digest,
            POST_RETRY_SYNTHESIS_DIGEST,
        )
        self.assertEqual(composition.synthesis.challenge_kind, CHALLENGE_NEXT_LAYER)
        self.assertEqual(composition.synthesis.next_complete_layer_edge_count, 21)
        self.assertEqual(len(composition.synthesis.candidates), 12)
        self.assertEqual(len(composition.synthesis.targets), 26)

        self.assertEqual(
            SpiderSweepCorpus.from_report_bytes(composition.corpus.payload),
            composition.corpus,
        )
        self.assertEqual(
            SpiderPatternSynthesis.from_bytes(composition.synthesis.to_bytes()),
            composition.synthesis,
        )

    def test_composition_is_order_independent_and_rejects_duplicate(self) -> None:
        retained = (
            self.sources[4],
            self.sources[2],
            self.sources[0],
            self.sources[3],
            self.sources[1],
        )
        composition = compose_spider_sweep_and_patterns(
            retained, self.sources[-1]
        )
        self.assertEqual(composition.corpus.payload_digest, POST_RETRY_CORPUS_DIGEST)
        self.assertEqual(
            composition.synthesis.payload_digest,
            POST_RETRY_SYNTHESIS_DIGEST,
        )
        with self.assertRaises(SpiderEndToEndSearchError):
            compose_spider_sweep_and_patterns(
                (self.sources[0],), self.sources[0]
            )

    def test_module_contains_no_search_or_nested_campaign_call(self) -> None:
        module = (
            ROOT
            / "src"
            / "proofgraph_spider_research"
            / "end_to_end_search.py"
        )
        tree = ast.parse(module.read_text(encoding="utf-8"), filename=str(module))
        imported_names = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            for alias in node.names
        }
        called_names = {
            node.func.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        } | {
            node.func.attr
            for node in ast.walk(tree)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
        }
        forbidden = {
            "ResearchCampaignRunner",
            "run_spider_frontier_workbench",
            "search_graceful_spider",
        }
        self.assertTrue(forbidden.isdisjoint(imported_names))
        self.assertTrue(forbidden.isdisjoint(called_names))


if __name__ == "__main__":
    unittest.main()
