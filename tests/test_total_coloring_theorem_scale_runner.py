from __future__ import annotations

from itertools import islice, permutations
import json
from pathlib import Path
import tempfile
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.ledger import SQLiteLedger
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_graphs.models import SimpleGraph
from proofgraph_research.journal import ResearchJournal
from proofgraph_target_pilots.models import TotalColoringCertificate
from proofgraph_target_pilots.research import (
    build_total_coloring_task,
    check_total_coloring_candidate,
    derive_recoloring_handoff,
    derive_total_coloring_partial_coloring_projection,
)
from proofgraph_target_pilots.theorem_scale_plan import (
    WAVE_A,
    WAVE_B,
    WAVE_C,
    build_total_coloring_theorem_scale_plan,
    materialize_total_coloring_wave_runner_payload,
    resolve_total_coloring_wave,
)
from proofgraph_target_pilots.theorem_scale_runner import (
    TotalColoringTheoremScaleRunnerError,
    TotalColoringTheoremScaleWaveReport,
    prepare_total_coloring_theorem_scale_wave,
    run_total_coloring_theorem_scale_fixture_wave,
)
from proofgraph_target_pilots.theorem import (
    LEMMA_STAGE,
    SKEPTIC_STAGE,
    TOTAL_COLORING_LEMMA_ACTION_KIND,
    TOTAL_COLORING_SKEPTIC_ACTION_KIND,
    TotalColoringLemmaTask,
    TotalColoringSkepticTask,
    total_coloring_theorem_output_role_specs,
)


REPOSITORY = Path(__file__).resolve().parent.parent


def _target() -> bytes:
    return (
        REPOSITORY / "problems/total_coloring_delta6_pilot/target.json"
    ).read_bytes()[:-1]


def _star() -> SimpleGraph:
    return SimpleGraph(
        vertex_count=7, edges=tuple((0, leaf) for leaf in range(1, 7))
    )


def _wave_a_bindings(plan, store):  # type: ignore[no-untyped-def]
    graph = _star()
    base_colors = (0, 7, 7, 7, 7, 7, 7, 1, 2, 3, 4, 5, 6)
    rows = []
    for campaign, permutation in zip(
        plan.wave(WAVE_A).campaigns,
        islice(permutations(range(8)), 12),
    ):
        colors = tuple(permutation[color] for color in base_colors)
        certificate = TotalColoringCertificate(
            graph_payload_digest=graph.payload_digest,
            vertex_colors=colors[:7],
            edge_colors=colors[7:],
        )
        task = build_total_coloring_task(_target(), graph)
        checked = check_total_coloring_candidate(
            task, _target(), graph, certificate.to_bytes()
        )
        handoff = derive_recoloring_handoff(
            checked, graph, certificate.to_bytes()
        )
        configuration = handoff.local_extension_obligations[0].configuration
        projection = derive_total_coloring_partial_coloring_projection(
            graph, certificate, configuration
        )
        payload_by_role = {
            "distinguished-configuration": configuration.to_bytes(),
            "graph": graph.to_bytes(),
            "partial-total-coloring": projection.to_bytes(),
            "target-snapshot": _target(),
        }
        for source_wave, campaign_id, role, media in plan.wave(
            WAVE_A
        ).required_artifacts:
            if campaign_id != campaign.campaign_id:
                continue
            rows.append(
                (
                    source_wave,
                    campaign_id,
                    role,
                    media,
                    store.put(payload_by_role[role]),
                )
            )
    return tuple(sorted(rows))


def _downstream_bindings(plan, wave_id, prior_wave_id, report):  # type: ignore[no-untyped-def]
    index = {
        (prior_wave_id, campaign_id, role): (media, digest)
        for campaign_id, role, media, digest in report.output_index
    }
    return tuple(
        (
            source_wave,
            campaign_id,
            role,
            media,
            index[(source_wave, campaign_id, role)][1],
        )
        for source_wave, campaign_id, role, media in plan.wave(
            wave_id
        ).required_artifacts
    )


def _synthesis_source_maps(synthesis_plan):  # type: ignore[no-untyped-def]
    prefix = "Analyze this exact predecessor source map without changing any identity: "
    rows = []
    for question in synthesis_plan.required_synthesis_questions:
        if not question.startswith(prefix):
            continue
        encoded = question.removeprefix(prefix)
        row = json.loads(encoded)
        if canonical_json_bytes(row).decode("utf-8") != encoded:
            raise AssertionError("synthesis source map is not canonical JSON")
        rows.append(row)
    return tuple(rows)


def _swap_role_digests(bindings, role, first, second):  # type: ignore[no-untyped-def]
    by_campaign = {
        campaign: digest
        for _wave, campaign, candidate_role, _media, digest in bindings
        if candidate_role == role and campaign in {first, second}
    }
    if set(by_campaign) != {first, second}:
        raise AssertionError("crosswire fixture cannot find both source bindings")
    return tuple(
        (
            wave,
            campaign,
            candidate_role,
            media,
            by_campaign[second if campaign == first else first]
            if candidate_role == role and campaign in {first, second}
            else digest,
        )
        for wave, campaign, candidate_role, media, digest in bindings
    )


class TotalColoringTheoremScaleRunnerTests(unittest.TestCase):
    def test_wave_a_route_descriptors_use_exact_worker_output_roles(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = FilesystemContentAddressedStore(Path(directory) / "objects")
            plan = build_total_coloring_theorem_scale_plan(_target())
            resolution = resolve_total_coloring_wave(
                plan, WAVE_A, _wave_a_bindings(plan, store)
            )
            prepared = prepare_total_coloring_theorem_scale_wave(
                plan=plan,
                resolution=resolution,
                runner_payload=materialize_total_coloring_wave_runner_payload(
                    plan, resolution
                ),
                store=store,
                fixture=True,
            )

        descriptors = {item.stage_id: item for item in prepared.route_descriptors}
        expected = {
            "lemma-proposal": total_coloring_theorem_output_role_specs(LEMMA_STAGE),
            "skeptic-review": total_coloring_theorem_output_role_specs(SKEPTIC_STAGE),
        }
        for stage_id, specs in expected.items():
            self.assertEqual(
                descriptors[stage_id].output_roles,
                tuple((spec.role, spec.media_types[0]) for spec in specs),
            )

    def test_full_no_model_a_b_c_execution_is_causal_and_bounded(self) -> None:
        plan = build_total_coloring_theorem_scale_plan(_target())
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            store = FilesystemContentAddressedStore(root / "objects")
            ledger = SQLiteLedger(root / "journal.sqlite3")
            self.addCleanup(ledger.close)
            journal = ResearchJournal(ledger, store)

            resolution_a = resolve_total_coloring_wave(
                plan, WAVE_A, _wave_a_bindings(plan, store)
            )
            prepared_a = prepare_total_coloring_theorem_scale_wave(
                plan=plan,
                resolution=resolution_a,
                runner_payload=materialize_total_coloring_wave_runner_payload(
                    plan, resolution_a
                ),
                store=store,
                fixture=True,
            )
            self.assertEqual(len(prepared_a.slots), 12)
            self.assertEqual(len(prepared_a.worker_capability_partition), 4)
            self.assertTrue(
                all(
                    routes == prepared_a.route_inventory
                    for _slot, routes in prepared_a.worker_capability_partition
                )
            )
            prepared_a.verify_bootstrap_payload(prepared_a.bootstrap_payload())
            bootstrap_raw = json.loads(prepared_a.bootstrap_payload())
            self.assertNotIn("live_launch_permit_digest", bootstrap_raw)
            self.assertNotIn("live_readiness_report_digest", bootstrap_raw)
            report_a, results_a = run_total_coloring_theorem_scale_fixture_wave(
                prepared_a, journal
            )
            self.assertEqual(report_a.outcome, "success")
            self.assertTrue(report_a.promotion_passed)
            self.assertEqual(len(results_a), 12)
            self.assertEqual(len(report_a.output_index), 48)
            self.assertEqual(report_a.model_actions, 24)
            campaign_id_by_digest = dict(prepared_a.campaign_ids_by_digest)
            obligation_by_id = {
                item.obligation_id: item for item in plan.obligations
            }
            focused_objectives = set()
            for result in results_a:
                campaign_id = campaign_id_by_digest[result.spec.campaign_digest]
                obligation = obligation_by_id[campaign_id]
                model_actions = tuple(
                    journal.load_proposed_action(binding.action_digest)
                    for binding in result.state.completed_actions
                    if binding.action_kind
                    in {
                        TOTAL_COLORING_LEMMA_ACTION_KIND,
                        TOTAL_COLORING_SKEPTIC_ACTION_KIND,
                    }
                )
                self.assertEqual(len(model_actions), 2)
                for action in model_actions:
                    task_type = (
                        TotalColoringLemmaTask
                        if action.binding.action_kind
                        == TOTAL_COLORING_LEMMA_ACTION_KIND
                        else TotalColoringSkepticTask
                    )
                    task = task_type.from_bytes(
                        store.get(action.envelope.target_digest)
                    )
                    self.assertEqual(task.schema_version, 3)
                    self.assertEqual(
                        task.campaign_objective, obligation.objective
                    )
                    self.assertEqual(
                        task.configuration_kind_focus,
                        obligation.configuration_kind,
                    )
                    self.assertIn(
                        obligation.objective, action.envelope.instruction
                    )
                    self.assertIn(
                        obligation.configuration_kind,
                        action.envelope.instruction,
                    )
                focused_objectives.add(obligation.objective)
            self.assertEqual(
                focused_objectives,
                {item.objective for item in plan.obligations},
            )
            self.assertEqual(
                TotalColoringTheoremScaleWaveReport.from_bytes(
                    report_a.to_bytes()
                ),
                report_a,
            )
            self.assertTrue(store.contains(report_a.payload_digest))

            bindings_b = _downstream_bindings(plan, WAVE_B, WAVE_A, report_a)
            crosswired_b = resolve_total_coloring_wave(
                plan,
                WAVE_B,
                _swap_role_digests(
                    bindings_b,
                    "lemma-candidate",
                    "a-alt-fan-endpoint-kempe",
                    "a-alt-fan-overlap-pressure",
                ),
            )
            with self.assertRaisesRegex(
                TotalColoringTheoremScaleRunnerError, "causally cross-wired"
            ):
                prepare_total_coloring_theorem_scale_wave(
                    plan=plan,
                    resolution=crosswired_b,
                    runner_payload=materialize_total_coloring_wave_runner_payload(
                        plan, crosswired_b
                    ),
                    store=store,
                    fixture=True,
                    prior_model_actions=report_a.aggregate_model_actions,
                )

            resolution_b = resolve_total_coloring_wave(
                plan,
                WAVE_B,
                bindings_b,
            )
            prepared_b = prepare_total_coloring_theorem_scale_wave(
                plan=plan,
                resolution=resolution_b,
                runner_payload=materialize_total_coloring_wave_runner_payload(
                    plan, resolution_b
                ),
                store=store,
                fixture=True,
                prior_model_actions=report_a.aggregate_model_actions,
            )
            campaign_b_by_digest = dict(prepared_b.campaign_ids_by_digest)
            obligation_by_id = {
                item.obligation_id: item for item in plan.obligations
            }
            resolution_b_index = {
                (wave, campaign, role, media): digest
                for wave, campaign, role, media, digest in resolution_b.bindings
            }
            for slot in prepared_b.slots:
                campaign_id = campaign_b_by_digest[slot.campaign_digest]
                blueprint = next(
                    item
                    for item in plan.wave(WAVE_B).campaigns
                    if item.campaign_id == campaign_id
                )
                source_maps = _synthesis_source_maps(slot.adapter.seed.plan)
                self.assertEqual(
                    tuple(item["source_campaign_id"] for item in source_maps),
                    blueprint.source_campaign_ids,
                )
                for source_map in source_maps:
                    source_id = source_map["source_campaign_id"]
                    obligation = obligation_by_id[source_id]
                    self.assertEqual(
                        source_map["configuration_kind"],
                        obligation.configuration_kind,
                    )
                    self.assertEqual(
                        source_map["source_objective"], obligation.objective
                    )
                    self.assertEqual(
                        source_map["imports"],
                        [
                            {
                                "media_type": media,
                                "payload_digest": resolution_b_index[
                                    (wave, source, role, media)
                                ],
                                "role": role,
                            }
                            for wave, source, role, media in blueprint.required_artifacts
                            if source == source_id
                        ],
                    )
            report_b, results_b = run_total_coloring_theorem_scale_fixture_wave(
                prepared_b, journal
            )
            self.assertEqual(report_b.outcome, "success")
            self.assertTrue(report_b.promotion_passed)
            self.assertEqual(len(results_b), 3)
            self.assertEqual(len(report_b.output_index), 12)
            self.assertEqual(report_b.model_actions, 12)

            bindings_c = _downstream_bindings(plan, WAVE_C, WAVE_B, report_b)
            crosswired_c = resolve_total_coloring_wave(
                plan,
                WAVE_C,
                _swap_role_digests(
                    bindings_c,
                    "revised-synthesis",
                    "b-alternating-fan-synthesis",
                    "b-direct-extension-synthesis",
                ),
            )
            with self.assertRaisesRegex(
                TotalColoringTheoremScaleRunnerError, "causally cross-wired"
            ):
                prepare_total_coloring_theorem_scale_wave(
                    plan=plan,
                    resolution=crosswired_c,
                    runner_payload=materialize_total_coloring_wave_runner_payload(
                        plan, crosswired_c
                    ),
                    store=store,
                    fixture=True,
                    prior_model_actions=report_b.aggregate_model_actions,
                )

            resolution_c = resolve_total_coloring_wave(
                plan,
                WAVE_C,
                bindings_c,
            )
            prepared_c = prepare_total_coloring_theorem_scale_wave(
                plan=plan,
                resolution=resolution_c,
                runner_payload=materialize_total_coloring_wave_runner_payload(
                    plan, resolution_c
                ),
                store=store,
                fixture=True,
                prior_model_actions=report_b.aggregate_model_actions,
            )
            global_plan = prepared_c.slots[0].adapter.seed.plan
            global_maps = _synthesis_source_maps(global_plan)
            global_blueprint = plan.wave(WAVE_C).campaigns[0]
            self.assertEqual(
                tuple(item["source_campaign_id"] for item in global_maps),
                global_blueprint.source_campaign_ids,
            )
            self.assertTrue(
                all("configuration_kind" not in item for item in global_maps)
            )
            prior_b = {
                item.campaign_id: item for item in plan.wave(WAVE_B).campaigns
            }
            for source_map in global_maps:
                self.assertEqual(
                    source_map["source_objective"],
                    prior_b[source_map["source_campaign_id"]].objective,
                )
            report_c, results_c = run_total_coloring_theorem_scale_fixture_wave(
                prepared_c, journal
            )
            self.assertEqual(report_c.outcome, "success")
            self.assertTrue(report_c.promotion_passed)
            self.assertEqual(len(results_c), 1)
            self.assertEqual(len(report_c.output_index), 4)
            self.assertEqual(report_c.model_actions, 4)
            self.assertEqual(report_c.aggregate_model_actions, 40)
            self.assertEqual(
                {role for _campaign, role, _media, _digest in report_c.output_index},
                {
                    "critic-one-report",
                    "critic-two-report",
                    "reduction-architecture",
                    "revised-reduction-architecture",
                },
            )

    def test_missing_cas_input_and_tampered_report_fail_closed(self) -> None:
        plan = build_total_coloring_theorem_scale_plan(_target())
        with tempfile.TemporaryDirectory() as temporary:
            store = FilesystemContentAddressedStore(Path(temporary) / "objects")
            bindings = _wave_a_bindings(plan, store)
            resolution = resolve_total_coloring_wave(plan, WAVE_A, bindings)
            missing_store = FilesystemContentAddressedStore(
                Path(temporary) / "missing"
            )
            with self.assertRaisesRegex(
                TotalColoringTheoremScaleRunnerError, "bound CAS object is absent"
            ):
                prepare_total_coloring_theorem_scale_wave(
                    plan=plan,
                    resolution=resolution,
                    runner_payload=materialize_total_coloring_wave_runner_payload(
                        plan, resolution
                    ),
                    store=missing_store,
                    fixture=True,
                )

        raw = {
            "aggregate_model_actions": 0,
            "authority_effect": "proof",
            "bootstrap_manifest_digest": sha256_digest(b"bootstrap"),
            "campaigns": [],
            "closure_created": False,
            "elapsed_wall_time_ms": 0,
            "failure_reasons": [],
            "live_launch_permit_digest": None,
            "live_readiness_report_digest": None,
            "mathematical_authority": False,
            "model_actions": 0,
            "outcome": "success",
            "output_index": [],
            "profile": "proofgraph.targets/TotalColoringTheoremScaleWaveReport@1",
            "promotion_metrics": [],
            "promotion_passed": True,
            "schema_version": 1,
            "stop_rules": [],
            "theorem_scale_plan_digest": plan.payload_digest,
            "universal_coverage_claimed": False,
            "wave_id": WAVE_A,
            "wave_resolution_digest": sha256_digest(b"resolution"),
        }
        with self.assertRaisesRegex(
            TotalColoringTheoremScaleRunnerError, "authority"
        ):
            TotalColoringTheoremScaleWaveReport.from_bytes(
                canonical_json_bytes(raw)
            )


if __name__ == "__main__":
    unittest.main()
