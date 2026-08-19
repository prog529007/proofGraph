from __future__ import annotations

import ast
from dataclasses import replace
import json
from pathlib import Path
from types import MappingProxyType
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_spider_universal_round2 import (
    FIVE_ARM_LITERATURE_ROUTE,
    LITERATURE_SOURCE_ROLE,
    ONE_OUTLIER_ROUTE,
    RESIDUAL_CPQ_ROUTE,
    RESIDUAL_SOURCE_ROLE,
    ROUTE_TYPE_ORDER,
    SAFE_ZONE_EVEN_DIFFERENCES_ROUTE,
    SAFE_ZONE_EVEN_LABELS_ROUTE,
    SAFE_ZONE_ODD_DIFFERENCES_ROUTE,
    SAFE_ZONE_ODD_LABELS_ROUTE,
    SAFE_ZONE_SOURCE_ROLE,
    SOURCE_NODE_IDS,
    BaseCertificateDependency,
    ExceptionalBaseCertificate,
    FiveArmLiteratureComplementRoute,
    FrontierRoutingPlan,
    FrontierRoutingSchemaError,
    OneOutlierGracefulPathRoute,
    ResidualCPQConstructionRoute,
    SafeZoneExactRangeRoute,
    SourceSubmissionBinding,
    build_frontier_routing_plan,
    build_source_submission_binding,
    frontier_route_from_bytes,
)


ROOT = Path(__file__).resolve().parents[1]
SOURCE = (
    ROOT
    / "src"
    / "proofgraph_spider_universal_round2"
    / "frontier_routing.py"
)


def _digest(label: str) -> str:
    return sha256_digest(label.encode("ascii"))


def _plan() -> FrontierRoutingPlan:
    return build_frontier_routing_plan(
        parent_round2_snapshot_digest=_digest("round-two-snapshot"),
        safe_zone_submission_digest=_digest("safe-submission"),
        safe_zone_output_digests=tuple(
            _digest(f"safe-output-{index}") for index in range(6)
        ),
        literature_submission_digest=_digest("literature-submission"),
        literature_output_digests=(_digest("literature-primary-output"),),
        residual_submission_digest=_digest("residual-submission"),
        residual_output_digests=(_digest("residual-primary-output"),),
    )


class FrontierRoutingCanonicalTests(unittest.TestCase):
    def test_exact_plan_round_trip_digest_and_fixed_order(self) -> None:
        plan = _plan()
        payload = plan.to_bytes()
        self.assertEqual(payload, canonical_json_bytes(json.loads(payload)))
        self.assertEqual(plan.payload_digest, sha256_digest(payload))
        self.assertEqual(FrontierRoutingPlan.from_bytes(payload), plan)
        self.assertEqual(tuple(route.route_type for route in plan.routes), ROUTE_TYPE_ORDER)
        self.assertEqual(
            ROUTE_TYPE_ORDER,
            (
                SAFE_ZONE_EVEN_LABELS_ROUTE,
                SAFE_ZONE_EVEN_DIFFERENCES_ROUTE,
                SAFE_ZONE_ODD_LABELS_ROUTE,
                SAFE_ZONE_ODD_DIFFERENCES_ROUTE,
                FIVE_ARM_LITERATURE_ROUTE,
                RESIDUAL_CPQ_ROUTE,
                ONE_OUTLIER_ROUTE,
            ),
        )

        self.assertFalse(plan.authority)
        self.assertIsNone(plan.claim_status)
        self.assertFalse(plan.core_records_created)
        self.assertFalse(plan.eligible_for_execution)
        self.assertFalse(plan.constrains_worker_output)
        self.assertEqual(plan.orchestration_stage, "downstream-after-free-form-research")
        self.assertEqual(plan.proofgraph_records(), ())
        for item in (*plan.source_bindings, *plan.routes):
            self.assertFalse(item.authority)
            self.assertIsNone(item.claim_status)
            self.assertFalse(item.core_records_created)
            self.assertEqual(item.proofgraph_records(), ())
        for route in plan.routes:
            self.assertEqual(frontier_route_from_bytes(route.to_bytes()), route)
        dependency = plan.routes[6].base_certificate_dependency
        self.assertEqual(dependency.proofgraph_records(), ())
        for certificate in dependency.certificates:
            self.assertEqual(certificate.proofgraph_records(), ())

    def test_source_bindings_preserve_order_and_bind_every_route(self) -> None:
        plan = _plan()
        safe, literature, residual = plan.source_bindings
        self.assertEqual(
            tuple(item.source_role for item in plan.source_bindings),
            (
                SAFE_ZONE_SOURCE_ROLE,
                LITERATURE_SOURCE_ROLE,
                RESIDUAL_SOURCE_ROLE,
            ),
        )
        self.assertEqual(safe.output_payload_digests, tuple(_digest(f"safe-output-{index}") for index in range(6)))
        for binding in plan.source_bindings:
            self.assertEqual(binding.node_id, SOURCE_NODE_IDS[binding.source_role])
            self.assertEqual(
                binding.primary_output_payload_digest,
                binding.output_payload_digests[0],
            )

        expected_bindings = (
            safe,
            safe,
            safe,
            safe,
            literature,
            residual,
            residual,
        )
        for route, binding in zip(plan.routes, expected_bindings, strict=True):
            self.assertEqual(route.source_binding_role, binding.source_role)
            self.assertEqual(route.source_node_id, binding.node_id)
            self.assertEqual(route.source_binding_digest, binding.payload_digest)

    def test_source_roles_are_immutable_and_primary_is_explicit(self) -> None:
        self.assertIsInstance(SOURCE_NODE_IDS, MappingProxyType)
        with self.assertRaises(TypeError):
            SOURCE_NODE_IDS["attacker"] = "swapped-node"  # type: ignore[index]

        outputs = (_digest("first"), _digest("second"))
        binding = build_source_submission_binding(
            source_role=SAFE_ZONE_SOURCE_ROLE,
            research_submission_digest=_digest("submission"),
            output_payload_digests=outputs,
            primary_output_payload_digest=outputs[0],
        )
        self.assertEqual(SourceSubmissionBinding.from_bytes(binding.to_bytes()), binding)
        with self.assertRaises(FrontierRoutingSchemaError):
            replace(binding, output_payload_digests=tuple(reversed(outputs)))
        with self.assertRaises(FrontierRoutingSchemaError):
            replace(binding, primary_output_payload_digest=outputs[1])
        with self.assertRaises(FrontierRoutingSchemaError):
            replace(binding, node_id=SOURCE_NODE_IDS[LITERATURE_SOURCE_ROLE])
        with self.assertRaises(FrontierRoutingSchemaError):
            replace(binding, output_payload_digests=[*outputs])  # type: ignore[arg-type]


class FrontierRoutingPredicateTests(unittest.TestCase):
    def test_four_safe_zone_exact_range_obligations_are_literal_and_complete(self) -> None:
        routes = _plan().routes[:4]
        self.assertTrue(all(type(route) is SafeZoneExactRangeRoute for route in routes))
        exact = tuple(
            (
                route.parity,
                route.obligation_kind,
                route.parity_hypothesis,
                route.candidate_term,
                route.exact_range_sequence,
                route.exact_range_start,
                route.exact_range_count,
            )
            for route in routes
        )
        self.assertEqual(
            exact,
            (
                (
                    "even",
                    "complementary-labels",
                    "spider.l5 = 2 * half",
                    "evenSafeZoneCandidate spider half",
                    "canonicalAssemblyLabels spider (evenSafeZoneCandidate spider half)",
                    "0",
                    "spider.vertexCount",
                ),
                (
                    "even",
                    "primary-differences",
                    "spider.l5 = 2 * half",
                    "evenSafeZoneCandidate spider half",
                    "canonicalPrimaryDifferences spider (evenSafeZoneCandidate spider half)",
                    "(residualFive spider).edgeCount + 1",
                    "spider.l5",
                ),
                (
                    "odd",
                    "complementary-labels",
                    "spider.l5 = 2 * half + 1",
                    "oddSafeZoneCandidate spider half",
                    "canonicalAssemblyLabels spider (oddSafeZoneCandidate spider half)",
                    "0",
                    "spider.vertexCount",
                ),
                (
                    "odd",
                    "primary-differences",
                    "spider.l5 = 2 * half + 1",
                    "oddSafeZoneCandidate spider half",
                    "canonicalPrimaryDifferences spider (oddSafeZoneCandidate spider half)",
                    "(residualFive spider).edgeCount + 1",
                    "spider.l5",
                ),
            ),
        )

    def test_literature_complement_is_the_exact_sorted_five_arm_predicate(self) -> None:
        route = _plan().routes[4]
        self.assertIs(type(route), FiveArmLiteratureComplementRoute)
        self.assertEqual(route.arm_variables, ("a0", "a1", "a2", "a3", "a4"))
        self.assertEqual(route.arm_count, 5)
        self.assertEqual(route.minimum_arm_length, 2)
        self.assertEqual(route.arm_order, "nondecreasing")
        self.assertEqual(
            route.base_domain_predicates,
            ("2 <= a0", "a0 <= a1", "a1 <= a2", "a2 <= a3", "a3 <= a4"),
        )
        self.assertEqual(
            route.frontier_predicates,
            ("a4 >= a0 + 2", "a3 >= 3"),
        )
        self.assertEqual(route.frontier_predicate, "a4 >= a0 + 2 and a3 >= 3")

    def test_general_cpq_and_sharper_outlier_routes_are_exact(self) -> None:
        cpq = _plan().routes[5]
        self.assertIs(type(cpq), ResidualCPQConstructionRoute)
        self.assertEqual(cpq.family_arms, ("2", "2", "2", "p", "q"))
        self.assertEqual(cpq.parameter_domain, "2 <= p <= q")
        self.assertEqual(cpq.construction_symbol, "C(p,q)")
        self.assertEqual(cpq.m_definition, "M = p + q + 6")
        self.assertEqual(cpq.n_definition, "n = p + q")
        self.assertEqual(cpq.uniform_short_arm_gadget, "[M,1];[M-2,2];[M-3,3]")
        self.assertEqual(cpq.remaining_label_set, "{4,5,...,n+2} union {n+5}")
        self.assertEqual(cpq.remaining_difference_set, "{1,2,...,n-1} union {n+1}")
        self.assertEqual(cpq.ordered_block_lengths, ("p", "q"))
        self.assertEqual(
            cpq.construction_requirement,
            "partition the remaining labels into ordered p- and q-blocks whose "
            "hub-started combined edge-difference multiset is the remaining difference set",
        )
        self.assertEqual(cpq.logical_strength, "sufficient-only-not-necessary")

        outlier = _plan().routes[6]
        self.assertIs(type(outlier), OneOutlierGracefulPathRoute)
        self.assertEqual(outlier.family_arms, ("2", "2", "2", "3", "q"))
        self.assertEqual((outlier.p, outlier.q_minimum), (3, 7))
        self.assertEqual(outlier.parameter_domain, "q >= 7")
        self.assertEqual(outlier.q_obligation_symbol, "Q(q)")
        self.assertEqual(outlier.sequence_name, "A=(a_1,...,a_q)")
        self.assertEqual(outlier.permutation_label_set, "{0,1,...,q-2} union {q+3}")
        self.assertEqual(outlier.first_entry, "a_1 = q-3")
        self.assertEqual(outlier.internal_difference_set, "{1,2,...,q-1}")
        self.assertEqual(
            outlier.obligation_predicate,
            "A permutes the permutation label set, has the prescribed first entry, "
            "and its consecutive absolute differences equal the internal difference set",
        )
        self.assertEqual(outlier.translated_label_offset, 5)

        dependency = outlier.base_certificate_dependency
        self.assertIs(type(dependency), BaseCertificateDependency)
        self.assertEqual(dependency.required_q_values, (3, 4, 5, 6))
        self.assertEqual(tuple(item.q for item in dependency.certificates), (3, 4, 5, 6))
        expected = {
            3: ((7, 11, 8), (5, 6, 4)),
            4: ((8, 12, 6), (5, 4, 7, 9)),
            5: ((9, 4, 5), (7, 13, 10, 6, 8)),
            6: ((10, 4, 5), (8, 6, 9, 14, 7, 11)),
        }
        self.assertEqual(
            {
                item.q: (item.length_three_arm_labels, item.length_q_arm_labels)
                for item in dependency.certificates
            },
            expected,
        )


class FrontierRoutingHostileTests(unittest.TestCase):
    def _mutated_plan(self, mutation) -> bytes:
        wire = json.loads(_plan().to_bytes())
        mutation(wire)
        return canonical_json_bytes(wire)

    def test_authority_status_execution_and_worker_contract_mutations_fail(self) -> None:
        mutations = (
            lambda wire: wire.__setitem__("authority", True),
            lambda wire: wire.__setitem__("claim_status", "proved"),
            lambda wire: wire.__setitem__("core_records_created", True),
            lambda wire: wire.__setitem__("eligible_for_execution", True),
            lambda wire: wire.__setitem__("constrains_worker_output", True),
            lambda wire: wire.__setitem__("source_only_preapproval", False),
            lambda wire: wire.__setitem__("route_count", 8),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                with self.assertRaises(FrontierRoutingSchemaError):
                    FrontierRoutingPlan.from_bytes(self._mutated_plan(mutation))

    def test_route_and_source_swaps_or_rebindings_fail_closed(self) -> None:
        def swap_routes(wire):
            wire["routes"][0], wire["routes"][1] = wire["routes"][1], wire["routes"][0]

        def swap_sources(wire):
            wire["source_bindings"][0], wire["source_bindings"][1] = (
                wire["source_bindings"][1],
                wire["source_bindings"][0],
            )

        def swap_node(wire):
            wire["routes"][4]["source_node_id"] = SOURCE_NODE_IDS[RESIDUAL_SOURCE_ROLE]

        def rebind_digest(wire):
            wire["routes"][6]["source_binding_digest"] = wire["source_bindings"][0][
                "research_submission_digest"
            ]

        def unknown_route(wire):
            wire["routes"][6]["route_type"] = "open-ended-attacker-route"

        def primary_not_first(wire):
            outputs = wire["source_bindings"][0]["output_payload_digests"]
            outputs[0], outputs[1] = outputs[1], outputs[0]

        for mutation in (
            swap_routes,
            swap_sources,
            swap_node,
            rebind_digest,
            unknown_route,
            primary_not_first,
        ):
            with self.subTest(mutation=mutation):
                with self.assertRaises(FrontierRoutingSchemaError):
                    FrontierRoutingPlan.from_bytes(self._mutated_plan(mutation))

    def test_exact_predicate_and_base_certificate_mutations_fail(self) -> None:
        mutations = (
            lambda wire: wire["routes"][0].__setitem__("exact_range_start", "1"),
            lambda wire: wire["routes"][1].__setitem__("parity", "odd"),
            lambda wire: wire["routes"][2].__setitem__("exact_range_count", "spider.edgeCount"),
            lambda wire: wire["routes"][4].__setitem__(
                "frontier_predicates", ["a4 >= a0 + 1", "a3 >= 3"]
            ),
            lambda wire: wire["routes"][4].__setitem__("minimum_arm_length", 1),
            lambda wire: wire["routes"][5].__setitem__("construction_symbol", "C(q,p)"),
            lambda wire: wire["routes"][5].__setitem__("logical_strength", "necessary"),
            lambda wire: wire["routes"][6].__setitem__("q_minimum", 6),
            lambda wire: wire["routes"][6]["base_certificate_dependency"][
                "required_q_values"
            ].__setitem__(0, 2),
            lambda wire: wire["routes"][6]["base_certificate_dependency"][
                "certificates"
            ][0]["length_q_arm_labels"].__setitem__(0, 6),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                with self.assertRaises(FrontierRoutingSchemaError):
                    FrontierRoutingPlan.from_bytes(self._mutated_plan(mutation))

    def test_strict_wire_rejects_extra_fields_whitespace_duplicates_and_bad_types(self) -> None:
        payload = _plan().to_bytes()
        with self.assertRaises(FrontierRoutingSchemaError):
            FrontierRoutingPlan.from_bytes(payload + b"\n")

        wire = json.loads(payload)
        wire["unexpected"] = False
        with self.assertRaises(FrontierRoutingSchemaError):
            FrontierRoutingPlan.from_bytes(canonical_json_bytes(wire))

        duplicate = payload[:-1] + b',"authority":false}'
        with self.assertRaises(FrontierRoutingSchemaError):
            FrontierRoutingPlan.from_bytes(duplicate)

        too_deep = b'{"x":' + b"[" * 33 + b"0" + b"]" * 33 + b"}"
        with self.assertRaisesRegex(
            FrontierRoutingSchemaError, "nesting-depth boundary"
        ):
            FrontierRoutingPlan.from_bytes(too_deep)

        plan = _plan()
        with self.assertRaises(FrontierRoutingSchemaError):
            replace(plan, routes=list(plan.routes))  # type: ignore[arg-type]
        with self.assertRaises(FrontierRoutingSchemaError):
            replace(plan, parent_round2_snapshot_digest="sha256:ABC")
        certificate = plan.routes[6].base_certificate_dependency.certificates[0]
        with self.assertRaises(FrontierRoutingSchemaError):
            replace(certificate, q=True)  # type: ignore[arg-type]

    def test_route_dispatch_is_closed_and_from_dict_does_not_mutate_input(self) -> None:
        plan_wire = json.loads(_plan().to_bytes())
        for route_wire in plan_wire["routes"]:
            before = canonical_json_bytes(route_wire)
            route = frontier_route_from_bytes(before)
            self.assertEqual(route.to_bytes(), before)
            self.assertEqual(canonical_json_bytes(route_wire), before)

        route_wire = plan_wire["routes"][0]
        route_wire["route_type"] = "attacker-selected-route"
        with self.assertRaises(FrontierRoutingSchemaError):
            frontier_route_from_bytes(canonical_json_bytes(route_wire))

    def test_no_core_runtime_record_or_research_import_boundary(self) -> None:
        tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module is not None:
                imported.add(node.module)
            elif isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
        self.assertEqual(
            {name for name in imported if name.startswith("proofgraph")},
            {"proofgraph.canonical"},
        )
        for forbidden in (
            "proofgraph.models",
            "proofgraph.ledger",
            "proofgraph.runtime",
            "proofgraph.research",
            "proofgraph.graph",
        ):
            self.assertNotIn(forbidden, imported)
        self.assertEqual(_plan().proofgraph_records(), ())


if __name__ == "__main__":
    unittest.main()
