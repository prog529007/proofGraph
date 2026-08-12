from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
from types import MappingProxyType
import unittest

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.interfaces import DomainPack
from proofgraph_graphs.artifacts import (
    GRAPH_ARTIFACT_KIND_REGISTRY,
    GraphArtifactKindRegistration,
    decode_registered_artifact,
    get_artifact_kind_registration,
)
from proofgraph_graphs.c5 import (
    c5_counterexample_evidence,
    c5_graph,
    c5_odd_cycle_witness,
)
from proofgraph_graphs.canonicalize import canonicalize_graph
from proofgraph_graphs.domain_pack import GRAPH_DOMAIN_PACK, GraphDomainPack
from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_graphs.models import C5Counterexample, OddCycleWitness, SimpleGraph
from proofgraph_graphs.scope import (
    FINITE_SIMPLE_GRAPH_SCOPE_SCHEMA,
    FINITE_SIMPLE_GRAPH_SCOPE_TYPE,
    FiniteSimpleGraphScope,
)


ROOT = Path(__file__).resolve().parents[1]


class GraphPackDomainTests(unittest.TestCase):
    def test_scope_has_exact_bounded_and_unbounded_canonical_forms(self) -> None:
        bounded = FiniteSimpleGraphScope(
            minimum_vertex_count=5, maximum_vertex_count=5
        )
        bounded_bytes = (
            b'{"maximum_vertex_count":5,"minimum_vertex_count":5,'
            b'"schema_version":1,"scope_type":'
            b'"finite-simple-undirected-order-interval-v1"}'
        )
        self.assertEqual(bounded.to_bytes(), bounded_bytes)
        self.assertEqual(FiniteSimpleGraphScope.from_bytes(bounded_bytes), bounded)
        self.assertEqual(bounded.payload_digest, sha256_digest(bounded_bytes))

        unbounded = FiniteSimpleGraphScope(minimum_vertex_count=0)
        unbounded_bytes = (
            b'{"minimum_vertex_count":0,"schema_version":1,"scope_type":'
            b'"finite-simple-undirected-order-interval-v1"}'
        )
        self.assertEqual(unbounded.to_bytes(), unbounded_bytes)
        self.assertNotIn("maximum_vertex_count", unbounded.to_dict())
        self.assertEqual(FiniteSimpleGraphScope.from_bytes(unbounded_bytes), unbounded)

    def test_scope_normalizer_is_order_independent_but_fail_closed(self) -> None:
        payload = {
            "scope_type": FINITE_SIMPLE_GRAPH_SCOPE_TYPE,
            "minimum_vertex_count": 2,
            "schema_version": 1,
            "maximum_vertex_count": 7,
        }
        expected = FiniteSimpleGraphScope(2, 7).to_bytes()
        self.assertEqual(GRAPH_DOMAIN_PACK.normalize_scope(payload), expected)

        malformed = (
            {**payload, "maximum_vertex_count": None},
            {**payload, "minimum_vertex_count": True},
            {**payload, "minimum_vertex_count": -1},
            {**payload, "minimum_vertex_count": 8},
            {**payload, "scope_type": "directed-graphs-v1"},
            {**payload, "extra": False},
            {
                "schema_version": 1,
                "scope_type": FINITE_SIMPLE_GRAPH_SCOPE_TYPE,
                "minimum_vertex_count": 0,
                "maximum_vertex_count": False,
            },
        )
        for value in malformed:
            with self.subTest(value=value), self.assertRaises(GraphSchemaError):
                GRAPH_DOMAIN_PACK.normalize_scope(value)

        with self.assertRaises(GraphSchemaError):
            FiniteSimpleGraphScope.from_bytes(
                json.dumps(payload, separators=(",", ":")).encode("utf-8")
            )
        with self.assertRaises(GraphSchemaError):
            FiniteSimpleGraphScope.from_dict(MappingProxyType(payload))
        with self.assertRaises(GraphSchemaError):
            replace(FiniteSimpleGraphScope(5, 5), maximum_vertex_count=4)

    def test_artifact_registry_is_exact_immutable_and_dispatches_by_kind(self) -> None:
        expected_kinds = (
            "proofgraph.graphs/C5Counterexample@1",
            "proofgraph.graphs/GraphCanonicalizationCertificate@1",
            "proofgraph.graphs/GraphIsomorphismCertificate@1",
            "proofgraph.graphs/OddCycleWitness@1",
            "proofgraph.graphs/SimpleGraph@1",
            "proofgraph.graphs/VertexMinimalityCertificate@1",
        )
        self.assertEqual(tuple(GRAPH_ARTIFACT_KIND_REGISTRY), expected_kinds)
        with self.assertRaises(TypeError):
            GRAPH_ARTIFACT_KIND_REGISTRY[expected_kinds[0]] = (  # type: ignore[index]
                GRAPH_ARTIFACT_KIND_REGISTRY[expected_kinds[0]]
            )

        graph = c5_graph()
        decoded_graph = decode_registered_artifact(
            "proofgraph.graphs/SimpleGraph@1", graph.to_bytes()
        )
        self.assertIs(type(decoded_graph), SimpleGraph)
        self.assertEqual(decoded_graph, graph)

        witness = c5_odd_cycle_witness(graph)
        decoded_witness = GRAPH_DOMAIN_PACK.decode_artifact_payload(
            "proofgraph.graphs/OddCycleWitness@1", witness.to_bytes()
        )
        self.assertIs(type(decoded_witness), OddCycleWitness)
        self.assertEqual(decoded_witness, witness)

        canonical, _ = canonicalize_graph(graph)
        evidence = c5_counterexample_evidence()
        self.assertEqual(evidence.graph, canonical)
        decoded_evidence = decode_registered_artifact(
            "proofgraph.graphs/C5Counterexample@1", evidence.to_bytes()
        )
        self.assertIs(type(decoded_evidence), C5Counterexample)
        self.assertEqual(decoded_evidence, evidence)

        with self.assertRaises(GraphSchemaError):
            decode_registered_artifact(
                "proofgraph.graphs/OddCycleWitness@1", graph.to_bytes()
            )
        for unknown in (
            "graphs/SimpleGraph@1",
            "proofgraph.graphs/Unknown@1",
            "proofgraph.graphs/SimpleGraph@2",
            "not a kind",
        ):
            with self.subTest(unknown=unknown), self.assertRaises(GraphSchemaError):
                get_artifact_kind_registration(unknown)

    def test_registration_rejects_namespace_schema_and_type_confusion(self) -> None:
        registration = get_artifact_kind_registration(
            "proofgraph.graphs/SimpleGraph@1"
        )
        with self.assertRaises(GraphSchemaError):
            replace(registration, kind="graphs/SimpleGraph@1")
        with self.assertRaises(GraphSchemaError):
            replace(registration, schema_name="OddCycleWitness")
        with self.assertRaises(GraphSchemaError):
            GraphArtifactKindRegistration(
                kind="proofgraph.graphs/NotRegistered@1",
                schema_name="dict",
                payload_type=dict,
            )
        with self.assertRaises(GraphSchemaError):
            replace(registration, logical_scope_required=1)  # type: ignore[arg-type]

    def test_domain_adapter_matches_protocol_and_emits_only_canonical_json(self) -> None:
        pack = GraphDomainPack()
        self.assertIsInstance(pack, DomainPack)
        self.assertEqual(pack.interface_version, "proofgraph.domain-pack/1")
        self.assertEqual(pack.domain_pack_id, "proofgraph.graphs")
        self.assertEqual(pack.domain_pack_version, "1")
        self.assertEqual(pack.domain_pack_and_version, "proofgraph.graphs@1")
        with self.assertRaises(AttributeError):
            pack.domain_pack_id = "mutated.graphs"  # type: ignore[misc]

        metadata = pack.conformance_metadata()
        encoded = canonical_json_bytes(metadata)
        self.assertEqual(json.loads(encoded), metadata)
        self.assertEqual(metadata["scope_schema"], FINITE_SIMPLE_GRAPH_SCOPE_SCHEMA)
        self.assertEqual(
            [entry["kind"] for entry in metadata["artifact_kinds"]],
            list(GRAPH_ARTIFACT_KIND_REGISTRY),
        )
        self.assertNotIn("payload_type", encoded.decode("utf-8"))
        self.assertEqual(pack.conformance_metadata(), metadata)
        self.assertIsNot(pack.conformance_metadata(), metadata)

    def test_domain_direction_remains_core_to_protocol_only(self) -> None:
        offenders: list[Path] = []
        for source in sorted((ROOT / "src" / "proofgraph").glob("*.py")):
            if "proofgraph_graphs" in source.read_text(encoding="utf-8"):
                offenders.append(source.relative_to(ROOT))
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
