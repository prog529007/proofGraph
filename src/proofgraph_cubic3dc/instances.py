"""Frozen House of Graphs identities for the exact order-44 batch-2 campaign."""

from __future__ import annotations

from typing import Any

from proofgraph.canonical import sha256_digest
from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_graphs.models import SimpleGraph
from proofgraph_graphs.wire import decode_canonical_object

from .graph6 import decode_graph6
from .models import (
    EXACT_CANDIDATE_HOG_IDS,
    EXACT_HOG_IDS,
    EXACT_SELECTION_COUNT,
    EXACT_SELECTION_POOL_DIGEST,
    EXACT_SELECTION_QUERY_DIGEST,
    EXACT_SOURCE_FIELD,
    ExactCubicInstance,
    ExactInstanceManifest,
    ExactSelectionPool,
)


FROZEN_SELECTION_QUERY_BYTES = (
    b'{"formulaEnquiries":[],"graphClassEnquiries":[{"hasClass":true,"id":0,'
    b'"invariantId":6},{"hasClass":false,"id":1,"invariantId":29},{"hasClass"'
    b':false,"id":2,"invariantId":36},{"hasClass":false,"id":3,"invariantId"'
    b':40}],"interestingInvariantEnquiries":[],"invariantEnquiries":[{"id":0,'
    b'"invariantId":15,"operator":"EQ","value":44},{"id":1,"invariantId":12,'
    b'"operator":"EQ","value":3},{"id":2,"invariantId":10,"operator":"EQ",'
    b'"value":3},{"id":3,"invariantId":9,"operator":"GE","value":5},{"id":4,'
    b'"invariantId":20,"operator":"EQ","value":4},{"id":5,"invariantId":8,'
    b'"operator":"GE","value":3},{"id":6,"invariantId":30,"operator":"GE",'
    b'"value":3},{"id":7,"invariantId":39,"operator":"GE","value":4}],'
    b'"invariantParityEnquiries":[],"invariantRangeEnquiries":[],"mostPopular"'
    b':-1,"mostRecent":-1,"subgraphEnquiries":[],"textEnquiries":[]}'
)

FROZEN_SELECTION_POOL = ExactSelectionPool(
    candidate_ids=EXACT_CANDIDATE_HOG_IDS,
)

FROZEN_INSTANCES = (
    ExactCubicInstance(
        house_of_graphs_id=25159,
        source_url="https://houseofgraphs.org/api/graphs/25159",
        source_field=EXACT_SOURCE_FIELD,
        graph6="ks???CCA?G?_A@AA?S?B??c?@O??S??I???c??E???C???G???C???G????_???G???AC???G_???A????A????A@????__???@O????A_?????S?????gA????@@?????GG?????OO????AA??????i?????@O",
        graph6_ascii_digest="sha256:e9c8a54eb2adf211bc9671bcce8ef3a533ad218df3169e2df3de4cbbf11c700e",
        graph_payload_digest="sha256:05bab7aad1c67be89129f5dd5b8349c3976676b3eb4ba99ef120090dd3639562",
    ),
    ExactCubicInstance(
        house_of_graphs_id=31145,
        source_url="https://houseofgraphs.org/api/graphs/31145",
        source_field=EXACT_SOURCE_FIELD,
        graph6="ks???KG????_?`AC@@?C_@A??_?A??????AG?@C??`??@G????O???O???G???C??G??C??C?_??GA???CC?????H????G_???AG????Q????B?????K??A????Ca?????cG?????O_????G?_?????I??????S",
        graph6_ascii_digest="sha256:6b0302256478df76616ebee51e089b0ac7072d24bb6529ceac7fe42c49295bfd",
        graph_payload_digest="sha256:fbc5ca3b2aeb93d40b4630212abf1fa14214c6ee730951fc4bbc91eb75855735",
    ),
    ExactCubicInstance(
        house_of_graphs_id=31147,
        source_url="https://houseofgraphs.org/api/graphs/31147",
        source_field=EXACT_SOURCE_FIELD,
        graph6="ks?GO?@?G@???@?@???????G??O?B_?Oo?Gc?C_?A????GA??_A?D???G??????D???@O????_???OG????c????K?_A???G?G???_?????_???@A?????A????@O_????gG?????P?????@@????@?I????A?O",
        graph6_ascii_digest="sha256:4ebc18cc317a79292fa8df41e3929a09ee09926785fdfaffc2fc6e151b8fa333",
        graph_payload_digest="sha256:2f73ec4f71ba2538a45963bfd73722d67cc436be9a88fc5e4f0b5fb2f464a543",
    ),
)

FROZEN_MANIFEST = ExactInstanceManifest(instances=FROZEN_INSTANCES)


def _wire_payload(payload: bytes, *, label: str) -> bytes:
    if type(payload) is not bytes:
        raise GraphSchemaError(f"{label} must be bytes")
    # Checked-in JSON files carry one repository text-file LF; digests and
    # canonical decoding bind the JSON body without that transport newline.
    return payload[:-1] if payload.endswith(b"\n") else payload


def load_frozen_selection_query(payload: bytes) -> dict[str, Any]:
    """Decode and require the exact result-free House of Graphs query body."""

    wire_payload = _wire_payload(payload, label="exact selection query")
    observed = decode_canonical_object(wire_payload, label="ExactSelectionQuery")
    if (
        wire_payload != FROZEN_SELECTION_QUERY_BYTES
        or sha256_digest(wire_payload) != EXACT_SELECTION_QUERY_DIGEST
    ):
        raise GraphSchemaError("exact selection query changed identity")
    return observed


def load_frozen_selection_pool(payload: bytes) -> ExactSelectionPool:
    """Decode and require the exact ordered, result-free candidate projection."""

    wire_payload = _wire_payload(payload, label="exact selection pool")
    observed = ExactSelectionPool.from_bytes(wire_payload)
    if (
        observed != FROZEN_SELECTION_POOL
        or observed.payload_digest != EXACT_SELECTION_POOL_DIGEST
    ):
        raise GraphSchemaError("exact selection pool changed identity")
    return observed


def load_frozen_manifest(payload: bytes) -> ExactInstanceManifest:
    """Decode the canonical manifest and require the exact compiled identities."""

    wire_payload = _wire_payload(
        payload, label="exact cubic 3-decomposition manifest"
    )
    observed = ExactInstanceManifest.from_bytes(wire_payload)
    if observed != FROZEN_MANIFEST:
        raise GraphSchemaError("exact cubic 3-decomposition manifest changed identity")
    return observed


def graph_for_house_of_graphs_id(house_of_graphs_id: int) -> SimpleGraph:
    """Reconstruct one frozen labeled graph from its graph6 source bytes."""

    if type(house_of_graphs_id) is not int:
        raise GraphSchemaError("House of Graphs id must be an exact integer")
    for instance in FROZEN_INSTANCES:
        if instance.house_of_graphs_id == house_of_graphs_id:
            graph = decode_graph6(instance.graph6)
            if graph.payload_digest != instance.graph_payload_digest:
                raise GraphSchemaError("frozen graph6 reconstruction changed digest")
            return graph
    raise GraphSchemaError("House of Graphs id is outside the exact campaign")


if sha256_digest(FROZEN_SELECTION_QUERY_BYTES) != EXACT_SELECTION_QUERY_DIGEST:
    raise RuntimeError("exact selection query digest is internally inconsistent")
if FROZEN_SELECTION_POOL.payload_digest != EXACT_SELECTION_POOL_DIGEST:
    raise RuntimeError("exact selection pool digest is internally inconsistent")
if EXACT_HOG_IDS != EXACT_CANDIDATE_HOG_IDS[:EXACT_SELECTION_COUNT]:
    raise RuntimeError("exact selected ids are not the first frozen candidate ids")


__all__ = [
    "FROZEN_INSTANCES",
    "FROZEN_MANIFEST",
    "FROZEN_SELECTION_POOL",
    "FROZEN_SELECTION_QUERY_BYTES",
    "graph_for_house_of_graphs_id",
    "load_frozen_manifest",
    "load_frozen_selection_pool",
    "load_frozen_selection_query",
]
