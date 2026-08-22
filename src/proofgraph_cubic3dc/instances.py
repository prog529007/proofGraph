"""Frozen House of Graphs identities for the exact order-30 campaign."""

from __future__ import annotations

from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_graphs.models import SimpleGraph

from .graph6 import decode_graph6
from .models import EXACT_SOURCE_FIELD, ExactCubicInstance, ExactInstanceManifest


FROZEN_INSTANCES = (
    ExactCubicInstance(
        house_of_graphs_id=30869,
        source_url="https://houseofgraphs.org/api/graphs/30869",
        source_field=EXACT_SOURCE_FIELD,
        graph6="]t?GOOA@?A?G?A?@??W?Q?@_?o??@G??o??@???_???_??A???I???HG??@I???KHG???QO???",
        graph6_ascii_digest="sha256:306bbad2b10dedae3868a09c847536efcc8d8edacad1bcb629238da25471d77a",
        graph_payload_digest="sha256:c207d1a9d1d969e75155e3a61de5a30c3e2236f852a6cf9a3fde7033c64fed70",
    ),
    ExactCubicInstance(
        house_of_graphs_id=30871,
        source_url="https://houseofgraphs.org/api/graphs/30871",
        source_field=EXACT_SOURCE_FIELD,
        graph6="]s???CG@?G@??g?`?I?AO?GO?OO?P??K???H??@_G??@???O??@G??@G??@H???SC??C?O??_G",
        graph6_ascii_digest="sha256:472011780d23c4c247e19e8999b4abf04ffa548a9efce6d5c37a2bcc4602436b",
        graph_payload_digest="sha256:400a035b0b1230734900b5c4d97d0ced3f9a3c445fc0706b1cdd4e2af5d94b43",
    ),
    ExactCubicInstance(
        house_of_graphs_id=30873,
        source_url="https://houseofgraphs.org/api/graphs/30873",
        source_field=EXACT_SOURCE_FIELD,
        graph6="]s?GOOC?_??@@C?g?E??W?O?@???OO?GG??o??o???K??@GC??BG??CG??C@???@C???D???@G",
        graph6_ascii_digest="sha256:77fd02c20881c1339b2e6c21277fe6f9fed73d722a5b6379a3021a86d78d145f",
        graph_payload_digest="sha256:fe096d1006e1f7999c48bd3a62845e4ff2281839811ab34b4f3cdd35fdd1e5a1",
    ),
)

FROZEN_MANIFEST = ExactInstanceManifest(instances=FROZEN_INSTANCES)


def load_frozen_manifest(payload: bytes) -> ExactInstanceManifest:
    """Decode the canonical manifest and require the exact compiled identities."""

    if type(payload) is not bytes:
        raise GraphSchemaError("exact cubic 3-decomposition manifest must be bytes")
    # The checked-in text file follows the repository's POSIX final-newline
    # convention.  The bound wire payload itself remains canonical JSON.
    wire_payload = payload[:-1] if payload.endswith(b"\n") else payload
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


__all__ = [
    "FROZEN_INSTANCES",
    "FROZEN_MANIFEST",
    "graph_for_house_of_graphs_id",
    "load_frozen_manifest",
]
