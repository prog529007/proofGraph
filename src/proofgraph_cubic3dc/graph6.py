"""Strict graph6 decoding for the exact cubic 3-decomposition inputs.

The frozen House of Graphs instances all use graph6's one-byte order form.
Keeping this decoder deliberately small avoids silently accepting alternate
headers, extended order encodings, trailing whitespace, or nonzero padding.
"""

from __future__ import annotations

from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_graphs.models import SimpleGraph


GRAPH6_SMALL_ORDER_PROFILE = "graph6-small-order-no-header-v1"


def decode_graph6(value: str) -> SimpleGraph:
    """Decode one canonical small-order graph6 string to a labeled graph.

    Graph6 stores upper-triangle bits in increasing order of the larger
    endpoint: ``(0,1), (0,2), (1,2), ...``.  ``SimpleGraph`` instead requires
    lexicographically sorted edges, so the final sort is part of the binding.
    """

    if type(value) is not str or not value:
        raise GraphSchemaError("graph6 input must be a nonempty exact string")
    try:
        encoded = value.encode("ascii", errors="strict")
    except UnicodeEncodeError as exc:
        raise GraphSchemaError("graph6 input must contain only ASCII") from exc
    if any(byte < 63 or byte > 126 for byte in encoded):
        raise GraphSchemaError("graph6 characters must lie in ASCII range 63..126")
    if encoded[0] == 126:
        raise GraphSchemaError(
            "the exact-instance graph6 decoder does not accept extended orders"
        )

    vertex_count = encoded[0] - 63
    edge_slot_count = vertex_count * (vertex_count - 1) // 2
    payload_byte_count = (edge_slot_count + 5) // 6
    if len(encoded) != payload_byte_count + 1:
        raise GraphSchemaError("graph6 length does not match its encoded order")

    bits: list[int] = []
    for byte in encoded[1:]:
        packed = byte - 63
        bits.extend((packed >> shift) & 1 for shift in (5, 4, 3, 2, 1, 0))
    if any(bits[edge_slot_count:]):
        raise GraphSchemaError("graph6 has nonzero trailing padding bits")

    edges: list[tuple[int, int]] = []
    slot = 0
    for right in range(1, vertex_count):
        for left in range(right):
            if bits[slot]:
                edges.append((left, right))
            slot += 1
    return SimpleGraph(vertex_count=vertex_count, edges=tuple(sorted(edges)))


__all__ = ["GRAPH6_SMALL_ORDER_PROFILE", "decode_graph6"]
