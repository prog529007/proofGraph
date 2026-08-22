"""Exact Hoffmann--Ostenhof 3-decomposition research primitives."""

from .graph6 import GRAPH6_SMALL_ORDER_PROFILE, decode_graph6
from .independent import verify_three_decomposition_independent
from .instances import (
    FROZEN_INSTANCES,
    FROZEN_MANIFEST,
    graph_for_house_of_graphs_id,
    load_frozen_manifest,
)
from .models import (
    EDGE_COLOR_ORDER_PROFILE,
    EXACT_HOG_IDS,
    ExactCubicInstance,
    ExactInstanceManifest,
    ThreeDecompositionCertificate,
)
from .predicates import verify_three_decomposition


__all__ = [
    "EDGE_COLOR_ORDER_PROFILE",
    "EXACT_HOG_IDS",
    "FROZEN_INSTANCES",
    "FROZEN_MANIFEST",
    "GRAPH6_SMALL_ORDER_PROFILE",
    "ExactCubicInstance",
    "ExactInstanceManifest",
    "ThreeDecompositionCertificate",
    "decode_graph6",
    "graph_for_house_of_graphs_id",
    "load_frozen_manifest",
    "verify_three_decomposition",
    "verify_three_decomposition_independent",
]
