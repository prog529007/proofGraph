"""Authority-inert semantic surfaces for prospective ProofGraph targets.

This package is deliberately not registered as a core ProofGraph authority
domain and does not authorize claims, evidence, or closure. It contains the
measured Total Coloring campaign adapter and prospective Total/Tuza certificate
surfaces used for authority-inert distributed research.
"""

from .models import (
    TARGET_PILOT_AUTHORITY_ENABLED,
    TotalColoringCertificate,
    TuzaPackingCoverCertificate,
    TuzaReducibleVertexSetCertificate,
)
from .predicates import (
    verify_total_coloring,
    verify_tuza_packing_cover,
    verify_tuza_reducible_vertex_set,
)

__all__ = [
    "TARGET_PILOT_AUTHORITY_ENABLED",
    "TotalColoringCertificate",
    "TuzaPackingCoverCertificate",
    "TuzaReducibleVertexSetCertificate",
    "verify_total_coloring",
    "verify_tuza_packing_cover",
    "verify_tuza_reducible_vertex_set",
]
