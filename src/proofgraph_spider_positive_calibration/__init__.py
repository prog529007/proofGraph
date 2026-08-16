"""Source-only exact-positive ``S(2^6)`` calibration adapter.

This package has no core registration side effect.  It supplies only an exact
singleton scope and a proposed closed compound kind for PREAPPROVAL review.
It issues no execution receipt and confers no claim authority.
"""

from .artifacts import (
    S2X6_POSITIVE_ARTIFACT_KIND_REGISTRY,
    S2X6_POSITIVE_COMPOUND_ARTIFACT_KIND,
)
from .domain_pack import S2X6_POSITIVE_CALIBRATION_DOMAIN_PACK
from .scope import S2X6PositiveSingletonScope


__all__ = [
    "S2X6_POSITIVE_ARTIFACT_KIND_REGISTRY",
    "S2X6_POSITIVE_CALIBRATION_DOMAIN_PACK",
    "S2X6_POSITIVE_COMPOUND_ARTIFACT_KIND",
    "S2X6PositiveSingletonScope",
]
