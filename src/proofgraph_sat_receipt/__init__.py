"""PREAPPROVAL PHP(5,4) SAT/LRAT receipt-calibration domain.

This package exposes a structural domain adapter and local source binders.  It
does not register itself with ProofGraph core and confers no claim authority.
"""

from .artifacts import SAT_RECEIPT_ARTIFACT_KIND_REGISTRY
from .domain_pack import SAT_RECEIPT_CALIBRATION_DOMAIN_PACK
from .models import (
    PHP54_COMPOUND_ARTIFACT_KIND,
    PHP54Scope,
    PHP54UnsatCompoundEvidence,
    canonical_php54_compound_evidence,
)

__all__ = [
    "PHP54_COMPOUND_ARTIFACT_KIND",
    "PHP54Scope",
    "PHP54UnsatCompoundEvidence",
    "SAT_RECEIPT_ARTIFACT_KIND_REGISTRY",
    "SAT_RECEIPT_CALIBRATION_DOMAIN_PACK",
    "canonical_php54_compound_evidence",
]
