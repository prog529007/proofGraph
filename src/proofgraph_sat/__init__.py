"""Isolated, positive-only, unregistered SAT adapter incubator.

The package currently exposes no ProofGraph artifact, policy, activation,
closure, solver-outcome, UNSAT, or LRAT authority.  Import concrete modules
explicitly when performing local canonical-DIMACS or SAT-model checks.
"""


SAT_ADAPTER_AND_VERSION = "proofgraph.sat@1-incubator"
NEGATIVE_EVIDENCE_AUTHORIZED = False


__all__ = ["NEGATIVE_EVIDENCE_AUTHORIZED", "SAT_ADAPTER_AND_VERSION"]
