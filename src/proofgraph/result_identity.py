"""Stable semantic result projections over eligible ProofGraph closures.

The authority-bearing closure graph intentionally records run-specific facts,
including measured resource use and exact execution receipts.  Those bytes
must not be normalized merely to obtain a cross-run identifier.  This module
instead provides a small, non-authoritative projection for comparing the
semantic outcome of independently eligible runs.

``ClaimResultIdentity`` is never accepted in place of a ``ClosureRecord``.
The only public constructor path with semantic meaning is
``derive_claim_result``, which first revalidates the complete closure through
the existing domain-neutral repository API and then checks the repository-wide
status for contradictions.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import ClassVar

from .canonical import SCHEMA_VERSION, SchemaValidationError, validate_digest
from .closure import ClosureRepository
from .errors import ClosureError
from .models import ClaimStatus, ClosureRecord, ScopeRef, StrictModel


@dataclass(frozen=True, slots=True, kw_only=True)
class ClaimResultIdentity(StrictModel):
    """Content identity of a claim's proposition, scope, and closed polarity.

    Policy, route, evidence, validation, audit, reproduction, timestamps, and
    execution receipts remain in the eligible closure and its provenance
    graph.  Omitting them here is what lets alternate eligible derivations of
    the same semantic outcome share one comparison key.  This record alone
    confers no claim status or ProofGraph authority.
    """

    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    problem_manifest_digest: str
    claim_digest: str
    logical_scope: ScopeRef
    derived_status: ClaimStatus

    def __post_init__(self) -> None:
        super().__post_init__()
        if self.derived_status not in {ClaimStatus.PROVED, ClaimStatus.DISPROVED}:
            raise SchemaValidationError(
                "ClaimResultIdentity.derived_status must be proved or disproved"
            )
        for name in ("problem_manifest_digest", "claim_digest"):
            validate_digest(getattr(self, name))
        if self.digest:
            validate_digest(self.digest)


def derive_claim_result(
    closure: str | ClosureRecord,
    repository: ClosureRepository,
) -> ClaimResultIdentity:
    """Project one eligible run-specific closure to its semantic outcome.

    A standalone projection is intentionally insufficient input: callers must
    supply the exact immutable core repository, and the closure is fully
    revalidated before any result is returned.  The repository-wide status
    query then refuses a snapshot containing contradictory eligible outcomes.
    """

    if type(repository) is not ClosureRepository:
        raise TypeError("claim-result derivation requires exact ClosureRepository")
    if type(closure) not in {str, ClosureRecord}:
        raise TypeError("claim-result derivation requires a closure digest or record")
    eligible = repository.require_eligible(closure)
    claim = repository.claim(eligible.claim_digest)
    status = repository.claim_status(
        claim,
        eligible.logical_scope,
        repository.policy,
    )
    if status is not eligible.derived_status:
        raise ClosureError(
            "eligible closure status differs from the repository claim status"
        )
    return ClaimResultIdentity(
        problem_manifest_digest=repository.problem_manifest_digest,
        claim_digest=claim.claim_digest,
        logical_scope=claim.logical_scope,
        derived_status=status,
    ).with_digest()


__all__ = ["ClaimResultIdentity", "derive_claim_result"]
