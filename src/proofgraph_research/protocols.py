"""Dependency-injected domain/checker seams for the experimental loop."""

from __future__ import annotations

from collections.abc import Mapping
import inspect
from pathlib import Path
from typing import ClassVar, Protocol, runtime_checkable

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.research import ResearchNodeEnvelope, ResearchSubmission

from .models import (
    CheckedResearchAttempt,
    DerivedResearchDelta,
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchStateView,
)


@runtime_checkable
class ResearchChecker(Protocol):
    """Check exact submitted bytes without granting mathematical authority."""

    interface_version: ClassVar[str]
    capability: str

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome: ...


@runtime_checkable
class ResearchDomainAdapter(Protocol):
    """Propose new work and interpret checked attempts for one domain.

    Implementations should expose ``coordinator_derivation_identity_digest``
    when they have an exact source/configuration closure. The campaign resolver
    supplies a source-module identity for retained adapters that predate it.
    """

    interface_version: ClassVar[str]
    adapter_id: str

    def propose_actions(
        self,
        state: ResearchStateView,
        resolved_observations: Mapping[str, bytes],
    ) -> tuple[ProposedResearchAction, ...]: ...

    def derive_delta(
        self,
        state: ResearchStateView,
        attempt: CheckedResearchAttempt,
        resolved_inputs: Mapping[str, bytes],
    ) -> DerivedResearchDelta: ...


def declared_coordinator_derivation_identity_digest(
    adapter: ResearchDomainAdapter,
) -> str:
    """Return an adapter's explicit coordinator derivation identity.

    Distributed publication and completion acceptance use this stricter
    resolver.  A source-only compatibility fallback cannot prove that mutable
    adapter configuration or imported semantic helpers are unchanged.
    """

    declared = getattr(adapter, "coordinator_derivation_identity_digest", None)
    if declared is None:
        raise ValueError(
            "adapter must explicitly declare a coordinator derivation identity"
        )
    try:
        return validate_digest(declared)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            "adapter coordinator derivation identity is invalid"
        ) from exc


def coordinator_derivation_identity_digest(adapter: ResearchDomainAdapter) -> str:
    """Return the adapter-declared or code-derived coordinator identity.

    New adapters can expose an exact ``coordinator_derivation_identity_digest``
    that covers their derivation closure.  Existing source-backed adapters get
    a conservative identity over every class module in their adapter MRO, so
    an in-place code change also changes the durable decision identity.
    """

    if getattr(adapter, "coordinator_derivation_identity_digest", None) is not None:
        return declared_coordinator_derivation_identity_digest(adapter)

    sources: dict[tuple[str, str], str] = {}
    for adapter_class in type(adapter).__mro__:
        if adapter_class is object:
            continue
        source_path = inspect.getsourcefile(adapter_class)
        if source_path is None:
            raise ValueError(
                "adapter must declare a coordinator derivation identity"
            )
        path = Path(source_path).resolve()
        try:
            source_digest = sha256_digest(path.read_bytes())
        except OSError as exc:
            raise ValueError(
                "adapter derivation source cannot be read"
            ) from exc
        sources[(adapter_class.__module__, adapter_class.__qualname__)] = (
            source_digest
        )
    if not sources:
        raise ValueError("adapter derivation source closure is empty")
    return sha256_digest(
        canonical_json_bytes(
            {
                "adapter_id": adapter.adapter_id,
                "interface_version": adapter.interface_version,
                "profile": "proofgraph.research.coordinator-derivation-source-closure/1",
                "sources": [
                    {
                        "class": qualified_name,
                        "module": module_name,
                        "source_digest": source_digest,
                    }
                    for (module_name, qualified_name), source_digest in sorted(
                        sources.items()
                    )
                ],
            }
        )
    )


__all__ = [
    "ResearchChecker",
    "ResearchDomainAdapter",
    "coordinator_derivation_identity_digest",
    "declared_coordinator_derivation_identity_digest",
]
