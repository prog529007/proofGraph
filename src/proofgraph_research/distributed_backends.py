"""Structural backend seams for the private distributed research runtime.

The first process-split implementation uses SQLite plus a filesystem CAS, but
neither storage choice is part of the canonical work/completion protocol.  The
protocols in this module name only the operations needed by the fenced
coordinator and worker-facing service.  They deliberately do not promise high
availability, coordinator failover, public enrollment, or multi-writer journal
authority.

Implementations remain responsible for providing one transactional
arbitration boundary for broker lifecycle changes and immutable,
digest-validated object semantics.  A structurally compatible object is not
trusted merely because it satisfies these Python protocols; all returned work,
leases, bytes, and completions are still checked by the existing wire and
coordinator acceptance layers.
"""

from __future__ import annotations

from typing import Any, ClassVar, Protocol, TypeAlias, runtime_checkable

from proofgraph.canonical import validate_digest

from .distributed_contract import ResearchWorkOrder
from .models import CheckedResearchAttempt, ProposedResearchAction


MAX_CONTROLLED_CLAIM_CAMPAIGNS = 256
MAX_CONTROLLED_CLAIM_PRIORITY = 1_000

ActiveCampaignPriority: TypeAlias = tuple[str, int]
ActiveCampaignPriorities: TypeAlias = tuple[ActiveCampaignPriority, ...]


def require_active_campaign_priorities(
    value: object,
) -> ActiveCampaignPriorities:
    """Validate the canonical claim-control policy tuple.

    Entries are ordered by descending priority and then ascending campaign
    digest.  Every campaign occurs once.  An empty tuple is canonical and
    means that no campaign may receive a new lease.
    """

    if type(value) is not tuple or len(value) > MAX_CONTROLLED_CLAIM_CAMPAIGNS:
        raise ValueError("active campaign priorities are not a bounded tuple")
    normalized: list[ActiveCampaignPriority] = []
    for item in value:
        if type(item) is not tuple or len(item) != 2:
            raise ValueError("active campaign priority has the wrong shape")
        campaign_digest, priority = item
        try:
            campaign = validate_digest(campaign_digest)  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise ValueError(
                "active campaign priority has an invalid campaign digest"
            ) from exc
        if (
            type(priority) is not int
            or not 0 <= priority <= MAX_CONTROLLED_CLAIM_PRIORITY
        ):
            raise ValueError("active campaign priority is outside its bound")
        normalized.append((campaign, priority))
    result = tuple(normalized)
    campaign_digests = tuple(campaign for campaign, _priority in result)
    expected = tuple(sorted(result, key=lambda item: (-item[1], item[0])))
    if result != expected or len(campaign_digests) != len(set(campaign_digests)):
        raise ValueError(
            "active campaign priorities must be unique and canonically ordered"
        )
    return result


@runtime_checkable
class DistributedLeaseBrokerBackend(Protocol):
    """Transactional lease operations used by the worker-facing service."""

    interface_version: ClassVar[str]

    def claim(
        self,
        consumer_id: str,
        worker_identity_digest: str,
        checker_identity_digest: str,
    ) -> Any | None:
        ...

    def resume_lease(
        self,
        consumer_id: str,
        generation: int,
        lease_token: str,
        work_digest: str,
        *,
        allow_completed: bool = False,
    ) -> Any:
        ...

    def heartbeat(self, lease: Any) -> Any:
        ...

    def complete(
        self,
        lease: Any,
        attempt: CheckedResearchAttempt,
    ) -> Any:
        ...


@runtime_checkable
class DistributedControlledClaimBrokerBackend(
    DistributedLeaseBrokerBackend,
    Protocol,
):
    """Lease backend supporting coordinator-owned campaign admission policy."""

    def claim_controlled(
        self,
        consumer_id: str,
        worker_identity_digest: str,
        checker_identity_digest: str,
        active_campaign_priorities: ActiveCampaignPriorities,
    ) -> Any | None:
        ...


@runtime_checkable
class DistributedDurableControlBrokerBackend(
    DistributedLeaseBrokerBackend,
    Protocol,
):
    """Broker sharing a SQLite arbitration boundary with control admission."""

    durable_control_database_path: str

    def claim_durable_controlled(
        self,
        principal_id: str,
        consumer_id: str,
        worker_identity_digest: str,
        checker_identity_digest: str,
        *,
        coordinator_id: str,
        coordinator_epoch: int,
    ) -> Any | None:
        ...


@runtime_checkable
class DistributedDrainAwareBrokerBackend(
    DistributedLeaseBrokerBackend,
    Protocol,
):
    """Broker that can fence a drain acknowledgement against live leases."""

    def has_active_lease_for_principal(self, principal_id: str) -> bool:
        ...


@runtime_checkable
class DistributedCoordinatorBrokerBackend(
    DistributedLeaseBrokerBackend,
    Protocol,
):
    """Lease backend plus the coordinator-owned publish/import outbox."""

    def publish(
        self,
        work: ResearchWorkOrder,
        action: ProposedResearchAction,
        *,
        max_deliveries: int | None = None,
    ) -> ResearchWorkOrder:
        ...

    def result(self, work_digest: str) -> Any | None:
        ...

    def acknowledge(self, work_digest: str, completion_digest: str) -> Any:
        ...

    def completed_work_digests(
        self,
        campaign_digest: str,
        *,
        limit: int,
    ) -> tuple[str, ...]:
        ...

    def state(self, work_digest: str) -> Any:
        ...


@runtime_checkable
class DistributedObjectService(Protocol):
    """Minimum immutable ordinary-object read seam used by remote workers.

    The complete coordinator backend will normally implement the wider
    :class:`~proofgraph.storage.ContentAddressedStore` protocol so completion
    components can be written to quarantine.  The HTTP input service needs
    only this narrower read surface and rehashes every returned payload.
    """

    protocol_version: ClassVar[int]
    interface_version: ClassVar[str]

    def get(self, content_id: str) -> bytes:
        ...


def require_distributed_object_service(
    value: object,
) -> DistributedObjectService:
    """Return one structural object service or reject the configuration."""

    if not isinstance(value, DistributedObjectService):
        raise TypeError("distributed object service has an invalid interface")
    return value


__all__ = [
    "ActiveCampaignPriorities",
    "ActiveCampaignPriority",
    "DistributedCoordinatorBrokerBackend",
    "DistributedControlledClaimBrokerBackend",
    "DistributedDurableControlBrokerBackend",
    "DistributedDrainAwareBrokerBackend",
    "DistributedLeaseBrokerBackend",
    "DistributedObjectService",
    "MAX_CONTROLLED_CLAIM_CAMPAIGNS",
    "MAX_CONTROLLED_CLAIM_PRIORITY",
    "require_active_campaign_priorities",
    "require_distributed_object_service",
]
