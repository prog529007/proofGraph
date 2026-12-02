"""Fair single-writer coordination for several distributed campaigns.

One ProofGraph campaign deliberately has at most one open decision.  Several
workers assigned to that campaign therefore provide failover, not parallel
research.  This module supplies the missing coordinator loop: it advances a
bounded portfolio of independently journaled campaigns once per tick and
publishes each open decision into one shared broker.  Workers can then lease
different child/lemma campaigns concurrently.

The loop does not add journal writers, mathematical authority, or a second
scheduler.  Completion import remains ordered exactly as in the original
runtime (journal acceptance, then broker acknowledgement), and every mutation
is protected by the existing coordinator fence.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from proofgraph.canonical import validate_digest

from ._experimental_distributed_runtime import ExperimentalCoordinatorImport
from .campaign import ResearchCampaignResult
from .distributed_contract import ResearchWorkOrder
from .distributed_runtime import FencedDistributedResearchCoordinator
from .journal import ResearchCampaignSpec, ResearchInitialGraph
from .protocols import ResearchDomainAdapter


MAX_DISTRIBUTED_CAMPAIGNS = 256


class DistributedCampaignFleetError(RuntimeError):
    """A campaign portfolio is ambiguous, unbounded, or cross-wired."""


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedCampaignSlot:
    """Coordinator-local authority material for one child or parent campaign."""

    spec: ResearchCampaignSpec
    initial_graph: ResearchInitialGraph
    adapter: ResearchDomainAdapter

    def __post_init__(self) -> None:
        if type(self.spec) is not ResearchCampaignSpec:
            raise DistributedCampaignFleetError("campaign slot spec has wrong type")
        if type(self.initial_graph) is not ResearchInitialGraph:
            raise DistributedCampaignFleetError(
                "campaign slot initial graph has wrong type"
            )
        self.spec.__post_init__()
        self.initial_graph.__post_init__()
        if (
            self.spec.initial_state_digest != self.initial_graph.initial_state_digest
            or self.spec.initial_frontier_digest
            != self.initial_graph.initial_state_digest
            or self.spec.root_question_digest
            != self.initial_graph.root_question_digest
            or getattr(self.adapter, "adapter_id", None) != self.spec.adapter_id
        ):
            raise DistributedCampaignFleetError(
                "campaign slot spec, seed, and adapter differ"
            )

    @property
    def campaign_digest(self) -> str:
        return self.spec.campaign_digest


@dataclass(frozen=True, slots=True, kw_only=True)
class DistributedCampaignFleetTick:
    """Detached operational result of one fair coordinator pass."""

    coordinator_epoch: int
    imported: tuple[ExperimentalCoordinatorImport, ...]
    published: tuple[ResearchWorkOrder, ...]
    terminal_results: tuple[ResearchCampaignResult, ...]
    campaign_digests: tuple[str, ...]
    authority_effect: str = "none"

    def __post_init__(self) -> None:
        if type(self.coordinator_epoch) is not int or self.coordinator_epoch <= 0:
            raise DistributedCampaignFleetError("fleet tick epoch is invalid")
        if self.authority_effect != "none":
            raise DistributedCampaignFleetError("fleet tick cannot grant authority")
        if (
            type(self.imported) is not tuple
            or any(type(item) is not ExperimentalCoordinatorImport for item in self.imported)
            or type(self.published) is not tuple
            or any(type(item) is not ResearchWorkOrder for item in self.published)
            or type(self.terminal_results) is not tuple
            or any(type(item) is not ResearchCampaignResult for item in self.terminal_results)
        ):
            raise DistributedCampaignFleetError("fleet tick rows have wrong types")
        campaigns = tuple(validate_digest(item) for item in self.campaign_digests)
        if campaigns != tuple(sorted(set(campaigns))):
            raise DistributedCampaignFleetError(
                "fleet tick campaigns must be sorted and unique"
            )
        published_campaigns = tuple(item.campaign_digest for item in self.published)
        if published_campaigns != tuple(sorted(set(published_campaigns))):
            raise DistributedCampaignFleetError(
                "fleet tick published more than one order per campaign"
            )

    @property
    def all_terminal(self) -> bool:
        return len(self.terminal_results) == len(self.campaign_digests)


class ExperimentalDistributedCampaignFleet:
    """Advance every configured campaign once without blocking on one order."""

    interface_version = "proofgraph.research.distributed-campaign-fleet/1"

    def __init__(
        self,
        coordinator: FencedDistributedResearchCoordinator,
        slots: tuple[DistributedCampaignSlot, ...],
        *,
        max_deliveries: int | None = None,
        record_exhausted_attempts: bool = True,
    ) -> None:
        if type(coordinator) is not FencedDistributedResearchCoordinator:
            raise TypeError("campaign fleet requires an exact fenced coordinator")
        if (
            type(slots) is not tuple
            or not 1 <= len(slots) <= MAX_DISTRIBUTED_CAMPAIGNS
            or any(type(item) is not DistributedCampaignSlot for item in slots)
        ):
            raise DistributedCampaignFleetError(
                "campaign fleet slots are empty, unbounded, or malformed"
            )
        for slot in slots:
            slot.__post_init__()
        ordered = tuple(sorted(slots, key=lambda item: item.campaign_digest))
        campaigns = tuple(item.campaign_digest for item in ordered)
        if len(campaigns) != len(set(campaigns)):
            raise DistributedCampaignFleetError("campaign fleet contains a duplicate")
        if max_deliveries is not None and (
            type(max_deliveries) is not int or not 1 <= max_deliveries <= 10_000
        ):
            raise DistributedCampaignFleetError(
                "campaign fleet delivery bound is invalid"
            )
        if type(record_exhausted_attempts) is not bool:
            raise DistributedCampaignFleetError("exhausted attempt policy must be boolean")
        coordinator.fence.require_current()
        self.coordinator = coordinator
        self.slots = ordered
        self.max_deliveries = max_deliveries
        self.record_exhausted_attempts = record_exhausted_attempts

    @property
    def campaign_digests(self) -> tuple[str, ...]:
        return tuple(item.campaign_digest for item in self.slots)

    def tick(
        self,
        *,
        admission_open: Callable[[], bool] | None = None,
    ) -> DistributedCampaignFleetTick:
        """Import every durable completion, then advance every campaign once.

        Importing all completed rows before opening new decisions makes restart
        recovery deterministic.  Advancing the complete portfolio afterwards
        prevents the first slow campaign from serializing unrelated children.
        """

        if admission_open is not None and not callable(admission_open):
            raise DistributedCampaignFleetError(
                "fleet admission predicate is not callable"
            )
        epoch = self.coordinator.fence.require_current().epoch
        imported: list[ExperimentalCoordinatorImport] = []
        broker = self.coordinator.coordinator.broker
        for slot in self.slots:
            completed = broker.completed_work_digests(
                slot.campaign_digest,
                limit=slot.spec.limits.max_steps,
            )
            for work_digest in completed:
                imported.append(
                    self.coordinator.import_completed_work(
                        slot.campaign_digest,
                        slot.adapter,
                        work_digest,
                    )
                )

        published: list[ResearchWorkOrder] = []
        terminal: list[ResearchCampaignResult] = []
        for slot in self.slots:
            if admission_open is not None:
                is_open = admission_open()
                if type(is_open) is not bool:
                    raise DistributedCampaignFleetError(
                        "fleet admission predicate returned non-bool"
                    )
                if not is_open:
                    break
            result = self.coordinator.advance_and_reconcile(
                slot.spec,
                slot.initial_graph,
                slot.adapter,
                max_deliveries=self.max_deliveries,
                admission_open=admission_open,
            )
            if (
                self.record_exhausted_attempts
                and type(result) is ResearchWorkOrder
                and self.coordinator.record_exhausted_work(result, slot.adapter)
            ):
                # An exhausted task closes/advances its own campaign. Other
                # research campaigns keep running and retain final synthesis.
                result = self.coordinator.advance_and_reconcile(
                    slot.spec, slot.initial_graph, slot.adapter,
                    max_deliveries=self.max_deliveries,
                    admission_open=admission_open,
                )
            if type(result) is ResearchCampaignResult:
                terminal.append(result)
            elif type(result) is ResearchWorkOrder:
                published.append(result)
        return DistributedCampaignFleetTick(
            coordinator_epoch=epoch,
            imported=tuple(imported),
            published=tuple(sorted(published, key=lambda item: item.campaign_digest)),
            terminal_results=tuple(
                sorted(terminal, key=lambda item: item.spec.campaign_digest)
            ),
            campaign_digests=self.campaign_digests,
        )


__all__ = [
    "MAX_DISTRIBUTED_CAMPAIGNS",
    "DistributedCampaignFleetError",
    "DistributedCampaignFleetTick",
    "DistributedCampaignSlot",
    "ExperimentalDistributedCampaignFleet",
]
