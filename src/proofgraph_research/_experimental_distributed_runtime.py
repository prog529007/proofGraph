"""Coordinator-owned composition for the experimental durable broker.

The broker remains authority-inert.  This private module is the only
experimental layer that deliberately holds both a campaign runner and the
transport broker, so the required order is explicit: revalidate retained
completion bytes, append (or idempotently find) the journal terminal, then
acknowledge transport bookkeeping.
"""

from __future__ import annotations

from dataclasses import dataclass

from ._experimental_sqlite_broker import (
    ExperimentalBrokerError,
    ExperimentalBrokerWorkState,
)
from .campaign import ResearchCampaignRunner
from .distributed_backends import DistributedCoordinatorBrokerBackend
from .distributed_contract import (
    ResearchWorkCompletion,
    ResearchWorkOrder,
    work_order_for_open_decision,
)
from .journal import ResearchStepTerminal
from .protocols import ResearchDomainAdapter


@dataclass(frozen=True, slots=True)
class ExperimentalCoordinatorImport:
    """One journal acceptance followed by non-authoritative broker ack."""

    work: ResearchWorkOrder
    completion: ResearchWorkCompletion
    terminal: ResearchStepTerminal
    broker_state: ExperimentalBrokerWorkState

    def __post_init__(self) -> None:
        if type(self.work) is not ResearchWorkOrder:
            raise ExperimentalBrokerError("coordinator import work has wrong type")
        if type(self.completion) is not ResearchWorkCompletion:
            raise ExperimentalBrokerError(
                "coordinator import completion has wrong type"
            )
        if type(self.terminal) is not ResearchStepTerminal:
            raise ExperimentalBrokerError(
                "coordinator import terminal has wrong type"
            )
        if type(self.broker_state) is not ExperimentalBrokerWorkState:
            raise ExperimentalBrokerError(
                "coordinator import broker state has wrong type"
            )
        if (
            self.completion.work_digest != self.work.work_digest
            or self.terminal.campaign_digest != self.work.campaign_digest
            or self.terminal.ordinal != self.work.ordinal
            or self.terminal.decision_digest != self.work.decision_digest
            or self.terminal.action_digest != self.work.action_digest
            or self.broker_state.work_digest != self.work.work_digest
            or self.broker_state.campaign_digest != self.work.campaign_digest
            or self.broker_state.decision_digest != self.work.decision_digest
            or self.broker_state.completion_digest
            != self.completion.completion_digest
            or self.broker_state.status != "acknowledged"
        ):
            raise ExperimentalBrokerError(
                "coordinator import components differ from accepted work"
            )


class ExperimentalDistributedResearchCoordinator:
    """Private single-writer orchestration boundary for the local emulator."""

    interface_version = "proofgraph.research.experimental-coordinator/1"

    def __init__(
        self,
        runner: ResearchCampaignRunner,
        broker: DistributedCoordinatorBrokerBackend,
    ) -> None:
        if type(runner) is not ResearchCampaignRunner:
            raise ExperimentalBrokerError(
                "experimental coordinator requires an exact campaign runner"
            )
        if not isinstance(broker, DistributedCoordinatorBrokerBackend):
            raise ExperimentalBrokerError(
                "experimental coordinator requires a coordinator broker backend"
            )
        self.runner = runner
        self.broker = broker

    def publish_open_work(
        self,
        campaign_digest: str,
        adapter: ResearchDomainAdapter,
        *,
        max_deliveries: int | None = None,
    ) -> ResearchWorkOrder:
        """Reconstruct and publish the campaign's one durable open decision."""

        work, action = work_order_for_open_decision(
            self.runner.journal,
            campaign_digest,
            adapter=adapter,
        )
        return self.broker.publish(
            work,
            action,
            max_deliveries=max_deliveries,
        )

    def import_completed_work(
        self,
        campaign_digest: str,
        adapter: ResearchDomainAdapter,
        work_digest: str,
    ) -> ExperimentalCoordinatorImport:
        """Revalidate completion, accept journal state, then acknowledge.

        An exception before journal acceptance leaves the broker completion
        replayable.  A crash after the append but before acknowledgement is
        recovered by retrying this method: campaign acceptance and broker
        acknowledgement are independently idempotent.
        """

        result = self.broker.result(work_digest)
        if result is None:
            raise ExperimentalBrokerError(
                "experimental coordinator work has no completed result"
            )
        terminal = self.runner.accept_work_completion(
            campaign_digest,
            adapter,
            result.work,
            result.completion,
            result.attempt,
        )
        broker_state = self.broker.acknowledge(
            result.work.work_digest,
            result.completion.completion_digest,
        )
        return ExperimentalCoordinatorImport(
            result.work,
            result.completion,
            terminal,
            broker_state,
        )


__all__ = [
    "ExperimentalCoordinatorImport",
    "ExperimentalDistributedResearchCoordinator",
]
