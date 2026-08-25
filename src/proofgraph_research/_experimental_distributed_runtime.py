"""Coordinator-owned composition for the experimental durable broker.

The broker remains authority-inert.  This private module is the only
experimental layer that deliberately holds both a campaign runner and the
transport broker, so the required order is explicit: revalidate retained
completion/appliance bytes, rerun the trusted checker, append (or idempotently
find) the journal terminal, then acknowledge transport bookkeeping.
"""

from __future__ import annotations

from dataclasses import dataclass

from ._experimental_sqlite_broker import (
    ExperimentalBrokerError,
    ExperimentalBrokerWorkState,
    ExperimentalSQLiteResearchBroker,
)
from .campaign import ResearchCampaignRunner
from .components import (
    ResearchComponentError,
    ResearchComponentRegistry,
)
from .distributed_contract import (
    ResearchWorkCompletion,
    ResearchWorkOrder,
    work_order_for_open_decision,
)
from .journal import ResearchStepTerminal
from .models import CheckedResearchAttempt
from .protocols import ResearchDomainAdapter
from .verifier_appliance import (
    VerifierApplianceIdentity,
    VerifierApplianceObservation,
    VerifierApplianceRunReceipt,
    VerifierApplianceWorkBinding,
)


@dataclass(frozen=True, slots=True)
class ExperimentalCoordinatorImport:
    """One journal acceptance followed by non-authoritative broker ack."""

    work: ResearchWorkOrder
    completion: ResearchWorkCompletion
    attempt: CheckedResearchAttempt
    appliance_identity: VerifierApplianceIdentity
    appliance_work_binding: VerifierApplianceWorkBinding
    appliance_observation: VerifierApplianceObservation
    appliance_run_receipt: VerifierApplianceRunReceipt
    terminal: ResearchStepTerminal
    broker_state: ExperimentalBrokerWorkState

    def __post_init__(self) -> None:
        if type(self.work) is not ResearchWorkOrder:
            raise ExperimentalBrokerError("coordinator import work has wrong type")
        if type(self.completion) is not ResearchWorkCompletion:
            raise ExperimentalBrokerError(
                "coordinator import completion has wrong type"
            )
        if type(self.attempt) is not CheckedResearchAttempt:
            raise ExperimentalBrokerError(
                "coordinator import attempt has wrong type"
            )
        if type(self.appliance_identity) is not VerifierApplianceIdentity:
            raise ExperimentalBrokerError(
                "coordinator import appliance identity has wrong type"
            )
        if type(self.appliance_work_binding) is not VerifierApplianceWorkBinding:
            raise ExperimentalBrokerError(
                "coordinator import appliance work binding has wrong type"
            )
        if type(self.appliance_observation) is not VerifierApplianceObservation:
            raise ExperimentalBrokerError(
                "coordinator import appliance observation has wrong type"
            )
        if type(self.appliance_run_receipt) is not VerifierApplianceRunReceipt:
            raise ExperimentalBrokerError(
                "coordinator import appliance run receipt has wrong type"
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
            or self.completion.action_digest
            != self.attempt.action.binding.action_digest
            or self.completion.submission_digest
            != (
                None
                if self.attempt.submission is None
                else self.attempt.submission.payload_digest
            )
            or self.completion.telemetry_digest
            != self.attempt.telemetry.payload_digest
            or self.completion.check_result_digest
            != (
                None
                if self.attempt.check_result is None
                else self.attempt.check_result.check_digest
            )
            or self.terminal.campaign_digest != self.work.campaign_digest
            or self.terminal.ordinal != self.work.ordinal
            or self.terminal.decision_digest != self.work.decision_digest
            or self.terminal.action_digest != self.work.action_digest
            or self.terminal.submission_digest != self.completion.submission_digest
            or self.terminal.telemetry_digest != self.completion.telemetry_digest
            or self.terminal.check_result_digest
            != self.completion.check_result_digest
            or self.broker_state.work_digest != self.work.work_digest
            or self.broker_state.campaign_digest != self.work.campaign_digest
            or self.broker_state.decision_digest != self.work.decision_digest
            or self.broker_state.completion_digest
            != self.completion.completion_digest
            or self.broker_state.appliance_identity_digest
            != self.appliance_identity.appliance_identity_digest
            or self.broker_state.appliance_work_binding_digest
            != self.appliance_work_binding.work_binding_digest
            or self.broker_state.appliance_observation_digest
            != self.appliance_observation.observation_digest
            or self.broker_state.appliance_run_receipt_digest
            != self.appliance_run_receipt.run_receipt_digest
            or self.broker_state.status != "acknowledged"
        ):
            raise ExperimentalBrokerError(
                "coordinator import components differ from accepted work"
            )
        try:
            self.appliance_run_receipt.require_for(
                self.appliance_work_binding,
                self.appliance_identity,
                self.appliance_observation,
                self.work,
                self.completion,
                self.attempt,
                lease_consumer_id=self.appliance_run_receipt.lease_consumer_id,
                lease_generation=self.appliance_run_receipt.lease_generation,
            )
        except (TypeError, ValueError) as exc:
            raise ExperimentalBrokerError(
                "coordinator import appliance receipt is not cross-bound"
            ) from exc


class ExperimentalDistributedResearchCoordinator:
    """Private single-writer orchestration boundary for the local emulator."""

    interface_version = "proofgraph.research.experimental-coordinator/2"

    def __init__(
        self,
        runner: ResearchCampaignRunner,
        broker: ExperimentalSQLiteResearchBroker,
        component_registry: ResearchComponentRegistry,
        appliance_identity: VerifierApplianceIdentity,
    ) -> None:
        if type(runner) is not ResearchCampaignRunner:
            raise ExperimentalBrokerError(
                "experimental coordinator requires an exact campaign runner"
            )
        if type(broker) is not ExperimentalSQLiteResearchBroker:
            raise ExperimentalBrokerError(
                "experimental coordinator requires an exact SQLite broker"
            )
        if type(component_registry) is not ResearchComponentRegistry:
            raise ExperimentalBrokerError(
                "experimental coordinator requires an exact component registry"
            )
        if type(appliance_identity) is not VerifierApplianceIdentity:
            raise ExperimentalBrokerError(
                "experimental coordinator requires an exact appliance identity"
            )
        appliance_identity.require_valid_digest()
        self.runner = runner
        self.broker = broker
        self.component_registry = component_registry
        self.appliance_identity = appliance_identity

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
        try:
            self.component_registry.trusted_checker_for(action)
        except ResearchComponentError as exc:
            raise ExperimentalBrokerError(
                "trusted coordinator checker is unavailable for open work"
            ) from exc
        return self.broker.publish(
            work,
            action,
            appliance_identity=self.appliance_identity,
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
        if (
            result.appliance_identity != self.appliance_identity
            or type(result.appliance_work_binding)
            is not VerifierApplianceWorkBinding
            or type(result.appliance_observation)
            is not VerifierApplianceObservation
            or type(result.appliance_run_receipt)
            is not VerifierApplianceRunReceipt
        ):
            raise ExperimentalBrokerError(
                "completed work does not carry the configured appliance provenance"
            )
        try:
            self.component_registry.require_trusted_check(
                result.attempt,
                self.broker.resolved_inputs(result.work),
            )
        except ResearchComponentError as exc:
            raise ExperimentalBrokerError(
                "trusted coordinator checker replay rejected the completion"
            ) from exc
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
            result.attempt,
            result.appliance_identity,
            result.appliance_work_binding,
            result.appliance_observation,
            result.appliance_run_receipt,
            terminal,
            broker_state,
        )


__all__ = [
    "ExperimentalCoordinatorImport",
    "ExperimentalDistributedResearchCoordinator",
]
