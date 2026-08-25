"""Coordinator-owned composition for the experimental durable broker.

The broker and worker remain authority-inert. This private layer deliberately
owns the campaign runner and trusted checker registry, enforcing the stage
order: reconstruct worker completion/provenance, replay the checker, append (or
find) the journal terminal, create post-replay acceptance provenance bound to
the configured verification boundary, then atomically acknowledge the broker.
The requirement is declarative until an identity-bearing verifier runner is
introduced; this emulator does not claim that it identifies the executing host.
"""

from __future__ import annotations

from dataclasses import dataclass

from ._experimental_sqlite_broker import (
    ExperimentalBrokerError,
    ExperimentalBrokerWorkState,
    ExperimentalSQLiteResearchBroker,
)
from .campaign import ResearchCampaignRunner
from .components import ResearchComponentError, ResearchComponentRegistry
from .distributed_contract import (
    ResearchWorkCompletion,
    ResearchWorkOrder,
    work_order_for_open_decision,
)
from .journal import ResearchStepTerminal
from .models import CheckedResearchAttempt, ResearchCheckResult
from .protocols import ResearchDomainAdapter
from .verification_environment import (
    CoordinatorAcceptanceReceipt,
    DeclaredWorkerEnvironmentClaim,
    ConfiguredVerificationBoundary,
    WorkerExecutionEnvironmentIdentity,
    WorkerExecutionEnvironmentRequirement,
)


@dataclass(frozen=True, slots=True)
class ExperimentalCoordinatorImport:
    """One trusted replay and journal acceptance followed by broker ack."""

    work: ResearchWorkOrder
    completion: ResearchWorkCompletion
    attempt: CheckedResearchAttempt
    worker_environment: WorkerExecutionEnvironmentIdentity
    worker_environment_requirement: WorkerExecutionEnvironmentRequirement
    worker_environment_claim: DeclaredWorkerEnvironmentClaim
    configured_verification_boundary: ConfiguredVerificationBoundary
    trusted_check_result: ResearchCheckResult
    terminal: ResearchStepTerminal
    acceptance_receipt: CoordinatorAcceptanceReceipt
    broker_state: ExperimentalBrokerWorkState

    def __post_init__(self) -> None:
        exact_types = (
            (self.work, ResearchWorkOrder, "work"),
            (self.completion, ResearchWorkCompletion, "completion"),
            (self.attempt, CheckedResearchAttempt, "attempt"),
            (
                self.worker_environment,
                WorkerExecutionEnvironmentIdentity,
                "worker environment",
            ),
            (
                self.worker_environment_requirement,
                WorkerExecutionEnvironmentRequirement,
                "worker environment requirement",
            ),
            (
                self.worker_environment_claim,
                DeclaredWorkerEnvironmentClaim,
                "worker environment claim",
            ),
            (
                self.configured_verification_boundary,
                ConfiguredVerificationBoundary,
                "verification boundary",
            ),
            (self.trusted_check_result, ResearchCheckResult, "trusted check"),
            (self.terminal, ResearchStepTerminal, "terminal"),
            (
                self.acceptance_receipt,
                CoordinatorAcceptanceReceipt,
                "acceptance receipt",
            ),
            (self.broker_state, ExperimentalBrokerWorkState, "broker state"),
        )
        for value, expected, label in exact_types:
            if type(value) is not expected:
                raise ExperimentalBrokerError(
                    f"coordinator import {label} has wrong type"
                )
        if (
            self.attempt.submission is None
            or self.completion.work_digest != self.work.work_digest
            or self.completion.action_digest
            != self.attempt.action.binding.action_digest
            or self.completion.submission_digest
            != self.attempt.submission.payload_digest
            or self.completion.telemetry_digest
            != self.attempt.telemetry.payload_digest
            or self.completion.check_result_digest
            != self.trusted_check_result.check_digest
            or self.attempt.check_result != self.trusted_check_result
            or self.terminal.campaign_digest != self.work.campaign_digest
            or self.terminal.ordinal != self.work.ordinal
            or self.terminal.decision_digest != self.work.decision_digest
            or self.terminal.action_digest != self.work.action_digest
            or self.terminal.submission_digest != self.completion.submission_digest
            or self.terminal.telemetry_digest != self.completion.telemetry_digest
            or self.terminal.check_result_digest
            != self.trusted_check_result.check_digest
            or self.broker_state.work_digest != self.work.work_digest
            or self.broker_state.campaign_digest != self.work.campaign_digest
            or self.broker_state.decision_digest != self.work.decision_digest
            or self.broker_state.completion_digest
            != self.completion.completion_digest
            or self.broker_state.worker_environment_identity_digest
            != self.worker_environment.worker_environment_identity_digest
            or self.broker_state.worker_environment_requirement_digest
            != self.worker_environment_requirement.worker_environment_requirement_digest
            or self.broker_state.worker_environment_claim_digest
            != self.worker_environment_claim.worker_environment_claim_digest
            or self.broker_state.configured_verification_boundary_digest
            != self.configured_verification_boundary.configured_verification_boundary_digest
            or self.broker_state.accepted_terminal_digest
            != self.terminal.terminal_digest
            or self.broker_state.coordinator_acceptance_receipt_digest
            != self.acceptance_receipt.acceptance_receipt_digest
            or self.broker_state.status != "acknowledged"
        ):
            raise ExperimentalBrokerError(
                "coordinator import components differ from accepted work"
            )
        try:
            self.acceptance_receipt.require_for(
                self.worker_environment_requirement,
                self.worker_environment,
                self.worker_environment_claim,
                self.configured_verification_boundary,
                self.work,
                self.completion,
                self.attempt,
                self.trusted_check_result,
                self.terminal,
            )
        except (TypeError, ValueError) as exc:
            raise ExperimentalBrokerError(
                "coordinator import acceptance receipt is not cross-bound"
            ) from exc


class ExperimentalDistributedResearchCoordinator:
    """Private single-writer orchestration boundary for the local emulator."""

    interface_version = "proofgraph.research.experimental-coordinator/4"

    def __init__(
        self,
        runner: ResearchCampaignRunner,
        broker: ExperimentalSQLiteResearchBroker,
        component_registry: ResearchComponentRegistry,
        worker_environment: WorkerExecutionEnvironmentIdentity,
        configured_verification_boundary: ConfiguredVerificationBoundary,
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
        if type(worker_environment) is not WorkerExecutionEnvironmentIdentity:
            raise ExperimentalBrokerError(
                "experimental coordinator requires an exact worker environment"
            )
        if type(configured_verification_boundary) is not ConfiguredVerificationBoundary:
            raise ExperimentalBrokerError(
                "experimental coordinator requires an exact configured verification "
                "boundary"
            )
        worker_environment.require_valid_digest()
        configured_verification_boundary.require_valid_digest()
        self.runner = runner
        self.broker = broker
        self.component_registry = component_registry
        self.worker_environment = worker_environment
        self.configured_verification_boundary = configured_verification_boundary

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
            self.configured_verification_boundary.require_checker(work.checker_identity_digest)
        except (ResearchComponentError, TypeError, ValueError) as exc:
            raise ExperimentalBrokerError(
                "trusted coordinator checker is unavailable for open work"
            ) from exc
        return self.broker.publish(
            work,
            action,
            worker_environment=self.worker_environment,
            configured_verification_boundary=self.configured_verification_boundary,
            max_deliveries=max_deliveries,
        )

    def import_completed_work(
        self,
        campaign_digest: str,
        adapter: ResearchDomainAdapter,
        work_digest: str,
    ) -> ExperimentalCoordinatorImport:
        """Replay, journal-accept, issue receipt, and acknowledge in order.

        An exception before journal acceptance leaves the completion replayable.
        A crash after journal append but before acknowledgement is recovered by
        retry: journal acceptance, receipt construction, and broker ack are all
        exact and idempotent.
        """

        result = self.broker.result(work_digest)
        if result is None:
            raise ExperimentalBrokerError(
                "experimental coordinator work has no completed result"
            )
        if (
            result.worker_environment != self.worker_environment
            or type(result.worker_environment_requirement)
            is not WorkerExecutionEnvironmentRequirement
            or type(result.worker_environment_claim)
            is not DeclaredWorkerEnvironmentClaim
            or result.configured_verification_boundary != self.configured_verification_boundary
        ):
            raise ExperimentalBrokerError(
                "completed work does not carry the configured routing/provenance"
            )
        try:
            trusted_check_result = self.component_registry.require_trusted_check(
                result.attempt,
                self.broker.resolved_inputs(result.work),
            )
        except ResearchComponentError as exc:
            raise ExperimentalBrokerError(
                "trusted coordinator checker replay rejected the completion"
            ) from exc
        if type(trusted_check_result) is not ResearchCheckResult:
            raise ExperimentalBrokerError(
                "completed distributed work lacks a trusted replay result"
            )
        terminal = self.runner.accept_work_completion(
            campaign_digest,
            adapter,
            result.work,
            result.completion,
            result.attempt,
        )
        acceptance_receipt = CoordinatorAcceptanceReceipt.bind(
            result.worker_environment_requirement,
            self.worker_environment,
            result.worker_environment_claim,
            self.configured_verification_boundary,
            result.work,
            result.completion,
            result.attempt,
            trusted_check_result,
            terminal,
        )
        broker_state = self.broker.acknowledge(
            result.work.work_digest,
            result.completion.completion_digest,
            configured_verification_boundary=self.configured_verification_boundary,
            terminal=terminal,
            acceptance_receipt=acceptance_receipt,
        )
        return ExperimentalCoordinatorImport(
            result.work,
            result.completion,
            result.attempt,
            self.worker_environment,
            result.worker_environment_requirement,
            result.worker_environment_claim,
            self.configured_verification_boundary,
            trusted_check_result,
            terminal,
            acceptance_receipt,
            broker_state,
        )


__all__ = [
    "ExperimentalCoordinatorImport",
    "ExperimentalDistributedResearchCoordinator",
]
