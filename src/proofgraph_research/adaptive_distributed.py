"""Dynamic distributed campaign composition for Adaptive ProofGraph v1.

The adaptive journal owns graph truth and the ordinary research journals own
each node's execution truth.  This module joins those existing boundaries for
one fenced tick: reconstruct runnable child campaigns, register every campaign
before broker publication, advance the fair fleet once, project closed child
results, and durably materialize the next generation.

Outcome projection is pinned by the coordinator policy and replayed for every
recorded adaptive terminal.  A crash after recording a terminal but before
appending its successors therefore resumes from immutable child/adaptive
journals rather than relying on process memory.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Callable, Protocol, runtime_checkable

from proofgraph.canonical import SCHEMA_VERSION, validate_digest
from proofgraph.research import NO_AUTHORITY

from .adaptive import (
    MAX_ADAPTIVE_CHILDREN,
    MAX_ADAPTIVE_REFERENCES,
    AdaptiveExpansionDecision,
    AdaptiveNodeActivation,
    AdaptiveNodeBudget,
    AdaptiveNodeKind,
    AdaptiveNodeSpec,
    AdaptiveNodeTerminal,
    AdaptiveNodeTerminalDisposition,
    AdaptiveReplayState,
    AdaptiveSuccessorProposal,
)
from .adaptive_runtime import (
    AdaptiveExplorationCoordinator,
    AdaptiveNodeCampaignFactory,
    adaptive_semantic_dedup_key,
)
from .adaptive_steering import AdaptiveSteeringService
from .campaign import ResearchCampaignResult
from .distributed_campaign_fleet import (
    MAX_DISTRIBUTED_CAMPAIGNS,
    DistributedCampaignFleetTick,
    DistributedCampaignSlot,
    ExperimentalDistributedCampaignFleet,
)
from .distributed_control import (
    MAX_CONTROL_CAMPAIGNS,
    ExperimentalDistributedControlPlane,
)
from .distributed_runtime import FencedDistributedResearchCoordinator


ADAPTIVE_PROJECTED_SUCCESSOR_PROFILE = (
    "proofgraph.research.adaptive.projected-successor/1"
)
ADAPTIVE_CAMPAIGN_OUTCOME_PROFILE = (
    "proofgraph.research.adaptive.campaign-outcome/1"
)
ADAPTIVE_DISTRIBUTED_FLEET_TICK_PROFILE = (
    "proofgraph.research.adaptive.distributed-fleet-tick/1"
)

_TOKEN = re.compile(r"\A[a-z][a-z0-9_.:/@+-]{0,127}\Z")
_MAX_OBJECTIVE_BYTES = 64 * 1024
_MAX_EXPECTED_OUTPUT_BYTES = 32 * 1024
_MAX_RATIONALE_BYTES = 64 * 1024
_MAX_DISPLAY_LABEL_BYTES = 1_024


class AdaptiveDistributedError(RuntimeError):
    """The adaptive fleet composition is malformed or cross-wired."""


def _digest(value: object, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise AdaptiveDistributedError(f"{label} is not a canonical digest") from exc


def _optional_digest(value: object, label: str) -> str | None:
    return None if value is None else _digest(value, label)


def _text(value: object, label: str, maximum_bytes: int) -> str:
    if type(value) is not str or not value or value.strip() != value or "\x00" in value:
        raise AdaptiveDistributedError(f"{label} is not nonempty trimmed text")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise AdaptiveDistributedError(f"{label} is not Unicode text") from exc
    if size > maximum_bytes:
        raise AdaptiveDistributedError(f"{label} exceeds its byte bound")
    return value


def _token(value: object, label: str) -> str:
    if type(value) is not str or _TOKEN.fullmatch(value) is None:
        raise AdaptiveDistributedError(f"{label} is not an adaptive token")
    return value


def _digest_tuple(
    values: object,
    label: str,
    *,
    nonempty: bool = False,
) -> tuple[str, ...]:
    if type(values) is not tuple or len(values) > MAX_ADAPTIVE_REFERENCES:
        raise AdaptiveDistributedError(f"{label} is not a bounded tuple")
    result = tuple(_digest(item, f"{label} item") for item in values)
    if nonempty and not result:
        raise AdaptiveDistributedError(f"{label} cannot be empty")
    if result != tuple(sorted(set(result))):
        raise AdaptiveDistributedError(f"{label} must be sorted and unique")
    return result


def _authority(
    *,
    schema_version: object,
    profile: object,
    expected_profile: str,
    authority_effect: object,
    closure_created: object,
    authoritative_status_created: object,
) -> None:
    if schema_version != SCHEMA_VERSION or profile != expected_profile:
        raise AdaptiveDistributedError("adaptive distributed schema/profile changed")
    if authority_effect != NO_AUTHORITY:
        raise AdaptiveDistributedError(
            "adaptive distributed facts cannot grant authority"
        )
    if type(closure_created) is not bool or closure_created:
        raise AdaptiveDistributedError(
            "adaptive distributed facts cannot create closure"
        )
    if (
        type(authoritative_status_created) is not bool
        or authoritative_status_created
    ):
        raise AdaptiveDistributedError(
            "adaptive distributed facts cannot create authoritative status"
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveProjectedSuccessor:
    """One deterministic successor recipe returned by a pinned projector."""

    ordinal: int
    kind: AdaptiveNodeKind
    objective: str
    display_label: str
    expected_output: str
    checker_capability: str
    checker_identity_digest: str | None
    priority: int
    requested_budget: AdaptiveNodeBudget
    rationale: str
    additional_parent_node_digests: tuple[str, ...] = ()
    dependency_node_digests: tuple[str, ...] = ()
    proposal_check_digest: str | None = None
    proposer_input_digests: tuple[str, ...] | None = None
    operational_retry: bool = False
    schema_version: int = SCHEMA_VERSION
    profile: str = ADAPTIVE_PROJECTED_SUCCESSOR_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        if (
            type(self.ordinal) is not int
            or not 0 <= self.ordinal < MAX_ADAPTIVE_CHILDREN
        ):
            raise AdaptiveDistributedError("projected successor ordinal is invalid")
        if (
            type(self.kind) is not AdaptiveNodeKind
            or self.kind is AdaptiveNodeKind.ROOT
        ):
            raise AdaptiveDistributedError("projected successor kind is invalid")
        _text(self.objective, "projected successor objective", _MAX_OBJECTIVE_BYTES)
        _text(
            self.display_label,
            "projected successor display label",
            _MAX_DISPLAY_LABEL_BYTES,
        )
        _text(
            self.expected_output,
            "projected successor expected output",
            _MAX_EXPECTED_OUTPUT_BYTES,
        )
        _token(self.checker_capability, "projected successor checker capability")
        _optional_digest(
            self.checker_identity_digest,
            "projected successor checker identity",
        )
        if type(self.priority) is not int or not 0 <= self.priority <= 1_000:
            raise AdaptiveDistributedError("projected successor priority is invalid")
        if type(self.requested_budget) is not AdaptiveNodeBudget:
            raise AdaptiveDistributedError("projected successor budget has wrong type")
        self.requested_budget.__post_init__()
        _text(self.rationale, "projected successor rationale", _MAX_RATIONALE_BYTES)
        _digest_tuple(
            self.additional_parent_node_digests,
            "projected successor additional parents",
        )
        _digest_tuple(
            self.dependency_node_digests,
            "projected successor dependencies",
        )
        _optional_digest(
            self.proposal_check_digest,
            "projected successor proposal check",
        )
        if self.proposer_input_digests is not None:
            _digest_tuple(
                self.proposer_input_digests,
                "projected successor proposer inputs",
                nonempty=True,
            )
        if type(self.operational_retry) is not bool or self.operational_retry and self.kind is not AdaptiveNodeKind.CONTINUE_RESEARCH:
            raise AdaptiveDistributedError("operational retry must be an explicit continuation")
        _authority(
            schema_version=self.schema_version,
            profile=self.profile,
            expected_profile=ADAPTIVE_PROJECTED_SUCCESSOR_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveCampaignOutcome:
    """Pinned, authority-inert interpretation of one exact child terminal."""

    projector_identity_digest: str
    node_digest: str
    campaign_digest: str
    campaign_terminal_digest: str
    disposition: AdaptiveNodeTerminalDisposition
    checked_packet_digest: str | None
    successors: tuple[AdaptiveProjectedSuccessor, ...]
    schema_version: int = SCHEMA_VERSION
    profile: str = ADAPTIVE_CAMPAIGN_OUTCOME_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        _digest(self.projector_identity_digest, "outcome projector identity")
        _digest(self.node_digest, "outcome node")
        _digest(self.campaign_digest, "outcome campaign")
        _digest(self.campaign_terminal_digest, "outcome campaign terminal")
        packet = _optional_digest(
            self.checked_packet_digest,
            "outcome checked packet",
        )
        if type(self.disposition) is not AdaptiveNodeTerminalDisposition:
            raise AdaptiveDistributedError("outcome disposition has wrong type")
        if (
            self.disposition is AdaptiveNodeTerminalDisposition.PROGRESS
            and packet is None
        ):
            raise AdaptiveDistributedError("progress outcome requires a checked packet")
        if (
            type(self.successors) is not tuple
            or len(self.successors) > MAX_ADAPTIVE_CHILDREN
            or any(
                type(item) is not AdaptiveProjectedSuccessor
                for item in self.successors
            )
        ):
            raise AdaptiveDistributedError("outcome successors are malformed")
        for item in self.successors:
            item.__post_init__()
        if tuple(item.ordinal for item in self.successors) != tuple(
            range(len(self.successors))
        ):
            raise AdaptiveDistributedError(
                "outcome successor ordinals must be contiguous and declared-order"
            )
        retries = tuple(item for item in self.successors if item.operational_retry)
        if retries and (
            len(retries) != 1 or len(self.successors) != 1
            or self.disposition is not AdaptiveNodeTerminalDisposition.FAILED
        ):
            raise AdaptiveDistributedError("an operational retry requires one failed source and one replacement")
        if self.successors and packet is None and not retries:
            raise AdaptiveDistributedError(
                "an outcome with successors requires checked source material"
            )
        _authority(
            schema_version=self.schema_version,
            profile=self.profile,
            expected_profile=ADAPTIVE_CAMPAIGN_OUTCOME_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )


@runtime_checkable
class AdaptiveCampaignOutcomeProjector(Protocol):
    """Deterministically interpret one closed child under a pinned identity."""

    identity_digest: str

    def project(
        self,
        node: AdaptiveNodeSpec,
        result: ResearchCampaignResult,
    ) -> AdaptiveCampaignOutcome: ...


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveDistributedFleetTick:
    """Detached exact report of one adaptive/fleet scheduling pass."""

    exploration_digest: str
    coordinator_epoch: int
    resolved_before_tick: tuple[AdaptiveExpansionDecision, ...]
    activated_before_tick: tuple[AdaptiveNodeActivation, ...]
    reconstructed_campaign_digests: tuple[str, ...]
    registered_campaign_digests: tuple[str, ...]
    fleet_tick: DistributedCampaignFleetTick | None
    recorded_terminals: tuple[AdaptiveNodeTerminal, ...]
    projected_outcomes: tuple[AdaptiveCampaignOutcome, ...]
    ensured_successor_proposals: tuple[AdaptiveSuccessorProposal, ...]
    resolved_after_tick: tuple[AdaptiveExpansionDecision, ...]
    activated_after_tick: tuple[AdaptiveNodeActivation, ...]
    schema_version: int = SCHEMA_VERSION
    profile: str = ADAPTIVE_DISTRIBUTED_FLEET_TICK_PROFILE
    authority_effect: str = NO_AUTHORITY
    closure_created: bool = False
    authoritative_status_created: bool = False

    def __post_init__(self) -> None:
        _digest(self.exploration_digest, "distributed adaptive exploration")
        if type(self.coordinator_epoch) is not int or self.coordinator_epoch <= 0:
            raise AdaptiveDistributedError("distributed adaptive epoch is invalid")
        for rows, row_type, label in (
            (
                self.resolved_before_tick,
                AdaptiveExpansionDecision,
                "pre-tick decisions",
            ),
            (
                self.activated_before_tick,
                AdaptiveNodeActivation,
                "pre-tick activations",
            ),
            (self.recorded_terminals, AdaptiveNodeTerminal, "recorded terminals"),
            (self.projected_outcomes, AdaptiveCampaignOutcome, "projected outcomes"),
            (
                self.ensured_successor_proposals,
                AdaptiveSuccessorProposal,
                "successor proposals",
            ),
            (
                self.resolved_after_tick,
                AdaptiveExpansionDecision,
                "post-tick decisions",
            ),
            (
                self.activated_after_tick,
                AdaptiveNodeActivation,
                "post-tick activations",
            ),
        ):
            if type(rows) is not tuple or any(
                type(item) is not row_type for item in rows
            ):
                raise AdaptiveDistributedError(f"{label} have wrong types")
        exploration_rows = (
            *self.resolved_before_tick,
            *self.activated_before_tick,
            *self.recorded_terminals,
            *self.ensured_successor_proposals,
            *self.resolved_after_tick,
            *self.activated_after_tick,
        )
        if any(
            item.exploration_digest != self.exploration_digest
            for item in exploration_rows
        ):
            raise AdaptiveDistributedError(
                "adaptive tick records cross exploration identities"
            )
        for outcome in self.projected_outcomes:
            outcome.__post_init__()
        reconstructed = _digest_tuple(
            self.reconstructed_campaign_digests,
            "reconstructed campaigns",
        )
        registered = _digest_tuple(
            self.registered_campaign_digests,
            "registered campaigns",
        )
        if not set(registered).issubset(reconstructed):
            raise AdaptiveDistributedError(
                "registered campaigns must be reconstructed by the fleet"
            )
        if self.fleet_tick is None:
            if reconstructed:
                raise AdaptiveDistributedError(
                    "active campaigns require one fleet tick"
                )
        elif type(self.fleet_tick) is not DistributedCampaignFleetTick:
            raise AdaptiveDistributedError("adaptive fleet tick has wrong type")
        elif (
            self.fleet_tick.coordinator_epoch != self.coordinator_epoch
            or self.fleet_tick.campaign_digests != reconstructed
        ):
            raise AdaptiveDistributedError(
                "adaptive and child fleet epoch/campaign scope differs"
            )
        elif any(
            item.campaign_digest not in set(registered)
            for item in self.fleet_tick.published
        ):
            raise AdaptiveDistributedError(
                "adaptive fleet published an unregistered campaign"
            )
        outcome_nodes = tuple(item.node_digest for item in self.projected_outcomes)
        if len(outcome_nodes) != len(set(outcome_nodes)):
            raise AdaptiveDistributedError("adaptive tick projected a node twice")
        proposal_ids = tuple(
            item.proposal_digest for item in self.ensured_successor_proposals
        )
        if len(proposal_ids) != len(set(proposal_ids)):
            raise AdaptiveDistributedError("adaptive tick repeated a proposal")
        _authority(
            schema_version=self.schema_version,
            profile=self.profile,
            expected_profile=ADAPTIVE_DISTRIBUTED_FLEET_TICK_PROFILE,
            authority_effect=self.authority_effect,
            closure_created=self.closure_created,
            authoritative_status_created=self.authoritative_status_created,
        )


class ExperimentalAdaptiveDistributedFleet:
    """Compose one durable adaptive generation with the fair child fleet."""

    interface_version = "proofgraph.research.adaptive-distributed-fleet/1"

    def __init__(
        self,
        adaptive_coordinator: AdaptiveExplorationCoordinator,
        campaign_factory: AdaptiveNodeCampaignFactory,
        distributed_coordinator: FencedDistributedResearchCoordinator,
        control_plane: ExperimentalDistributedControlPlane,
        outcome_projector: AdaptiveCampaignOutcomeProjector,
        *,
        max_deliveries: int | None = None,
        steering_service: AdaptiveSteeringService | None = None,
    ) -> None:
        if type(adaptive_coordinator) is not AdaptiveExplorationCoordinator:
            raise TypeError("adaptive distributed fleet requires its coordinator")
        if not isinstance(campaign_factory, AdaptiveNodeCampaignFactory):
            raise TypeError("adaptive distributed fleet requires a campaign factory")
        if type(distributed_coordinator) is not FencedDistributedResearchCoordinator:
            raise TypeError("adaptive distributed fleet requires a fenced coordinator")
        if type(control_plane) is not ExperimentalDistributedControlPlane:
            raise TypeError("adaptive distributed fleet requires its control plane")
        if not isinstance(outcome_projector, AdaptiveCampaignOutcomeProjector):
            raise TypeError("adaptive distributed fleet requires an outcome projector")
        projector_identity = _digest(
            outcome_projector.identity_digest,
            "adaptive outcome projector identity",
        )
        if (
            adaptive_coordinator.policy.outcome_projection_identity_digest
            != projector_identity
        ):
            raise AdaptiveDistributedError(
                "adaptive outcome projector differs from the pinned policy"
            )
        if distributed_coordinator.fence is not control_plane.fence:
            raise AdaptiveDistributedError(
                "adaptive fleet coordinator and control fences differ"
            )
        steering_journal = adaptive_coordinator.steering_journal
        if not adaptive_coordinator.steering_service_required:
            if steering_service is not None:
                raise AdaptiveDistributedError(
                    "adaptive fleet received an unconfigured steering service"
                )
        elif (
            type(steering_service) is not AdaptiveSteeringService
            or steering_service.journal is not steering_journal
            or steering_service.fence is not distributed_coordinator.fence
            or steering_service.coordinator_id != control_plane.coordinator_id
        ):
            raise AdaptiveDistributedError(
                "adaptive steering, fleet, journal, and coordinator fence differ"
            )
        if (
            distributed_coordinator.coordinator.runner.journal
            is not adaptive_coordinator.research_journal
        ):
            raise AdaptiveDistributedError(
                "adaptive and distributed child journals differ"
            )
        if not control_plane.is_durable:
            raise AdaptiveDistributedError(
                "adaptive distributed campaign registration must be durable"
            )
        broker_path = getattr(
            distributed_coordinator.coordinator.broker,
            "durable_control_database_path",
            None,
        )
        if broker_path != str(control_plane.durable_database_path):
            raise AdaptiveDistributedError(
                "adaptive control plane and broker databases differ"
            )
        if max_deliveries is not None and (
            type(max_deliveries) is not int or not 1 <= max_deliveries <= 10_000
        ):
            raise AdaptiveDistributedError("adaptive delivery bound is invalid")
        distributed_coordinator.fence.require_current()
        self.adaptive_coordinator = adaptive_coordinator
        self.campaign_factory = campaign_factory
        self.distributed_coordinator = distributed_coordinator
        self.control_plane = control_plane
        self.outcome_projector = outcome_projector
        self.projector_identity_digest = projector_identity
        self.max_deliveries = max_deliveries
        self.steering_service = steering_service
        # One full replay repairs a crash between recording a child terminal
        # and ensuring its successor proposals.  After that seam is repaired,
        # this process only projects newly recorded outcomes.  A new process
        # constructs a new fleet and therefore performs the repair replay
        # again, preserving restart safety without quadratic live polling.
        self._repair_replay_pending = True

    def tick(
        self,
        exploration_digest: str,
        *,
        admission_open: Callable[[], bool] | None = None,
    ) -> AdaptiveDistributedFleetTick:
        """Advance one fair generation and defer new child publication."""

        if admission_open is not None and not callable(admission_open):
            raise AdaptiveDistributedError(
                "adaptive fleet admission predicate is not callable"
            )
        exploration = _digest(exploration_digest, "adaptive exploration")
        with self.distributed_coordinator.fence.guard() as epoch:
            # Repair a same-process failure after an immutable proposal append
            # before admitting work.  The service records a term/expiry
            # rejection when the original decision can no longer be applied.
            if self.steering_service is not None:
                self.steering_service.recover_pending(exploration)
            initial = self.adaptive_coordinator.adaptive_journal.resume(exploration)
            self._require_distributed_bounds(initial)
            resolved_before = self.adaptive_coordinator.resolve_pending(
                exploration,
                admission_open=admission_open,
            )
            activated_before_slots = self.adaptive_coordinator.activate_ready(
                exploration,
                self.campaign_factory,
                admission_open=admission_open,
            )
            activated_before = tuple(
                item.activation for item in activated_before_slots
            )

            runnable = self.adaptive_coordinator.runnable_slots(
                exploration,
                self.campaign_factory,
            )
            ordered_slots = tuple(
                sorted(runnable, key=lambda item: item.slot.campaign_digest)
            )
            campaign_digests = tuple(
                item.slot.campaign_digest for item in ordered_slots
            )
            should_register = True
            if admission_open is not None:
                should_register = admission_open()
                if type(should_register) is not bool:
                    raise AdaptiveDistributedError(
                        "adaptive fleet admission predicate returned non-bool"
                    )
            if should_register:
                self._register_runnable_campaigns(exploration, ordered_slots)
            registered_campaign_digests = (
                campaign_digests if should_register else ()
            )

            fleet_tick: DistributedCampaignFleetTick | None = None
            if ordered_slots:
                fleet_tick = ExperimentalDistributedCampaignFleet(
                    self.distributed_coordinator,
                    tuple(item.slot for item in ordered_slots),
                    max_deliveries=self.max_deliveries,
                ).tick(admission_open=admission_open)

            repair_replay = self._repair_replay_pending
            try:
                new_outcomes, recorded_terminals = self._record_fleet_results(
                    exploration,
                    () if fleet_tick is None else fleet_tick.terminal_results,
                )
                projected_outcomes = (
                    self._replay_projected_outcomes(exploration, new_outcomes)
                    if repair_replay
                    else tuple(new_outcomes.values())
                )
                ensured, successor_decisions = self._ensure_successors(
                    exploration,
                    projected_outcomes,
                    admission_open=admission_open,
                )
            except BaseException:
                # ``_record_fleet_results`` may already have durably recorded
                # a terminal.  Arm a full repair even if a caller catches the
                # error and reuses this fleet object instead of restarting.
                self._repair_replay_pending = True
                raise
            else:
                self._repair_replay_pending = False
            resolved_after = (
                *successor_decisions,
                *self.adaptive_coordinator.resolve_pending(
                    exploration,
                    admission_open=admission_open,
                ),
            )
            activated_after_slots = self.adaptive_coordinator.activate_ready(
                exploration,
                self.campaign_factory,
                admission_open=admission_open,
            )
            activated_after = tuple(
                item.activation for item in activated_after_slots
            )
            return AdaptiveDistributedFleetTick(
                exploration_digest=exploration,
                coordinator_epoch=epoch.epoch,
                resolved_before_tick=resolved_before,
                activated_before_tick=activated_before,
                reconstructed_campaign_digests=campaign_digests,
                registered_campaign_digests=registered_campaign_digests,
                fleet_tick=fleet_tick,
                recorded_terminals=recorded_terminals,
                projected_outcomes=projected_outcomes,
                ensured_successor_proposals=ensured,
                resolved_after_tick=resolved_after,
                activated_after_tick=activated_after,
            )

    @staticmethod
    def _require_distributed_bounds(state: AdaptiveReplayState) -> None:
        if (
            state.spec.budget.max_nodes is not None
            and state.spec.budget.max_nodes > MAX_CONTROL_CAMPAIGNS
        ):
            raise AdaptiveDistributedError(
                "adaptive node budget exceeds durable campaign registration capacity"
            )
        if state.spec.budget.max_concurrent_nodes > MAX_DISTRIBUTED_CAMPAIGNS:
            raise AdaptiveDistributedError(
                "adaptive concurrency exceeds distributed fleet capacity"
            )

    def _register_runnable_campaigns(
        self,
        exploration_digest: str,
        slots: tuple,
    ) -> None:
        """Register runnable campaigns with coordinator-derived priorities."""

        state = self.adaptive_coordinator.adaptive_journal.resume(
            exploration_digest
        )
        node_by_campaign = {
            activation.node_campaign_digest: node
            for activation in state.activations
            for node in state.materialized_nodes
            if node.node_digest == activation.node_digest
        }
        steering_by_node = {
            item.node_digest: item
            for item in self.adaptive_coordinator.steering_journal.resume(
                exploration_digest,
                adaptive_state=state,
            ).node_views
        }
        for activated in slots:
            campaign_digest = activated.slot.campaign_digest
            try:
                node = node_by_campaign[campaign_digest]
            except KeyError as exc:
                raise AdaptiveDistributedError(
                    "runnable campaign has no adaptive node"
                ) from exc
            steering = steering_by_node.get(node.node_digest)
            priority = (
                self.adaptive_coordinator.policy.effective_campaign_priority(node)
                if steering is None
                else self.adaptive_coordinator.policy.effective_campaign_priority(
                    node,
                    node_priority=steering.effective_priority,
                )
            )
            self.control_plane.register_campaign(campaign_digest, priority=priority)

    def reconcile_completed(
        self,
        exploration_digest: str,
    ) -> tuple[AdaptiveNodeTerminal, ...]:
        """Import completed work after admission closes, without new work.

        A campaign deadline stops proposal decisions, activations, and broker
        publication.  Active, deadline-clamped workers may still need bounded
        cleanup and completion submission.  This pass imports those exact
        completions, records their adaptive terminals, and retains checked
        successor proposals as pending research without materializing them.
        """

        exploration = _digest(exploration_digest, "adaptive exploration")
        with self.distributed_coordinator.fence.guard():
            state = self.adaptive_coordinator.adaptive_journal.resume(exploration)
            self._require_distributed_bounds(state)
            runnable = self.adaptive_coordinator.runnable_slots(
                exploration,
                self.campaign_factory,
            )
            ordered_slots = tuple(
                sorted(runnable, key=lambda item: item.slot.campaign_digest)
            )
            broker = self.distributed_coordinator.coordinator.broker
            for activated in ordered_slots:
                slot = activated.slot
                completed = broker.completed_work_digests(
                    slot.campaign_digest,
                    limit=slot.spec.limits.max_steps,
                )
                for work_digest in completed:
                    self.distributed_coordinator.import_completed_work(
                        slot.campaign_digest,
                        slot.adapter,
                        work_digest,
                    )

            terminal_results: list[ResearchCampaignResult] = []
            runner = self.distributed_coordinator.coordinator.runner
            for activated in ordered_slots:
                slot = activated.slot
                child_state = runner.journal.resume(slot.campaign_digest)
                # Do not initialize or open work for an untouched activation
                # during deadline cleanup. A retained child step/campaign
                # terminal still repairs the crash seam where broker ack won
                # but adaptive terminal projection did not.
                if (
                    not child_state.step_terminals
                    and child_state.campaign_terminal is None
                ):
                    continue
                opened = runner.advance_to_open_decision(
                    slot.spec,
                    slot.initial_graph,
                    slot.adapter,
                )
                if type(opened) is ResearchCampaignResult:
                    terminal_results.append(opened)

            repair_replay = self._repair_replay_pending
            try:
                new_outcomes, recorded = self._record_fleet_results(
                    exploration,
                    tuple(terminal_results),
                )
                projected = (
                    self._replay_projected_outcomes(exploration, new_outcomes)
                    if repair_replay
                    else tuple(new_outcomes.values())
                )
                self._ensure_successors(
                    exploration,
                    projected,
                    resolve=False,
                )
            except BaseException:
                self._repair_replay_pending = True
                raise
            else:
                self._repair_replay_pending = False
            return recorded

    def _record_fleet_results(
        self,
        exploration_digest: str,
        results: tuple[ResearchCampaignResult, ...],
    ) -> tuple[dict[str, AdaptiveCampaignOutcome], tuple[AdaptiveNodeTerminal, ...]]:
        if any(type(item) is not ResearchCampaignResult for item in results):
            raise AdaptiveDistributedError("adaptive fleet returned malformed results")
        state = self.adaptive_coordinator.adaptive_journal.resume(exploration_digest)
        creation_rank = {
            node.node_digest: ordinal
            for ordinal, node in enumerate(state.materialized_nodes)
        }
        activation_by_campaign = {
            item.node_campaign_digest: item for item in state.activations
        }
        ordered: list[tuple[int, AdaptiveNodeActivation, ResearchCampaignResult]] = []
        for result in results:
            activation = activation_by_campaign.get(result.spec.campaign_digest)
            if activation is None or activation.node_digest not in creation_rank:
                raise AdaptiveDistributedError(
                    "child fleet result has no adaptive activation"
                )
            ordered.append((creation_rank[activation.node_digest], activation, result))
        ordered.sort(key=lambda item: (item[0], item[1].node_digest))

        outcomes: dict[str, AdaptiveCampaignOutcome] = {}
        terminals: list[AdaptiveNodeTerminal] = []
        nodes = {item.node_digest: item for item in state.materialized_nodes}
        for _, activation, result in ordered:
            node = nodes[activation.node_digest]
            outcome = self._project(node, result)
            terminal = self.adaptive_coordinator.record_campaign_result(
                exploration_digest,
                node.node_digest,
                result,
                disposition=outcome.disposition,
                checked_packet_digest=outcome.checked_packet_digest,
            )
            self._require_outcome_terminal(outcome, terminal)
            outcomes[node.node_digest] = outcome
            terminals.append(terminal)
        return outcomes, tuple(terminals)

    def _replay_projected_outcomes(
        self,
        exploration_digest: str,
        cached: dict[str, AdaptiveCampaignOutcome],
    ) -> tuple[AdaptiveCampaignOutcome, ...]:
        state = self.adaptive_coordinator.adaptive_journal.resume(exploration_digest)
        terminal_by_node = {
            item.node_digest: item for item in state.node_terminals
        }
        activation_by_node = {
            item.node_digest: item for item in state.activations
        }
        projected: list[AdaptiveCampaignOutcome] = []
        for node in state.materialized_nodes:
            terminal = terminal_by_node.get(node.node_digest)
            if terminal is None:
                continue
            outcome = cached.get(node.node_digest)
            if outcome is None:
                activation = activation_by_node[node.node_digest]
                result = self._reconstruct_closed_result(node, activation)
                outcome = self._project(node, result)
            self._require_outcome_terminal(outcome, terminal)
            projected.append(outcome)
        return tuple(projected)

    def _reconstruct_closed_result(
        self,
        node: AdaptiveNodeSpec,
        activation: AdaptiveNodeActivation,
    ) -> ResearchCampaignResult:
        slot = self.campaign_factory.materialize(
            node,
            activation.prerequisite_terminals,
        )
        if type(slot) is not DistributedCampaignSlot:
            raise AdaptiveDistributedError(
                "adaptive factory returned another campaign slot type"
            )
        slot.__post_init__()
        if slot.campaign_digest != activation.node_campaign_digest:
            raise AdaptiveDistributedError(
                "replayed adaptive campaign identity changed"
            )
        opened = (
            self.distributed_coordinator.coordinator.runner.advance_to_open_decision(
                slot.spec,
                slot.initial_graph,
                slot.adapter,
            )
        )
        if type(opened) is not ResearchCampaignResult:
            raise AdaptiveDistributedError(
                "recorded adaptive terminal has no closed child campaign"
            )
        return opened

    def _project(
        self,
        node: AdaptiveNodeSpec,
        result: ResearchCampaignResult,
    ) -> AdaptiveCampaignOutcome:
        if (
            _digest(
                self.outcome_projector.identity_digest,
                "adaptive outcome projector identity",
            )
            != self.projector_identity_digest
        ):
            raise AdaptiveDistributedError(
                "adaptive outcome projector identity changed during exploration"
            )
        outcome = self.outcome_projector.project(node, result)
        if type(outcome) is not AdaptiveCampaignOutcome:
            raise AdaptiveDistributedError(
                "adaptive outcome projector returned another type"
            )
        outcome.__post_init__()
        if (
            outcome.projector_identity_digest != self.projector_identity_digest
            or outcome.node_digest != node.node_digest
            or outcome.campaign_digest != result.spec.campaign_digest
            or outcome.campaign_terminal_digest
            != result.terminal.campaign_terminal_digest
        ):
            raise AdaptiveDistributedError(
                "adaptive projected outcome differs from its exact child result"
            )
        return outcome

    @staticmethod
    def _require_outcome_terminal(
        outcome: AdaptiveCampaignOutcome,
        terminal: AdaptiveNodeTerminal,
    ) -> None:
        if (
            outcome.node_digest != terminal.node_digest
            or outcome.campaign_digest != terminal.campaign_digest
            or outcome.campaign_terminal_digest
            != terminal.campaign_terminal_digest
            or outcome.disposition is not terminal.disposition
            or outcome.checked_packet_digest != terminal.checked_packet_digest
        ):
            raise AdaptiveDistributedError(
                "replayed outcome differs from the recorded adaptive terminal"
            )

    def _ensure_successors(
        self,
        exploration_digest: str,
        outcomes: tuple[AdaptiveCampaignOutcome, ...],
        *,
        resolve: bool = True,
        admission_open: Callable[[], bool] | None = None,
    ) -> tuple[
        tuple[AdaptiveSuccessorProposal, ...],
        tuple[AdaptiveExpansionDecision, ...],
    ]:
        ensured: list[AdaptiveSuccessorProposal] = []
        resolved: list[AdaptiveExpansionDecision] = []
        seen: set[str] = set()
        for outcome in outcomes:
            expected_nodes: list[str] = []
            for successor in outcome.successors:
                state = self.adaptive_coordinator.adaptive_journal.resume(
                    exploration_digest
                )
                node = self._successor_node(state, outcome, successor)
                expected_nodes.append(node.node_digest)
                proposal = self.adaptive_coordinator.append_successor(
                    node,
                    proposer_terminal_digest=self._terminal_for_node(
                        state,
                        outcome.node_digest,
                    ).terminal_digest,
                    rationale=successor.rationale,
                    proposal_check_digest=successor.proposal_check_digest,
                    proposer_input_digests=successor.proposer_input_digests,
                    operational_retry=successor.operational_retry,
                )
                if proposal.proposal_digest not in seen:
                    seen.add(proposal.proposal_digest)
                    ensured.append(proposal)
                # A later intent in the same checked packet may depend on this
                # local sibling. Resolve in declaration order so that such a
                # dependency names durable graph state, never an inert node.
                if resolve:
                    resolved.extend(
                        self.adaptive_coordinator.resolve_pending(
                            exploration_digest,
                            max_decisions=1,
                            admission_open=admission_open,
                        )
                    )
            replayed = self.adaptive_coordinator.adaptive_journal.resume(
                exploration_digest
            )
            source_terminal = self._terminal_for_node(
                replayed,
                outcome.node_digest,
            )
            observed_nodes = tuple(
                proposal.proposed_node_digest
                for proposal in replayed.proposals
                if proposal.proposer_node_terminal_digest
                == source_terminal.terminal_digest
            )
            if observed_nodes != tuple(expected_nodes):
                raise AdaptiveDistributedError(
                    "replayed projector changed its durable successor sequence"
                )
        return tuple(ensured), tuple(resolved)

    def _successor_node(
        self,
        state: AdaptiveReplayState,
        outcome: AdaptiveCampaignOutcome,
        successor: AdaptiveProjectedSuccessor,
    ) -> AdaptiveNodeSpec:
        materialized = {
            item.node_digest: item for item in state.materialized_nodes
        }
        available_ids = {
            *materialized,
            *(item.proposed_node_digest for item in state.proposals),
        }
        nodes = {
            item.node_digest: item
            for item in state.all_nodes
            if item.node_digest in available_ids
        }
        if outcome.node_digest not in materialized:
            raise AdaptiveDistributedError(
                "projected successor source is not materialized"
            )
        parents = tuple(
            sorted(
                {
                    outcome.node_digest,
                    *successor.additional_parent_node_digests,
                }
            )
        )
        dependencies = successor.dependency_node_digests
        references = tuple(sorted({*parents, *dependencies}))
        missing = set(references) - set(nodes)
        if missing:
            raise AdaptiveDistributedError(
                "projected successor references a future or unknown node"
            )
        depth = 1 + max(nodes[item].depth for item in references)
        semantic_key = adaptive_semantic_dedup_key(
            kind=successor.kind,
            objective=successor.objective,
            expected_output=successor.expected_output,
            prerequisite_node_digests=references,
            checker_capability=successor.checker_capability,
            checker_identity_digest=successor.checker_identity_digest,
            coordinator_policy_digest=state.spec.coordinator_policy_digest,
        )
        return AdaptiveNodeSpec(
            exploration_digest=state.spec.exploration_digest,
            root_node_digest=state.root_node.node_digest,
            parent_node_digests=parents,
            dependency_node_digests=dependencies,
            depth=depth,
            semantic_dedup_key=semantic_key,
            objective=successor.objective,
            display_label=successor.display_label,
            kind=successor.kind,
            expected_output=successor.expected_output,
            checker_capability=successor.checker_capability,
            checker_identity_digest=successor.checker_identity_digest,
            priority=successor.priority,
            requested_budget=successor.requested_budget,
        ).with_digest()

    @staticmethod
    def _terminal_for_node(
        state: AdaptiveReplayState,
        node_digest: str,
    ) -> AdaptiveNodeTerminal:
        terminal = next(
            (item for item in state.node_terminals if item.node_digest == node_digest),
            None,
        )
        if terminal is None:
            raise AdaptiveDistributedError(
                "projected successor source terminal disappeared"
            )
        return terminal


__all__ = [
    "ADAPTIVE_CAMPAIGN_OUTCOME_PROFILE",
    "ADAPTIVE_DISTRIBUTED_FLEET_TICK_PROFILE",
    "ADAPTIVE_PROJECTED_SUCCESSOR_PROFILE",
    "AdaptiveCampaignOutcome",
    "AdaptiveCampaignOutcomeProjector",
    "AdaptiveDistributedError",
    "AdaptiveDistributedFleetTick",
    "AdaptiveProjectedSuccessor",
    "ExperimentalAdaptiveDistributedFleet",
]
