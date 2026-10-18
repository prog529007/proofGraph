"""Owner-pinned execution routes for independently checked adaptive nodes."""

from __future__ import annotations

from dataclasses import dataclass, replace

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from .adaptive import ADAPTIVE_RETRY_PROPOSAL_PROFILE, AdaptiveNodeKind, AdaptiveNodeTerminalDisposition
from .adaptive_node_campaign import AdaptiveNodeCampaignError, AdaptivePacketOutcomeProjector
from .adaptive_distributed import AdaptiveProjectedSuccessor
from .adaptive_packet import AdaptiveResearchPacket
from .network_placement import NetworkPlacement


MAX_NETWORK_EXECUTION_PROFILES = 8
INHERITED_PROFILE_NODE_KINDS = frozenset((
    AdaptiveNodeKind.CONTINUE_RESEARCH, AdaptiveNodeKind.REPAIR, AdaptiveNodeKind.DEEPEN,
))


@dataclass(frozen=True)
class NetworkNodeRoute:
    kind: AdaptiveNodeKind
    worker_identity_digest: str
    checker_identity_digest: str

    def __post_init__(self):
        if type(self.kind) is not AdaptiveNodeKind or self.kind is AdaptiveNodeKind.ROOT:
            raise ValueError("network successor route requires a non-root node kind")
        if self.kind in INHERITED_PROFILE_NODE_KINDS:
            raise ValueError("continuation, repair, and deepen nodes must inherit their source profile")
        validate_digest(self.worker_identity_digest)
        validate_digest(self.checker_identity_digest)

    @property
    def route(self):
        return self.worker_identity_digest, self.checker_identity_digest

    def to_dict(self):
        return {"kind": self.kind.value, "worker_identity_digest": self.worker_identity_digest,
                "checker_identity_digest": self.checker_identity_digest}

    @classmethod
    def from_dict(cls, value):
        result = cls(AdaptiveNodeKind(value["kind"]), value["worker_identity_digest"], value["checker_identity_digest"])
        if result.to_dict() != value:
            raise ValueError("network node route has inexact fields")
        return result


class NetworkCampaignFactory:
    """Materialize each node with its owner-assigned exact execution profile."""

    def __init__(self, factories, node_routes, *, plan=None, receipt_digests=None, capacity=None):
        self.factories = tuple(factories)
        self.node_routes = tuple(node_routes)
        self.by_checker = {item.checker_identity_digest: item for item in self.factories}
        if not 2 <= len(self.factories) <= MAX_NETWORK_EXECUTION_PROFILES or len(self.by_checker) != len(self.factories):
            raise ValueError("network routing requires two to eight distinct approved profiles")
        self.default = self.factories[0]
        self.adaptive_journal = self.default.adaptive_journal
        self.research_journal = self.default.research_journal
        if any(item.adaptive_journal is not self.adaptive_journal or item.research_journal is not self.research_journal
               for item in self.factories):
            raise ValueError("network profile factories must share journals")
        approved = {(item.worker_identity_digest, item.checker_identity_digest) for item in self.factories}
        for route in self.node_routes:
            route.__post_init__()
            if route.route not in approved:
                raise ValueError("node route is not approved")
        self.by_kind = {item.kind: item.checker_identity_digest for item in self.node_routes}
        if len(self.by_kind) != len(self.node_routes):
            raise ValueError("node route kinds must be unique")
        self.worker_identity_digest = self.default.worker_identity_digest
        self.checker_identity_digest = self.default.checker_identity_digest
        self.placement = None if plan is None else NetworkPlacement(self, plan, receipt_digests, capacity)

    def successor_checker_identity(self, source, kind, *, ordinal=0, packet=None):
        if source.checker_identity_digest not in self.by_checker:
            raise AdaptiveNodeCampaignError("source node uses an unapproved execution profile")
        if self.placement is not None:
            return self.placement.select(source, kind, ordinal, packet=packet)
        return self.by_kind.get(kind, source.checker_identity_digest)

    def factory_for_node(self, node, *, state=None):
        node.require_valid_digest()
        if state is None:
            state = self.adaptive_journal.resume(node.exploration_digest)
        nodes = {item.node_digest: item for item in state.materialized_nodes}
        if nodes.get(node.node_digest) != node:
            raise AdaptiveNodeCampaignError("routed node is not materialized")
        expected = self.checker_identity_digest
        if node.kind is not AdaptiveNodeKind.ROOT:
            proposal = next(item for item in state.proposals if item.proposed_node_digest == node.node_digest)
            if self.placement is not None:
                receipt = self.placement.by_node[node.node_digest][1]
                if receipt["source_node_digest"] != proposal.proposer_node_digest or receipt["kind"] != node.kind.value:
                    raise AdaptiveNodeCampaignError("node differs from its durable placement receipt")
                if receipt["retry"] != (proposal.profile == ADAPTIVE_RETRY_PROPOSAL_PROFILE):
                    raise AdaptiveNodeCampaignError("node retry provenance differs from its placement")
                expected = receipt["target_checker_identity_digest"]
            else:
                expected = self.successor_checker_identity(nodes[proposal.proposer_node_digest], node.kind)
        if node.checker_identity_digest != expected:
            raise AdaptiveNodeCampaignError("node execution profile differs from the owner routing policy")
        return self.by_checker[expected]

    def materialize_with_context(self, node, prerequisites):
        selected = self.factory_for_node(node)
        handoff = None if self.placement is None or node.kind is AdaptiveNodeKind.ROOT else self.placement.handoff(node)
        return selected.materialize_with_context(node, prerequisites, handoff=handoff)

    def materialize(self, node, prerequisites):
        return self.materialize_with_context(node, prerequisites).slot

    def validate_state(self, exploration_digest):
        state = self.adaptive_journal.resume(exploration_digest)
        if self.placement is not None:
            self.placement.validate_state(state)
        for node in state.materialized_nodes:
            self.factory_for_node(node, state=state)
            if self.placement is not None and node.kind is not AdaptiveNodeKind.ROOT:
                self.placement.handoff(node)


class _RoutedPacketProjector(AdaptivePacketOutcomeProjector):
    def __init__(self, router, **kwargs):
        self.router = router
        super().__init__(**kwargs)

    def _successor_checker_identity(self, source, kind, *, ordinal, packet):
        return self.router.successor_checker_identity(source, kind, ordinal=ordinal, packet=packet)

    def _bind_successor(self, source, projected, prospective):
        if self.router.placement is not None:
            self.router.placement.bind(source, projected.kind, projected.ordinal, prospective)


class NetworkOutcomeProjector:
    """Pin routing and all checkers in one deterministic expansion policy."""

    def __init__(self, factory: NetworkCampaignFactory, successor_budget):
        self.factory = factory
        self.projectors = {
            item.checker_identity_digest: _RoutedPacketProjector(
                factory, adaptive_journal=factory.adaptive_journal, research_journal=factory.research_journal,
                checker_identity_digest=item.checker_identity_digest, successor_budget=successor_budget,
                convergence=item.discovery_memory)
            for item in factory.factories
        }
        material = {
            "profile": "proofgraph.research.network-outcome-projector/1",
            "default_checker_identity_digest": factory.checker_identity_digest,
            "executions": [{
                "execution": item.execution_profile.to_dict(),
                "max_peak_memory_bytes": item.max_peak_memory_bytes,
                "projector_identity_digest": self.projectors[item.checker_identity_digest].identity_digest,
            } for item in factory.factories],
            "node_routes": [item.to_dict() for item in factory.node_routes],
            "unmapped_node_route": "inherit_source",
            "inherited_profile_node_kinds": sorted(item.value for item in INHERITED_PROFILE_NODE_KINDS),
            "cross_profile_workspace": "fresh",
        }
        if factory.placement is not None:
            material.update(profile="proofgraph.research.network-outcome-projector/2", routing_plan=factory.placement.plan.to_dict())
        self.identity_digest = sha256_digest(canonical_json_bytes(material))

    def project(self, node, result):
        selected = self.factory.factory_for_node(node)
        state = self.factory.adaptive_journal.resume(node.exploration_digest)
        activation = next(item for item in state.activations if item.node_digest == node.node_digest)
        if activation.node_campaign_digest != result.spec.campaign_digest:
            raise AdaptiveNodeCampaignError("projected campaign differs from the assigned node")
        for step in result.journal_state.step_terminals:
            attempt = self.factory.research_journal.load_checked_attempt(
                action_digest=step.action_digest, submission_digest=step.submission_digest,
                telemetry_digest=step.telemetry_digest, check_result_digest=step.check_result_digest)
            # CheckedResearchAttempt also binds submission, telemetry and checker
            # result to this exact action. A different profile cannot satisfy it.
            if (attempt.action.binding.worker_identity_digest != selected.worker_identity_digest
                or attempt.action.binding.checker_identity_digest != selected.checker_identity_digest):
                raise AdaptiveNodeCampaignError("checked result differs from the assigned execution profile")
        outcome = self.projectors[node.checker_identity_digest].project(node, result)
        placement = self.factory.placement
        if placement is not None and placement.plan.retry is not None and outcome.disposition is AdaptiveNodeTerminalDisposition.FAILED:
            outcome = self._retry(node, outcome, state)
        return replace(outcome, projector_identity_digest=self.identity_digest)

    def _retry(self, source, outcome, state):
        placement = self.factory.placement
        policy = placement.plan.retry
        count, tried = placement.retry_history(source, state)
        if count >= policy.max_retries:
            return outcome
        packet = None if outcome.checked_packet_digest is None else AdaptiveResearchPacket.from_bytes(
            self.factory.research_journal.store.get(outcome.checked_packet_digest))
        kind = AdaptiveNodeKind.CONTINUE_RESEARCH
        target = placement.select(source, kind, 0, retry=True, excluded=tried, packet=packet)
        if target is None:
            placement.bind(source, kind, 0, None, retry=True)
            return outcome
        successor = AdaptiveProjectedSuccessor(ordinal=0, kind=kind, objective=source.objective,
            display_label="Retry on another approved profile", expected_output=source.expected_output,
            checker_capability=source.checker_capability, checker_identity_digest=target,
            priority=source.priority, requested_budget=source.requested_budget,
            rationale="Owner-approved cross-profile retry of the retained failed attempt.",
            dependency_node_digests=tuple(sorted({*source.parent_node_digests, *source.dependency_node_digests})),
            operational_retry=True)
        prospective = self.projectors[source.checker_identity_digest]._prospective_node(
            state=state, source=source, projected=successor, prior_local_nodes={})
        placement.bind(source, kind, 0, prospective, retry=True)
        return replace(outcome, successors=(successor,))
