"""Owner-pinned execution routes for independently checked adaptive nodes."""

from __future__ import annotations

from dataclasses import dataclass, replace

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from .adaptive import AdaptiveNodeKind
from .adaptive_node_campaign import AdaptiveNodeCampaignError, AdaptivePacketOutcomeProjector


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

    def __init__(self, factories, node_routes):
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

    def successor_checker_identity(self, source, kind):
        if source.checker_identity_digest not in self.by_checker:
            raise AdaptiveNodeCampaignError("source node uses an unapproved execution profile")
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
            expected = self.successor_checker_identity(nodes[proposal.proposer_node_digest], node.kind)
        if node.checker_identity_digest != expected:
            raise AdaptiveNodeCampaignError("node execution profile differs from the owner routing policy")
        return self.by_checker[expected]

    def materialize_with_context(self, node, prerequisites):
        return self.factory_for_node(node).materialize_with_context(node, prerequisites)

    def materialize(self, node, prerequisites):
        return self.materialize_with_context(node, prerequisites).slot

    def validate_state(self, exploration_digest):
        state = self.adaptive_journal.resume(exploration_digest)
        for node in state.materialized_nodes:
            self.factory_for_node(node, state=state)


class _RoutedPacketProjector(AdaptivePacketOutcomeProjector):
    def __init__(self, router, **kwargs):
        self.router = router
        super().__init__(**kwargs)

    def _successor_checker_identity(self, source, kind):
        return self.router.successor_checker_identity(source, kind)


class NetworkOutcomeProjector:
    """Pin routing and all checkers in one deterministic expansion policy."""

    def __init__(self, factory: NetworkCampaignFactory, successor_budget):
        self.factory = factory
        self.projectors = {
            item.checker_identity_digest: _RoutedPacketProjector(
                factory, adaptive_journal=factory.adaptive_journal, research_journal=factory.research_journal,
                checker_identity_digest=item.checker_identity_digest, successor_budget=successor_budget)
            for item in factory.factories
        }
        self.identity_digest = sha256_digest(canonical_json_bytes({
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
        }))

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
        return replace(outcome, projector_identity_digest=self.identity_digest)
