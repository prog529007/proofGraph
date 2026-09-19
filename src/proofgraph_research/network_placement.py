"""Approved profile pools and durable, replayable placement receipts."""

from dataclasses import dataclass
from fractions import Fraction

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from .adaptive import ADAPTIVE_RETRY_PROPOSAL_PROFILE, AdaptiveNodeKind, AdaptiveNodeTerminalDisposition
from .adaptive_codex import AdaptiveWorkspaceCheckpoint, AdaptiveWorkspaceCheckpointManifest
from .adaptive_packet import AdaptiveResearchPacket
from .network_portability import (
    HANDOFF_PROFILE, CheckpointNotPortable, NetworkCheckpointHandoff, PortableCheckpointContract,
    canonical_record, certify_checkpoint,
)


PLAN_PROFILE = "proofgraph.research.network-routing-plan/1"
PLACEMENT_PROFILE = "proofgraph.research.network-placement/1"
MAX_PLACEMENTS = 6400
INHERITED_KINDS = frozenset((AdaptiveNodeKind.CONTINUE_RESEARCH, AdaptiveNodeKind.REPAIR, AdaptiveNodeKind.DEEPEN))


@dataclass(frozen=True)
class NetworkProfilePool:
    kind: AdaptiveNodeKind
    # Exact checker identities select the complete approved worker profiles.
    members: tuple[tuple[str, int], ...]

    def __post_init__(self):
        if type(self.kind) is not AdaptiveNodeKind or self.kind is AdaptiveNodeKind.ROOT:
            raise ValueError("profile pool must name a successor kind")
        if type(self.members) is not tuple or not 1 <= len(self.members) <= 8:
            raise ValueError("profile pool requires one to eight members")
        for member in self.members:
            if type(member) is not tuple or len(member) != 2:
                raise ValueError("profile pool member must be an identity and weight")
            validate_digest(member[0])
            if type(member[1]) is not int or not 1 <= member[1] <= 64:
                raise ValueError("profile pool weight must be 1..64")
        if tuple(item[0] for item in self.members) != tuple(sorted({item[0] for item in self.members})):
            raise ValueError("profile pool members must be sorted and unique")

    def to_dict(self):
        return {"kind": self.kind.value, "members": [
            {"checker_identity_digest": checker, "weight": weight} for checker, weight in self.members]}

    @classmethod
    def from_dict(cls, value):
        if type(value) is not dict or type(value.get("members")) is not list:
            raise ValueError("profile pool requires a member array")
        result = cls(AdaptiveNodeKind(value["kind"]), tuple(
            (item["checker_identity_digest"], item["weight"]) for item in value["members"]))
        if result.to_dict() != value:
            raise ValueError("profile pool has inexact fields")
        return result


@dataclass(frozen=True)
class NetworkRetryPolicy:
    target_checker_identity_digests: tuple[str, ...]
    max_retries: int = 1
    workspace_mode: str = "fresh"
    retire_after_ms: int | None = None

    def __post_init__(self):
        targets = self.target_checker_identity_digests
        if type(targets) is not tuple or not 1 <= len(targets) <= 8:
            raise ValueError("retry policy requires one to eight target profiles")
        for target in targets:
            validate_digest(target)
        if targets != tuple(sorted(set(targets))):
            raise ValueError("retry profiles must be sorted and unique")
        if type(self.max_retries) is not int or not 1 <= self.max_retries <= 3:
            raise ValueError("cross-profile retries must be bounded to 1..3")
        if self.workspace_mode not in ("fresh", "portable_checkpoint"):
            raise ValueError("retry workspace mode is invalid")
        if self.retire_after_ms is not None and (
            type(self.retire_after_ms) is not int or not 120_000 <= self.retire_after_ms <= 86_400_000
        ):
            raise ValueError("retry retirement timeout must be 120000..86400000 ms")

    def to_dict(self):
        return {"target_checker_identity_digests": list(self.target_checker_identity_digests),
            "max_retries": self.max_retries, "workspace_mode": self.workspace_mode, "retire_after_ms": self.retire_after_ms}

    @classmethod
    def from_dict(cls, value):
        if type(value) is not dict or type(value.get("target_checker_identity_digests")) is not list:
            raise ValueError("retry policy requires a target array")
        result = cls(tuple(value["target_checker_identity_digests"]), value["max_retries"], value["workspace_mode"], value["retire_after_ms"])
        if result.to_dict() != value:
            raise ValueError("retry policy has inexact fields")
        return result


@dataclass(frozen=True)
class NetworkRoutingPlan:
    pools: tuple[NetworkProfilePool, ...] = ()
    contracts: tuple[PortableCheckpointContract, ...] = ()
    retry: NetworkRetryPolicy | None = None

    def __post_init__(self):
        for values, exact_type, maximum, key in (
            (self.pools, NetworkProfilePool, 12, lambda item: item.kind.value),
            (self.contracts, PortableCheckpointContract, 56, lambda item: item.pair),
        ):
            if type(values) is not tuple or len(values) > maximum or any(type(item) is not exact_type for item in values):
                raise ValueError("network routing plan declarations exceed their type or count bounds")
            for item in values:
                item.__post_init__()
            if tuple(key(item) for item in values) != tuple(sorted({key(item) for item in values})):
                raise ValueError("network routing plan declarations must be sorted and unique")
        if self.retry is not None:
            if type(self.retry) is not NetworkRetryPolicy:
                raise ValueError("network retry policy has wrong type")
            self.retry.__post_init__()
        if not self.pools and not self.contracts and self.retry is None:
            raise ValueError("network routing plan is empty")

    def require_profiles(self, profiles, node_routes, node_budget):
        approved = {item.checker_identity_digest: item for item in profiles}
        fixed = {item.kind for item in node_routes}
        for pool in self.pools:
            if pool.kind in fixed:
                raise ValueError("a node kind cannot have both a fixed route and a pool")
            for checker, _ in pool.members:
                if checker not in approved or approved[checker].platform is None:
                    raise ValueError("pool members require approved profiles with declared native platforms")
        for contract in self.contracts:
            if any(checker not in approved for checker in contract.pair):
                raise ValueError("portability contract references an unapproved profile")
        if self.retry is not None:
            if not set(self.retry.target_checker_identity_digests) <= approved.keys():
                raise ValueError("retry policy references an unapproved profile")
            timeout = self.retry.retire_after_ms
            if timeout is not None and timeout < node_budget.max_wall_time_ms + 120_000:
                raise ValueError("retirement must allow the node wall-time bound plus one worker lease")

    def to_dict(self):
        return {"profile": PLAN_PROFILE, "pools": [item.to_dict() for item in self.pools],
            "contracts": [item.to_dict() for item in self.contracts], "retry": None if self.retry is None else self.retry.to_dict()}

    @property
    def digest(self):
        return sha256_digest(canonical_json_bytes(self.to_dict()))

    @classmethod
    def from_dict(cls, value):
        if type(value) is not dict or type(value.get("pools")) is not list or type(value.get("contracts")) is not list:
            raise ValueError("network routing plan requires exact declaration arrays")
        result = cls(tuple(NetworkProfilePool.from_dict(item) for item in value["pools"]),
            tuple(PortableCheckpointContract.from_dict(item) for item in value["contracts"]),
            None if value["retry"] is None else NetworkRetryPolicy.from_dict(value["retry"]))
        if result.to_dict() != value:
            raise ValueError("network routing plan has inexact fields")
        return result


class NetworkPlacement:
    def __init__(self, factory, plan, receipt_digests, capacity):
        self.factory, self.plan, self.receipt_digests, self.capacity = factory, plan, receipt_digests, capacity
        self.store = factory.research_journal.store
        self.pools = {item.kind: item for item in plan.pools}
        self.contracts = {item.pair: item for item in plan.contracts}
        self.receipts, self.by_key, self.by_node, self.pending = [], {}, {}, {}
        if type(receipt_digests) is not list or len(receipt_digests) > MAX_PLACEMENTS:
            raise ValueError("placement receipt inventory exceeds its bound")
        previous = None
        for digest in receipt_digests:
            validate_digest(digest)
            payload = self.store.get(digest)
            value = canonical_record(payload, PLACEMENT_PROFILE)
            self._validate_record(value)
            if (sha256_digest(payload) != digest or value["previous_digest"] != previous
                or value["plan_digest"] != plan.digest or value["key"] in self.by_key):
                raise ValueError("placement receipt chain changed")
            self._index(digest, value)
            previous = digest

    def _index(self, digest, value):
        if value["proposed_node_digest"] is not None and value["proposed_node_digest"] in self.by_node:
            raise ValueError("multiple placement receipts bind the same proposed node")
        self.receipts.append((digest, value))
        self.by_key[value["key"]] = (digest, value)
        if value["proposed_node_digest"] is not None:
            self.by_node[value["proposed_node_digest"]] = (digest, value)

    @staticmethod
    def key(source, kind, ordinal, retry):
        return sha256_digest(canonical_json_bytes({"source": source.node_digest, "kind": kind.value, "ordinal": ordinal, "retry": retry}))

    @staticmethod
    def _choose(scores):
        return min(scores, key=lambda item: (
            item[1] == 0, Fraction(item[2] + 1, max(1, item[1]) * item[3]), item[0]))[0] if scores else None

    def _validate_record(self, value):
        fields = {"profile", "plan_digest", "key", "source_node_digest", "kind", "ordinal", "retry",
            "target_checker_identity_digest", "scores", "workspace_mode", "checkpoint_source_node_digest",
            "checkpoint_manifest_digest", "proposed_node_digest", "previous_digest"}
        if set(value) != fields or value["plan_digest"] != self.plan.digest:
            raise ValueError("placement receipt has inexact fields or plan")
        for name in ("plan_digest", "key", "source_node_digest"):
            validate_digest(value[name])
        for name in ("target_checker_identity_digest", "checkpoint_source_node_digest", "checkpoint_manifest_digest",
                     "proposed_node_digest", "previous_digest"):
            if value[name] is not None:
                validate_digest(value[name])
        kind = AdaptiveNodeKind(value["kind"])
        if (kind is AdaptiveNodeKind.ROOT or type(value["ordinal"]) is not int or not 0 <= value["ordinal"] < 64
            or type(value["retry"]) is not bool
            or value["retry"] and (kind is not AdaptiveNodeKind.CONTINUE_RESEARCH or value["ordinal"] != 0)):
            raise ValueError("placement receipt has invalid successor coordinates")
        expected_key = sha256_digest(canonical_json_bytes({"source": value["source_node_digest"],
            "kind": value["kind"], "ordinal": value["ordinal"], "retry": value["retry"]}))
        if value["key"] != expected_key:
            raise ValueError("placement receipt key changed")
        scores = value["scores"]
        if type(scores) is not list or len(scores) > 8:
            raise ValueError("placement score inventory exceeds its bound")
        for item in scores:
            if (type(item) is not list or len(item) != 4 or item[0] not in self.factory.by_checker
                or any(type(number) is not int for number in item[1:])
                or not 0 <= item[1] <= 64 or not 0 <= item[2] <= MAX_PLACEMENTS or not 1 <= item[3] <= 64):
                raise ValueError("placement score is invalid")
        if [item[0] for item in scores] != sorted({item[0] for item in scores}):
            raise ValueError("placement scores are not sorted and unique")
        if self._choose(scores) != value["target_checker_identity_digest"]:
            raise ValueError("placement does not follow its retained capacity and load observations")
        has_target = value["target_checker_identity_digest"] is not None
        if has_target != (value["proposed_node_digest"] is not None) or not has_target and not value["retry"]:
            raise ValueError("placement target and proposal disagree")
        mode = value["workspace_mode"]
        if mode not in ("fresh", "same_profile", "portable_checkpoint"):
            raise ValueError("placement workspace mode is invalid")
        if ((mode != "fresh") != (value["checkpoint_manifest_digest"] is not None)
            or (mode != "fresh") != (value["checkpoint_source_node_digest"] is not None)):
            raise ValueError("placement checkpoint inventory differs from its mode")

    def retry_history(self, source, state):
        nodes = {item.node_digest: item for item in state.materialized_nodes}
        current, tried, count = source, {source.checker_identity_digest}, 0
        proposals = {item.proposed_node_digest: item for item in state.proposals}
        while current.node_digest in proposals:
            proposal = proposals[current.node_digest]
            if proposal.profile != ADAPTIVE_RETRY_PROPOSAL_PROFILE:
                break
            count += 1
            current = nodes[proposal.proposer_node_digest]
            tried.add(current.checker_identity_digest)
        return count, tried

    def _candidates(self, source, kind, checkpoint_info, *, retry, excluded):
        if retry:
            if self.plan.retry is None:
                raise ValueError("retry placement lacks an owner policy")
            members = tuple((item, 1) for item in self.plan.retry.target_checker_identity_digests if item not in excluded)
            preserve = self.plan.retry.workspace_mode == "portable_checkpoint"
        elif kind in self.pools:
            members = self.pools[kind].members
            preserve = kind in INHERITED_KINDS
        else:
            members = ((self.factory.by_kind.get(kind, source.checker_identity_digest), 1),)
            preserve = False
        candidates = [(checker, weight) for checker, weight in members if not preserve or checker == source.checker_identity_digest
                      or (checkpoint_info is None and retry) or self._portable(checkpoint_info, checker)]
        # A continuation whose checkpoint cannot transfer retains its source.
        return candidates if candidates or retry else [(source.checker_identity_digest, 1)]

    def _workspace(self, checkpoint_info, chosen, *, retry):
        preserve = not retry or self.plan.retry.workspace_mode == "portable_checkpoint"
        if checkpoint_info is not None and chosen is not None and preserve:
            if chosen == checkpoint_info[0].checker_identity_digest:
                mode = "same_profile"
            elif self._portable(checkpoint_info, chosen):
                mode = "portable_checkpoint"
            else:
                return "fresh", None, None
            return mode, checkpoint_info[0].node_digest, checkpoint_info[2].manifest.payload_digest
        return "fresh", None, None

    def validate_state(self, state):
        nodes = {item.node_digest: item for item in state.materialized_nodes}
        terminals = {item.node_digest: item for item in state.node_terminals}
        proposals = {item.proposed_node_digest: item for item in state.proposals}
        all_nodes = {item.node_digest: item for item in state.all_nodes}
        for _, receipt in self.receipts:
            self._validate_record(receipt)
            source = nodes[receipt["source_node_digest"]]
            terminal = terminals[source.node_digest]
            retry = receipt["retry"]
            kind = AdaptiveNodeKind(receipt["kind"])
            count, excluded = self.retry_history(source, state) if retry else (0, ())
            if retry and (self.plan.retry is None or count >= self.plan.retry.max_retries
                          or terminal.disposition is not AdaptiveNodeTerminalDisposition.FAILED):
                raise ValueError("placement exceeds the failed attempt's retry policy")
            info = self.checkpoint_for_source(source, retry=retry)
            candidates = self._candidates(source, kind, info, retry=retry, excluded=excluded)
            if [(item[0], item[3]) for item in receipt["scores"]] != sorted(candidates):
                raise ValueError("placement candidates differ from the approved profiles and transfer contracts")
            workspace = self._workspace(info, receipt["target_checker_identity_digest"], retry=retry)
            if workspace != (receipt["workspace_mode"], receipt["checkpoint_source_node_digest"], receipt["checkpoint_manifest_digest"]):
                raise ValueError("placement differs from its retained source checkpoint")
            if receipt["proposed_node_digest"] is not None:
                node = all_nodes[receipt["proposed_node_digest"]]
                proposal = proposals[node.node_digest]
                source_proposals = [item for item in state.proposals if item.proposer_node_digest == source.node_digest]
                if (proposal != source_proposals[receipt["ordinal"]] or proposal.proposer_node_digest != source.node_digest
                    or (proposal.profile == ADAPTIVE_RETRY_PROPOSAL_PROFILE) != retry
                    or node.kind is not kind or node.checker_identity_digest != receipt["target_checker_identity_digest"]):
                    raise ValueError("placement differs from the durable proposal")
        if set(proposals) != set(self.by_node):
            raise ValueError("placement inventory does not exactly cover successor proposals")

    def checkpoint_for_source(self, source, packet=None, *, retry=False):
        state = self.factory.adaptive_journal.resume(source.exploration_digest)
        nodes = {item.node_digest: item for item in state.materialized_nodes}
        terminals = {item.node_digest: item for item in state.node_terminals}
        current = source
        allowed = {source.node_digest, *source.parent_node_digests, *source.dependency_node_digests}
        while True:
            terminal = terminals.get(current.node_digest)
            selected_packet = packet if current == source else None
            if selected_packet is None and terminal is not None and terminal.checked_packet_digest is not None:
                selected_packet = AdaptiveResearchPacket.from_bytes(self.store.get(terminal.checked_packet_digest))
            if selected_packet is not None and selected_packet.workspace_checkpoint_output_digest is not None:
                manifest = AdaptiveWorkspaceCheckpointManifest.from_bytes(self.store.get(selected_packet.workspace_checkpoint_output_digest))
                if manifest.source_node_digest != current.node_digest:
                    raise ValueError("checkpoint source differs from its checked packet")
                checkpoint = AdaptiveWorkspaceCheckpoint.from_manifest_bytes(manifest.to_bytes(), {
                    item.payload_digest: self.store.get(item.payload_digest) for item in manifest.files})
                return current, terminal, checkpoint
            if not retry:
                return None
            proposal = next((item for item in state.proposals if item.proposed_node_digest == current.node_digest), None)
            if proposal is None or proposal.proposer_node_digest not in allowed:
                return None
            current = nodes[proposal.proposer_node_digest]

    def _portable(self, checkpoint_info, target):
        if checkpoint_info is None:
            return False
        source, terminal, checkpoint = checkpoint_info
        if source.checker_identity_digest == target:
            return True
        contract = self.contracts.get((source.checker_identity_digest, target))
        if contract is None:
            return False
        try:
            certify_checkpoint(contract, checkpoint,
                source_terminal_digest=source.node_digest if terminal is None else terminal.terminal_digest,
                target_worker_identity_digest=self.factory.by_checker[target].worker_identity_digest)
        except CheckpointNotPortable:
            return False
        return True

    def select(self, source, kind, ordinal, *, packet=None, retry=False, excluded=()):
        key = self.key(source, kind, ordinal, retry)
        if key in self.by_key:
            return self.by_key[key][1]["target_checker_identity_digest"]
        if key in self.pending:
            return self.pending[key]["target_checker_identity_digest"]
        checkpoint_info = self.checkpoint_for_source(source, packet, retry=retry)
        candidates = self._candidates(source, kind, checkpoint_info, retry=retry, excluded=excluded)
        capacities = self.capacity()
        state = self.factory.adaptive_journal.resume(source.exploration_digest)
        terminal_ids = {item.node_digest for item in state.node_terminals}
        loads = {checker: sum(item.checker_identity_digest == checker and item.node_digest not in terminal_ids
                             and item.node_digest != source.node_digest
                             for item in state.materialized_nodes) for checker, _ in candidates}
        materialized = {item.node_digest for item in state.materialized_nodes}
        for _, receipt in self.receipts:
            target = receipt["target_checker_identity_digest"]
            if target in loads and receipt["proposed_node_digest"] not in materialized:
                # Only unresolved proposals reserve capacity. Rejected/budgeted
                # proposals remain audit evidence, without permanent load.
                if receipt["source_node_digest"] == source.node_digest or any(
                    item.proposed_node_digest == receipt["proposed_node_digest"] for item in state.pending_proposals
                ):
                    loads[target] += 1
        scores = [[checker, capacities.get(checker, 0), loads[checker], weight] for checker, weight in sorted(candidates)]
        chosen = self._choose(scores)
        mode, checkpoint_source, checkpoint_digest = self._workspace(checkpoint_info, chosen, retry=retry)
        self.pending[key] = {"profile": PLACEMENT_PROFILE, "plan_digest": self.plan.digest, "key": key,
            "source_node_digest": source.node_digest, "kind": kind.value, "ordinal": ordinal, "retry": retry,
            "target_checker_identity_digest": chosen, "scores": scores, "workspace_mode": mode,
            "checkpoint_source_node_digest": checkpoint_source, "checkpoint_manifest_digest": checkpoint_digest}
        return chosen

    def bind(self, source, kind, ordinal, node, *, retry=False):
        key = self.key(source, kind, ordinal, retry)
        node_digest = None if node is None else node.node_digest
        if key in self.by_key:
            if self.by_key[key][1]["proposed_node_digest"] != node_digest:
                raise ValueError("replayed placement changed its proposed node")
            return
        if len(self.receipt_digests) >= MAX_PLACEMENTS:
            raise ValueError("placement receipt capacity exhausted")
        value = self.pending.pop(key)
        value.update(proposed_node_digest=node_digest,
            previous_digest=None if not self.receipt_digests else self.receipt_digests[-1])
        self._validate_record(value)
        digest = self.store.put(canonical_json_bytes(value))
        self.receipt_digests.append(digest)
        self._index(digest, value)

    def handoff(self, node):
        digest, receipt = self.by_node[node.node_digest]
        checkpoint = contract = certificate = None
        if receipt["checkpoint_manifest_digest"] is not None:
            manifest = AdaptiveWorkspaceCheckpointManifest.from_bytes(self.store.get(receipt["checkpoint_manifest_digest"]))
            checkpoint = AdaptiveWorkspaceCheckpoint.from_manifest_bytes(manifest.to_bytes(), {
                item.payload_digest: self.store.get(item.payload_digest) for item in manifest.files})
            if manifest.source_node_digest != receipt["checkpoint_source_node_digest"]:
                raise ValueError("placement checkpoint source changed")
            state = self.factory.adaptive_journal.resume(node.exploration_digest)
            source = next(item for item in state.materialized_nodes if item.node_digest == manifest.source_node_digest)
            terminal = next(item for item in state.node_terminals if item.node_digest == source.node_digest)
            packet = AdaptiveResearchPacket.from_bytes(self.store.get(terminal.checked_packet_digest))
            if packet.workspace_checkpoint_output_digest != manifest.payload_digest:
                raise ValueError("placement checkpoint differs from checked source material")
            if receipt["workspace_mode"] == "portable_checkpoint":
                contract = self.contracts[(source.checker_identity_digest, node.checker_identity_digest)]
                certificate = certify_checkpoint(contract, checkpoint, source_terminal_digest=terminal.terminal_digest,
                    target_worker_identity_digest=self.factory.by_checker[node.checker_identity_digest].worker_identity_digest)
            elif source.checker_identity_digest != node.checker_identity_digest:
                raise ValueError("uncertified cross-profile checkpoint restore")
        record = canonical_json_bytes({"profile": HANDOFF_PROFILE, "source_node_digest": receipt["source_node_digest"],
            "target_worker_identity_digest": self.factory.by_checker[node.checker_identity_digest].worker_identity_digest,
            "target_checker_identity_digest": node.checker_identity_digest, "placement_digest": digest,
            "workspace_mode": receipt["workspace_mode"], "checkpoint_manifest_digest": receipt["checkpoint_manifest_digest"],
            "certificate_digest": None if certificate is None else sha256_digest(certificate)})
        return NetworkCheckpointHandoff(record, checkpoint, contract, certificate)
