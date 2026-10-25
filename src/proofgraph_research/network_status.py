"""Operational campaign observations and private, explicitly stale snapshots.

These summaries never change scheduling or give research packets proof authority.
"""

from collections import Counter
import json
import os
from pathlib import Path
import tempfile

from proofgraph.canonical import canonical_json_bytes
from .network_pki import private_file


MAX_STATUS_BYTES = 8 * 1024 * 1024


def campaign_observation(adaptive, broker, control, steering, *, now_ms, deadline_ms, ready):
    terminal_ids = {item.node_digest for item in adaptive.node_terminals}
    unfinished = {item.node_digest for item in adaptive.materialized_nodes} - terminal_ids
    parents = {parent for item in adaptive.materialized_nodes for parent in item.parent_node_digests}
    frontier = [item for item in adaptive.node_terminals if item.node_digest not in parents]
    dispositions = dict(sorted(Counter(item.disposition.value for item in adaptive.node_terminals).items()))
    counts = {name: getattr(broker, name) for name in ("pending", "leased", "completed", "acknowledged", "dead_letter")}
    pending = bool(adaptive.pending_proposals or steering.pending_proposal is not None)
    quiescent = not unfinished and not pending and not any(counts[name] for name in ("pending", "leased", "completed"))
    budget_reasons = sorted({reason for item in adaptive.decisions
        if item.disposition.value == "budget_exhausted" for reason in item.reason_codes})
    active_campaigns = {item.node_campaign_digest for item in adaptive.activations
                        if item.node_digest in unfinished}
    paused = {item.campaign_digest for item in control.campaigns if item.state == "paused"}
    deferred = {item.node_digest for item in steering.node_views if item.deferred}
    if not ready:
        status, reason = "recovering", "coordinator_recovery_pending"
    elif quiescent:
        if budget_reasons:
            status, reason = "budget_exhausted", "exploration_budget_exhausted"
        elif any(item.disposition.value in ("failed", "blocked") for item in frontier):
            status, reason = "blocked", "terminal_frontier_has_failures_or_blockers"
        else:
            status, reason = "settled", "research_frontier_complete"
    elif now_ms >= deadline_ms:
        status, reason = "budget_exhausted", "run_wall_time_exhausted"
    elif counts["leased"] or counts["completed"]:
        status, reason = "running", "work_in_progress" if counts["leased"] else "completion_import_pending"
    elif not pending and ((active_campaigns and active_campaigns <= paused)
                         or (unfinished and unfinished <= deferred)):
        status, reason = "paused", "operator_paused_or_deferred_frontier"
    elif counts["pending"]:
        status, reason = "waiting", "awaiting_eligible_worker_claim"
    elif counts["dead_letter"]:
        # Retained delivery failures do not suppress healthy branches or a
        # successfully recovered frontier. Only stranded work is blocked here.
        status, reason = "blocked", "broker_dead_letter"
    else:
        status, reason = "running", "frontier_scheduling_pending"
    return {
        "status": status, "reason": reason, "observed_at_unix_ms": now_ms,
        "observation_source": "live", "stale": False, "quiescent": quiescent,
        "unfinished_nodes": len(unfinished), "pending_proposals": len(adaptive.pending_proposals),
        "terminal_dispositions": dispositions, "budget_exhaustion_reasons": budget_reasons,
        "broker": counts, "closure_created": False,
        "drain_pending": now_ms >= deadline_ms and bool(counts["leased"] or counts["completed"]),
    }


def write_status_snapshot(owner_root, value):
    """Atomically retain an observation without replacing any campaign authority."""
    payload = canonical_json_bytes(value)
    if len(payload) > MAX_STATUS_BYTES:
        raise ValueError("network status snapshot exceeds its byte bound")
    root = Path(owner_root)
    descriptor, temporary = tempfile.mkstemp(prefix=".status-", suffix=".json", dir=root)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, root / "status.json")
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def read_status_snapshot(owner_root):
    value = json.loads(private_file(Path(owner_root) / "status.json", maximum=MAX_STATUS_BYTES))
    if (type(value) is not dict or value.get("profile") != "proofgraph.research.network-runtime-status/1"
            or type(value.get("observed_at_unix_ms")) is not int):
        raise ValueError("retained network status is not a timestamped observation")
    return {**value, "observation_source": "retained", "stale": True}


class NetworkStatusRecorder:
    """Refresh observations periodically, retaining the last successful read on outage."""

    def __init__(self, owner_root, runtime):
        self.owner_root, self.runtime = owner_root, runtime
        self.last = None

    def record(self, runtime_status):
        # Do not acquire a term or initialize anything just to report a status.
        fresh = False
        if self.runtime.lease is not None:
            from .distributed_http import DistributedHTTPError
            from .distributed_runtime import CoordinatorFenceLost
            from .network_store import NetworkStoreError
            try:
                with self.runtime.session() as composition:
                    observed = composition.status()
                self.last = observed
                fresh = True
            except (DistributedHTTPError, CoordinatorFenceLost, NetworkStoreError):
                pass
        if self.last is not None:
            value = {**self.last, "runtime_status": runtime_status,
                "observation_source": "live" if fresh else "retained", "stale": not fresh}
            write_status_snapshot(self.owner_root, value)
            return value
        return None
