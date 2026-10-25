"""Lease-scoped mathematical updates, separate from immutable activation inputs.

The coordinator selects completed sources and stores exact evidence snapshots.
A host-side poller delivers them into scratch without exposing broker credentials
to the researcher. Every delivered snapshot gets a retained receipt; delivery is
not evidence that the model read it. Failure of this optional channel leaves the
original activation contract usable. Valid deliveries can enable exact successor
dependencies, without changing current inputs, deadlines, or truth labels.
"""
from __future__ import annotations

import base64
from contextvars import ContextVar
import json
from pathlib import Path
import re
import threading
import time

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from .discovery_plan import proof_plan
from .proof_package import bundle_records, claim_ledger, dependency_closure

UPDATE_PROFILE = "proofgraph.discovery-update/1"
RECEIPT_PROFILE = "proofgraph.discovery-update-receipt/1"
MAX_UPDATE_BYTES = 3 * 1024**2
MAX_SESSION_BYTES = 24 * 1024**2
MAX_DELIVERIES = 64
UPDATE_PROVIDER = ContextVar("proofgraph_discovery_update_provider", default=None)


def build_update(adaptive, research, envelope, after):
    """Derive an advisory update only for the research action holding the lease."""
    from .discovery_memory import MEMORY_PROFILE, campaign_records, coordination_overview
    from .adaptive_packet import ADAPTIVE_EXECUTION_BINDING_PROFILE, AdaptiveExecutionBinding
    if type(after) is not int or not 0 <= after <= 1000000:
        raise ValueError("invalid discovery update cursor")
    baselines, bindings = [], []
    for digest in envelope.context_digests:
        payload = research.store.get(digest)
        if payload.startswith(b"{") and any(p.encode() in payload for p in (MEMORY_PROFILE, ADAPTIVE_EXECUTION_BINDING_PROFILE)):
            try:
                value = json.loads(payload)
            except (ValueError, UnicodeError):
                continue
            if type(value) is dict and value.get("profile") == MEMORY_PROFILE:
                baselines.append(value)
            elif type(value) is dict and value.get("profile") == ADAPTIVE_EXECUTION_BINDING_PROFILE:
                bindings.append(AdaptiveExecutionBinding.from_bytes(payload))
    if len(baselines) != 1 or len(bindings) != 1:
        return {"profile": UPDATE_PROFILE, "cursor": after, "available": False}
    baseline = baselines[0]
    if (baseline["exploration_digest"] != bindings[0].exploration_digest
            or baseline["node_digest"] != bindings[0].node_digest):
        raise ValueError("memory update scope differs from the leased action")
    state = adaptive.resume(baseline["exploration_digest"])
    node = next(n for n in state.materialized_nodes if n.node_digest == baseline["node_digest"])
    start = max(after, baseline["coverage"]["checked_sources"])
    checked_count = sum(t.checked_packet_digest is not None for t in state.node_terminals)
    response = {"profile": UPDATE_PROFILE, "cursor": checked_count, "available": True}
    if start >= checked_count:
        return response
    records = campaign_records(state, research)
    known = set(baseline.get("claim_states", {}))
    # A later counterexample may attack a premise first delivered through this
    # channel rather than present at activation. Do not overlook that repair.
    known.update(c["version"] for row in records[:after] for c in row["claims"])
    words = set(re.findall(r"[a-z]{4,}", node.objective.lower())) - {
        "proof", "claim", "theorem", "result", "research", "complete", "known", "with", "from", "that", "this"}
    ranked = []
    for ordinal, row in enumerate(records[start:], start):
        refutation = any(r["verdict"] == "refuted" and r["target"] in known for r in row["reviews"])
        focus = bool(row.get("focus_claims")) and row["kind"] in ("join", "synthesize")
        root = any(c.get("importance") == "root" for c in row["claims"])
        overlap = len(words & set(re.findall(r"[a-z]{4,}", (row["objective"] + " " + row["summary"]).lower())))
        if refutation or focus or root or overlap >= 2:
            reasons = (["counterevidence"] if refutation else []) + (["proof_plan"] if focus else [])
            reasons += (["root_result"] if root else []) + (["related_work"] if overlap >= 2 else [])
            ranked.append((1000 * refutation + 500 * focus + 200 * root + min(overlap, 20), ordinal, row, reasons))
    ranked.sort(key=lambda item: (-item[0], item[1]))
    selected = ranked[:6]
    if not selected:
        return response
    ledger = claim_ledger(records)
    versions = {c["version"] for _, _, row, _ in selected for c in row["claims"]}
    versions.update(r["target"] for _, _, row, _ in selected for r in row["reviews"])
    closure = dependency_closure(ledger, versions)
    source_nodes = {row["node_digest"] for _, _, row, _ in selected}
    source_nodes.update(n for v in closure for n in ledger["claims"].get(v, {}).get("source_nodes", ()))
    # Include reviews of the selected claims, so counterevidence survives transfer.
    source_nodes.update(r["node_digest"] for v in closure for r in ledger["claims"].get(v, {}).get("reviews", ()))
    metadata = {"profile": UPDATE_PROFILE, "node_digest": node.node_digest,
        "exploration_digest": node.exploration_digest, "cursor": len(records),
        "coordination_overview": coordination_overview(state, records),
        "proof_plan": proof_plan(records, ledger), "delivery_is_not_read_receipt": True,
        "notifications": [{"source_node": r["node_digest"], "summary": r["summary"], "reasons": reasons}
            for _, _, r, reasons in selected],
        "selection": {"new_sources": len(records) - start, "relevant_sources": len(ranked),
            "notified_sources": len(selected), "omitted_relevant_sources": max(0, len(ranked) - len(selected))}}
    bundle = bundle_records(records, research.store, metadata=metadata, max_archive_bytes=1024**2,
        max_index_bytes=1024 * 1024, selected_nodes=source_nodes,
        focus_nodes=[r["node_digest"] for _, _, r, _ in selected], max_nodes=32)
    # These exact bytes already exist in coordinator CAS before any delivery.
    response.update(index_digest=research.store.put(bundle.index),
        index_base64=base64.b64encode(bundle.index).decode("ascii"),
        archive_base64=base64.b64encode(bundle.archive).decode("ascii"))
    return response


def delivered_index(store, digest, exploration, node):
    """Resolve an index bound by the runner's retained-artifact observation.

    The coordinator stored it BEFORE transmission, including on remote workers;
    no worker-selected arbitrary CAS object can add another campaign's claims.
    """
    validate_digest(digest)
    payload = store.get(digest)
    if sha256_digest(payload) != digest:
        raise ValueError("discovery update identity changed")
    value = json.loads(payload)
    if (value.get("profile") != UPDATE_PROFILE or value.get("exploration_digest") != exploration
            or value.get("node_digest") != node):
        raise ValueError("discovery update crossed a node/campaign boundary")
    return value


def delivered_dependency_nodes(store, submission, binding, checker_identity):
    """Authorize successor references to sources actually delivered mid-action.

    This expands a successor's readable evidence, never the current action's
    immutable inputs or checkpoint lineage. The native runner's retained index
    observation and coordinator CAS must agree on the exact campaign and node.
    """
    from .codex_executor import CODEX_RUN_OBSERVATION_MEDIA_TYPE, CodexRunObservation
    observations = [out for out in submission.outputs if out.media_type == CODEX_RUN_OBSERVATION_MEDIA_TYPE]
    if len(observations) != 1:
        return ()
    observation = CodexRunObservation.from_bytes(observations[0].payload)
    declared = tuple(out.payload_digest for out in submission.outputs
                     if out.media_type != CODEX_RUN_OBSERVATION_MEDIA_TYPE)
    if (observation.node_envelope_digest != submission.node_envelope_digest
            or observation.worker_identity_digest != submission.worker_identity_digest
            or observation.checker_identity_digest != checker_identity
            or observation.submission_mode != "declared_outputs_and_observation"
            or observation.declared_output_digests != declared):
        raise ValueError("live dependency observation belongs to another action")
    sources = set()
    for artifact in observation.retained_artifacts:
        if artifact.role != "discovery_update_index":
            continue
        value = delivered_index(store, artifact.payload_digest, binding.exploration_digest, binding.node_digest)
        sources.update(validate_digest(row["node_digest"]) for row in value["nodes"])
    return tuple(sorted(sources))


class DiscoveryInbox:
    """Bounded best-effort delivery. Original inputs remain untouched."""

    def __init__(self, scratch, provider, exploration, node, *, interval=60.0):
        self.directory = Path(scratch) / "campaign-updates"
        self.directory.mkdir(mode=0o700)
        self.provider, self.exploration, self.node = provider, exploration, node
        self.interval, self.cursor, self.used = interval, 0, 0
        self.deliveries, self.snapshots, self.errors = [], [], []
        self.stopped, self.lock = threading.Event(), threading.Lock()
        self.closed, self.limited, self.available = False, False, True
        self._publish_manifest()
        self.thread = threading.Thread(target=self._poll, daemon=True, name="proofgraph-discovery-inbox")

    def start(self):
        self.thread.start()
        return self

    def _publish_manifest(self):
        payload = canonical_json_bytes({"profile": RECEIPT_PROFILE, "exploration_digest": self.exploration,
            "node_digest": self.node, "deliveries": self.deliveries, "delivery_is_not_read_receipt": True,
            "channel_available": self.available, "capacity_reached": self.limited, "errors": self.errors[-8:]})
        # A model cannot redirect host-side writes through a symlink.
        if self.directory.is_symlink() or not self.directory.is_dir():
            raise ValueError("inbox directory changed")
        temporary = self.directory / "manifest.tmp"
        with temporary.open("xb") as output:
            output.write(payload)
        temporary.replace(self.directory / "manifest.json")

    def poll_once(self):
        response = self.provider(self.cursor)
        if len(canonical_json_bytes(response)) > MAX_UPDATE_BYTES or response.get("profile") != UPDATE_PROFILE:
            raise ValueError("invalid discovery response")
        cursor = response.get("cursor")
        if type(cursor) is not int or cursor < self.cursor:
            raise ValueError("discovery cursor regressed")
        with self.lock:
            if self.closed:
                return
            self.available = response.get("available") is True
            if "index_digest" in response:
                digest = validate_digest(response["index_digest"])
                index = base64.b64decode(response["index_base64"], validate=True)
                archive = base64.b64decode(response["archive_base64"], validate=True)
                value = json.loads(index)
                if (sha256_digest(index) != digest or value.get("profile") != UPDATE_PROFILE
                        or value.get("node_digest") != self.node or value.get("exploration_digest") != self.exploration
                        or value.get("cursor") != cursor or sha256_digest(archive) != value.get("archive_digest")):
                    raise ValueError("discovery update binding changed")
                size = len(index) + len(archive)
                if self.used + size > MAX_SESSION_BYTES or len(self.deliveries) >= MAX_DELIVERIES:
                    self.limited = True
                elif digest not in {d["index_digest"] for d in self.deliveries}:
                    if self.directory.is_symlink() or not self.directory.is_dir():
                        raise ValueError("inbox directory changed")
                    for name, payload in ((digest[7:] + ".json", index), (digest[7:] + ".zip", archive)):
                        with (self.directory / name).open("xb") as output:
                            output.write(payload)
                    self.deliveries.append({"index_digest": digest, "delivered_at_unix_ms": time.time_ns() // 1000000})
                    self.snapshots.append((digest, index, archive))
                    self.used += size
            self.cursor = cursor
            self._publish_manifest()

    def _poll(self):
        while not self.stopped.is_set():
            try:
                self.poll_once()
            except Exception as exc:
                with self.lock:
                    self.errors.append(type(exc).__name__)
                    if not self.closed:
                        try:
                            self._publish_manifest()
                        except (OSError, ValueError):
                            pass
            if self.limited or not self.available or self.stopped.wait(self.interval):
                return

    def close(self):
        self.stopped.set()
        with self.lock:
            self.closed = True
        # Never wait for network I/O during submission/deadline handoff. The
        # closed check under the same lock prevents any late scratch writes.
        return canonical_json_bytes({"profile": RECEIPT_PROFILE, "exploration_digest": self.exploration,
            "node_digest": self.node, "deliveries": self.deliveries, "delivery_is_not_read_receipt": True,
            "channel_available": self.available, "capacity_reached": self.limited, "errors": self.errors[-8:]})
