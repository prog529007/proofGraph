"""Deadline finalization on the existing worker pool, without invented DAG edges.

The linked, one-node explorations are ordinary checked research campaigns.
Their summaries have no proof authority. Operational state pins input snapshots
before scheduling so a restart cannot silently change what was summarized.
"""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
import time

from proofgraph.canonical import canonical_json_bytes
from .adaptive import AdaptiveExplorationBudget, AdaptiveExplorationSpec, AdaptiveNodeKind, AdaptiveNodeSpec
from .adaptive_distributed import ExperimentalAdaptiveDistributedFleet
from .adaptive_packet import ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY
from .adaptive_runtime import AdaptiveExplorationCoordinator, adaptive_semantic_dedup_key
from .codex_executor import CODEX_RUN_OBSERVATION_MEDIA_TYPE, CodexRunObservation
from .deadline_synthesis import (
    DeadlineSynthesisPlan, build_snapshot, accumulator_questions,
    synthesis_question, export_findings,
)


class DeadlineCampaign:
    def __init__(self, *, directory: Path, plan: DeadlineSynthesisPlan,
                 exploration_digest: str, fleet, store, node_budget,
                 checker_identity_digest: str, worker_count: int,
                 retained_state=None, save_state=None, clock_ms=None,
                 admission_open=None, early_handoff_remaining_ms=None):
        self.directory = directory
        self.plan = plan
        self.original = exploration_digest
        self.research_fleet = fleet
        self.store = store
        self.node_budget = node_budget
        self.checker_identity_digest = checker_identity_digest
        self.worker_count = worker_count
        self.save_state = save_state
        self.clock_ms = clock_ms or (lambda: time.time_ns() // 1_000_000)
        self.admission_open = admission_open or (lambda: True)
        self.early_handoff_remaining_ms = early_handoff_remaining_ms
        coordinator = fleet.adaptive_coordinator
        self.journal = coordinator.adaptive_journal
        self.research_journal = coordinator.research_journal
        policy = replace(coordinator.policy, allocation_profile=None, scheduling_profile=None)
        self.coordinator = AdaptiveExplorationCoordinator(
            self.journal, self.research_journal, policy, coordinator.steering_journal)
        # Fleet repair replay is process-local and exploration-specific. A
        # separate instance for each shard also repairs every shard on resume.
        self._fleets = {}
        self._fleet_arguments = (
            self.coordinator, fleet.campaign_factory, fleet.distributed_coordinator,
            fleet.control_plane, fleet.outcome_projector)
        self.path = directory / "state.json"
        self.state = (retained_state if retained_state is not None else
                      json.loads(self.path.read_bytes()) if self.path.exists() else {
            "profile": "proofgraph.deadline-campaign/1", "source_exploration_digest": exploration_digest,
            "plan": plan.to_dict(), "phase": "research", "accumulators": [], "synthesis": [],
        })
        if self.state["source_exploration_digest"] != exploration_digest or self.state["plan"] != plan.to_dict():
            raise ValueError("retained deadline synthesis belongs to another campaign or clock")

    def _save(self):
        if self.save_state is not None:
            self.save_state(self.state)
        self.directory.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        temporary.write_bytes(canonical_json_bytes(self.state))
        temporary.replace(self.path)

    def _now(self):
        return self.clock_ms()

    def _fleet(self, exploration_digest):
        if exploration_digest not in self._fleets:
            self._fleets[exploration_digest] = ExperimentalAdaptiveDistributedFleet(
                *self._fleet_arguments, max_deliveries=self.research_fleet.max_deliveries,
                steering_service=self.research_fleet.steering_service)
        return self._fleets[exploration_digest]

    def _draining(self, cutoff, next_cutoff, *, divisor=4):
        # Claims close at the phase cutoff; existing leases may still be
        # uploading their deadline-clamped handoff. Poll, never sleep, and
        # spend only a bounded part of the next reserved phase on cleanup.
        drain_until = cutoff + min(30_000, max(0, next_cutoff - cutoff) // divisor)
        broker = self.research_fleet.distributed_coordinator.coordinator.broker
        return self._now() < drain_until and bool(broker.counts.leased)

    @property
    def started(self):
        return self.state["phase"] != "research"

    @property
    def done(self):
        return self.state["phase"] == "complete"

    def research_open(self):
        return not self.started and self._now() < self.plan.research_cutoff_unix_ms

    def new_research_admission_open(self):
        """Leave a useful research window before admitting another session.

        This closes only new activation, not existing leases or their handoff.
        Pending nodes remain in the frontier. Scale down for short campaigns;
        the guard never exceeds five minutes, a fifth of the node allowance,
        or a tenth of the original research window.
        """
        minimum = max(1, min(
            300_000,
            self.node_budget.max_wall_time_ms // 5,
            (self.plan.research_cutoff_unix_ms - self.plan.created_at_unix_ms) // 10,
        ))
        return (self.research_open() and
                self.plan.research_cutoff_unix_ms - self._now() >= minimum)

    def claim_priorities(self):
        if self.research_open():
            return None
        role = self.state["phase"]
        if (role == "accumulation" and self._now() < self.plan.accumulation_cutoff_unix_ms):
            entries = self.state["accumulators"]
        elif role == "synthesis" and self._now() < self.plan.synthesis_cutoff_unix_ms:
            entries = self.state["synthesis"]
        else:
            entries = []
        campaigns = {a.node_campaign_digest for entry in entries
                     for a in self.journal.resume(entry["exploration_digest"]).activations}
        return tuple((digest, 1000) for digest in sorted(campaigns))

    def _initialize(self, question: bytes, role: str):
        cutoff = (self.plan.accumulation_cutoff_unix_ms if role == "accumulator"
                  else self.plan.synthesis_cutoff_unix_ms)
        if not self.admission_open() or self._now() >= cutoff:
            return None
        budget = self.node_budget
        spec = AdaptiveExplorationSpec(
            root_question_digest=self.store.put(question),
            coordinator_policy_digest=self.coordinator.policy.identity_digest,
            budget=AdaptiveExplorationBudget(
                max_nodes=1, max_depth=0, max_children_per_node=1, max_concurrent_nodes=1,
                max_total_requested_wall_time_ms=budget.max_wall_time_ms,
                max_total_requested_tool_calls=budget.max_tool_calls,
                max_total_requested_search_events=budget.max_search_events,
                max_total_requested_output_bytes=budget.max_output_bytes,
            ),
        ).with_digest()
        objective = ("Synthesize the supplied deadline evidence; do not start new research. "
                     "Preserve exact assumptions, source digests, criticism, uncertainty and verification levels.")
        expected = ("Return a checked research packet, findings.json and report.md; no successors. "
                    "A packet check validates structure, not mathematical truth. Explicitly list coverage gaps.")
        root = AdaptiveNodeSpec(
            exploration_digest=spec.exploration_digest, root_node_digest=None,
            parent_node_digests=(), dependency_node_digests=(), depth=0,
            semantic_dedup_key=adaptive_semantic_dedup_key(
                kind=AdaptiveNodeKind.ROOT, objective=objective, expected_output=expected,
                prerequisite_node_digests=(), checker_capability=ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY,
                checker_identity_digest=self.checker_identity_digest,
                coordinator_policy_digest=self.coordinator.policy.identity_digest),
            objective=objective, expected_output=expected, display_label=f"Deadline {role}",
            kind=AdaptiveNodeKind.ROOT, checker_capability=ADAPTIVE_RESEARCH_PACKET_CHECKER_CAPABILITY,
            checker_identity_digest=self.checker_identity_digest, priority=1000, requested_budget=budget,
        ).with_digest()
        self.coordinator.initialize(spec, root)
        return {"exploration_digest": spec.exploration_digest, "question_digest": spec.root_question_digest,
                "root_node_digest": root.node_digest, "role": role}

    def _settled(self, entries):
        return all(len(self.journal.resume(e["exploration_digest"]).node_terminals) == 1 for e in entries)

    def _results(self, entries):
        results = []
        for entry in entries:
            state = self.journal.resume(entry["exploration_digest"])
            for terminal in state.node_terminals:
                result = {**entry, "disposition": terminal.disposition.value,
                          "terminal_digest": terminal.terminal_digest,
                          "checked_packet_digest": terminal.checked_packet_digest,
                          "packet": None, "outputs": []}
                if terminal.checked_packet_digest:
                    result["packet"] = json.loads(self.store.get(terminal.checked_packet_digest))
                try:
                    child = self.research_journal.resume(terminal.campaign_digest)
                    seen = set()
                    for step in child.step_terminals:
                        attempt = self.research_journal.load_checked_attempt(
                            action_digest=step.action_digest, submission_digest=step.submission_digest,
                            telemetry_digest=step.telemetry_digest, check_result_digest=step.check_result_digest)
                        if attempt.submission is None:
                            continue
                        outputs = attempt.submission.outputs
                        paths = {}
                        for output in outputs:
                            if output.media_type == CODEX_RUN_OBSERVATION_MEDIA_TYPE:
                                observation = CodexRunObservation.from_bytes(output.payload)
                                paths.update({artifact.payload_digest: artifact.path
                                              for artifact in observation.retained_artifacts
                                              if artifact.path.startswith("outputs/")})
                        for output in outputs:
                            media = output.media_type
                            if output.payload_digest in seen or any(token in media for token in (
                                "adaptive-research-packet", "workspace-checkpoint",
                                "adaptive-workspace-blob", "codex-run-observation",
                            )):
                                continue
                            seen.add(output.payload_digest)
                            artifact = {"payload_digest": output.payload_digest,
                                        "media_type": media, "size_bytes": output.size_bytes,
                                        "text": None, "text_omitted": True}
                            if output.payload_digest in paths:
                                artifact["path"] = paths[output.payload_digest]
                            if len(output.payload) <= 1_048_576:
                                try:
                                    text = output.payload.decode("utf-8")
                                    if "\x00" not in text:
                                        artifact.update(text=text, text_omitted=False)
                                except UnicodeError:
                                    pass
                            result["outputs"].append(artifact)
                except (OSError, LookupError, ValueError, RuntimeError) as exc:
                    result["artifact_retrieval_incomplete"] = True
                    result["artifact_retrieval_error"] = type(exc).__name__
                results.append(result)
        return results

    def _snapshot(self):
        return json.loads(self.store.get(self.state["snapshot_digest"]))

    def tick(self, *, early=False):
        now = self._now()
        if self.done or not self.admission_open():
            return
        if self.research_open() and not early:
            return
        if not self.started:
            self.state["phase"] = "handoff"
            self.state["early"] = early
            if early and self.early_handoff_remaining_ms is not None:
                remaining = self.early_handoff_remaining_ms()
                if remaining is not None:
                    self.state["early_handoff_cutoff_unix_ms"] = min(
                        self.plan.handoff_cutoff_unix_ms, now + remaining)
            self._save()
        self.research_fleet.reconcile_completed(self.original)
        if self.state["phase"] == "handoff":
            if not self.state.get("early") and now < self.plan.handoff_cutoff_unix_ms:
                return
            early_remaining = (max(0, self.state["early_handoff_cutoff_unix_ms"] - now)
                               if "early_handoff_cutoff_unix_ms" in self.state else None)
            if (early_remaining is not None and early_remaining > 0
                    and self.research_fleet.distributed_coordinator.coordinator.broker.counts.leased):
                return
            if early_remaining is None and self._draining(self.plan.handoff_cutoff_unix_ms,
                                                         self.plan.accumulation_cutoff_unix_ms):
                return
            now = self._now()
            if "snapshot_digest" not in self.state:
                snapshot = build_snapshot(
                    exploration_digest=self.original, adaptive_journal=self.journal,
                    research_journal=self.research_journal, store=self.store, observed_at_unix_ms=now)
                self.state["snapshot_digest"] = self.store.put(canonical_json_bytes(snapshot))
                self._save()
            snapshot = self._snapshot()
            # Save usable evidence before any fallible model synthesis.
            export_findings(self.directory, snapshot, store=self.store)
            if now < self.plan.accumulation_cutoff_unix_ms:
                if "accumulator_question_digests" not in self.state:
                    questions = accumulator_questions(snapshot, max_shards=self.worker_count,
                                                       cutoff_unix_ms=self.plan.accumulation_cutoff_unix_ms,
                                                       store=self.store)
                    self.state["accumulator_question_digests"] = [self.store.put(q) for q in questions]
                    self._save()
                existing = {entry["question_digest"] for entry in self.state["accumulators"]}
                for digest in self.state["accumulator_question_digests"]:
                    if digest not in existing:
                        entry = self._initialize(self.store.get(digest), "accumulator")
                        if entry is not None:
                            self.state["accumulators"].append(entry)
                            self._save()
            self.state["phase"] = "accumulation"
            self._save()
        if self.state["phase"] == "accumulation":
            entries = self.state["accumulators"]
            for entry in entries:
                self._fleet(entry["exploration_digest"]).tick(entry["exploration_digest"], admission_open=lambda: self.admission_open() and self._now() < self.plan.accumulation_cutoff_unix_ms)
            now = self._now()
            if now < self.plan.accumulation_cutoff_unix_ms and not self._settled(entries):
                return
            if self._draining(self.plan.accumulation_cutoff_unix_ms,
                              self.plan.synthesis_cutoff_unix_ms):
                return
            for entry in entries:
                self._fleet(entry["exploration_digest"]).reconcile_completed(entry["exploration_digest"])
            results = self._results(entries)
            if now < self.plan.synthesis_cutoff_unix_ms:
                if "synthesis_question_digest" not in self.state:
                    question = synthesis_question(self._snapshot(), results, cutoff_unix_ms=self.plan.synthesis_cutoff_unix_ms,
                                                  store=self.store)
                    self.state["synthesis_question_digest"] = self.store.put(question)
                    self._save()
                question = self.store.get(self.state["synthesis_question_digest"])
                entry = self._initialize(question, "synthesis")
                self.state["synthesis"] = [] if entry is None else [entry]
            self.state["phase"] = "synthesis"
            self._save()
        if self.state["phase"] == "synthesis":
            entries = self.state["synthesis"]
            for entry in entries:
                self._fleet(entry["exploration_digest"]).tick(entry["exploration_digest"], admission_open=lambda: self.admission_open() and self._now() < self.plan.synthesis_cutoff_unix_ms)
            now = self._now()
            if now < self.plan.synthesis_cutoff_unix_ms and not self._settled(entries):
                return
            if self._draining(self.plan.synthesis_cutoff_unix_ms,
                              self.plan.deadline_unix_ms, divisor=2):
                return
            self.finalize()
            self.state["phase"] = "complete"
            self._save()

    def finalize(self):
        """Always emit a current coverage index, including late/imported results."""
        self.research_fleet.reconcile_completed(self.original)
        for entry in self.state["accumulators"] + self.state["synthesis"]:
            self._fleet(entry["exploration_digest"]).reconcile_completed(entry["exploration_digest"])
        snapshot = build_snapshot(exploration_digest=self.original, adaptive_journal=self.journal,
                                  research_journal=self.research_journal, store=self.store,
                                  observed_at_unix_ms=self._now())
        final = self._results(self.state["synthesis"])
        accumulators = self._results(self.state["accumulators"])
        editorial = final[0] if final else {"packet": None, "outputs": []}
        if "snapshot_digest" in self.state:
            input_snapshot = self._snapshot()
            input_packets = {node["checked_packet_digest"] for node in input_snapshot["nodes"]
                             if node["checked_packet_digest"] is not None}
            editorial["input_snapshot_digest"] = input_snapshot["snapshot_digest"]
            editorial["late_source_packets"] = sorted(
                node["checked_packet_digest"] for node in snapshot["nodes"]
                if node["checked_packet_digest"] is not None
                and node["checked_packet_digest"] not in input_packets)
        if "synthesis_question_digest" in self.state:
            question = json.loads(self.store.get(self.state["synthesis_question_digest"]))
            summarized = {result.get("terminal_digest") for result in question["accumulator_results"]}
            editorial["input_question_digest"] = self.state["synthesis_question_digest"]
            editorial["late_accumulator_terminals"] = sorted(
                result["terminal_digest"] for result in accumulators
                if result["terminal_digest"] not in summarized)
        findings = export_findings(self.directory, snapshot, store=self.store,
                                   accumulator_results=accumulators,
                                   synthesis_result=editorial)
        self.state["editorial_complete"] = findings["status"] == "editorial_report_available"
        self.state["evidence_inventory_exported"] = True
        self._save()
