"""Deadline plans and authority-inert, portable research consolidation inputs.

These helpers do not schedule nodes or grant mathematical authority.  The
launcher executes accumulator and editorial tasks as separate, linked research
campaigns.  Frozen source inventories remain useful even if every such task
fails or the hard deadline prevents a final editorial pass.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import tempfile
from typing import Any, Mapping, Sequence

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest


PLAN_PROFILE = "proofgraph.deadline-synthesis-plan/1"
SNAPSHOT_PROFILE = "proofgraph.deadline-synthesis-snapshot/1"
INPUT_PROFILE = "proofgraph.deadline-synthesis-input/1"
FINDINGS_PROFILE = "proofgraph.deadline-synthesis-findings/1"
DEFAULT_QUESTION_BYTES = 4 * 1024 * 1024
_PLAN_FIELDS = (
    "created_at_unix_ms", "research_cutoff_unix_ms", "handoff_cutoff_unix_ms",
    "accumulation_cutoff_unix_ms", "synthesis_cutoff_unix_ms", "deadline_unix_ms",
)


@dataclass(frozen=True, slots=True)
class DeadlineSynthesisPlan:
    created_at_unix_ms: int
    research_cutoff_unix_ms: int
    handoff_cutoff_unix_ms: int
    accumulation_cutoff_unix_ms: int
    synthesis_cutoff_unix_ms: int
    deadline_unix_ms: int

    def __post_init__(self) -> None:
        values = tuple(getattr(self, name) for name in _PLAN_FIELDS)
        if any(type(value) is not int or value < 0 for value in values):
            raise ValueError("deadline plan timestamps must be nonnegative integers")
        if values != tuple(sorted(values)) or values[0] >= values[-1]:
            raise ValueError("deadline plan phases are not ordered")
        if self.enabled and len(set(values)) != len(values):
            raise ValueError("enabled deadline plan requires positive phase windows")

    @classmethod
    def create(
        cls, created_at_unix_ms: int, deadline_unix_ms: int,
        reserve_ms: int | None = None,
    ) -> "DeadlineSynthesisPlan":
        if (type(created_at_unix_ms) is not int or type(deadline_unix_ms) is not int
                or created_at_unix_ms < 0 or deadline_unix_ms <= created_at_unix_ms):
            raise ValueError("invalid campaign time window")
        duration = deadline_unix_ms - created_at_unix_ms
        if reserve_ms is None:
            reserve_ms = min(3_600_000, duration // 10) if duration >= 600_000 else 0
        if (type(reserve_ms) is not int or not 0 <= reserve_ms < duration
                or 0 < reserve_ms < 6):
            raise ValueError("synthesis reserve must be zero or at least 6 ms and shorter than the run")
        if not reserve_ms:
            return cls(created_at_unix_ms, *(deadline_unix_ms,) * 5)
        start = deadline_unix_ms - reserve_ms
        export_reserve = max(1, min(120_000, reserve_ms // 20))
        return cls(
            created_at_unix_ms, start, start + max(1, reserve_ms // 6),
            start + reserve_ms * 2 // 3, deadline_unix_ms - export_reserve,
            deadline_unix_ms,
        )

    @property
    def enabled(self) -> bool:
        return self.research_cutoff_unix_ms < self.deadline_unix_ms

    def phase(self, now_unix_ms: int) -> str:
        if type(now_unix_ms) is not int:
            raise ValueError("phase timestamp must be an integer")
        for phase, cutoff in (
            ("research", self.research_cutoff_unix_ms),
            ("handoff", self.handoff_cutoff_unix_ms),
            ("accumulation", self.accumulation_cutoff_unix_ms),
            ("synthesis", self.synthesis_cutoff_unix_ms),
            ("export", self.deadline_unix_ms),
        ):
            if now_unix_ms < cutoff:
                return phase
        return "closed"

    def to_dict(self) -> dict[str, Any]:
        return {"profile": PLAN_PROFILE, **asdict(self)}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "DeadlineSynthesisPlan":
        if (not isinstance(value, Mapping) or set(value) != {"profile", *_PLAN_FIELDS}
                or value["profile"] != PLAN_PROFILE):
            raise ValueError("deadline plan profile or fields differ")
        return cls(**{name: value[name] for name in _PLAN_FIELDS})


def _text_excerpt(payload: bytes, maximum: int) -> tuple[str | None, bool]:
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        return None, True
    if "\x00" in text:
        return None, True
    return payload[:maximum].decode("utf-8", errors="ignore"), len(payload) > maximum


def _checked_bytes(store: Any, digest: str) -> bytes:
    payload = store.get(digest)
    if type(payload) is not bytes or sha256_digest(payload) != digest:
        raise ValueError("synthesis source content digest differs")
    return payload


def build_snapshot(
    *, exploration_digest: str, adaptive_journal: Any, research_journal: Any,
    store: Any, observed_at_unix_ms: int, problem_text: str | None = None,
    artifact_excerpt_bytes: int = 32 * 1024,
    max_snapshot_bytes: int = 8 * 1024 * 1024,
) -> dict[str, Any]:
    """Capture every node, exact source identities, packets and bounded excerpts.

    Call after importing the research workers' final handoffs.  Auxiliary
    artifacts are *not* independently verified merely because a packet passed
    its binding/schema checker.  Missing evidence is recorded, never promoted.
    The snapshot itself is persisted in the supplied content-addressed store.
    """
    validate_digest(exploration_digest)
    if type(observed_at_unix_ms) is not int or observed_at_unix_ms < 0:
        raise ValueError("snapshot timestamp is invalid")
    if type(artifact_excerpt_bytes) is not int or artifact_excerpt_bytes < 0:
        raise ValueError("artifact excerpt bound is invalid")
    if type(max_snapshot_bytes) is not int or max_snapshot_bytes < 4096:
        raise ValueError("snapshot byte bound must be at least 4096")
    state = adaptive_journal.resume(exploration_digest)
    root_digest = state.spec.root_question_digest
    problem = _checked_bytes(store, root_digest)
    if problem_text is None:
        problem_text = problem.decode("utf-8", errors="replace")
    elif problem_text.encode("utf-8") != problem:
        raise ValueError("snapshot problem text differs from the research target")
    terminal_by_node = {item.node_digest: item for item in state.node_terminals}
    activated = {item.node_digest: item for item in state.activations}
    sources: list[dict[str, Any]] = []
    proof_records = []
    retrieval_errors: list[dict[str, str]] = []
    for rank, node in enumerate(state.materialized_nodes):
        terminal = terminal_by_node.get(node.node_digest)
        row: dict[str, Any] = {
            "node_digest": node.node_digest, "creation_rank": rank,
            "display_label": node.display_label, "kind": node.kind.value,
            "objective": node.objective,
            "parent_node_digests": list(node.parent_node_digests),
            "dependency_node_digests": list(node.dependency_node_digests),
            "status": (terminal.disposition.value if terminal is not None else
                       "unfinished_active" if node.node_digest in activated else "not_executed"),
            "terminal_digest": None if terminal is None else terminal.terminal_digest,
            "campaign_digest": (terminal.campaign_digest if terminal is not None else
                                activated[node.node_digest].node_campaign_digest
                                if node.node_digest in activated else None),
            "checked_packet_digest": None if terminal is None else terminal.checked_packet_digest,
            "check_result_digests": [] if terminal is None else list(terminal.check_result_digests),
            "output_digests": [] if terminal is None else list(terminal.output_digests),
            "packet": None, "artifacts": [],
        }
        if terminal is not None and terminal.checked_packet_digest is not None:
            packet_payload = _checked_bytes(store, terminal.checked_packet_digest)
            from .adaptive_packet import AdaptiveResearchPacket
            packet = AdaptiveResearchPacket.from_bytes(packet_payload)
            if packet.node_digest != node.node_digest or packet.exploration_digest != exploration_digest:
                raise ValueError("snapshot packet is bound to another source node")
            row["packet"] = packet.to_dict()
        outputs_by_digest, names, update_indexes = {}, {}, []
        if terminal is not None:
            try:
                child = research_journal.resume(terminal.campaign_digest)
                seen_outputs: set[str] = set()
                for step in child.step_terminals:
                    attempt = research_journal.load_checked_attempt(
                        action_digest=step.action_digest, submission_digest=step.submission_digest,
                        telemetry_digest=step.telemetry_digest, check_result_digest=step.check_result_digest,
                    )
                    if attempt.submission is None:
                        continue
                    for output in attempt.submission.outputs:
                        if output.payload_digest in seen_outputs:
                            continue
                        seen_outputs.add(output.payload_digest)
                        media = output.media_type
                        if "codex-run-observation" in media:
                            observation = json.loads(output.payload)
                            for item in observation.get("retained_artifacts", []):
                                if item.get("path", "").startswith("outputs/"):
                                    names[item["payload_digest"]] = item["path"]
                                if item.get("role") == "discovery_update_index":
                                    from .discovery_updates import delivered_index
                                    try:
                                        update_indexes.append(delivered_index(store, item["payload_digest"],
                                            exploration_digest, node.node_digest))
                                    except (OSError, LookupError, ValueError, TypeError):
                                        pass
                        internal = any(token in media for token in (
                            "adaptive-research-packet", "workspace-checkpoint", "adaptive-workspace-blob", "codex-run-observation",
                        )) or output.payload_digest == terminal.checked_packet_digest
                        excerpt, truncated = (None, False) if internal else _text_excerpt(output.payload, artifact_excerpt_bytes)
                        if not internal:
                            outputs_by_digest[output.payload_digest] = output
                        row["artifacts"].append({
                            "payload_digest": output.payload_digest, "media_type": media,
                            "size_bytes": output.size_bytes, "text": excerpt,
                            "excerpt_truncated": truncated, "internal": internal,
                            "evidence_status": ("packet_schema_checked" if
                                output.payload_digest == terminal.checked_packet_digest else
                                "unverified_auxiliary_artifact"),
                        })
            except (OSError, LookupError, ValueError, RuntimeError) as exc:
                retrieval_errors.append({"node_digest": node.node_digest, "error_type": type(exc).__name__})
                row["artifact_retrieval_incomplete"] = True
        for artifact in row["artifacts"]:
            if artifact["payload_digest"] in names:
                artifact["path"] = names[artifact["payload_digest"]]
        if row["packet"] is not None:
            from .discovery_memory import packet_annotations
            proof_records.append({"node_digest": row["node_digest"], "kind": row["kind"],
                "objective": row["objective"], "status": row["status"],
                "terminal_digest": row["terminal_digest"], "packet_digest": row["checked_packet_digest"],
                **packet_annotations(packet, outputs_by_digest, names, store, update_indexes=update_indexes)})
        sources.append(row)
    from .proof_package import persist_records
    material = {
        "profile": SNAPSHOT_PROFILE, "authority_effect": "none", "closure_created": False,
        "source_exploration_digest": exploration_digest, "root_question_digest": root_digest,
        "observed_at_unix_ms": observed_at_unix_ms, "research_problem": problem_text,
        "nodes": sources, "retrieval_errors": retrieval_errors,
        "proof_record_chunks": persist_records(proof_records, store),
        "coverage": {
            "total_nodes": len(sources), "terminal_nodes": len(state.node_terminals),
            "checked_packets": sum(row["packet"] is not None for row in sources),
            "unfinished_nodes": sum(row["terminal_digest"] is None for row in sources),
            "status_counts": dict(sorted(Counter(row["status"] for row in sources).items())),
            "artifact_retrieval_errors": len(retrieval_errors),
            "auxiliary_artifacts": sum(not item["internal"] for row in sources for item in row["artifacts"]),
            "truncated_or_binary_artifacts": sum(item["excerpt_truncated"] for row in sources for item in row["artifacts"] if not item["internal"]),
            "auxiliary_artifact_bytes": sum(item["size_bytes"] for row in sources for item in row["artifacts"] if not item["internal"]),
            "included_artifact_text_bytes": sum(len((item["text"] or "").encode("utf-8")) for row in sources for item in row["artifacts"] if not item["internal"]),
            "mathematical_correctness_certified": False,
        },
    }
    _bound_snapshot(material, store, max_snapshot_bytes)
    payload = canonical_json_bytes(material)
    digest = store.put(payload)
    if digest != sha256_digest(payload):
        raise ValueError("snapshot store returned an incorrect identity")
    return {**material, "snapshot_digest": digest}


def _bound_snapshot(material: dict[str, Any], store: Any, maximum: int) -> None:
    """Keep the portable index below object caps, with explicit loss receipts.

    Exact packets and outputs already exist as separate source CAS objects.
    Large campaign inventories are chunked instead of silently dropping their
    identities; inline material is only a bounded preview of those inventories.
    """
    coverage = material["coverage"]
    coverage.update(snapshot_artifact_excerpts_omitted=0, snapshot_packet_contents_omitted=0,
                    inline_node_inventory_omitted=0)
    size = len(canonical_json_bytes(material))
    if size <= maximum:
        return
    problem = material["research_problem"].encode("utf-8")
    if len(problem) > min(64 * 1024, maximum // 8):
        material["research_problem"] = problem[:min(64 * 1024, maximum // 8)].decode("utf-8", errors="ignore")
        material["research_problem_truncated"] = True
        size = len(canonical_json_bytes(material))
    artifacts = [artifact for node in material["nodes"] for artifact in node["artifacts"] if artifact.get("text")]
    for artifact in sorted(artifacts, key=lambda item: len(item["text"]), reverse=True):
        before = len(canonical_json_bytes(artifact))
        artifact.update(text=None, excerpt_truncated=True, excerpt_omitted_for_snapshot_budget=True)
        size += len(canonical_json_bytes(artifact)) - before
        coverage["snapshot_artifact_excerpts_omitted"] += 1
        if size < maximum - 1024:
            break
    coverage["included_artifact_text_bytes"] = sum(len((item["text"] or "").encode("utf-8"))
        for node in material["nodes"] for item in node["artifacts"] if not item["internal"])
    coverage["truncated_or_binary_artifacts"] = sum(item["excerpt_truncated"]
        for node in material["nodes"] for item in node["artifacts"] if not item["internal"])
    size = len(canonical_json_bytes(material))
    if size <= maximum:
        return
    packets = [node for node in material["nodes"] if node["packet"] is not None]
    for node in sorted(packets, key=lambda item: len(canonical_json_bytes(item["packet"])), reverse=True):
        before = len(canonical_json_bytes(node))
        packet = node["packet"]
        node.update(packet=None, packet_content_omitted=True,
                    packet_summary_excerpt=packet["summary"].encode("utf-8")[:2048].decode("utf-8", errors="ignore"),
                    packet_original_status=packet["status"])
        size += len(canonical_json_bytes(node)) - before
        coverage["snapshot_packet_contents_omitted"] += 1
        if size < maximum - 1024:
            break
    if len(canonical_json_bytes(material)) <= maximum:
        return
    # Preserve complete inventories in bounded CAS chunks.  A very large run
    # may have more identities than fit one root question even with no text.
    nodes = material["nodes"]
    chunks: list[dict[str, Any]] = []
    pending: list[dict[str, Any]] = []
    pending_size = 2  # JSON list brackets
    node_sizes: list[int] = []
    chunk_limit = maximum // 2

    def save_chunk() -> None:
        nonlocal pending_size
        if pending:
            payload = canonical_json_bytes({"profile": "proofgraph.deadline-source-inventory/1", "nodes": pending})
            chunks.append({"payload_digest": store.put(payload), "size_bytes": len(payload), "nodes": len(pending)})
            pending.clear()
            pending_size = 2

    for node in nodes:
        size = len(canonical_json_bytes(node))
        # Individual artifact inventories can be large as well; retain them
        # separately before packing the campaign-wide node index.
        if size > chunk_limit and node["artifacts"]:
            payload = canonical_json_bytes({"profile": "proofgraph.deadline-artifact-inventory/1",
                                            "node_digest": node["node_digest"], "artifacts": node["artifacts"]})
            node["artifact_inventory_digest"] = store.put(payload)
            node["artifact_inventory_omitted"] = True
            node["artifacts"] = []
            size = len(canonical_json_bytes(node))
        if pending and pending_size + size > chunk_limit:
            save_chunk()
        pending_size += size + bool(pending)
        pending.append(node)
        node_sizes.append(size)
    save_chunk()
    material["node_inventory_chunks"] = chunks
    material["inline_inventory_selection"] = "newest-first bounded preview; full inventories retained in node_inventory_chunks"
    preview = material["nodes"] = []
    size = len(canonical_json_bytes(material))
    for node, node_size in zip(reversed(nodes), reversed(node_sizes), strict=True):
        size += node_size + bool(preview)
        if size > maximum - 256:
            break
        preview.append(node)
    preview.sort(key=lambda item: item["creation_rank"])
    coverage["inline_node_inventory_omitted"] = len(nodes) - len(preview)
    if len(canonical_json_bytes(material)) > maximum:
        raise ValueError("synthesis inventory metadata exceeds its byte bound")


_INSTRUCTIONS = (
    "This is deadline consolidation, not an open-ended research assignment. "
    "Stop by execution_cutoff_unix_ms, reserve time to write and emit outputs, and "
    "set successor_intents to []. Inspect the supplied source evidence, reconcile "
    "critics with earlier claims, deduplicate findings, and retain unresolved contradictions. "
    "Do not claim novelty without a documented prior-art comparison. Packet acceptance "
    "validates schema and provenance, NOT mathematical correctness; source reports of "
    "formal or computational checks are claims about evidence unless actually inspected. "
    "Emit a concise report.md plus findings.json with precise statements, assumptions, "
    "source node/artifact digests, supporting and contradicting evidence, verification "
    "limitations, reproduction steps, novelty status, unresolved questions and coverage. "
    "Keep useful negative results and failed approaches. Explicitly distinguish proven "
    "conditional statements, checked finite cases, proof sketches, conjectures and refutations. "
    "Do not turn a conditional theorem into an unconditional claim. Artifact excerpts "
    "may be truncated; digest-only artifacts are retained references, not bytes you inspected. "
    "Produce the usual AdaptiveResearchPacket and declare your report and findings as auxiliary outputs."
    " DELIVERABLE-FIRST: write a small useful report.md, findings.json and packet draft "
    "immediately after the initial read, then refine only while time remains. A short "
    "honest partial account is preferable to an unfinished exhaustive ledger. The "
    "runner already preserves the source inventory and checks manifest hashes; reference "
    "source digests instead of duplicating whole packets, inventories or execution metadata. "
    "Do not write new provenance-audit software or rerun every source calculation merely "
    "to summarize it. Inspect contested mathematics as needed and label everything else "
    "with its actual verification level. Keep reports proportional to the findings. "
    "Use the supplied emitter with --complete-manifest and return its JSON as soon as "
    "the deliverable is useful; the deadline is a ceiling, not a duration to fill. "
    "A deliverable-first draft must already contain at least one actual mathematical "
    "finding or a concrete account of why no progress was possible, not merely a "
    "coverage inventory or a promise to inspect later. Set findings.json status to "
    "completed, partial, or no_progress when submitting; an explicit in_progress/draft "
    "status means editorial consolidation has not finished."
)


def _input_base(snapshot: Mapping[str, Any], role: str, cutoff: int, maximum: int) -> dict[str, Any]:
    if type(cutoff) is not int or cutoff < 0:
        raise ValueError("consolidation cutoff is invalid")
    if type(maximum) is not int or maximum < 4096:
        raise ValueError("consolidation input bound must be at least 4096 bytes")
    _validate_snapshot(snapshot)
    problem = str(snapshot["research_problem"]).encode("utf-8")
    excerpt, truncated = _text_excerpt(problem, min(64 * 1024, maximum // 8))
    return {
        "profile": INPUT_PROFILE, "role": role, "authority_effect": "none",
        "source_snapshot_digest": snapshot["snapshot_digest"],
        "source_exploration_digest": snapshot["source_exploration_digest"],
        "root_question_digest": snapshot["root_question_digest"],
        "execution_cutoff_unix_ms": cutoff, "instructions": _INSTRUCTIONS,
        "research_problem": excerpt, "research_problem_truncated": truncated or bool(snapshot.get("research_problem_truncated")),
        "campaign_coverage": snapshot["coverage"],
    }


def _validate_snapshot(snapshot: Mapping[str, Any]) -> None:
    if snapshot.get("profile") != SNAPSHOT_PROFILE:
        raise ValueError("consolidation requires a source snapshot")
    digest = snapshot.get("snapshot_digest")
    material = {key: value for key, value in snapshot.items() if key != "snapshot_digest"}
    if sha256_digest(canonical_json_bytes(material)) != digest:
        raise ValueError("frozen synthesis snapshot content changed")


def _source_row(row: Mapping[str, Any], *, include_excerpts: bool = True) -> dict[str, Any]:
    result = {key: row[key] for key in (
        "node_digest", "creation_rank", "display_label", "kind", "objective", "status",
        "parent_node_digests", "dependency_node_digests", "terminal_digest", "checked_packet_digest",
    )}
    packet = row.get("packet")
    result["packet"] = None if packet is None else {key: packet[key] for key in (
        "status", "summary", "progress_claims", "blockers", "citations",
    )}
    result["artifacts"] = [
        {key: value for key, value in item.items() if key != "text" or include_excerpts}
        for item in row.get("artifacts", ()) if not item.get("internal")
    ]
    result["artifact_excerpts_omitted"] = not include_excerpts
    for key in ("packet_content_omitted", "packet_summary_excerpt", "packet_original_status",
                "artifact_inventory_digest", "artifact_inventory_omitted"):
        if key in row:
            result[key] = row[key]
    return result


def accumulator_questions(
    snapshot: Mapping[str, Any], *, max_shards: int, cutoff_unix_ms: int,
    max_question_bytes: int = DEFAULT_QUESTION_BYTES,
    store: Any = None, max_evidence_bytes: int = 8 * 1024**2,
) -> tuple[bytes, ...]:
    """Pack bounded, disjoint source slices, exposing every omitted source.

    Each question includes actual packet contents and artifact excerpts, not a
    list of inaccessible remote CAS identifiers.  Oversize inputs fall back to
    packet-only content, then to an explicit omission receipt.  Full evidence
    remains in the frozen snapshot and source campaign store.
    """
    if type(max_shards) is not int or not 1 <= max_shards <= 256:
        raise ValueError("accumulator shard count must be in 1..256")
    base = _input_base(snapshot, "accumulator", cutoff_unix_ms, max_question_bytes)
    rows = [row for row in snapshot["nodes"] if row.get("checked_packet_digest") is not None or row.get("artifacts")]
    count = min(max_shards, max(1, len(rows)))
    buckets = [dict(base, shard_index=index, shard_count=count, sources=[],
                    coverage={"assigned_source_nodes": 0, "included_source_nodes": 0,
                              "omitted_source_nodes": 0, "omitted_source_digests": [],
                              "omitted_digest_inventory_truncated": False}) for index in range(count)]
    sizes = [len(canonical_json_bytes(bucket)) for bucket in buckets]
    assigned = {}
    for row in rows:
        # Keep proof/critic/repair chains together when there is room, with a
        # soft balance bound so a prolific branch cannot consume every shard.
        neighbors = [assigned[key] for key in (*row.get("parent_node_digests", []),
                                               *row.get("dependency_node_digests", [])) if key in assigned]
        least = min(sizes)
        candidates = [index for index in range(count) if sizes[index] <= 2 * least]
        selected = min(candidates, key=lambda index: (-neighbors.count(index), sizes[index], index))
        bucket = buckets[selected]
        coverage = bucket["coverage"]
        coverage["assigned_source_nodes"] += 1
        included = False
        for full in (True, False):
            source = _source_row(row, include_excerpts=full)
            bucket["sources"].append(source)
            encoded = canonical_json_bytes(bucket)
            if len(encoded) <= max_question_bytes - 512:
                coverage["included_source_nodes"] += 1
                included = True
                break
            bucket["sources"].pop()
        if not included:
            coverage["omitted_source_nodes"] += 1
            omitted = coverage["omitted_source_digests"]
            omitted.append(row["node_digest"])
            if len(canonical_json_bytes(bucket)) > max_question_bytes - 128:
                omitted.pop()
                coverage["omitted_digest_inventory_truncated"] = True
        sizes[selected] = len(canonical_json_bytes(bucket))
        assigned[row["node_digest"]] = selected
    if store is not None:
        from .proof_package import reporting_bundle
        for index, bucket in enumerate(buckets):
            bucket["proof_package"] = reporting_bundle(snapshot, store,
                focus_nodes=[node for node, shard in assigned.items() if shard == index],
                max_archive_bytes=max_evidence_bytes)
            # Contexts transport exact evidence independently of this preview.
            while bucket["sources"] and len(canonical_json_bytes(bucket)) > max_question_bytes:
                removed = bucket["sources"].pop()
                bucket["coverage"]["included_source_nodes"] -= 1
                bucket["coverage"]["omitted_source_nodes"] += 1
                bucket["coverage"]["omitted_source_digests"].append(removed["node_digest"])
            if len(canonical_json_bytes(bucket)) > max_question_bytes:
                raise ValueError("accumulator package metadata exceeds its input bound")
    return tuple(canonical_json_bytes(bucket) for bucket in buckets)


def _normal_result(value: Any) -> dict[str, Any]:
    if value is None:
        return {"packet": None, "outputs": [], "status": "missing"}
    if not isinstance(value, Mapping):
        raise ValueError("consolidation results must be mappings")
    if "packet" in value:
        return dict(value)
    return {"packet": dict(value), "outputs": [], "status": "reported"}


def synthesis_question(
    snapshot: Mapping[str, Any], accumulator_results: Sequence[Mapping[str, Any]],
    *, cutoff_unix_ms: int, max_question_bytes: int = DEFAULT_QUESTION_BYTES,
    store: Any = None, max_evidence_bytes: int = 8 * 1024**2,
) -> bytes:
    question = _input_base(snapshot, "synthesis", cutoff_unix_ms, max_question_bytes)
    question["instructions"] += (
        " Produce one coherent final account. Explicitly name incomplete accumulator "
        "coverage and do not describe missing shards as negative mathematical results."
    )
    question.update(accumulator_results=[], coverage={
        "accumulator_results_available": len(accumulator_results),
        "accumulator_results_included": 0, "accumulator_results_omitted": 0,
    })
    if store is not None:
        from .proof_package import reporting_bundle, editorial_records
        question["proof_package"] = reporting_bundle(snapshot, store, max_archive_bytes=max_evidence_bytes,
                                                     extra_records=editorial_records(accumulator_results, store))
    for value in accumulator_results:
        result = _normal_result(value)
        question["accumulator_results"].append(result)
        if len(canonical_json_bytes(question)) > max_question_bytes - 128:
            question["accumulator_results"].pop()
            # Keep packet evidence if voluminous auxiliary report outputs do not fit.
            result = {**result, "outputs": [], "auxiliary_outputs_omitted": True}
            question["accumulator_results"].append(result)
            if len(canonical_json_bytes(question)) > max_question_bytes - 128:
                question["accumulator_results"].pop()
                question["coverage"]["accumulator_results_omitted"] += 1
                continue
        question["coverage"]["accumulator_results_included"] += 1
    payload = canonical_json_bytes(question)
    if len(payload) > max_question_bytes:
        raise ValueError("synthesis question metadata exceeds its input bound")
    return payload


def consolidation_reading_brief(payload: bytes, *, maximum_bytes: int = 96 * 1024) -> bytes | None:
    """A math-first view, with the complete structured input kept alongside it.

    This only renders supplied claims and proof excerpts. It neither judges
    their truth nor silently replaces omitted material with generated text.
    """
    try:
        question = json.loads(payload)
    except (ValueError, UnicodeError):
        return None
    if not isinstance(question, dict) or question.get("profile") != INPUT_PROFILE:
        return None
    if question.get("role") not in ("accumulator", "synthesis"):
        return None
    if type(maximum_bytes) is not int or maximum_bytes < 4096:
        raise ValueError("consolidation brief bound must be at least 4096 bytes")
    pieces = []
    used = 0
    omitted = 0

    def add(text, limit=16 * 1024):
        nonlocal used, omitted
        available = min(limit, maximum_bytes - used - 512)
        if available <= 0:
            omitted += 1
            return
        excerpt, truncated = _text_excerpt(str(text).encode(), available)
        pieces.append(excerpt)
        used += len(excerpt.encode()) + 2
        if truncated:
            pieces.append("[Excerpt truncated; consult inputs/target.bin.]")
            used += 64
            omitted += 1

    add("# Mathematical consolidation dossier\n\n"
        "This is a reading aid, not independent verification. All statements below "
        "are supplied worker reports. inputs/target.bin is a bounded preview, NOT "
        "the full proofs. When provided, the separate proof-package index/archive "
        "contains exact source artifacts and declared dependencies; use the supplied "
        "helper to retrieve them. Check its explicit transfer omissions.\n\n"
        "Write the mathematical conclusions and their hypotheses/proofs first. "
        "Do not audit the runner, reconstruct manifests or recheck every source. "
        "Report unresolved or missing evidence explicitly; never certify an LLM report.")
    add("## Task\n" + str(question.get("instructions", "")))
    add("## Original research problem\n" + str(question.get("research_problem", "")))
    add("## Coverage and limits\n" + json.dumps({key: question.get(key) for key in
        ("coverage", "campaign_coverage", "research_problem_truncated")}, ensure_ascii=False))
    rows = question.get("sources", []) if question["role"] == "accumulator" else question.get("accumulator_results", [])
    for row in rows:
        source = row.get("node_digest", row.get("exploration_digest", "unidentified source"))
        add(f"## Source {source}\n{row.get('display_label', row.get('role', ''))}\n"
            f"Reported outcome: {row.get('status', row.get('disposition', 'unknown'))}")
        packet = row.get("packet") or {}
        add("Summary: " + str(packet.get("summary", "No accepted packet supplied; this is a coverage gap.")))
        for claim in packet.get("progress_claims", []):
            add("Claim: " + str(claim.get("statement", "")) + "\nReported basis: " + str(claim.get("basis", "")))
        for blocker in packet.get("blockers", []):
            add("Open issue: " + str(blocker.get("description", "")))
        for artifact in row.get("artifacts", row.get("outputs", [])):
            path = str(artifact.get("path", ""))
            media = str(artifact.get("media_type", ""))
            if path.endswith(".md") or "markdown" in media:
                add(f"### Supplied proof/report {path}\n"
                    f"Digest: {artifact.get('payload_digest', artifact.get('digest', 'not specified'))}; "
                    f"source excerpt truncated: {artifact.get('excerpt_truncated', artifact.get('text_omitted', False))}\n"
                    + str(artifact.get("text") or "Text unavailable; consult the full source inventory."))
        if row.get("artifact_retrieval_incomplete") or row.get("auxiliary_outputs_omitted"):
            add("Coverage warning: source artifact retrieval or transfer was incomplete.")
    pieces.append(f"\nBrief sections omitted/truncated by its display bound: {omitted}. "
                  "Consult the structured input and exact proof-package artifacts; "
                  "neither an omitted excerpt nor a bare digest is an inspected proof.\n")
    result = "\n\n".join(pieces).encode()
    if len(result) > maximum_bytes:
        raise ValueError("consolidation brief exceeds its display bound")
    return result


def _atomic_write(path: Path, payload: bytes) -> None:
    descriptor, name = tempfile.mkstemp(prefix=".deadline-synthesis-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def export_findings(
    output_directory: Path, snapshot: Mapping[str, Any], *,
    accumulator_results: Sequence[Mapping[str, Any]] = (),
    synthesis_result: Mapping[str, Any] | None = None,
    store: Any = None,
) -> dict[str, Any]:
    """Always export readable findings, preserving model output as commentary.

    The JSON contains the entire frozen source inventory; the Markdown is a
    deterministic source-indexed fallback plus any final editorial report.
    No model-produced classification upgrades source evidence to proof status.
    """
    directory = Path(output_directory)
    _validate_snapshot(snapshot)
    directory.mkdir(parents=True, exist_ok=True)
    final = _normal_result(synthesis_result)
    accumulators = [_normal_result(value) for value in accumulator_results]
    final_packet = final.get("packet")
    successful_final = isinstance(final_packet, Mapping) and bool(final_packet.get("summary"))
    for output in final.get("outputs", ()):
        if not isinstance(output, Mapping) or Path(str(output.get("path", ""))).name != "findings.json":
            continue
        try:
            declared = json.loads(output.get("text") or "")
        except (ValueError, TypeError):
            continue
        if isinstance(declared, dict) and declared.get("status") in (
            "draft", "in_progress", "synthesis_in_progress", "accumulation_in_progress"
        ):
            successful_final = False
            final["editorial_incomplete_reason"] = "model_reported_draft"
    findings = {
        "profile": FINDINGS_PROFILE, "authority_effect": "none", "closure_created": False,
        "status": "editorial_report_available" if successful_final else "partial_evidence_inventory",
        "source_snapshot_digest": snapshot["snapshot_digest"],
        "source_exploration_digest": snapshot["source_exploration_digest"],
        "coverage": snapshot["coverage"], "snapshot": dict(snapshot),
        "accumulator_results": accumulators, "synthesis_result": final,
        "mathematical_correctness_certified": False,
    }
    if store is not None:
        from .proof_package import export_package
        findings["proof_package"] = export_package(directory / "proof-package", snapshot, store,
                                                   editorial_results=[*accumulators, final])
    lines = ["# ProofGraph campaign findings", "",
             "This is a research consolidation, not a certificate of mathematical correctness.", "",
             f"Source exploration: `{snapshot['source_exploration_digest']}`",
             f"Evidence snapshot: `{snapshot['snapshot_digest']}`", "",
             "## Coverage", "",
             f"- Nodes: {snapshot['coverage']['total_nodes']}",
             f"- Checked research packets: {snapshot['coverage']['checked_packets']}",
             f"- Unfinished nodes: {snapshot['coverage']['unfinished_nodes']}",
             f"- Accumulator results retained: {len(accumulators)}", "",
             "Packet checks establish schema and provenance, not theorem truth. Auxiliary "
             "artifacts and their claimed verification need their own mathematical review.", ""]
    if "proof_package" in findings:
        coverage = findings["proof_package"]["coverage"]
        lines.extend(["## Portable proof dossier", "",
            "Exact proofs, programs and counterevidence are in [proof-package/](proof-package/README.md). "
            "The manifest records version-exact dependencies, open gaps and disputes.", "",
            f"- Claims with complete **declared** support: {coverage['declared_support_complete']} / {coverage['claims']}.",
            f"- Claims needing reconciliation (including downstream claims): {coverage['needs_reconciliation']}.",
            f"- Missing exact artifacts: {len(coverage['missing_blobs'])}.", "",
            "These are structural evidence checks, not independent mathematical verification. "
            "An editorial report can finish while proof obligations remain open.", ""])
    for key, label in (
        ("snapshot_artifact_excerpts_omitted", "Artifact excerpts omitted from the bounded snapshot"),
        ("snapshot_packet_contents_omitted", "Packet bodies retained by digest but omitted from the bounded snapshot"),
        ("inline_node_inventory_omitted", "Node inventories retained in CAS chunks rather than inline"),
    ):
        if snapshot["coverage"].get(key):
            lines.extend([f"- {label}: {snapshot['coverage'][key]}", ""])
    if final.get("late_source_packets"):
        lines.extend([f"- Late source packets not available to the editorial synthesis: {len(final['late_source_packets'])}.",
                      "  They are retained in findings.json and must be reviewed before relying on the synthesis.", ""])
    if successful_final:
        lines.extend(["## Editorial synthesis", "", str(final_packet["summary"]), ""])
        for output in final.get("outputs", ()):
            if isinstance(output, Mapping) and isinstance(output.get("text"), str):
                media = str(output.get("media_type", ""))
                if "markdown" in media or str(output.get("path", "")).endswith(".md"):
                    lines.extend([output["text"], ""])
    else:
        lines.extend(["## Consolidation status", "",
                      "The editorial synthesis did not finish. The source-indexed findings below "
                      "are retained without pretending that conflicts have been resolved.", ""])
    lines.extend(["## Source-indexed findings", ""])
    for row in snapshot["nodes"]:
        packet = row.get("packet")
        if packet is None:
            if row.get("checked_packet_digest"):
                lines.extend([f"### {row['creation_rank']}: {row['display_label']}", "",
                              f"Packet body omitted from this bounded preview; exact source: `{row['checked_packet_digest']}`.",
                              str(row.get("packet_summary_excerpt", "")), ""])
            continue
        if successful_final:
            lines.extend([f"- {row['creation_rank']}: {row['display_label']} — `{row['node_digest']}` ({row['status']})."])
            continue
        lines.extend([f"### {row['creation_rank']}: {row['display_label']}", "",
                      f"Source node: `{row['node_digest']}`; status: {row['status']}.", "",
                      str(packet["summary"]), ""])
        for claim in packet.get("progress_claims", ()):
            lines.extend([f"- **Reported claim:** {claim['statement']}",
                          f"  Basis reported by the source: {claim['basis']}"])
        if packet.get("progress_claims"):
            lines.append("")
        for blocker in packet.get("blockers", ()):
            lines.append(f"- **Unresolved:** {blocker['description']}")
        if packet.get("blockers"):
            lines.append("")
    _atomic_write(directory / "findings.json", canonical_json_bytes(findings))
    _atomic_write(directory / "report.md", ("\n".join(lines).rstrip() + "\n").encode("utf-8"))
    _atomic_write(directory / "source-snapshot.json", canonical_json_bytes(dict(snapshot)))
    return {"status": findings["status"], "findings_path": str(directory / "findings.json"),
            "report_path": str(directory / "report.md"),
            "snapshot_path": str(directory / "source-snapshot.json"),
            "source_snapshot_digest": snapshot["snapshot_digest"],
            **({"proof_package": findings["proof_package"]} if "proof_package" in findings else {})}
