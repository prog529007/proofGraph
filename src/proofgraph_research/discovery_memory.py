"""Campaign-local mathematical working memory, not a proof authority.

The ledger is derived only from completed, schema-checked packets. A worker
gets an immutable snapshot at activation, plus a bounded archive of exact
outputs. Large/older outputs remain addressable through dependency successors.
No embedding equivalence, cross-campaign lookup, or implicit certification.
"""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
from dataclasses import dataclass
import json

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from .adaptive_packet import AdaptiveResearchPacket
from .proof_package import bundle_records, claim_ledger
from .discovery_plan import proof_plan, plan_task_signals

MEMORY_PROFILE = "proofgraph.discovery-memory/1"
NOTEBOOK_PROFILE = "proofgraph.discovery-notebook/1"
CONVERGENCE_PROFILE = "proofgraph.research.adaptive.scheduling.convergence/1"
MAX_MEMORY_NODES = 1024
MAX_INDEX_BYTES = 4 * 1024**2
MAX_ARCHIVE_BYTES = 24 * 1024**2
INTERNAL_MEDIA = ("adaptive-research-packet", "workspace-checkpoint", "adaptive-workspace-blob", "codex-run-observation")


def _strings(value, *, limit=64):
    if type(value) is not list or len(value) > limit or any(
        type(item) is not str or not item.strip() or len(item.encode()) > 8192 for item in value
    ):
        raise ValueError("notebook requires bounded nonempty strings")
    return value


def validate_notebook(value, packet, output_digests, known_versions=frozenset(), known_obligations=frozenset()):
    """Validate optional research annotations; malformed metadata is not fatal.

    The packet itself remains the source of claims/tasks. Evidence references
    must be actual submitted artifacts; annotations cannot invent tasks or
    turn an LLM review into machine verification.
    """
    fields = {"profile", "claims", "tasks", "reviews"}
    if (type(value) is not dict or not fields <= value.keys() or set(value) - fields - {"focus_claims"}
            or value["profile"] != NOTEBOOK_PROFILE):
        raise ValueError("invalid discovery notebook")
    claims = {item.claim_id for item in packet.progress_claims}
    tasks = {item.local_id for item in packet.successor_intents}
    result = deepcopy(value)
    if "focus_claims" in result:
        _strings(result["focus_claims"], limit=2)
        if not set(result["focus_claims"]) <= claims | set(known_versions):
            raise ValueError("proof focus must name a local claim or exact known version")
    for name in ("claims", "tasks", "reviews"):
        if type(result[name]) is not list or len(result[name]) > 64:
            raise ValueError("too many notebook entries")
    seen = set()
    for row in result["claims"]:
        required = {
            "claim_id", "assumptions", "evidence_digests", "importance", "status", "open_gaps", "supersedes"
        }
        if (type(row) is not dict or not required <= row.keys()
                or set(row) - required - {"depends_on", "reproduction"}
                or row["claim_id"] not in claims or row["claim_id"] in seen):
            raise ValueError("notebook claim must name a unique packet claim")
        seen.add(row["claim_id"])
        if row["importance"] not in ("root", "supporting", "exploratory") or row["status"] not in (
            "conjecture", "written-proof", "finite-check", "formal-proof", "refuted"
        ):
            raise ValueError("unknown reported claim status or importance")
        for field in ("assumptions", "evidence_digests", "open_gaps", "supersedes"):
            _strings(row[field])
        for digest in row["evidence_digests"]:
            validate_digest(digest)
            if digest not in output_digests:
                raise ValueError("claim evidence was not submitted")
        for digest in row["supersedes"]:
            validate_digest(digest)
            if digest not in known_versions:
                raise ValueError("superseded version is outside the activation snapshot")
        if "depends_on" in row:
            _strings(row["depends_on"])
            for digest in row["depends_on"]:
                validate_digest(digest)
                if digest not in known_versions:
                    raise ValueError("proof dependency is outside the activation snapshot")
        if "reproduction" in row:
            _strings(row["reproduction"])
    seen = set()
    for row in result["tasks"]:
        fields = {"local_id", "role", "importance", "targets", "closes_gaps", "review_method"}
        if (type(row) is not dict or not fields <= row.keys() or set(row) - fields - {"addresses"}
                or row["local_id"] not in tasks or row["local_id"] in seen):
            raise ValueError("notebook task must name a unique successor intent")
        seen.add(row["local_id"])
        if row["role"] not in ("research", "validation", "integration", "alternative") or row["importance"] not in ("root", "supporting", "exploratory"):
            raise ValueError("invalid task role or importance")
        for field in ("targets", "closes_gaps"):
            _strings(row[field])
        for digest in row["targets"]:
            if digest.startswith("local:") and digest[6:] in claims:
                continue
            validate_digest(digest)
            if digest not in known_versions:
                raise ValueError("task target is outside the activation snapshot")
        if "addresses" in row:
            _strings(row["addresses"])
            if not set(row["addresses"]) <= set(known_obligations):
                raise ValueError("task addresses an unknown proof obligation")
        if row["review_method"] not in ("none", "mathematical", "formal", "computational"):
            raise ValueError("invalid review method")
    for row in result["reviews"]:
        if type(row) is not dict or set(row) != {"target", "method", "verdict", "evidence_digests"}:
            raise ValueError("invalid review record")
        validate_digest(row["target"])
        if row["target"] not in known_versions:
            raise ValueError("review target is outside the activation snapshot")
        if row["method"] not in ("mathematical", "formal", "computational") or row["verdict"] not in ("supported", "refuted", "inconclusive"):
            raise ValueError("invalid reported review verdict")
        _strings(row["evidence_digests"])
        if not row["evidence_digests"] or not set(row["evidence_digests"]) <= output_digests:
            raise ValueError("review must retain its actual evidence")
    return result


def packet_record(node, terminal, journal):
    """Recover one immutable source. Cache only by terminal identity on journal."""
    cache = getattr(journal, "_discovery_record_cache", None)
    if cache is None:
        cache = journal._discovery_record_cache = {}
    if terminal.terminal_digest in cache:
        return deepcopy(cache[terminal.terminal_digest])
    payload = journal.store.get(terminal.checked_packet_digest)
    if sha256_digest(payload) != terminal.checked_packet_digest:
        raise ValueError("memory packet identity changed")
    packet = AdaptiveResearchPacket.from_bytes(payload)
    if packet.node_digest != node.node_digest or packet.exploration_digest != node.exploration_digest:
        raise ValueError("memory packet belongs to another campaign/node")
    child = journal.resume(terminal.campaign_digest)
    if child.campaign_terminal is None or child.campaign_terminal.campaign_terminal_digest != terminal.campaign_terminal_digest:
        raise ValueError("memory source terminal changed")
    outputs = {}
    update_indexes = []
    names = {}
    for step in child.step_terminals:
        attempt = journal.load_checked_attempt(action_digest=step.action_digest, submission_digest=step.submission_digest,
            telemetry_digest=step.telemetry_digest, check_result_digest=step.check_result_digest)
        if attempt.submission is not None:
            for output in attempt.submission.outputs:
                if "codex-run-observation" in output.media_type:
                    observation = json.loads(output.payload)
                    for item in observation.get("retained_artifacts", []):
                        if item.get("path", "").startswith("outputs/"):
                            names[item["payload_digest"]] = item["path"]
                        if item.get("role") == "discovery_update_index":
                            from .discovery_updates import delivered_index
                            try:
                                update_indexes.append(delivered_index(journal.store, item["payload_digest"],
                                    packet.exploration_digest, packet.node_digest))
                            except (OSError, LookupError, ValueError, TypeError):
                                # Optional update references cannot invalidate a
                                # checked packet. Unseen annotations stay unknown.
                                pass
                if not any(token in output.media_type for token in INTERNAL_MEDIA):
                    outputs[output.payload_digest] = output
    row = {"node_digest": node.node_digest, "kind": node.kind.value, "objective": node.objective,
        "terminal_digest": terminal.terminal_digest, "packet_digest": terminal.checked_packet_digest,
        "status": terminal.disposition.value,
        **packet_annotations(packet, outputs, names, journal.store, update_indexes=update_indexes)}
    cache[terminal.terminal_digest] = row
    return deepcopy(row)


def packet_annotations(packet, outputs, names, store, *, update_indexes=()):
    """Shared extraction for research memory and the deadline's frozen dossier."""
    notebook = {"claims": [], "tasks": [], "reviews": []}
    annotation_errors = []
    annotations = []
    for output in outputs.values():
        try:
            value = json.loads(output.payload)
        except (ValueError, UnicodeError):
            continue
        if type(value) is dict and value.get("profile") == NOTEBOOK_PROFILE:
            annotations.append(value)
    if len(annotations) > 1:
        annotation_errors.append("multiple notebooks; all annotations ignored")
    elif annotations:
        try:
            versions, obligations = set(), set()
            indexes = list(update_indexes)
            for digest in packet.context_input_digests:
                payload = store.get(digest)
                if not payload.startswith(b'{') or len(payload) > MAX_INDEX_BYTES:
                    continue
                try:
                    value = json.loads(payload)
                except (ValueError, UnicodeError):
                    continue
                if type(value) is dict and value.get("profile") == MEMORY_PROFILE:
                    indexes.append(value)
            for value in indexes:
                versions.update(claim["version"] for row in value["nodes"] for claim in row["claims"])
                versions.update(value.get("claim_states", {}))
                obligations.update(g["id"] for g in value.get("proof_plan", {}).get("obligations", ()))
            notebook = validate_notebook(annotations[0], packet, set(outputs), versions, obligations)
        except (ValueError, TypeError, KeyError) as exc:
            annotation_errors.append(str(exc))
    annotated = {item["claim_id"]: item for item in notebook["claims"]}
    claims = []
    for claim in packet.progress_claims:
        metadata = annotated.get(claim.claim_id, {})
        # No annotations means hypotheses are not separately specified, not empty.
        assumptions = metadata.get("assumptions")
        claim_key = sha256_digest(canonical_json_bytes({"statement": claim.statement, "assumptions": assumptions}))
        evidence = sorted(metadata.get("evidence_digests", outputs.keys()))
        version_material = {"claim_key": claim_key, "basis": claim.basis, "evidence_digests": evidence}
        # Preserve legacy identities, but a changed dependency contract is a new
        # proof version: old reviews cannot silently endorse a new derivation.
        if "depends_on" in metadata:
            version_material["dependency_contract"] = {key: metadata.get(key, []) for key in
                ("depends_on", "open_gaps", "status", "reproduction")}
            version_material["dependency_contract"]["depends_on"] = sorted(set(metadata["depends_on"]))
        version = sha256_digest(canonical_json_bytes(version_material))
        claims.append({**claim.to_dict(), **metadata, "claim_key": claim_key, "version": version,
            "evidence_digests": evidence, "evidence_status": "worker_reported_not_certified", "assumptions": assumptions})
    local_versions = {c["claim_id"]: c["version"] for c in claims}
    for task in notebook["tasks"]:
        task["targets"] = [local_versions[v[6:]] if v.startswith("local:") else v for v in task["targets"]]
    return {"summary": packet.summary,
        "focus_claims": [local_versions.get(v, v) for v in notebook.get("focus_claims", ())],
        "claims": claims, "blockers": [item.to_dict() for item in packet.blockers],
        "citations": [item.to_dict() for item in packet.citations], "tasks": notebook["tasks"], "reviews": notebook["reviews"],
        "intents": [{"local_id": item.local_id, "objective": item.objective, "expected_output": item.expected_output}
                    for item in packet.successor_intents],
        "artifacts": [{"digest": key, "size_bytes": output.size_bytes, "media_type": output.media_type,
                       "path": names.get(key), "evidence_status": "unverified_auxiliary_artifact"}
                      for key, output in sorted(outputs.items())], "annotation_errors": annotation_errors}


def campaign_records(state, journal):
    nodes = {item.node_digest: item for item in state.materialized_nodes}
    return [packet_record(nodes[item.node_digest], item, journal) for item in state.node_terminals
            if item.checked_packet_digest is not None]


@dataclass(frozen=True)
class MemoryBundle:
    index: bytes
    archive: bytes
    helper: bytes

    @property
    def nodes(self):
        value = json.loads(self.index)
        return tuple(sorted({row["node_digest"] for key in ("nodes", "source_catalog")
                             for row in value.get(key, ())}))


def source_catalog(records, *, max_nodes=MAX_MEMORY_NODES, focus_nodes=()):
    """Keep source identities addressable even when full proof records are cut.

    The compact rows advertise only already completed campaign sources. They
    carry no theorem verdict and no substitute for omitted artifact bytes.
    """
    focus = set(focus_nodes)
    selected = sorted(records, key=lambda row: row["node_digest"] in focus)[-max_nodes:]
    return [{"node_digest": row["node_digest"], "kind": row["kind"],
             "objective": row["objective"][:256], "summary": row["summary"][:320],
             "evidence_access": "request_exact_dependency_if_not_bundled"}
            for row in selected]


def coordination_overview(state, records):
    """Small campaign-wide context for research and integration decisions."""
    nodes = {node.node_digest: node for node in state.materialized_nodes}
    active = [nodes[key] for key in state.active_node_digests if key in nodes]
    recent_blockers = [{"source_node": row["node_digest"],
                        "blockers": [{"code": b["code"], "description": b["description"][:512]}
                                     for b in row.get("blockers", ())[:3]]}
                       for row in records[-16:] if row.get("blockers")]
    return {"profile": "proofgraph.discovery-coordination-overview/1", "authority_effect": "none",
            "materialized_nodes": len(nodes), "completed_sources": len(records),
            "terminal_nodes": len(state.node_terminals), "active_nodes": len(active),
            "pending_proposals": len(state.pending_proposals),
            "active_by_kind": dict(Counter(node.kind.value for node in active)),
            "active_work": [{"node_digest": node.node_digest, "kind": node.kind.value,
                             "objective": node.objective[:512]} for node in active[:16]],
            "recent_blockers": recent_blockers[-8:],
            "note": "Operational and worker-reported context; counts and support labels do not certify mathematics."}


def memory_bundle(state, node, journal, *, max_archive_bytes=MAX_ARCHIVE_BYTES):
    """Pin on activation; reconstruction must never incorporate later results."""
    if type(max_archive_bytes) is not int or not 32 <= max_archive_bytes <= MAX_ARCHIVE_BYTES:
        raise ValueError("memory archive transfer bound is invalid")
    store = journal.store
    activation = next((a for a in state.activations if a.node_digest == node.node_digest), None)
    if activation is not None:
        initial = journal.resume(activation.node_campaign_digest).initial_graph
        for digest in initial.opaque_observation_digests:
            payload = store.get(digest)
            try:
                value = json.loads(payload)
            except (ValueError, UnicodeError):
                continue
            if type(value) is dict and value.get("profile") == MEMORY_PROFILE:
                if value["exploration_digest"] != node.exploration_digest or value["node_digest"] != node.node_digest:
                    raise ValueError("memory snapshot crossed its campaign/node boundary")
                archive, helper = (store.get(value[key]) for key in ("archive_digest", "helper_digest"))
                if (sha256_digest(payload) != digest or sha256_digest(archive) != value["archive_digest"]
                        or sha256_digest(helper) != value["helper_digest"]):
                    raise ValueError("memory snapshot bytes changed")
                return MemoryBundle(payload, archive, helper)
        raise ValueError("activated discovery node lost its pinned memory snapshot")
    records = campaign_records(state, journal)
    total = len(records)
    catalog = source_catalog(records, focus_nodes=(*node.parent_node_digests, *node.dependency_node_digests))
    bundle = bundle_records(records, store, metadata={"profile": MEMORY_PROFILE,
        "node_digest": node.node_digest, "exploration_digest": state.spec.exploration_digest,
        "proof_plan": proof_plan(records), "source_catalog": catalog,
        "coordination_overview": coordination_overview(state, records)},
        max_archive_bytes=max_archive_bytes, max_index_bytes=MAX_INDEX_BYTES, max_nodes=MAX_MEMORY_NODES,
        selected_nodes={row["node_digest"] for row in catalog},
        focus_nodes=(*node.parent_node_digests, *node.dependency_node_digests))
    value = json.loads(bundle.index)
    value["coverage"].update(checked_sources=total, omitted_sources=total - len(value["nodes"]),
                             catalog_sources=len(catalog), omitted_catalog_sources=total - len(catalog))
    return MemoryBundle(canonical_json_bytes(value), bundle.archive, bundle.helper)


def task_signals(state, journal):
    """Version-exact review reuse and reported gap leverage, never truth labels."""
    records = campaign_records(state, journal)
    by_node = {row["node_digest"]: row for row in records}
    ledger = claim_ledger(records)["claims"]
    versions = set(ledger)
    signals = {}
    nodes = {node.node_digest: node for node in state.all_nodes}
    for proposal in state.proposals:
        source = by_node.get(proposal.proposer_node_digest)
        node = nodes.get(proposal.proposed_node_digest)
        if source is None or node is None:
            continue
        matches = [item for item in source["intents"] if item["objective"] == node.objective
                   and item["expected_output"] == node.expected_output]
        if len(matches) != 1:
            continue
        local_id = matches[0]["local_id"]
        task = next((item for item in source["tasks"] if item["local_id"] == local_id), None)
        if task is None:
            continue
        targets = task["targets"]
        # Unknown references cannot earn review reuse or leverage bonuses.
        known = bool(targets) and set(targets) <= versions
        signals[proposal.proposed_node_digest] = {**task, "known_targets": known,
            "needs_reconciliation": known and any(ledger[t]["needs_reconciliation"] for t in targets),
            "dependent_claims": len({v for t in targets if t in ledger for v in ledger[t]["direct_dependents"]}),
            "already_reviewed": known and all(task["review_method"] in ledger[t]["reusable_review_methods"] for t in targets)}
    for node, signal in plan_task_signals(proof_plan(records), signals).items():
        signals[node].update(signal)
    return signals
