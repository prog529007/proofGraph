"""Version-exact proof dossiers and portable evidence, not a theorem checker.

Declared dependency closure and transported bytes are mechanically inspectable;
the truth, adequacy, and novelty of the mathematics are not inferred from them.
All inputs come from a pinned source snapshot, never a mutable 'latest' claim.
"""
from __future__ import annotations

from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from io import BytesIO
import json
import hashlib
import os
from pathlib import Path
import tempfile
import zipfile

from proofgraph.canonical import canonical_json_bytes, sha256_digest

PACKAGE_PROFILE = "proofgraph.proof-package/1"
RECORDS_PROFILE = "proofgraph.proof-records/1"
MAX_INDEX_BYTES = 4 * 1024**2


def checked_bytes(store, digest):
    payload = store.get(digest)
    if sha256_digest(payload) != digest:
        raise ValueError("proof package source identity changed")
    return payload


def claim_ledger(records):
    """Derive reported conflicts and propagate incomplete support through a DAG.

    No review wins by recency or majority. Superseding a proof does not repair
    clients of its OLD version. Unknown contracts remain unknown, not vacuously
    complete. Iterative propagation also handles long chains and malformed cycles.
    """
    claims, sources = {}, defaultdict(set)
    reviews, superseded = defaultdict(list), defaultdict(set)
    declaration_conflicts, declared_refutations = defaultdict(set), set()
    for row in records:
        for claim in row.get("claims", ()):
            version = claim["version"]
            if version in claims:
                for field in ("status", "depends_on", "open_gaps", "reproduction"):
                    if claims[version].get(field) != claim.get(field):
                        declaration_conflicts[version].add(field)
            claims.setdefault(version, claim)
            if claim.get("status") == "refuted":
                declared_refutations.add(version)
            sources[version].add(row["node_digest"])
            for old in claim.get("supersedes", ()):
                superseded[old].add(version)
        for review in row.get("reviews", ()):
            reviews[review["target"]].append({**review, "node_digest": row["node_digest"]})
    states, reverse = {}, defaultdict(set)
    for version, claim in claims.items():
        evidence = list(claim.get("evidence_digests", ()))
        verdicts = {r["verdict"] for r in reviews[version]}
        if version in declared_refutations:
            verdicts.add("refuted")
        issues = []
        if declaration_conflicts[version]:
            issues.append("conflicting_declarations")
        if "refuted" in verdicts:
            issues.append("disputed" if "supported" in verdicts else "reported_refuted")
        if superseded[version]:
            issues.append("superseded")
        if "depends_on" not in claim or claim.get("assumptions") is None:
            issues.append("unspecified_contract")
        if claim.get("status") not in ("written-proof", "finite-check", "formal-proof"):
            issues.append("no_reported_proof")
        if not evidence:
            issues.append("no_declared_evidence")
        if claim.get("open_gaps"):
            issues.append("open_gaps")
        if claim.get("status") in ("finite-check", "formal-proof") and not claim.get("reproduction"):
            issues.append("missing_reproduction")
        dependencies = sorted(set(claim.get("depends_on", ())))
        missing = [v for v in dependencies if v not in claims]
        if missing:
            issues.append("missing_dependency")
        for dependency in dependencies:
            reverse[dependency].add(version)
        states[version] = {
            "version": version, "claim_id": claim["claim_id"], "statement": claim["statement"],
            "source_nodes": sorted(sources[version]), "assumptions": claim.get("assumptions"),
            "reported_status": claim.get("status", "unspecified"),
            "importance": claim.get("importance", "unspecified"),
            "evidence_digests": evidence, "depends_on": dependencies,
            "evidence_explicitly_declared": claim.get("assumptions") is not None,
            "reproduction": claim.get("reproduction", []), "open_gaps": claim.get("open_gaps", []),
            "reviews": reviews[version], "superseded_by": sorted(superseded[version]),
            "conflicting_declaration_fields": sorted(declaration_conflicts[version]),
            "issues": issues, "missing_dependencies": missing,
        }
    # Kahn order: leftovers are cycles OR dependents of a cycle, not all cycles.
    remaining = {v: sum(d in states for d in s["depends_on"]) for v, s in states.items()}
    ready = deque(v for v in states if not remaining[v])
    order = []
    while ready:
        version = ready.popleft()
        order.append(version)
        for child in sorted(reverse[version]):
            remaining[child] -= 1
            if remaining[child] == 0:
                ready.append(child)
    cyclic_or_blocked = states.keys() - set(order)
    for version in cyclic_or_blocked:
        states[version]["issues"].append("cyclic_support_or_dependent")
    for version in order + sorted(cyclic_or_blocked):
        state = states[version]
        state["incomplete_dependencies"] = [d for d in state["depends_on"]
            if d not in states or states[d].get("closure_status") != "declared_support_complete"]
        if state["incomplete_dependencies"]:
            state["issues"].append("incomplete_dependency")
        state["closure_status"] = "declared_support_complete" if not state["issues"] else "incomplete"
        state["direct_dependents"] = sorted(reverse[version])
    # Review reuse is distinct from support completeness. A previously reviewed
    # legacy claim can be reused, but no known counterevidence anywhere upstream
    # may be suppressed as a redundant review.
    unsafe = {v for v, s in states.items() if set(s["issues"]) & {
        "disputed", "reported_refuted", "superseded", "missing_dependency", "cyclic_support_or_dependent", "conflicting_declarations"}}
    pending = deque(unsafe)
    while pending:
        for child in reverse[pending.popleft()]:
            if child not in unsafe:
                unsafe.add(child)
                pending.append(child)
    for version, state in states.items():
        state["needs_reconciliation"] = version in unsafe
        state["reusable_review_methods"] = [] if version in unsafe else sorted({
            r["method"] for r in state["reviews"] if r["verdict"] == "supported"})
    return {"authority_effect": "none", "mathematical_correctness_certified": False,
            "claims": states, "counts": dict(Counter(s["closure_status"] for s in states.values()))}


def dependency_closure(ledger, versions):
    found = set()
    pending = list(versions)
    while pending:
        version = pending.pop()
        if version in found:
            continue
        found.add(version)
        pending.extend(ledger["claims"].get(version, {}).get("depends_on", ()))
    return found


def persist_records(records, store, *, chunk_bytes=MAX_INDEX_BYTES):
    """Retain full annotations separately from the bounded prompt preview."""
    if type(chunk_bytes) is not int or chunk_bytes < 1:
        raise ValueError("invalid proof record chunk bound")
    payload = canonical_json_bytes({"profile": RECORDS_PROFILE, "nodes": records})
    digest = sha256_digest(payload)
    chunks = []
    for offset in range(0, len(payload), chunk_bytes):
        chunk = payload[offset:offset + chunk_bytes]
        chunks.append({
            "digest": store.put(chunk),
            "offset": offset,
            "size_bytes": len(chunk),
            "records_digest": digest,
        })
    return chunks


def load_records(snapshot, store):
    payloads, offset, expected = [], 0, None
    for chunk in snapshot.get("proof_record_chunks", ()):
        payload = checked_bytes(store, chunk["digest"])
        expected = chunk["records_digest"] if expected is None else expected
        if chunk["offset"] != offset or len(payload) != chunk["size_bytes"] or expected != chunk["records_digest"]:
            raise ValueError("invalid proof record chunk")
        payloads.append(payload)
        offset += len(payload)
    if not payloads:
        return []
    payload = b"".join(payloads)
    if sha256_digest(payload) != expected:
        raise ValueError("proof record inventory is incomplete")
    value = json.loads(payload)
    if value.get("profile") != RECORDS_PROFILE:
        raise ValueError("invalid proof record inventory")
    return value["nodes"]


def editorial_records(results, store):
    """Include exact accumulator deliverables, even when their preview was cut."""
    records = []
    for result in results:
        digest = result.get("checked_packet_digest")
        if not digest:
            continue
        packet = json.loads(checked_bytes(store, digest))
        records.append({"node_digest": packet["node_digest"], "kind": result.get("role", "synthesis"),
            "objective": "Consolidate source mathematics", "status": result.get("disposition", "unknown"),
            "terminal_digest": result.get("terminal_digest"), "packet_digest": digest,
            "summary": packet["summary"], "claims": [], "reviews": [], "tasks": [], "intents": [],
            "blockers": packet["blockers"], "citations": packet["citations"],
            "artifacts": [{"digest": a["payload_digest"], "size_bytes": a["size_bytes"],
                           "media_type": a["media_type"], "path": a.get("path")}
                          for a in result.get("outputs", ())], "annotation_errors": []})
    return records


def evidence_order(records, ledger, focus_nodes=()):
    """Prefer proof closure and counterevidence to large logs, not recent blobs.

    File kinds are a transfer heuristic only. Every omitted byte is accounted for.
    """
    focus = set(focus_nodes)
    seeds = {v for v, s in ledger["claims"].items() if s["importance"] == "root"
             or focus.intersection(s["source_nodes"])}
    closure = dependency_closure(ledger, seeds)
    relevant = {n for v in closure for n in ledger["claims"].get(v, {}).get("source_nodes", ())} | focus
    explicit, counterevidence = set(), set()
    for state in ledger["claims"].values():
        if state["evidence_explicitly_declared"]:
            explicit.update(state["evidence_digests"])
        for review in state["reviews"]:
            if review["verdict"] == "refuted":
                counterevidence.update(review["evidence_digests"])
    candidates = {}
    for rank, row in enumerate(records):
        for artifact in [{"digest": row["packet_digest"], "media_type": "packet", "size_bytes": 0}, *row["artifacts"]]:
            digest = artifact["digest"]
            suffix = Path(artifact.get("path") or "").suffix.lower()
            media = artifact.get("media_type", "")
            prose = suffix in (".md", ".tex", ".lean") or "markdown" in media
            code = suffix in (".py", ".sage", ".sh", ".cpp", ".c", ".jl")
            # Bounded proof text is normally far more useful than a megabyte log.
            tier = (0 if prose and digest in counterevidence else 1 if prose else
                    2 if digest in counterevidence or digest in explicit else
                    3 if code or media == "packet" else 4)
            key = (tier, row["node_digest"] not in relevant, artifact.get("size_bytes", 0), -rank, digest)
            if digest not in candidates or key < candidates[digest]:
                candidates[digest] = key
    return sorted(candidates, key=candidates.get)


@dataclass(frozen=True)
class EvidenceBundle:
    index: bytes
    archive: bytes
    helper: bytes


def bundle_records(records, store, *, metadata, max_archive_bytes, max_index_bytes=MAX_INDEX_BYTES,
                   focus_nodes=(), max_nodes=None, selected_nodes=None):
    """Separate exact artifact transport from bounded, possibly lossy previews."""
    if max_archive_bytes < 32 or max_index_bytes < 4096:
        raise ValueError("invalid proof evidence transfer bounds")
    records = list(records)
    ledger = claim_ledger(records)
    total = len(records)
    focus = set(focus_nodes)
    seeds = {v for v, s in ledger["claims"].items() if s["importance"] == "root"
             or focus.intersection(s["source_nodes"])}
    focus.update(n for v in dependency_closure(ledger, seeds)
                 for n in ledger["claims"].get(v, {}).get("source_nodes", ()))
    # Size the final flags before selecting records (not after packing the index).
    blob_count = sum(len(r["artifacts"]) + 1 for r in records)
    for state in ledger["claims"].values():
        state.update(unbundled_support_count=blob_count,
                     unindexed_dependency_count=len(ledger["claims"]), support_transport_complete=False)
    if selected_nodes is not None:
        records = [row for row in records if row["node_digest"] in selected_nodes]
    # Keep complete source records. Global reconciliation state is derived BEFORE
    # trimming so dropping a critic's node cannot conceal its refutation.
    records.sort(key=lambda r: (r["node_digest"] in focus,
                               any(c.get("importance") == "root" for c in r["claims"])))
    if max_nodes is not None:
        records = records[-max_nodes:] if max_nodes else []
    def index_for(selected):
        versions = {c["version"] for r in selected for c in r["claims"]}
        return {**metadata, "authority_effect": "none", "nodes": selected,
                "claim_states": {v: ledger["claims"][v] for v in sorted(versions)},
                "coverage": {"checked_sources": total, "indexed_sources": len(selected),
                             "omitted_sources": total - len(selected)},
                "mathematical_correctness_certified": False}
    records = [
        {**row, "packet_bundled": False,
         "artifacts": [{**artifact, "bundled": False} for artifact in row["artifacts"]]}
        for row in records
    ]
    # Each added row increases the index size. Find the largest suffix that
    # leaves room for the transfer manifest and closure annotations.
    index_limit = max_index_bytes - 2048
    index = index_for(records)
    if records and len(canonical_json_bytes(index)) > index_limit:
        low, high = 1, len(records)
        while low < high:
            middle = (low + high) // 2
            candidate = index_for(records[middle:])
            if len(canonical_json_bytes(candidate)) <= index_limit:
                high = middle
            else:
                low = middle + 1
        records = records[low:]
        index = index_for(records)
    archive, present, used = BytesIO(), set(), 22
    sizes = {a["digest"]: a["size_bytes"] for row in records for a in row["artifacts"]}
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_STORED) as output:
        for digest in evidence_order(records, ledger, focus_nodes):
            overhead = 76 + 2 * len(digest[7:])
            if used + sizes.get(digest, 0) + overhead > max_archive_bytes:
                continue
            payload = checked_bytes(store, digest)
            # Exact ZIP_STORED overhead: local header + central directory + names.
            cost = len(payload) + 76 + 2 * len(digest[7:])
            if used + cost > max_archive_bytes:
                continue
            output.writestr(zipfile.ZipInfo(digest[7:]), payload)
            used += cost
            present.add(digest)
    for row in records:
        row["packet_bundled"] = row["packet_digest"] in present
        for artifact in row["artifacts"]:
            artifact["bundled"] = artifact["digest"] in present
    indexed_versions = index["claim_states"].keys()
    for state in index["claim_states"].values():
        closure = dependency_closure(ledger, [state["version"]])
        required = {d for v in closure for d in ledger["claims"].get(v, {}).get("evidence_digests", ())}
        # Counters must travel with supporting proofs, even if the editor disagrees.
        required.update(d for v in closure for r in ledger["claims"].get(v, {}).get("reviews", ())
                        for d in r["evidence_digests"])
        missing_blobs = required - present
        missing_versions = closure - indexed_versions
        state["unbundled_support_count"] = len(missing_blobs)
        state["unindexed_dependency_count"] = len(missing_versions)
        state["support_transport_complete"] = bool(required) and not missing_blobs and not missing_versions
    payload = archive.getvalue()
    helper = Path(__file__).with_name("discovery_memory_tool.py").read_bytes()
    index.update(archive_digest=store.put(payload), helper_digest=store.put(helper))
    expected = {r["packet_digest"] for r in records} | {a["digest"] for r in records for a in r["artifacts"]}
    index["coverage"].update(bundled_blobs=len(present), omitted_blobs=len(expected - present), archive_bytes=len(payload))
    encoded = canonical_json_bytes(index)
    if len(encoded) > max_index_bytes or len(payload) > max_archive_bytes:
        raise ValueError("proof evidence bundle exceeds its transfer bound")
    return EvidenceBundle(encoded, payload, helper)


def reporting_bundle(snapshot, store, *, focus_nodes=(), max_archive_bytes=8 * 1024**2, extra_records=()):
    records = [*load_records(snapshot, store), *extra_records]
    bundle = bundle_records(records, store, metadata={"profile": PACKAGE_PROFILE,
        "source_snapshot_digest": snapshot["snapshot_digest"],
        "source_exploration_digest": snapshot["source_exploration_digest"], "purpose": "deadline-consolidation"},
        focus_nodes=focus_nodes, max_archive_bytes=max_archive_bytes)
    index = json.loads(bundle.index)
    return {"profile": PACKAGE_PROFILE, "index_digest": store.put(bundle.index),
            "archive_digest": index["archive_digest"], "helper_digest": index["helper_digest"],
            "source_snapshot_digest": snapshot["snapshot_digest"], "coverage": index["coverage"]}


def reporting_inputs(question, store):
    descriptor = question.get("proof_package")
    if descriptor is None:
        return ()
    if descriptor.get("profile") != PACKAGE_PROFILE or descriptor.get("source_snapshot_digest") != question.get("source_snapshot_digest"):
        raise ValueError("proof package crossed its source snapshot")
    index = checked_bytes(store, descriptor["index_digest"])
    value = json.loads(index)
    if (value.get("profile") != PACKAGE_PROFILE or value.get("source_snapshot_digest") != question["source_snapshot_digest"]
            or value.get("source_exploration_digest") != question.get("source_exploration_digest")):
        raise ValueError("proof package index crossed its source snapshot")
    if any(value[key] != descriptor[key] for key in ("archive_digest", "helper_digest")):
        raise ValueError("proof package descriptor changed")
    return (("proof_package_index", "application/json", index),
            ("proof_package_archive", "application/zip", checked_bytes(store, value["archive_digest"])),
            ("proof_package_tool", "text/x-python", checked_bytes(store, value["helper_digest"])))


def export_package(directory, snapshot, store, *, editorial_results=()):
    """Export a portable, exact dossier even if the model editor never finishes.

    This is an evidence package, not an assertion that all recorded claims form
    one consistent theorem. Commands are recorded, never automatically executed.
    Worker-controlled filenames are metadata only; ZIP members are digest names.
    """
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    records = [*load_records(snapshot, store), *editorial_records(editorial_results, store)]
    ledger = claim_ledger(records)
    expected = {r["packet_digest"] for r in records} | {a["digest"] for r in records for a in r["artifacts"]}
    if snapshot.get("root_question_digest"):
        expected.add(snapshot["root_question_digest"])
    editorial_outputs = [dict(a) for result in editorial_results for a in result.get("outputs", ())
                         if a.get("payload_digest")]
    expected.update(a["payload_digest"] for a in editorial_outputs)
    present, missing = set(), []
    descriptor, temporary = tempfile.mkstemp(prefix=".evidence-", dir=directory)
    os.close(descriptor)
    try:
        with zipfile.ZipFile(temporary, "w", compression=zipfile.ZIP_STORED) as archive:
            for digest in sorted(expected):
                try:
                    payload = checked_bytes(store, digest)
                except (FileNotFoundError, KeyError):
                    missing.append(digest)
                    continue
                archive.writestr(zipfile.ZipInfo(digest[7:]), payload)
                present.add(digest)
        with open(temporary, "rb") as stream:
            archive_digest = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
        os.replace(temporary, directory / "evidence.zip")
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    for row in records:
        row["packet_bundled"] = row["packet_digest"] in present
        for artifact in row["artifacts"]:
            artifact["bundled"] = artifact["digest"] in present
    for state in ledger["claims"].values():
        closure = dependency_closure(ledger, [state["version"]])
        required = {d for v in closure for d in ledger["claims"].get(v, {}).get("evidence_digests", ())}
        required.update(d for v in closure for r in ledger["claims"].get(v, {}).get("reviews", ()) for d in r["evidence_digests"])
        state["unbundled_support_count"] = len(required - present)
        state["support_transport_complete"] = bool(required) and not required - present and not closure - ledger["claims"].keys()
    helper = Path(__file__).with_name("discovery_memory_tool.py").read_bytes()
    coverage = {"source_nodes": len(records), "claims": len(ledger["claims"]),
        "bundled_blobs": len(present), "missing_blobs": missing,
        "declared_support_complete": sum(s["closure_status"] == "declared_support_complete" for s in ledger["claims"].values()),
        "root_relevant_declared_support_complete": sum(s["importance"] == "root" and s["closure_status"] == "declared_support_complete"
                                                       for s in ledger["claims"].values()),
        "needs_reconciliation": sum(s["needs_reconciliation"] for s in ledger["claims"].values()),
        "mathematical_correctness_certified": False}
    manifest = {"profile": PACKAGE_PROFILE, "authority_effect": "none", "purpose": "portable-final-dossier",
        "source_snapshot_digest": snapshot["snapshot_digest"], "source_exploration_digest": snapshot["source_exploration_digest"],
        "nodes": records, "claim_states": ledger["claims"], "coverage": coverage,
        "root_question_digest": snapshot.get("root_question_digest"),
        "research_problem": snapshot.get("research_problem"),
        "research_problem_truncated": snapshot.get("research_problem_truncated", False),
        "editorial_outputs": editorial_outputs, "archive_digest": archive_digest,
        "helper_digest": sha256_digest(helper), "mathematical_correctness_certified": False}
    readme = (
        "# Campaign proof dossier\n\n"
        "This package preserves exact source proofs, programs, packets, and counterevidence. "
        "It does not certify correctness, novelty, or that the root problem was solved. "
        "`declared_support_complete` means explicit dependencies and evidence were supplied "
        "with no recorded gap/conflict; it is NOT a proof-checker verdict. "
        "Unannotated legacy results have an unspecified contract, not an inferred proof.\n\n"
        "From this directory (Python standard library only):\n\n"
        "```sh\npython3 inspect_evidence.py manifest.json evidence.zip search <keywords>\n"
        "python3 inspect_evidence.py manifest.json evidence.zip claims\n"
        "python3 inspect_evidence.py manifest.json evidence.zip claim sha256:<claim-version>\n"
        "python3 inspect_evidence.py manifest.json evidence.zip get sha256:<artifact> <new-file>\n"
        "python3 inspect_evidence.py manifest.json evidence.zip materialize sha256:<node> <new-directory>\n```\n\n"
        "`claim` includes transitive dependencies and reported disputes. `materialize` "
        "restores a source's submitted output paths into a NEW directory; it never runs code. "
        "Read the source's reproduction instructions and dependencies before executing anything. "
        "Reported commands may require external tools/data; their presence is not a successful rerun. "
        "Missing artifacts and unsubmitted workspace files remain limitations.\n"
    ).encode()
    for name, payload in (("manifest.json", canonical_json_bytes(manifest)), ("inspect_evidence.py", helper), ("README.md", readme)):
        fd, path = tempfile.mkstemp(prefix=".package-", dir=directory)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(payload)
            os.replace(path, directory / name)
        finally:
            if os.path.exists(path):
                os.unlink(path)
    return {"status": "exact_evidence_exported" if not missing else "partial_evidence_export",
            "path": str(directory), "manifest_path": str(directory / "manifest.json"), "coverage": coverage}
