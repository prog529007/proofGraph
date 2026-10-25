"""Instructions for the pinned convergence profile. No model/tool restriction."""


def discovery_runtime_guide(inputs, request, node_digest):
    """Resolve semantic paths once, instead of making every agent scan blobs."""
    import json
    from .adaptive_codex import AdaptiveGraphContextManifest, ADAPTIVE_GRAPH_CONTEXT_PROFILE
    manifests = []
    for digest, payload in inputs.items():
        if not payload.startswith(b"{") or ADAPTIVE_GRAPH_CONTEXT_PROFILE.encode() not in payload:
            continue
        try:
            value = json.loads(payload)
            if value.get("profile") == ADAPTIVE_GRAPH_CONTEXT_PROFILE and value.get("node_digest") == node_digest:
                manifests.append((digest, AdaptiveGraphContextManifest.from_bytes(payload)))
        except (ValueError, TypeError, AttributeError):
            continue
    if len(manifests) != 1:
        return ""
    digest, manifest = manifests[0]
    paths = {item["digest"]: item["path"] for item in request["contexts"]}
    selected = {}
    memory_roles = {"campaign_memory", "campaign_memory_archive", "campaign_memory_tool"}
    package_roles = {"proof_package_index", "proof_package_archive", "proof_package_tool"}
    wanted = {"packet_emitter", "consolidation_brief", "prerequisite_evidence_index", *memory_roles, *package_roles}
    for item in manifest.contexts:
        if item.semantic_role in wanted:
            if item.semantic_role in selected or item.payload_digest not in paths:
                return ""
            selected[item.semantic_role] = paths[item.payload_digest]
    if "packet_emitter" not in selected or digest not in paths:
        return ""
    has_memory = memory_roles <= selected.keys()
    if (set(selected) & memory_roles and not has_memory) or not (has_memory or "consolidation_brief" in selected):
        return ""
    guide = (
        "\nREADY-TO-USE DISCOVERY PATHS (derived from the bound context manifest):\n"
        f"Context manifest: {paths[digest]}\n"
    )
    if "consolidation_brief" in selected:
        guide += (f"READ FIRST: {selected['consolidation_brief']} is the mathematical consolidation dossier. "
                  "It renders supplied claims and proof/report excerpts, with explicit coverage limits. "
                  "Consult inputs/target.bin only for needed details or omissions.\n")
    if package_roles <= selected.keys():
        guide += (f"Exact source proof index: {selected['proof_package_index']}\n"
            "Retrieve original proofs (not just accumulator summaries): python3 " + " ".join(selected[key] for key in
                ("proof_package_tool", "proof_package_index", "proof_package_archive")) + " get <digest> work/<new-file>\n"
            "Use the same helper arguments with claims, claim <version>, search <keywords>, or "
            "materialize <node-digest> work/<new-directory>. Inspect the selected theorem's dependency closure "
            "and counterevidence. Omitted exact artifacts must remain explicit limitations; no new research successor "
            "is available during wrap-up. Complete declared support is NOT mathematical certification.\n")
    elif has_memory:
        guide += (
        f"Memory index: {selected['campaign_memory']}\n"
        "Search memory: python3 " + " ".join(selected[key] for key in
            ("campaign_memory_tool", "campaign_memory", "campaign_memory_archive")) + " search <keywords>\n"
        "Use the same helper arguments with get <digest> work/<new-file> for exact artifacts.\n"
        "Use plan for shared proof targets and overview for active work, progress and recent blockers. "
        "Search also covers a compact catalog of earlier sources whose full records did not fit. "
        "If needed evidence is omitted, propose a focused successor naming its source in "
        "existing_dependency_node_digests to receive the exact outputs; do not repeat the discovery.\n"
        )
        if "prerequisite_evidence_index" in selected:
            guide += ("Restore a direct prerequisite's submitted files even when the memory ZIP omitted them: "
                f"python3 {selected['campaign_memory_tool']} inputs {selected['prerequisite_evidence_index']} "
                "<source-node> work/<new-directory>. This reads exact bound input blobs and preserves source filenames.\n")
        from .discovery_updates import UPDATE_PROVIDER
        if UPDATE_PROVIDER.get() is not None and "consolidation_brief" not in selected:
            guide += (
                "\nCAMPAIGN FINDINGS INBOX (optional live knowledge, separate from pinned inputs):\n"
                f"Run python3 {selected['campaign_memory_tool']} inbox to read relevant new findings.\n"
                "Check at natural milestones (roughly every 5-10 minutes), before expensive searches, and "
                "before relying on a disputed premise. Do not repeatedly poll while thinking. The host refreshes "
                "the inbox about once a minute; absence of updates or channel failure is not a research blocker.\n"
                "The same helper supports inbox plan, inbox overview, inbox claim <version>, inbox search <words>, "
                "inbox get <digest> work/<new-file>, and inbox materialize <source-node> work/<new-directory>. "
                "Read exact evidence before relying on an update. "
                "Record its index digest and exact claim version in theorem-progress.md; notebook depends_on, "
                "review targets and gap addresses may reference delivered versions. The runner records delivery, "
                "not whether you read it. These remain worker-reported findings, never certification. "
                "Do not change context_input_digests or put inbox digests in related_input_digests. "
                "A successor may name source nodes from these delivered indexes in "
                "existing_dependency_node_digests; the runner checks that delivery before accepting them. "
                "This allows evidence handoff without changing the current action's inputs. "
                "Do not edit campaign-updates/.\n")
    guide += (
        f"Submit: python3 {selected['packet_emitter']} --workspace . "
        "--draft work/adaptive-packet-draft.json --output outputs/adaptive-packet.json --complete-manifest\n"
        "The runner checks input digests and output contracts. Do not spend research time "
        "rehashing every input, discovering these paths, or auditing the runner. Read relevant "
        "proofs for their mathematical content; inspect other source files only when useful. "
        "After the emitter succeeds, immediately return its JSON as the final response.\n"
    )
    return guide


def compact_consolidation_prompt(prompt, guide):
    """Keep the worker output/security boundary, replacing discovery logistics."""
    marker = b"<research_instruction>"
    if not guide or "READ FIRST:" not in guide or marker not in prompt:
        return prompt
    return (prompt.split(marker, 1)[0] + b"\nCONSOLIDATION TASK, not new exploration:\n"
        b"Read the supplied math-first dossier. Produce outputs/report.md with the strongest "
        b"actual conclusions, precise hypotheses, short proof/evidence, unresolved gaps and "
        b"coverage limits. Also write outputs/findings.json (status completed, partial, or "
        b"no_progress, plus the substantive findings). Preserve any auxiliary deliverable "
        b"explicitly requested by the original problem. Submit promptly when this is useful; "
        b"a short substantive partial report is enough. For the best few results retrieve original proof files "
        b"and assemble a complete argument, not a chain of summary references. Resolve or explicitly retain "
        b"conflicting versions; label each result self-contained argument, conditional argument, finite evidence, "
        b"disputed, or missing evidence. Include a proof-file map and reproduction commands with required data "
        b"for finite claims. Do not claim a complete proof if a premise is only a conjecture or unavailable. "
        b"Do not build a provenance-audit program or reverify every minor lemma.\n"
        b"Write work/adaptive-packet-draft.json with exactly: status, summary, progress_claims, "
        b"blockers, citations, successor_intents. Packet status is progress (or blocked, exhausted, "
        b"inconclusive), not completed. Set successor_intents to []; empty lists are "
        b"valid for sections with no entries. Each progress claim has claim_id, statement, "
        b"basis, related_input_digests and citation_ids (use [] for the last two unless needed). "
        b"claim_id must match [a-z][a-z0-9_]{0,63}, for example finding_1; never use F1 or spaces. "
        b"Use actual findings, not a "
        b"bootstrap placeholder. The packet emitter supplies all immutable identities and "
        b"--complete-manifest generates the final JSON; use it instead of inspecting its "
        b"implementation or manually hashing files. Only inspect contracts if submission fails.\n"
        + guide.encode())


def compact_handoff_prompt(prompt, guide):
    """Keep the output boundary, but do not restart the full research brief."""
    markers = (b"<research_instruction>", b"\nCONSOLIDATION TASK, not new exploration:\n")
    boundaries = [prompt.index(marker) for marker in markers if marker in prompt]
    if not guide or not boundaries:
        return prompt
    guide = guide.replace("READ FIRST:", "Reference only if existing findings need clarification:")
    return (prompt[:min(boundaries)] +
        b"The original research brief remains in control/envelope.json if needed. "
        b"This invocation is only for submitting the existing findings. "
        b"For an accumulator or editor, summarize the actual supplied mathematics: "
        b"precise conclusions, hypotheses, proof/evidence and remaining gaps. "
        b"A few useful paragraphs suffice. Do not submit only coverage metadata "
        b"or an 'in progress' placeholder. Read saved progress, report and packet draft first; "
        b"do not restart the source review. The structured input and separate exact proof package remain "
        b"available if clarification is necessary. Claim IDs must match [a-z][a-z0-9_]{0,63} "
        b"(e.g. finding_1). If the emitter reports a format error, fix that field and "
        b"resubmit immediately; do not rewrite the report.\n" + guide.encode())


def discovery_prompt_identity():
    """Source-closure marker; campaign execution identity pins this module."""
    return "convergence-live-proof-plan/3"


EARLY_BRANCHING_INSTRUCTION = '''
PARALLEL STARTUP: You are the initial scoping researcher; other worker slots are
waiting for your first packet. Aim to submit useful initial findings and 3-5
distinct, actionable successor directions within about 5-10 minutes (or the
available child limit). This is a planning target, NOT a hard cutoff: retain the
full model, tools, internet, and node allowance. Do not wait to finish an entire
proof or exhaustive literature review before opening the pool. Establish the
statement, key known constraints, and a concrete question/test for each branch.
Preserve your most promising unfinished investigation as a continue_research
successor with its work checkpoint. No placeholder claims or forced branching
when the problem is already resolved, genuinely blocked, or only one direction
is meaningful. Send the actual packet through the emitter; merely writing a
plan does not start the other workers.
'''

DISCOVERY_INSTRUCTION = '''
CAMPAIGN MATHEMATICAL MEMORY / PROOF PACKAGES
You are one of a collaborating pool, not a reviewer obliged to recheck every lemma.
Spend most effort on mathematical discovery and closing the root problem's actual
proof gaps. Review important candidate theorems, bottleneck assumptions, disputed
steps, counterexamples, and changed proofs. Check routine intermediate steps in
your own session. Do not spawn a critic for every observation or review a review
without identifying a consequential unresolved issue. Unchanged claim/proof
versions can reuse prior review evidence, but an LLM opinion is never certification.

The graph context manifest labels three extra immutable inputs: campaign_memory
(JSON index), campaign_memory_archive (ZIP), campaign_memory_tool (Python helper).
Find their local paths via the manifest and control/request.json. Run:
  python <tool-path> <index-path> <archive-path> search <keywords>
  python <tool-path> <index-path> <archive-path> get sha256:<digest> work/<new-file>
  python <tool-path> <index-path> <archive-path> claim sha256:<exact-claim-version>
Search before re-deriving a claim or proposing a review. This snapshot includes
completed branches across THIS campaign at your activation, not later discoveries
or other benchmark arms. Read exact artifacts for claims you rely on. Missing
bundled artifacts are explicit: request a successor whose
existing_dependency_node_digests includes the source node, to receive its full
submitted outputs. Cross-branch dependencies may name any node allowed in your
execution binding, not only your ancestors. Cite the memory index's input digest
in related_input_digests and identify the exact source node/claim version in prose.
Do not put nested archive digests into packet related_input_digests (only top-level
input digests are valid there). Memory is optional knowledge, not a mandated route.
The compact source catalog keeps completed sources addressable even when their
full records are omitted. Use the helper's overview command to see active parallel
work and recent blockers before proposing duplicate work. A missing artifact is a
transport obligation: name its exact source as a successor dependency to receive
the submitted bytes, instead of commissioning the same mathematical search again.

Maintain a usable theorem-progress.md as a declared auxiliary output, updated
throughout your work: precise hypotheses and strongest conclusions, proof text
or exact proof-file references, remaining obligations, refutations, and how this
advances the root statement. Prefer an integrated theorem to a list of small
facts. Preserve useful negative results. A bounded inconclusive attempt may still
propose focused successors. Root nodes should publish substantive initial progress
and independent promising directions promptly, allowing the pool to start work.
For a promising chain, consolidate NOW, not only at the final deadline. Select a
root-relevant theorem, state every hypothesis, read its exact dependencies, and
write a complete argument. If a needed lemma is disputed, repair that bottleneck
before extending cases that assume it. Report a small, precise missing obligation
instead of silently upgrading a conditional chain. Aim for broad reusable lemmas
where possible; explain why another restricted case advances the root objective.
Keep the pool exploratory: these are priorities, not a requirement to follow one route.

The memory helper's `plan` command shows the current shared proof obligations.
Prefer a concrete missing step that would complete a useful theorem over another
unconnected restricted case. A gap ID identifies an exact claim version and
obligation, not a certified mathematical equivalence. It is fine to attack the
obligation by a counterexample or a different route instead of trying to prove it.

For important results and successor tasks, also submit an OPTIONAL auxiliary JSON
notebook (ordinary application/json output, not extra packet fields):
{
 "profile":"proofgraph.discovery-notebook/1",
 "claims":[{"claim_id":"<packet claim_id>","assumptions":["exact hypothesis"],
   "evidence_digests":["sha256:<submitted proof file bytes>"],
   "importance":"root", "status":"written-proof", "open_gaps":["exact remaining obligation"],
   "supersedes":[], "depends_on":[], "reproduction":[]}],
 "tasks":[{"local_id":"<successor local_id>","role":"research","importance":"root",
   "targets":[],"closes_gaps":["exact obligation addressed"],"review_method":"none"}],
 "reviews":[{"target":"sha256:<EXACT claim version from memory>","method":"mathematical",
   "verdict":"supported","evidence_digests":["sha256:<submitted review file>"]}]
}
Use empty lists for sections with nothing to report, not placeholder entries.
Claims use importance root/supporting/exploratory; reported status conjecture,
written-proof, finite-check, formal-proof, or refuted. Assumptions may be [] only
when truly unconditional. Task role: research/validation/integration/alternative.
Targets and supersedes are exact claim VERSION digests from memory; leave targets
empty for new results not yet indexed. Review method: mathematical/formal/computational
(or none for non-review tasks). Review verdict: supported/refuted/inconclusive.
Hash the actual submitted evidence files; keep evidence independent of the notebook
to avoid self-reference. Metadata is advice, never authority. Missing or malformed
annotations do not discard your research packet. Include these auxiliary files in
the emitter's final manifest. Leave budget_hint null to inherit the full node
allowance. Use a hint only to request a realistically shorter focused task;
the coordinator clamps it within the node allowance.

For each important claim, depends_on lists EXACT memory claim versions used as
premises. [] is an explicit assertion that the submitted proof is self-contained
apart from stated standard background/cited literature. Omitting depends_on means
unknown dependencies, not a complete proof. Include local lemmas in the same proof
file, or publish them first and refer to their indexed versions later. If you
repair a premise, publish a NEW theorem proof/version depending on the repaired
version; superseding a lemma does not retroactively repair its clients. A review
must say refuted if it invalidates an older proof even when another review supported
it. Neither majority vote nor recency resolves a mathematical dispute. Record
reproduction as concise commands plus tool/data requirements; submit the actual
programs and required data as evidence artifacts. This metadata is optional for
routine observations; focus it on reusable results and consequential bottlenecks.

Optional proof-plan annotations (no extra packet fields): a root/join/synthesize
notebook may add "focus_claims": ["local_claim_id", "sha256:<known claim version>"]
with AT MOST TWO targets. State their precise open_gaps and depends_on; include
the complete proof-so-far in theorem-progress.md, not just an outline. Ordinary
workers may add "addresses": ["sha256:<gap id from memory plan or inbox>"] to a
task annotation. Only name an obligation the task actually addresses. Repaired
proofs must publish new claim versions; finishing a task does not itself close a
gap. Never claim novelty from search silence, or repeat an unchanged failed search
without a new hypothesis, method, evidence, or access path.
For a successor addressing a gap in a claim you are publishing NOW, use
"targets": ["local:<packet claim_id>"] and repeat its exact open_gaps text in
closes_gaps; the runner resolves the local reference to this proof's exact version.
'''
