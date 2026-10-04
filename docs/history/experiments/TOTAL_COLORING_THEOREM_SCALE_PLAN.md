# Total Coloring theorem-scale campaign plan

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

This target-owned plan freezes the first theorem-scale research campaign around
one exact Total Coloring target snapshot. It is an authority-inert research
campaign, not a proof or a claim that the finite corpus covers every
maximum-degree-six graph.

The exact launch, predecessor-chaining, archive, and post-run review commands
are in the
[`theorem-scale distributed campaign runbook`](THEOREM_SCALE_DISTRIBUTED_CAMPAIGN_RUNBOOK.md).

## Frozen campaign shape

| Wave | Campaigns | Purpose | Model actions | Wall budget |
| --- | ---: | --- | ---: | ---: |
| A | 12 | Exact local extension/recoloring obligations in three groups | 48 | 6 hours |
| B | 3 | One proposal, critique, revision, and second critique per group | 12 | 3 hours |
| C | 1 | Global reduction architecture, critique, revision, and second critique | 4 | 2 hours |

Every launch uses the pinned four-worker topology with at most four active
leases. The whole A/B/C campaign permits at most 64 model actions. A model
action has a 45-minute wall limit, at most 64 tool calls, and at most 64
recorded hosted-search events. The `network_requests` counter is the latter
observable Codex event count; it is not a claim to enumerate arbitrary egress
from allowed command-line tools. Internet access remains enabled for these
research routes.

The live Codex boundary retains host-measured wall, tool, and network counters
even when external-process peak memory is unavailable. Such a record is
explicitly `partially_measured_external_import`: peak memory remains null, but
campaign replay charges the measured wall time rather than fabricating a
45-minute execution. If any known counter exceeds its node budget, the core
telemetry remains unmeasured and the journal conservatively charges the full
reservation. This distinction is required for the four-stage Wave B/C chains
to fit their frozen budgets without pretending that missing memory telemetry
was measured.

Wave A has four exact typed inputs per obligation: target snapshot, graph,
partial total coloring, and distinguished configuration. Wave B imports the
rich handoff, lemma candidate, and skeptic report from each of its four exact
Wave A sources. Wave C imports the revised synthesis and second critique from
all three exact Wave B sources. Missing, extra, cross-wired, wrongly typed, or
duplicate imports fail before a launch payload is produced.

## Exact runner handoff

The integration point is
[`theorem_scale_plan.py`](../../../src/proofgraph_target_pilots/theorem_scale_plan.py):

```python
plan = build_total_coloring_theorem_scale_plan(canonical_target_bytes)
wave = plan.wave(WAVE_A)

# One tuple per entry in wave.required_artifacts, after each exact payload has
# been put in CAS: (source_wave, source_campaign, source_role, media_type, digest)
resolution = resolve_total_coloring_wave(plan, WAVE_A, bindings)
runner_input = materialize_total_coloring_wave_runner_payload(plan, resolution)
```

The canonical `runner_input` is the complete target-runner boundary. For each
campaign it contains:

- exact digest-bound and media-typed inputs;
- ordered stages with explicit consumes/produces edges;
- fixed executor and strategy IDs;
- the exact coordinator-owned instruction for every stage;
- output roles and media types; and
- campaign, wave, concurrency, wall, and model-action budgets.

The implemented target runner verifies the payload with
`verify_total_coloring_wave_runner_payload` and dispatches those executor IDs. It
must not append to prompts, select extra inputs, or infer a different route.
It materializes ordinary `DistributedCampaignSlot` values and submits them to
the existing four-worker fleet. Campaign interpretation remains in the Total
Coloring package; no theorem semantics were added to the generic runtime.

Wave A is backed by an exact checked corpus of 12 distinct maximum-degree-six
graphs, partial total-coloring projections, distinguished configurations, and
valid eight-total-color extension certificates. The deterministic candidate,
dual replay, and rich-handoff stages consume no model actions. Its two lemma
and two skeptic route opportunities retain the exact campaign objective and
configuration-kind focus in their typed task identities. Wave B and C use the
canonical proposal → critique → revision → second-critique synthesis chain;
their questions enumerate each source campaign and exact imported role digest.

[`theorem_scale_distributed.py`](../../../src/proofgraph_target_pilots/theorem_scale_distributed.py)
is the concrete process integration. It provisions one immutable wave, creates
the coordinator/four-worker/UI command plan, binds every child process to the
same bootstrap/permit/readiness triple, executes the target routes, writes the
terminal report, and reopens the journal and CAS without recomputation. The UI
maps campaign digests back to the frozen human-readable campaign IDs.

When a wave is archived, the target replay indexes the retained CAS digests
named by the next wave's `required_artifacts` and publishes the canonical
next-resolution digest. The next `provision` call reconstructs that resolution
from the exact predecessor terminal report and predecessor CAS; an independently
materialized expected-resolution payload can be supplied as an optional
equality check. This is an intentional three-launch design. Dynamic mutation
of a running campaign is unnecessary.

## Promotion and stop rules

Every wave requires zero infrastructure-integrity failures and zero archive
replay failures. Wave A additionally requires all 12 local campaigns to finish,
at least six unique checked rich handoffs, and observed concurrency across at
least two distinct campaigns. Wave B requires at least two exact cross-campaign
artifact reuses and at least one revised synthesis with a complete two-critic
chain. Wave C requires a complete two-critic revised architecture and explicit
human acceptance that it is credible enough for follow-up.

Call `evaluate_total_coloring_promotion` with exactly the gate's metric
inventory. Missing or extra observations fail closed. A failed metric emits its
frozen stop rule; the next wave must not launch. Exhausting a wave wall or model
action budget is likewise a stopped/incomplete wave, never evidence for a
negative mathematical claim.

The Wave C terminal report is necessarily written before human review and
therefore records `human-reviewed-credible-architectures = 0` and an original
promotion decision of false. The implemented post-run review surface creates a
separate immutable record bound to the exact terminal report, revised
architecture, second critique, and output index. It recomputes an effective
post-review promotion without rewriting the report. A credible review can make
that effective decision true; a non-credible review cannot. Both decisions are
authority-inert, and neither asserts theorem truth. Target archive creation and
independent restore-replay verify and retain this optional review while
preserving the base/effective distinction. The canonical order is Wave C
run/reopen → immutable human review → target archive/restore; the append-only
target archive index must not be materialized before review unless the operator
intentionally chooses an unreviewed final archive.

## Implementation state and boundary

The theorem-scale implementation now includes:

- the frozen plan, exact 12-obligation corpus, and 48 typed Wave A bindings;
- strict A/B/C import resolution and deterministic runner-input bytes;
- concrete local-extension and synthesis executor routing, campaign-slot
  materialization, CAS publication, metric collection, and terminal reports;
- a complete no-model 12 → 3 → 1 replay with 16 campaigns, 64 retained outputs,
  aggregate budget accounting, and all machine promotion gates exercised;
- the pinned coordinator/four-worker/UI launcher, durable reopen, exact launch
  evidence binding, human-readable portfolio labels, and clean process
  teardown;
- target-aware archive creation and independent restore/replay, including the
  predecessor-to-next-resolution bridge; and
- an immutable post-run Wave C human-review record and effective-promotion
  replay surface, including strict archive/operator integration.

These are execution capabilities, not additions to ProofGraph's mathematical
authority core. The finite corpus is explicitly a research-hypothesis corpus;
its successful extensions do not establish reducibility for every occurrence
of a configuration. The synthesis outputs are proposals and critiques, not
checked lemmas. A live theorem-scale campaign has not run merely because the
deterministic and no-model paths pass. The exact-commit repository gates, fresh
model/auth/network canary, bounded live promotion rehearsal, archive drill, and
operator GO decision in the runbook remain prerequisites to spending the first
theorem-scale Wave A budget.
