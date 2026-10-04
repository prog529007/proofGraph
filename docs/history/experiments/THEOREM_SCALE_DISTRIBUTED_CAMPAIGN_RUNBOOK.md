# Fixed-portfolio theorem-scale single-VM campaign runbook

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

Status: target-specific operator checklist for the fixed/static Total Coloring
A/B/C portfolio on the pinned eight-vCPU VM. It is retained because this path
remains runnable and exercises the single-VM distributed supervisor; it is not
the adaptive Hajós runner and does not describe dynamic node generation from
checked states. This document records gates; it does not record that they
passed for a future launch. A launch is **NO-GO** until every required row
below has retained evidence from the exact commit, target, manifest,
credentials, model, and run root that will be used.

This campaign is distributed in the ProofGraph sense: one fenced coordinator,
four independent pull-worker processes, several independently journaled
campaigns, a shared durable broker/control database, and a portfolio UI. It is
still one managed Linux VM and one failure domain. PostgreSQL, S3/MinIO, a
second host, coordinator election, and public worker enrollment are not launch
requirements for this milestone.

## Frozen operating shape

- canonical checkout: `/root/proofgraph` at a clean, retained commit;
- retained runs: `/root/proofgraph-runs/<run-id>` (never `/tmp`);
- Codex credentials: exact owner-only regular file
  `/root/proofgraph-runs/codex-auth-only-20260828-v2/auth.json`, with its
  directory mode `0700`, file mode `0600`, current-UID ownership, and neither
  path a symbolic link (this pinned launcher does not default to
  `~/.codex/auth.json`);
- coordinator: `127.0.0.1:8443`, pinned to logical CPUs 4-5;
- four workers: `worker-000` through `worker-003`, pinned to CPUs 0-3;
- portfolio UI: `127.0.0.1:8787`, pinned to CPU 6;
- host reserve: CPU 7;
- one SQLite file for broker and durable control arbitration;
- coordinator-local filesystem CAS plus independent worker caches/outboxes;
- model command networking and hosted source search enabled, with attempt
  budgets enforced at the target executor boundary; and
- one open decision per campaign, with concurrency obtained across child,
  lemma, control, and parent campaigns through
  `ExperimentalDistributedCampaignFleet`.

`PinnedSingleVMLaunchRequest`, `provision_pinned_single_vm_launch`, and
`PinnedSingleVMProcessSupervisor` are the operator-owned foundation. The
theorem package must still supply exact coordinator/worker commands and its
domain adapter; the foundation does not invent target semantics.

## Go/no-go ledger

Retain paths, digests, command output, and timestamps for each row. “A test
exists” is not a pass; it must pass on the launch commit.

| Gate | Required retained evidence | NO-GO condition |
| --- | --- | --- |
| Source and target freeze | Clean commit/tree; exact theorem statement, exact negation, literature/status snapshot, adapter and route identities, campaign/child scopes, budgets, stop rules, and UI steering policy | Dirty or moving source; ambiguous novelty/status; any identity generated after workers start |
| Target semantic path | Model proposal can flow through deterministic checker/solver output into a downstream action that consumes the exact accepted digest; negative claims use only the pinned proof-producing route | The adapter omits a frozen strategy/route needed by the campaign; unchecked prose or solver exit status can affect closure |
| Deterministic repository gates | Portable, distributed, Linux sandbox, Lean, browser, and target-focused normal/`-O` lanes pass | Unexpected skip, timeout, required-profile downgrade, or unexplained test failure; a deliberate opt-in skip must be recorded and cannot cover a frozen campaign route |
| Host and topology preflight | Exactly eight visible CPUs `0-7`; at least 16 GiB `MemAvailable`; at least 40 GiB free under `/root/proofgraph-runs`; required binaries and the pinned owner-only Codex auth file present; ports 8443/8787 free; canonical secret-free manifest/topology retained | Resource, binary, permission, path-overlap, route-coverage, port, or manifest mismatch |
| Durable restart/fault gate | Broker/control integrity succeeds on reopen under the next fence epoch; completed outbox bytes are not recomputed; stale lease/generation is rejected; worker and coordinator process interruptions leave no duplicate journal terminal | State is refrozen silently, work is rerun after a durable completion, stale mutation succeeds, or a child process survives teardown |
| Live model/auth/network gate | Two real Codex actions overlap and complete; the source action records a hosted-search event and public HTTPS source; canonical secret-free report retained | Initialization-only success, expired auth, provider/network failure, no measurable overlap, no source retrieval, or report overwrite |
| Portfolio and UI gate | At least two child campaigns hold overlapping leases; all child completions import; exact coverage and dossiers feed one checked parent join; receipt replays; UI switches among all campaigns and shows fleet/activity without mutation | Workers merely compete for one order; coverage/dossier substitution passes; join receipt is treated as theorem closure; selector omits a campaign |
| Capacity gate | At least three campaign orders, four spawned workers, at least two simultaneous leases from distinct campaigns, and a bounded target rehearsal at the intended concurrency without SQLite errors, runaway swapping, or unbounded output; retain host memory/swap observations and at least partial wall/tool/search telemetry for every live model attempt | Single-campaign “parallelism”, persistent memory pressure, database lock failures, or an unexplained all-null resource record |
| Archive/reopen gate | New secret-free archive made while mutations are paused; SQLite online backups pass integrity/foreign-key checks; exact CAS inventory verifies; independent restore/reopen succeeds; commit/tree and manifest digest retained | Live secrets enter archive, source tree is dirty, stores mutate during inventory, any database/CAS byte fails reopen, or restore is not exercised |

## Current readiness evidence

The 2026-08-30 focused working-tree checkpoint is green for:

- durable control reopen and atomic controlled claims;
- pinned launcher/supervisor lifecycle, affinity, teardown, and restart;
- the overlapping two-child/checked-parent process canary;
- the real browser portfolio UI lane;
- the real two-action model/auth/network canary, including hosted source
  retrieval; and
- the focused archive creation/verification/restore regressions;
- the target-owned four-worker Total Coloring process rehearsal, including
  explicit route separation and checked cross-principal handoffs;
- strict live launch permits and versioned restart authorization; and
- evidence-rich local-extension handoffs plus fail-fast partial reporting;
- the exact 12 → 3 → 1 corpus/runner chain and predecessor import boundary;
- the spawned pinned theorem-scale coordinator/four-worker/UI rehearsal; and
- theorem-scale target archive/replay and immutable Wave C review regressions.

These are working-tree development results. The focused normal and optimized
(`python -O`) commands below and all full repository lanes still belong to the
final launch-commit gate. Any explicit optional local-solver skip must remain
visible and cannot cover a frozen route used by this positive campaign.

These results close the implementation path, but they are not a substitute
for a launch record from the final clean commit. The remaining empirical
NO-GO items are the full required repository lanes on that commit, one fresh
live model/auth/network canary, the bounded four-worker live promotion run,
and a retained target-aware archive/restore drill over that exact run. The
promotion run is deliberately smaller than the separately frozen theorem-scale
12 → 3 → 1 research waves.

## Commands before provisioning

Run from the exact checkout that the pinned launcher will use:

```sh
cd /root/proofgraph
git status --short
git rev-parse HEAD HEAD^{tree}
make check-portable
make check-distributed-poc
make check-linux
make check-lean
make check-lean-linux
make check-browser
```

Run the new theorem-launch surfaces normally and with assertions disabled. The
second invocation is a regression check, not a supported operating mode:

```sh
PYTHONPATH=src python3 -m unittest -v \
  tests.test_research_distributed_control_durable \
  tests.test_research_distributed_campaign_fleet \
  tests.test_research_single_vm_launch \
  tests.test_research_single_vm_processes \
  tests.test_research_distributed_archive \
  tests.test_research_distributed_portfolio_process \
  tests.test_research_live_readiness_canary \
  tests.test_research_web_ui_portfolio \
  tests.test_target_pilot_certificates \
  tests.test_total_coloring_onboarding \
  tests.test_total_coloring_campaign \
  tests.test_total_coloring_local_extensions \
  tests.test_total_coloring_synthesis \
  tests.test_total_coloring_theorem_scale_plan \
  tests.test_total_coloring_theorem_scale_corpus \
  tests.test_total_coloring_theorem_scale_runner \
  tests.test_total_coloring_theorem_scale_distributed \
  tests.test_total_coloring_theorem_scale_archive \
  tests.test_total_coloring_theorem_scale_review \
  tests.test_total_coloring_live_launch_permit \
  tests.test_total_coloring_distributed_campaign \
  tests.test_total_coloring_distributed_failure \
  tests.test_total_coloring_distributed_archive
PYTHONPATH=src python3 -O -m unittest -v \
  tests.test_research_distributed_control_durable \
  tests.test_research_distributed_campaign_fleet \
  tests.test_research_single_vm_launch \
  tests.test_research_single_vm_processes \
  tests.test_research_distributed_archive \
  tests.test_research_distributed_portfolio_process \
  tests.test_research_live_readiness_canary \
  tests.test_research_web_ui_portfolio \
  tests.test_target_pilot_certificates \
  tests.test_total_coloring_onboarding \
  tests.test_total_coloring_campaign \
  tests.test_total_coloring_local_extensions \
  tests.test_total_coloring_synthesis \
  tests.test_total_coloring_theorem_scale_plan \
  tests.test_total_coloring_theorem_scale_corpus \
  tests.test_total_coloring_theorem_scale_runner \
  tests.test_total_coloring_theorem_scale_distributed \
  tests.test_total_coloring_theorem_scale_archive \
  tests.test_total_coloring_theorem_scale_review \
  tests.test_total_coloring_live_launch_permit \
  tests.test_total_coloring_distributed_campaign \
  tests.test_total_coloring_distributed_failure \
  tests.test_total_coloring_distributed_archive
node --check src/proofgraph_research/web_ui_static/app.js
```

A passing focused archive module is still not the retained operator restore
drill from the exact live run; both are required evidence.

For the current Total Coloring candidate, refresh the measured authority-inert
onboarding report before freezing campaign tasks:

```sh
PYTHONPATH=src python3 tools/run_total_coloring_onboarding_pilot.py \
  --solver /usr/bin/cadical --timeout-seconds 10 --repetitions 3
```

Then review the target-specific gates in
[`TOTAL_COLORING_ONBOARDING.md`](TOTAL_COLORING_ONBOARDING.md). The positive
checker/Lean route, target-owned distributed driver, typed local evidence, and
no-model process rehearsal are implemented. A proof-producing UNSAT route is
still mandatory before negative local claims can be accepted, but it is not a
prerequisite for the positive discovery waves.

## Provision, authorize, and run one wave

Use only the target-owned theorem-scale driver. `provision` first resolves the
complete wave, freezes its result-free bootstrap, and provisions the pinned
coordinator/four-worker/UI topology. Its canonical JSON output includes the
`run_root`, `wave_id`, campaign count, `bootstrap_manifest_digest`, and the
directory in which the readiness report must be created.

Wave A is the only wave without predecessor inputs:

```sh
cd /root/proofgraph
PYTHONPATH=src python3 tools/run_total_coloring_theorem_scale_wave.py \
  provision \
  --run-id <wave-a-run-id> \
  --wave-id A \
  --model gpt-5.6-sol
```

The CLI accepts the ergonomic `A`, `B`, and `C` spellings shown here and
normalizes them to the exact canonical wave IDs before calling the target
planner. The retained plan, resolution, bootstrap, and report contain only
those canonical IDs.

Immediately before starting that wave, run a fresh two-action live canary. Its
create-once report must be inside this deployment's theorem-scale readiness
directory, not an earlier campaign's evidence directory:

```sh
PYTHONPATH=src python3 tools/run_live_readiness_canary.py \
  --model gpt-5.6-sol \
  --report \
    /root/proofgraph-runs/<wave-a-run-id>/theorem-scale-live-readiness/readiness-0001.json
PYTHONPATH=src python3 tools/run_total_coloring_theorem_scale_wave.py \
  authorize \
  --run-root /root/proofgraph-runs/<wave-a-run-id> \
  --live-readiness-report \
    /root/proofgraph-runs/<wave-a-run-id>/theorem-scale-live-readiness/readiness-0001.json \
  --live-readiness-report-digest <wave-a-readiness-digest>
PYTHONPATH=src python3 tools/run_total_coloring_theorem_scale_wave.py \
  run \
  --run-root /root/proofgraph-runs/<wave-a-run-id> \
  --bootstrap-manifest-digest <wave-a-bootstrap-digest> \
  --live-launch-permit-digest <wave-a-permit-digest> \
  --live-readiness-report-digest <wave-a-readiness-digest>
PYTHONPATH=src python3 tools/run_total_coloring_theorem_scale_wave.py \
  reopen \
  --run-root /root/proofgraph-runs/<wave-a-run-id>
```

Do not omit the bootstrap digest from `run`. The supervisor and all six child
processes independently bind the same bootstrap, permit, and readiness digests
before touching campaign state. The permit is also bound to the exact clean
Git identity, target bytes, model boundary, and freshness window. A new
supervisor generation requires a new uniquely named readiness report and a new
permit; retained evidence is never overwritten.

The driver starts one coordinator, four persistent workers, and the portfolio
UI through `PinnedSingleVMProcessSupervisor`. Open
`http://127.0.0.1:8787/` while the wave is active. The selector shows
human-readable campaign IDs rather than raw digests: the 12 exact obligation
IDs in Wave A, the three grouped-synthesis IDs in Wave B, and
`c-global-reduction-architecture` in Wave C. Confirm that the displayed count
matches the frozen wave and that distinct campaigns hold overlapping leases.
The pinned theorem-scale UI process is currently a read-only visualization
surface. The durable pause/resume/priority/drain protocol and authenticated UI
widgets are implemented and tested, but the separately supervised UI is not
attached to the coordinator-owned fenced control object. Disabled controls
must not be treated as a launch failure. If that attachment is added later,
those commands may affect claim admission only; they must never rewrite a
prompt, dependency, artifact, or authority record.

The frozen limits apply even though the outer supervisor timeout is a separate
failure bound:

- Wave A: 12 campaigns, at most 48 model actions, six hours;
- Wave B: three campaigns, at most 12 model actions, three hours;
- Wave C: one campaign, at most four model actions, two hours; and
- all waves together: at most 64 model actions, with 45 minutes, 64 tool calls,
  64 recorded hosted-search events, and 64 MiB of output per attempt. The
  `network_requests` field counts those observable Codex search events, not
  arbitrary egress by an allowed command-line tool; research-route internet
  access remains enabled.

For a live Codex attempt whose peak memory cannot be sampled, verify that the
terminal telemetry is `partially_measured_external_import`, retains the
host-measured wall/tool/network counters, leaves peak memory null, and charges
that measured wall time. An `unmeasured_external_import` terminal still charges
the complete 45-minute reservation. Seeing four full-reservation charges for
otherwise successful Wave B/C actions is a NO-GO accounting regression because
it prevents the frozen chain from reaching `NO_ACTIONS`.

The current POC does not claim an exact aggregate peak for the whole Codex
subprocess tree and does not hard-cap it with a delegated cgroup. A `wait4`
high-water mark would undercount overlapping descendants, so it must not be
relabeled as that peak. For this single managed VM milestone, the accepted
boundary is honest partial telemetry plus the 16 GiB `MemAvailable` preflight,
four-worker concurrency rehearsal, and retained host memory/swap observations
during the bounded promotion. Persistent pressure or swapping is a NO-GO. A
fresh cgroup-v2 scope per live attempt, with aggregate `memory.peak`,
`memory.max`, and swap disabled, is the direct later hardening path before
unattended multi-host operation.

Budget exhaustion, the outer supervisor timeout, or an operator `SIGINT`/`SIGTERM`
sent to the foreground `run` command writes a partial authority-inert report
and halts promotion.
The coordinator first stops HTTP admission, drains its fenced mutations, then
snapshots the retained terminal/model-action state. An uncatchable `SIGKILL`,
host crash, or power loss cannot promise a terminal report and must be treated
as an interrupted run. A partial report never supports a negative mathematical
claim.

## Archive and restore-replay every wave

On normal completion or a graceful operator/supervisor stop, let the supervisor
finish its clean teardown and retain the generation command plan and lifecycle
record. Never copy live SQLite files with ordinary filesystem copy commands.
Against the same clean checkout, create a new target-aware archive and independently
restore it. Do this immediately after `reopen` for Wave A and B. For Wave C,
first complete the immutable human review below, then create the canonical
target archive; the target archive index is append-only per bootstrap.

```sh
PYTHONPATH=src python3 tools/run_total_coloring_theorem_scale_wave.py \
  archive \
  --run-root /root/proofgraph-runs/<wave-run-id> \
  --archive-root /root/proofgraph-runs/<wave-run-id>-archive
PYTHONPATH=src python3 tools/run_total_coloring_theorem_scale_wave.py \
  restore-replay \
  --archive-root /root/proofgraph-runs/<wave-run-id>-archive \
  --restore-root /root/proofgraph-runs/<wave-run-id>-restore-drill \
  --expected-manifest-digest <archive-manifest-digest>
```

`archive` first materializes a discoverable authority-inert theorem-scale
index, then uses SQLite online backups and the generic secret-free archive. It
performs its own temporary restore and target-semantic replay before
publishing. `restore-replay` repeats that restore independently and reports the
terminal report, exact output inventory, process evidence, base and effective
promotion decisions, optional Wave C human-review digest, and, for a promoted
Wave A or B, `next_wave_resolution_digest`. That next-resolution digest is an
operator cross-check; normal provisioning deterministically reconstructs the
same resolution from the exact prior report and source CAS, so
`--expected-resolution` is optional.

The archive retains the launch permit/readiness bytes, bootstrap, target,
model boundary, terminal report, six process-verification records, process
command/lifecycle generation, and every checked output in CAS. It excludes
live secrets. Archive snapshots are individually consistent per SQLite file,
not one transaction across every database, so no process may still be
mutating the run. See
[`DISTRIBUTED_CAMPAIGN_ARCHIVE.md`](../design/DISTRIBUTED_CAMPAIGN_ARCHIVE.md) for the
generic inventory and failure boundary.

## Chain Wave A to B to C

Promotion is deliberately three immutable deployments, not mutation of one
running campaign. Start Wave B only when the Wave A terminal report and target
archive replay both pass their frozen gates. Supply that exact report and the
CAS that contains its indexed outputs:

```sh
PYTHONPATH=src python3 tools/run_total_coloring_theorem_scale_wave.py \
  provision \
  --run-id <wave-b-run-id> \
  --wave-id B \
  --model gpt-5.6-sol \
  --prior-wave-report \
    /root/proofgraph-runs/<wave-a-run-id>/theorem-scale-wave-report.json \
  --prior-source-store \
    /root/proofgraph-runs/<wave-a-run-id>/authority/objects
```

Wave B imports only the exact rich handoff, lemma, and skeptic roles required
from each named Wave A campaign. Repeat the fresh readiness, authorization,
three-digest `run`, `reopen`, archive, and restore-replay sequence above using
the Wave B run root. Start Wave C only if Wave B and its archive replay pass:

```sh
PYTHONPATH=src python3 tools/run_total_coloring_theorem_scale_wave.py \
  provision \
  --run-id <wave-c-run-id> \
  --wave-id C \
  --model gpt-5.6-sol \
  --prior-wave-report \
    /root/proofgraph-runs/<wave-b-run-id>/theorem-scale-wave-report.json \
  --prior-source-store \
    /root/proofgraph-runs/<wave-b-run-id>/authority/objects
```

Wave C imports only the exact revised synthesis and second-critic roles from
the three named Wave B campaigns. A missing, extra, duplicated, wrongly typed,
or cross-wired import fails provisioning before a launch payload exists. The
optional `--expected-resolution <path>` may be supplied when an operator has
separately materialized the canonical archived resolution bytes; it is an
additional equality check, not a required source of truth.

## Wave C human review

Wave C's machine run intentionally records
`human-reviewed-credible-architectures = 0`. Therefore its original promotion
decision remains false even when all four model stages complete and both
critics are present. Human judgment happens only after the terminal bytes are
retained. The implemented review surface creates one immutable owner/CAS record
bound to the exact terminal report, revised architecture, second critique,
plan, resolution, bootstrap, and output index:

```sh
PYTHONPATH=src python3 tools/review_total_coloring_theorem_scale_wave_c.py \
  --run-root /root/proofgraph-runs/<wave-c-run-id> \
  --expected-report-digest <wave-c-report-digest> \
  --expected-revised-architecture-digest <revised-architecture-digest> \
  --reviewer-id <bounded-reviewer-id> \
  --notes-file <utf8-review-notes-file> \
  --credible-for-followup
```

Use `--not-credible` instead for a negative judgment. The tool never mutates
`theorem-scale-wave-report.json`: the report's original machine promotion stays
false. The separate review recomputes an **effective post-review promotion**;
it is true only for a credible verdict over the exact retained bytes. Neither
record has mathematical authority or claims a proof. Run this review before
creating the canonical Wave C archive. Archive creation and restore-replay
strictly verify and index the optional review, preserve the base promotion as
false, and report the distinct effective promotion. Do not materialize the
target archive index before review unless intentionally accepting an
unreviewed final archive: its append-only bootstrap binding cannot later be
replaced by a reviewed index. If an emergency pre-review backup is required,
make a separately named generic secret-free snapshot, then perform the review
and canonical target archive in the required order.

## POC boundary and later enhancements

The launch may proceed without productionizing the system, but it may not
silently broaden the proven boundary.

Implemented or in the launch integration path:

- restart-durable join/activation/drain and campaign pause/priority state;
- a pinned four-worker single-VM supervisor and immutable public topology;
- fair multi-campaign scheduling and explicit child-dossier/coverage/parent
  joins;
- a portfolio selector, collaboration graph, and activity projection, plus a
  tested typed fleet-control protocol that is not yet attached to the separate
  pinned read-only UI process; and
- an operator-invoked live auth/network/concurrency canary.

Later, evidence-driven work:

- elastic worker enrollment with managed certificate issuance, rotation, and
  revocation;
- immutable node-level steering proposals/decisions rather than mutable prompt
  edits;
- a semantic lemma registry keyed by statement, scope, domain/checker versions,
  dependencies, and independent revalidation;
- capability/value-per-cost scheduling, speculative diverse attempts with
  adjudication, and checkpointable long-running solver/model nodes;
- cross-campaign dependency, coverage, reuse, and bottleneck views in the UI;
- a network database/object store for multiple physical hosts; and
- only if evidence justifies them, versioned within-campaign action waves or
  coordinator HA/election.

Blockchain-style immutable content identity and provenance are useful here;
Byzantine consensus, tokens, and competing mathematical writers are not. One
fenced authority-owning coordinator remains the simpler correct design for the
first campaign.
