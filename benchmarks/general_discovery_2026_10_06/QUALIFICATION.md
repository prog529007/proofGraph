# Local qualification, October 6, 2026

Both bounded live campaigns passed on the existing Linux x86-64 development VM.
This is engineering evidence, **not** an open-problem result, a 24-hour soak test,
macOS qualification, or qualification of a future EC2 host. No new EC2 instance
or scored discovery campaign was started for this check.

## Actual model and lifecycle

The normal native launcher used Codex 0.160.0 and **`gpt-6-astra`, `xhigh`**.
All fifteen retained worker observations confirm that model/effort and successful
completion: research, accumulators and editors. There was no cheaper-model
fallback or simulated model worker.

The supplied known-answer task checked `sum(1..10) = 55`, three triangle edges,
and three edges in a four-vertex path. It exercised mathematical tools, hosted
web search, checked workspace checkpoints, serial continuation or four adaptive
successors, deadline handoff, accumulation, editorial synthesis and clean exit.
These facts are deliberately elementary; reproducing them is not discovery.

| Check | Single-stream control | Four-worker adaptive |
| --- | ---: | ---: |
| Completed research nodes | 3 | 5 |
| Checked research checkpoints | 3 | 5 |
| Completed accumulators | 1 | 4 |
| Accepted final editors | 1 | 1 |
| Failed research/accumulation/editor nodes | 0 | 0 |
| Launcher elapsed, approximately | 19m 51s | 24m 45s |
| Final editor preserved exact `known-answer.json` | Yes | Yes |
| Final native status | `finalized` | `finalized` |
| Diagnostic | `deadline_synthesis_complete` | Same |

Both had a real 30-minute deadline, ten-minute node cap and 23-minute synthesis
reserve. The adaptive five-node ceiling was **qualification-only**. The scored
plans remain 24 hours, including their final-hour wrap-up, with unlimited
research nodes/depth. The qualification's smaller resource settings are not the
scored host allocation.

All research artifacts fit the snapshot without omitted excerpts or retrieval
errors. All accumulators finished before their editor. Both brokers ended with
zero pending or leased work; no scopes belonging to either launcher remained.
The final qualification assessor was also replayed against both retained runs,
including its explicit accumulator-completion check; both passed.

Private run names are `astra-qualification-20261006-control-v4` and
`astra-qualification-20261006-adaptive-v4`. Their final `synthesis/findings.json`
digests are:

- Control: `sha256:e348302f96acff054e5aac5ec66e762334f0c4e8e900e83da197b308a08f05ad`.
- Adaptive: `sha256:6e21003e77ebbe3d40145ccff2cc54d3e10eccf1ffa9f21f3cf753ce0fc504dc`.

Raw streams, private authentication material and operator tokens are not
published with this record.

## Earlier failed qualification and corrections

The preceding 20-minute canaries did **not** pass: the control accumulator and
both editors timed out. Adaptive's four accumulators completed. Research nodes
and model access worked, but consolidation spent excessive time rebuilding
audit/manifest machinery. Those failures remain retained; they are not scored
research trials or successes.

The successful repeat added deliverable-first consolidation instructions and a
complete-manifest helper, and enlarged the qualification allocation from 20 to
30 minutes. Since both implementation and allocation changed, this is not an
isolated measurement of the prompt/helper's effect. Earlier nonstandard Codex
installation paths also failed preflight; the working isolated installation was
under `/usr/local/lib`, without weakening the nested sandbox.

Final review corrected stale prompt wording to the actual 20%/15-minute
finalization reserve, unified the packet and manifest helper's existing 4-MiB
request-read cap, and tightened the qualification assessor to require all
accumulators before the editor. Affected offline tests were rerun, and existing
live receipts were not rewritten. The latter two helper checks do not change
the successful small requests or artifacts in the retained live runs.

## Larger retained evidence

The current exporter was exercised three times against Wegner adaptive's
8,378,479-byte retained source snapshot: 343 nodes, 123 checked packets and four
accumulator outputs. Each export took approximately 0.48–0.49 seconds, producing
22,424,729 bytes across its reports/snapshot. Source archive bytes stayed
unchanged. The exporter correctly retained `partial_evidence_inventory`, rather
than inventing an accepted editor for that historical run.

Source snapshot file digest:
`sha256:a95a3b924fafce401efecade879de9cfe79af525a556d6c7f1c7522d0a8bd1ff`.
This tests export from an existing snapshot, **not** full live snapshot building,
all shutdown paths, or the old run's unidentified blocking call during drain.

## Software checks and legacy limits

The focused native Linux lane, the 77-test Wegner package lane, package build /
installation / entry points, and the final 77-test affected-code rerun passed.
The larger pre-final-review focused run covered 461 tests (13 platform-dependent
skips). These runs overlap; their counts must not be added as unique coverage.

The first correctly located non-root portable run found three errors in 1,938
tests: two usage-wrap-up fixtures omitted newly initialized resource-pressure
fields, and an older spider launcher's exact configuration comparison omitted
the newly injected tool-thread settings. The fixtures and launcher configuration
were corrected, with extra storage-pressure and thread-setting assertions; all
21 tests in those two affected portable modules passed afterward.

The final full `make check-portable` rerun passed: **1,940 tests, 1,882 passed
and 58 platform/prerequisite skips, no failures or errors**, in 855.356 seconds.
It ran as an ordinary user in a private checkout under `/srv` with Git history
available. The earlier incomplete `/tmp` copy was not a valid qualification
environment and is not counted as a passing lane.

Two **additional optional legacy spider host checks** also fail on this VM:
`test_factory_runs_fake_codex_through_real_bubblewrap_and_checker` (formalizer
output-path rejection) and
`test_no_network_native_exec_initializes_writable_ephemeral_state` (feature
inventory parser rejection). Both failures were reproduced using unchanged
mainline commit `bcf84df`, before this work. They are not claimed fixed or
qualified. The planned general-discovery benchmarks use the current native
adaptive launcher, not that historical spider launcher. This record is not an
all-platform or all-historical-experiments certification.

## Remaining launch gates

Follow the [suite instructions](README.md) on the actual execution host: verify
CPU topology and systemd slice enforcement, RAM, at least 336 GiB free disk under
the default paired caps, all five independent sign-ins, model availability and
usable quota. Run both live qualifications there before freezing and launching.
Keep an independent host cost/time backstop and collect both arms before reuse.

Provider outages, model mistakes, quota exhaustion and unexpected evidence
growth remain possible. The fixes and checks address observed mechanisms;
they do not justify a promise that every future 24-hour run will finish cleanly.

## Eight-worker convergence update, October 13

This is a separate condition from the October 6 Astra tests: eight concurrent
`gpt-6.1-sol` / `xhigh` researchers on the existing Vultr Linux x86-64 host,
with a 30-minute total deadline and a 15-minute synthesis reserve. The known
graph tasks exercise campaign memory, exact cross-branch retrieval, structured
claim annotations, adaptive follow-ups, joins and rolling theorem packaging.
They are not open-problem benchmarks. The final full-run attempt, V7, finished
with a retained partial evidence inventory, **not a passing qualification**.

Final offline checks passed: 966 research tests (896 passed, 70 platform/prerequisite
skips, 190.950 seconds), all 13 general-discovery preparation tests,
and wheel build / installation / CLI entry-point checks. These do not establish
native macOS or multi-host qualification. The packaging check used a temporary
Python 3.14 virtual environment because the system interpreter had no pip.

Earlier attempts are retained as failures, not successes:

- V1: the root exceeded its short allowance before submitting a final manifest.
  The known-answer root brief was shortened, and the per-node cap became ten
  minutes while keeping the total allocation at thirty minutes.
- V2: four newly migrated authentication slots had nonprivate lease-lock files
  and were rejected before model execution. Their permissions were corrected;
  ordinary preflight now rejects this condition before starting a campaign.
- V3: all eight branches launched, but small model-suggested output budgets
  left no room after reserving the mandatory execution observation. The
  projector now keeps the operator's output allowance, even when accepting
  shorter time/tool hints. A real-envelope regression covers the failure.
- V4: all eight known constructions passed an independent finite partition
  check; three exact cross-branch reuses and a completed join were retained.
  However, seven research nodes timed out during handoff, some accumulators
  missed their cutoff, and the editor was incomplete. The final inventory was
  exported, but this is not a passed qualification. Tool logs showed avoidable
  path discovery / input auditing during short finalization windows. Workers
  now receive direct helper/emitter paths; convergence finalizers retain the
  output boundary but use a submission-only brief instead of restarting the
  full research instructions. Ordinary successful submission is still required;
  interrupted files are not silently accepted.
- V5: rolling synthesis and both joins finished, and no research or accumulator
  timed out. Four research attempts and three accumulators failed with the
  provider's HTTP 503 reconnect notices followed by an exact model-capacity
  failure. The existing bounded capacity retry now recognizes this combination;
  all four retained research streams were replayed against the corrected
  classifier, alongside a same-workspace retry regression. The editor submitted
  a checked manifest and known answers, but its readable output was an unfinished
  coverage scaffold. The exporter now treats explicit draft/in-progress findings
  as incomplete, and the live assessor also requires mathematical report content.
  Finalizers distinguish a substantive partial report from a bootstrap placeholder.
- V6 was stopped early to include the report-completeness correction. It is not
  a completed qualification or a scored mathematical experiment.
- V7: 25 materialized nodes, 24 terminal research nodes, 23 accepted research
  packets (22 progress and one honest blocked result), eight peak research
  leases, eight exact-source cross-branch reuse records, five completed joins,
  and one completed rolling theorem package. Every activation bound its memory
  snapshot, and optional notebook annotations had no validation errors. All
  eight explicit finite constructions passed an independent partition check
  (exact edge coverage, acyclicity, degree at most two and matching elementary
  lower bounds). The rolling package contains correct written path/cycle/star
  formulas and the disjoint-component maximum rule; these are known facts,
  not new linear-arboricity results or Lean-certified general theorems.

V7 also exposed limits that must not be hidden by those useful outputs. One join
was admitted with only seconds of research time left and timed out at handoff;
the second rolling package was not executed. Six of eight accumulators completed,
but two accumulators and the editor exceeded their consolidation cutoffs. All
33 retained execution observations used `gpt-6.1-sol` / `xhigh`: 29 succeeded,
four timed out. No provider-capacity failure was recorded in this repeat. The
launcher finalized and exported its inventory, but the editorial report was
incomplete. V7's findings digest is
`sha256:6403b5bf9038ac84517d78ca465a8556f99b74c471bc4fea3a2007b8177316a9`.

Changes after V7's source freeze are tested separately, never retroactively
counted as part of that run. New activation now closes shortly before research
cutoff without shortening active leases; its deterministic regression retains
the pending frontier. The packet template now leaves shorter budget hints
opt-in. Consolidation receives a bounded, readable mathematical dossier of the
supplied claims/proofs, explicit omissions, and a short submission guide; the
full structured evidence remains available. This addresses the observed time
spent unpacking JSON and inspecting emitter implementation. The worker's output
boundary and normal successful-submission requirement are unchanged.

The targeted V8 replay used the saved V7 evidence, not fresh discovery. Both
previously failed accumulators completed with accepted substantive reports in
325 and 353 seconds. Its editor still timed out: a model-written metadata script
assumed a string was an object, and its late submission used invalid uppercase
claim IDs. The short guide now specifies the ID syntax. The finalizer also
recognizes the compact consolidation prompt boundary, so it no longer restarts
the full dossier review when only submission is left. A regression checks that
the ordinary output/security boundary is retained. The editor-only V9 replay
still exceeded its eight-minute allowance. It also exposed a replay-harness
mismatch: the two replacement result records lacked the `terminal_digest`
normally supplied by `DeadlineCampaign`, and included extraneous replay telemetry.
The harness now supplies the normal record shape with real terminal identities;
the original artifacts and failed receipts are unchanged. V10 was an isolated
editor replay with a twelve-minute cap, not a new discovery run. It passed in
473.983 seconds (about 7m 54s), using the original six completed accumulators
and the two successful V8 replacements. Its ordinary checked submission
preserved the exact known answers and a substantive mathematical report.

The report was also read, not merely checked for filenames: it states the
path, cycle and star linear-arboricity formulas with the correct degenerate
cases, supplies upper/lower-bound arguments, and proves the maximum-over-
components rule. It separates historical finite checks from checks performed
by the editor and identifies coverage gaps. These remain elementary known
results, not a novel theorem or formal certification. The final report digest is
`sha256:0963fac20e164c8c9268780b1199caac269b744198cdcb4d2736f4dca7b3731b`.

Two final corrections were checked offline after the replay's source freeze.
Accumulator/editor actions now use their entire bounded reporting allowance
without the research node's 20% soft-restart split; deterministic tests cover
both normal submission and hard-timeout rejection. The replay itself completed
in one invocation under its larger allowance, so it did not exercise this new
branch. Network memory archives now explicitly stay within 8 MiB (the shared
CAS accepts 16-MiB objects); omitted artifact identities remain addressable
through ordinary dependency successors. Local archives retain their 24-MiB
bound. The memory tests are included in the normal adaptive test lane.

These replays cannot convert V7 into a clean 30-minute campaign. V8/V9 use
eight-minute node allowances and V10 uses twelve minutes, all with the same
Sol/xhigh model; the editor therefore has a longer allowance than in V7.
This is not an isolated measurement
of the prompt's effect. This separately tests consolidation; it is not an
eight-way consolidation load test or a 6–24-hour reliability result. V7 used
3 GiB per node under the existing 48-GiB adaptive slice, not the planned
80-GiB aggregate research allocation.

At the end of the October 13 work, the qualification jobs and their worker scopes were no longer running;
the final editor broker has zero pending or leased work. Evidence is retained
privately, including the failures. No long scored benchmark was launched.
This is engineering evidence after fixes, not an estimate of failure frequency
or an isolated comparison of the changes' effects. A fresh all-stages-passing
eight-worker campaign on the final revision remains a gate before a long scored
benchmark; the staged replays are not a substitute for that claim.

## Final-revision convergence qualification, October 14

A fresh eight-worker campaign on the final revision **passed all 16 qualification
checks** on the Vultr host before the Leech benchmark launch. This used a
45-minute total cap, a 30-minute synthesis reserve and ten-minute node caps,
with `gpt-6.1-sol` / `xhigh`, 10 GiB per node and the 80-GiB adaptive slice.
It is not a retroactive pass for the earlier 30-minute condition.

The campaign retained 27 terminal research nodes: 26 progress and one honest
blocked result, with no failed research nodes. All 27 activations bound a
campaign-memory snapshot. The assessor found eight exact-source cross-branch
reuse records, a completed cross-branch join, structured claim annotations and
eight simultaneous research leases. All eight accumulators completed before
the editor; the editor submitted a substantive report and the exact known
answers. The launcher finalized successfully, exported its evidence inventory,
and left no pending or leased broker work.

The report was read as well as mechanically checked. It gives the path, cycle
and star formulas, a correct written proof of the finite-forest formula, the
disjoint-component maximum rule, and a concrete K5 counterexample to an
overgeneralization. It distinguishes inherited computations from the editor's
own finite witness checks and records the blocked comparison. These are known
results, not novel discoveries or Lean-certified graph theorems. The findings
digest is
`sha256:0eb76bab7bccacfc683546db16c876a0488922d36bc80ec0b6ec87fe51670333`.

The independent vanilla-control preflight also passed: actual Sol/xhigh model
execution, ordinary mathematical tools, internet access, CPU allocation, and
separation from adaptive artifacts. The paired Leech benchmark was then launched
on October 14 at 00:42 UTC with a frozen source/package manifest and resource
sampling. Its condition is recorded in
[the Leech protocol](../leech_trees_2026_10_14/protocol.json).
Six focused checker/control tests and the thirteen general-discovery preparation
tests passed. This short qualification closes the fresh full-pipeline launch
gate; it is not a 12-hour soak result or a guarantee against provider/quota faults.
