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
