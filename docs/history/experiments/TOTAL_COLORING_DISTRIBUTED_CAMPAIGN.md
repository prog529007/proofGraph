# Pinned Total Coloring distributed campaign

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

This is the target-owned process driver for the first Total Coloring
theorem-frontier campaign. It freezes one credential-free Codex boundary, the
exact target snapshot, four maximum-degree-six child graphs, their campaign
and payload digests, two live strategies for each model stage, and the
deterministic candidate → handoff → lemma → skeptic route chain before any
process starts.

The deployment uses one fenced coordinator, four persistent pull workers, and
one portfolio UI. Workers 0–1 own the candidate and skeptic routes; workers
2–3 own the deterministic handoff and lemma routes. Thus both causal
boundaries cross authenticated worker principals while retaining two workers
for each role set. All theorem-stage records are authority-inert and negative
or UNSAT authority is disabled.

This four-chain workload is the live promotion gate. Its theorem-scale
successor is frozen separately in the
[`12 → 3 → 1 campaign plan`](TOTAL_COLORING_THEOREM_SCALE_PLAN.md) and launched
with the
[`theorem-scale operator runbook`](THEOREM_SCALE_DISTRIBUTED_CAMPAIGN_RUNBOOK.md).

## Validate the process path without a model

The focused test starts a real loopback coordinator, four worker processes,
and the real portfolio UI. Its injected fixture executor waits for overlapping
candidate leases, then checks that all four campaigns complete the four causal
stages, cross both principal boundaries, reopen from retained state, and leave
no child process behind.

```sh
cd /root/proofgraph
PYTHONPATH=src python3 -m unittest -v \
  tests.test_total_coloring_distributed_campaign
PYTHONPATH=src python3 -O -m unittest -v \
  tests.test_total_coloring_distributed_campaign
```

## Provision, authorize, and run the live promotion campaign

Provision exactly once. The run root is created below
`/root/proofgraph-runs`; owner-only mTLS keys and bearer tokens stay in that
root and never appear in process arguments or the public bootstrap.

```sh
cd /root/proofgraph
PYTHONPATH=src python3 tools/run_total_coloring_distributed_campaign.py \
  provision --run-id <run-id>
PYTHONPATH=src python3 tools/run_live_readiness_canary.py \
  --model gpt-5.6-sol \
  --report /root/proofgraph-runs/<run-id>/live-readiness-reports/readiness-0001.json
PYTHONPATH=src python3 tools/run_total_coloring_distributed_campaign.py \
  authorize \
  --run-root /root/proofgraph-runs/<run-id> \
  --live-readiness-report \
    /root/proofgraph-runs/<run-id>/live-readiness-reports/readiness-0001.json \
  --live-readiness-report-digest <readiness-digest>
PYTHONPATH=src python3 tools/run_total_coloring_distributed_campaign.py \
  run \
  --run-root /root/proofgraph-runs/<run-id> \
  --live-readiness-report-digest <readiness-digest> \
  --live-launch-permit-digest <permit-digest>
```

The canary report is create-once. For a later supervisor generation, write a
fresh uniquely named report and authorize a new digest-named permit; do not
delete or overwrite the earlier evidence. Authorization and every spawned
process revalidate the exact report, permit, model, target, bootstrap, and
clean `/root/proofgraph` commit before worker startup. The report must be less
than 30 minutes old when that generation starts.

The supervisor always uses `/root/proofgraph` as its working directory and
starts the absolute Python executable through absolute `/usr/bin/env` with
`PYTHONPATH=src`. It starts the coordinator, four workers, and UI using only
the run root and worker slot in argv. The live workers load their own
credentials and Codex authentication internally and keep independent
cache/spool/activity paths.

While running, open `http://127.0.0.1:8787/` and use the portfolio selector to
switch among all four child campaigns. Worker progress is relayed into the
shared distributed-activity view.

After a terminal run, verify the durable broker/CAS/journal reconstruction and
the retained authority-inert campaign report:

```sh
PYTHONPATH=src python3 tools/run_total_coloring_distributed_campaign.py \
  reopen --run-root /root/proofgraph-runs/<run-id>
```

Then create and independently restore the target-complete secret-free archive:

```sh
PYTHONPATH=src python3 tools/run_total_coloring_distributed_campaign.py \
  archive \
  --run-root /root/proofgraph-runs/<run-id> \
  --archive-root /root/proofgraph-runs/<run-id>-archive
PYTHONPATH=src python3 tools/run_total_coloring_distributed_campaign.py \
  restore-replay \
  --archive-root /root/proofgraph-runs/<run-id>-archive \
  --restore-root /root/proofgraph-runs/<run-id>-restore \
  --expected-manifest-digest <archive-manifest-digest>
```

The archive index binds the Git commit/tree, target, bootstrap, model boundary,
readiness report, launch permit, clean supervisor generation, terminal report,
and all checked payload chains. Failure campaigns stop promptly on exhausted
or dead-lettered work and retain an authority-inert partial-failure report;
they do not wait for the seven-day outer bound or fabricate a theorem result.
An ordinary operator `SIGINT`/`SIGTERM`, the campaign wall bound, or the outer
supervisor timeout likewise quiesces admission, drains and closes the
coordinator fence, snapshots the exact retained state, and leaves a
restore-replayable authority-inert partial. An uncatchable `SIGKILL`, host
crash, or power loss cannot promise that terminal report and remains an
interrupted run.

The four chains are a distributed promotion canary, not the theorem-scale
workload and not a proof of the general Total Coloring conjecture. The frozen
theorem-scale plan uses separate local-obligation, grouped-synthesis, and
global-reduction waves with exact predecessor imports. Promotion to that plan
requires a successful live canary/archive replay; neither milestone silently
implies mathematical closure. A proof-producing negative route remains a
separate prerequisite before any UNSAT result can carry authority.
