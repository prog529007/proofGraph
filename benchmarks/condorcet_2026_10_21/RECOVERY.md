# Condorcet saved state and continuation

All three arms have saved results. Continuing research requires preserving their original directories, not just the hourly checkpoint subdirectories. Hourly checkpoints are bounded audit snapshots rather than full process or machine images.

This note records inspection on October 21, 2026. It does not restart an experiment, reset a clock, alter a live resource allocation, or claim that an interrupted solver can recover unsaved RAM.

## Saved state verified

| Arm | Checkpoints inspected | Latest capture at inspection | Recovery state |
|---|---|---|---|
| proofGraph | Seven hourly captures | October 21, 16:40:35 UTC | Graph journals, content-addressed objects, pending frontier and synthesis state remain present |
| Shared notebook | Seven hourly captures | October 21, 16:40:28 UTC | All eight private workspaces, shared notes and eight exact native conversation histories are present |
| Serial | Five hourly captures and a final capture | October 21, 15:26:45 UTC | Workspace and the exact native conversation history are present after the memory kill |

All saved checkpoint blobs checked on both hosts matched their hashes. The latest proofGraph capture reports complete coverage within its collector scope. The latest shared and serial captures explicitly report omissions due to file size, per-capture byte and scan limits. Their full live directories remain the recovery source for omitted files.

The shared latest capture retained 996 drafts and referenced 1,005 stored blobs totaling 29,359,873 bytes across captures. The serial latest capture retained 1,657 drafts and referenced 1,796 stored blobs totaling 25,165,565 bytes across captures. These are bounded extra copies, not the size of the whole research workspace.

For proofGraph, 928 source objects referenced by the frozen synthesis snapshot were present and hash-correct. Large-evidence capsule completeness was not exhaustively audited by that object check.

Preserve these paths on their current hosts:

- Research host: `/srv/proofgraph/experiments/condorcet-v2-20261021/adaptive`, including journals, objects and worker spools.
- Baseline host: `/srv/shared-codex/condorcet-v2-20261021` and `/srv/vanilla-codex/pgcontrol/condorcet-v2-20261021`.
- Baseline native homes: `/home/pgteam00/.codex` through `/home/pgteam07/.codex`, and `/home/pgcontrol/.codex-condorcet-v2`.
- Private proofGraph auth pool, operator receipts and pinned source installations.

Native homes contain credentials and must remain private. A checkpoint directory by itself is not a portable recovery bundle. Do not delete or rebuild either VM before preserving the full required state.

## Why the serial run failed

Its entire process tree had a hard 12-GiB memory limit. Eight shared researchers collectively had 44 GiB. A serial proof-checking tool was killed by the kernel at the serial cap at 15:26:12 UTC. The baseline service lacked `OOMPolicy=continue`, so systemd stopped the whole service.

ProofGraph's native worker scope explicitly sets `OOMPolicy=continue`. This permits the agent to observe a child tool failure and adjust its work if the agent itself survives. ProofGraph also retains bounded failed-workspace evidence and has durable coordinator recovery. These mechanisms do not automatically increase a memory cap or preserve an arbitrary solver's unsaved in-memory state.

The baseline helper supports explicit same-thread process recovery with `--resume`. It was not deployed with automatic recovery after a whole-service OOM. That was an operational gap in this setup.

A separate lightweight check on the baseline VM used a 96-MiB unit with `OOMPolicy=continue`. A child allocating 160 MiB was killed with signal 9, while its Python supervisor continued and exited successfully. The check changed no live campaign. Its receipt is `/var/lib/proofgraph-preparation/condorcet-v2-20261021/oom-policy-check.json`.

## Resource recommendation before restarting

Retain the existing CPU assignments: ten CPUs for the shared team, four for serial, and two for the host.

Replace the rigid RAM split with a common baseline slice capped at 56 GiB and no swap, leaving the remaining guest RAM for the host. Use soft reclaim thresholds of 40 GiB for the shared team and 16 GiB for serial. Permit either arm to borrow unused space within the common hard cap. Set `OOMPolicy=continue` on both arm services.

This allows serial to use otherwise idle RAM. It still cannot guarantee that every tool will fit when both arms are busy. A new process supervisor should recover a killed agent in its existing conversation, with bounded backoff and the retained deadline. A quota failure must wait for usable allowance rather than spin in a rapid restart loop.

These are proposed continuation settings, not applied live settings. Moving the active shared service into a new slice requires a controlled stop and restart and would terminate its running searches. Apply the change at the continuation boundary, preserving saved outputs first. Record the changed resource condition alongside the interruption.

## What resume means for each arm

**Serial.** Before its original deadline, the operator helper's `serial resume` action reopens the same run and native thread. A killed tool must restart from saved inputs or its own on-disk checkpoint. The helper does not resurrect that tool's RAM.

**Shared notebook.** Before the original deadline, stop the remaining active supervisor cleanly before resuming the team. The existing per-root locks prevent duplicate supervisors. The saved eight worker threads and shared notebook are reused. Workers whose state is completed are skipped. Failed or interrupted researchers continue in their original threads.

**proofGraph.** A normal `--resume` retains the current phase. This run already entered early usage-driven wrap-up, so resume would continue synthesis rather than reopen research. Further research needs an explicit seeded continuation preserving the source graph, claims, pending directions, workspace checkpoints and available large evidence. Do not reset the original graph's phase or rewrite its historical deadline. Keep the operator-assisted synthesis separate from automatic method outputs.

All original deadlines are approximately October 22, 09:40 UTC, or 05:40 Eastern. Baseline recovery currently refuses an expired deadline. Usage resets after that date require a separately recorded continuation clock and corresponding launcher support. They do not require discarding the saved research or starting the native conversations from scratch.

The immediate user requirement is usable account allowance, such as replenished credits or the natural reset. No new device authorization is presently required by the saved login state. After allowance returns, check authentication and available usage, apply and validate the resource and OOM changes, choose the continuation time allowance, then resume each method using its own saved evidence.

