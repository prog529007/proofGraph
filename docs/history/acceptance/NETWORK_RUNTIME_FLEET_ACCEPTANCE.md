# Mac Studio / fleet-catalyst network partition acceptance — September 9, 2026

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

Result: **passed on main `6fa3ab0` for cross-machine coordinator failover**.
While two live child workers were executing, the test disconnected fleet's
coordinator from PostgreSQL and its worker endpoints. The Mac standby recovered
epoch 2 in **6.167 seconds**. Both worker processes
continued, and all three nodes completed with one delivery and one acknowledged
completion each. After reconnection, the original fleet process remained fenced.

The [sanitized acceptance gate](../../evidence/network-runtime-fleet-2026-09-09.json)
includes detached state/checkpoint validation and verified cleanup. An earlier
attempt failed in the SSH reconnection harness; that partial result is retained
and described below. Production source was unchanged.

| Role | Physical location |
| --- | --- |
| Initial coordinator | Native x86-64 fleet-catalyst, in a bounded user systemd service |
| Standby and operator | Native ARM64 Mac Studio |
| Worker A and PostgreSQL 16 | Mac Studio's `proofgraph-adaptive-arm64` Linux VM |
| Worker B | Mac Studio's `proofgraph-elastic-worker-b` Linux VM |

This test spans two physical machines for coordination. Both execution workers
remain in separate Linux VMs on the Mac. The fault disconnects the dedicated
test transport; it does not shut down either host. PostgreSQL remains available
to the Mac throughout, and database HA is outside this result.

## Source and bounds

The source was `6fa3ab0aa6900bdc9cef93ef14ed113cd4cb12bf`, checked against
remote main before preparation. All 1,608 tracked entries were byte-verified on
fleet and both VMs. The VMs reused the preserved exact-main source snapshot from
the preceding concurrent test. Each passed fresh native worker preflight without
model credentials; execution profiles matched and machine identities differed.

- Implementation: `sha256:bc05b45bea1d0602f423adcff0a5d0e10e39891b7e4a598e337cce52c62d19c0`.
- Configuration: `sha256:e235ccd05353070f0e120cfdcc54da508bd03ae3afb8a66be78530f03bfe766d`.
- Three nodes, depth one, two children, two concurrent executions, and a fixed
  twenty-minute deadline: `1789003178133` Unix ms (`2026-09-09T21:19:38.133000-04:00`).
- Ten minutes per node, 32 tool calls, one search event, 1 MiB output, 4 GiB hard
  memory, 3 GiB memory high, zero swap, and 128 processes.
- Eight-second coordinator lease; unchanged 120-second worker leases.
- All work completed 442.109 seconds after deployment creation.

Fleet used its existing Python 3.14.7 environment with psycopg 3.3.5 and
cryptography 50.0.1. The mandatory real PostgreSQL/mTLS/process suite passed
30 tests with no skips on fleet in each attempt. No fleet dependencies, system
packages, kernel settings, or security policies changed. No hosted CI ran.

## Observed behavior

The ordinary `proofgraph-network` entry points created the deployment, enrolled
worker A, completed the root, enrolled B afterward, and ran both children. The
root produced a checkpoint marker, a distinct parent receipt, and two successor
intents. The children restored the exact helper and parent bytes. Both deliberately
held their helpers for 180 seconds; the formalization child then ran Lean 4.32.2
on `example : (2 : Nat) + 3 = 5 := by decide` and ran `lake --version`, both with
exit zero. These holds provide an observable fault window, not a speed benchmark.

The observer recorded **153.337 seconds of
overlapping helper execution**, two distinct worker leases, and live helper
processes in the VMs' supervised model scopes. After the test SSH connection was
terminated, the Mac recovered epoch 2. Both helpers retained exactly the same
PIDs, process start ticks, cgroups, and execution-window records across recovery.

The test then reconnected fleet. Four authenticated server responses returned
HTTP 503 with `coordinator_not_active`; connection errors did not count. A fresh
PostgreSQL query from fleet confirmed that its database connection was restored.
The fleet coordinator PID was unchanged, and the Mac retained epoch 2. This
checks that a surviving, reconnected old leader cannot reuse its expired authority.

All three work items were acknowledged in generation one with delivery count
one. The two workers were revoked, the Mac coordinator restarted to epoch 3,
and both retained credentials received HTTP 401. Worker A had two acknowledged
outbox records, B had one, and neither had pending or quarantined completions.
There were no duplicate accepted completions or model retries in this successful
campaign. No executor substitute or manual result import was used.

| Node | Model-boundary wall time | Tool calls | Input / output tokens |
| --- | ---: | ---: | ---: |
| formalize | 276.749 s | 5 | 137,820 / 3,165 |
| root | 113.515 s | 5 | 128,645 / 2,842 |
| verify | 241.030 s | 3 | 111,106 / 2,337 |

Detached validation checked all five SQLite images for integrity and foreign-key
consistency, 47 canonical record envelopes,
57 ordinary/quarantine object entries representing
36 unique digests, and three inline work envelopes.
It replayed the research/adaptive journals and verified the exact checkpoint
helper, marker, parent receipt, actual Lean output, deadline, and observations.
All child campaigns were complete with no failed steps or open decisions.
Account-secret scans of retained worker state and the inspected public evidence
found zero matches. Private owner, PKI, enrollment, and database inputs are
excluded from the published evidence. This creates no verifier authority.

## Transport correction and retained failed attempt

Fleet's SSH server was already known to force reverse TCP forwards onto public
interfaces. The test therefore used a mode-0600 SSH Unix socket in a mode-0700
directory, a bounded relay explicitly bound to `127.0.0.1`, and pinned HTTPS/mTLS
for coordinator traffic. Listener and socket permissions were inspected.

Attempt `network-fleet-20260909-001` passed the 30 network tests and observed
7.269-second takeover with both original child helpers still running. Reconnection
then failed because SSH left the old Unix socket pathname behind. The harness
aborted; its worker-stop wait also expired. The task's model scopes were explicitly
stopped, both workers revoked, five database images retained and verified, all
test listeners closed, temporary credentials removed, and timers restored.
This attempt completed only the root and does not qualify completion or fencing
after reconnection.

The fresh `network-fleet-20260909-002` harness first proved that the old socket
had no listener, removed only that stale task socket, and verified a real database
reconnection before creating a live deployment. It repeated that sequence during
the live fault and required the specific authenticated inactive-coordinator
response. Cleanup also explicitly handles the task's model scopes and bounds
worker service shutdown. No production code or acceptance guard was weakened.
The failed run was not repaired, resumed, or given a longer deadline. Across these
two physical-machine attempts, six model nodes started: three in the aborted
attempt and three in the successful fresh campaign.

## Cleanup and remaining scope

All task coordinators, workers, model scopes, relays, and SSH forwards stopped.
Temporary worker account copies and fleet's temporary owner/database credential
copies were removed. Original package timer states were restored and package
audits were clean. The Mac account-authentication file was preserved. Both VMs
were shut down normally. Ignored evidence remains under
`runtime/network-fleet-20260909-001/` and `runtime/network-fleet-20260909-002/`;
the latter contains the complete harness, snapshots, audits, and acceptance gate.

Running a model worker on fleet still needs a qualified Linux execution
environment: its current Bubblewrap namespace probes fail and this account lacks
the required root systemd access. At this source, main accepted one exact
execution profile per deployment, so the existing ARM64 workers could not share a
deployment with native x86-64 workers. Exact worker-profile routing has since
landed; see [network worker profiles](../../platforms/NETWORK_RUNTIME_WORKER_PROFILES.md). A
native fleet model worker still requires fleet provisioning.

Whole-host shutdown, survival of Mac loss, database outage/HA, partitions beyond
the worker lease, worker-loss reassignment, sustained load, and a native fleet
model worker remain outside this acceptance result.
