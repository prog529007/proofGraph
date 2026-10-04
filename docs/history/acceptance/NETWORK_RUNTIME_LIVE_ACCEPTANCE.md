# Live network runtime acceptance — September 6, 2026

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

Result: **passed for a bounded two-VM research prototype**. Three real model
executions completed through the new PostgreSQL-backed network runtime, with
late worker enrollment, a coordinator SIGKILL during execution, standby
recovery, cross-worker checkpoint handoff, authenticated steering and
revocation. No executor substitute or manually imported success was used.
This does not qualify physical-host HA, database HA, production throughput,
mixed-version recovery, or any verifier V2 deployment.

## Exact tested build

- Branch: `feat/networked-runtime-infrastructure`.
- Source commit: `42548163be21474d3ec57c9c48faed8af84c05da`.
- Implementation identity:
  `sha256:4bd52c09fdbf703e832a930a795589dd473ea0dc5692b4a51db49d0b797ff5e3`.
- Configuration identity:
  `sha256:61d4b4394c4483fe9fa61f2fead85e5537be8df9dd8286a7d2afca79df135a26`.
- Isolated PostgreSQL namespace: `network-live-002`.

Both guests received an archive of this commit. Production code stayed
unchanged throughout the campaign and subsequent audit. This branch includes
the local `dev/framework-performance` integration through `3cc7737` and the
explicit ARM64 adaptive profile through `d1de35f`. Linux/Darwin verifier V2
qualification and approval remain separate; this run enables no authority.
Existing worktrees, source snapshots and previous campaigns were not upgraded.

## Topology and bounds

| Role | Host | Execution |
| --- | --- | --- |
| Initial coordinator and UI | macOS host | Active until injected SIGKILL |
| PostgreSQL, standby and worker A | `proofgraph-adaptive-arm64` Linux VM | Root node; recovered coordinator |
| Late-enrolled worker B | `proofgraph-elastic-worker-b` Linux VM | Critic and formalization children |

The guests were independent native aarch64 Ubuntu 24.04 kernels, each with
4 vCPUs, 8 GiB RAM and no shared Mac directory mounts. The second guest was
a copy-on-write clone of the stopped dedicated test VM, with a new machine ID
and distinct SSH host keys. Its copied test database and old test credential
directories were removed; the originals in worker A's VM were preserved.
Both guests passed the real containment/compiler/Lean profile preflight with
empty account authentication and zero model calls before authentication was
installed. Their execution profiles matched and their bound host identities
differed.

Worker transport was actual pinned HTTPS/mTLS across private SSH tunnels;
enrollment used the pinned owner/bootstrap API. PostgreSQL 16.15 ran only in
VM A. For this deployment, worker B received a worker bundle, not database or
owner credentials.
The Mac was still the physical host and part of the transport path after its
coordinator process died: this tests process failover across VM boundaries,
not loss of the physical Mac or an entire network host.

The fixed campaign budget was three nodes, depth one, two children, and one
active node at a time. Each node had 300 seconds, 32 tool calls, 4 GiB hard
memory, zero swap and 128 processes. The campaign deadline was unchanged at
`1788742256605` Unix milliseconds (20:50:56.605 EDT / September 7 00:50:56.605
UTC), sixteen minutes after creation. All model work finished before it.
The failure test used an eight-second coordinator lease, not the default
thirty-second lease; worker leases remained 120 seconds.

## Live results

The normal `proofgraph-network worker` CLI ran the pinned live model profile.
The workload deliberately used a finite supplied helper rather than an
open-ended mathematical search. The root emitted actual critic and
formalization successor intents. Both successors checked the restored marker,
unchanged helper and a distinct retained parent receipt. The formalization
child ran Lean on `example : (2 : Nat) + 3 = 5 := by decide` and ran
`lake --version`; both exited zero. This was not a Lake project build or a
new certified theorem.

| Node | Worker | Wall time | Tool calls | Input / output tokens |
| --- | --- | ---: | ---: | ---: |
| Root | A | 49.305 s | 4 | 104,255 / 2,092 |
| Critic (`verify`) | B | 90.468 s | 9 | 244,960 / 3,763 |
| Formalization | B | 39.902 s | 3 | 53,011 / 1,655 |

All three observations reported success, exit zero, no timeout and no resource
limit violation. There were exactly three acknowledged work items, each with
delivery count one and lease generation one: one attributed to A and two to
B. There was no model retry or duplicate terminal. This measured result is
not a general exactly-once invocation guarantee under longer partitions.

The acceptance checks established:

- Worker B enrolled after the root completed, while successor work was
  pending. Both approved hosts appeared in the collaboration API projection.
  Workers did not execute model nodes concurrently.
- Missing and incorrect steering credentials were rejected with HTTP 401.
  An authenticated queued-child priority proposal committed; exact replay
  returned the same decision. The decision survived the crash and subsequent
  clean restarts. This exercised the existing UI API, not a visual browser test.
- The Mac coordinator was SIGKILLed while B's critic was actually executing.
  The standby recovered epoch 4 in **8.169 seconds**. Enrollment and steering
  survived, and B completed the existing generation-one lease through the
  replacement endpoint, then completed the remaining child.
- Both principals were revoked after completion. Their retained real mTLS
  and bearer credentials were rejected with HTTP 401 after coordinator restart.
  A's outbox contained one acknowledged completion and B's contained two;
  both had zero pending and zero quarantined completions.
- A detached replay of retained state passed all five SQLite integrity and
  foreign-key checks, verified 49 canonical record envelopes, 51 ordinary/
  quarantine object entries (33 unique content digests), and three inline
  broker envelopes. Adaptive, research and steering journal replay confirmed
  three completed child campaigns and no open decisions. Checkpoint bytes and
  parent-output bindings were independently verified, not inferred from model
  prose or UI status alone.

## Observer failures and resumptions

This was not a clean first attempt at the test harness. The failed observations
are retained in the evidence rather than omitted:

1. Case `001` stopped before model execution because the observer tried to
   deserialize a WAL-mode SQLite image into an in-memory database. Its reader
   was changed to use a private read-only file snapshot.
2. Case `002` completed its root successfully, but the observer searched for
   an unscoped broker consumer name and incorrectly reported an early exit.
   The exact campaign was resumed, keeping its successful root and deadline.
3. Nullable UI fields were absent rather than explicit JSON nulls. Observer
   indexing failed once after B's enrollment and again during the final audit.
   Typed/optional-field comparisons fixed those read-side assertions.
4. The final probe initially counted only immediate acknowledged-outbox
   children and used the wrong quarantine directory name. It was corrected
   to inspect the actual nested durable-completion layout. The independent
   replay also needed to read broker envelopes from their inline SQLite
   payloads rather than assume duplicate CAS entries.

These were ignored local orchestration/audit-script corrections, not changes
to production code or campaign results. There were no manual result imports,
database repairs, model retries or deadline extensions. Clean restarts account
for epochs 2 and 3 before the injected crash and epochs 5–7 during the later
audit. The actual crash recovery was epoch 4; the final audit snapshot is
epoch 7. Post-run audits made no claims or model calls.

## CI and retained evidence

After the live run, `make check-network-runtime` passed on the exact source
commit above: **30/30 on macOS (13.022 s)** and **30/30 on ARM64 Linux
(9.717 s)**, with no skips. These tests use real PostgreSQL, certificates,
HTTPS and a killed coordinator process. The subsequent full
`make check-portable` run passed on the same source: **1,502 tests in
694.973 seconds, 1,461 passed and 41 environment-specific skips, zero failures**.
Hosted GitHub Actions has not been run; local execution is not a hosted CI
status. The new workflow contains no model/account credentials.

The [sanitized acceptance gate](../../evidence/network-runtime-live-2026-09-06.json)
is committed with this report and matches the independently produced local
gate. The full ignored local record is `runtime/live-multihost-002/`. Start with
`acceptance-gate.json`, then `events.jsonl`, `broker-final.json`,
`before-failover.json`, `after-failover.json`, `final-status.json`,
`steering-applied.json`, `steering-replayed.json`, and the two worker audit
JSON files. It also retains the five database images, CAS inventory/bytes,
worker/coordinator logs, public profiles and Mac CI logs. The Linux network
CI log is retained in `/root/proofgraph-network-live-001/` on VM A. Earlier
failed-case evidence and the deployment-specific observer scripts remain in
`runtime/live-multihost-001/`. These scripts are not a portable CI launcher.

Do not publish `owner/`, `pki/` or `bundle-*` directories: they contain private
test credentials. Account-secret scans found zero matches in either worker's
retained evidence (29 and 53 files) and in the 83 public evidence files checked
by the independent gate. Temporary account-authentication copies were removed
from both VMs; the original Mac authentication was not modified.

Both VMs' original automatic-maintenance timer settings were restored, package
audits were clean, and all task worker/coordinator processes and tunnels were
stopped. Both VMs are shut down and retained for inspection, including the new
copy-on-write worker-B VM. No earlier campaign data was deleted from the
original VM. The expired campaign and revoked worker credentials are retained
as evidence, not left serving as an active deployment.

See the [infrastructure runbook](../../reference/network-runtime-infrastructure.md) for setup
and operational limits. Further qualification must cover concurrent live
workers, separate physical hosts, long partitions, database outage/restore,
and sustained load. Neither this test nor the opt-in runtime authorizes
upgrading ongoing runs in place or enabling verifier V2 authority.
