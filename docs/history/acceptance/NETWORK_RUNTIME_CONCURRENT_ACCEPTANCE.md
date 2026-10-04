# Concurrent network runtime acceptance — September 9, 2026

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

Result: **passed on main `6fa3ab0` for a bounded two-VM research canary**.
Two live child workers executed concurrently across coordinator SIGKILL and
standby recovery. All three nodes completed, with one delivery and one
acknowledged completion per work item. An independent replay verified the
checkpoints, actual Lean execution, retained state, and completion records.

The [sanitized acceptance gate](../../evidence/network-runtime-concurrent-2026-09-09.json)
records the successful campaign. One earlier live attempt timed out before
creating children; its failure is retained separately and described below.

The exact source commit was
`6fa3ab0aa6900bdc9cef93ef14ed113cd4cb12bf`, verified against local and remote
`main` before testing. The implementation identity was
`sha256:bc05b45bea1d0602f423adcff0a5d0e10e39891b7e4a598e337cce52c62d19c0`;
the successful configuration identity was
`sha256:9fcc0c6cc2d7fdbfae826807095bc88588a59e7a89f170a1ec6928b74885a724`.
Both guests passed byte-integrity checks for all 1,608 tracked source entries
and credential-free native worker preflight. Their execution profiles matched
and their machine identities differed. Production source remained unchanged.

| Role | Host |
| --- | --- |
| Initial coordinator and loopback UI | Mac host; coordinator process killed during both child executions |
| PostgreSQL, standby, worker A | `proofgraph-adaptive-arm64` ARM64 Linux VM |
| Worker B | `proofgraph-elastic-worker-b` ARM64 Linux VM; enrolled after root completion |

Each guest had 4 vCPUs, 8 GiB RAM, its own Linux filesystem and kernel, and no
shared Mac directory mounts. Transport used pinned HTTPS/mTLS through private
loopback SSH forwards. PostgreSQL remained on VM A throughout. Each worker ran
the normal pinned live model profile through `proofgraph-network worker`.

The fresh campaign allowed three nodes, depth one, two independent children,
and two concurrent nodes. Each node had ten minutes, 32 tool calls, one search
event, 1 MiB of output, 4 GiB hard memory, 3 GiB memory high, zero swap, and 128
processes. The fixed twenty-minute campaign deadline was
`1789000795980` Unix milliseconds, September 9 at 20:39:55.980 EDT.
All work completed in **489.696 seconds**, before that unchanged deadline.
The coordinator lease was eight seconds; worker leases remained 120 seconds.

The root created a checkpoint marker and a distinct retained parent receipt,
then requested critic and formalization children. Each child ran the restored
helper, checked the actual parent bytes, and deliberately held execution for
180 seconds to create an observable failure-injection window. The
formalization child then ran Lean on
`example : (2 : Nat) + 3 = 5 := by decide`, with `import Std`, and ran
`lake --version`; both exited zero. The helper bytes matched the supplied
fixture in every retained checkpoint.

| Node | Worker | Model-boundary wall time | Tool calls | Input / output tokens |
| --- | --- | ---: | ---: | ---: |
| Root | A | 153.430 s | 8 | 237,003 / 4,209 |
| Critic (`verify`) | A | 314.581 s | 11 | 189,158 / 5,484 |
| Formalization | B | 237.778 s | 3 | 105,949 / 2,308 |

All three observations reported success, exit zero, no timeout, and no resource
limit violation. The independent acceptance checks established:

- **171.650 seconds of overlapping child-helper execution.** The observer
  captured two simultaneous leases assigned to different workers and one
  actual helper process in each VM's supervised worker scope.
- **8.359-second failover.** The Mac coordinator received SIGKILL while both
  helpers were running. The Linux standby recovered epoch 2. Both helpers had
  the same PIDs, process start times, cgroups, and execution-window records
  afterward. Host bindings and the absolute deadline survived recovery.
- **Three acknowledged work items, each delivered once in generation one.**
  Worker A completed the root and critic; worker B completed formalization.
  There were no duplicate accepted completions or model retries within this
  successful campaign.
- **Checkpoint handoff and detached replay passed.** All five SQLite images
  passed integrity and foreign-key checks. Replay verified 47 canonical record
  envelopes, 57 ordinary/quarantine object entries representing 36 unique
  digests, and three inline broker envelopes. All three child campaigns were
  complete, with no failed steps or open decisions.
- **Revocation persisted through a further coordinator restart to epoch 3.**
  Both retained worker credentials received HTTP 401. Worker A's outbox held
  two acknowledged completions and B's held one; both had zero pending and
  zero quarantined completions.
- **Account-secret scans found zero matches** in the 54 retained worker-A
  files, 40 worker-B files, and 96 public evidence files inspected by the
  independent audit. Private owner, PKI, enrollment, and database material
  remains excluded from public evidence.

Before live execution, the mandatory real-PostgreSQL network suite passed
**30/30 tests without skips in 13.319 seconds** on this same source. It covered
PostgreSQL transactions, certificates, HTTPS enrollment, and killed-process
recovery. These were local tests; no hosted CI run was triggered.

Preparation initially encountered an almost-full Mac disk, leaving the first
staged guest source incomplete. With the owner's permission, approximately
3 GiB of cached package downloads were cleared. Both sources were freshly
extracted and verified before qualification and model execution. No source
qualification claim relies on the incomplete staging attempt.

The first live campaign, `network-concurrent-20260909-001`, used five-minute
node limits. Its root manually transcribed the fixture, produced a packet,
then timed out while repeatedly checking a trailing-newline mismatch. Its
failed completion was acknowledged once, its worker was revoked, and its
five database images passed independent integrity checks. It never reached
concurrency or failure injection. The successful fresh campaign,
`network-concurrent-20260909-002`, removed the extra blank line from the
supplied fixture and used ten-minute node limits and 180-second child holds.
The failed campaign was not repaired, resumed, or given a longer deadline.
Across both live attempts there were four model executions: one timeout and
three successes. No executor substitute or manual result import was used.

The complete ignored records are under
`runtime/network-concurrent-20260909-001/` and
`runtime/network-concurrent-20260909-002/`. The successful record includes
`acceptance-gate.json`, `events.jsonl`, `concurrent-execution.json`,
`same-processes-after-failover.json`, `before-failover.json`,
`after-failover.json`, `broker-final.json`, `final-status.json`, worker audits,
database images, content-addressed objects, the exact problem fixture, and
the orchestration and independent audit scripts. Guest records use the
corresponding `/root/proofgraph-network-concurrent-20260909-00N/` paths.
Do not publish the private `owner/`, `pki/`, `bundle-*`, or `postgres-dsn` inputs.

All task coordinators, workers, model scopes, and SSH forwards were stopped.
Temporary account-authentication copies were removed, original maintenance
timer states were restored, package audits were clean, and both VMs were shut
down. The original Mac account-authentication file and prior campaign
directories were not modified by the test.

This establishes bounded concurrent execution and process failover across
two VM kernels on one physical Mac. The deliberate holds are a fault-injection
fixture, not a throughput benchmark. Physical-host loss, database outage/HA,
long partitions, and sustained load remain unqualified. The run creates
research evidence and enables no verifier authority.

The subsequent [Mac Studio / fleet-catalyst acceptance record](NETWORK_RUNTIME_FLEET_ACCEPTANCE.md)
adds a coordinator network partition and reconnection across two physical hosts.
Both execution workers and PostgreSQL remained on the Mac in that test.
