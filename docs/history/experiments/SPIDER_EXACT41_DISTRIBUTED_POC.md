# Exact-41 single-host distributed POC

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

Experiment date: 2026-08-28

Repository checkpoint:
`2ed3911614d3c8dc99f89af0db03e8e40f168f5f`

Status: the same-host, process-split Exact-Spider distributed POC has now been
exercised twice with live model-backed work. V1 successfully exercised the
transport and exact-parity boundaries, but its live Codex calls failed
authentication before doing research. After refreshing the isolated Codex
credential and checking the live boundary, V2 completed every reachable route,
including four authenticated live explorations, two dual-checked candidates,
and two passing Lean leaves. V2 ended honestly inconclusive at the three-leaf
root because the middle leaf remained blocked.

These are research and framework results, not a universal spider theorem,
ProofGraph closure, a multi-host result, or production-readiness evidence.

## Verdict

| Question | V1 | V2 |
| --- | --- | --- |
| Spawned coordinator/worker transport | Pass: four imported and acknowledged completions | Pass: 13 imported and acknowledged completions |
| Exact local shadow parity | Pass | Pass |
| Live model authentication and execution | Fail: two early `401`/expired-token failures | Pass: four Codex runs exited successfully |
| Reachable finite workflow | Stopped at the four-step limit | Complete: `stop_reason=no_actions` |
| Exact selected-instance mathematics | No candidate; one 250,000-node bounded observation | Two graceful labelings with passing Lean leaves; middle leaf remained inconclusive after 20,000,000 DFS visits |
| Root conjunction | Not reached | Inconclusive: `lean-checked`, `blocked`, `lean-checked` |
| Mathematical authority | None | None |
| Multi-host or within-frontier speedup | Not tested | Not tested |

The important distinction is that V1 was not a transport failure. The
distributed system safely carried two failed live executions and two
deterministic outcomes through authenticated HTTP, independent worker stores,
the durable broker, coordinator acceptance, and exact local replay. V2 then
showed that the same route can carry successful model discoveries and Lean
work without changing those authority boundaries.

## Exact mathematical scope

The frozen package is
[`spider_graceful_exact41_fresh_batch2`](../../../problems/spider_graceful_exact41_fresh_batch2/README.md).
It contains an ordered conjunction of these three six-arm spiders:

1. `(2,3,4,6,12,14)`;
2. `(2,2,2,3,4,28)`;
3. `(2,2,5,8,8,16)`.

Each arm tuple sums to 41, so each spider has 42 vertices and 41 edges. A
certificate is a permutation of `0..41` in the deterministic vertex order
whose 41 absolute edge differences are exactly `1..41`.

This selection had already been exercised by the earlier local batch-2
campaign documented in
[`SPIDER_EXACT41_EXPERIMENTS.md`](SPIDER_EXACT41_EXPERIMENTS.md). The
distributed runs were transport and workflow experiments over a useful frozen
problem, not a fresh blinded evaluation. The two positive V2 witnesses are
exact finite results; they do not establish the universal six-arm conjecture,
the three-instance conjunction, or an originality claim.

## Shared distributed shape

Both runs used model `gpt-5.6-sol`, three multiprocessing `spawn` workers, one
fenced coordinator at epoch 1, independent worker caches and durable
completion spools, all 11 Exact-Spider worker/checker routes, a 180-second
lease, a 15-second heartbeat, and at most three deliveries per order. Network
access was enabled at the live boundary. The coordinator and UI used fixed,
nonzero loopback ports; port `0` remained test-only.

Only the coordinator held the research journal and derived graph deltas. Every
worker completion remained authority-inert until the coordinator reconstructed
and checked it. Even after acceptance, both campaigns retained
`authority_effect=none`, `closure_created=false`, and
`authoritative_status_created=false`.

| Setting | V1 | V2 |
| --- | ---: | ---: |
| Classification | `single-host-distributed-exact41-transport-poc-v1` | `single-host-distributed-exact41-full-poc-v2` |
| Campaign step limit | 4 | 32 |
| Inconclusive/failure budget | 4 | 16 |
| DFS node limit per attempt | 250,000 | 10,000,000 |
| Codex wall envelope | 600,000 ms | 600,000 ms |
| Campaign charged-wall limit | 7,200,000 ms | 7,200,000 ms |
| Campaign output limit | 67,108,864 bytes | 67,108,864 bytes |
| Coordinator service | `127.0.0.1:8790` | `127.0.0.1:8791` |
| Recorded UI URL | `http://127.0.0.1:8779/` | `http://127.0.0.1:8780/` |

The coordinator service URLs are historical: each service closed when its
launcher invocation returned. The UI ran in a separate process and its process
record was retained. The recorded URLs are loopback-only and may be stale if
those observer processes have since stopped; their presence is not by itself a
qualitative UI-usability result.

The observer also has two important projection limits. Live activity is
written under the executing worker and is not aggregated into the coordinator
activity feed, so an in-progress Codex action can appear only as leased work
until completion. A lease timestamp in the past is not enough to label a row
operationally expired: once a row is `acknowledged`, its lease fields are
historical delivery evidence. UI `lease_expired` language should be restricted
to currently actionable lease state.

## V1: transport success, live-auth failure

V1 ran from 09:00:01 through 09:00:49 UTC, 48.026 seconds of launcher elapsed
time. Its chronological journal was:

| Ordinal | Consumer | Action | Checked result |
| ---: | --- | --- | --- |
| 0 | worker 002 | live exploration, leaf 0 | Inconclusive: Codex process failed before producing research output |
| 1 | worker 000 | explicit exploration fallback | Completed: bound a null candidate and activated deterministic DFS |
| 2 | worker 001 | bounded DFS, leaf 0 | Inconclusive after exactly 250,000 nodes |
| 3 | worker 002 | live exploration, leaf 1 | Inconclusive: the same early Codex process failure |

Both live receipts had exit code 1, zero tool calls, zero network events, zero
retained output files, and only 1.857 and 1.706 seconds of measured execution.
The canonical campaign telemetry therefore reported
`worker-status:process_failed` and the checker returned
`exact-spider-codex-run-failed-inconclusive`.

A redacted inspection of the retained worker stderr identified the cause as
`401 Unauthorized`: the access token was expired and its refresh token had
already been used. Raw stderr and credential material are deliberately not
copied into this repository. The journal and terminal records independently
prove an early process failure; the more specific authentication diagnosis
comes from that retained operational artifact.

V1 sealed with `stop_reason=step_limit`, four completed steps, three
inconclusive/failed-step counts, 40,510 charged output bytes, and 1,200,271 ms
of charged wall time. The two live failures were each conservatively charged
their full 600,000-ms envelope because peak memory and complete external
telemetry were unmeasured. The 250,000-node DFS result is bounded evidence
only, not search exhaustion or evidence that the first spider is nongraceful.
The four-step limit then prevented the second fallback/DFS and every later
leaf or formal route.

All four broker rows nevertheless reached `acknowledged` at generation 1 with
delivery count 1. The workers exited cleanly with delivery counts `1,1,2`.
The parity shadow reproduced the campaign terminal, every step terminal, all
14 ordinary blobs, and all four quarantine blobs exactly, with no
quarantine-only discrepancy.

## V2: authenticated, workflow-complete run

Before V2, the isolated credential snapshot was refreshed. A retained boundary
probe checked the exact sandbox and Codex initialization surface without
reading credential contents, retaining state, invoking the model, or testing
network reachability. In particular, the shell-visible worker sandbox could
not read the authentication file or ProofGraph state. The probe protected the
filesystem boundary, while the subsequent successful live calls supplied the
actual authentication and network evidence.

V2 ran from 09:25:41 through 09:43:44 UTC, 1,082.801 seconds of launcher
elapsed time. It raised the step limit to 32 and the DFS limit to 10,000,000,
then completed this chronological route:

| Ordinal | Consumer | Action | Checked result |
| ---: | --- | --- | --- |
| 0 | worker 000 | live exploration, leaf 0 | Exact candidate, dual checked |
| 1 | worker 002 | promote leaf-0 candidate | Exact candidate bytes retained and rechecked |
| 2 | worker 001 | prepare leaf-0 Lean goal | Goal and source bound |
| 3 | worker 001 | Lean check leaf 0 | Pass |
| 4 | worker 000 | live exploration, leaf 1 | One-collision near-labeling hint |
| 5 | worker 002 | bounded DFS, leaf 1 | Node limit at 10,000,000 |
| 6 | worker 001 | causal live refinement, leaf 1 | Route-distinct one-collision hint |
| 7 | worker 002 | second bounded DFS, leaf 1 | Node limit at 10,000,000 |
| 8 | worker 001 | live exploration, leaf 2 | Exact candidate, dual checked |
| 9 | worker 002 | promote leaf-2 candidate | Exact candidate bytes retained and rechecked |
| 10 | worker 000 | prepare leaf-2 Lean goal | Goal and source bound |
| 11 | worker 000 | Lean check leaf 2 | Pass |
| 12 | worker 001 | exact root summary | Inconclusive terminal inventory |

The campaign sealed with `stop_reason=no_actions`: 13 steps, three
inconclusive/failed-step counts, 166,563 charged output bytes, and 2,433,291 ms
of charged wall time. Here `failed_steps=3` means the two honest DFS node-limit
outcomes plus the inconclusive root summary. No worker process or transport
delivery failed.

### Exact positive leaves

Leaf 0, `S(2,3,4,6,12,14)`, produced candidate
`sha256:27fc482d2715f5bd08555e5cef3f536b95bfa6a9068e29557861ec0002ed23c2`.
In the package's deterministic vertex order its labels are:

```text
[41,5,28,10,32,27,2,34,7,19,4,37,13,16,26,30,0,15,29,18,9,
 35,6,40,24,17,25,23,1,39,22,21,8,36,11,31,12,33,3,38,20,14]
```

The promotion receipt
`sha256:3a9ef57c6d4c70be21cf85c5e8b547d77779b15f557b0bb06462cd346ddddbcb`
records both primary and independent verification. Checked Lean receipt
`sha256:08e0ad8f2d2767a14d4fe8853b34746ced040524e95b1254c6149da1ba8afd0c`
reports a successful build with no reported axioms for
`ProofGraphSpiderExactBatch.leaf0Graceful`.

Leaf 2, `S(2,2,5,8,8,16)`, produced candidate
`sha256:f0e4e365026044e8a875cd7dfa4632b62e506a94cd867114fc2b85b662fa526a`.
Its deterministic vertex labels are:

```text
[8,31,18,33,11,32,15,24,22,21,13,16,28,14,25,17,23,19,26,10,29,
 9,30,20,27,12,34,7,35,6,36,5,37,4,38,3,39,2,40,1,41,0]
```

Promotion receipt
`sha256:496b142176038e0c56d133614434bb686b560488799a73d93c3eca46f5153cc3`
again records both checks. Checked Lean receipt
`sha256:8fb002dbd36d1f7c06abfd9a7efefd830c95139c96fff45e1699c96c7c3088e4`
reports a successful build with no reported axioms for
`ProofGraphSpiderExactBatch.leaf2Graceful`.

These receipts establish positive finite existential statements for the two
exact package instances. Their graph insertion and Lean checks remain
authority-inert research evidence under this campaign.

### Blocked middle leaf and root

For leaf 1, `S(2,2,2,3,4,28)`, the initial live attempt produced hint
`sha256:0781bef7afb13c90f8c7c65b462a3c9a7f9195d8041ce67a8073598cccb3f3df`,
which misses difference 41 and repeats 10. Its causal refinement produced
route-distinct hint
`sha256:ae3fed75b088c97b6219836c327d6b40714a99b6333442d0a70dcaf9d9f7758f`,
which misses 40 and repeats 3. Each is a complete one-collision permutation,
not a certificate.

The corresponding observations
`sha256:c9a7088a0e062332ba731f3bc36ba8c44022a525c59eb7b78b324d8cf78c2b49`
and
`sha256:acc5eda8982b3fab204b794c6c8811fdfe343d26583981dd8b067bdd2219f18c`
each record `status=node_limit` after exactly 10,000,000 visits. They do not
claim exhaustion, nongracefulness, or a resumable frontier.

Root report
`sha256:0a9fad53395170e2636864b1651d4b4f820c04e0def381f41489fa90a217f7a8`
binds the ordered dispositions `lean-checked`, `blocked`, `lean-checked`, sets
`terminal_inventory_complete=true`, `formal_chain_complete=false`, and
`result=inconclusive`. Assembly, skeptic, and final-proof-audit actions were
correctly unreachable because the middle leaf had no checked certificate.

### Live-node telemetry

The four authenticated Codex runs all exited 0 and retained their declared
memo plus candidate or hint:

| Leaf/pass | Result | Measured wall | Tools | Recorded network events | Input / cached tokens | Output tokens |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| leaf 0 initial | exact candidate | 184,460 ms | 8 | 0 | 204,382 / 171,776 | 3,634 |
| leaf 1 initial | near-labeling | 337,916 ms | 10 | 0 | 301,171 / 241,664 | 4,951 |
| leaf 1 refinement | near-labeling | 227,036 ms | 11 | 0 | 222,208 / 164,864 | 5,290 |
| leaf 2 initial | exact candidate | 206,573 ms | 14 | 0 | 307,925 / 237,824 | 6,921 |

In aggregate this was 955,985 ms of measured model wall time, 43 tool calls,
zero recorded hosted/network events, 1,035,686 input tokens (816,128 cached),
and 20,796 output tokens. Network access was available; a zero counter says
that these runs did not use the metered hosted-search surface, not that the
workers were placed in a network-disabled sandbox or that this field is a
complete egress meter.

## V2 transport and exact parity

The coordinator ran 14 cycles and imported 13 completions. All 13 broker rows
ended `acknowledged`; every row was generation 1 with delivery count 1, and no
row dead-lettered. Workers 000, 001, and 002 completed 4, 5, and 4 deliveries,
respectively, then exited cleanly with code 0. All 13 durable completion
outboxes moved to their acknowledged namespace; no credential or outbox bytes
are reproduced here.

The independent local shadow reproduced:

- the campaign terminal and final frontier;
- all 13 step terminals;
- all 53 ordinary CAS blobs byte-for-byte;
- all 28 quarantine CAS blobs byte-for-byte; and
- an empty quarantine-only difference.

The retained campaign terminal is
`sha256:4463599ec15914de719e52496ec0c4afa5c25b4c5123415504e6f42b1d40de10`
and the final frontier is
`sha256:48389b45c2dc6850580f665b7e1c0d074e00919e6f1e5c5536c2028434bd50d2`.
This is exact acceptance parity for the retained attempts. It is not evidence
of mathematical novelty, deterministic stochastic reruns, restart recovery
during this clean invocation, or multi-host correctness.

## Run-driven tuning conclusions

1. **Keep the conservative accounting, but separate it from elapsed time.**
   V1 took 48.026 seconds yet charged 1,200,271 ms; V2 took 1,082.801 seconds
   yet charged 2,433,291 ms. Each live step was charged its full ten-minute
   envelope because external peak memory remained unmeasured. The UI and
   reports should continue to show both values rather than weakening the
   fail-closed budget rule.
2. **Do a model-backed authentication canary before an expensive campaign.**
   The V2 filesystem/initialization probe intentionally did not invoke the
   model or test network reachability, so it cannot detect an expired token by
   itself. A bounded live response, or an immediately refreshed isolated
   credential followed by such a response, would have prevented V1 from
   spending two campaign decisions on authentication failures.
3. **Size the step limit from the worst reachable route.** Four steps could
   not traverse even two failing leaves. The 32-step V2 limit allowed the
   13-step reachable workflow to close without becoming an unbounded run.
4. **Retain the 180-second lease and 15-second heartbeat for now.** Four live
   actions exceeded the base lease duration, but heartbeats kept every order
   at generation 1. This run supplies no reason to lengthen the lease or
   weaken stale-generation rejection.
5. **Do not interpret three workers as three-way research parallelism.** The
   journal exposes one open decision at a time. The `4,5,4` delivery split and
   substantial idle polling show healthy route competition and failover
   availability, not simultaneous progress on three future nodes. More
   workers become useful for multiple campaigns or explicit child-campaign
   shards, not for accelerating this single frontier under current semantics.
6. **Keep a large deterministic fallback available, but preserve its
   meaning.** V2's two 10,000,000-node traversals finished quickly enough to be
   useful, while remaining explicitly inconclusive. A node limit must never be
   reinterpreted as a negative result.

The clean V2 invocation did not exercise outbox replay, lease expiry,
coordinator restart, or descendant cleanup. Those properties remain supported
by focused injected-restart and process tests described in
[`EXPERIMENTAL_DISTRIBUTED_RUNTIME.md`](../design/EXPERIMENTAL_DISTRIBUTED_RUNTIME.md),
not by this run itself.

## Readiness decision

The single-host distributed POC gate is closed. ProofGraph has now carried a
real model-backed Exact-Spider workflow from fenced coordinator decision,
through spawned workers and authenticated HTTP, to checked candidates,
deterministic Lean execution, coordinator import, terminal graph state, and
byte-exact local shadow parity.

It is reasonable to begin the next private multi-host transport milestone,
provided its scope stays narrow: one authority-owning coordinator, a shared
transactional broker, a shared digest-addressed object service, authenticated
TLS/workload identity, and disposable bounded campaigns. V2 does not justify
a public contributor service, high availability, or a production queue.

A second host alone will not parallelize one campaign. A useful scaling
experiment should either run several independent campaigns through the shared
pool or define explicit child-campaign/lemma shards with a coordinator-owned
join action. Within-campaign action waves remain a separate journal-semantics
design. Exact-Spider is ready for this transport canary; the Cubic adapter's
declared semantic source closure should still be strengthened before Cubic
work is advertised as distributed-capable.

The implementation order should remain explicit: first prove static remote
membership, coordinator authority, and transport security; then design typed
join/drain and credential-enrollment commands; only then add mutating UI
steering over those coordinator-owned commands. Read-only worker-activity
aggregation and lifecycle-correct lease display can improve before steering
without changing that order.

## Retained evidence

The launch host retains the complete V1 and V2 directories under:

```text
/root/proofgraph-runs/spider-exact41-distributed-poc-v1-20260828
/root/proofgraph-runs/spider-exact41-distributed-poc-v2-20260828
```

Because the V2 read-only UI remains live, the launch host also retains
`archival-snapshot-v1/`: owner-only, self-contained online SQLite backups of
the campaign, observation, broker, fence, and parity-shadow databases. This
avoids treating `campaign.sqlite3` alone as complete while terminal pages may
still reside in its WAL. Both backed-up campaign databases are byte-identical
at SHA-256
`b4b19bc3672cf5c7981608463ba946e638fd608bbb49be8536ad5989c6b0aaae`;
all six backups passed SQLite integrity checking and have mode `0600`. The UI
remained healthy after the snapshot.

The report records only non-secret identities and summary-file hashes:

| File | V1 SHA-256 | V2 SHA-256 |
| --- | --- | --- |
| `prepared-locator.json` | `1cd4983ba0a722be7a86266ab0515315cf161270a7252f3dcdaabaf8847d41db` | `e0244509b06b931d54ce60c18364d1fdc3213d4f2fcffcf54df95b665a256834` |
| `distributed-invocation.json` | `013c71bacac0584cbeda4aaa0f9215abe35891d408c2b0fccf908cc22e65a5c8` | `78f53bfd834a6316371bb9b7c26eb646e2321fb98e76eca539618d3bc43b26d9` |
| `distributed-terminal-summary.json` | `c6c9069a6893972935ac68e8d9c1004aa51ee1400c88b493206f36ab33ddc6e4` | `12b6edb0a86accdcfb0073a53236a4e896e107c0ef3cf0426b0d83fe696acc07` |
| `transport-parity.json` | `61f5a95c45730b5365adfd29959e01b9e810dcd9135773e5a1cf4098aa93af14` | `32ec98b7074b55a30a7c255833d61e69b3d833642229af4bd4c1761402f96727` |
| `ui-process.json` | `42ba9706aed71d8d339e7b0fa6eab7d7e9c7d3dae6737c15c733790279f42edb` | `da47341b3aa840a94f29b8ee586c9df84b79e4b6d0ae444c6d7c97d315d0b379` |

V2 additionally retains `live-boundary-probe.json` with SHA-256
`c89efbc8c1fdfc1b40bbb10c13fa9158931f35716094688475ffe9950a0ee395`.
Raw topology, bearer credentials, credential paths, completion outbox
contents, and raw V1 stderr are intentionally excluded from this checked-in
report.

## Explicit nonclaims

These runs do not establish:

- gracefulness of the blocked middle leaf, the three-instance conjunction,
  every exact-41 spider, every six-arm spider, or every tree;
- any finite negative result from a DFS node limit;
- mathematical closure, authoritative status, or a certified ProofGraph
  theorem;
- a fresh blinded or preregistered mathematical evaluation;
- multi-host transport, shared-storage recovery, coordinator failover,
  multi-writer safety, or within-campaign parallelism;
- exactly-once execution or deterministic repetition of model output;
- that the clean V2 run exercised completion replay or crash recovery;
- a production service, public worker enrollment, dynamic joining, steering,
  or a rich collaboration UI; or
- that a recorded loopback UI or historical service URL remains reachable.

What V2 establishes is narrower and useful: the current single-host
distributed control plane can execute a complete reachable live research
workflow, retain honest bounded failures alongside positive checked leaves,
and reproduce coordinator acceptance byte-for-byte without giving transport
or workers mathematical authority.
