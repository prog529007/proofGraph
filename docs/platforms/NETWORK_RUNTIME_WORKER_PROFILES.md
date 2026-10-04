# Multiple worker profiles in one network deployment

A deployment can approve up to eight exact execution profiles, including
qualified ARM64 and x86-64 Linux or native macOS workers. Each node pins its worker and checker
identities before its campaign is materialized. The coordinator needs the same
source build and public declarations, without installing worker tools.

The feature was implemented in increments: fixed successor routes; directional
checkpoint contracts and weighted profile pools; then bounded cross-profile
retries with transactional retirement of abandoned tasks. All are opt-in.

## Qualify and approve profiles

Run `proofgraph-network profile` separately on each worker as described in the
[network runbook](../reference/network-runtime-infrastructure.md#owner-deployment). Copy the
private profile files to the owner. The exported declaration includes the
selected `linux-arm64`, `linux-x86_64`, `darwin-arm64`, or `darwin-x86_64` platform and exact tool identities.
Native containment, resource control, compiler, and Lean qualification remain
required on each host. Linux workers retain their sandbox and root-systemd
prerequisites. Native Mac workers use the separately qualified
[macOS campaign backend](NATIVE_MACOS_CAMPAIGNS.md), without root or systemd, with
sampled resource limits. Native Mac network execution has not yet been qualified
with a live model; the network tests use synthetic workers for mixed-platform
handoffs. All network workers currently require open research networking.

For fixed placement, extend the runbook's `create-owner` command with
`--node-worker-profile formalize=/private/x86-profile.json` and
`--max-concurrent 2`, using the ARM64 declaration as `--worker-profile`.
Each `--node-worker-profile KIND=PROFILE_PATH` approves the profile and assigns
that successor kind. Names are node kinds (`formalize`, `verify`), rather than
packet intent names (`formalization`, `critic`). Repeat
`--additional-worker-profile PATH` to approve profiles without assigning a kind.
Conflicting declarations or repeated assignments are rejected before creating
owner state. The root uses the default profile; unmapped kinds inherit their
source. Fixed overrides of `continue_research`, `repair`, and `deepen` are
rejected; those kinds can transfer through a pool and contract.

Use each worker's own profile file with `invite --worker-profile PATH`.
Invitations, certificates, bootstrap records and bundles grant one exact route.
Profiles are operator declarations, not remote attestation. Several independently
enrolled worker processes can share an identical profile.

## Configure pools, checkpoint transfer and retries

`create-owner --routing-plan PATH` reads a private, canonical JSON document with
`profile`, `pools`, `contracts`, and `retry`. Pool members and retry targets name
checker identities from separately approved profiles. Pools require platform
declarations. A kind cannot have both a fixed route and a pool.

This example creates a plan for two qualified profiles. Review both exact
toolchains before approving the two transfer directions. Run it from the source
checkout with `PYTHONPATH=src` and Python 3.14+; edit the private paths as needed.

```python
import json
from pathlib import Path

from proofgraph.canonical import canonical_json_bytes
from proofgraph_research.adaptive import AdaptiveNodeKind
from proofgraph_research.network_placement import (
    NetworkProfilePool, NetworkRetryPolicy, NetworkRoutingPlan,
)
from proofgraph_research.network_pki import write_private_new
from proofgraph_research.network_portability import PortableCheckpointContract

arm = json.loads(Path("/private/arm64-profile.json").read_bytes())["execution"]
x86 = json.loads(Path("/private/x86-profile.json").read_bytes())["execution"]
identities = tuple(sorted((arm["checker_identity_digest"], x86["checker_identity_digest"])))
members = tuple((identity, 1) for identity in identities)
plan = NetworkRoutingPlan(
    pools=(NetworkProfilePool(AdaptiveNodeKind.CONTINUE_RESEARCH, members),
           NetworkProfilePool(AdaptiveNodeKind.FORMALIZE, members)),
    contracts=tuple(PortableCheckpointContract(source, target)
                    for source, target in sorted((identities, identities[::-1]))),
    retry=NetworkRetryPolicy(identities, max_retries=1,
        workspace_mode="portable_checkpoint", retire_after_ms=420_000),
)
write_private_new(Path("/private/routing-plan.json"), canonical_json_bytes(plan.to_dict()))
```

Use the resulting plan in a fresh `create-owner` command. Set
`--worker-profile /private/arm64-profile.json`,
`--additional-worker-profile /private/x86-profile.json`, and
`--routing-plan /private/routing-plan.json`. Replace the runbook's graph-budget
options with `--max-nodes 8 --max-depth 4 --max-children 2 --max-concurrent 2`,
and use `--node-wall-time-ms 300000 --run-wall-time-ms 1800000`.

Set `retry` to JSON `null` to disable replacement attempts. Empty `pools` or
`contracts` arrays disable those mechanisms. A plan must enable at least one
mechanism. Pool weights are integers from 1 to 64; retry bounds are 1 to 3
attempts, subject to the exploration's remaining budget and deadline.

## Placement and checkpoint semantics

Placement prefers profiles with active, credentialed, non-revoked enrolled
workers. Within that group it minimizes `(outstanding nodes + 1) / (active
workers × weight)`, breaking ties by checker digest. Outstanding work includes
unresolved sibling placements. Each enrolled worker process supplies one slot.
These are enrollment and queue observations, not a heartbeat-based host-health
service or automatic architecture benchmark. When all candidates lack active
workers, placement remains deterministic and the assigned work queues.

The coordinator retains a content-addressed receipt containing candidates,
capacity/load observations, weights, chosen profile, checkpoint policy and
prospective node identity. Receipts form a durable chain in the same PostgreSQL
transaction as proposals. Recovery checks the chain, owner policy, complete
proposal inventory, and checkpoint evidence. Changing worker availability does
not reroute an existing node or change sibling dependency identities.

When source and destination profiles match, the existing checked workspace
checkpoint handoff applies. A different profile normally starts fresh, receiving
checked packets and ordinary declared outputs as read-only research inputs.
Automatic cross-profile restore additionally requires a directional contract
for the exact source and destination checker identities. The complete retained
checkpoint must satisfy the contract; files are never silently dropped to make
it pass. Without a transferable checkpoint, a continuation, repair or deepen
pool retains its source profile.

Contracts allow a sorted subset of `.json`, `.lean`, `.md`, `.py`, and `.txt`,
with at most 2 MiB total retained bytes. Certification rejects executable files,
build/cache directories, unsupported extensions, invalid UTF-8, binary control
bytes, and malformed or non-finite JSON. Existing checkpoint inventory, path,
blob digest, size and restore checks also apply. The certificate binds the
validator implementation, contract, source node and terminal, checkpoint
manifest, and destination worker/checker. The destination worker repeats the
checks against its exact inputs before restoring `work/`.

This certifies bounded source/data transport. It does not establish ABI
compatibility, semantic equivalence, or proof authority. Owners approve the
toolchain pair; the destination must execute and check its results anew.
Ordinary declared outputs retain their original provenance and are not covered
by the checkpoint certificate.

## Failure and retry semantics

A broker lease retry retains the original node, work order and exact profile.
The optional cross-profile policy creates a new `continue_research` node after
an operationally failed attempt. It preserves the objective, expected output,
checker capability, requested budget and original prerequisites, and links the
failed attempt as its parent. Its explicit operational retry proposal uses the
failed terminal as evidence; it cannot invent a checked worker packet. Blocked
and exhausted research outcomes are not retried.

Each replacement consumes its own node, depth and resource budget. The retry
chain cannot revisit a profile or exceed `max_retries`. A `fresh` retry starts
without a checkpoint. A `portable_checkpoint` retry uses the latest checked
workspace from the failed attempt or its retained input lineage. If none exists,
it starts fresh; if one exists but no eligible target can accept it, the
coordinator records an empty candidate receipt and stops that retry chain.

Set `retire_after_ms` to recover abandoned or never-claimed tasks. The timeout
starts when the coordinator first observes the published work order and must
allow the node wall-time bound plus the 120-second worker lease. Without this
timeout, the policy only reacts to recorded failed results. Retirement requires
pending work or an expired lease; a valid lease or committed completion wins.
Paused campaigns remain paused; timeout retirement waits for operator resume.
The coordinator closes the original broker work before recording failure, and
late results cannot satisfy the replacement. It commits retirement, the observed
failure and audit together under the PostgreSQL coordinator fence. Missing
worker measurements are explicitly unknown; wall time, tool calls and search
events are charged at their requested limits. This mechanism does not forcibly
interrupt a live lease.

`status` includes approved profiles/platforms, fixed routes, the routing plan,
placement receipts, exact node assignments and retirement audit. The four-active-
node and 100-node deployment bounds still apply.

## Recovery compatibility and validation

Single-profile configuration and deployment records retain their version-1
canonical layouts; fixed multi-profile configurations use version 2. A routing
plan uses configuration version 3, and platform declarations use execution
declaration version 2. Deployment grants continue to enumerate exact routes.
These are new-deployment features: running deployments cannot change routing,
approve profiles, change source builds, or migrate schema during failover.
Requalify workers on this build and create fresh owner and worker state.

`make check-network-runtime` requires real PostgreSQL and rejects skipped tests.
Its tests use mTLS, deterministic packet producers and synthetic distinct
execution identities. They exercise mixed graphs, placement, checkpoint
validation, retry limits, budget exhaustion, retirement rollback, stale results,
tampered recovery evidence, and coordinator replacement. Existing process tests
exercise SIGKILL and durable outbox recovery on a standby. These tests do not
qualify fleet-catalyst's native sandbox or claim a live ARM64/x86-64 model run.

On September 10, 2026, the mandatory 51-test network suite and two additional
weighted-placement cases passed without skips. The 60-test core, broker and
portability regression run passed. Direct adaptive and portability modules on
the ARM64 Linux VM passed 114 tests, with one live-launcher test skipped because
`codex` was absent from that test environment's PATH. The aggregate
`check-adaptive` target is not a passing ARM64 gate: its doctor still requires
the x86-only `linux-sandbox` profile.
