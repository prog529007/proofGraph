# Multiple worker profiles in one network deployment

The first increment supports owner-declared routing among up to eight exact
execution profiles. A deployment can include qualified ARM64 and x86-64 Linux
workers, or workers whose tools or installation paths differ. Each node pins
one profile before its campaign is materialized. The coordinator requires the
same source build and the public declarations, without installing worker tools.

## Configure a new deployment

Run `proofgraph-network profile` separately on each worker as described in the
[network runbook](network-runtime-infrastructure.md#owner-deployment). Copy the
private public-profile files to the owner. Native containment, resource control,
compiler, and Lean qualification remain required on each host. Mixed profiles
do not remove a host's sandbox or root-systemd prerequisites; native macOS
workers remain unsupported by this Linux execution path.

For the runbook's `create-owner` command, use the ARM64 declaration as
`--worker-profile /private/arm64-profile.json` and add:

```sh
--node-worker-profile formalize=/private/x86-profile.json \
--node-worker-profile verify=/private/arm64-profile.json \
--max-concurrent 2
```

Each `--node-worker-profile KIND=PROFILE_PATH` both approves that exact profile
and assigns that successor node kind. The names are node kinds (`formalize`,
`verify`), rather than packet intent names (`formalization`, `critic`). Repeat
`--additional-worker-profile PATH` to approve profiles without assigning a kind.
Repeating a profile for different kinds is allowed; conflicting declarations
or repeated assignments of a kind are rejected before creating owner state.

The example policy is:

| Node | Assigned profile |
| --- | --- |
| Root | Default ARM64 profile |
| Formalize | Approved x86-64 profile |
| Verify, including a critic intent | Default ARM64 profile |
| Other successor kinds | Source node's profile |
| Continue research, repair, deepen | Always source node's profile; overrides rejected |

Use each worker's own profile file with `invite --worker-profile PATH`.
Invitations, certificates, bootstrap records and bundles grant one exact
worker/checker route. An approved profile does not grant other workers access
to its tasks. Profile files are operator declarations, not remote attestation.
Several independently enrolled workers can share an identical profile.

## Execution and recovery semantics

Routing is part of the immutable expansion policy. It is applied before node
identities and sibling dependency identities are calculated. Broker delivery,
checker selection, result provenance, completion replay and recovery retain
that assignment. Recovery validates materialized nodes against the same owner
policy. If no worker can execute a node's profile, that work waits for an
eligible worker within the existing bounded run; it does not switch profiles.

When a child's profile matches its source, the existing checked workspace
checkpoint handoff applies. When the profile differs, the child starts with a
fresh workspace. Its digest-bound context explicitly records the source and
target checker identities and the fresh-workspace policy. It receives retained
research packets and ordinary declared outputs as read-only inputs. The source
checkpoint manifest and checkpoint blobs are excluded from automatic handoff.
Ordinary outputs keep their original provenance; supplying them as inputs does
not certify that source binaries or source code are portable.

`status` includes `execution_routing`: approved routes, successor-kind rules,
and the exact worker/checker assignment of every materialized node. The usual
four-active-node and 100-node deployment bounds still apply.

Single-profile configurations and deployment records retain their version-1
canonical layouts. Multiple profiles use version 2. This is a new-deployment
feature: running deployments cannot change routing, approve another profile,
change source builds, or migrate schema during failover. Requalify workers on
the new build and create fresh owner and worker state.

## Validation and subsequent increments

`make check-network-runtime` now includes real PostgreSQL and mTLS tests for a
mixed five-node graph, fresh versus restored workspaces, inherited continuation
profiles, sibling dependencies, unavailable profiles, unauthorized routes and
completions, lease redelivery, and SIGKILL/outbox recovery on a standby. The
expanded 38-test network suite passed on September 10, 2026, without skips.
The relevant adaptive regression modules passed 107 tests on the ARM64 Linux
VM, with one live-launcher test skipped because `codex` was absent from that
test environment's PATH. The aggregate `check-adaptive` target stops at its
x86-only `linux-sandbox` doctor requirement on ARM64; it was not a passing gate.
The [profile tests](../tests/test_research_network_profiles.py) use deterministic
packet producers and synthetic distinct execution identities. They do not
claim a live ARM64/x86-64 model run or qualify fleet-catalyst's native sandbox.

Cross-profile retry, restoring a checkpoint under a different profile,
architecture-aware load balancing, and portable checkpoint certification are
subsequent increments. They require an explicit compatibility contract before
an already-assigned task can migrate between profiles.
