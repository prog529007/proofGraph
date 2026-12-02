# ProofGraph architecture

A campaign starts with a UTF-8 problem brief. Researchers choose what to try
next as they find lemmas, examples, and objections. A coordinator turns those
proposals into runnable work and preserves the history of what each node used.

## Adaptive discovery and causal handoff

A campaign alternates between agent work and deterministic scheduling.

```mermaid
flowchart LR
    Brief[Problem brief] --> Node[Research node]
    Node --> Packet[Packet and saved files]
    Packet --> Scheduler[Coordinator]
    Scheduler --> Successor[Ready successor]
    Successor --> Node
    Packet --> Report[Deadline report and evidence]
```

A node is a bounded investigation. It runs a native Codex or Claude Code session
with the problem, required predecessor results, working files, tools, and
remaining time. Ordinary discovery enables web research and command networking.
The declared model and resource allowances stay fixed for the campaign.

A packet records findings, evidence, and proposed next tasks. The scheduler
checks dependencies, duplicates, budgets, and attempt identities. A proposal
can open an independent branch or wait for several earlier results.

Each handoff names the exact results its successor receives. A continuation can
restore a workspace checkpoint with the scripts and proofs behind a finding. A
join receives the required results of multiple branches and restores at most one
eligible checkpoint as its writable starting point. The researcher reconciles
the other inputs. Original versions, attempts, and objections remain inspectable.

The main components are the [exploration journal](../src/proofgraph_research/adaptive.py),
[node runner](../src/proofgraph_research/adaptive_node_campaign.py),
[packet format](../src/proofgraph_research/adaptive_packet.py), and
[context and checkpoint code](../src/proofgraph_research/adaptive_codex.py).

### Campaign memory and convergence

Ready nodes can learn about work beyond their required predecessors. At
activation, each node gets a searchable snapshot of earlier claims, proof
versions, gaps, and artifacts. The memory tool retrieves files by their exact
digests. Restart reuses the original snapshot. The index covers up to 1,024
nodes and 4 MiB, with up to 24 MiB of archived inputs locally or 8 MiB on the
network. A successor can request omitted artifacts through explicit dependencies.

The live inbox can deliver completed findings to a researcher already working.
Delivery is recorded separately from the activation inputs, which remain fixed.
Researchers decide whether a finding applies. Each campaign has its own memory
and inbox, including when several benchmark arms share the same host.

New runs use the `convergence/1` scheduler. It prioritizes consequential proof
gaps and evidence integration while leaving room for alternative routes. At
eight workers, it prefers at most two validation jobs when other work is ready.
Idle capacity can take additional validation work. Root and integration nodes
can name up to two shared proof targets. Integration tasks at eligible
eight-packet milestones assemble arguments and identify the next gaps.

Optional proof notebooks record exact claim dependencies, counterevidence, and
reproduction instructions. If a lemma is refuted or revised, readers can see
which arguments relied on the earlier version. See [proof collaboration](PROOF_PACKAGES.md)
for the notebook fields, shared proof plans, and inbox limits.

## Local and network execution

| Area | Local adaptive launcher | Networked campaign |
| --- | --- | --- |
| Campaign state | Local journals, broker state, and object files | PostgreSQL journals, broker state, and objects |
| Workers | Up to eight on one host | Independently enrolled hosts using HTTPS and mutual TLS |
| Graph limits | Configurable node count and depth, including unlimited within the campaign budget | At most 100 nodes, eight active nodes, and eight approved execution profiles |
| Campaign clock | Configurable deadline | Fixed 24-hour window |
| Joining | Saved local worker configuration | New workers can enroll under a profile approved at creation |
| Quota-triggered wrap-up | Local login-pool observations | Fixed deadline handoff |
| Large computational certificates | Optional bounded local transport | Standard packets and checkpoints |

One coordinator owns scheduling and journal writes. Workers lease tasks, run
local tools, and keep completions in durable outboxes until the coordinator
imports them. After a lease expires, a task can be attempted again. The
coordinator records attempts separately and recognizes repeated deliveries.

The network store retains journal and broker state as SQLite images in
PostgreSQL. A transaction opens private copies and commits them along with
new objects under the current coordinator lease. It reuses validated images
whose bytes and journal files show no change.

Network workers can use approved platform and model profiles. Checkpoints move
between profiles only under approved directional portability rules. A fresh
campaign is needed to change the approved profiles, source, or tools. See the
[network operations guide](NETWORK_CAMPAIGNS.md) and
[worker profile reference](platforms/NETWORK_RUNTIME_WORKER_PROFILES.md).

## Resource and credential boundaries

Linux workers run under systemd with cgroup v2 memory and task limits. macOS
workers use the native client's command sandbox and a watchdog that samples
memory and process use. Apple Silicon has retained native evidence. Intel
hardware qualification remains outstanding.

Each researcher leases an exclusive sign-in. Credentials stay in private
client state outside the mathematical artifact store. Worker preflight checks
the local tools and execution boundary. Use a short native run to establish
model access and tool operation with the chosen account. See
[local setup and preflight](RUNNING_PROOFGRAPH.md) for host requirements.

## Deadline consolidation and visibility

During the reporting window, the worker pool finishes its handoffs and runs
accumulators and an editor. They receive the original proof evidence alongside
bounded summaries. Finalization saves a portable [proof dossier](PROOF_PACKAGES.md)
with the arguments, their supporting files, disputes, and open obligations.
The source inventory remains available if the editor finishes only part of the
report. The original clock remains in force across restarts. See
[deadlines and account usage](RUNNING_PROOFGRAPH.md#deadlines-and-account-usage).

The explorer shows dependencies, artifacts, worker and host assignments,
failures, and ongoing work. Authenticated controls can defer, release, and
prioritize unstarted nodes. During an experiment, record any steering as part
of the comparison protocol.

## Mathematical acceptance and benchmark scope

Packet acceptance checks structure, evidence identities, and handoff contracts.
An independent checker, mathematical review, or formal proof establishes the
claim itself. The [evidence kernel](../src/proofgraph/) implements exact claim
validation, execution, reproduction, and proof closure. Its specialist verifier
workflows are documented separately. See [verification](verification/README.md).

For example, the [Stahl benchmark](../benchmarks/stahl_k4_2026_10_03/README.md)
uses finite coloring witnesses or LRAT certificates for an exact encoding.
A structural reduction or a general lemma needs its own argument and review.
The [benchmark guide](BENCHMARKS.md) explains how to record the time, resources,
and inference use of each method. PostgreSQL availability and provider access
remain dependencies of a running campaign.
