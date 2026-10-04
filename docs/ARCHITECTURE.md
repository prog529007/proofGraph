# Current ProofGraph architecture

ProofGraph runs mathematical discovery as an adaptive graph of research agents.
The research system generates and connects new work from checked predecessor
outputs; it is not a fixed list of prewritten subtasks. Independent mathematical
validation is a separate layer. This page describes mainline, not the original
phase plan or the results of a particular campaign.

## Adaptive discovery and causal handoff

A UTF-8 problem brief starts an immutable exploration graph. Research packets
can propose proof attempts, counterexample searches, computations, formalization,
critics, repairs, continuations or synthesis. The scheduler checks dependencies,
duplicate proposals, admission limits and attempt identities before allocating
work. A proposal does not become a theorem just because it becomes a node.

Each activated node owns a separately leased research campaign. A native Codex
or Claude Code client receives the question, graph context, predecessor evidence,
available tools and remaining time. Ordinary discovery permits web research and
command networking. Tool access is bounded by the declared execution/resource
envelope, not by a prescribed mathematical strategy; there is no silent model
downgrade.

The runner retains structured packets and content-addressed workspace
checkpoints. Successors receive dependency-bound evidence and eligible workspaces,
so they can continue computations and arguments instead of starting from a final
paragraph alone. Joins consume multiple predecessor results. Research acceptance
checks packet structure, identities and handoff contracts; it does not establish
the mathematical assertions in a packet.

The implementation is in [the research package](../src/proofgraph_research/),
especially [exploration](../src/proofgraph_research/adaptive.py),
[node execution](../src/proofgraph_research/adaptive_node_campaign.py),
[packets](../src/proofgraph_research/adaptive_packet.py) and
[worker context and checkpoints](../src/proofgraph_research/adaptive_codex.py).

## Local and network execution

| Area | Local adaptive launcher | Networked campaign |
| --- | --- | --- |
| State | Durable local journals, broker state, caches and objects | Shared PostgreSQL state and content-addressed objects |
| Scheduling | Deadline/resource-driven exploration; optional explicit node/depth caps | Declared bounded network scheduler |
| Workers | One host, multiple leased researchers | Independently enrolled Linux/macOS workers using HTTPS and mTLS |
| Current graph limits | Node count and depth can be unlimited within the allocation | At most 100 nodes, four active nodes, eight approved profiles and 24 hours |
| Late joining | Use the saved local configuration | Workers may enroll during exploration using an already approved profile |
| Quota-triggered wrap-up | Implemented across the configured login pool | Not aggregated across remote accounts |
| Large certificate retention | Opt-in bounded local channel and experiment reconstruction | Large-object upload through that channel is not implemented |

Leases, completion outboxes and coordinator fencing keep concurrent work and
recovery explicit. Ordinary packets/checkpoints transfer across network hosts.
Cross-profile workspace transfer requires the approved directional portability
contract; a new toolchain or execution profile cannot be added silently to a
running campaign. Source, runtime and identity-bearing options stay fixed.

Use the [local](RUNNING_PROOFGRAPH.md) or [network](NETWORK_CAMPAIGNS.md) runbook.
The [network runtime](../src/proofgraph_research/network_runtime.py) and
[durable store](../src/proofgraph_research/network_store.py) implement shared
campaign ownership; the original fixed-portfolio adapters are not the default
arbitrary-problem discovery path.

## Resource and credential boundaries

Linux workers require root, systemd, cgroup v2 and native Bubblewrap/tool support.
Node memory and task limits are kernel-enforced there. Native macOS workers do
not need a VM or root; they use the client's command sandbox and a descendant
resource watchdog. Sampled macOS limits are not cgroup-equivalent guarantees.
Apple Silicon has retained native evidence; Intel hardware qualification remains
outstanding.

Each concurrent researcher leases independent private login state. The pool
protects refresh persistence and excludes credentials from mathematical artifacts;
it is not a guarantee of provider access or sufficient quota. Command-only
preflight tests local capabilities without making model calls. A short separate
provider/tool canary is still needed before committing substantial compute.

## Deadline consolidation and visibility

Long campaigns reserve the last 10% of their allocation, capped at one hour,
for handoff, parallel accumulation and final synthesis. Workers receive cutoffs
and remaining time. Resume preserves the original deadline. Failed synthesis
still leaves source findings and an explicit coverage record; it does not erase
them or create proof authority. The
[deadline coordinator](../src/proofgraph_research/deadline_campaign.py) and
[synthesis plan](../src/proofgraph_research/deadline_synthesis.py) own this phase.

The explorer shows nodes, dependencies, artifacts, worker/host assignments,
failures and activity. Authenticated controls can defer, release and prioritize
unactivated work. They do not rewrite a running agent's research question.
During a benchmark, observe without steering unless an intervention was
prespecified equally for the methods.

## Mathematical acceptance and benchmark scope

The [evidence kernel](../src/proofgraph/) can admit exact claims under its
validation, execution, reproduction and proof-closure contracts. Its specialist
approval/verification workflows are separate from ordinary research admission.
Experiment graders independently check selected outputs; Lean results,
computational certificates, reviewed arguments and unchecked proposals must be
reported with their actual trust boundaries.

The prepared [Stahl benchmark](../benchmarks/stahl_k4_2026_10_03/README.md)
checks finite colorings or LRAT evidence against a complete root encoding.
Computational UNSAT replay is not a Lean kernel theorem. Structural reductions
and general lemmas need separate mathematical review. Report advances and
refutations individually, not a misleading all-obligations success count.

The first pair matches deadlines and maximum aggregate local resources, not
inference expenditure. It is one prospective case study, not a statistical
systems advantage. A generic cross-campaign theorem-book importer, network large
certificate upload, remote quota-triggered consolidation and production-scale
database availability are not implemented or established by this freeze.
