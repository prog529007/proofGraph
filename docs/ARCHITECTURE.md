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

### Campaign memory and convergence

New adaptive campaigns use the pinned `convergence/1` scheduler. Every activated
node receives an immutable campaign-local index of completed claims, exact proof
versions, blockers, citations, and submitted artifacts. A searchable, digest-bound
archive supplies exact bytes without inserting the whole history into the prompt.
The worker prompt includes ready-to-use memory and packet-emitter paths; workers
need not rediscover the runner's input layout or repeat its digest checks.
Workers can request dependency successors using completed unrelated branches.
Restart reuses the original activation snapshot; no information crosses benchmark
arms. Transfer bounds (1,024 indexed nodes, 4 MiB index, 24 MiB local archive /
8 MiB network archive) are explicit;
omitted artifacts can be requested through exact source dependencies.

An additional lease-scoped inbox can deliver relevant completed findings to an
already running researcher. Its immutable snapshots and evidence are retained
separately from activation inputs, with delivery (not read) receipts. Polling
failure does not stop the node. No model receives coordinator credentials, and
no update changes packet input identities or crosses a campaign boundary.

Optional discovery notebooks record hypotheses, evidence, exact-version proof
dependencies, reproduction instructions, consequential gaps, superseded versions,
and version-specific review results. Refutations and incomplete dependencies
propagate to downstream claims; supersession does not silently repair old clients. These remain
worker reports, not mathematical certification. The scheduler favors gap closing
and important claims, deprioritizes unchanged reviews, and uses work-conserving
research/validation/integration/alternative lanes. At eight workers, at most two
validation jobs are preferred while other work is ready; spare capacity is not
held idle. Periodic synthesis at eligible eight-packet milestones maintains
theorem packages before deadline consolidation. Inconclusive packets can retain
useful successors without being relabeled as successful proofs.
Root/integration notebooks can choose two shared proof targets. Their exact
versioned obligations guide scheduling, with a preference for unassigned gaps
and preservation of independent attacks. The initial parallel scoping node is
asked to open useful branches promptly; this is not a reduced tool/model budget
or a hard startup timeout. See [proof collaboration](PROOF_PACKAGES.md#earlier-collaboration-and-an-active-proof-plan)
for the optional annotations and inbox limits.
Deadline accumulators and editors get a math-first preview plus separate exact
source-evidence bundles, not just summaries of summaries. Proof text precedes
bulk logs; all bounded-transfer omissions remain explicit. Finalization exports
a portable [proof dossier](PROOF_PACKAGES.md) with versioned dependencies, original
artifacts, counterevidence and structural completeness indicators. These do not
certify mathematical correctness. Their shorter role-specific prompt preserves the normal
output/security boundary and focuses on producing a substantive report.
Successor templates inherit the full operator node allowance by default; a
shorter focused task budget is opt-in, and cannot enlarge the operator's caps.

## Local and network execution

| Area | Local adaptive launcher | Networked campaign |
| --- | --- | --- |
| State | Durable local journals, broker state, caches and objects | Shared PostgreSQL state and content-addressed objects |
| Scheduling | Deadline/resource-driven exploration; optional explicit node/depth caps | Declared bounded network scheduler |
| Workers | One host, multiple leased researchers | Independently enrolled Linux/macOS workers using HTTPS and mTLS |
| Current graph limits | Up to eight workers; node count and depth can be unlimited within the allocation | At most 100 nodes, eight active nodes, eight approved profiles and 24 hours |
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
