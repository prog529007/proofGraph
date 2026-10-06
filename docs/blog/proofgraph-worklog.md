# Building ProofGraph for adaptive mathematical discovery

A worklog on turning a mathematical research session into a graph of agents, computations, objections, and reusable results.

*ProofGraph contributors · Draft for review · October 2026*

> **Draft status:** The mathematical examples and implementation details below come from the project. The benchmark table explicitly marked **ILLUSTRATIVE ONLY** contains fictional numbers for layout and discussion. It is not experimental evidence. We have not established a general performance advantage over a single researcher, and this post does not announce a newly solved conjecture.

A useful mathematical session rarely ends with just an answer. It leaves a construction, a Python script, a lemma that needs a stronger hypothesis, a counterexample to the first version of that lemma, and several questions worth trying next.

Keeping that work in one long conversation is awkward. Splitting it across agents creates a different problem: who gets the counterexample, which version of the lemma are they using, and can the next agent actually run the script?

We started building **ProofGraph** to make this research process explicit. Give it a problem and a time allocation. Capable research agents investigate it, write down what they found, and propose further work. Those proposals become nodes in a graph. Other agents can challenge an argument, pursue an alternative, formalize a result, or combine compatible findings. The graph keeps the dependencies and the files needed to continue.

The central bet is that useful intermediate results should change what the system does next. If an agent finds a missing hypothesis, the next task should address that hypothesis. If two routes meet at the same lemma, we should be able to join them. If a computation rules out a tempting strategy, we should keep the obstruction rather than rediscover it tomorrow.

This post is a worklog of getting that idea into runnable software. The current focus is finite and parameterized graph theory. Along the way, we learned that adding workers is fairly easy; making their work build on itself is the interesting part.

## The proof session that started the project

The motivation came from working with Codex on doubly saturated Ramsey graphs, and later on Seymour's second-neighborhood conjecture. These were human-directed collaborations, before ProofGraph existed as the framework described here.

The Ramsey work led to [An infinite family of doubly saturated R(3,t)-good graphs](https://arxiv.org/abs/2608.06440), by Abhishek Saigal and Akaash R. Parthasarathy. The result constructs a graph on `5t − 10` vertices for every odd `t ≥ 17`. It has no triangles and its largest independent set has `t − 1` vertices. Adding any missing edge creates a triangle; deleting any existing edge permits an independent set of size `t`. The argument and its finite checker are formalized in Lean.

There is an important attribution boundary here: that paper motivated ProofGraph. It is not a benchmark success produced by the current autonomous framework.

What interested us was the shape of the work. An explicit graph suggested local witnesses. Computations helped isolate the difficult part of the independence bound. A uniform argument covered the large parameters, while a finite checker handled the remaining range. Formalization made us revisit the statements and the boundaries between those pieces.

A research system ought to support that mixture. Starting with “please prove this theorem” and grading the final paragraph throws away most of what made the collaboration productive.

## A proof workflow can still fail to explore

Our early implementations put a lot of effort into trustworthy evidence: exact inputs, reproducible checking, immutable records, and an explicit distinction between an attempted proof and an accepted one. That foundation remains useful. It also exposed a trap.

You can build an excellent pipeline for executing a plan without building a system that discovers a better plan.

For example, a workflow might already know that it should search for a graph certificate, pass it to a checker, and then formalize the successful instance. The steps can all run correctly. But if the search discovers an unexpected invariant, nothing in a fixed workflow necessarily follows it. The system is reliable at the task we wrote down, including when that task is no longer the best use of its time.

One early experiment concerned the cubic 3-decomposition conjecture: partition the edges of a connected cubic graph into a spanning tree, a matching, and vertex-disjoint cycles. The finite campaign worked on specified graphs, not the universal conjecture. It made causal handoff concrete: an exploration stage could produce an exact candidate that a later stage checked, without silently replacing it with a different solver's answer. That was useful engineering progress. It was still a largely prescribed route.

The adaptive update changed who supplies the next question. A node can now return something like:

```text
Finding:
  The reduction works when these two boundary vertices are distinct.

Obstruction:
  They can coincide in an admissible ambient graph.

Proposed next work:
  1. Critic: check whether the proof uses distinctness elsewhere.
  2. Counterexample search: realize the coincident boundary case.
  3. Repair: try a larger patch after the critic and search finish.
```

The framework did not prewrite those mathematical tasks. The research result generated them.

## What a node actually does

A research node is a substantial native coding-agent session, not a short prompt that asks for one sentence of mathematical advice.

Ordinary discovery has internet access. Agents can read papers, run shell commands, write Python, use SAT solvers, invoke Lean, and compile native programs. We do not want a researcher that can suggest an experiment but cannot run it, or one that must invent a literature summary because browsing was disabled. The selected model and reasoning profile are explicit; the runner does not silently downgrade a difficult node.

This freedom concerns the research strategy and the available tools. Execution still has a declared envelope: time, memory, processes, tool calls, and output. The trusted native client receives its leased login, but model-launched commands cannot read authentication or coordinator state. The agent cannot secretly spawn a second fleet of researchers. Parallel research belongs in the graph, where we can inspect and account for it.

The normal node ceiling is 90 minutes. That is enough to do something more substantial than generate a list of ideas, while still giving the framework opportunities to receive results and redirect later work. Longer intellectual continuity comes from successor sessions and saved artifacts, not an assumption that one model invocation will last all day.

At activation, a node receives the original problem, its specific objective, its output contract, and the declared predecessor results. It sees relevant context, not an unlimited dump of every conversation in the campaign. Its output is a structured research packet, plus declared artifacts and an eligible workspace checkpoint.

The packet says what the agent claims, what it checked, where the evidence lives, what remains unresolved, and which tasks it proposes next. Claims in that packet can be wrong. Accepting the packet means that it satisfies the research handoff contract; it does not make the claims true.

That distinction is what lets the system retain an objection, a failed strategy, or a conjectural lemma without presenting any of them as a proof.

## Growing the research graph

The coordinator turns completed packets into new work. In simplified pseudocode, the research phase looks like this:

```python
while research_time_remains():
    for result in newly_completed_nodes():
        packet = check_handoff_contract(result)
        for proposal in packet.successor_intents:
            admit_or_record_rejection(proposal, source=result)

    ready = nodes_with_satisfied_dependencies()
    launch_into_available_slots(rank(ready))
```

The real implementation adds journals, leases, immutable identities, resource admission, replay, and deadline phases. The small loop captures the division of labor: agents propose mathematical directions; deterministic infrastructure decides whether a proposal can run.

![A schematic research graph branching into a proof attempt, computation, and literature task, with a critic generating a repair and a join waiting for compatible findings.](assets/research-graph.svg)

*Schematic, not a measured campaign trace. Solid arrows show dependencies. A repair can depend on both the original attempt and the critic that found its flaw.*

A proposed node and a runnable node are different things. A join can be written down before both of its inputs have finished. It must wait until the exact prerequisite results exist. Once activated, it is bound to those results, rather than whatever happens to be the latest version of a file on a worker.

The graph is a directed acyclic graph, but research can revisit a question. A repair is a new node with a new dependency on the failed version and its critique; it does not edit history into a cycle. We want to know which argument failed, not just see the corrected argument after the fact.

We also learned that an adaptive graph can spend all its capacity generating first-generation ideas. If every root-level branch is attractive, the follow-up that actually uses a discovery can wait behind another round of fresh starts.

The deadline-governed local scheduler therefore protects a **causal lane**. When deeper work or an explicit continuation is ready and none is active, it gets the next free slot. Remaining slots follow the ordinary priority queue. This is not a permanently reserved worker: unused causal capacity is immediately available to other work.

The policy is modest. It does not understand which lemma will unlock the theorem. It just prevents breadth from consuming every opportunity for depth.

Deduplication is similarly conservative. We hash the canonical exact task specification and its prerequisites. Exact duplicates can point to existing work. Two differently phrased questions that happen to be mathematically equivalent will not necessarily be recognized as duplicates. A hash is not a theorem-equivalence oracle.

## Handoff means passing the working material

“Here is the previous agent's conclusion” is an inadequate handoff for most of these tasks.

A successor may need the graph generator, a boundary assignment that breaks the lemma, the current Lean file, and the exact hypotheses under which a computation ran. Asking it to reconstruct those from a summary wastes time and can introduce a different experiment while keeping the old conclusion.

ProofGraph gives artifacts content identities and binds them to the node that produced them. A successor receives declared prerequisite packets and outputs. Where eligible, it also restores a predecessor's working files in a fresh workspace. This lets a repair node change the failing implementation rather than rewrite it from a description.

The workspace has a useful convention:

```text
work/       small source files and state worth continuing
outputs/    declared findings and supporting artifacts
tmp/        downloads, caches, scratch, disposable computations
```

The ordinary checkpoint is deliberately small: up to 48 files, 512 KiB per file, and 2 MiB in total. It is a way to carry working source and compact state, not an archive of every downloaded paper or solver trace. Large proof files use a separate opt-in local evidence channel with its own limits.

A join can read several predecessor packets and artifacts. It does not merge arbitrary filesystems from several agents; at most one eligible checkpoint is restored. If two branches created different `lemma.lean` files, the join has to reconcile them explicitly. Giving that operation a name does not make conflicting workspaces compatible.

This is also why a digest alone is not enough. A hash can identify a counterexample, but it cannot supply the graph's edges to a verifier. The handoff has to make the required bytes available. Missing input stays missing input, even when the report about it sounds convincing.

## A real example from the Wegner campaign

Our current structural-discovery target is square colouring of planar graphs of maximum degree four. The **square** of a graph, written `G²`, connects vertices that are one or two edges apart in `G`. A proper colouring of `G²` therefore gives different colours to every pair within two steps.

The campaign asks for an eleven-colour upper bound for every finite simple planar graph with maximum degree at most four. The benchmark brief starts from the published twelve-colour result and the stronger conjectured nine-colour bound. This is a deliberately intermediate target: useful progress need not settle the whole conjecture. [The twelve-colour paper](https://arxiv.org/abs/2204.05791) supplies the literature baseline.

One plausible route is to assume a smallest counterexample, show that certain local configurations can always be removed and restored, and then prove that a smallest counterexample must contain one of those configurations. The last step is often a discharging argument: redistribute combinatorial charges until the supposedly possible graph is impossible.

Even the local step has a subtlety. Deleting a vertex can remove distance-two conflicts between surviving vertices. A colouring of `(G − v)²` need not be a proper colouring of `G² − v`. A reduction has to preserve those conflicts or recolour the affected vertices when restoring the patch.

### A twelve vertex graph catches a counting error

A draft reduction tried to count how many colours a vertex could see within two steps. Let `A = N_G(v)` be its neighbours, let `e` count edges with both endpoints in `A`, and let `t_z = |N_G(z) ∩ A|` for a vertex outside the closed neighbourhood `N_G[v]`.

The draft's displayed identity effectively said:

```text
Σ_{x ∈ A} deg_G(x) − |N_{G²}(v)|
    = 2e + Σ_{z ∉ N_G[v]} (t_z − 1).
```

The intuition is reasonable: the sum of neighbour degrees counts overlapping two-step paths repeatedly. Edges between neighbours and repeated outside destinations account for the excess.

But the outside sum includes vertices that are not reached at all. For those vertices, `t_z = 0`, and the formula invents a contribution of minus one.

A critic node supplied the cuboctahedron as a counterexample. It is the line graph of the cube, with twelve vertices, each of degree four. At the selected vertex, the neighbour-degree sum is 16 and the square degree is 10, so the left side is 6. There are two edges between neighbours. The outside incidence counts are:

```text
2, 1, 1, 2, 1, 1, 0
```

The erroneous right side is 5. The corrected right side is 6:

```text
Σ_{x ∈ A} deg_G(x) − |N_{G²}(v)|
    = 2e + Σ_{z ∉ N_G[v]} max(t_z − 1, 0).
```

Equivalently, sum only over vertices at distance exactly two from `v`. The counting proof is short. The degree sum counts `|A|` incidences back to `v`, twice each edge within `A`, and `t_z` incidences to each outside vertex. The square neighbourhood contains `A` and exactly those outside vertices with `t_z > 0`. Subtracting gives the corrected identity.

Here is a dependency-free reproduction of the finite check:

```python
cube_edges = [(v, v ^ (1 << b))
              for v in range(8) for b in range(3)
              if v < (v ^ (1 << b))]
G = [{j for j, f in enumerate(cube_edges)
      if i != j and set(edge) & set(f)}
     for i, edge in enumerate(cube_edges)]

v = 0
A = G[v]
square_neighbors = (A | set().union(*(G[x] for x in A))) - {v}
outside = set(range(len(G))) - A - {v}
e = sum(len(G[x] & A) for x in A) // 2
t = [len(G[z] & A) for z in sorted(outside)]

lhs = sum(len(G[x]) for x in A) - len(square_neighbors)
wrong = 2 * e + sum(n - 1 for n in t)
fixed = 2 * e + sum(max(n - 1, 0) for n in t)
print(lhs, wrong, fixed)  # 6 5 6
```

The useful outcome was not merely “critic found a bug.” Its report supplied the witness, repaired the identity, and argued that the associated local reductions still follow after the repair. A downstream node could use the corrected statement instead of abandoning the entire route or copying the incorrect formula.

This is a completed research example, not a claim that those reductions are novel or that the universal theorem has been certified. The critic is an independently run research agent, not a proof kernel. The small calculation above can be checked separately, and the broader graph argument still needs its own review.

### An obstruction to a strategy is not a counterexample to the theorem

Another branch produced a 95-vertex plane graph with an eight-vertex core that could not be restored while its exterior colouring stayed fixed. Every pair of core vertices either conflicted in the source square or had disjoint available lists. The eight vertices therefore needed eight distinct colours, but their lists collectively contained only seven.

That is a useful obstruction. It defeats a particular extension promise.

It does not disprove eleven-colourability. The source graph itself has a square nine-colouring. The universal theorem permits recolouring the exterior; the attempted extension strategy had fixed it.

The next verifier investigated two-colour component swaps, often called Kempe switches. The proposed centre-only strategy was blocked: its critical terminals were connected in every relevant pair of colours. But allowing the exterior to change repaired the same configuration. In one recorded repair, an outside vertex changed from colour 7 to 8, a surviving core vertex changed from 4 to 7, and the centre could then receive colour 4.

The verifier proposed a component-plus-core repair task. A later node derived a conditional criterion for when that repair succeeds, and another node reviewed it. The remaining question is whether some useful component always exists under the required ambient hypotheses, or whether a different reduction is needed.

This is the sort of chain we want the framework to retain:

```text
extension idea → concrete obstruction → independent replay
              → broader repair → conditional lemma → remaining gap
```

The failed idea narrows the next problem. A system that only collects final answers would have difficulty making that chain visible.

## What counts as a proof

There are several different kinds of checking in this project, and combining them into one green “verified” badge would be misleading.

| Record | What it establishes | What it does not establish |
| --- | --- | --- |
| Schema-checked research packet | The report and handoff satisfy their identity and format contracts. | The mathematical claims are correct. |
| Independently replayed finite witness | A specified graph, colouring, list assignment, or certificate passes a stated checker. | A universal theorem over all graphs. |
| Reviewed informal argument | A reviewer has examined the statement and reasoning under specified assumptions. | Kernel certification or guaranteed novelty. |
| Lean theorem | Lean accepts the exact formal statement relative to its imports and assumptions. | That the statement captures the intended theorem, has no remaining hypotheses, or is new. |
| Accepted target certificate | The selected grading or evidence policy accepts its precise target claim. | Broader claims outside that policy or an automatic publication decision. |

SAT illustrates the boundary well. A solver can search for a colouring or return UNSAT. For a positive result, a separate checker can validate the colouring against the graph. For UNSAT, a proof trace such as LRAT can support independent replay. We still have to establish that the encoding represents the mathematical question we intended.

Likewise, checking every member of a finite collection does not by itself prove that the collection covers every possible graph. A structural reduction or a formal bridge has to discharge that coverage obligation.

ProofGraph has a separate evidence and proof-closure kernel for stronger acceptance under explicit policies. Ordinary adaptive research does not automatically invoke every specialist certification workflow. Target-specific benchmark graders replay selected evidence, and the remaining structural claims need mathematical review. A critic's confident prose does not bypass either layer.

This is not an argument against exploratory work. Most useful research is intermediate. We need to keep it without changing its status when it moves between agents.

## The distributed part

The long-term picture is several machines contributing to the same mathematical campaign. One might have a useful native toolchain; another might have memory for a large solver run. They should share results and dependencies rather than run unrelated copies of the root prompt.

We initially described the common pool as “something like a blockchain.” The useful part of that analogy is the chain of dependencies and the ability to reuse a result. The implementation is not a blockchain: it has no mining, tokens, or distributed consensus about mathematical truth.

The current network backend has an authenticated coordinator, independently enrolled workers, and shared PostgreSQL-owned state. Workers pull leased tasks over HTTPS with mutual TLS. They run the same kind of research node locally, retain a completion outbox, and submit outputs for import. The coordinator owns graph expansion.

```text
Linux worker ───┐
               │  HTTPS and mutual TLS
Mac worker ────┼──────────────── coordinator
               │                     │
Linux worker ──┘             PostgreSQL state and objects
```

The database holds durable state images, content-addressed objects, and quarantine objects. State changes commit under a database-clock coordinator term and a deployment-level lock. The bounded journal machinery uses private SQLite images inside those operations; workers are not sharing a live SQLite file across machines.

That is intentionally coarse infrastructure for a small fleet. It makes ownership and recovery explicit without pretending we have already built a high-throughput distributed database.

A lease is permission to perform one task for a bounded period. A worker keeps heartbeating while it works. If completion delivery is interrupted, its durable outbox can resubmit the result. Import is idempotent: replaying the same completion should not create a second accepted node terminal.

There is no guarantee of exactly-once model execution. A sufficiently long partition can expire a lease and lead to another attempt. We must retain attempt identities and costs rather than claim that an expensive external model call was transactionally rolled back.

Workers can join during exploration using an already-approved execution profile. They cannot silently introduce a new compiler or model profile into a frozen campaign. Cross-profile checkpoint transfer also needs an approved directional portability contract. Source and portable data can move; compiled binaries and arbitrary caches are not assumed to work on another architecture.

Linux execution uses Bubblewrap and kernel-enforced cgroup resource limits, with root and systemd requirements. Native macOS execution does not require a VM or root, but its sampled descendant-resource watchdog is not equivalent to Linux cgroups. Apple Silicon has retained native qualification evidence; native Intel Mac qualification remains outstanding.

There is another current limitation worth stating prominently: **the networked adaptive backend is bounded to 100 nodes, four active nodes, eight approved profiles, and at most 24 hours.** The local adaptive launcher can omit node-count and depth ceilings. “Unlimited adaptive discovery” is therefore not an accurate description of today's network backend. Neither mode has unlimited time, memory, or model allowance.

The cloud comparisons discussed below use multiple local workers on each benchmark host. They are not measurements of scaling one campaign across many hosts. That is a separate experiment we still need to do.

## The explorer and the last hour

Once there are dozens of nodes, terminal logs stop being a good interface. The browser explorer shows the research graph, dependencies, artifacts, worker assignments, and activity. We can see a join waiting for a critic, a failed attempt generating a repair, or a fleet member handling a branch.

Authenticated controls can defer, release, or change the priority of unactivated work. They do not rewrite the question of an agent that is already running. During a benchmark we use the UI for observation, not to feed one arm extra mathematical assistance.

The UI has also been a practical debugging tool. A graph full of shallow branches makes scheduling behavior visible. A “completed” node with no usable downstream files exposes a handoff problem. A stale status file after termination must not be mistaken for a live campaign.

Deadlines need a research policy too. Starting a difficult branch with five minutes left may be a worse use of those minutes than organizing what the previous 23 hours found.

Long campaigns reserve the final 10% of their allocation, capped at one hour, for consolidation. For a 24-hour campaign, the normal schedule is:

```text
0h                                               23h              24h
|--------------------- research ------------------|-- consolidation --|
                                                  handoff → accumulate
                                                          → synthesize → export
```

The last hour includes ten minutes for handoff, thirty minutes for accumulation, and roughly twenty minutes for editorial synthesis and export. This is inside the original 24 hours, not a free extra inference window.

Workers receive the remaining time and cutoffs. Evidence accumulators organize related findings on the same worker pool; a final synthesis produces a readable report with source references, contradictions, missing evidence, and unfinished work. The framework saves the source inventory before relying on the fallible synthesis step.

A report is a map of the findings. It is not an extra proof checker. If one branch compiled a theorem with an unproved hypothesis, synthesis must carry that hypothesis forward, not quietly turn it into a solved result.

This orderly deadline path also has limits. A resource guard or integrity failure can stop a run before it reaches consolidation. Graceful shutdown is a behavior to test, not a promise that every possible interruption produces a polished report.

## Comparing against a capable single researcher

Our first question is practical: given a day to work on the same problem, does adaptive collaboration leave us with better mathematical work than one continuing researcher?

The control is deliberately strong. It uses the same native agent, model profile, tools, internet access, packet format, and workspace handoffs. After a checked session, it gets one continuation and chooses its next mathematical steps internally. It is a **single ProofGraph research stream**, not a raw uninterrupted Codex conversation and not an agent forced to repeat its initial plan.

The adaptive arm has up to four simultaneous researchers and can branch, criticize, repair, and join. In the prepared paired configuration, both arms receive 24 hours and equal maximum aggregate local CPU and RAM allocations. The host records actual CPU topology; the allocation keeps SMT siblings together rather than treating arbitrary CPU numbers as independent physical cores.

Equal local allocations do **not** mean equal inference expenditure. Four active agents can consume more model work than one. Remote inference can also leave local CPUs largely idle until a solver or compilation task runs. We record observed usage and its coverage rather than equate “same EC2 resources” with “same model budget.”

For the initial case studies, the inputs, source, model profile, time policy, and checking rules are frozen before launch. Both arms start from the same mathematical material. We keep failed attempts and interventions. If a correctness fix changes the condition, it starts a new labeled experiment; the inconvenient earlier trial does not disappear.

### Illustrative benchmark table for the draft

> **ILLUSTRATIVE ONLY — FICTIONAL DATA.** Every number in this table is a placeholder. Neither these outcomes nor the implied comparison has been measured. Replace the table, the metric definitions, and any surrounding interpretation after completed trials and mathematical review. The rows are not additive scores.

| Outcome after the allocation | Single stream — mock | Adaptive four-worker arm — mock |
| --- | ---: | ---: |
| Research packets completed | MOCK 18 | MOCK 92 |
| Distinct finite certificates independently replayed | MOCK 3 | MOCK 11 |
| Distinct reusable lemmas accepted by mathematical review | MOCK 2 | MOCK 6 |
| Useful negative results accepted by mathematical review | MOCK 1 | MOCK 4 |
| Independently accepted full-target proofs | MOCK 0 | MOCK 0 |
| Observed model input tokens, with complete coverage assumed | MOCK 1.8 million | MOCK 6.4 million |

If real measurements eventually had this shape, the interesting question would be which extra lemmas changed the available proof routes, and whether they justified the extra inference. The difference in packet counts would mostly tell us that four researchers ran more sessions. It would not establish mathematical usefulness.

The evaluation should identify the strongest exact result from each arm, its assumptions, and its evidence. A new general reduction may be more valuable than a large collection of finite cases. A finite obstruction that kills a plausible strategy can be more useful than a familiar lemma restated convincingly. Novelty has to be reviewed against the literature.

Where practicable, reviewers should examine anonymized reports and artifacts before seeing the method labels. Full-target success, checked partial advances, useful failures, known reproductions, and unsupported claims belong in different categories.

One pair also cannot establish a general systems advantage. An obvious next comparator is four independent research streams without cross-branch handoff. If those do just as well, the benefit may be parallelism rather than the graph. Equal-inference-budget comparisons and ablations of checkpoints, critics, and causal scheduling would help separate those effects. These are proposed follow-up studies, not results or additional arms already run.

## What the runs have already taught us

We have actual operational findings even while the mathematical comparison is unfinished. These should not be confused with the fictional table above.

In the October Stahl run, the serial arm hit a 512-task per-node ceiling. On Linux, that limit counts threads as well as processes. A mathematical workload can therefore hit it without launching 512 obvious child commands. The failure was downstream-visible as an invalid research handoff, but kernel logs identified the underlying task-limit rejection. It was not provider capacity or whole-VM RAM exhaustion.

The adaptive arm continued further and then hit a 4 GiB retained-evidence cap after roughly six hours. The disk still had space. Large computational proof artifacts, bounded chunks, reconstructed files, and retained logs all consumed the declared evidence budget. This stopped the trial before final adaptive synthesis and grading.

Those runs cannot be described as successful 24-hour comparisons. They still contain research worth examining, but their outcomes are truncated allocations with explicit failures.

This is a recurring theme in the project: a guard can be sensible for containment and still be badly sized for a legitimate proof search. A four-gigabyte evidence allowance sounds generous until certificates become hundreds of megabytes each. Conversely, removing every limit would make failures harder to control and cloud spending harder to bound. We need representative qualification workloads and honest accounting of what a limit interrupted.

The same applies to handoff budgets. A checkpoint might preserve the solver script while omitting its large proof file. A later verifier needs both the exact formula and the proof bytes. If it only receives a result summary and hashes, no amount of confident reasoning makes that replay possible.

The direction is to remove avoidable execution failures while keeping the research path simple. We do not want to spend months perfecting recovery around an agent that cannot run a standard mathematical workload. We also do not want a polished recovery mechanism to conceal that useful evidence was never retained.

## What we still want to build

The next improvements should help research accumulate, rather than merely make the deployment look more elaborate.

A general **theorem book** is an appealing example. A user could supply previously checked results that might be relevant to a new problem. The agents would know they are available, with their exact statements, assumptions, and evidence, without being required to use them. That could save substantial rederivation. Today we have explicit supplied inputs and target-specific continuations; a generic cross-campaign importer and retrieval system is future work.

We also want better scheduling signals than model priority hints. A branch that unlocks several waiting joins may deserve attention before another attractive independent route. A repeatedly failing hypothesis may deserve an adversarial task. Designing that policy will require outcomes that measure usefulness, not a reward for generating more nodes.

For networked campaigns, removing the current small-fleet bounds will require more than accepting a bigger number in a configuration file. Large-certificate transfer, remote account-usage aggregation, coordinator throughput, database availability, and long partitions all need work and qualification. We should not claim those guarantees from a successful four-worker test.

Interactive steering could eventually stop a live branch and fork a successor with a revised objective. The original question and its findings would remain in the record. The current UI controls only unactivated tasks. The broader feature is attractive for human mathematical collaboration, but it must be kept separate from unassisted benchmark conditions.

And we need to learn when this architecture is the wrong tool. Some proofs depend on one person's sustained conceptual picture. Splitting every tentative observation into a node could make those problems worse. A good system should let a promising line stay with one continuing researcher, even while other workers explore elsewhere.

## Running your own campaign

The [repository](https://github.com/prog529007/proofGraph) includes installation instructions. The current mainline supports local Linux and native macOS campaigns, with the platform qualifications described above, and a separately configured network backend. Before the public release, we will make sure readers can access the source and the pinned version used for this post.

After installing the native tools and authenticating the research client, a one-worker local campaign can look like this:

```sh
proofgraph-adaptive \
  --run-root "$PWD/runtime/my-campaign" \
  --problem /absolute/path/to/problem.txt \
  --workers 1 --max-concurrent 1 \
  --max-nodes unlimited --max-depth unlimited \
  --node-memory-high-bytes 6442450944 \
  --node-memory-bytes 8589934592 --node-swap-bytes 0 \
  --host-memory-reserve-bytes 2147483648 \
  --run-wall-time-ms 86400000 --ui-port 8785
```

This example reserves an 8 GiB node and 2 GiB for the host. It assumes the runbook's prerequisites; on Linux the launcher runs under the root account that owns the tools and login state. Check the guide before copying the command, particularly for ARM64 or several concurrent workers. The native macOS backend has different execution guarantees.

A good problem brief states the exact mathematical target, the known results that can be used, the scope of useful partial progress, and what evidence would support success. “Solve graph colouring” is not much of a research brief. “Find a new eleven-colour reduction for this ambient planar configuration; preserve all distance-two conflicts; report a counterexample to the extension promise if it fails” is actionable.

We currently prefer problems with a tractable interface between computation and proof: explicit graph constructions, finite obstructions, parameterized families, checkable certificates, and structural lemmas whose assumptions can be challenged on small examples. That is a working preference, not a claim that a tournament ranking predicts which open problem will fall.

The [local runbook](https://github.com/prog529007/proofGraph/blob/main/docs/RUNNING_PROOFGRAPH.md), [network runbook](https://github.com/prog529007/proofGraph/blob/main/docs/NETWORK_CAMPAIGNS.md), and [architecture notes](https://github.com/prog529007/proofGraph/blob/main/docs/ARCHITECTURE.md) cover the operational details. A normal local campaign needs one machine; you do not have to assemble a distributed deployment to try the research loop.

## The question we are trying to answer

We began with a proof session that was productive enough to make us want a better way to preserve and extend it. We now have an executable research graph: agents can choose follow-ups, carry artifacts forward, challenge one another, and consolidate what remains at a deadline.

The unresolved question is whether this organization reliably produces better mathematics for the resources it consumes. More branches are not an answer to that question. Neither is a longer final report.

The evidence we want is a corrected argument that another node actually uses, a computation whose certificate survives the handoff, a useful obstruction that changes the search, and eventually a complete proof whose dependencies close. The cuboctahedron example is a small instance of that pattern. The benchmarks should tell us how often it happens and whether the extra coordination is worth it.

That is what we are trying to measure next.

## Sources and further reading

- [ProofGraph source](https://github.com/prog529007/proofGraph) and [current architecture](https://github.com/prog529007/proofGraph/blob/main/docs/ARCHITECTURE.md).
- Saigal and Parthasarathy, [An infinite family of doubly saturated R(3,t)-good graphs](https://arxiv.org/abs/2608.06440). This is the motivating human-directed work, not a result attributed to the autonomous framework.
- Bousquet, de Meyer, Deschamps, and Pierron, [Square coloring planar graphs with automatic discharging](https://arxiv.org/abs/2204.05791). The literature baseline for the structural-discovery example.
- [Research experiments and evaluation](https://github.com/prog529007/proofGraph/blob/main/docs/PROOF_EXPERIMENTS.md), including the distinction between deadline-matched and inference-budget-matched comparisons.

The worklog format was inspired by [Si Boehm's CUDA matmul post](https://siboehm.com/articles/22/CUDA-MMM), [Pranjal Shankhdhar's H100 worklog](https://cudaforfun.substack.com/p/outperforming-cublas-on-h100-a-worklog), and [Patel and colleagues' latency-aware routing article](https://patel-shivam.github.io/papers/latency-routing/). What we wanted to borrow was the willingness to show the intermediate designs, the counterexamples, and the conditions under which a result actually means something.
