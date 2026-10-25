# Euler, Ansatz and MATEK: comparison and benchmark preparation

Assessment date: 2026-10-25. Source inspection and installation preparation are
not replicated mathematical results. Reported results below belong to the authors.

The closest competitive baseline to implement next is **MATEK**. Its public code
uses native Codex, exposes its research configuration, and accepts a problem file.
It should be an additional named arm, alongside the eight-session shared notebook
and solo controls. Graph memory by itself is already shared with several systems;
ProofGraph needs measured benefits in convergence, verified mathematics and usable
proof packages to establish an advantage.

## Resolve the Euler name

[Euler: Towards Human-Centered Multi-Agent Mathematical Discovery](https://arxiv.org/abs/2610.19864)
is the October 14 work by Chen et al. Its accepted-fact and research graphs retain
precise assumptions, alternative routes, unsuccessful attempts and evidence. A
human workbench supports object-specific questions, saved team states and branching
from milestones. Its three mathematical case studies include earlier workflows
with human guidance; the paper does not establish a matched autonomous benchmark
win over ProofGraph. This is especially relevant to the user's proposed UI steering
and continuation features. [Paper](https://arxiv.org/html/2610.19864v1),
[public implementation](https://github.com/canghaimeng/Euler).

There is also a distinct August 28 paper,
[EULER: Exploring Underused Links with Evidence-Checked Return](https://arxiv.org/abs/2609.00032),
by Ren. It competes direct and cross-domain routes, admitting a bridge only when
it brings a useful target operation and a checked implication back to the source
problem. It reports 10 proofs, three refutations and 45 partial results from 120
conjectures. Those are author-reported outcomes, not independently replayed here.
Its useful design idea is to judge a change of representation by the operation
it enables and the sound return argument, rather than rewarding novelty of topic.

## Ansatz

[Continual Graph Memory for Mathematical Research Agents](https://arxiv.org/abs/2610.02945)
introduces Ansatz. Workers, a fresh verifier, a route curator and a main agent use
three distinct memories: accepted facts and dependencies, typed exploration, and
cross-project experience. It explicitly controls re-admission when earlier work is
recalled into another problem. The paper reports 10/10 First Proof Second Batch
tasks and four completed open-problem investigations, with qualifications about
verification. These figures should not be compared directly to ProofGraph's
different tasks, budgets and models. [Paper](https://arxiv.org/html/2610.02945v1).

The [public repository](https://github.com/uclanlp/continual-graph-memory) contains
the implementation and experimental materials. Its lesson for ProofGraph is
specific: remembered evidence must be retrievable with its dependency closure,
and route ranking should reflect what the strongest completed work actually
unlocks. In MMS, later ProofGraph nodes could know a result existed while lacking
its decisive certificate bytes; storing another summary would not fix that.

## MATEK: pinned implementation and a fair additional arm

Inspected [MATEK](https://github.com/PhillipKerger/matek-theorem-agent) at commit
`1de478c12f34fc1adea32bbc3f0c5aadadfd6ca5`, version **0.9.0**, MIT license.
The private inspection checkout is `/root/proofgraph-private/matek-review-20261025`.
The canonical paper citation is pending in the repository; do not invent an arXiv
identifier. The installed entry point is `matek_theorem_agent.cli:app`.

Python >=3.11 is required. Runtime dependencies in its pinned `pyproject.toml` are
`openai>=2.20,<3`, `pydantic>=2.8,<3`, `typer>=0.12,<1`, `rich>=13.7,<16`,
`tomli-w>=1.0,<2`, and `platformdirs>=4.2,<5`. Native Codex is its default provider;
research-only execution can omit Lean/Lake and LaTeX. A private virtual environment
was created for inspection, but a paid research call was not made by this review.
[Pinned package metadata](https://github.com/PhillipKerger/matek-theorem-agent/blob/1de478c12f34fc1adea32bbc3f0c5aadadfd6ca5/pyproject.toml).

The current memory contract makes descriptive Markdown notes and links authoritative;
SQLite is a rebuildable view. Worker models emit semantic findings rather than
administrative graph identifiers. A bad relation is retained as an incident instead
of aborting valid research. This differs from ProofGraph's content-addressed,
explicit evidence/broker records and is directly relevant to the MMS operational
failure. It also supports reuse of an existing knowledge graph. [Pinned contract](https://github.com/PhillipKerger/matek-theorem-agent/blob/1de478c12f34fc1adea32bbc3f0c5aadadfd6ca5/GRAPH_ONLY_RESEARCH_STATE.md).

For a matched first comparison, select the Codex backend, set `codex.model` to
`gpt-6.1-sol`, all compared research/audit/coordinator efforts to `xhigh`, and use
flat execution with eight first-level workers and no nested delegation. Keep its
own graph admission and coordination behavior. Default hierarchical settings can
consume a larger agent pool, so an unmodified default would not match eight
ProofGraph workers. Count coordinator/audit calls in inference usage for both.
[Configuration](https://github.com/PhillipKerger/matek-theorem-agent/blob/1de478c12f34fc1adea32bbc3f0c5aadadfd6ca5/matek.example.toml).

The intended commands, from a fresh private Git project with the same problem, are:

```sh
matek init
matek doctor
matek run problem.md --research-only --flat --num-first-level-agents 8 --max-concurrent-agents 8 --time-limit-minutes 540 --no-web-search --dry-run
matek run problem.md --research-only --flat --num-first-level-agents 8 --max-concurrent-agents 8 --time-limit-minutes 540 --no-web-search
```

Confirm the installed CLI's resolved settings and do a short live canary before
counting this as an operational arm. `--dry-run` makes no model calls. MATEK's
time limit counts active workflow time across resumes, which differs from our
absolute benchmark deadline; an external clock must bound outages and final
reporting consistently. [Pinned CLI specification](https://github.com/PhillipKerger/matek-theorem-agent/blob/1de478c12f34fc1adea32bbc3f0c5aadadfd6ca5/CLI_SPEC.md).

For closed-resource comparisons its `--no-web-search` disables hosted search and
identifier HTTP lookups, but is not proof that shell networking is blocked. Use
the same externally qualified information boundary as other arms while preserving
model connectivity. Never call a prompt-only restriction a matched closed run.

An operator adapter has now been prepared outside the frozen framework source for
an additional nine-hour Galvin reconstruction arm after the two core closed tasks.
It retains upstream MATEK's graph, scheduler and audits; adds an absolute external
clock, procedural deadline notices and per-call 6 GiB/5 GiB memory scopes; and leases
eight independent saved logins. Only authentication transfers into fresh native
homes, with rotated grants returned under exclusive source leases. Earlier
ProofGraph conversations, configuration and memory do not transfer. The native
client's legacy sandbox setting is translated to a named closed filesystem/network
profile, with hosted search also disabled. This transport/access/deadline adaptation
must be named when reporting the comparator.

On the actual target host, a model-free qualification of that wrapper passed fifteen
checks, including private-state isolation, command-network denial, C compilation,
Python, Lean, SAT and read-only coordinator boundaries. An upstream dry-run resolves
flat eight and `gpt-6.1-sol`/`xhigh` for every role. Preparation is not a completed
MATEK experiment: its model-and-shell canary and mathematical run start only after
the preceding campaigns release their authentication grants and compute resources.
No competitive or mathematical result is claimed from these engineering checks.

## Selected next problems

The open campaign selects the **antimagic tree conjecture**, with no prescribed
order or family. Its [prepared problem](../../benchmarks/antimagic_trees_2026_10_25/problem.txt)
gives the exact ordinary integer definition and distinguishes the recently refuted
local-antimagic leaf conjecture. A [finite witness checker](../../benchmarks/antimagic_trees_2026_10_25/check_submission.py)
checks every vertex sum; finite checks are kept separate from universal proofs.
The 2026 [edge-graceful tree paper](https://arxiv.org/abs/2608.23881) covers a
restricted family. No general solution was found in this dated search.

The two nine-hour closed tasks are **Galvin's bipartite multigraph list-edge-coloring
theorem** and **Thomassen's planar five-choosability theorem**. Each requires the
entire proof, a polynomial constructive algorithm, a finite checker and a coherent
final package. Their classical status makes training-data familiarity possible;
the experiment measures reconstruction under matched supplied information.
Published solutions remain in the [evaluator-only source index](../../benchmarks/proof_reconstruction_2026_10_25/EVALUATOR_SOURCES.json),
outside the researcher-visible pack.
