# Single-VM development pilot, 2026-09-20

This is the approved first benchmark pilot, **not the held-out paper study**.
Its purpose is to check that tasks are neither trivial nor uniformly out of
reach, that agents can retain independently checked outputs, and that the
adaptive treatments get enough time to explore. There are no target answers or
precomputed target certificates in this pack. `build.py` performs graph
generation and structural checks only; it never runs a solver or model.

## Fixed task recipe

| ID | Exact task | Selection |
| --- | --- | --- |
| `spider43` | Gracefully label the spider with arms `[3,4,6,7,10,13]` | Preselected unequal profile, 43 edges |
| `spider47` | Gracefully label the spider with arms `[2,5,7,8,11,14]` | Preselected unequal profile, 47 edges |
| `cubic46` | Decompose one connected simple 46-vertex cubic graph | Configuration-model seed `2026092001`, girth at least 4 |
| `cubic62` | Decompose one connected simple 62-vertex cubic graph | Configuration-model seed `2026092002`, girth at least 5 |

For each cubic task we keep the first seeded graph meeting only the structural
conditions; no feasibility or solver-runtime filtering occurs. These random
cubic graphs are **not guaranteed to be snarks or difficult**. Cubic decomposition
is a finite construction benchmark, not a claim that the universal conjecture
has no recent proof claim. Both finite domains already have primary and
structurally independent checkers. Each task has exactly one fixed root
obligation, with the full strict certificate contract and identity digests given
equally to all arms.

Before this pack was added, an `rg` check found neither exact spider profile in
the repository's source, tests, docs, problems, or benchmarks. No explicit
46/62-vertex graph wire values were found in problems/benchmarks; orders differ
from the old 30/44-vertex cubic manifests. That avoids the obvious prior cases,
but does not prove absence from external runs, literature, or training data.
Both spider profiles are above the prior 41-edge exact batches. Even with fresh
instances, these are related development families, not a blind discovery test.

## Four treatments and budget

- `single`: one full-capability direct-solving native agent, one node.
- `independent2`: two private direct-solving native agents, no harness exchange.
- `adaptive_serial`: the adaptive graph, one active worker.
- `adaptive2`: the adaptive graph, two active workers.

All use the repository's default model profile at build time (frozen into the
spec as `--model-profile`), standard research
tools, and **open internet**. Native direct-control prompts must identify that
successor execution is unavailable, rather than inviting a deferred plan.
These are native-runner controls, not an unrelated published single-agent system.

Each trial reserves at most 60 worker-minutes. Single-worker treatments have up
to 60 elapsed search minutes; two-worker treatments have up to 30. Adaptive
nodes have a 15-minute cap so one node cannot consume the entire campaign;
direct controls may use their whole allocation. The adaptive ceiling is 64
nodes, deliberately well above the number expected within this short window.
This is a time/resource-envelope comparison, **not equal model tokens, equal
aggregate tools, or equal actual CPU**. Each node keeps the standard tool
allowance, so a multi-node graph can use more total calls than one agent.

There is one repetition, four tasks, and four arms: **16 scheduled trials** and
at most **16 reserved worker-hours**, plus setup/checking. Run order seed is
`20260920`; it does not seed model randomness. No inference about superiority is
justified from this small pilot alone. All attempts, failures, and timeouts stay
in the denominator. Pilot observations can inform a new prospective study, but
must not be retroactively called held-out evidence.

At most two workers are used by any trial. Each has 8 GiB hard memory, 6 GiB
memory-high, and zero allowed cgroup swap; 4 GiB is reserved for the host and
coordinator. The experiment runner executes trials sequentially. The aggregate
retained-artifact allowance is 64 MiB, and each independent checker gets 120
seconds after the search window. Check time is reported separately. Existing
native per-node output limits still apply. Monitor whether archive size or
checker limits bind; if they do, record the failed trial honestly and revise a
subsequent pilot rather than quietly discarding it.

## Build, freeze, and run

Use a private, immutable `src` snapshot for the runtime. `build.py` accepts all
native executable paths and generates an unfrozen `spec.json`, answer-free
per-task inputs, task provenance, and executable identities into a **new**
destination. For example (replace the path placeholders):

```sh
PYTHONPATH=/absolute/snapshot/src /absolute/python -B \
  benchmarks/pilot_2026_09_20/build.py /absolute/new-pilot \
  --source-root /absolute/snapshot/src \
  --python /absolute/python --codex /absolute/codex \
  --bubblewrap /absolute/bwrap --shell /absolute/bash \
  --lean /absolute/lean --cadical /absolute/cadical \
  --codex-home /absolute/authenticated-codex-home
```

The source snapshot must include the benchmark preparation changes allowing a
separate adaptive per-node cap and corrected direct-control prompts. Additional
outer read-only runtime mounts can be supplied through repeated `--runtime-root`.
Executable bindings do not pretend to freeze every shared system library or
remote research page. Authentication contents are neither copied to task inputs
nor included in retained runtime fingerprints.

After qualification, use `proofgraph-experiment freeze`, then `run` on the frozen
experiment as described in [the experiment guide](../../docs/PROOF_EXPERIMENTS.md).
The build command itself does **not** freeze or launch the experiment. Changing
the implementation after freezing invalidates the experiment; build/freeze a
new run for changed protocols rather than editing an active one.

For this development pilot, use the operator wrapper
`tools/run_guarded_proof_experiment.py /absolute/frozen-experiment` in place of
the ordinary `run` command. It uses the same frozen schedule and attempt rules,
and stops before spending later trials after invalid evidence, a checker/output
limit failure, or an unsuccessful producer exit within its first minute. Ordinary
unproved verdicts and budget expiry continue. This is an early-infrastructure
failure guard, not comprehensive failure classification. Restarting it never
retries or skips a prior failed/interrupted slot. Retain such a pilot and freeze
a new version after resolving its cause.
