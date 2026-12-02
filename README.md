# ProofGraph

ProofGraph runs coding agents on a shared mathematical question. Each session
records what it found and proposes a next step. The coordinator builds a graph
of those steps, gives new sessions the evidence they depend on, and keeps the
original work available for inspection. The current focus is finite and
parameterized graph theory.

Suppose one session finds a useful lemma whose proof needs an extra hypothesis.
A second session can look for a counterexample while a third tests the proposed
hypothesis. A follow-up receives the original proof and both results, along with
the files needed to continue.

## Run a campaign

1. [Install and run on Linux or macOS](docs/RUNNING_PROOFGRAPH.md). The guide
   covers Python 3.14+, native Codex or Claude Code, mathematical tools, worker
   preflight, and a first local launch.
2. [Choose a problem](docs/CHOOSING_A_PROBLEM.md) and fill in the
   [research brief template](problems/research_problem_template.txt). A text
   brief is enough to start adaptive research.
3. [Connect workers on several machines](docs/NETWORK_CAMPAIGNS.md) if you need
   a shared PostgreSQL coordinator and independently enrolled Linux or Mac
   workers.

Open `http://127.0.0.1:8785/` during the example campaign to see the graph,
saved evidence, and worker activity. The runbooks cover remote access,
deadlines, and resuming an interrupted campaign.

To try the experiment harness without a model account, run the finite
graceful-labeling example from a checkout with Python 3.14.

```sh
PYTHONPATH=src python3 -B tools/run_proof_experiment_demo.py runtime/proof-experiment-demo
```

The harness saves two search trials and their checker verdicts. See the
[offline calibration guide](docs/PROOF_EXPERIMENTS.md#run-the-offline-calibration)
to inspect and replay them.

## How the research fits together

- **Researchers propose work.** A node runs a native Codex or Claude Code
  session with a time and resource budget. Researchers can write proofs, run
  Python or native programs, use Lean and SAT solvers, and consult the
  literature. The coordinator starts ready nodes as workers free up.
- **Results carry forward.** Successors receive particular versions of earlier
  results and can restore a saved workspace. Campaign memory also lets researchers
  find relevant work from other branches. Objections and revisions stay attached
  to the arguments they concern.
- **The deadline includes a write-up.** The worker pool reserves time to collect
  evidence and assemble a report. The [proof dossier](docs/PROOF_PACKAGES.md)
  includes original files, dependencies, disputes, and remaining gaps.
- **Mathematical checking is separate.** A research packet can record a useful
  claim or an unfinished argument. Establishing a theorem requires the relevant
  mathematical review, certificate checker, or formal proof.

[Architecture and limits](docs/ARCHITECTURE.md) explains the scheduler, handoffs,
network runtime, and verification boundary.

## Experiments

The [benchmark guide](docs/BENCHMARKS.md) covers adaptive ProofGraph, a single
persistent Codex session, and a fixed team sharing a notebook. It includes
open discovery and closed proof reconstruction. Record the source revision,
problem bytes, tools, resources, and deadline for each comparison.

The [benchmark catalog](benchmarks/README.md) links to prepared briefs and dated
protocols. Use the exact recorded revision to reproduce an old experiment. The
[experiment harness](docs/PROOF_EXPERIMENTS.md) supports frozen trial matrices,
independent graders, and measurement of reuse and transfer.

## Develop ProofGraph

| Path | Contents |
| --- | --- |
| `src/proofgraph_research/` | Adaptive research, workers, network coordination, experiments, and explorer |
| `src/proofgraph/` | Evidence storage, validation, execution, and proof closure |
| `src/proofgraph_*` | Problem adapters and specialized tools |
| `problems/` and `*_lean_pack/` | Research inputs, frozen calibrations, and Lean projects |
| `tools/` and `tests/` | Launch helpers and verification suites |

Run `make check-benchmarks` for the offline benchmark and convergence tests.
The [development guide](docs/DEVELOPMENT_CHECKS.md) describes portable, native,
PostgreSQL, browser, and Lean checks and their prerequisites.

The project grew out of work on
[doubly saturated Ramsey graphs](https://arxiv.org/abs/2608.06440). The
[documentation index](docs/README.md) covers current operation and technical
references. The [historical implementation record](docs/history/README_IMPLEMENTATION_RECORD_2026-09-04.md)
explains the earlier evidence kernel and calibration packages.
