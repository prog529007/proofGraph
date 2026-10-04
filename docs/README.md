# ProofGraph documentation

Start with the current operating guides below. They describe mainline; dated
experiment reports and earlier design plans are separated from live instructions.
For a benchmark, use its frozen source tag rather than a moving branch.

## Run and observe research

- [Local campaigns](RUNNING_PROOFGRAPH.md): Linux and macOS installation,
  authentication, resource sizing, discovery, deadline synthesis and resume.
- [Networked campaigns](NETWORK_CAMPAIGNS.md): PostgreSQL coordinator,
  authenticated workers, late enrollment, distributed explorer and shutdown.
- [Current architecture](ARCHITECTURE.md): how exploration, execution,
  collaboration and independent checking fit together, with present limits.
- [Choose a problem](CHOOSING_A_PROBLEM.md) and
  [write its brief](../problems/research_problem_template.txt).
- [Claude Code workers](CLAUDE_CODE_WORKER.md): alternative client setup and
  qualification boundaries.
- [Platform details](platforms/README.md): native macOS, Linux ARM64 and
  mixed-profile workers.

## Benchmark and evaluate findings

- [Frozen 24-hour Stahl comparison](../benchmarks/stahl_k4_2026_10_03/README.md)
  and its [source qualification record](history/development/MAINLINE_BENCHMARK_AUDIT_2026_10_03.md).
  This is the prepared first prospective pair, not an established performance result.
- [Experiment harness](PROOF_EXPERIMENTS.md): freezing trials, independent
  graders, usage coverage, replay and knowledge treatments.
- [Proposed broader paper study](PAPER_EXPERIMENT_PROTOCOL.md): a separate
  controlled design requiring additional execution qualification.
- [Research reports](research/README.md): candidate selection and dated
  external-system comparison. Refresh mathematical status before launching.

## Develop and understand the contracts

- [Development checks](DEVELOPMENT_CHECKS.md): portable, native, network,
  browser, package and Lean lanes; their privileges and prerequisites differ.
- [Technical references](reference/README.md): research packets, network
  infrastructure, calibration integrity and SAT/LRAT boundaries.
- [Specialist verification](verification/README.md): evidence-kernel and
  verifier workflows, not prerequisites for ordinary discovery campaigns.

## Historical material

[History](history/README.md) preserves useful design decisions, mathematical
frontiers, experiment settings, failures and qualification evidence. It is not
an active backlog. Redundant status diaries and retired VM-specific launches
were removed from the current checkout; Git retains them.

Frozen calibration packages, historical round scripts, certificate sources and
Lean projects remain at their original paths because tests and provenance locks
use their exact bytes. Four short compatibility pointers preserve old links
without duplicating their archived documents.
