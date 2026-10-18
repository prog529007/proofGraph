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

- [Working research document](research/RESEARCH_PLAN.md): system description,
  provisional thesis, main comparisons, mechanism ideas, outcomes and progress.
- [Current benchmark runbook](BENCHMARKS.md): pinned mainline, eight Sol/xhigh
  researchers versus a genuinely vanilla control, common inputs, configuration,
  offline checks, launch and evidence retention without private launch scripts.
- [General-discovery benchmarks](../benchmarks/general_discovery_2026_10_06/README.md):
  Fan–Raspaud, linear arboricity and Tuza; historical Astra/xhigh defaults,
  configurable eight-worker Sol/xhigh plans, finite-witness checkers and paired
  launch instructions. See the [current convergence qualification](RUNNING_PROOFGRAPH.md#convergence-qualification).
- [Stahl/Wegner batch review](research/BATCH_REVIEW_2026_10_06.md): mathematical
  overlap, provisional findings, failures and why this is not yet a superiority result.
- [Wegner structural-discovery comparison](../benchmarks/wegner_delta4_2026_10_04/README.md):
  historical eleven-colour case study, exact local evidence and portable EC2
  tooling. Separate from the Stahl freeze and the new general-problem suite.
- [Frozen 24-hour Stahl comparison](../benchmarks/stahl_k4_2026_10_03/README.md)
  and its [source qualification record](history/development/MAINLINE_BENCHMARK_AUDIT_2026_10_03.md).
  Its truncated trials are not clean full-duration performance results.
- [Experiment harness](PROOF_EXPERIMENTS.md): freezing trials, independent
  graders, usage coverage, replay and knowledge treatments.
- [Proof packages](PROOF_PACKAGES.md): exact source evidence, versioned proof
  dependencies, conflict propagation, portable exports and post-hoc replay.
- [Proposed broader paper study](PAPER_EXPERIMENT_PROTOCOL.md): a separate
  controlled design requiring additional execution qualification. Its proposed
  study size is not the commitment of the current working plan.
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
