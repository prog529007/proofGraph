# ProofGraph documentation

## Run research

- [Run a local campaign](RUNNING_PROOFGRAPH.md) for installation, worker
  sign-in, resource sizing, launch, checkpoints, and resume.
- [Run a networked campaign](NETWORK_CAMPAIGNS.md) for PostgreSQL, worker
  enrollment, profile routing, and recovery.
- [Choose and describe a problem](CHOOSING_A_PROBLEM.md) with the
  [brief template](../problems/research_problem_template.txt).
- [Worker platforms](platforms/README.md) and
  [Claude Code setup](CLAUDE_CODE_WORKER.md) for client and host details.

## Understand and evaluate results

- [Architecture and limits](ARCHITECTURE.md) describes discovery, scheduling,
  collaboration, and independent checking.
- [Proof packages](PROOF_PACKAGES.md) explains how to inspect exact proof
  dependencies, disputes, evidence files, and the final dossier.
- [Run a benchmark](BENCHMARKS.md) for comparison setups, source freezes,
  controls, and evidence collection. Find prepared inputs and recorded
  conditions in the [benchmark catalog](../benchmarks/README.md).
- [Experiment harness](PROOF_EXPERIMENTS.md) for trial matrices, independent
  graders, reproducibility, and controlled knowledge inputs.

## Develop and verify

- [Development checks](DEVELOPMENT_CHECKS.md) lists test commands and host
  requirements.
- [Technical references](reference/README.md) cover data contracts, network
  infrastructure, calibration integrity, and SAT/LRAT integration.
- [Specialist verification](verification/README.md) covers the independent
  evidence kernel and verifier qualification. Research campaigns use the
  worker preflight in the operating guides.

[Research notes](research/README.md) contain dated problem selections,
comparisons with related systems, and study proposals. The [archive](history/README.md)
preserves earlier designs and experiment records. Reproduce recorded results
with their original revisions, inputs, and conditions. Frozen calibration
packages, round scripts, and Lean projects keep their original paths and bytes.
