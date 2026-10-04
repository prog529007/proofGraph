# Stahl discovery comparison

This package prepares the first prospective benchmark after the October 3
mainline audit. Both methods investigate chi_45(KG(11,4)) from the same initial
mathematical files. It is a fixed-deadline comparison of useful research outcomes:
one continuing checkpointed researcher versus adaptive ProofGraph with up to
four simultaneous researchers. It is one paired case study, not a statistical
claim that ProofGraph generally outperforms other systems.

The control uses the same native worker, checked packet format and durable
workspace handoffs as ProofGraph. It chooses its mathematical steps internally
and receives exactly one continuation after each checked session. It is a strong
serial control, but should not be described as an uninterrupted raw Codex session.

## Configuration

The proposed first host is Linux x86-64 with 32 vCPU and 128 GiB RAM. For two
concurrent 24-hour arms, configure these equal maximum local resource allocations:

| Method | CPU IDs | Aggregate research RAM | Concurrent researchers |
| --- | --- | --- | --- |
| Continuing single stream | 0–13 | 48 GiB | 1 |
| Adaptive ProofGraph | 14–27 | 48 GiB | Up to 4, 12 GiB each |
| Host and independent checking reserve | 28–31 | 32 GiB | Coordination and checking |

These CPU IDs are examples, not topology-independent isolation. Inspect
`lscpu -e=CPU,CORE,SOCKET,NODE`; keep visible SMT siblings in the same arm or
reserve, match whole-core capacity and balance NUMA placement. Record the actual
CPU masks, topology and observed interference in the host manifest. Allow at
least 200 GiB of SSD space for both arms' scratch, retained evidence, checker
copies and runtime installations.

An alternative 16-vCPU/64-GiB host can run the arms sequentially, assigning
the same 14 CPUs and 32 GiB research RAM to each arm, with 16 GiB reserved.
The sequential order is frozen by the ordering seed; record the order and
provider conditions because both methods share time-varying external services.

Both arms pin the same model profile, initially `gpt-6.1-sol-xhigh`, and receive
the full research internet. Node count and depth are unlimited; each research
session has a 90-minute ceiling and durable checkpoints. Long campaigns reserve
their last hour for handoff, accumulation and synthesis within the original
24-hour allocation. Independent checking has the same additional 15-minute
allowance for each arm.

Each arm gets 64 GiB scratch, eight million scratch entries, 4 GiB retained
evidence, 100,000 retained entries and 512 MiB per retained proof. Large LRAT
proofs can exceed these allowances. They require the opt-in large-evidence
transport, which retains bounded chunks before the worker deletes its scratch
workspace; ordinary small workspace checkpoints do not preserve large proofs.
The opt-in channel separately caps each attempt at 2 GiB. Chunk storage,
reconstructed whole proof files, logs and other campaign evidence all count
toward the 4 GiB campaign envelope. A 512 MiB proof can therefore consume
about 1 GiB of that envelope before checking. Storage exhaustion remains
a recorded cutoff, with no mathematical conclusion from missing evidence.
No missing proof or solver status substitutes for independent validation.
Qualify the entire transport and checker path on deterministic small SAT
fixtures before starting scored research.

This subscription-based configuration does not match or enforce aggregate
model inference. Report observed token usage with its coverage, active research
sessions, account usage limits and elapsed time. Equal maximum local CPU/RAM
capacity does not imply equal actual local consumption. Comparisons of proof
efficiency at equal token/cost budgets require a separately qualified model
admission configuration. The current hard-budget gateway restricts research
networking and is a different experimental condition.

## Prepare and launch

Use a clean, immutable source snapshot and private run directories outside it.
Prepare two private authentication pools with one independently authenticated
login for the control and four for adaptive. Do not duplicate a refresh grant.
Verify quota and actual access to the frozen model before either trial starts.

Configure `proofgraph-stahl-control.slice` and `proofgraph-stahl-adaptive.slice`
externally with the CPU and RAM limits above; the plan records their names and
declared partitions but does not create or verify systemd slices. Verify their
effective cgroup limits before freezing/launching. Keep cloud shutdown and
evidence collection supervision outside the research windows.

Build the separate bounded computational LRAT profile on the benchmark host.
It derives its source from the unchanged historical C checker, records the
actual compiler version/executable digest, and emits source/binary identities.
It is an in-memory replayer with 128 MiB formula and 512 MiB proof caps, an
8 GiB address-space ceiling and a bounded runtime. It does not claim Lean
kernel certification or a hermetic compiler closure. Pin the produced binary
and its build metadata for both arms. Different host compilers require their
own qualified build; pass `--required-version` only to reproduce an exact
previous compiler version.

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/absolute/frozen-source/src \
  python3 -B benchmarks/stahl_k4_2026_10_03/lrat_profile.py build \
  --compiler /usr/bin/gcc --output /private/qualified/stahl-lrat-check \
  > /private/qualified/stahl-lrat-build.json
```

The build metadata alone is not semantic qualification. Run the frozen
positive/negative checker fixtures and evidence transport tests, retain their
receipts, and verify actual cgroup and provider access before treating the
host manifest as ready.

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/absolute/frozen-source/src \
  python3 -B benchmarks/stahl_k4_2026_10_03/prepare_run.py \
  /absolute/new-plan --source-root /absolute/frozen-source/src \
  --codex /absolute/codex --codex-home /private/control-pool/slot-00 \
  --baseline-auth-pool /private/control-pool \
  --adaptive-auth-pool /private/adaptive-pool \
  --bubblewrap /absolute/bwrap --shell /absolute/bash \
  --lean /absolute/lean --cadical /absolute/cadical \
  --lrat-check /private/qualified/stahl-lrat-check \
  --lrat-metadata /private/qualified/stahl-lrat-build.json

proofgraph-experiment freeze /absolute/new-plan/spec.json /absolute/new-experiment
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/absolute/frozen-source/src \
  python3 -B tools/run_concurrent_proof_experiment.py /absolute/new-experiment
```

Preparation performs no model or cloud calls. Inspect `protocol.json`,
`runtime-manifest.json` and the frozen experiment digest before launch. The
command uses real local executable paths, so regenerate the plan after compute
provisioning; a portable preregistration is not a launch-ready host manifest.

For the smaller sequential host, prepare with `--execution-mode sequential
--research-memory-gib 32 --host-reserve-gib 16 --baseline-cpus 0-13
--adaptive-cpus 0-13`, then use `tools/run_guarded_proof_experiment.py`.
For separate repetitions, start fresh experiments from the same frozen source
and inputs. Never import the earlier arm's discoveries into its paired control.

Use the explorer UI for read-only observation during the pair. Do not steer one
arm or supply it mathematical assistance after launch unless that intervention
was prespecified for both methods. Record any intervention as a changed condition.

## Prespecified evaluation

The primary outcome is mathematical advancement of the frozen interval,
supported by independent witness/LRAT acceptance or a separately reviewed
proof. Report each method's strongest exact result and its certificate.
`lower125` improves the lower bound to 125, `lower126` reaches 126, and
`counterexample125` refutes the conjectured value with a checked coloring.
The last two routes are alternatives. Generic all-obligations success is not
a meaningful score, and these three labels are not three independent test tasks.

Have a reviewer assess anonymized final reports and retained proof bytes
before seeing method labels where practicable. Review the precise claim,
assumptions, logical gaps, external dependence and relation to the published
frontier. Grade correct advances above useful checked structural lemmas,
reproducible negative results and proposals; preserve the latter even when
the open instance is unresolved. An attractive synthesis or a large node
count is not evidence of mathematical progress.

Preserve failures, interventions and incomplete coverage. Record if account
quota triggers early wrap-up; the resulting campaign is a truncated allocation,
not a full 24-hour benchmark. The predefined service and cloud ceilings bound
costs without extending research. A shared provider outage may justify a new
paired run with the original pair retained, but never silently replace one
arm or discard unfavorable results.

Do not develop prompts, choose a new target or change checker rules after
seeing this pair's findings. A correctness fix or changed budget starts a
new labeled experimental condition. The broader paper protocol in
`docs/PAPER_EXPERIMENT_PROTOCOL.md` remains a separate larger controlled study.

The initial packet also discloses ProofAtlas's challenged, uncertified claim
for this exact instance. A result must identify imported argument components
and distinguish validating or repairing that claim from a new independent
discovery. Both arms receive the same disclosure, encoder, normalizer and
standalone C replay source with local compile/replay instructions. Their local
builds do not replace the independently pinned grading executable.

Read the checked mathematical outcomes without restarting research:

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/absolute/frozen-source/src \
  python3 -B benchmarks/stahl_k4_2026_10_03/summarize_run.py /absolute/new-experiment
```

Use `--json` for structured bounds, accepted evidence references, failed or
incomplete trials, usage coverage and reported quota truncation. This command
validates the generic experiment receipts and inventory first, performs no
model calls or filesystem writes, and does not rerun LRAT. It does not infer
proof from prose, packet checking or synthesis. Novelty and imported/repaired
argument classification still require mathematical review.
