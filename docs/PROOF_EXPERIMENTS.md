# The proof experiment harness

Use `proofgraph-experiment` to compare producers on a fixed set of proof
obligations. A producer searches for a proof or certificate. An independent
checker decides which obligations the retained files establish. The harness
records the inputs, budgets, outcomes, and evidence for each trial.

For a long discovery campaign against a vanilla Codex session or a fixed
team, use the [benchmark guide](BENCHMARKS.md). Those controls run their own
native sessions. The adaptive presets in this guide use ProofGraph workers.

## Run the offline calibration

From a source checkout with Python 3.14, use a fresh output directory.

```sh
PYTHONPATH=src python3 -B tools/run_proof_experiment_demo.py runtime/proof-experiment-demo
PYTHONPATH=src python3 -B -m proofgraph_research.experiment_cli report runtime/proof-experiment-demo/experiment
PYTHONPATH=src python3 -B -m proofgraph_research.experiment_cli replay runtime/proof-experiment-demo/experiment spider--000--finite-dfs
```

The demo runs two bounded searches for a graceful labeling of
S(2,2,2,2,2,2) and checks the certificates in a separate process. It requires
no model, Lean runtime, or credentials. Edit the generated `spec.json` to
prepare a new experiment. See the
[retained calibration](evidence/proof-experiments-calibration-2026-09-11.json).

## Freeze and run a comparison

```sh
proofgraph-experiment freeze /absolute/spec.json /absolute/new-experiment
proofgraph-experiment run /absolute/new-experiment > report.json
proofgraph-experiment report /absolute/new-experiment > report.json
proofgraph-experiment replay /absolute/new-experiment TASK--000--ARM
```

`freeze` copies input bytes into the experiment's object store, binds commands
and declared dependencies by content, and publishes `experiment.json` last.
Keep the source revision and experiment digest with the results. A trial ID
contains the task, repetition index, and arm. The order is deterministic for
the declared seed.

| Specification field | Purpose |
| --- | --- |
| `schema_version`, `name` | Version 1 or 2 and a stable experiment ID |
| `comparison` | `controlled` uses one declared model across arms. `systems` allows different backends or models. |
| `repetitions`, `order_seed` | Trial count per task and arm, and a seed for ordering the matrix |
| `budget` | Producer wall time, aggregate worker time, separate checker time, and output bytes |
| `knowledge` | `network` (`open` or `disabled`), a declared runtime digest, and a description of supplied information |
| `tasks` | Input paths, problem, fixed obligation IDs, checker, and optional Lean project and statement |
| `arms` | Adapter, command, model, worker count, node limit, and allowed adapter options |

A command has `argv`, `bindings`, `env`, and `inherit_env`. Use an absolute
executable and bind the source and runtime files it loads. A Python executable
binding alone only fixes the interpreter. Absolute file arguments can be
bound automatically. Put secrets in environment variables named in
`inherit_env` so their values stay outside the plan. The harness rechecks
bindings before and after use and leaves the executables in their original
locations.

The default task and directory binding inventories allow 64 MiB and 8,192
files. Individual executable bindings may be up to 2 GiB. The validator
rejects unknown or duplicate fields, unsafe relative paths, nonfinite
numbers, symlinks, and special files.
[Specification validator](../src/proofgraph_research/experiment_spec.py)

A lock allows one runner to spend the experiment budget. Restarting `run`
starts only trials that have no trial directory. Interrupted trials stay in
the report. The `report` command validates retained receipts and evidence
for the full matrix. `replay` validates the selected trial under the same
lock, then reruns its checker on fresh copies of the inputs and evidence.

## Choose the producers

| Adapter | Search process |
| --- | --- |
| `adaptive` | A ProofGraph DAG with up to eight local workers. Set `node_limit: null` for deadline-governed growth. |
| `adaptive-single` | One worker and one root node |
| `adaptive-stream` | One serial worker that restores the previous workspace and continues in a new node. Requires `node_limit: null`. |
| `adaptive-independent` | Independent one-node ProofGraph campaigns with private workspaces |
| `command` | An external producer that accepts a `{request}` argument |
| `openprover` | OpenProver with a shared initial Lean project and statement. Use a systems comparison. |

For adaptive adapters, a command can start with
`["/absolute/python", "-B", "-m", "proofgraph_research.adaptive_local"]`.
The arm's model must match its selected `--model-profile`. The default
profile is `gpt-6.1-sol-xhigh`. Set the profile explicitly for a comparison.
The harness owns the task, parallelism, deadline, and resume flags. Node
wall time has a 90-minute ceiling and node output has a 4 MiB ceiling.
A shorter `--node-wall-time-ms` can allow more rounds of adaptive exploration
within the same trial allocation. Use a stream or adaptive arm for a long
trial that needs serial continuations.

The per-instance wall allowance is bounded by the wall budget and the worker
budget divided by the reserved slots. OpenProver reserves one extra slot for
its planner. Slot time is an allocation. Observed process time and model
usage are recorded separately.
[Allocation and adapter options](../src/proofgraph_research/experiment_adapters.py)

If the matrix includes an adaptive arm, freezing derives a common problem
file containing the task and a deterministic ZIP of the initial input files.
Every arm receives that same brief. Keep the bundle within the 8 MiB
root-question limit.

The OpenProver adapter was checked against version 1.0.1, commit
`e200251b34349ab6c34548d30319abde86cb6bc6`. Bind its runtime and freeze the
Lean project and theorem. Its `--isolation` option disables literature search
inside OpenProver. A closed comparison also needs an enforced host boundary.
[OpenProver source](https://github.com/Kripner/openprover)

## Long native trials

One absolute clock covers preparation, research, and handoff. Long trials
leave the launcher up to 120 seconds to drain and export, bounded by one
tenth of the allocation. Research nodes of at least two minutes reserve
20% of their allowance for a handoff, capped at 15 minutes. Adaptive and
single-stream arms reserve time for accumulation and synthesis within the
original deadline. Receipts track producer status, `editorial_complete`, and
`evidence_inventory_exported` independently.

Version 2 can give native arms separate scratch and evidence budgets with
`controls.native_storage`. Supply `scratch_bytes` and `retained_bytes`.
`scratch_entries` controls working-tree traversal. `retained_entries` and
`retained_file_bytes` can raise the default evidence limits of 8,192 entries
and 64 MiB per file, up to 100,000 entries and 512 MiB per file. The retained
aggregate can be up to 64 GiB. The checker retains its own output allowance.

Preflight checks space for scratch, three copies of retained evidence, and
host headroom. For example, two arms with 64 GiB of scratch and 32 GiB of
evidence per arm need 336 GiB free with a 16 GiB reserve. Scratch is sampled
and a breach is recorded as `output_limit`. After scope cleanup, the harness
can keep a bounded snapshot of unfinished `outputs/` and `work/` for review.
Completed packets and checked workspace handoffs are retained separately.

Use a short end-to-end run on the benchmark host to exercise the actual
client, model, tools, and write-up process. Check the sealed evidence after
inspection and keep the raw run private for provenance.
[October benchmark failure analysis](research/BATCH_REVIEW_2026_10_06.md)

## Producer and checker contracts

A command producer receives the path to a version-1 request. It names the
experiment and task, frozen inputs, problem, obligations, allocation, private
artifact directory, and usage output path. Write candidates below the artifact
directory and build in a writable copy of the inputs.

If the producer reports usage, write `usage.json` with version 1 and the
`measurements` fields in the
[usage schema](../src/proofgraph_research/experiment_metrics.py). Use JSON
null for unavailable measurements. Cached tokens are a subset of input
tokens. Reasoning tokens are a subset of output tokens.

The checker receives clean task inputs, a copy of the retained candidates,
and a separate verdict path. Bind the verdict to the canonical request
digest and return every frozen obligation.

```json
{
  "schema_version": 1,
  "request_digest": "sha256:...",
  "obligations": {
    "root": {"status": "proved", "artifacts": ["000/root.json"]}
  }
}
```

A proved obligation must cite retained evidence. Use `unproved` with an
empty list for unresolved obligations. The checker establishes the
mathematics and exact scope. The harness verifies that its verdict names the
right inputs and evidence. Root success requires the checker to accept every
frozen obligation. It can check files left at the search deadline. An output
limit violation disqualifies the producer output.

The demo includes the finite spider checker. For cubic 3-decomposition, use
`proofgraph_research.experiment_cubic_checker` with a
`cubic-obligations.json` mapping from obligation IDs to graph records.
[Cubic instance input builder](../tools/prepare_cubic_experiment_inputs.py)

## Isolation and model budgets

A version-2 specification includes `controls`. Its minimal form is:

```json
{"isolation":"declared","read_paths":[],"admission_budget":null,"faults":[]}
```

- **Declared isolation.** The harness uses private directories, pinned inputs,
  and an explicit environment. Configure the producer's sandbox for any
  stronger filesystem and network boundaries.
- **Restricted native research.** With `knowledge.network: "disabled"`, native
  adaptive workers turn off hosted search and command networking while the
  client retains model-service access. This controls access during the run.
  It cannot establish that training data exclude the problem or proof.
- **Offline Seatbelt.** On macOS, `offline-seatbelt` restricts single-process
  `command` producers with disabled research networking. The runner pins
  `read_paths` and permits writes only to the private output tree. The checker
  runs outside this producer sandbox.

`admission_budget` sets integer caps for `input_tokens`, `output_tokens`,
`cost_microusd`, and `model_requests`. A trusted command adapter reserves a
per-call ceiling in the trial's `ModelBudget` ledger before dispatch and
settles it when complete provider usage arrives. Unknown usage keeps the
reservation charged. The report labels this coverage `admitted_calls_only`.

Native Codex arms can use `controls.model_gateway` with restricted research.
The runner owns the empty Codex auth home and provider route, so direct
worker credentials and inherited environment are excluded. Set:

- `endpoint`, an HTTPS Responses API endpoint, and `api_key_env`, the name of
  the runner's credential variable.
- `max_input_tokens` and `max_output_tokens`, the per-call reservation and
  enforced request bounds.
- `input_microusd_per_million` and `output_microusd_per_million`, upper-bound
  prices fixed in the plan.

The gateway counts the exact input before dispatch, applies the output limit,
and keeps incomplete calls reserved. It supports the frozen model's
self-contained text and local tools. It requires an API credential and a
compatible provider input-token counter. Subscription-authenticated campaigns
do not exercise this path. Qualify the selected provider before using it to
compare hard token or dollar budgets.
[Gateway implementation](../src/proofgraph_research/experiment_gateway.py)

## Checked Lean terms and libraries

Use `proofgraph_research.experiment_lean_checker` with a frozen
`lean-obligations.json` mapping each obligation to its exact type, allowed
axioms, and qualified toolchain digest.

```json
{"root":{"type":{"const":"True"},"allowed_axioms":[],"toolchain_digest":"sha256:..."}}
```

The project must build `ProofGraphSpiderUniversal` with the pinned runtime
in `lean-toolchain`. Provide a library with `srcDir = "lean"` and trusted
imports in `lean/ProofGraphSpiderUniversal/ExperimentBase.lean`. The project
entry file `lean/ProofGraphSpiderUniversal.lean` contains exactly
`import ProofGraphSpiderUniversal.ExperimentAudit` followed by a newline.
Keep dependencies locally available and bind the checker and its runtime.

The producer submits bounded term descriptions. Earlier helpers are indexed
from zero. The verifier checks each helper, allowed axioms, and the exact
frozen obligation.

```json
{
  "profile": "proofgraph.research.lean-term-certificate/1",
  "obligation": "root",
  "lemmas": [{"id":"helper","type":{"const":"True"},"proof":{"const":"True.intro"}}],
  "proof": {"lemma":0}
}
```

Select a private Lean installation with `PROOFGRAPH_LEAN_TOOLCHAIN_ROOT` in
the checker environment. Obtain the bound toolchain digest and exercise the
positive and negative checks with the qualification tool.

```sh
PYTHONPATH=src python3 -B tools/qualify_experiment_lean.py \
  --toolchain-root /absolute/lean-toolchain /absolute/new-qualification
```

Use `--transfer-from` with the retained qualification to run the deterministic
helper transfer check.
[Lean qualification evidence](evidence/proof-experiments-enforcement-2026-09-12.json)

```sh
proofgraph-experiment export-library ROOT TASK--000--ARM NEW_LIBRARY_DIRECTORY
```

The exporter rechecks selected finite spider or cubic facts or Lean terms
and records their provenance and discovery cost. Set
`controls.library` to `{"inputs":"/absolute/library","arms":["library-on"]}`
to freeze those files for selected arms. Keep at least one comparison arm
without library access. All arms receive the same task and obligations.
For Lean, checked helper references identify parts of the library used in the
retained term. The report distinguishes direct use from unused copies and
independent rederivation.

## Read the measurements

Reports include checked root and obligation success, elapsed producer and
checker time, retained usage, process overlap, and paired outcomes. Unknown
usage stays unknown. The first checked timestamp marks observation by the
checker. An end-of-trial check cannot establish when the proof was first
found. Descriptive intervals do not account for correlations among tasks and
repetitions.

Set up to 32 `controls.candidate_files` per instance to timestamp stable
artifacts. Only a sampled file whose exact bytes the checker later accepts
contributes to the checked-candidate timing. Use `controls.faults` to plan
a local process stop with `instance` and `after_ms`. Native adaptive arms
can set `restart: true` to resume the same campaign and budget. The receipt
records the stop, resume, and retained observations. These measure local
process recovery and evidence retention.

For development, run `make check-portable` and the relevant native checks
from the [development guide](DEVELOPMENT_CHECKS.md). See the
[paper experiment protocol](PAPER_EXPERIMENT_PROTOCOL.md) for the proposed
study and the [benchmark catalog](../benchmarks/README.md) for recorded runs.
