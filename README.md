# ProofGraph

ProofGraph is an experimental framework for sustained, auditable mathematical
discovery. It currently targets finite and parameterized graph-theory
problems, where model-driven exploration can be paired with exact computation,
independent checking, and formal proof tools.

The central design rule is separation of powers: research agents may explore
freely and generate new directions, but their output acquires mathematical
authority only through explicit validation, reproduction, and proof-graph
closure.

## What works today

| Surface | Current state |
| --- | --- |
| Adaptive discovery | Checked intermediate results can deterministically spawn proof, counterexample, critic, repair, continuation, and join nodes in a durable DAG. |
| Research workers | Each live node runs the source-pinned `gpt-5.6-sol` profile at maximum reasoning with web research, shell, Python, Lean, CaDiCaL, and C/C++ available inside explicit resource and time bounds. There is no automatic model downgrade. |
| Persistence and replay | SQLite journals, a content-addressed store, canonical records, checkpoints, deduplication, and restart-safe completion handling preserve the complete exploration history. |
| Comparative experiments | A [separate experiment CLI](docs/PROOF_EXPERIMENTS.md) freezes trials, wraps single/independent/adaptive and external runners, independently checks retained results, and reports success and usage with explicit enforcement limits. |
| Web UI | The live graph, causal dependencies, evidence, failures, worker activity, and resource/deadline state are visible from a loopback-only browser UI. |
| Distributed substrate | Fenced coordination, durable claims, worker identities, control operations, child campaigns, process supervision, and archive/reopen are implemented on one Linux host. |
| Networked collaboration | Opt-in PostgreSQL-backed coordination and storage, authenticated enrollment, coordinator recovery, collaboration views, and audited steering passed a bounded live campaign across two Linux VMs; physical-host HA and production scale remain unqualified. |
| Certification | A separate evidence kernel supports frozen problem packages, independent validators, reproduction, Lean checks, and policy-relative proof or refutation closure. |
| Verifier V2 candidates | Additive Linux x86-64/ARM64, native Darwin ARM64/x86-64, and Mac-hosted Linux VM qualification/authority paths are implemented, but no exact V2 deployment is live reviewed, owner approved, and enabled. |

Only the native Darwin ARM64 candidate currently has the workload-specific
generated GF(2) canary; Darwin x86-64 has the generic framework and native CI
lane but no equivalent production canary. All V2 deployment candidates remain
authority-inert and unapproved. Separately, the historical generated-GF(2)
source package remains `PREAPPROVAL`; deployment review, owner approval, and
authenticated state enablement do not change that package status.

The default adaptive runtime is a working single-host POC. The opt-in
[network runtime](docs/network-runtime-infrastructure.md) has a
[two-VM live acceptance result](docs/NETWORK_RUNTIME_LIVE_ACCEPTANCE.md), not
production multi-host qualification. A separate fixed four-worker Total
Coloring portfolio also exercises the distributed process machinery on one VM.

## How the pieces fit

```mermaid
flowchart LR
    Q[Problem context] --> A[Adaptive coordinator]
    A --> B[Durable child campaigns]
    B --> W[Full-capability Codex workers]
    W --> K[Checked research packets]
    K --> A
    K -. explicit candidate selection .-> P[Frozen problem package]
    P --> V[Independent validation and reproduction]
    V --> C[Policy-relative proof-graph closure]
```

The loop on top is discovery: packets are reusable, causally linked research
evidence. The path on the bottom is certification. A checker-accepted packet
does not, by itself, prove a theorem or refute a conjecture, and there is no
implicit promotion across the dashed edge.

## Install

ProofGraph requires Python 3.14 or newer. The domain-neutral runtime has no
mandatory third-party Python dependencies.

```sh
git clone https://github.com/prog529007/proofGraph.git
cd proofGraph
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -e .
make doctor
make check-portable
```

Browser-test and Cubic3DC solver dependencies are optional extras:

```sh
python3 -m pip install -e '.[browser-tests]'
python3 -m playwright install chromium
python3 -m pip install -e '.[cubic3dc-solver]'
```

## Run an adaptive experiment

Live adaptive execution can run directly on native macOS ARM64 or Intel through
the [macOS campaign backend](docs/NATIVE_MACOS_CAMPAIGNS.md), without root or a VM.
The launcher selects that backend on macOS; comparison presets use it too.

The Linux backend requires a root-owned native Linux host (x86-64 by
default, or the explicit experimental `linux-arm64` profile) with
systemd and cgroup v2, working Bubblewrap/Landlock/seccomp, an authenticated
Codex CLI, internet access, the pinned Lean toolchain, CaDiCaL, GCC/G++, and
enough available RAM and swap for the chosen node envelope.

For the standard 32 GiB VM profile, place the exact research question,
definitions, useful context, and desired evidence in a UTF-8 `problem.txt`,
then run from a clean checkout as `root`:

```sh
PYTHONPATH=src python3 -m proofgraph_research.adaptive_local \
  --run-root /root/proofgraph-runs/proofgraph-demo-001 \
  --problem /absolute/path/to/problem.txt \
  --workers 1 \
  --max-concurrent 1 \
  --max-nodes unlimited \
  --max-depth unlimited \
  --run-wall-time-ms 86400000 \
  --ui-port 8785
```

This leaves node count and causal depth open, but not compute: the current
default envelope is one 90-minute node at a time, with 24 GiB `MemoryMax`,
8 GiB swap, finite tool/search/output/task limits, and a fixed 24-hour campaign
deadline. The launcher refuses a host that cannot honor the advertised
resources. See [Running ProofGraph](docs/RUNNING_PROOFGRAPH.md) before changing
the profile or starting an unattended run; it contains the complete explicit
command, preflight checks, safe supervision rules, and deadline behavior.

### Open the UI remotely

The UI binds only to `127.0.0.1`. From your local machine:

```sh
ssh -N -L 8785:127.0.0.1:8785 root@YOUR_VM_HOST
```

Then open <http://127.0.0.1:8785/>. The durable machine-readable run summary is
`RUN_ROOT/status.json`; use it rather than a systemd exit label alone to
classify a settled, `budget_exhausted`, interrupted, or failed campaign.

### Stop, resume, and continue

`Ctrl-C` closes new-work admission and enters a bounded drain. Resume the same
campaign from the same frozen source and with the same identity-bearing
configuration:

```sh
PYTHONPATH=src python3 -m proofgraph_research.adaptive_local \
  --run-root /root/proofgraph-runs/proofgraph-demo-001 \
  --resume \
  --workers 1 \
  --max-concurrent 1 \
  --max-nodes unlimited \
  --max-depth unlimited \
  --run-wall-time-ms 86400000 \
  --ui-port 8785
```

Resume never resets or extends the original absolute deadline. Continuing an
expired run requires a new campaign that imports selected prior material with
explicit provenance. The
[Hajós V8-to-V9 package](problems/adaptive_hajos_delta6_v9_2026_09_03/README.md)
is the current target-specific example; a generic theorem-book/continuation
CLI is not implemented yet.

## Distributed execution

The adaptive launcher already uses the distributed broker, fence, control
plane, and child-campaign abstractions internally, but its workers connect over
loopback and share one host failure domain. The implemented fixed-portfolio
path launches one coordinator, four persistent workers, and one UI process for
the Total Coloring A/B/C workflow.

Verifier V2 platform support is separate from campaign execution. On Linux,
adaptive execution defaults to root-owned x86-64 Linux; the experimental explicit
[`linux-arm64` worker profile](docs/ADAPTIVE_LINUX_ARM64.md) adds native ARM64
Linux guest preflight and runtime binding. Research worker/control identities
are authority-inert and are never interpreted as verifier deployment approval
or authenticated authority state.

For that distinct path, see the
[fixed-portfolio single-VM runbook](docs/THEOREM_SCALE_DISTRIBUTED_CAMPAIGN_RUNBOOK.md).
The [networked collaboration checkpoint](docs/NETWORKED_ADAPTIVE_RUNTIME.md)
adds S3 object storage, external-worker construction, enrollment, recovery,
collaboration views, and node steering. The subsequent opt-in
[network infrastructure](docs/network-runtime-infrastructure.md) supplies
PostgreSQL-backed transactional state and CAS, a fenced coordinator service,
private enrollment, revocation and pinned endpoint failover. A bounded live
three-node campaign passed on two ARM64 Linux VMs, including coordinator
SIGKILL and standby recovery. Both VMs shared one physical Mac and only one
node executed at a time; production and physical-host qualification remain open.

New network deployments can [approve multiple worker profiles](docs/NETWORK_RUNTIME_WORKER_PROFILES.md)
and route node kinds to qualified ARM64 and x86-64 Linux workers through fixed
routes or weighted pools. Nodes retain their exact execution/checker identities
through lease retries and coordinator failover. Explicit owner contracts enable
checkpoint transfer; bounded cross-profile retries create linked replacement
nodes with their own budgets.

Existing campaigns must continue with their original build and environment.
Recovery tests cover that same-build restart path; they do not establish
mixed-version operation or schema migration. Use a separate checkout and new
run roots for the composed networked/V2 build, which requires Python 3.14.

## Test lanes

The main entry points are:

```sh
make check-portable         # dependency-light research and framework suite
make check-adaptive         # focused adaptive/UI suite on an idle Linux host
make check-distributed-poc  # broker, control, process, archive, and fleet tests
make check-linux            # Linux sandbox and live-launch construction
make check-linux-v2-experimental        # native Linux x86-64 V2 candidate
make check-linux-v2-arm64-experimental  # native Linux ARM64 V2 candidate
make check-linux-v2-live-qualification  # retained authority-inert Linux evidence
make check-darwin-v2-experimental       # native non-translated Darwin V2 candidate
make check-macos-verifier-vm-runner     # Swift/VM contracts; does not boot a reviewed guest
make check-lean             # all pinned Lean projects and Lean-facing tests
make check-lean-linux       # combined Lean/Linux launcher boundary
make check-browser          # real Chromium UI tests; optional extra required
make check-cubic3dc-solver  # optional NumPy/SciPy solver route
make check                  # complete default repository test discovery
```

The portable, installed-package, and reference V2 live-qualification lanes run
on Python 3.14. Exact verifier deployments additionally bind their specific
interpreter/runtime identity in retained evidence.

Local verification supports merging the network runtime and V2 work as
experimental/research code. The [merge verification report](docs/NETWORK_RUNTIME_MERGE_VERIFICATION.md)
records the passing checks and remaining native x86-64 Linux V2, Intel macOS,
legacy Linux/Lean/solver, and hosted CI gaps. Full platform qualification and
verifier deployment approval remain separate.

`make doctor` reports which development prerequisite profiles are available.
The V2 lanes additionally perform their own architecture- and runtime-specific
checks. Required lanes fail rather than silently downgrading to a skipped or
weaker environment. The
adaptive and Linux gates include a real host-capacity preflight, so do not run
either while a live campaign is holding the standard node envelope.

## Repository map

| Path | Purpose |
| --- | --- |
| `src/proofgraph/` | Domain-neutral evidence, validation, execution, storage, and closure kernel. |
| `src/proofgraph_research/` | Authority-inert research contracts, journals, adaptive scheduler, distributed runtime, Codex worker, and UI. |
| `src/proofgraph_*` | Graph-domain adapters and target-specific research/certification components. |
| `problems/` | Frozen calibration, experiment, and continuation inputs. |
| `*_lean_pack/` | Pinned Lean projects used by exact validation and formalization routes. |
| `tools/` | Operator, replay, audit, packaging, and experiment entry points. |
| `tests/` | Unit, integration, adversarial, process, browser, solver, and Lean lanes. |
| `benchmarks/` | Retained calibration and research evidence. |

## Current boundaries and roadmap

Near-term development is aimed at turning the working single-host adaptive POC
into theorem-scale distributed discovery without weakening node capability or
the evidence boundary. The principal missing pieces are:

- production qualification of the opt-in shared transactional coordinator,
  including concurrent workers, long partitions and database outage/restore;
- broader credential-lifecycle and physical-host failover validation beyond
  the bounded two-VM enrollment/revocation/recovery canary;
- physical multi-host validation of collaboration views and audited steering;
- a generic reusable theorem/lemma book and continuation importer; and
- deliberate promotion of strong research candidates into certification and
  referee-ready proof artifacts.

These are product directions, not claims about the current implementation.

## Documentation

- [Running ProofGraph](docs/RUNNING_PROOFGRAPH.md) — canonical adaptive operator guide.
- [Networked adaptive runtime](docs/NETWORKED_ADAPTIVE_RUNTIME.md) — implemented collaboration interfaces, remaining deployment work, and same-build recovery limits.
- [Network infrastructure](docs/network-runtime-infrastructure.md) and [live acceptance](docs/NETWORK_RUNTIME_LIVE_ACCEPTANCE.md) — opt-in PostgreSQL/mTLS runtime, two-VM model results, and qualification limits.
- [Adaptive ProofGraph contract](docs/ADAPTIVE_PROOFGRAPH_V1.md) — scheduling, replay, capability, and budget semantics.
- [Distributed control plane](docs/DISTRIBUTED_CONTROL_PLANE.md) and [readiness](docs/DISTRIBUTED_READINESS.md) — implemented topology and remaining multi-host work.
- [Cross-platform verification](docs/CROSS_PLATFORM_VERIFICATION.md) and [V2 operator runbook](docs/VERIFIER_V2_OPERATOR_RUNBOOK.md) — Linux, native Darwin, and Mac-hosted Linux VM qualification and authority boundaries.
- [Implementation status](IMPLEMENTATION_STATUS.md) — detailed framework state and open gates.
- [Proof Atlas comparison](docs/PROOF_ATLAS_COMPARISON.md) — historical
  2026-08-24 product and architecture snapshot.
- [Problem tournament](docs/PROBLEM_TOURNAMENT_2026_08_29.md) — retained target-selection evidence.
- [Design source](plan.md) — original authority/evidence architecture.
- [Archived former README](docs/history/README_IMPLEMENTATION_RECORD_2026-09-04.md) — the full historical implementation and experiment record formerly kept here.
