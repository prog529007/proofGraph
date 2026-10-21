# ProofGraph

ProofGraph runs sustained mathematical research as an adaptive graph of agents.
Starting from a problem, workers investigate proof ideas, search for
counterexamples, run computations, and propose the next questions. Successor
nodes receive the results, dependencies, and workspace checkpoints they need
to continue the work. The current focus is finite and parameterized graph theory.
Campaign-local mathematical memory lets new nodes find results from other
branches and retrieve their exact evidence. The scheduler favors important
proof gaps, limits redundant review, and periodically assembles theorem packages
before the final deadline synthesis. Shared findings remain research claims,
not automatically certified theorems.
Versioned proof dependencies and disputes remain visible through final synthesis;
campaigns export a [portable proof dossier](docs/PROOF_PACKAGES.md) with original
proof files and explicit gaps, not only a generated summary.

You can run a campaign on one Linux or macOS machine, or connect independently
enrolled workers to a shared coordinator. The browser explorer shows the graph,
evidence, worker assignments, and collaboration as the campaign develops.

## Start here

- **One machine:** [Install and run a campaign](docs/RUNNING_PROOFGRAPH.md).
- **Several machines, including Linux and Mac workers:**
  [Run a networked campaign](docs/NETWORK_CAMPAIGNS.md).
- **Choose a research target:** [Problem guide](docs/CHOOSING_A_PROBLEM.md),
  [problem template](problems/research_problem_template.txt), and the
  [October candidate report](docs/research/PROBLEM_TOURNAMENT_2026_10_GENERAL.md).
- **Compare methods or measure reuse:**
  [Run the current adaptive-versus-vanilla benchmark](docs/BENCHMARKS.md), or
  use the [comparative experiment harness](docs/PROOF_EXPERIMENTS.md).

Ordinary campaigns use `main`; development branches are not prerequisites.
Use the [documentation index](docs/README.md) and
[current architecture and limits](docs/ARCHITECTURE.md) for the live framework.
Reproducible benchmarks use their recorded immutable source tag instead.

## Install

Use Python **3.14 or newer**. On each machine, retain the same source revision
for the lifetime of a campaign:

```sh
git clone https://github.com/prog529007/proofGraph.git
cd proofGraph
python3.14 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[network-runtime]'
proofgraph-adaptive --help
proofgraph-network --help
```

Workers also need an authenticated native Codex CLI (or, with a `claude-*`
model profile, a signed-in native Claude Code client), internet access, Lean
**4.32.2**/Lake, CaDiCaL, and a native compiler. The
[installation guide](docs/RUNNING_PROOFGRAPH.md#install-worker-tools) covers
these dependencies and authentication;
[Claude Code as a research client](docs/CLAUDE_CODE_WORKER.md) covers the
second client and its qualification status. A coordinator needs Python and PostgreSQL
connectivity; it does not need the workers' mathematical tools or model credentials.

For long-running local campaigns, use `--codex-auth-pool /private/pool` with
one independently logged-in `slot-NN` directory per concurrent researcher.
The runner leases each login exclusively and lets Codex persist token refreshes.
Do not copy a single rotating login into several slots or share it across
concurrent hosts. See the [login-pool setup](docs/RUNNING_PROOFGRAPH.md#concurrent-logins-and-authentication-pools).
Claude profiles take `--claude-auth-pool` with the same layout, one
independently signed-in `.credentials.json` per slot; see
[Claude Code as a research client](docs/CLAUDE_CODE_WORKER.md).

| Worker platform | Execution requirements |
| --- | --- |
| Linux x86-64 | Root, systemd, cgroup v2, working Bubblewrap and native tools. |
| Linux ARM64 | Same Linux requirements, with explicit `--linux-profile linux-arm64`. |
| macOS Apple Silicon | Native ARM64 tools and Xcode command-line tools; no root or VM. |
| macOS Intel | Native x86-64 tools; the backend is implemented, but native Intel qualification remains outstanding. |

Linux enforces node memory and task limits through cgroups. macOS uses the
Codex command sandbox and a watchdog that samples descendant memory/process
usage; these resource guarantees differ. Every worker runs a command-only
preflight before admission. See [native macOS details](docs/platforms/NATIVE_MACOS_CAMPAIGNS.md).

## A first campaign

After installing worker tools, prepare a UTF-8 problem file and run:

```sh
proofgraph-adaptive \
  --run-root "$PWD/runtime/my-first-campaign" \
  --problem /absolute/path/to/problem.txt \
  --workers 1 --max-concurrent 1 \
  --max-nodes unlimited --max-depth unlimited \
  --node-memory-high-bytes 6442450944 \
  --node-memory-bytes 8589934592 --node-swap-bytes 0 \
  --host-memory-reserve-bytes 2147483648 \
  --run-wall-time-ms 86400000 --ui-port 8785
```

On Linux, run under the root account that owns the tools and authentication;
on ARM64 Linux also pass `--linux-profile linux-arm64`. On macOS the native
backend is selected automatically. This example allows one 8 GiB node and a
2 GiB host reserve. Adjust those values for your machine and computations.
The [runbook](docs/RUNNING_PROOFGRAPH.md) explains preflight, supervision,
resource sizing, stopping, and resume.

Open <http://127.0.0.1:8785/>. For a remote host, forward the port:

```sh
ssh -N -L 8785:127.0.0.1:8785 YOUR_USER@YOUR_HOST
```

For separate worker processes or multiple hosts, use the
[networked campaign guide](docs/NETWORK_CAMPAIGNS.md) instead. It includes private
database setup, worker profiles, SSH transport, enrollment, mixed-platform
routing, a 24-hour discovery configuration, and status after shutdown.

## What the framework does

```mermaid
flowchart LR
    Q[Research question] --> C[Adaptive coordinator]
    C --> W[Independently leased research nodes]
    W --> R[Checked packets and retained workspaces]
    R --> C
    R --> D[Dependent nodes, critics, continuations and joins]
    D --> C
    R -. selected proof candidates .-> V[Independent validation and formal verification]
```

- **Adaptive discovery:** model-proposed proof, counterexample, computation,
  formalization, critic, repair, continuation, and synthesis work is admitted
  through a deterministic scheduler. Nodes and attempts are immutable;
  dependencies, duplicate proposals, budgets, and causal handoffs are explicit.
- **Capable research agents:** the default `gpt-6.1-sol` profile runs at extra-high
  reasoning with web research, command networking, shell, Python, Lean, SAT,
  and compiler access; Claude Code profiles use the same boundary. Ordinary discovery keeps internet access on.
  There is no automatic model downgrade. Account access to that profile is a
  prerequisite; local preflight cannot establish provider availability.
- **Durable network collaboration:** PostgreSQL owns coordinator state and
  content-addressed objects. Workers use HTTPS/mTLS, distinct credentials,
  local caches and completion outboxes. Enrollment, profile routing, checkpoint
  transfer, bounded retries, and coordinator replacement preserve provenance.
- **An observable campaign:** the UI exposes exploration and worker/host
  relationships. Authenticated scheduling controls can defer, release, or
  prioritize unactivated nodes. They do not rewrite a running agent's question.
- **Independent checking:** research packet acceptance checks structure,
  provenance, and handoff contracts. The separate certification kernel checks
  exact claims, certificates, Lean results, reproduction, and proof closure.
- **Deadline consolidation:** long campaigns reserve time for worker handoffs,
  parallel evidence accumulators, and a final synthesis on the same worker pool.
  The exported report separates reported claims, evidence, contradictions and
  unfinished work; synthesis does not grant mathematical authority.

A checked research packet is **not a theorem proof**. A settled campaign may
have useful partial results, an unresolved conjecture, or a failed branch.
The comparison harness separately measures independently checked success,
usage, lemma reuse, and transfer.

For new comparisons, follow the [benchmark runbook](docs/BENCHMARKS.md): eight
adaptive researchers versus one vanilla Codex conversation, Sol/xhigh, a shared
problem brief and a fixed deadline including reporting. It includes existing
problem briefs, explicit resource settings and commands for both arms.
The `benchmark-ready-2026-10-21-v2` tag pins this mainline checkpoint; no development
branch or source patch is needed. The older
[general-discovery suite](benchmarks/general_discovery_2026_10_06/README.md)
retains its historical Astra/single-stream settings. Neither condition is an
equal-inference comparison or evidence of mathematical superiority by itself.

## Present limits

The network runtime supports at most **100 nodes, eight active nodes, eight
approved execution profiles, and a fixed 24-hour campaign window**. Local
adaptive campaigns allow unlimited node count and depth within their time and
resource budgets. Each ordinary research node has up to 90 minutes.

Network workers may join during a campaign using a profile approved at creation.
Adding a new execution profile, upgrading source/tools, or extending an expired
deadline requires a new campaign. A generic cross-campaign theorem-book importer
is not yet available; retained continuation examples are target-specific.

This is a research implementation. PostgreSQL is one durable dependency;
database HA and production-scale operation are not established. Recorded
[live two-VM evidence](docs/history/acceptance/NETWORK_RUNTIME_LIVE_ACCEPTANCE.md),
[concurrent two-VM failover](docs/history/acceptance/NETWORK_RUNTIME_CONCURRENT_ACCEPTANCE.md),
[Mac Studio / fleet-catalyst coordinator partition](docs/history/acceptance/NETWORK_RUNTIME_FLEET_ACCEPTANCE.md), and
[native Mac evidence](docs/platforms/NATIVE_MACOS_CAMPAIGNS.md) have explicit hardware and
test boundaries. Research campaigns do not require production-verifier approval.

## Development and design

```sh
# Portable verifier fixtures require a non-root development account:
make check-portable
make check-package-entry-points
# Requires a dedicated PostgreSQL test database:
PROOFGRAPH_NETWORK_TEST_DSN_FILE=/absolute/private/test-dsn make check-network-runtime
```

Use the [development checks](docs/DEVELOPMENT_CHECKS.md) for native Linux/macOS,
Lean, browser, and optional solver lanes. Browser automation and SciPy are
optional extras, not prerequisites for the ordinary explorer.

| Path | Contents |
| --- | --- |
| `src/proofgraph_research/` | Adaptive discovery, workers, distributed runtime, experiments, and UI. |
| `src/proofgraph/` | Evidence, validation, execution, storage, and proof-closure kernel. |
| `src/proofgraph_*` | Domain adapters and target-specific components. |
| `problems/` | Research inputs, frozen calibrations, and continuation examples. |
| `*_lean_pack/` | Pinned Lean projects. |
| `docs/`, `benchmarks/` | Designs, runbooks, and retained evidence. |

The [current architecture](docs/ARCHITECTURE.md) explains discovery, distributed
coordination and checking. The [documentation index](docs/README.md) separates
operator guides, technical references, optional verifier workflows and history.
The [original project design](docs/history/design/ORIGINAL_DESIGN.md) and
[earlier implementation README](docs/history/README_IMPLEMENTATION_RECORD_2026-09-04.md)
remain historical references, not today's roadmap or installation instructions.
