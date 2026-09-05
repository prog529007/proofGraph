# Running ProofGraph

This is the concise operator guide for the current ProofGraph checkout. The
longer design, experiment, and trust-boundary records remain authoritative for
their individual scopes; this document identifies the supported entry points
without turning a research POC into a production claim.

## Choose the path you mean to run

ProofGraph has two deliberately separate operating layers:

1. The deterministic evidence engine builds reviewed problem packages, runs
   bounded generators and validators, and derives policy-relative closure from
   exact retained evidence. Start with the approved synthetic or C5 replay in
   the root [`README.md`](../README.md).
2. The adaptive research runtime lets a full-strength Codex worker propose and
   execute new proof, counterexample, critic, repair, continuation, and join
   nodes from checked intermediate states. Its graph and packets are
   **authority-inert research material**. Checker acceptance preserves a
   usable handoff; it does not certify a theorem.

The current adaptive launcher is a single-managed-host Linux POC. Internally it
uses the distributed child-campaign, broker, fencing, and control machinery,
but its workers connect over loopback and share one host failure domain. The
separate fixed-portfolio Total Coloring launcher is documented in
[`THEOREM_SCALE_DISTRIBUTED_CAMPAIGN_RUNBOOK.md`](THEOREM_SCALE_DISTRIBUTED_CAMPAIGN_RUNBOOK.md).
There is not yet an operator-ready multi-host adaptive launcher.

The default live profile is `linux-x86_64`. Native ARM64 Linux guests use the
explicit experimental `--linux-profile linux-arm64` profile and its separate
[preflight and acceptance gates](ADAPTIVE_LINUX_ARM64.md). This is adaptive
research support, independent of the restricted Mac-hosted verifier VM.

## Install and check the checkout

Use the Python version declared by [`pyproject.toml`](../pyproject.toml). A
development installation has no mandatory third-party Python dependencies:

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -e .
make doctor
make check-portable
```

`make check-adaptive` is the focused adaptive-runtime gate on a compatible
Linux host. `make check` runs the complete default repository suite. The
platform-specific Linux, Lean, browser, distributed, and optional solver gates
and their prerequisites are listed in
[`DEVELOPMENT_CHECKS.md`](DEVELOPMENT_CHECKS.md). Playwright is needed only for
the headless browser test lane, not to serve or view the ordinary UI.

## Live adaptive prerequisites

Before a live model-backed run, use a clean, retained checkout and verify:

- root-owned native Linux (x86-64 by default, or explicit `linux-arm64`) with the system systemd manager and cgroup-v2 memory
  and pids controllers;
- working Bubblewrap, Landlock, libseccomp, and ordinary resource limits;
- a Codex CLI installation and an authenticated, regular
  `${CODEX_HOME:-$HOME/.codex}/auth.json` readable by the root launcher;
- live internet access for the model service, hosted search, and
  model-launched research commands;
- the `lean-toolchain` version installed through Elan, plus Lake, CaDiCaL,
  Bash, Python, GCC, and G++; and
- enough *currently available* RAM and swap for every concurrently admitted
  node plus the host reserve.

The standard one-node profile requires at least 28 GiB `MemAvailable` in total:
a 24 GiB node maximum plus a 4 GiB host reserve. It also requires 8 GiB free
swap. A smaller machine must use a deliberately smaller containment envelope;
it must not advertise resources the host cannot honor. Preflight the exact
checkout with:

```sh
git status --short
git rev-parse HEAD 'HEAD^{tree}'
PYTHONPATH=src python3 -B tools/proofgraph_doctor.py --pretty
test -r "${CODEX_HOME:-$HOME/.codex}/auth.json"
codex --version
elan which lean
cadical --version
grep -E '^(MemAvailable|SwapTotal|SwapFree):' /proc/meminfo
```

The live worker binds source, executable, toolchain, containment, and absolute
path identities. Do not edit or switch the checkout, replace the compiler or
Lean runtime, or change identity-bearing flags while a campaign is running.
For an unattended theorem-scale run, use a clean detached worktree or other
immutable source mount and supervise the launcher independently of the SSH
session. Retain run state below `/root/proofgraph-runs`, not `/tmp`.

## Start a fresh adaptive campaign

The problem file is opaque UTF-8 research context. It should state the exact
question, definitions, known results, desired evidence, and nonclaims. The run
root must be new or empty and must not be a symbolic link.

Run this from the repository root as `root`:

```sh
PYTHONPATH=src python3 -m proofgraph_research.adaptive_local \
  --run-root /root/proofgraph-runs/<run-id> \
  --problem /absolute/path/to/problem.txt \
  --workers 1 \
  --max-nodes unlimited \
  --max-depth unlimited \
  --max-children 8 \
  --max-concurrent 1 \
  --node-wall-time-ms 5400000 \
  --node-tool-calls 512 \
  --node-search-events 128 \
  --node-output-bytes 4194304 \
  --node-memory-high-bytes 21474836480 \
  --node-memory-bytes 25769803776 \
  --node-swap-bytes 8589934592 \
  --node-processes 512 \
  --host-memory-reserve-bytes 4294967296 \
  --run-wall-time-ms 86400000 \
  --ui-port 8785
```

This is unlimited only in adaptive node count and causal depth. The campaign
still has a fixed 24-hour admission deadline; each node has a 90-minute wall
limit, bounded tool/search/output allowances, and aggregate cgroup memory,
swap, and task limits. At the campaign deadline, a live Codex process is
clamped to the time remaining. The launcher then performs bounded drain and
completion reconciliation; it does not grant the last node another 90 minutes.

The current adaptive model and maximum reasoning profile are intentionally
fixed by source rather than exposed as casual CLI overrides. Use `--help` for
path overrides needed by a nonstandard but deliberately frozen tool layout.

## View and inspect the run

The launcher prints the local UI URL. It serves the adaptive DAG, dependency
and result relationships, evidence view, worker/lease state, and campaign
resource window from retained records. It binds to loopback by default. From
another machine, forward it rather than exposing it publicly:

```sh
ssh -N -L 8785:127.0.0.1:8785 root@<vm-host>
```

Then open `http://127.0.0.1:8785/` locally. The UI is an observation and
fleet-control surface, not mathematical authority. Campaign pause/priority or
worker drain controls do not edit an agent's proof prompt. When the adaptive
launcher is used, the same operator credential can submit append-only,
auditable scheduling decisions for an unactivated node: defer, release, or set
priority. This limited steering never rewrites a node or preempts a live lease;
prompt-changing research steering remains future work. The launcher prints the
non-secret principal `adaptive-local-operator` and the owner-only bearer path
`<run-root>/operator.token`; paste those values into the UI when issuing a
control or steering request. The browser keeps the bearer in DOM memory only
and does not persist it.

The durable machine-readable summary is `<run-root>/status.json`:

```sh
python3 -m json.tool /root/proofgraph-runs/<run-id>/status.json
```

Treat that file and the journals as the campaign result. In particular,
`budget_exhausted` is an honest terminal condition and the CLI intentionally
returns status 2 for it. An outer systemd unit can consequently display
`failed (exit-code)` even when there was no infrastructure failure. Read
`status`, `diagnostic`, broker counts, and the exploration graph before
classifying the run.

## Stop and resume the same campaign

`Ctrl-C` closes admission and enters a journal-safe drain. A leased finite node
may finish or reach its node/campaign deadline while the broker and journals
remain available. Resume from the same frozen source and repeat every original
identity-bearing budget and containment value:

```sh
PYTHONPATH=src python3 -m proofgraph_research.adaptive_local \
  --run-root /root/proofgraph-runs/<run-id> \
  --resume \
  --workers 1 \
  --max-nodes unlimited \
  --max-depth unlimited \
  --max-children 8 \
  --max-concurrent 1 \
  --node-wall-time-ms 5400000 \
  --node-tool-calls 512 \
  --node-search-events 128 \
  --node-output-bytes 4194304 \
  --node-memory-high-bytes 21474836480 \
  --node-memory-bytes 25769803776 \
  --node-swap-bytes 8589934592 \
  --node-processes 512 \
  --host-memory-reserve-bytes 4294967296 \
  --run-wall-time-ms 86400000 \
  --ui-port 8785
```

Resume never resets or extends the retained absolute deadline. It also cannot
silently migrate a campaign whose worker, checker, source closure, compiler,
containment, or policy identity changed.

`--resume` is same-build crash recovery, not an upgrade mechanism. Reopen a
run only with its exact retained source build and persistence/wire profiles.
Do not hot-replace the coordinator, workers, or UI assets during a campaign,
and do not use a newer checkout to open an older run root. After a version or
schema change, start a new campaign unless a version-specific migration tool
explicitly authorizes that transition; this checkpoint provides no such
migration tool.

## Continue after an expired campaign

An expired run cannot be extended with `--resume`. A continuation is a **new
campaign** whose problem context explicitly imports selected prior material.
The current repository does not yet expose a generic continuation or theorem
"book" CLI.

The Hajós V8-to-V9 package is the worked example:
[`problems/adaptive_hajos_delta6_v9_2026_09_03/README.md`](../problems/adaptive_hajos_delta6_v9_2026_09_03/README.md).
Its target-specific builder opens the frozen V8 ledger read-only, strictly
replays its adaptive graph, verifies accepted packet and CAS identities, and
embeds accepted outputs separately from explicitly unaccepted recovery
workspaces. V9 starts a fresh broker, deadline, identities, and exploration.
Do not copy old packets into a new prompt without equivalent provenance and
acceptance/recovery labeling.

## Distributed boundary

The repository also contains a fixed four-worker, single-VM portfolio runtime
with durable control, authenticated worker identities, restart-safe completion
spools, collaboration UI, archive/reopen tooling, and explicit child-to-parent
joins. Its runnable target-specific path is the static Total Coloring A/B/C
workflow in the theorem-scale runbook linked above.

That path is not the adaptive launcher shown here, and neither is a physical
multi-host service. PostgreSQL or another network broker, shared object
storage deployment, coordinator failover/election, managed enrollment service,
an operator-ready external adaptive worker CLI, cross-theorem reuse, and
arbitrary node-prompt steering remain outside the current operating boundary.
The implementation checkpoint and its exact nonclaims are recorded in
[`NETWORKED_ADAPTIVE_RUNTIME.md`](NETWORKED_ADAPTIVE_RUNTIME.md).
