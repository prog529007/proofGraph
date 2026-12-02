# Running ProofGraph

Use this guide to install ProofGraph and run adaptive research on one Linux or
macOS machine. For workers on several machines, install the same revision and
continue with the [networked campaign guide](NETWORK_CAMPAIGNS.md).

## Install the checkout

Use Python 3.14 or newer. Install from the same source revision on each
participating host.

```sh
git clone https://github.com/prog529007/proofGraph.git
cd proofGraph
git switch main
git rev-parse HEAD
python3.14 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
proofgraph-adaptive --help
```

For a networked campaign, install the PostgreSQL and certificate dependencies on
each host with `python -m pip install -e '.[network-runtime]'`. Check the installed
command with `proofgraph-network --help`. Activate the environment in each
terminal or invoke the commands from its `bin/` directory. The explorer runs in
an ordinary browser. Playwright is used by browser tests.

Keep the source, tool versions, and identity-bearing options fixed for the
lifetime of a campaign. Paths can differ across network workers. Qualify each
host with its actual paths and use a separate checkout to develop or upgrade.

## Install worker tools

### Linux

Use a native x86-64 or ARM64 VM/host with a working **system systemd manager and
cgroup v2**. Workers currently run as root. Use the host's native GCC on either
architecture. On a fresh Ubuntu 26.04 host, `tools/provision_linux_worker.sh`
installs the pinned clients, Lean layout, and AppArmor configuration. Run it
as root, then sign in to the chosen client. For a manual setup on Debian or
Ubuntu, install the tools under the root account that will run the worker.

```sh
apt-get update
apt-get install -y git curl ca-certificates build-essential bubblewrap \
  libseccomp2 cadical nodejs npm tmux ripgrep file
```

Install Python 3.14 and its venv support using a distribution/runtime source
suitable for the host if they are not already available. Do not replace the
host's system Python. Verify:

```sh
id -u
systemctl is-system-running
test -d /run/systemd/system
test -f /sys/fs/cgroup/cgroup.controllers
uname -m
gcc --version
cadical --version
```

The command preflight below tests the actual namespace, compiler, Lean, and
Codex sandbox capabilities. A systemd state of `degraded` requires inspecting
the failed units; it does not by itself establish that worker execution fails.
On ARM64 Linux add `--linux-profile linux-arm64` to every local launch and
network worker-options file; see [the ARM64 profile](platforms/ADAPTIVE_LINUX_ARM64.md).

### macOS

Use native Python and tools matching `uname -m` (`arm64` or `x86_64`), without
Rosetta. Install Xcode command-line tools and, with Homebrew available:

```sh
xcode-select --install
brew install python@3.14 cadical node tmux
xcrun --find clang
python3.14 --version
cadical --version
```

The [Python](https://formulae.brew.sh/formula/python@3.14) and
[CaDiCaL](https://formulae.brew.sh/formula/cadical) formulas provide native
packages. Skip `xcode-select --install` if the tools are already installed.
Do not use `sudo` for the Mac worker. Apple Silicon has retained native
command/Lean evidence; Intel uses its own backend and native CI lane, with
hardware qualification still outstanding. See [native macOS campaigns](platforms/NATIVE_MACOS_CAMPAIGNS.md).

### Codex and authentication on each worker

Install a native Codex CLI with the strict configuration and command-sandbox
features required by preflight. The recommended qualified client is **0.160.0**;
the npm package layout is discovered automatically:

```sh
npm install -g @openai/codex@0.160.0
codex --version
codex -c 'cli_auth_credentials_store="file"' login
```

Use a user-owned npm prefix on macOS if the default global prefix is not
writable. Do not grant root access merely to install a Mac CLI. The
[official installation guide](https://learn.chatgpt.com/docs/codex/cli) covers
other installers; for a layout the launcher cannot discover, use `--codex`
with the absolute **native executable**, not a Node/shell wrapper. Linux also
needs its matching bundled static outer Bubblewrap helper.

ProofGraph requires a readable, regular `auth.json` under the selected Codex
home, so file-backed login is explicit above. A keychain-only login does not
satisfy this launcher. For headless login, append `--device-auth` if available
for the account. Credential storage and device login are documented in the
[official authentication guide](https://learn.chatgpt.com/docs/auth).

```sh
test -r "${CODEX_HOME:-$HOME/.codex}/auth.json"
```

The default model profile is `gpt-6.1-sol-xhigh`. Select another supported profile
with `--model-profile`. The choices appear in `proofgraph-adaptive --help` and
remain fixed in the saved campaign.

Campaigns accept Codex CLI 0.153.4 and 0.160.0. Use 0.160.0 for a fresh setup,
including older macOS hosts affected by intermediate versions' sandbox policy.
`--preflight-only` can inspect other versions and reports
`codex_version_qualified: false` for an unqualified version.

Ordinary discovery enables model transport, hosted search, and networking for
research commands. Use the [closed benchmark setup](BENCHMARKS.md#closed-proof-reconstruction)
when restricting research access. Codex preflight makes no model calls. Run a
short live calibration on the chosen account and model before a long campaign.

### Concurrent logins and authentication pools

For concurrent researchers, use a private authentication pool with one
independently authenticated login per slot. The pool and its `slot-NN`
directories must be canonical, runner-owned paths with mode 0700; each regular
`auth.json` must have mode 0600. Keep the pool outside source, problem inputs
and campaign artifacts. Replace these example absolute paths with your own:

```sh
install -d -m 0700 /private/proofgraph-codex-pool
install -d -m 0700 /private/proofgraph-codex-pool/slot-00 \
  /private/proofgraph-codex-pool/slot-01
env CODEX_HOME=/private/proofgraph-codex-pool/slot-00 \
  codex -c 'cli_auth_credentials_store="file"' login
env CODEX_HOME=/private/proofgraph-codex-pool/slot-01 \
  codex -c 'cli_auth_credentials_store="file"' login
chmod 0600 /private/proofgraph-codex-pool/slot-00/auth.json \
  /private/proofgraph-codex-pool/slot-01/auth.json
```

Add `--codex-auth-pool /private/proofgraph-codex-pool` and
`--codex-home /private/proofgraph-codex-pool/slot-00` to the saved launch command.
Create one slot per simultaneous researcher. For eight local researchers, use
`--workers 8 --max-concurrent 8`. Size the sum of their memory allowances and the
host reserve to fit the machine and any enclosing systemd slice. The runner
leases slots exclusively through retries and finalization, allowing Codex to
save its refreshes. Sign in to each slot separately because copies of the same
rotating login can leave one another unable to authenticate. Slots on one
account share its usage allowance. Each network host uses private sign-in state.

Claude profiles use `--claude-auth-pool` and independently signed-in
`.credentials.json` files. See [the Claude client guide](CLAUDE_CODE_WORKER.md)
for its configuration-directory and file-backed-login rules.

### Claude Code as an alternative client

A `claude-*` model profile selects the native Claude Code client. The research
graph, artifact and checkpoint formats, and mathematical checks are shared.
Follow the [Claude Code guide](CLAUDE_CODE_WORKER.md) for its pinned version,
sign-in, Linux sandbox setup, and preflight.

### Lean and Lake

Install [Elan](https://github.com/leanprover/elan) under the worker's account,
then install this repository's pinned toolchain:

```sh
elan toolchain install leanprover/lean4:v4.32.2
elan which lean
lake --version
lean --version
```

Run these from the repository so `lean-toolchain` selects the correct version.
Pass `--lean /absolute/toolchain/bin/lean` for a nonstandard installation. On
Linux the identity-bound Lean runtime also expects `lean` and `lake` on the
frozen command PATH as Elan proxies (`/usr/local/bin/lean` and
`/usr/local/bin/lake` linked to `/root/.elan/bin/elan`, with the pinned
toolchain set as Elan's default) and `/root/.elan` readable by the commands
that run inside the outer namespace (`chmod 0711 /root; chmod -R a+rX
/root/.elan`).
On Linux, ProofGraph prepares its identity-bound Lean launcher using the native
compiler; on macOS it uses the native Lean/Lake installation directly.

## Size the worker and preflight

Choose resources for simultaneous **nodes**, not the number of CPU cores or
registered idle workers. For each host, the sum of simultaneously admitted
node memory maxima plus the host reserve must fit available memory. Linux
also checks free swap against the sum of node swap allowances. Setting swap
to zero is supported. On macOS, admission checks physical RAM and the watchdog
samples descendant RSS; other applications can still create memory pressure.

| Example | Node memory high / maximum | Host reserve | Swap per node |
| --- | --- | --- | --- |
| One node on a modest research machine | 6 / 8 GiB | 2 GiB | 0 |
| One larger node on a 32 GiB VM | 16 / 20 GiB | 4 GiB | 8 GiB, if available |
| Two nodes on a shared host | Choose each envelope so their sum fits | At least 2–4 GiB | Sum must fit Linux free swap |

`MemoryHigh` and per-node swap controls apply only on Linux. Mac resource
limits are sampled, not kernel-atomic cgroup guarantees. If you omit resource
flags, the older large Linux defaults are **24 GiB per node + 4 GiB reserve
and 8 GiB swap**; use explicit values on smaller machines.

The node task default is now 2,048 (`--node-processes`; Linux counts threads too).
`--node-tool-threads` sets per-tool parallelism defaults; if omitted it is derived
from available CPU affinity divided by simultaneous nodes. Match Lean `-j` and
build-tool job counts to this allowance instead of running several all-core builds.
A rejected thread/fork is recorded, but does not itself kill the research agent;
the OS task ceiling, memory limits and deadline remain enforced.

The following preflight uses the first row and creates no campaign:

```sh
proofgraph-adaptive --preflight-only \
  --run-root "$PWD/runtime/preflight-unused" \
  --workers 1 --max-concurrent 1 \
  --node-memory-high-bytes 6442450944 \
  --node-memory-bytes 8589934592 --node-swap-bytes 0 \
  --host-memory-reserve-bytes 2147483648
```

macOS defaults to its native architecture; `--worker-platform darwin-arm64`
or `darwin-x86_64` pins it explicitly. Linux defaults to x86-64. If preflight
rejects missing tool/runtime capabilities, resolve that error before launching.
It never silently falls back to unsandboxed execution or a weaker model.

## Pick a problem and launch

Prepare a UTF-8 problem file using the [problem guide](CHOOSING_A_PROBLEM.md).
The run root must be fresh. Keep run data outside temporary directories.

```sh
proofgraph-adaptive \
  --run-root "$HOME/proofgraph-runs/my-campaign-001" \
  --problem /absolute/path/to/problem.txt \
  --workers 1 --max-concurrent 1 \
  --max-nodes unlimited --max-depth unlimited --max-children 8 \
  --node-wall-time-ms 5400000 --node-tool-calls 512 \
  --node-search-events 128 --node-output-bytes 4194304 \
  --node-memory-high-bytes 6442450944 \
  --node-memory-bytes 8589934592 --node-swap-bytes 0 \
  --node-processes 2048 --host-memory-reserve-bytes 2147483648 \
  --run-wall-time-ms 86400000 --ui-port 8785
```

This runs for up to 24 hours and allows 90 minutes per node. For a short live
calibration, choose a known answer and set a smaller campaign duration and node
ceiling. Ten minutes per node (`--node-wall-time-ms 600000`) gives the session
room to exercise research and handoff. See [Deadlines and account usage](#deadlines-and-account-usage)
for the reserved write-up time.

Save the exact command and `git rev-parse HEAD` with the run. An SSH disconnect
should not own the campaign lifetime: start a persistent `tmux` session first
(`tmux new -s proofgraph`), run the command there, and detach with Ctrl-b d.
On Mac, prefix the command with `caffeinate -i` and keep the machine powered
and awake. Linux systemd supervision is also suitable; allow the full campaign
deadline plus drain time and preserve logs. Avoid upgrading tools mid-campaign.

## Inspect, stop, and resume

Open <http://127.0.0.1:8785/>. For a remote host:

```sh
ssh -N -L 8785:127.0.0.1:8785 YOUR_USER@YOUR_HOST
```

The explorer shows dependencies, saved evidence, worker activity, and failures.
The launcher prints the private token-file path for the `adaptive-local-operator`
principal. Use it to defer, release, or prioritize nodes that have yet to start.
The browser holds the token in memory.

Read `status.json` below the run root, including after the launcher exits.

```sh
python -m json.tool "$HOME/proofgraph-runs/my-campaign-001/status.json"
```

| Status | Meaning |
| --- | --- |
| `settled` | The research frontier finished. Inspect the mathematical results. |
| `finalized` | Deadline consolidation finished and saved its report or partial evidence inventory. |
| `budget_exhausted` | A campaign limit was reached. The CLI returns exit code 2, which systemd can report as `failed (exit-code)`. Use the diagnostic and node evidence to identify the cause. |

Ctrl-C closes admission and drains existing work. To resume an interrupted
campaign, rerun its saved command with `--resume` in place of `--problem ...`.
Keep its source, tools, paths, and resource settings. Resume preserves the
original absolute deadline. For expired campaigns, see [Continue or upgrade](#continue-or-upgrade).

### Passive hourly research checkpoints

Local campaigns take passive snapshots once an hour by default, timed from the
original start. Set `--checkpoint-interval-seconds 0` to disable them or pass a
positive interval in seconds. `--checkpoint-max-storage-mib` sets the additional
storage budget. These observation options can change on resume.

- `checkpoints/latest.json` points to the latest capture's `report.md` and
  `manifest.json`, with findings, gaps, draft hashes, source references, and
  available usage counters. `checkpoints/health.json` records skipped captures
  and collector errors. `status.json` links both files.
- The collector reads committed state in a short SQLite read transaction.
  It then copies eligible small drafts from worker `work/` and `outputs/`, or
  a standalone control's `workspace/`. It reuses unchanged drafts by hash.
  Submitted evidence and logs stay in the original store. Preserve the whole
  run directory alongside the snapshots.
- Captures exclude hidden or generated directories, symlinks, and special
  files. Each capture records its time window and detected omissions. Drafts
  may be incomplete, and native usage counters can omit active or unretained
  requests. Interpret the files as observed progress and check exact result
  versions separately.

| Checkpoint limit | Default |
| --- | --- |
| Extra storage per run | 64 MiB |
| New drafts per capture / maximum file size | 4 MiB / 1 MiB |
| Read rate / maximum draft and evidence reads | 256 KiB/s / 8 MiB |
| Cooperative CPU and elapsed budget | 1 CPU second / 30 seconds |
| Free disk space preserved | 512 MiB |

Drafts use at most half the storage budget so later metadata can still be
saved. A busy collector lock or reached limit produces a skip or an omission.
The research process continues independently and requests a final snapshot on
shutdown. Check the final receipt before copying the run. Missed intervals stay
missing and a terminated host cannot finish an export.

The installed collector can inspect a local run or standalone control from
outside its research workspace.

```sh
proofgraph-checkpoints --run-root /absolute/run-root --once
proofgraph-checkpoints --run-root /absolute/run-root \
  --interval-seconds 3600 --max-storage-mib 16
```

Use `proofgraph-checkpoints --help` for capture limits. The collector sees local
files and SQLite state. For network runs, capture unpublished drafts on the
worker hosts separately. The local collector does not merge those snapshots or
read a remote PostgreSQL object store.

## Deadlines and account usage

Fresh campaigns of at least ten minutes reserve their last 10% for handoff and
synthesis by default, capped at one hour. In a 24-hour run, research stops at
hour 23 and active researchers have ten minutes to write up their work. The
same workers then run accumulators and an editor, leaving time for export.
Synthesis can begin earlier if the research frontier settles. The hard deadline
bounds model work, and the completion drain and file export can finish later.

Use `--synthesis-reserve-ms 1800000` for a 30-minute reserve or
`--synthesis-reserve-ms 0` to disable it. The plan is saved at creation. Old
manifests without a plan keep their original behavior. New research admissions
close a little before the research cutoff, with a guard bounded by five minutes,
one fifth of the node allowance, and one tenth of the research window.

Research nodes of at least two minutes can reserve 20% of their time, capped at
15 minutes, for a final pass in the same workspace. Accumulators and the editor
use their full remaining allowance for their reporting task. Inspect
`synthesis/report.md`, `synthesis/findings.json`, and the original files in the
[proof dossier](PROOF_PACKAGES.md#the-exported-dossier). The source inventory is
saved before synthesis and after drain, allowing review even if the editor fails.

### Low account usage

The local launcher can start wrap-up early when all observed quota groups in
the login pool run low. Slots with the same provider account ID form one group.
The default reserve is 5%. Sustained consumption can raise it to at most 10%
when the forecast needs more synthesis allowance. Stale readings, expired
windows, and resets are accounted for in `status.json` under `usage.quota_groups`.
The Codex client is queried while the runner holds the login lease between
attempts. Claude Code reports usage in its native events.

With `--allow-codex-credits`, confirmed available Codex credits let research
continue through low or exhausted included usage. The paid transition requires
provider confirmation. A depleted balance, a spend control, or another denial
can still stop research. Set the flag when creating the campaign and record the
choice for comparisons.

Early handoff saves its cutoff across resume. Active researchers have up to two
minutes, within their remaining allowances, to save progress. Accumulators and
the editor keep their original cutoffs. `usage_limit_synthesis_complete` reports
the completed wrap-up. Without a synthesis plan, the run stops and can resume
after the usage reset if time remains. Network campaigns use their fixed
synthesis deadline and do not aggregate remote account quotas.

Codex attempts that fail only from provider rate limiting can retry in the same
workspace, with backoff from five seconds to five minutes and the original time
bounds. A known usage reset can determine the wait. The first two rate-limited
streams stay available, with compact counters for subsequent retries and the
count in `provider-rate-limit-retries:N`.

### Convergence qualification

Before a long eight-worker comparison, run the known-answer collaboration test
on the intended host with its native tools and private login pool.

```sh
PYTHONPATH=src python3.14 -B tools/run_campaign_qualification.py \
  --convergence --run-root /absolute/new/qualification-run \
  --codex-home /private/proofgraph-codex-pool/slot-00 \
  --codex-auth-pool /private/proofgraph-codex-pool
```

Add the host-specific executable, resource, and platform flags from your launch
command. The test uses eight Sol/xhigh workers and a 30-minute cap, including a
15-minute reserve for handoff, accumulators, and the editor. It checks actual
concurrent leases, memory snapshots, cross-branch references, a join, and saved
known answers. The [October 13 qualification record](../benchmarks/general_discovery_2026_10_06/QUALIFICATION.md#eight-worker-convergence-update-october-13)
describes the partial live qualification and the separate corrected replays.

See [proof collaboration](PROOF_PACKAGES.md#earlier-collaboration-and-an-active-proof-plan)
for the scoping, memory, and proof-gap mechanisms this exercises. For comparison
settings and evidence retention, use the [benchmark guide](BENCHMARKS.md).

## Continue or upgrade

After expiration or a change to source or tools, start a new campaign. Use the
[Hajós V8-to-V9 example](../problems/adaptive_hajos_delta6_v9_2026_09_03/README.md)
for a target-specific continuation. It imports earlier packets with provenance
and labels unaccepted recovery material separately. Preserve the original run
with its source revision and deadline.

### Optional large computational certificates (local campaigns)

Ordinary research packets and continuation checkpoints remain deliberately
small. For a problem requiring a large computational certificate, local Linux
and macOS campaigns can explicitly enable a separate authority-inert channel:

```sh
--large-evidence-file-bytes 536870912 --large-evidence-total-bytes 2147483648
```

Both defaults are 0 (disabled); set both together. Limits are at most 512 MiB per
file, 2 GiB per attempt, and 128 files. Workers place single-link regular files
under `work/evidence/`, then name the relative file, whole-file SHA-256 and
mathematical scope in a small report. These files are not declared outputs or
continuation checkpoints. After the child stops, the trusted runner streams
at most 1 MiB chunks into local quarantine and retains a canonical index with
exact identities and explicit rejection/partial-capture receipts. A changed,
linked, unsafe or oversized file cannot become a retained candidate.

The native experiment runner reconstructs complete files before freezing the
checker inventory, verifying every chunk and the independent whole-file hash.
Only an independent problem checker can validate their mathematical content;
retention grants no proof authority. Both chunks and reconstructed copies count
against the experiment's retained storage: a 512 MiB certificate needs roughly
1 GiB plus logs. The transport limits are execution-identity-bound, so changing
them requires a fresh campaign. Multi-host upload is not supported by this
channel; network workers reject these options rather than implying transfer.

The [development checks](DEVELOPMENT_CHECKS.md) describe optional native, Lean,
network, and browser validation lanes. They are developer verification tools;
the exact worker preflight and a bounded calibration are the relevant first
operator steps.
