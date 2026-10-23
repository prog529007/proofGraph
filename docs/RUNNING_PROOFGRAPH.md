# Running ProofGraph

This guide runs adaptive research on one Linux or macOS machine. For separately
enrolled workers, including a mixture of Linux and Mac hosts, continue with
[networked campaigns](NETWORK_CAMPAIGNS.md) after installing the worker tools.
Both paths use the same discovery graph, packet/checkpoint handling, and Codex
research profile. The separate production-verifier approval workflow is not
required to run research.

## Install the checkout

Use Python 3.14 or newer. Check `python3.14 --version` before creating the
environment; an older distribution's `python3` is not sufficient. On every
coordinator and worker:

```sh
git clone https://github.com/prog529007/proofGraph.git
cd proofGraph
git switch main
python3.14 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[network-runtime]'
proofgraph-adaptive --help
proofgraph-network --help
```

The network extra supplies PostgreSQL and certificate clients. Local-only
research can use `pip install -e .`. No Playwright package is needed to serve
or view the browser explorer. Keep the environment activated in every terminal,
or use the absolute `.venv/bin/proofgraph-adaptive` and `proofgraph-network` paths.

For a remote worker, check out the coordinator's exact `git rev-parse HEAD`,
then install it there. Absolute installation paths may differ between hosts;
qualify each host separately. Once a campaign starts, keep its source, Python,
Codex, compiler, Lean, and identity-bearing options fixed. Use a separate clone
or detached worktree for development and upgrades.

## Install worker tools

### Linux

Use a native x86-64 or ARM64 VM/host with a working **system systemd manager and
cgroup v2**. Workers currently run as root. A generic unprivileged container
does not supply this boundary. The Lean role runtime binds whatever native
GCC the host provides, on both architectures. `tools/provision_linux_worker.sh`,
run as root on a fresh Ubuntu 26.04 host (the release whose packages supply
Python 3.14 directly), performs the whole installation below, including the
Lean layout, the pinned clients, and the AppArmor steps; it installs no
sign-in. Under the root account that will run the worker, install the
distribution's native tools; for Debian/Ubuntu:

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

Each worker needs access to the default `gpt-6.1-sol` model with extra-high
reasoning; `--model-profile gpt-6.1-sol-high` lowers the effort, and
`gpt-6-astra-xhigh`, `gpt-6-astra-high` or `gpt-5.6-sol-max` explicitly selects
another supported profile. The October 6 prospective benchmark suite pins
`gpt-6-astra-xhigh` for both arms, including accumulators and the final editor;
this does not rewrite historical campaigns or change ordinary-launch defaults.
Campaigns accept only the versions in `CODEX_QUALIFIED_VERSIONS` (currently
0.153.4 and 0.160.0); use 0.160.0 for a new installation. It also avoids the
Seatbelt-policy incompatibility of intermediate clients on macOS 13 and 14.
`--preflight-only` can inspect another version and reports
`codex_version_qualified: false`, but that is not permission to launch it.
Qualifying a new client is a development change, not a reason to bypass
preflight or edit a frozen benchmark.
Internet access is enabled for normal discovery: model transport, hosted
search, and research commands. `--research-network disabled` is for local
restricted comparison experiments; do not use it for ordinary network discovery.
Preflight uses no model calls, so a short real calibration is still the way to
check account/model availability before committing a full day.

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
Create enough independently signed-in slots for simultaneous researchers.
The local adaptive launcher supports up to eight: set both `--workers 8` and
`--max-concurrent 8`. For the current benchmark condition explicitly select
`--model-profile gpt-6.1-sol-xhigh`. Size per-node memory times concurrency,
plus the host reserve, below available RAM and the enclosing slice's limit.
The runner leases each slot exclusively through retries and finalization;
Codex persists its own refreshes. Do not copy one rotating refresh grant into
several slots, share it across concurrent hosts, or print credentials. A pool
does not establish model access or guarantee enough account allowance.
Preflight validates the pool while idle. Network workers need separate private
login state on each host; coordinator state contains no model credentials.

Claude profiles use `--claude-auth-pool` and independently signed-in
`.credentials.json` files. See [the Claude client guide](CLAUDE_CODE_WORKER.md)
for its configuration-directory and file-backed-login rules.

### Claude Code as an alternative client

A `claude-*` model profile drives Anthropic's Claude Code instead of Codex
through the same worker boundary, with the same scratch tree, sandbox
semantics, checks, and journals. Install Claude Code with its native installer
and sign in once with `claude` (a file-backed sign-in under `~/.claude`); the
launcher reuses that sign-in the way it reuses Codex's `auth.json`. Pass
`--model-profile claude-opus-5-5-xhigh` (the Claude default) or another
Claude profile. The client's version must be one the live preflight has
qualified; a newer client is refused until it is qualified the same way.
Linux workers additionally need `bwrap` and `socat` on the exposed command
PATH for the client's own sandbox, which nests a second bubblewrap namespace
inside ProofGraph's. On Ubuntu 24.04 and later that nesting is blocked by the
AppArmor user-namespace restriction, and the stock `bwrap-userns-restrict`
profile re-confines `bwrap` at every boot even when a permissive profile is
installed beside it, so both steps below are needed once per host, as root:

```sh
mkdir -p /etc/apparmor.d/disable
ln -sf /etc/apparmor.d/bwrap-userns-restrict /etc/apparmor.d/disable/
apparmor_parser -R /etc/apparmor.d/bwrap-userns-restrict 2>/dev/null || true
cat > /etc/apparmor.d/bwrap <<'PROFILE'
abi <abi/4.0>,
include <tunables/global>
profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
  include if exists <local/bwrap>
}
PROFILE
apparmor_parser -r /etc/apparmor.d/bwrap
```

The Linux preflight starts a nested namespace inside the outer one and fails
with `nested-sandbox` when either step is missing, so a freshly provisioned
host is checked before any model call. A single-node calibration campaign has
been qualified on a macOS host, on an Ubuntu 24.04 ARM64 VM, and on an
Ubuntu 26.04 x86-64 VM; see
[Claude Code as a research client](CLAUDE_CODE_WORKER.md) for the credential
rules, options, and the qualification status on each host.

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

This allows adaptive growth until the fixed 24-hour deadline, with a
90-minute maximum per node. For a short known-problem calibration, use a
smaller explicit campaign/node duration and node ceiling. Such a calibration
tests execution and handoff, not the chance of solving an open problem.
Start with ten minutes per node (`--node-wall-time-ms 600000`) for a short live
handoff calibration. Research nodes reserve 20% of their allowance, capped at 15 minutes,
for the optional same-model finalizer: one minute for a five-minute node. The old
30-second reserve was insufficient in the retained C5 calibration even after the
computation was complete. Finalization is best effort inside the original clock,
not a guarantee of accepted output. Run the supplied packet emitter after the
last output edit; it checks auxiliary output sizes as well as packet bindings.
Accumulator and final-editor nodes are already consolidating: they use their
full remaining phase/node allowance without a second soft-timeout reporting
invocation. The hard deadline, normal output checks and bounded provider
retries still apply; a timed-out draft is never automatically accepted.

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

The UI shows discovery nodes, evidence, dependencies, failures, activity, and
resource/deadline state. Its operator principal is `adaptive-local-operator`;
the launcher prints the private bearer-file path for authenticated scheduling
controls. The browser keeps that bearer in memory. Defer/release/priority
steering affects unactivated nodes and does not rewrite a live proof prompt.

Read the local machine-readable result at `RUN_ROOT/status.json`:

```sh
python -m json.tool "$HOME/proofgraph-runs/my-campaign-001/status.json"
```

### Passive hourly research checkpoints

New local Linux/macOS runs start an independent, low-priority checkpoint process.
The default interval is one hour, anchored to the original campaign start.
`--checkpoint-interval-seconds 7200` selects two hours and `0` disables capture.
`--checkpoint-max-storage-mib 16` lowers the default 64 MiB extra-storage budget.
These observation settings may change on resume without changing the research
allocation or prompts. Do not update an existing campaign's frozen source in place.

The child never calls a model, invokes a checker, signals a worker, changes
scheduling or opens a writable research database. It reads committed records in
a short read-only SQLite transaction, then releases that transaction before
copying draft files. All new files stay under `RUN_ROOT/checkpoints/`.

Read `checkpoints/latest.json` for the newest published checkpoint directory.
That directory contains `report.md` and `manifest.json` with reported findings,
gaps, objectives, exact original-store evidence references, saved drafts, capture
timestamps and available native usage counters. `checkpoints/health.json` records
the latest collector outcome, including a skipped capture. The runner's status
links these paths and reports collector launch failures.

Submitted evidence stays in the existing run store. Small changed files under
local worker `outputs/` and `work/`, or a standalone control's `workspace/`, are
saved by content hash in `checkpoints/blobs/`. Unchanged drafts reuse their old
object. Build trees, hidden directories, caches, symlinks and special files are
excluded. Logs remain in their original locations with recorded byte positions.
Keep the whole original run store and logs when preserving checkpoints.

Defaults deliberately favor ongoing research and limited disk space:

| Limit | Default |
| --- | --- |
| Extra checkpoint storage, including metadata and allocated file blocks | 64 MiB per run |
| New draft bytes | 4 MiB per capture |
| Individual captured file | 1 MiB |
| Paced draft/evidence reads | 256 KiB/s |
| Total draft/evidence reads | 8 MiB per capture |
| Cooperative CPU / elapsed capture budget | 1 CPU second / 30 seconds |
| Free disk space preserved | 512 MiB |

Draft blobs can use at most half the total storage budget, leaving space for
later metadata checkpoints after draft retention fills. Unchanged submitted
packets and usage indexes reuse already inspected metadata without rereading
their evidence files. The automatic child sleeps until the next capture or
parent shutdown. A manually attached watcher checks for run termination at most
once a minute.

Small health receipts have reserved budget and may still update below the free
space threshold, so a skipped capture remains diagnosable without copying drafts.

SQLite inventory and metadata reads are separately size/time bounded. Capture has
some CPU and I/O overhead and is not a filesystem quota. Limits can omit evidence,
and all detected omissions are recorded. A busy collector lock is skipped rather
than waited on. The research process never waits for export completion. Closing
the runner requests an asynchronous final snapshot, so check the final receipt
before copying or deleting the run directory. A terminated machine cannot finish
that export.

Snapshots capture saved bytes over an explicit time window, not a globally atomic
worker state. An unfinished worker may not have saved its latest reasoning.
Recorded checks and packet acceptance do not certify mathematical correctness.
Validate exact retained versions afterward to reconstruct hourly outcomes. Active
or unretained requests can be absent from native usage, so these counters are not
a complete per-call cost ledger. Earlier missed hours are never backfilled with
later findings.

The same collector can inspect existing runs or standalone baseline workspaces:

```sh
PYTHONPATH=src python3 -B -m proofgraph_research.research_checkpoints \
  --run-root /absolute/run-root --once

PYTHONPATH=src python3 -B -m proofgraph_research.research_checkpoints \
  --run-root /absolute/run-root --interval-seconds 3600 --max-storage-mib 16
```

The installed command is `proofgraph-checkpoints`. Its help lists file, byte,
CPU, time, disk-reserve and read-rate overrides. A local collector cannot access
remote workers' unpublished files or a PostgreSQL/S3-only authority store. These
are not recovered by this local implementation. Remote worker-host collectors
can retain their local drafts separately, but there is no automatic remote
checkpoint transport or merged global snapshot yet.

#### Usage accounting for interrupted Codex turns

Workers retain `raw/token-accounting.json` with known token subtotals even when
an interrupted attempt makes the exact total unavailable. Pooled Codex workers
also retain native response histories in their private login homes. Each node
still starts a fresh conversation.

The optional passive reader collects counters from those histories without model
calls. Use Codex homes dedicated to this run, including for standalone baselines.
Initialize before research starts to subtract prior usage. Keep its private state
outside the fresh run root, which must remain empty until the launcher creates it:

```sh
PYTHONPATH=src python3 -B -m proofgraph_research.native_token_accounting \
  --state-dir /private/usage-state/run-001 --run-root /absolute/run-root \
  --codex-home /private/codex-pool/slot-01 --initialize

PYTHONPATH=src python3 -B -m proofgraph_research.native_token_accounting \
  --state-dir /private/usage-state/run-001 --run-root /absolute/run-root \
  --codex-home /private/codex-pool/slot-01 --interval-seconds 60
```

Repeat `--codex-home` for every worker home. The reader persists offsets and
counters in one SQLite transaction, so restarting it does not double-count usage.
It reads at most 8 MiB per poll and limits its database to 32 MiB. The reader
exports counters and coverage to `accounting/native-tokens.json`, which hourly
checkpoints include. Missing usage stays unknown rather than becoming zero.

On Linux, add `--until-unit RUN.service --launch-receipt /private/launch.json
--final-checkpoint` to drain remaining counters and capture a final checkpoint
after the supervisor service stops. Create that receipt only after launching the
service. The checkpoint watcher also accepts `--until-unit RUN.service` to keep
observing through transient supervisor interruptions. Apply low-priority CPU and
memory limits to these observer services independently of the researchers.

This reader does not recover usage the client never reported, and cannot
reconstruct native histories discarded by earlier ephemeral sessions. Account
quota monitoring and research pause/resume are separate mechanisms.

`settled` means the research frontier finished; inspect its mathematical results.
`finalized` means the deadline consolidation phase finished (possibly with a
partial evidence inventory); it does **not** mean the conjecture was proved.
`budget_exhausted` is an expected bounded outcome and the local CLI returns
exit code 2 for it. A systemd `failed (exit-code)` label alone is therefore not
enough to diagnose infrastructure failure. Inspect diagnostics and node evidence.

Ctrl-C closes admission and drains existing finite work. To resume, rerun the
**same saved command**, remove `--problem ...`, and add `--resume`. Keep every
budget/resource/path/platform option and the original source/runtime identical.
Resume preserves the original absolute deadline; it does not buy another day.

Fresh campaigns lasting at least ten minutes reserve the last 10% of their
window, capped at one hour, for deadline consolidation. For a 24-hour campaign:

- At hour 23, stop admitting research and ask active agents to hand off.
- By hour 23:10, research processes finish their reporting allowance.
- Accumulator nodes consolidate disjoint evidence bundles on the same workers,
  until approximately hour 23:40.
- One final synthesis combines their results, leaving a small export allowance
  inside the original deadline. Bounded completion drain can slightly shorten
  the synthesis window; it never extends the research allowance.

Workers receive absolute UTC cutoffs and remaining time. The existing per-node
tool, time, memory and output limits still apply. No extra researcher or extra
campaign hour is allocated. If the frontier settles early, consolidation can
start early. Use `--synthesis-reserve-ms 1800000` for a 30-minute reserve, or
`--synthesis-reserve-ms 0` to disable it. The plan is pinned on creation and
does not reset on resume; older manifests without a plan keep their behavior.

The same wrap-up also starts when the model accounts run low. Workers record
each account's remaining usage: Claude Code reports its five-hour and weekly
utilization in every turn's `rate_limit_event`, and for Codex the worker reads
the same windows through the client's app-server (`account/rateLimits/read`)
before and after attempts, at most every two minutes per slot, while holding
its login lease. This is not concurrent polling during a running Codex process.
Slots with the same actual account ID share a quota group (only its hash is
recorded). Unknown identities remain separate. When every configured quota group
is low, the local run stops admitting research and begins handoff. The default
quota reserve is **5%**, rising to at most **10%** only when sustained observed
consumption projects a larger synthesis requirement. The forecast uses roughly
the last hour of account usage, requires at least 30 minutes of observations,
and replaces rather than adds to the 5% floor. It uses actual account consumption,
not a model-name multiplier. Rounded percentage ticks and duplicate login slots
do not count as independent consumption. Unchanged readings lower the estimate;
readings older than ten minutes disable the forecast instead of increasing the
reserve. A quota refill/reset clears the rate history; an observation whose reset
has since passed cannot itself trigger shutdown. These are advisory estimates,
not a guarantee that the provider will allow final synthesis. Running research
processes enter the existing same-workspace finalization pass, bounded by two
minutes and their remaining node/campaign allowances; retry waits wake on the
same signal. Accumulator and synthesis jobs retain their original campaign
cutoffs and can use the remaining quota. The early handoff cutoff persists
across resume. A run without a
synthesis plan stops gracefully instead and can be resumed after the window
resets. `status.json` reports the latest observation per account under
`usage`; `usage.quota_groups` includes each group's effective reserve, observation
age, and decision reason. The final diagnostic is `usage_limit_synthesis_complete`. With an
auth pool, genuinely independent accounts are still considered separately.
Slots are logins, not a promise of independent account quotas.

New research admissions close shortly before the research cutoff, to avoid
starting a session with only seconds left. The guard is the smallest of five
minutes, one fifth of the configured node allowance, and one tenth of the
campaign's research window. Existing researchers retain their original cutoff
and handoff allowance; unactivated nodes remain in the retained frontier.

Account-usage-triggered wrap-up currently applies to the local launcher.
Network campaigns honor the same fixed deadline handoff and synthesis plan,
but do not aggregate remote model-account usage into an early-stop signal.

### Convergence qualification

New adaptive launches also enable an early-scoping root, a targeted live findings
inbox and a shared proof-gap agenda. No extra server or model session is needed;
the inbox uses the existing lease-authenticated connection. Single-stream and
vanilla controls do not receive these mechanisms. The startup time is a planning
target, not a hard cap; all normal tools and research allowances remain available.
See [proof collaboration and inbox instructions](PROOF_PACKAGES.md#earlier-collaboration-and-an-active-proof-plan).
Keep an existing benchmark's frozen source unchanged; use a new source snapshot
for the next run.

Before a long eight-worker benchmark, run the known-answer collaboration test
with the same native tools and private auth pool as the planned campaign:

```sh
PYTHONPATH=src python3.14 -B tools/run_campaign_qualification.py \
  --convergence --run-root /absolute/new/qualification-run \
  --codex-home /private/proofgraph-codex-pool/slot-00 \
  --codex-auth-pool /private/proofgraph-codex-pool
```

Append the host-specific executable, resource, and platform flags from your
normal launcher command. This condition selects eight Sol/xhigh workers and a
30-minute total deadline, including an intentionally generous 15-minute reserve
to exercise handoff, accumulators, and the editor. It checks actual shared-memory
snapshots, cross-branch source references, a completed join, structured annotations,
eight simultaneous research leases, and retained known answers. It does not
establish open-problem effectiveness, novelty, or 24-hour reliability.
The October 13 run exercised these mechanisms but did not pass the strict
all-stages-completed check. Corrected accumulator/editor replays passed
separately; see the [qualification record](../benchmarks/general_discovery_2026_10_06/QUALIFICATION.md#eight-worker-convergence-update-october-13)
for the evidence and remaining qualification limits.

The general discovery preparer also accepts `--adaptive-workers 8` and
`--model-profile gpt-6.1-sol-xhigh`; aggregate worker-time grows with worker count
so the wall allocation is not accidentally halved. Its historical four-worker
Astra defaults are unchanged. Its control is still explicitly the checkpointed
single-stream control, **not vanilla Codex**; choose/pin the intended control
separately when preparing a new paper comparison.
For the 32-vCPU/approximately 121-GiB VM, an explicit systems comparison can use
`--baseline-cpus 0-7 --adaptive-cpus 8-27 --baseline-memory-gib 24
--adaptive-memory-gib 80 --host-reserve-gib 16 --comparison systems`. Match the
parent systemd slices to those aggregate ceilings. This gives each of eight
adaptive nodes 10 GiB, with four CPUs and 16 GiB reserved for host/coordinator
work. It is an asymmetric systems comparison, not equal-compute evidence.

Provider rate limiting is retried rather than failing the node: an attempt
that fails only with HTTP 429 or a rate-limit error is relaunched in the same
workspace with backoff from five seconds up to five minutes, without a count
limit, until it succeeds or the next wait would exceed the node and campaign
allowance. An exhausted usage window waits for its reported reset under the
same bound. The first two rate-limited streams are retained as evidence;
subsequent streams retain compact tool, event, byte and resource counters so
discarding repeated logs does not underreport benchmark usage. The total retry
count is reported as `provider-rate-limit-retries:N`.

Inspect `synthesis/report.md`, `synthesis/findings.json`, and
`synthesis/source-snapshot.json` under the run root. `status.json` links the
separate accumulator and synthesis explorations. These use ordinary checked
research packets; they are not invented successors in the original discovery
DAG. The source inventory is saved before model synthesis and exported again
after drain, so unsuccessful synthesis still leaves usable source-indexed
findings. Input bundles are bounded: truncated artifacts, omitted sources,
unresolved conflicts and incomplete coverage must remain explicit. A packet
schema check is not an independent proof check.

`synthesis/proof-package/` contains a portable manifest, exact evidence archive
and inspection helper. Accumulators and the editor receive separate bounded
copies of original proof artifacts, in addition to the preview. See
[proof packages](PROOF_PACKAGES.md) for dependency/reconciliation semantics,
retrieval commands, reproduction limits and read-only replay of an older run.
“Complete declared support” is a structural evidence label, not a verified theorem.

The hard deadline remains a final process bound, not a promise that filesystem
cleanup or completion delivery is instantaneous. Keep broker/journal state and
worker completion outboxes until results are imported. Network
campaigns have a separate service lifecycle and a retained offline status
command, described in [their runbook](NETWORK_CAMPAIGNS.md).

## Continue or upgrade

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

After expiration or a source/runtime upgrade, start a new campaign. The
[Hajós V8-to-V9 example](../problems/adaptive_hajos_delta6_v9_2026_09_03/README.md)
imports previous packets with provenance and labels unaccepted recovery work
separately. There is no generic theorem-book importer or hot schema migration.
Do not reopen an old campaign under a newer implementation.

The [development checks](DEVELOPMENT_CHECKS.md) describe optional native, Lean,
network, and browser validation lanes. They are developer verification tools;
the exact worker preflight and a bounded calibration are the relevant first
operator steps.
