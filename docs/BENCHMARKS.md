# Run a ProofGraph benchmark

Use this guide to compare adaptive ProofGraph with a persistent Codex session
or a fixed team sharing a notebook. The examples use the same problem, native
mathematical tools, model, and time cap. For an earlier run, start from its
recorded condition in the [benchmark catalog](../benchmarks/README.md).

## Freeze the condition

Install [the worker prerequisites](RUNNING_PROOFGRAPH.md). Select the tested
commit for the comparison and use it on every host. From an up-to-date `main`
checkout, record and detach at that commit before preparing a fresh run.

```sh
git status --porcelain
git switch --detach "$(git rev-parse HEAD)"
git rev-parse HEAD
make check-benchmarks
```

Start with an empty status output. The test command runs offline. Qualify the
native tools and account on the actual benchmark host before launching. The
[development guide](DEVELOPMENT_CHECKS.md) describes the full test lanes.

For replay, use the original commit or tag and recorded settings. For example,
`benchmark-ready-2026-10-23` includes open-control supervisor recovery. Later
conditions added closed shared-notebook controls, closed supervisor recovery,
per-researcher memory scopes, and the Codex credit policy. Use a revision that
contains the features required by your protocol. Keep the source and
configuration fixed for each run and preserve its original absolute deadline.

Choose a common UTF-8 brief from the [benchmark catalog](../benchmarks/README.md)
or write one with the [problem guide](CHOOSING_A_PROBLEM.md). Refresh the
literature before a fresh discovery run and supply identical brief and
background bytes to every arm. Record seeded continuations as separate runs
with the earlier work and its provenance identified.

## Comparison and resources

The example uses `gpt-6.1-sol` at `xhigh` with open research access. Eight
adaptive researchers share the ProofGraph coordinator. The vanilla control is
one ordinary Codex conversation that continues in the same native thread and
receives fixed research and write-up reminders. The optional shared-notebook
control runs a fixed number of such conversations with common files.

For a 32-vCPU Linux host with about 121 GiB usable RAM, the example allocates
resources as follows.

| Allocation | CPUs | Memory ceiling |
| --- | --- | --- |
| Adaptive researchers | 8–27 | 80 GiB total, 10 GiB per node |
| Vanilla control | 0–7 | 24 GiB |
| Coordinator and host headroom | 28–31 | Remaining RAM, about 17 GiB |

Check the host's logical CPU IDs before using these masks. This setup matches
wall time and gives the adaptive arm more local compute. Record actual model
and resource use for each method. Follow the [authentication pool setup](RUNNING_PROOFGRAPH.md#concurrent-logins-and-authentication-pools)
and give the control an exclusive login. Several slots on one model account
share its usage allowance.

## Adaptive arm: Linux example

Run these Bash commands on a dedicated worker host as the root account that
owns the tools and authentication pool. Use a fresh run name and set the paths
and duration for your comparison.

```bash
PG_CHECKOUT="$PWD"
PG_RUN=/srv/proofgraph-bench/example-001
PG_PROBLEM="$PG_CHECKOUT/benchmarks/erdos_gyarfas_2026_10_15/problem.txt"
PG_POOL=/private/proofgraph-codex-pool
PG_HOURS=12
PG_REPORT_MINUTES=90
install -d -m 0700 "$PG_RUN"
git rev-parse HEAD > "$PG_RUN/source-commit.txt"
sha256sum "$PG_PROBLEM" > "$PG_RUN/problem.sha256"

systemctl start proofgraph-bench-adaptive.slice
systemctl set-property --runtime proofgraph-bench-adaptive.slice \
  AllowedCPUs=8-27 MemoryMax=80G MemorySwapMax=0 TasksMax=32768

PG_ADAPTIVE_ARGS=(
  --run-root "$PG_RUN/adaptive" --problem "$PG_PROBLEM"
  --codex-home "$PG_POOL/slot-00" --codex-auth-pool "$PG_POOL"
  --model-profile gpt-6.1-sol-xhigh --research-network open
  --workers 8 --max-concurrent 8 --max-nodes unlimited --max-depth unlimited
  --max-children 8 --node-wall-time-ms 5400000
  --node-tool-calls 512 --node-search-events 128 --node-output-bytes 4194304
  --node-memory-high-bytes 8589934592 --node-memory-bytes 10737418240
  --node-swap-bytes 0 --node-processes 2048 --node-tool-threads 2
  --host-memory-reserve-bytes 17179869184
  --large-evidence-file-bytes 536870912 --large-evidence-total-bytes 2147483648
  --systemd-slice proofgraph-bench-adaptive.slice
  --run-wall-time-ms "$((PG_HOURS * 3600000))"
  --synthesis-reserve-ms "$((PG_REPORT_MINUTES * 60000))" --ui-port 8810
)
proofgraph-adaptive "${PG_ADAPTIVE_ARGS[@]}" --preflight-only
```

Append explicit native executable flags from the installation guide when the
host uses nonstandard paths. Linux ARM64 also needs `--linux-profile linux-arm64`.
Preflight checks the local environment without a model call. Use a separate
short [live qualification](RUNNING_PROOFGRAPH.md#convergence-qualification)
to exercise the selected account, model, and host together.

Start the prepared adaptive command under systemd, using the activated
environment's absolute executable:

```bash
systemd-run --unit=proofgraph-bench-example-001 --collect \
  --property=CPUAffinity=28-31 --property=TimeoutStopSec=600 \
  --working-directory="$PG_CHECKOUT" \
  "$(command -v proofgraph-adaptive)" "${PG_ADAPTIVE_ARGS[@]}"
```

The researchers inherit the resource limits of their configured slice. The
coordinator service has its own CPU affinity. Keep the slice limits stable
throughout the run and save the launch command. For another duration, set
`PG_HOURS` and choose a write-up reserve inside that allocation before launch.
The example sets a 90-minute reserve explicitly.

On macOS use the same adaptive options except Linux slice/CPU configuration,
with resources sized to the Mac and a persistent `caffeinate`/`tmux` session.
macOS uses a sampled resource watchdog, not Linux cgroups. The example's
32-vCPU allocation is Linux-specific; native Mac setup and qualification are
covered in the [local runbook](RUNNING_PROOFGRAPH.md).

## Vanilla arm

Run the open control as a separate, non-administrative user or on a dedicated
isolated machine. Give it its own login and workspace. Open mode runs Codex
without its built-in command sandbox. Containment comes from the host setup, so
verify access with the actual execution users before sharing a host. Keep each
arm's workspace, results, and login state private from the other arm. Use the
closed setup below when both arms need restricted research access.

Provide this user the standalone `tools/run_vanilla_codex_control.py` file,
the identical `problem.txt`, the common native tools and a private authenticated
Codex home. No ProofGraph package installation is needed for this arm. Under
that user's account, prepare a fresh root without a model call or running clock:

```sh
python3.14 /opt/proofgraph-benchmark/run_vanilla_codex_control.py \
  --root /absolute/control-run-001 --problem /absolute/common/problem.txt \
  --hours 12 --writeup-minutes 90 --model gpt-6.1-sol --prepare-only
```

The prepared `problem.txt` is an exact copy. `research-prompt.txt` adds only the
fixed single-researcher/deadline/reporting instructions. `preparation.json`
records both hashes; preparation does not consume the allocation. An existing
root is rejected rather than overwritten. Inspect the input before launch.

Launch from a persistent session under that same user; **omit `--problem`** to
use the prepared root:

```sh
python3.14 /opt/proofgraph-benchmark/run_vanilla_codex_control.py \
  --root /absolute/control-run-001 \
  --hours 12 --writeup-minutes 90 --model gpt-6.1-sol \
  --codex /absolute/native/codex
```

For the Linux same-host allocation above, the operator can instead supervise
that command with `systemd-run --uid=CONTROL_USER --gid=CONTROL_GROUP`,
`--property=AllowedCPUs=0-7 --property=MemoryMax=24G
--property=MemorySwapMax=0 --property=TasksMax=8192` and
`--setenv=CODEX_HOME=/absolute/control-owned/private-login`. Use absolute runtime
paths and ensure the control user's Lean/compiler/Python tools are accessible.
Use a different systemd unit from the adaptive arm. Start both with the same
chosen hours/reporting reserve and record the actual launch timestamps.

The control's clock includes every continuation and the final write-up.
The helper preserves the native thread and model, records failures, and uses
the configured account's native billing behavior.

For open or closed-resource runs, add `--resume` to the initial supervisor command
when using a service manager. The flag permits an interrupted supervisor to
reload its saved clock and resume the same native conversation; it never grants
another allocation. Use the exact same root, hours, model, login paths and
write-up reserve on restart. Input/configuration changes are rejected. Logs and
usage are retained, and completed/expired runs do not launch more inference.
This is supervisor recovery, not a new research arm or a seeded continuation.
Closed recovery additionally checks the unchanged access/runtime receipt and
leases its source login exclusively while retaining the same private native
state. A changed external grant is rejected rather than silently overwriting
a newer conversation grant. Pre-2026-10-23 runs lack the resume configuration
receipt and cannot be silently upgraded into restartable runs.

On Linux, use `Restart=on-failure`, `RestartSec=15`, `KillMode=control-group`
and `TimeoutStopSec=120` on the service; bound repeated startup failures with
`StartLimitIntervalSec=600` and `StartLimitBurst=5`. Stop the **whole service**
before manual recovery so no old native process survives. An interrupted
supervisor exits 75; genuine model failures remain recorded as failures, not
new-thread substitutions. A transient `systemd-run` unit does not survive host
reboot: recovery after reboot requires recreating the same command with
`--resume`. Neither case resets the absolute deadline.

Freeze host maintenance as well as source code. Ubuntu unattended upgrades can
ask `needrestart` to restart a live research service. Complete any active
package upgrade before the benchmark, temporarily stop the `apt-daily.timer`
and `apt-daily-upgrade.timer` timers and runtime-mask their corresponding
services, and arrange an automatic, bounded restoration after the campaign.
Do not kill an active package transaction or permanently disable security
updates. Test a service stop/restart with a nonresearch canary before launching;
check session IDs, unchanged deadlines, append-only logs and all worker slots.

### Fixed shared-notebook team control

`tools/run_shared_codex_control.py` runs a fixed team of ordinary Codex
conversations. Each researcher has a private conversation and build directory.
The team can plan and coordinate freely through shared files. Researcher 00
edits the final report within its own allowance. The default profile is open.
Use the closed setup below for a restricted Linux comparison.

Prepare on a dedicated control host without starting the clock:

```sh
python3.14 tools/run_shared_codex_control.py \
  --root /absolute/team-control-001 --problem /absolute/common/problem.txt \
  --workers 4 --hours 24 --writeup-minutes 90 --model gpt-6.1-sol --prepare-only
```

Run with the same root, hours, write-up reserve and model, omitting `--problem`
and `--prepare-only`. Supply `--codex /absolute/native/codex`, one distinct
`--codex-home /private/login` per researcher and `--tool-threads 2`. Each home
must have its own independently authenticated grant, never copies of one grant.
The helper refuses duplicate grants and already-started roots unless the
explicit `--resume` flag is supplied as described above. It gives every
researcher the same absolute deadline, retains native resume and event logs,
and keeps other researchers running if one fails. Failures remain visible.

On a dedicated Linux host, the default execution can use one CPU/RAM-limited
systemd service. For stronger user separation, a root
operator can repeat `--worker-user USER` in the same order as the login homes.
Give each account ownership of its `workers/researcher-NN/` tree and its own
private login; share only `workspace/` through a writable common group. The
parent directories and `preparation.json` must be readable/traversable by those
accounts. Do not grant them access to operator credentials or another arm.

To contain a memory-heavy calculation within one researcher's allowance, use
an explicit worker slice and independent scopes. For example, start a fresh
dedicated `proofgraph-team-workers.slice`, set its aggregate `MemoryMax=52G`
and allowed CPUs using `systemctl set-property --runtime`, then add:

```sh
--worker-systemd-slice proofgraph-team-workers.slice \
--worker-memory-mib 6144 --worker-memory-high-mib 5120 \
--worker-unit-prefix proofgraph-example-team
```

These opt-in flags require a Linux root operator and systemd. Each researcher
gets a distinct scope, namespace-bound to this run, with 6 GiB `MemoryMax`,
5 GiB `MemoryHigh`, and `OOMPolicy=continue` (`memory.oom.group=0`). A tool's
OOM does not request termination of all teammates. Keep the small supervisor
outside the worker slice and leave host/solo headroom. Worker scopes inherit
the chosen slice's CPU and aggregate memory ceilings; the supervisor's own
service limits do not automatically constrain those separate scopes. Whole-run
shutdown also stops the recorded worker scopes before any supervisor recovery.
Default portable/macOS execution does not invoke systemd.
Record resource use from the worker scopes and each worker's resource logs as
well as the small supervisor. Its service CPU/RAM counters alone no longer
represent aggregate team consumption; `workers.*.resource_unit` identifies
the current scope in the team status receipt.

`workspace/final-report.md` is the team report. `logs/status.json` summarizes
the fixed team; each worker retains its own detailed logs. The passive
checkpoint collector may run separately as the operator against the team root,
without exposing those checkpoints to researchers or importing the research
framework into their sessions. Its saved draft coverage is the shared notebook;
archive individual workspaces and events separately too.

Report the team size, aggregate resources, observed model use, and any
asymmetric allocation.

### Closed proof reconstruction

Both standalone and shared-notebook controls accept `--research-network disabled`, matching the
adaptive launcher's profile name. Its default remains `open`. This Linux mode
requires a native Codex binary, Bubblewrap and explicit read-only runtime paths.
It runs the stock Codex conversation with a private persistent state directory,
so native resume still works. It imports no ProofGraph research orchestration.
The prepared [Galvin](../benchmarks/proof_reconstruction_2026_10_25/galvin/problem.txt)
and [Thomassen](../benchmarks/proof_reconstruction_2026_10_25/thomassen/problem.txt)
tasks use nine-hour caps with a 60-minute write-up reserve. Give every arm the
same [background contract](../benchmarks/proof_reconstruction_2026_10_25/common-background.txt).
Keep `EVALUATOR_SOURCES.json`, reference proofs and hidden tests outside the
researcher-visible pack. Closed information access does not erase model training
knowledge; describe the result as proof reconstruction.

Prepare the common problem without a model call or a running clock:

```sh
python3.14 tools/run_vanilla_codex_control.py \
  --root /absolute/closed-control-001 --problem /absolute/common/problem.txt \
  --hours 6 --writeup-minutes 36 --model gpt-6.1-sol \
  --research-network disabled --prepare-only
```

Launch using `--research-network disabled` again, omitting `--problem` and
`--prepare-only`. Add the following host-specific arguments:

- `--codex /absolute/private-runtime/codex`: the same qualified native client
  as the adaptive arm, outside the researcher-readable tool roots.
  Keep its adjacent `codex-code-mode-host` binary: it is mounted explicitly
  and fingerprinted too. Mounting only the main executable disables shell
  tools with the qualified 0.160.0 client.
- `--codex-home /absolute/private-login`: a regular file-backed `auth.json`.
  Only that file is copied into fresh private state. User config, MCP servers,
  plugins and skills are not copied.
  This must be an exclusive, idle login. The helper leases it and returns any
  refreshed grant on normal exit; never run another client from the source
  home concurrently. After an unclean kill, `--resume` preserves the private
  `codex-state/` and checks its exclusive source-grant history; retain that
  state until the original run has finished.
- `--bubblewrap /absolute/bwrap`: the actual executable used on this host.
  Qualify it as the non-administrative execution user. On Ubuntu hosts with
  AppArmor user-namespace restrictions, the installed `/usr/bin/bwrap` may
  work while an otherwise equivalent private client-bundled binary does not.
- Repeated `--read-only-path /absolute/path` for the identical frozen tools,
  compiler libraries, Lean runtime, common documentation and the client's
  required dynamic libraries, CA certificates and resolver files. Include
  literal `/bin`, `/lib` and `/lib64` aliases when their loaders need them.
  Use the same audited runtime closure as adaptive, excluding the Codex client
  itself, which the helper mounts privately. Do not expose a home directory,
  reference solutions, evaluator notes or another campaign.
- Repeated `--command-search-path /absolute/bin-directory` for the matching
  mathematical tools. Each directory must be inside a declared runtime root.

The outer filesystem namespace contains only those inputs, this workspace,
private native conversation state and private control logs. The command
permissions deny native state and logs, disable command networking,
and give write access to `/workspace`. Hosted search and research connectors
are disabled separately. The trusted Codex client retains model transport.
The native client and its sandbox bootstrap alias are mounted read-only as
individual files; the surrounding private runtime directory stays denied.
These settings follow the [official permissions reference](https://learn.chatgpt.com/docs/permissions).
There is no sandbox bypass in this mode. Preparation/run profile mismatches,
modified prepared inputs and existing conversation state are rejected.
Existing state is allowed only with the explicit matching `--resume` receipt.

For a closed shared-notebook team, pass `--research-network disabled` during
both `--prepare-only` and execution, plus the same Bubblewrap/runtime arguments.
Repeat one distinct `--codex-home` and (when used) `--worker-user` per researcher.
The host's dedicated team `workspace/` is mounted as `/shared`; each researcher
also has its private `/workspace`. The command permissions grant write access
only to those locations and do not expose teammates' private native state,
logs or credentials. Prompts use `/shared`, so host-private paths are not
mistaken for missing files. Closed supervisor recovery preserves the common
absolute clock, each native conversation and the exact shared-mount profile.

The status receipt records the access settings, client/helper hashes and runtime
paths. It marks Linux live qualification as required. These declarations and
the local unit tests do not establish that a particular VM enforces them.
Retain the same separate non-administrative execution users and arm resource
limits as above. Audit the frozen runtime contents before scoring.
The configured `/proc` denial does not guarantee that every sandbox-local
metadata file is hidden: the stock native client can expose files such as
`/proc/self/status` in its unprivileged command sandbox. Record that visibility
without collecting their contents. The closed-resource invariant requires
private credentials and logs to remain inaccessible, including through
`/proc/{1,self}/root` aliases and any available descriptor aliases; it does
not require all sandbox-local process metadata to be hidden.

### Qualify closed access on the benchmark host

Run a short calibration on the intended host before starting the benchmark.

1. Run both arms on a short unrelated tool-check task. Use the same pinned
   model, reasoning, tools and frozen input. Require a shell command, a Python
   computation, a compiled C/C++ program, a SAT check and a Lean proof to work.
   Confirm at least one successful native resume for the serial control.
2. Start a tiny trusted HTTP canary on the host, outside researcher namespaces.
   Confirm it responds from the host and trusted client boundary, then attempt
   access from each arm's actual model-launched commands. Test Python sockets,
   curl, DNS, public HTTP(S), loopback and a spawned subprocess. These must fail.
   Check native tool events for absence of hosted search and research MCP calls.
   Probe dummy credential/reference/other-arm sentinel files, their
   `/proc/{1,self}/root` aliases and any available descriptor aliases without
   using real secrets as test payloads. Those reads must fail. Record only
   open-permission booleans for sandbox-local `/proc` metadata. Run this
   qualification under the actual execution UID and service restrictions,
   including `NoNewPrivileges` when enabled.
3. Set adaptive `--checkpoint-interval-seconds 60` for this short test. Attach
   `proofgraph-checkpoints --run-root /absolute/closed-control-001
   --interval-seconds 60` from outside the serial research namespace. Save a
   changing draft across two intervals and native continuation. Verify both
   retained versions by hash, timestamps, final capture, bounded collector CPU
   and disk use, and exclusion of private authentication state. Checkpoint
   directories must not become readable to researchers.
4. Exercise collector failure separately with simulated workers, including a
   busy database and exhausted checkpoint storage. Confirm research continues.
   Check the intended 20/8/4 CPU layout and arm memory limits before scoring.

Record the source and client versions, the successful outside-canary request,
and the blocked requests from both research environments. Use the normal
one-hour checkpoint interval for the comparison unless its protocol specifies
another interval.

## Observe and preserve the result

- Adaptive: `status.json`, `synthesis/report.md`, `synthesis/findings.json`,
  `synthesis/source-snapshot.json` and `synthesis/proof-package/` below its root.
- Control: `logs/status.json`, prompts/events/resource logs, and
  `workspace/final-report.md` plus its original evidence.
- Explorer: forward port 8810 during the adaptive run. After exit, read the
  saved status and synthesis files. A networked coordinator also supports
  [offline status](NETWORK_CAMPAIGNS.md#6-observe-stop-and-recover).

Record the [account usage policy](RUNNING_PROOFGRAPH.md#low-account-usage) and
any credit-funded inference in the protocol. Use `deadline_synthesis.editorial_complete`
to distinguish the editor's outcome from mathematical success.

Keep the whole run store and large-evidence receipts so original objects remain
available when the export omits bulk files. Review the claims with
[proof-package inspection and replay](PROOF_PACKAGES.md#replay-and-evaluation).
Use the relevant checker or proof to assess each result. Keep operator
credentials and raw stores private when distributing research evidence.

Report actual time and inference use, any provider or runtime failure, and
which runs start from earlier results. Compare runs under the conditions they
actually used. A seeded continuation and a fresh run answer different questions.
