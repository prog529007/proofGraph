# Running a benchmark from mainline

Use this guide for the current **adaptive ProofGraph versus vanilla Codex**
comparison. No source edits or private operator scripts are required. Machine
paths, resource allocations, sign-ins and the chosen problem are configuration.
The older [general-discovery plan builder](../benchmarks/general_discovery_2026_10_06/README.md)
uses a **ProofGraph single-stream control**, not this vanilla control. Do not
mix those experimental conditions.

## Freeze the condition

Install the [worker prerequisites](RUNNING_PROOFGRAPH.md) first. Use a clean
checkout, keep its revision fixed throughout the run, and keep results and
credentials outside it. The `benchmark-ready-2026-10-23` tag pins the mainline
checkpoint containing campaign memory, live findings, proof-gap scheduling,
rolling theorem packages, deadline consolidation, dispatch and quota fixes,
passive hourly checkpoints, closed Linux serial controls, and the optional
fixed shared-notebook control, and deadline-preserving open-control supervisor
recovery. The October 25 condition additionally supports closed shared-notebook
teams, closed supervisor recovery and optional per-researcher memory scopes;
freeze a new revision for those changes. Earlier benchmarks retain their original tags.

```sh
git switch --detach benchmark-ready-2026-10-23
git status --porcelain
git rev-parse HEAD
make check-benchmarks
```

The status output should be empty. `make check-benchmarks` runs offline tests;
it makes no model calls and launches no cloud resources. Installation and native
preflight remain necessary on the actual benchmark host. Full platform and
network checks are described in [DEVELOPMENT_CHECKS.md](DEVELOPMENT_CHECKS.md).
After an intentional framework change, use a new commit and label the next run
as a new condition; do not modify a campaign's installed source in place.

Choose one common UTF-8 problem file and supply identical bytes to both arms.
Available starting briefs include:

- [Antimagic trees](../benchmarks/antimagic_trees_2026_10_25/problem.txt)
  and its [eight-versus-eight-versus-one protocol](../benchmarks/antimagic_trees_2026_10_25/protocol.json).
- [Manickam–Miklós–Singhi](../benchmarks/mms_2026_10_23/problem.txt)
  and its [eight-versus-eight-versus-one protocol](../benchmarks/mms_2026_10_23/protocol.json).
- [Large Steiner systems](../benchmarks/steiner_systems_2026_10_21/problem.txt)
  and its [current full-quota eight-versus-eight protocol](../benchmarks/steiner_systems_2026_10_21/max_quota.md)
  ([earlier pilot records](../benchmarks/steiner_systems_2026_10_21/README.md)).
- [Erdős–Gyárfás](../benchmarks/erdos_gyarfas_2026_10_15/problem.txt)
  and its [run-history notes](../benchmarks/erdos_gyarfas_2026_10_15/README.md).
- [Book Ramsey](../benchmarks/book_ramsey_2026_10_14/problem.txt).
- [Leech trees](../benchmarks/leech_trees_2026_10_14/problem.txt).
- [Linear arboricity](../benchmarks/general_discovery_2026_10_06/linear_arboricity.txt),
  [Fan–Raspaud](../benchmarks/general_discovery_2026_10_06/fan_raspaud.txt), or
  [Tuza](../benchmarks/general_discovery_2026_10_06/tuza.txt).

These are dated research briefs, not assertions about today's literature or
unexposed evaluation tasks. Review current mathematical status before selecting
a new benchmark. Freeze any revised brief **equally for both arms**. Do not
supply previous discoveries to only one fresh arm; seeded continuations are
separate experiments. Keep the original dated protocol files unchanged.

## Current comparison and resources

Both arms use `gpt-6.1-sol` with `xhigh` reasoning, open research internet and
the same basic native mathematical tools. The adaptive arm uses eight
researchers. The control uses one ordinary native Codex conversation, resumed
in the same thread with fixed continue/write-up reminders. It has no ProofGraph
nodes, memory, packets, scheduler or synthesis agents. Its logger imports only
the Python standard library.

For a 32-vCPU Linux host with roughly 121 GiB usable RAM, the recent systems
allocation is:

| Allocation | CPUs | Memory ceiling |
| --- | --- | --- |
| Adaptive researchers | 8–27 | 80 GiB total; 10 GiB per node |
| Vanilla control | 0–7 | 24 GiB |
| Coordinator and host headroom | 28–31 | Remaining RAM, approximately 17 GiB |

These are logical CPU IDs; check the host topology before adopting this mask.
This is an **asymmetric systems comparison**, not equal CPU, token, inference,
or monetary cost. Record actual usage and shared-account quota. Eight separate
sign-ins can share one account allowance; the control needs its own exclusive
sign-in too. Never copy rotating credentials into concurrent slots.

## Adaptive arm: Linux example

The following commands use Bash and a **new** run name. Set the paths and
duration, not the framework source. Use a dedicated host and run as the root
account owning the toolchain and adaptive authentication pool.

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
Preflight calls no model. A new host/account also needs a separately labeled
short [live qualification](RUNNING_PROOFGRAPH.md#convergence-qualification),
which **does** consume usage. Neither an offline pass nor a login proves model
availability for twelve hours.

Start the prepared adaptive command under systemd, using the activated
environment's absolute executable:

```bash
systemd-run --unit=proofgraph-bench-example-001 --collect \
  --property=CPUAffinity=28-31 --property=TimeoutStopSec=600 \
  --working-directory="$PG_CHECKOUT" \
  "$(command -v proofgraph-adaptive)" "${PG_ADAPTIVE_ARGS[@]}"
```

The coordinator service and researcher scopes are distinct: researcher scopes
use the configured slice, so setting only the coordinator service's CPU/RAM
properties would not allocate the researcher fleet. Do not change a shared
slice while another campaign uses it. Save the launch command with the run.
For 6–24 hours change `PG_HOURS` before preparation; the reporting reserve must
fit inside the allocation. The example's explicit 90-minute reserve overrides
the default automatic reserve. No live campaign is extended by changing a file.

On macOS use the same adaptive options except Linux slice/CPU configuration,
with resources sized to the Mac and a persistent `caffeinate`/`tmux` session.
macOS uses a sampled resource watchdog, not Linux cgroups. The example's
32-vCPU allocation is Linux-specific; native Mac setup and qualification are
covered in the [local runbook](RUNNING_PROOFGRAPH.md).

## Vanilla arm

Run the standalone control under a **separate, non-administrative OS user** or
on a dedicated isolated machine, with its own login and workspace. The helper
uses Codex's approval/sandbox bypass inside that operator-provided boundary;
**do not run it unsandboxed as root on a shared host**. It is not itself a sandbox.
The control must not read adaptive results, authentication pools, private run
archives or unrelated user data. Likewise, do not mount its workspace into the
adaptive runtime. Before scoring a same-host comparison, verify those access
boundaries using the actual execution users; open internet is allowed in both
arms and is not a closed-knowledge guarantee.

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

The control's clock includes every native continuation and the final write-up.
It refuses to reset an existing started run, does not silently change thread,
model or account, and records failures. It does not inherit ProofGraph's quota
forecast or accumulators. A provider outage can still interrupt either arm.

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

`tools/run_shared_codex_control.py` is a separate, explicitly labelled control:
N ordinary continuing Codex conversations share a notebook, with no ProofGraph
research imports, nodes, task generation or dependency scheduler. Each has a
private conversation/build directory. They may plan and coordinate freely in
shared files. Researcher 00 also edits the final report, within its existing
allowance; there is no extra synthesis researcher. The default profile is open;
the explicitly configured Linux closed profile is described below.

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

This is not the serial control. Report the number of researchers, aggregate
resource envelope, all observed inference usage, and any asymmetric allocation.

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

### Combined Linux validation before merging

Use the first planned VM, without starting a six-hour theorem campaign:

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

Record exact source/client versions and actual probe outcomes. Merge the two
changes only after this combined test passes. An unavailable network endpoint
alone does not demonstrate blocking, so retain the successful outside-canary
check alongside failed inside attempts. Shortened intervals are for validation,
with one hour retained as the campaign default.

## Observe and preserve the result

- Adaptive: `status.json`, `synthesis/report.md`, `synthesis/findings.json`,
  `synthesis/source-snapshot.json` and `synthesis/proof-package/` below its root.
- Control: `logs/status.json`, prompts/events/resource logs, and
  `workspace/final-report.md` plus its original evidence.
- UI: forward port 8810 while the adaptive service is live. See the
  [post-shutdown explorer instructions](RUNNING_PROOFGRAPH.md#inspect-stop-and-resume)
  to reopen retained state without restarting research.

The quota reserve uses a 5% floor and a capped, sustained-consumption forecast,
not an assumed model cost. Deadline consolidation stays inside the original
allocation. An editor can finish before the final clock expires. Check
`deadline_synthesis.editorial_complete` separately from mathematical success.

For an explicitly credit-funded adaptive campaign, add `--allow-codex-credits`.
The default remains the included-usage reserve above. With this option, a confirmed
positive Codex credit balance (or confirmed unlimited credit access) lets research
continue through low included usage; a later zero balance or provider denial
restores the stop behavior. The usage snapshot records this policy and keeps the
included percentage visible. The flag changes ProofGraph's proactive governor;
it does not buy credits or override account spend controls. Native controls retain
their account's own billing behavior independently of this governor.
Codex may report `ordinaryUsageAllowed=false` and `rate_limit_reached` after
included usage reaches 100% while paid requests continue successfully. Confirmed
available credits with `spendControlReached=false` permit that specific transition;
credit exhaustion, spend controls and unrecognized denials still stop research.

Freeze this choice with the source revision and disclose credit-funded inference
in comparisons. An older frozen campaign cannot accept a code upgrade through
ordinary resume. Preserve it and start a separately labeled seeded continuation
when changing the implementation, retaining the original overall deadline if
the continuation belongs to that time-capped comparison.

Keep the **whole run store and large-evidence receipts**, not just the portable
ZIP: bounded handoffs can omit bulk certificate bytes even when all declared
small artifacts are present. Missing bytes are not a proof. Use
[proof-package inspection/replay](PROOF_PACKAGES.md) and independently review
the finite-to-infinite arguments, hypotheses and literature. Count useful
results only after that review; packet counts and model confidence are not
theorem scores. Do not publish raw stores or credentials as a public dataset.

Only compare equivalent experimental conditions. A fresh twenty-hour control
and an adaptive run with additional seeded continuation time are not a matched
pair. Keep failed runs, fixes and follow-ups identifiable. The framework is
ready to execute this workflow, not a guarantee of provider uptime, a complete
proof, mathematical novelty or superiority over the control.
