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
credentials outside it. The `benchmark-ready-2026-10-18` tag pins the mainline
checkpoint containing campaign memory, live findings, proof-gap scheduling,
rolling theorem packages, deadline consolidation, dispatch and quota fixes.

```sh
git switch --detach benchmark-ready-2026-10-18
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
