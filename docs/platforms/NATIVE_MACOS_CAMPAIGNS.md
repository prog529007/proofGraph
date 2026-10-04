# Native macOS campaigns

The adaptive launcher and comparison presets can run directly on Apple Silicon
or Intel macOS. No Linux VM, root/systemd, bubblewrap, fleet worker, or remote
broker is required. The scheduler, graph context, node/checkpoint handling,
packet checker, and comparison reports are shared with the Linux path.

Use Python 3.14 or later, a native Codex CLI supporting the existing strict
configuration flags, native Lean 4.32.2/Lake, CaDiCaL, and Xcode command-line
tools. Python, Codex and mathematical tools must match the selected architecture;
Rosetta is rejected. Pass absolute native executable paths when the commands
on PATH are wrappers or belong to another architecture. `--cadical` can select
an existing native installation; the launcher does not require a global install.
The named command permission settings follow the
[official Codex configuration reference](https://learn.chatgpt.com/docs/config-file/config-reference).
With a `claude-*` model profile the launcher selects a native Claude Code
executable instead and drives the client's own Seatbelt command sandbox from
runner-owned settings. The existing Claude Code sign-in is reused. The
model-free command preflight is then replaced by a version/flag/credential
check; `--claude-live-preflight` runs the same command probe through one
bounded real turn. See [Claude Code as a research client](../CLAUDE_CODE_WORKER.md).

From a clean checkout, run the command-only preflight first:

```sh
PYTHONPATH=src python3 -B -m proofgraph_research.adaptive_local \
  --worker-platform darwin-arm64 \
  --run-root "$PWD/runtime/mac-preflight-unused" \
  --workers 1 --max-concurrent 1 \
  --node-memory-bytes 8589934592 --host-memory-reserve-bytes 2147483648 \
  --cadical /absolute/native/cadical --preflight-only
```

This example allows 8 GiB per node plus a 2 GiB host reserve. Choose a smaller
allowance on an 8 GiB Mac, or a larger one for memory-heavy searches; the launcher
defaults to 24 GiB per node and 4 GiB reserve, which will not fit smaller machines.

Use `darwin-x86_64` on Intel. The default `--worker-platform auto` selects the
native Mac architecture on macOS and the existing Linux path on Linux.
`--worker-platform linux` explicitly selects the latter. The Linux architecture
flag remains `--linux-profile`; it does not select a macOS backend.

The default profile is `gpt-6.1-sol-xhigh`. `--model-profile gpt-6-astra-high`
or `gpt-5.6-sol-max` selects an earlier model; the `claude-*` profiles select the
Claude Code client described below. Model/reasoning selections are part of
the worker identity, so changing them requires a fresh campaign. Comparison
arms must also declare the matching `model` in their frozen specification.

Preflight does not call a model or start a campaign. It checks native architecture,
critical executable/dependency identities, RAM capacity, client configuration
support, and actual command-sandbox behavior. The installed client's sandbox
runs Python and Lean, permits workspace writes and subprocesses, denies private
file/credential reads and control-file writes, and verifies both disabled and
enabled command networking against a local listener. Missing capabilities stop
launch; there is no automatic unsandboxed command fallback.

To start a campaign when ready, replace `--preflight-only` with
`--problem /absolute/problem.txt` and choose a fresh run root. Existing
`--max-nodes`, `--max-depth`, node/campaign deadlines, UI, and `--resume` options
work unchanged. `--research-network disabled` disables command networking and
hosted search while retaining the trusted client's model transport. Model calls
require the usual authentication, or the comparison harness's gateway setup.

## Execution and resource semantics

The trusted Codex client runs outside Seatbelt so it can authenticate and contact
the provider. It applies the runner-owned named filesystem/network policy to model
commands. macOS rejects nesting another sandbox application inside an existing
Seatbelt sandbox; wrapping the entire client in the verifier policy would also
prevent useful agent execution. The existing native verifier backend remains
separate and unchanged.

Each attempt copies only `auth.json` to private ephemeral client state. Model
commands cannot read that state, raw client output, or another campaign's files.
Inputs/control files are readable but not writable. User configuration, rules,
plugins, MCP, and delegated model agents remain disabled by the existing fixed
client configuration. Declared tool installations are readable. Homebrew's `opt`
alias directory is also readable where needed to traverse declared libraries;
do not describe this as freezing every byte of the host or all agent knowledge.

The model command PATH preserves declared research-tool priority, then includes
the qualified compiler/Git installations and `/usr/bin`/`/bin`. Qualification
and live execution share this PATH. The preflight checks `git`, `curl`, `file`,
and `xcrun` by name, Git's native HTTPS helper loading, and C/C++ compilation
through `cc`/`c++`. This does not import the operator's whole PATH or expose an
entire Homebrew installation. The command-path follow-up remains subject to
native hardware qualification; portable tests cannot establish these behaviors.

A separate watchdog keeps the original node deadline, samples descendant RSS,
process count, and workspace bytes, and terminates observed work after a limit
or launcher death. It also cleans up observed descendants after client exit.
Receipts and worker identities explicitly name the sampled policy. These are
not kernel-atomic cgroup limits: fast spikes or rapidly detached processes can
escape observation. Linux `MemoryHigh` and per-node swap controls do not apply.
Host admission checks total RAM against concurrent allowances plus the reserve;
it does not reserve that RAM against other applications. Physical failover and
hostile same-user process containment are not qualified by this path.

Changing the runtime/profile/limits changes the worker identity and prevents
resuming an old run under different settings. The gateway remains optional and
uses the same shared token/cost ledger on macOS; no additional provider route or
credential is given to model commands. Provider compatibility still needs its
separate live check before relying on a particular client/provider combination.

## Comparisons and independently checked Lean results

Use the same `adaptive`, `adaptive-single`, and `adaptive-independent` adapters.
Their arm options accept `--worker-platform`. All arms can execute sequentially
on one Mac with matched budgets and information treatments. Distribution is
unnecessary for measuring checked proof success, usage, lemma reuse, and transfer.

For the structured Lean comparison checker, freeze both environment settings in
the checker command:

```json
{
  "PROOFGRAPH_LEAN_TOOLCHAIN_ROOT": "/absolute/lean-4.32.2",
  "PROOFGRAPH_LEAN_EXECUTION_PROFILE": "darwin-arm64"
}
```

This selects a distinct research execution identity, including the complete Lean
runtime tree and Darwin execution implementation. It runs the fixed Lake build
offline with read-only project/runtime inputs and only the build tree writable.
The original worker/checker pair still parses exact theorem/axiom audit output
and independently replays it. This is research acceptance, not approval or
enablement of a production verifier deployment. Omitting the execution setting
preserves the existing Linux checker behavior.

Model-free qualification commands:

```sh
make check-adaptive-darwin
PYTHONPATH=src python3 -B tools/qualify_experiment_lean.py \
  --toolchain-root /absolute/lean-4.32.2 --execution-profile darwin-arm64 \
  runtime/mac-lean-qualification
PYTHONPATH=src python3 -B tools/qualify_experiment_lean.py \
  --toolchain-root /absolute/lean-4.32.2 --execution-profile darwin-arm64 \
  --transfer-from runtime/mac-lean-qualification runtime/mac-transfer-qualification
```

The transfer calibration deliberately emits the same fixed proof in both arms.
It verifies checker/library/reporting integration, not efficacy or novelty.

The [September 14 verification record](../evidence/native-macos-campaigns-2026-09-14.json)
captures the Apple Silicon command preflight, campaign/comparison tests, Linux
regressions, real Lean qualification, frozen transfer replay, and package checks.
No live model or baseline trials were run. Intel macOS still needs a native
hardware qualification run.

## Joining a network campaign

The same native backend is available to `proofgraph-network profile` and
`proofgraph-network worker`. Follow the
[network campaign guide](../NETWORK_CAMPAIGNS.md), using a private
live-options JSON array with `--workers 1`, `--worker-platform darwin-arm64`
(or `darwin-x86_64`) and your native executable paths and resource allowances.
The network runtime requires open research networking. Its separate coordinator
can run on Linux without any Mac tool installations.

Profile export records the selected Mac platform, exact worker/checker identities,
and a hash of the machine's `IOPlatformUUID`. It does not read Linux's
`/etc/machine-id`, and moving an enrolled worker's state to another machine fails
the host binding. Linux host digests retain their existing format. Each physical
machine must qualify and export its own profile before the owner approves it;
different runtime paths or implementations can produce different profiles even
on machines with the same architecture.

Linux and Mac profiles can share a deployment through
[explicit profile routing](NETWORK_RUNTIME_WORKER_PROFILES.md). Cross-profile
research packets and declared output files are available to successors; a
workspace checkpoint only crosses profiles with an approved source-only
portability contract. Do not copy native binaries or compiled Lean caches between
architectures. The coordinator's global concurrency must fit the aggregate node
memory allowances on each host: separate worker-process preflights cannot reserve
memory against one another.

Portable tests cover Mac profile export, host binding, mixed profile routing,
and PostgreSQL/mTLS handoffs with synthetic workers. The retained Apple Silicon
qualification above covers native local execution; a native Mac network worker
with a live model still requires qualification on the target machine.
The `Native macOS adaptive campaigns` CI workflow now runs the model-free
qualification and network-profile export on both architectures and retains the
results. Adding that workflow is not evidence that its hosted jobs have passed.
