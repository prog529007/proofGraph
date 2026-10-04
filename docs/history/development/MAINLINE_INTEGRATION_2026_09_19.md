# Mainline campaign integration — 2026-09-19

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

## Scope and branch reconciliation

The operator goal is one mainline for Linux/macOS adaptive research and
networked collaboration, without production-verifier approval as a prerequisite.
This integration does not rewrite old run identities or delete collaborator
branches.

| Work | Integration decision |
| --- | --- |
| `feat/native-macos-campaigns` at `2bdd963` | Fast-forwarded into main, including its predecessor experiment work. |
| `feat/proof-experiment-evaluation` at `adff387` | Included through that ancestry: frozen comparisons, controls, checked Lean/library/transfer measurements. |
| `feat/network-worker-profiles` at `00f8eeb` | Already in main; retained exact profile routing and checkpoint contracts. |
| `feat/networked-runtime-infrastructure` at `6fa3ab0` | Already in main; retained PostgreSQL, mTLS, fencing, enrollment, and recovery. |
| `feat/adaptive-linux-arm64` and `dev/framework-performance` | Already incorporated; retained native ARM64 and compiler-inventory improvements. |
| Older adaptive/distributed branches | Useful deadline drain, causal allocation, and resource-option changes already have mainline equivalents. No blanket merge of obsolete runtime/locker assumptions. |

The fast-forward adds 15 commits to the previous `b16c3ac` mainline. Run source
snapshots and historical experiments remain untouched.

Integration code was committed and pushed as `2d7f3e6`. The live calibration's
frozen source matches that mainline implementation identity exactly:
`sha256:331254fdbdd007688547623e824400a664e2000f5bc3adf847a69f52946af8f3`.
A subsequent Darwin-only command-path fix is covered by portable configuration
tests and the native CI workflow, not by that frozen Linux model run.

## Integration fixes

- Added the installed `proofgraph-adaptive` command alongside network and
  experiment commands, and included it in clean-wheel entry-point checks.
- Connected native Mac workers to network qualification/enrollment. Platform
  declarations follow the actually qualified backend; Mac hosts use a hashed
  hardware UUID instead of Linux's machine ID. Existing Linux identities are
  unchanged. Mixed-profile handoffs still require exact routing and bounded
  checkpoint portability contracts.
- Corrected the Mac model-command PATH: pinned research tools remain first,
  followed by qualified compiler/Git installations and system utilities. Git's
  HTTPS-helper runtime is included narrowly. Preflight and actual workers use
  the same environment; preflight checks standard utility invocation and C/C++
  compilation by their normal names. These changes still need native hardware
  qualification, independently of the portable configuration checks.
- Kept ordinary network discovery openly networked. Restricted/offline
  experimental controls are not silently inherited by research campaigns.
- Added one bounded same-model finalization after a long research timeout:
  ten percent of the original node allowance, capped at five minutes. It uses
  retained work and context, verifies protected inputs, preserves interrupted
  attempt evidence, and charges aggregate resources. It cannot promote partial
  files without normal packet checking or extend the campaign deadline.
- Added incremental handoff guidance and an end-to-end checked
  timeout-to-continuation regression. Mathematical truth still requires
  independent verification; packet acceptance alone is not a proof.
- Added operational network statuses and private offline-readable snapshots.
  A failed leaf is not reported as successful settlement, an idle fleet is not
  proof of progress, and stale observations retain their original timestamp.
- Replaced the front-page and campaign setup instructions, including explicit
  resource sizing, authentication, platform requirements, profile routing,
  enrollment, supervision, UI access, shutdown, and problem selection.
- Added credential-free native Mac CI lanes for both architectures, command
  qualification, network profile export, adaptive tests, Lean checking, and
  transfer replay. A configured workflow is not evidence of a successful job.

## Verification

Verification results are recorded after completion below. Local private logs
are under `runtime/mainline-integration-2026-09-19/`; credentials and complete
live-run state are intentionally not committed.

- Real PostgreSQL/network suite: **72 tests passed**, no skipped tests.
- Linux adaptive suite: **208 tests passed**.
- Darwin configuration, mixed-platform declarations, and explicit restricted
  experiment controls: **22 portable tests passed** after the command-path fix.
- Real Chromium explorer smoke: **1 test passed**.
- Clean wheel build/install and every installed CLI help surface: **passed**.
- Offline finite-certificate comparison: **two independently checked results**;
  a separate replay agreed with the retained certificate.
- Real Lean 4.32.2 qualification: valid and allowed-premise proofs accepted,
  wrong statements and forbidden premises rejected, three facts exported, and
  independent replay agreed. No model calls.
- Real systemd timeout/immediate-scope-relaunch check: **five pairs passed**.
- Real Lean transfer calibration: library-on and library-off arms both produced
  independently checked downstream conjunction proofs, and replay agreed. This
  deterministic control establishes integration, not a benefit from reuse.
- Focused finalization checks also passed under optimized Python; they cover
  exact per-invocation deadlines, aggregate limits, partial memory observations,
  invalid output rejection, and durable checked successor execution.
- Portable coverage: the non-root full run exercised **1,666 tests**, with
  **56 platform/optional skips**. It retained nine setup errors because the
  disposable source copy initially lacked Git history, and one obsolete
  README-phrase assertion. After restoring history and pointing that assertion
  at the README-linked historical record, **19 history tests and 10 corpus
  tests passed on rerun**. No other failures were observed. The original full
  invocation's nonzero exit is retained; this is a full run plus focused fixes
  and reruns, not a claim of one uninterrupted green invocation.
- Fresh ten-minute-node live calibration: **passed**, with two separately
  enrolled Linux worker processes, two accepted progress terminals, two
  acknowledged completions, no pending/leased/dead-letter work, and final
  status `settled` / `research_frontier_complete`. Both workers exited cleanly.

The first real-model calibration used a deliberately short five-minute node
allowance on C5. Its root packet was accepted, generated a verification child,
and handed its checkpoint to a distinct worker. Both workers obtained the
correct result; an operator-side exhaustive check also found zero proper
two-colorings and 30 proper three-colorings. However, the child reached its
research soft deadline and then exhausted the remaining 30-second finalization
window. It was correctly rejected as a timed-out attempt. The campaign ended
`blocked` with two acknowledged results, no leased/pending work, one accepted
progress terminal, and one failed terminal. Its partial work was retained as
unaccepted recovery evidence. This run is **not** successful end-to-end evidence.
The finalizer performed a successful state-reading command, then exhausted its
time while reasoning before returning the final manifest; there was no observed
tool/packet contract error. The live UI rendered the graph in Chromium without
JavaScript errors.
Earlier research commands did encounter missing `rg`/`file` utilities on this
VM and recovered using available tools. The fresh Linux installation guide now
installs those ordinary utilities before worker qualification; running campaign
hosts must not have their tool environment modified mid-run.
The ordinary 90-minute node reserves up to five minutes for finalization.

The second calibration used a fresh campaign identity, the identical problem
and implementation, a ten-minute node allowance, three-node ceiling, one
concurrent node, and a 25-minute campaign cap. Worker A created the accepted
root packet and generated a verification child. Only after A exited did the
separately enrolled worker B start; it restored A's checkpoint, verified the
inherited witness identity, wrote and ran its own checker, and returned a
normally accepted packet. The root took 181,106 ms and 14 tool calls. The
campaign settled at approximately 08:30:53 UTC, without extending a deadline,
weakening checking, changing the model, or promoting the failed first run's
unaccepted files. This is a known finite calibration on one physical Linux
VM, not an open-problem result or a new mixed-OS/multi-physical-host trial.

Private live evidence is retained in `live-c5.8oHbb9/` and
`live-c5-10min.tsvHj1/` beneath the integration log directory. Their sanitized
summaries and status observations identify the exact packets, checkpoints,
worker attribution, and witness checks without publishing credentials.

The first portable invocation used root and failed historical non-root verifier
credential/filesystem checks. That is not a supported portable test identity;
the separate root-required Linux research worker does not relax those verifier
contracts. The portable lane must run from a safe unprivileged checkout.

## Readiness boundary

The supported operator paths are [one-machine campaigns](../../RUNNING_PROOFGRAPH.md)
and [networked campaigns](../../NETWORK_CAMPAIGNS.md). Choose a precise target using
the [problem guide](../../CHOOSING_A_PROBLEM.md), qualify each worker, and perform a
short real calibration before committing a day of model usage.

Native Apple Silicon command/Lean qualification is retained from the
collaborator's branch. This Linux host cannot establish native Intel execution
or a live mixed-Linux/Mac model campaign. Those hardware checks remain explicit
follow-ups, not grounds for claiming all combinations have been tested.

The newly pushed native Mac workflow and the shared-network workflow were
refused before execution by GitHub account billing/spending-limit restrictions.
The [native job](https://github.com/prog529007/proofGraph/actions/runs/35431004902)
and [network job](https://github.com/prog529007/proofGraph/actions/runs/35431004927)
have no executed steps. These are not test failures or native validation;
the account owner must resolve the billing restriction before hosted CI can
provide that evidence.

Network runs remain bounded to 100 nodes, four concurrent nodes, eight approved
profiles, and 24 hours. Late enrollment is supported for approved profiles;
adding profiles or changing source/tools requires a new campaign. There is no
generic theorem-book import, production database HA, or guarantee that an open
conjecture will yield progress. Useful mathematical work depends on the problem,
research agents, evidence quality, and subsequent independent checking.
