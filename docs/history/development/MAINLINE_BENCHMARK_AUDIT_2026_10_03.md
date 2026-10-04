# October 3 mainline benchmark audit

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

This audit prepares a prospective discovery comparison, not a production
certification or a claim that all execution platforms were tested here.
The upstream baseline is `f44fd64`, fetched and fast-forwarded onto local
`main`. The final source identity is the annotated
`benchmark-freeze-2026-10-03` tag; its commit, not a moving branch name, is the
benchmark implementation. Hardware/provider binding is a separate launch step.

## Selected problem and experiment

Determine the 45-fold chromatic number of `KG(11,4)`: 330 vertices and 5,775
edges, with a reported interval of 124–126. The selected source is
[van den Heuvel and Xu, version 2](https://arxiv.org/abs/2407.05730v2).
A checked exclusion of 124 colors advances the lower bound; exclusion of
125 colors establishes 126 using the published upper bound; a coloring
with at most 125 colors refutes that value.

This finite target offers genuine structural research and exact computational
acceptance. The sunflower candidates in the problem report need global
reductions beyond a bounded-universe search, and the Oberwolfach candidates
need a clearer novelty boundary. They remain possible later targets.
The problem report's generic parameter threshold must be read as
`4^k (n - 2k)`, not `4 k (n - 2k)`. That typo does not change this selected
`k = 4` instance. The user's original reports are preserved without editing.

[ProofAtlas's public collaboration](https://www.proofatlas.ai/collaboration/stahl-multichromatic-kneser-graph-conjecture/)
has a challenged, uncertified claim for this same target, with verification
blocked by missing class definitions/certificate lists at selection. Both
methods receive that disclosure. Imported arguments, repairs and independent
discoveries must be distinguished; novelty is not assumed from a run's success.
Recheck the literature immediately before launching.

The [benchmark package](../../../benchmarks/stahl_k4_2026_10_03/README.md) supplies
the full protocol, preparation command, frozen initial sources, grader,
and analysis rules. The proposed pair is:

- A continuing single researcher in the native checked-packet/checkpoint
  harness. This is not an uninterrupted vanilla Codex session.
- Adaptive ProofGraph with up to four simultaneous researchers, unlimited
  local node count/depth within the deadline, causal sharing and synthesis.

Each method receives 24 hours including the final consolidation hour, the
same explicit `gpt-6.1-sol-xhigh` profile, full research networking, the same
initial mathematics and equal maximum aggregate local CPU/RAM capacity.
Recommended concurrent hardware is 32 vCPU/128 GiB; each method receives
14 CPUs and 48 GiB research RAM, leaving four CPUs/32 GiB for the host.
A 16-vCPU/64-GiB host can run the same methods sequentially with smaller equal
allocations. Actual resources and systemd enforcement must be bound before
launch, not inferred from this proposal.

Subscription usage is measured retrospectively, not equalized or hard capped.
This pair cannot establish equal-inference efficiency or statistical generality.
The broader four-arm, multi-family, hard-model-budget paper design remains
separate and requires further execution qualification. Prespecify the first
pair's analysis before seeing its findings; retain incomplete and failed runs.

## Audit findings and fixes

| Area | Finding and disposition |
| --- | --- |
| Adaptive exploration | Dynamic nodes, dependency-bound context, repair/critic/continuation roles, checked packets and durable checkpoints remain the discovery path; no fixed decomposition replaces them. |
| Deadline behavior | Research handoff, accumulators, synthesis and export remain inside the original deadline; restart does not extend it. Failed synthesis retains source findings rather than creating theorem authority. |
| Low account usage | Register all expected accounts before deciding the pool is low. Early local quota wrap-up now wakes research into a bounded 120-second handoff rather than waiting for the later scheduled cutoff. |
| Network workers | Remove the accidental default retirement after 100 completed actions. Default workers now run until the campaign deadline/operator stop, then drain durable completions; explicit action caps remain available. |
| Output boundary | Reserve the executor's observation slot and bytes before presenting the worker output contract. A 64-slot envelope now permits 63 declared deliverables plus the observation. |
| Retry accounting | Preserve compact tool/token/resource observations from retries whose raw streams are intentionally omitted. Omission no longer erases measured expenditure. |
| Large proof retention | Explicitly enabled local evidence transport stores bounded chunks before scratch cleanup; native experiment harvest reconstructs exact proof bytes for grading. Neither the retention receipt nor its chunks confer mathematical authority. |
| Finite grader | Two independent coloring predicates and a complete, unrestricted color-membership CNF. Negative certificates must replay against the exact regenerated formula, never an unproved star-family/symmetry restriction. |
| Native LRAT | A new, separately named bounded computational profile handles the roughly 50 MB root formulas. Historical checker source, acceptance profile and build lock are unchanged. Exact compiler/source/binary identities are recorded per host build. |
| Producer interface | Standalone bounded deletion-only CaDiCaL normalization preserves additions. Solver status and normalization success cannot substitute for native semantic replay. |
| Platform-independent tests | Repair date-expired approval fixtures and a Linux test that accidentally required the macOS Seatbelt executable; production validity/isolation policies remain unchanged. |

Computational UNSAT acceptance is explicitly not a Lean kernel theorem.
Structural proofs, reductions and Lean projects outside the qualified finite
route receive separate mathematical review. A checked research packet is not
proof of its assertions. Contradictory accepted positive/negative evidence is
quarantined for review rather than reported as success.

## Verification record

The final verification results and immutable problem/checker identities are
recorded in the benchmark's `FREEZE.json`. Tests use deterministic fixtures,
including exhaustive small membership/count cases and a known 126-color
construction. Full formulas for palettes 124 and 125 were generated and
hashed, but neither open target was solved during preparation.

The initial audit exposed an output-slot mock inconsistency, calendar-expired
test approvals and a Linux fixture requiring a macOS executable. Those fixtures
were corrected without weakening production approval or isolation rules. A
subsequent staged run had nine historical-source errors because the non-root
copy omitted Git objects; the exact history was supplied without copying Git
credentials or configuration. The final history-complete run is the regression
qualification, not those failed preliminary runs.

Executed lanes include the full portable suite as a non-root user, mandatory
PostgreSQL/mTLS tests, native Linux systemd execution, package installation and
all entry-point help commands, a real Chromium explorer test, and the new
mathematical/large-certificate integration regressions. Environment-specific
skips and the original failed audit are disclosed, not counted as passing
native coverage. Native macOS/ARM and remote multi-host model calls were not
requalified on this x86-64 Linux machine.

| Qualification lane | Result |
| --- | --- |
| Full history-complete portable suite | 1,914 cases, 58 explicit environment-specific skips; no failures |
| Mandatory native Linux systemd | 179 cases, zero skips; passed |
| Real PostgreSQL/mTLS network runtime | 79 cases, zero skips; passed |
| Final Stahl mathematics, checker, protocol and large-evidence regressions | 74 cases, zero skips; passed |
| Final experiment process/storage/native/core integration | 83 cases, one optional pinned upstream CLI skip; no failures |
| Installed package and entry-point help | Passed |
| Real Chromium explorer | Passed, zero skips |

The last cross-review fixed two additional bounded edge cases after the
portable run's source was staged: overlong reconstructed certificate paths
now produce an explicit skip without invalidating the trial, and conflicting
SAT/UNSAT findings are compared using a checked witness's actual used-color
count. The final focused benchmark and experiment-integration lanes qualify
those exact changes. The new source status is
`source-ready-host-preflight-pending`; no paid research was run in this audit.

## Remaining launch qualifications and boundaries

- Provision compute and a clean checkout of the freeze tag; bind actual CPUs,
  RAM, private run directories and per-arm cgroups. Do not edit frozen source
  to match a host's installed runtime.
- Qualify Python 3.14+, the pinned Codex client/profile, unrestricted research
  tools, Lean/compiler visibility, the CaDiCaL producer and the newly built
  LRAT binary on that host. A local model declaration cannot guarantee remote
  account access or provider availability.
- Establish fresh independent authentication grants and sufficient account
  allowance. Never duplicate a refresh grant between parallel clients. Record
  quota truncation as a shorter allocation, not a completed 24-hour run.
- Prepare/freeze the actual plan and retain its digest, build metadata,
  preflight results and cgroup settings. The builder prepares; it does not
  launch research or create cloud resources.
- Run a deterministic transport/grader smoke fixture and a brief unscored
  provider/tool canary, then start both fresh methods without cross-arm memory.
  Operate their UIs and outside-window cost/shutdown supervision separately.

Automatic quota-triggered consolidation is local-only. Network campaigns have
scheduled deadline consolidation but do not yet use that local usage trigger.
Large-certificate transport is also local-only: network opt-in is rejected
until authenticated worker-to-coordinator large-object transfer exists. These
limits do not block the proposed one-host pair. The network campaign still has
its declared 100-node/four-active-node cap; removing worker retirement did not
remove the network scheduler cap.

Large certificates are retained for forensic review and grading, not restored
as ordinary continuation workspace files. Successors can receive concise scope
and digest references; transparent reuse of a whole large certificate is not
implemented by this transport. The supplied standalone checker source lets
both methods replay their generated certificates during research.

Actual production-verifier approval and the exact production Lean layout are
not required for this research/computational experiment; their absence must not
be described as formal certification. macOS discovery support remains on
mainline, while this large LRAT benchmark profile requires 64-bit Linux.

## Freeze policy

After the tag is published, develop prompts, tools and architecture on other
branches. Run the pair from that immutable tag. A correctness fix, changed
model/budget/acceptance rule, or changed starting information creates a new
explicitly versioned experimental condition; do not silently patch a scored
campaign. Mathematical review, logs, billing records and result analysis can
continue without changing the frozen research implementation.
