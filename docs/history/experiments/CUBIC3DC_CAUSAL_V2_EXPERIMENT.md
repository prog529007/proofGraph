# Cubic 3DC causal V2 experiment

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

This note records the first full live run of the causal candidate-handoff
protocol for the exact order-30 cubic 3-decomposition campaign.  It is a
research result, not a core proof or certification record.

## Frozen launch

- Date: `2026-08-22`
- Repository commit: `4ea50dc47308b7dde903ebbd15c834bb2fb8ebd3`
- Campaign: `sha256:3865e7f0a36251958fbb371c76423576276c75be717f46e8aa3a33c3ae43195a`
- Repository snapshot: `sha256:fca613c40ea9fefc1ac6073c4c0d3d13ee1b93746516d9989878adeb1a3431fd`
- Live boundary manifest: `sha256:277df0ddb92b47de1e581167838b4d82e6f61380358dcb8b307525f595cfb3cf`
- Clean Lean base: `sha256:6b94c9960743f20cd6205b1a0dc6829b013b439b3bb57ad132b8073f63722817`
- Model: `gpt-5.6-sol`
- Model network: enabled and unrestricted inside the bounded worker;
  hosted web search: live

The retained experiment directory on the launch VM is
`/root/proofgraph-runs/cubic3dc-exact-hog30-causal-v2-20260822`.
`prepared-locator.json`, the SQLite research ledger, the CAS, the observation
index, and `terminal-summary.json` are retained there.  Closing and reopening
the terminal campaign reproduced the same locator, frontier, terminal, and
summary bytes.

## Outcome

The campaign sealed with `stop_reason=no_actions` after 14 committed steps:

- 12 valid-candidate checks and two invalid-candidate checks;
- three checked instance certificates;
- three checked Lean leaves and one checked Lean assembly;
- one structured live skeptic report with disposition `clear`;
- one deterministic final audit;
- 32 artifacts, 14 research assessments, nine research edges, and 24 opaque
  observations.

The final audit produced the authority-inert assessment
`ready_for_certification`.  The terminal dossier deliberately remained
`not_certified` and `not_determined`; the run created neither mathematical
closure nor authoritative status.

## Causal handoff result

HoG 30869 followed the live happy path:

```text
exact graph -> exploration memo -> live candidate -> promoted certificate
```

The memo bound candidate payload
`sha256:7d51b7f7943260f490467ad4cb93b0c537d2ee0dc0ff1913a09181bf06f70b64`.
Promotion retained that exact payload without changing a byte, repeated both
Python semantic checks, and recorded the candidate artifact as the checked
certificate's sole parent.

The live HoG 30871 and 30873 candidates were rejected before graph insertion.
Each encoded `edge_colors` as one compact 45-character JSON string rather than
the required 45-element JSON array.  ProofGraph then followed the explicit
failure route:

```text
exact graph -> failed live attempt -> null-candidate fallback memo
            -> explicit MILP finder fallback -> dual-checked certificate
```

This is the intended V2 behavior.  No downstream stage silently replaced a
memo-bound live candidate.  Converting either rejected string to a list,
without changing any color, makes the candidate pass both independent
semantic verifiers; the failure was serialization-only and therefore a useful
worker-contract datapoint.

## Live-node telemetry

| Stage | Scope | Result | Wall time | Tools | Network | Input / cached tokens | Output tokens |
|---|---|---:|---:|---:|---:|---:|---:|
| exploration | HoG 30869 | valid | 124,106 ms | 7 | 1 | 154,696 / 114,176 | 5,889 |
| exploration | HoG 30871 | invalid shape | 136,408 ms | 11 | 2 | 286,619 / 230,912 | 6,163 |
| exploration | HoG 30873 | invalid shape | 221,004 ms | 14 | 1 | 260,539 / 222,208 | 6,392 |
| skeptic | campaign | clear | 134,537 ms | 8 | 0 | 302,236 / 251,904 | 6,651 |

Across the four live nodes this was 616,055 ms of observed model wall time,
40 tool calls, four network requests, 1,004,090 input tokens (819,200 cached),
and 25,095 output tokens.  The campaign core conservatively charged each live
node's one-hour envelope because external peak-memory use remains unmeasured;
its aggregate charged wall time was therefore 14,531,992 ms.  This accounting
difference is expected and did not reflect elapsed launch time or VM pressure.

## UI validation

The live observer resolved all 37 artifact-parent references.  It displayed
the graph-to-memo-to-candidate-to-certificate chain, distinguished promotion
from the two finder fallbacks in the execution lane, and connected the checked
Lean assembly through the skeptic report to the final audit.  Its separate
research-readiness card displayed the final positive assessment while the
terminal dossier retained its non-authoritative status.

## Immediate feedback applied

Commit `d285e0a` changed only the live exploration prompt contract and its
identity/tests.  It now requires `edge_colors` to be an array with one
one-character `G`/`R`/`B` entry per graph edge, explicitly forbids a compact
string, and requires the worker to parse the file back and check its type and
length before hashing.  The strict checker and explicit fallback were not
relaxed.  A regression test retains the model-realistic compact-string case
and requires it to remain invalid.

The next discovery campaign should use new immutable graph inputs, preserve
this causal/fail-closed topology, and measure whether the clarified shape
contract converts mathematically successful live searches into promotable
candidate bytes.
