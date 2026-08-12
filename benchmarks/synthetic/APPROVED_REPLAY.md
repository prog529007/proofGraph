# Approved synthetic campaign replay

On 2026-08-12, the chronology-corrected synthetic packages were run with the
successor semantic-lock approvals explicitly selected. The harness completed
each campaign, closed and reopened its durable workspace, rebuilt and resolved
the persisted trace, and freshly reran both offline reproduction levels. This
is evidence for the Phase 1 mechanism; it is not a release seal or a claim of
new mathematics.

The invocation used workspace `runtime/phase1-approved-v2` and these exact
unsigned approval records:

- known true:
  [`approvals/v1/sha256/ca8154c19cbc9d3a1ae90fb0dbb38ac92433b723a6de08faffc7b9d39f93dea1.json`](../../approvals/v1/sha256/ca8154c19cbc9d3a1ae90fb0dbb38ac92433b723a6de08faffc7b9d39f93dea1.json)
- known false:
  [`approvals/v1/sha256/db0d3d2ea5363b6352ac20053143d33969ba12f300254c43819897eafa267a9a.json`](../../approvals/v1/sha256/db0d3d2ea5363b6352ac20053143d33969ba12f300254c43819897eafa267a9a.json)

Both records name reviewer `abhi` and timestamp
`2026-08-12T00:15:45Z`. They bind unchanged semantic fingerprints to the
chronology-corrected policies and validator registries. They preserve the
conversation-supplied decision but do not cryptographically authenticate the
reviewer.

## Derived campaign results

| Package | Derived status | Claim | Closure | Reproduction bundle | Campaign trace |
|---|---|---|---|---|---|
| `synthetic_true` | `proved` | `sha256:f3ff848906a21c3ba7f6d1fb9fdfb6f0a262daea8d32d379acee3e67fffda2c6` | `sha256:03386c4e71d0d5aa62e005b47140c5cac62337f31eb3bcbcf4b51d73d01cf568` | `sha256:7a4f5fb55939e2117ec3e0307d90dddc3e9f53c5366b6c850b13252d9764dc54` | `sha256:94dd1ac3c468d1a477f43065df8e9b9167ad03137bcf1c11279092e5f49beb73` |
| `synthetic_false` | `disproved` | `sha256:a739bf83e2473bc499e7ef386d5dbaa341cc170f4aa8c740b56e9c2d4c88e173` | `sha256:b79af1b7efdf1fe30c5eb85580b294dbcd8257178538ebc3b77549ebfbb7beb6` | `sha256:40027a1880d015438a06c1fb175dc32a9647d8e220ecadbe91262ec716796519` | `sha256:7ae61022cbede7224ee2e0c930e2b6df80bc670433ffa4d75872d85fa3740f29` |

Here `proved` and `disproved` are policy-relative statuses derived by the
runtime for deliberately elementary calibration problems. The records do not
establish novelty, significance, or publication acceptance.

The post-relock late-approval end-to-end suite passed all 18 tests. Independent
CLI audit of each saved workspace also passed, resolving 107 canonical records,
10 attempts, 21 events, 41 unique non-envelope blobs, and 107 envelope mirrors
with valid integrity. This satisfies the exact Phase 1 roadmap exit: one true
and one false synthetic campaign ran end to end, and result verification and
the pinned build reproduced offline without an LLM.

The `runtime/` tree is intentionally ignored development state, not a
referee-facing deposit. Phase 0, complete Section 10 provenance,
installed-toolchain closure, lifecycle export, and the publication layer remain
open. Accordingly, this note does not declare Phase 1 generally complete even
though its narrow roadmap exit demonstration succeeded.
