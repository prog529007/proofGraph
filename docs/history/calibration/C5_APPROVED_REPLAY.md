# Approved C5 graph calibration replay

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

On 2026-08-12, the first `proofgraph.graphs@1` campaign ran with its exact
semantic-lock approval explicitly selected. It derived a counterexample
closure, closed and reopened the durable workspace, rebuilt and resolved its
persisted trace, and freshly reran both offline reproduction levels.

This is an end-to-end framework calibration. The mathematical content is the
standard observation that the five-cycle `C5` is triangle-free and not
bipartite. Nothing here claims mathematical novelty, solves an open problem,
or constitutes a publication/release seal.

## Frozen identities

Reviewer `abhi` approved the exact package for search at
`2026-08-12T04:29:11Z`. The approval is an unsigned bootstrap record: it
preserves the conversation-supplied reviewer identifier and exact bindings,
but does not cryptographically authenticate identity.

| Object | Exact identity |
|---|---|
| Semantic approval | [`sha256:60ca6209f959aefafcafbf8d899d0bb4f9a819b3c224d6a66d5be77dc3e97416`](../../../approvals/v1/sha256/60ca6209f959aefafcafbf8d899d0bb4f9a819b3c224d6a66d5be77dc3e97416.json) |
| Semantic fingerprint | `sha256:5ed8eafce404a630f525dcfe53eae67e3f86c0ef1fc4e243dcc5e170e53b38b7` |
| Problem manifest | `sha256:c6bd9fdff4c122cee414f02474dbd79c93ccb49fe46b822696ff9017a7c39b7c` |
| Acceptance policy | `sha256:9f8ed49c7c49d9fbcc26c14ed48f7de532b7a457f894b0df32934ecedea8d6b4` |
| Validator registry | `sha256:7f0a5015884af8311e383524014554099c1aeee6d7d6bf107931223c11bc976c` |
| Validator implementation lock | `sha256:fbbcd461b7616c69004b77b5090ddc001008f88cc97808e97651b746e3a28638` |
| Reproduction command lock | `sha256:19c8182c7fd81483a26df5899e1622b329578c532e35cdc22971548078255d57` |

Both generated lock documents use interface `proofgraph.package-lock/2`.
The v2 parser resolves paths inside the repository without following symlink
substitutions, recomputes implementation-closure file-set digests, and
rederives validator workflows, registry entries, reproducer entries, commands,
runner identities, and toolchain bindings. Editing an implementation and
rewriting only copied component metadata is therefore insufficient to preserve
the approved registry chain.

## Derived result

| Field | Exact value |
|---|---|
| Runtime status | `disproved` |
| Root claim | `sha256:ecb2ee0cd27bb22c6288d2c5f962c4a55618f68d97cf4401bf5f979b01beb089` |
| Eligible closure | `sha256:4695de9326b9eccbc4e13af9cfde20a1ae486800c026bd4a180d728298ee8e07` |
| Reproduction bundle bytes | `sha256:4eee1fa72174f09d49672c9ce6aadb88c40d44cd92ff4c09b8c87cfa7a85dd6f` |
| Reproduction bundle manifest | `sha256:731ea593dc7ecb11a78651b4d6613874c73cd6acd976c1661ec95c028f6c9db0` |
| Campaign dossier | `sha256:ad1cc03c8d8addaafcc1a012e6abdfefcbf11b871c6f9de312ff95f6c6b25f23` |
| Persisted dossier bytes | `sha256:394dd9e700ea35f45093685b79fe270e968af14da07130141b9aa87f58bab205` |
| Campaign trace index | `sha256:8e6fa5d2c51a3d0e453af3c503f2a300a6b5af62d9ccd6fb8629d10d12268e09` |

The bundle and dossier rows deliberately distinguish each model's internal
content identity from the digest of its serialized/container bytes. The
campaign command reports the bundle-byte digest and dossier model identity;
the trace binds both exact byte blobs.

The claim has the unbounded logical scope “all finite simple undirected graphs
of order at least zero” under `proofgraph.graphs@1`. The selected witness is
the canonical five-cycle payload
`sha256:ab76fc50a24105a3faf3e797dd291756eab1491077f206d302c0db8298b96f97`.
Its evidence includes triangle-freeness, non-bipartiteness, a checked odd
cycle, canonical labeling over every vertex permutation, and exhaustive
vertex-minimality over all 76 labeled graphs on fewer than five vertices.

## Validation and reproduction path

The run executed five validator workflows containing nine stages:

1. external semantic-triangle validation for the statement artifact;
2. the Lean-kernel workflow for the statement artifact;
3. a primary counterexample checker;
4. a separately implemented independent counterexample checker;
5. the Lean-kernel workflow for the counterexample artifact.

The Lean workflow is a fixed three-stage chain. It first compiles the exact
flattened [`Verification.lean`](../../../problems/graph_c5_calibration/reproduction/Verification.lean)
to `Verification.olean` with silent stdout/stderr. A fixed trusted
[`Audit.lean`](../../../problems/graph_c5_calibration/reproduction/Audit.lean)
then imports that compiled object and emits the exact theorem-type and
no-axiom report. The final Python binder consumes the audit stage's result and
ties it to the exact artifact envelope, payload, semantic fingerprint, and
scope. The source under test cannot certify itself by printing audit-like
text.

The verified bundle subsequently ran both locked offline commands without an
LLM or discovery process:

- `python3 verify_result.py` for complete result verification;
- `lean -j 1 Verification.lean` for clean pinned build reproduction.

Both fresh replays matched their persisted reproduction records and execution
receipts exactly.

## Durable workspace audit

The executed development workspace was
`runtime/phase2-c5-approved-v1`. A standalone CLI audit rebuilt projections
and reported valid integrity with:

- 117 canonical records;
- 11 attempts and 23 events;
- 96 blob references and 96 unique blobs;
- 86 ordinary and 10 quarantined blobs revalidated;
- 117 envelope mirrors revalidated;
- foreign keys enabled and WAL journaling active.

The `runtime/` tree is intentionally ignored local evidence. It is useful for
close/reopen and integrity testing, but it is not a tracked referee deposit.
The durable content identities above remain the handoff; fuller Section 10
Git/import/toolchain provenance and the release/export layer remain open.

From the repository root, the exact package gate and saved-workspace audit are:

```sh
PYTHONPATH=src python3 -m proofgraph.cli problem check \
  problems/graph_c5_calibration \
  --approval approvals/v1/sha256/60ca6209f959aefafcafbf8d899d0bb4f9a819b3c224d6a66d5be77dc3e97416.json
PYTHONPATH=src python3 -m proofgraph.cli workspace audit \
  runtime/phase2-c5-approved-v1/runtime
```

The first command reports `eligible_for_search: true`; the second requires the
ignored local workspace to be present. A fresh campaign uses
[`tools/run_graph_c5_campaign.py`](../../../tools/run_graph_c5_campaign.py) with an
explicit `--approval` and a new empty `--workspace`.
