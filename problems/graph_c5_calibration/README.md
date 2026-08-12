# C5 graph calibration package

This package is the first approved end-to-end calibration of the
`proofgraph.graphs@1` domain pack. It targets the elementary, known-false
statement that every finite simple triangle-free graph is bipartite. The
canonical counterexample is a five-cycle with an odd-cycle witness, an
independently checked global canonicalization certificate, and a
vertex-minimality certificate covering all 76 labeled graphs on fewer than
five vertices.

This is a framework calibration, not a new mathematical result. It recovers
the standard fact that `C5` is triangle-free and non-bipartite; it makes no
novelty or open-problem claim.

## Approved semantic lock

Reviewer `abhi` approved this exact version for search at
`2026-08-12T04:29:11Z`. The unsigned bootstrap approval is
[`sha256:60ca6209…e97416`](../../approvals/v1/sha256/60ca6209f959aefafcafbf8d899d0bb4f9a819b3c224d6a66d5be77dc3e97416.json).
It binds:

- semantic fingerprint
  `sha256:5ed8eafce404a630f525dcfe53eae67e3f86c0ef1fc4e243dcc5e170e53b38b7`;
- acceptance policy
  `sha256:9f8ed49c7c49d9fbcc26c14ed48f7de532b7a457f894b0df32934ecedea8d6b4`;
- validator registry
  `sha256:7f0a5015884af8311e383524014554099c1aeee6d7d6bf107931223c11bc976c`.

Approval makes only those exact bytes eligible for search under that exact
policy and registry. It does not authenticate the reviewer cryptographically
or confer publication acceptance. Any semantic or lock-bound implementation
drift fails the package preflight.

The generated implementation and reproduction locks use interface
`proofgraph.package-lock/2`. Their v2 closure derivation recomputes declared
file sets, command/workflow descriptors, toolchain bindings, and registry
identities rather than trusting copied lock metadata. See
[`validator_implementations.lock.json`](validator_implementations.lock.json)
and [`reproduction_commands.lock.json`](reproduction_commands.lock.json).

## Approved campaign result

The approved campaign derived policy-relative status `disproved`:

- claim:
  `sha256:ecb2ee0cd27bb22c6288d2c5f962c4a55618f68d97cf4401bf5f979b01beb089`;
- eligible closure:
  `sha256:4695de9326b9eccbc4e13af9cfde20a1ae486800c026bd4a180d728298ee8e07`;
- reproduction bundle:
  `sha256:4eee1fa72174f09d49672c9ce6aadb88c40d44cd92ff4c09b8c87cfa7a85dd6f`;
- campaign dossier:
  `sha256:ad1cc03c8d8addaafcc1a012e6abdfefcbf11b871c6f9de312ff95f6c6b25f23`;
- durable campaign trace:
  `sha256:8e6fa5d2c51a3d0e453af3c503f2a300a6b5af62d9ccd6fb8629d10d12268e09`.

Five validator workflows ran nine stages: semantic-triangle checking, primary
and independent counterexample checking, and two uses of the Lean workflow.
Each Lean use built the exact standalone
[`Verification.lean`](reproduction/Verification.lean) to
`Verification.olean`, ran the fixed trusted
[`Audit.lean`](reproduction/Audit.lean) against that compiled object, and
bound the resulting theorem-type/axiom report to the exact artifact envelope
and payload.

The campaign then passed close/reopen, fresh offline result verification and
build reproduction, and a standalone workspace integrity audit. Full IDs,
audit counts, trust boundaries, and replay commands are recorded in
[`docs/C5_APPROVED_REPLAY.md`](../../docs/C5_APPROVED_REPLAY.md).

The executed workspace was
`runtime/phase2-c5-approved-v1`. That path is intentionally ignored local
evidence, not a tracked release deposit or a replacement for the
content-addressed identities above.
