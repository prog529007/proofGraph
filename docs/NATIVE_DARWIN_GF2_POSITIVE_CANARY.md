# Native Darwin generated-GF(2) positive canary

Status: experimental qualification-input authoring on
`dev/framework-performance`. Nothing in this document or the associated tool
creates a `VerifierProfileV2`, deployment candidate, review, approval,
authority-state entry, execution evidence, or claim authority.

## Decision

The first production-target native Darwin profile is:

- target profile ID: `proofgraph.native-darwin-arm64.gf2-positive-canary`;
- target profile version: `1`;
- assurance tier: baseline; and
- semantic workload: the known-true generated GF(2) calibration instance.

Baseline is the correct first production tier. It freezes the exact bytes and
controls that affect mathematical decisions and containment, while leaving
measured boot, immutable-host attestation, and kernel-atomic aggregate quotas
to the optional high-assurance tier. Native Darwin's monitored final peak-RSS
ceiling, residual local socket capability, and private/deprecated Seatbelt
interface must remain declared baseline semantics; they are not silently
represented as Linux controls.

The positive GF(2) instance is the smallest useful first canary. Two
independent, dependency-free checkers give deterministic accepted and ordinary
rejected decisions plus malformed-input fail-closed behavior without adding a
solver, Lean kernel, or package-manager boundary. The negative GF(2) package
should be the next profile. C5/Lean should follow only after its larger kernel
and toolchain closure has an equally exact operational corpus.

ARM64, x86-64, native Linux, and Mac-hosted Linux-VM deployments remain
separate profile/review/approval chains. Matching mathematical decisions do not
make their platform or containment identities interchangeable.

## Implemented qualification inputs

`tools/build_generated_gf2_operational_corpus_v2.py` composes an authority-inert
draft successor manifest, registry, policy, statement Artifact, and exact
operational-corpus archive input. The historical PREAPPROVAL generated-GF(2)
package is only read and remains byte-for-byte unchanged.

The corpus contains two independent one-stage solution-validator workflows.
Each runs:

1. a known accepted certificate;
2. a well-formed but mathematically rejected certificate; and
3. a malformed payload that must fail at the process boundary.

`tools/validate_generated_gf2_artifact_v2.py` is a standalone successor adapter.
It emits the nonce-, subject-, and stage-bound canonical V2 result envelope.
Mathematical rejection returns `accepted=false` with the expected process exit;
structural failure emits no stdout and exits nonzero. It does not modify the
historical calibration validator.

The corpus also retains an explicit mapping from each logical
`ReproducerEntry.runner_digest` to the exact physical Python alias and binary
digest. Multiple logical contracts may intentionally share that interpreter.
Candidate/corpus pairing now requires the complete mapping to match, including
the alias; equal binary bytes under another path or alias are not accepted as
qualified.

Portable tests may compose the corpus with any Python satisfying the project
3.14 floor. The target-binding function and command-line tool attach the Darwin
ARM64 profile name only when the selected interpreter itself reports Darwin
and `arm64`. This is still input authoring: platform eligibility for a real
candidate is established only by live candidate capture.

```sh
PYTHONPATH=src python3.14 \
  tools/build_generated_gf2_operational_corpus_v2.py \
  --output /secure/native-darwin/gf2-positive-corpus-input-v2.json
```

The canonical summary always reports `authority_effect: none`, status
`qualification-input-only`, and the outstanding blockers. It writes no package
or authority state.

## Authorization blockers

The draft is deliberately not approval-ready. Before this target can authorize
a run, ProofGraph still needs:

- publication and independent semantic review of the fresh successor package;
- fresh V3-compatible closure, dependency-audit, and reproduction contracts
  and commands—the draft registry temporarily retains the historical entries;
- an operationally qualified statement-Artifact route in addition to the
  implemented six-case solution route;
- an exact admin/root-owned, non-writable Darwin Python and runtime closure;
- live ARM64 candidate capture from those exact inputs;
- an external runtime-closure review and retained live qualification
  publication;
- an exact deployment review;
- a separately issued owner approval; and
- authenticated authority-state enablement.

The current developer host's user-writable Homebrew Python can exercise the
framework and author inputs, but it is not the immutable production runtime
required by that list. No historical package is relocked, and no blocker may
be discharged by editing the composer's status summary.
