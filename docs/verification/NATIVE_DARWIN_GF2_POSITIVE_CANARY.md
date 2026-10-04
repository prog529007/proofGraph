# Native Darwin generated-GF(2) positive canary

Specialist verification reference. This workflow is separate from ordinary
research campaigns; see the [research runbook](../RUNNING_PROOFGRAPH.md) and
[documentation index](../README.md) before selecting a verification mode.

Status: experimental qualification and review-input workflow on
`dev/framework-performance`. The implementation is authority-capable only
after the normal external review, approval, and authenticated-state chain. No
live native-Mac candidate, qualification publication, reviewed deployment,
approval, authority-state entry, execution evidence, or claim authority is
asserted here.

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
interface remain declared baseline semantics; they are not represented as
Linux controls.

The positive GF(2) instance is the smallest useful first canary. Independent
primary and secondary checkers give deterministic statement and solution
decisions without adding a solver, Lean kernel, or package-manager boundary.
The negative GF(2) package should be the next profile. C5/Lean should follow
only after its larger kernel and toolchain closure has an equally exact
operational corpus.

ARM64, x86-64, native Linux, and Mac-hosted Linux-VM deployments remain
separate profile/review/approval chains. Matching mathematical decisions do not
make their platform or containment identities interchangeable. This document
does not claim a live approved Linux or Linux-VM deployment either.

## Implemented successor inputs

`tools/build_generated_gf2_operational_corpus_v2.py` composes a fresh,
authority-inert successor problem manifest, registry, policy, statement
Artifact, current closure/reproduction bindings, and operational-corpus input.
It reads the historical PREAPPROVAL generated-GF(2) package as source material
but does not modify or relock it.

The composed networked-collaboration branch updates current core model and
storage sources. Historical package bytes remain retained evidence, but they
do not identify this runtime. Rebuild the successor inputs against the
composed source closure and reauthor, recapture, and qualify its exact
deployment; earlier candidate or qualification records cannot authorize the
changed runtime.

The corpus has five one-stage workflows, five command specifications, and 15
cases:

| Route | Implementations | Cases per workflow |
| --- | --- | --- |
| statement Artifact | primary and independent | accepted, ordinary rejected, malformed/fail closed |
| solution Artifact | primary and independent | accepted, ordinary rejected, malformed/fail closed |
| dependency audit | one independently bound adapter | audited, audit failed, malformed/fail closed |

`tools/validate_generated_gf2_artifact_v2.py` handles both Artifact routes. It
checks the exact statement/payload/instance relationship before dispatching to
the selected independent GF(2) checker. It emits a nonce-, subject-, and
stage-bound canonical V2 result envelope. Mathematical rejection is
`accepted=false` with the expected process exit; malformed input emits no
stdout and exits nonzero.

`tools/audit_generated_gf2_dependency_v2.py` does not accept a closure merely
because that closure is internally well formed. It independently parses and
digest-checks the exact `DependencyClosure`, root `Claim`, and supporting
`EvidenceEdge`, then recomputes the expected positive leaf closure from the
claim's statement-Artifact digest, the edge's evidence-Artifact digests, and
their exact relationship. Mathematical Artifact validation remains a separate
route. A well-formed mismatch is `audit_failed`; malformed input fails at the
process boundary.

The registry binds the current closure V2 implementation and reproduction V3
issuer. `tools/run_generated_gf2_reproduction_v3.py` supplies the exact V3
runner and paired carrier/V2 commands. Its materialized launcher binds the
selected Python path and bytes, and its commands bind the caller-supplied exact
runtime-toolchain manifest digest. The corpus maps the logical reproducer
identity to the launcher's exact executable alias and digest; candidate pairing
rejects alias, launcher, interpreter, or toolchain substitution.

The launcher bytes do not depend on the later toolchain digest. First have the
provisioning boundary materialize
`generated_gf2_reproduction_v3_launcher_bytes(exact_python)`, install those
exact bytes under non-writable custody, and review the declared Python,
launcher, coordinator, and runtime closures. There is deliberately no generic
executable-install command in this repository.

Then author the authority-inert deployment configuration and prospective
runtime-toolchain identity before composing the corpus:

```sh
/secure/proofgraph-runtime/bin/python3.14 -I \
  tools/build_generated_gf2_native_darwin_configuration_v2.py \
  --output /secure/native-darwin/deployment-configuration.json \
  --python-executable /secure/proofgraph-runtime/bin/python3.14 \
  --reproduction-launcher /secure/proofgraph-runtime/bin/generated-gf2-reproduction-v3 \
  --launcher-python /secure/proofgraph-runtime/bin/python3.14 \
  --execution-root /secure/native-darwin/jobs \
  --python-runtime-read-path /secure/proofgraph-runtime/lib/python3.14 \
  --launcher-runtime-read-path /secure/proofgraph-runtime/lib/python3.14 \
  --coordinator-runtime-file /secure/proofgraph-runtime/lib/python3.14/os.py \
  --coordinator-runtime-file /secure/proofgraph-runtime/lib/python3.14/pathlib.py
```

The two runtime-file flags above are illustrative, not a completeness claim;
repeat them for every regular file in the reviewed coordinator declaration.
Supply `--launcher-runtime-execute-path` when the launcher Python requires an
additional exact executable. The command publishes only a mode-`0400`
configuration and reports `runtime_toolchain_manifest_digest`; it neither
installs files nor creates authority.

Use that reported digest to author the target corpus:

```sh
/secure/proofgraph-runtime/bin/python3.14 -I \
  tools/build_generated_gf2_operational_corpus_v2.py \
  --runtime-toolchain-manifest-digest sha256:REPLACE_WITH_EXACT_DIGEST \
  --output /secure/native-darwin/operational-corpus-input-v2.json
```

The selected interpreter itself must report Darwin `arm64`; a portable caller
may compose unlabelled development inputs through the Python API, but the
target-building command fails rather than attaching the native-Darwin profile
to another platform.

## Review and candidate bridge

`tools/publish_generated_gf2_successor_review_input_v2.py` recomposes the
current inputs, requires byte-for-byte equality with the separately committed
mode-`0400` corpus archive, and exclusively publishes a mode-`0400` successor
review manifest. That manifest binds the exact semantic records and statement,
the five-workflow corpus, audit adapter, closure V2 identity, reproduction V3
issuer/runner source, materialized launcher bytes, paired reproduction
commands, and runtime-toolchain digest.

```sh
/secure/proofgraph-runtime/bin/python3.14 -I \
  tools/publish_generated_gf2_successor_review_input_v2.py \
  --corpus-input /secure/native-darwin/operational-corpus-input-v2.json \
  --runtime-toolchain-manifest-digest sha256:REPLACE_WITH_EXACT_DIGEST \
  --output /secure/native-darwin/gf2-successor-review-input-v2.json
```

Publication makes the inputs reviewable; it is not the independent semantic
review itself. A reviewer must inspect the exact committed manifest and its
digest-bound corpus companion in separate custody.

After the reviewed launcher and runtime closure have been installed
non-writable and an exact ARM64
`NativeDarwinExecutorDeploymentConfigurationV2` binds them,
`tools/capture_generated_gf2_native_darwin_candidate_v2.py` provides the exact
workload-to-platform bridge. It requires the committed review input, companion
corpus, and deployment configuration; reauthors and cross-pairs the current
GF(2) inputs; reconstructs the executor; captures and exclusively publishes the
candidate; reopens it; and recaptures the live boundary to detect drift.

```sh
/secure/proofgraph-runtime/bin/python3.14 -I \
  tools/capture_generated_gf2_native_darwin_candidate_v2.py \
  --deployment-configuration /secure/native-darwin/deployment-configuration.json \
  --corpus-input-archive /secure/native-darwin/operational-corpus-input-v2.json \
  --successor-review-input /secure/native-darwin/gf2-successor-review-input-v2.json \
  --coordinator-runtime-file /secure/proofgraph-runtime/lib/python3.14/os.py \
  --coordinator-runtime-file /secure/proofgraph-runtime/lib/python3.14/pathlib.py \
  --candidate-output /secure/native-darwin/candidate.json
```

Repeat `--coordinator-runtime-file` for the complete reviewed declaration used
when the configuration/toolchain identity was authored. The exact current
Python is added under `coordinator.runner-executable`; do not list it twice.
The CLI deliberately does not infer a production closure from whichever
modules happen to be loaded in that process.

The bridge creates no qualification, closure review, deployment review,
approval, activation, allowlist change, claim transition, or research-journal
write. Its candidate binds the successor-review manifest digest as an
additional domain component.

## Remaining live and external gates

The earlier statement-route and closure/audit/reproduction code gaps are now
implemented. Production authority is still absent until an operator and owner
complete these deployment-specific steps:

- publish the exact corpus/review inputs and complete an independent semantic
  review of them;
- provision an exact non-writable Python, materialized reproduction launcher
  whose exact shebang Python is its sole runtime execute path, checker/runtime
  closure, and deployment configuration;
- perform live ARM64 candidate capture on that unchanged boundary;
- complete and retain the external runtime-closure review;
- run and independently replay the live manifest-last qualification
  publication;
- complete the exact deployment review;
- issue a separate owner approval; and
- enable that approval through authenticated authority state.

A user-writable Homebrew or development Python may exercise portable tests and
author draft inputs, but it is not the immutable production runtime required
by this sequence. Neither a green CI run nor editing a status/blocker list can
discharge any of these live or external gates.
