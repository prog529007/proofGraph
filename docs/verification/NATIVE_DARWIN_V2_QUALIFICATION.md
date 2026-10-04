# Native Darwin V2 qualification

Specialist verification reference. This workflow is separate from ordinary
research campaigns; see the [research runbook](../RUNNING_PROOFGRAPH.md) and
[documentation index](../README.md) before selecting a verification mode.

Status: experimental baseline-candidate workflow on
`dev/framework-performance`. This document describes framework capability, not
a live reviewed or approved Mac deployment. Nothing here modifies the existing
Mac-hosted Linux VM path.

## Scope

Native Darwin V2 is an additive verifier route with distinct ARM64 and x86-64
executor/profile identities. It is not the legacy research shadow executor,
and it cannot reuse a native-Linux or Mac-hosted-Linux-VM approval.

The implementation provides:

- exact `NativeDarwinExecutorV2Arm64` and `NativeDarwinExecutorV2X86_64`
  constructors with content-bound sandbox launcher, worker, executable,
  runtime, policy, and execution-root configuration;
- separate path-and-content identities for the sandbox child launcher and the
  Python interpreter running the authority coordinator, plus a declared
  coordinator-runtime file inventory;
- a current Darwin environment manifest binding the OS/kernel build,
  architecture, Python/toolchain, and declared critical files, with every
  runtime recheck requiring the retained coordinator executable to be the
  interpreter actually running the coordinator;
- real fresh capability probes for undeclared filesystem access, IPv4 and Unix
  external network access, process creation, unapproved exec, external signal,
  and inherited descriptors, plus terminal qualification controls for the
  fixed environment, declared-input write/chmod denial, stdout/stderr/file
  byte ceilings, descriptor exhaustion, CPU exhaustion, memory excess, and
  wall timeout; equal nonzero real/effective UID and GID plus an untainted
  `issetugid()` result remain part of the executor configuration and capability
  identity;
- `capture_native_darwin_verifier_candidate_v2` and exact executor
  reconstruction from the retained deployment configuration; candidate core
  components conditionally include the exact validation/audit and reproduction
  issuers selected by the registry, matching native Linux and the Linux VM;
- a typed `NativeDarwinRuntimeClosureReviewV2` that binds the exact candidate,
  environment and configured-runtime inventories, nonempty declarative closure
  bases, distinct corroborating evidence, and an external baseline-completeness
  conclusion without accepting trace-only evidence;
- `run_native_darwin_qualification_v2`, which runs the fixed semantic and
  operational corpus and returns a `NativeDarwinQualificationBundleV2`; its
  generation-3 retained-evidence format derives every baseline capability from
  an explicit direct/structural evidence index instead of asserting the
  baseline tuple unconditionally;
- shared `darwin-native-v2` qualification archive export/import and strict
  replay;
- an installed request/preflight/run/replay operator that retains an exact
  six-member private publication and commits its content-addressed completion
  manifest last, with its implementation identity closed over the fixed,
  scanner-validated qualification source set including the installed CLI
  entrypoint;
- an external, baseline-only `ReviewedNativeDarwinVerifierDeploymentV2` that
  embeds that exact completion manifest and the required categorized evidence;
  and
- the same owner-approval, authenticated-state, production-runtime,
  execution-evidence, journal, and closure gates used by V2 verification.

Every candidate, capability report, qualification bundle, archive, and review
above is authority-inert. Low-level executor classes also remain
`authority_eligible == false`; the only authority path is resolution of an
exact separately reviewed, approved, and currently enabled deployment through
the coordinator-owned runtime.

The evidence expansion intentionally rotates the native-Darwin qualification
probe, structural, report, suite, run, and identity formats to generation 3.
The candidate, typed runtime-closure review, and reviewed-deployment record
types also rotate to generation 3 because they embed or validate the changed
contract. Old generation-2 publications require their exact old source
checkout for historical replay; they cannot be reused for a fresh current-code
review or approval. The source-bound executor/configuration, capability,
network, qualification, runtime, and operator identities therefore rotate as
well.

## First concrete production-target profile

The first selected target is
`proofgraph.native-darwin-arm64.gf2-positive-canary`, profile version 1, at the
baseline assurance tier. The generated-GF(2) positive instance gives two small
independent checkers and deterministic statement, solution, and dependency-
audit coverage without introducing a solver or Lean boundary. Its exact
operational corpus now contains five workflows, five command specifications,
and 15 accepted, ordinary-rejected, and malformed/fail-closed cases. Baseline
is intentional: high assurance remains an optional stricter tier, not a
prerequisite for mathematical authority.

The authority-inert composer, validation and audit adapters, reproduction V3
runner, successor-review-input publisher, and candidate bridge are described in
[`NATIVE_DARWIN_GF2_POSITIVE_CANARY.md`](NATIVE_DARWIN_GF2_POSITIVE_CANARY.md).
The composer binds current closure V2, a three-record independently recomputed
dependency audit, reproduction V3, the exact materialized launcher, and an
explicit runtime-toolchain manifest digest. The review publisher cross-binds
those bytes to the separately committed corpus. The bridge can capture an
exact `NativeDarwinVerifierCandidateV2` only from that pair and an exact ARM64
deployment configuration, but it remains authority-inert. None of these tools
makes a user-writable developer Python a production runtime or represents a
portable fixture as live candidate capture.

## Qualification sequence

1. Provision a dedicated trusted non-root Mac account whose real/effective UID
   and GID match and are nonzero and whose process has an untainted
   `issetugid()` history, plus private mode-`0700` execution and qualification
   roots. Retain the exact OS build and toolchain provenance.
2. Build exact executable bindings, including the complete declared runtime
   read/execute closure. A binding must be native Mach-O except for the narrow
   launcher form `#!ABSOLUTE_INTERPRETER -I`; that form is content-bound,
   non-writable, and must name its exact native interpreter as its sole runtime
   execute path. Do not use `env`, `PATH` lookup, extra shebang arguments, or
   request-controlled startup imports. In a separate reviewed provisioning
   step, materialize
   `generated_gf2_reproduction_v3_launcher_bytes(exact_python)` and install
   those exact, toolchain-digest-independent bytes under non-writable custody.
3. Run `tools/build_generated_gf2_native_darwin_configuration_v2.py` under the
   exact selected Python. Pass the installed launcher, launcher Python,
   execution roots, complete Python/launcher runtime paths, and the explicit
   regular-file coordinator runtime declaration. The tool constructs and
   reconstructs the executor, publishes its mode-`0400` configuration, and
   reports a prospective `runtime_toolchain_manifest_digest`. It does not
   install bytes, assert closure completeness, or create authority. Retain the
   same coordinator declaration for candidate capture.
4. For the first ARM64 canary, use that exact runtime-toolchain manifest digest
   and the selected exact Python to publish the authority-inert generated-GF(2)
   corpus input:

   ```sh
   /secure/proofgraph-runtime/bin/python3.14 -I \
     tools/build_generated_gf2_operational_corpus_v2.py \
     --runtime-toolchain-manifest-digest sha256:REPLACE_WITH_EXACT_DIGEST \
     --output /secure/native-darwin/operational-corpus-input-v2.json
   ```

   The result binds all five workflows and 15 cases, closure V2, the exact
   three-record dependency-audit route, and reproduction V3. Another workload
   must supply an equivalently exact corpus.
5. Publish the successor review input from that committed corpus with
   `tools/publish_generated_gf2_successor_review_input_v2.py`, passing the same
   runtime-toolchain digest. Transfer the manifest and its digest-bound corpus
   companion to independent custody and complete semantic review of the exact
   problem, registry, policy, statement, case matrix, audit, closure, runner,
   launcher, commands, and toolchain identities. The publisher supplies a
   reviewable record; it does not authenticate a reviewer or approve it.
6. Reopen and reconstruct the exact authored
   `NativeDarwinExecutorDeploymentConfigurationV2`. It binds the immutable
   interpreter, materialized reproduction launcher, executor policy, roots,
   and runtime inventories; the companion corpus separately binds the exact
   checker and audit-adapter inputs. The executor rejects the launcher if the
   shebang, interpreter path, architecture, digest, mode, or execute binding
   differs. Run
   `tools/capture_generated_gf2_native_darwin_candidate_v2.py` with that
   configuration, the successor review input, the corpus archive, and the same
   complete repeated `--coordinator-runtime-file` declaration used to derive
   the toolchain identity. The CLI adds the current exact Python as the
   coordinator executable and rejects listing it again; it does not infer a
   production closure from currently imported modules. The
   bridge reauthors the current inputs, reconstructs the executor, publishes
   and reopens the candidate, and recaptures the live environment after
   publication. The resulting candidate remains authority-inert. Another
   workload must use the generic capture API with equivalent exact bindings.
7. Before requesting a live run, have a reviewer create and separately persist
   one exact `NativeDarwinRuntimeClosureReviewV2`. It must bind a nonempty
   declarative exact-file, package-dependency, or reviewed-Apple-build closure
   basis plus distinct corroborating evidence to this candidate. The operator
   validates and copies the typed record; it does not make the reviewer's
   completeness judgment.
8. Use the installed
   operator to create a canonical request, preflight its live candidate and
   inputs, run qualification into a previously absent publication directory,
   and independently replay a reviewer-controlled copy of the completed
   six-member publication. The manifest is the sole completion record and is
   committed last.
9. Retain distinct external evidence for the exact environment, toolchain
   closure, containment/custody, runner signing, Seatbelt-policy review,
   operator installation/execution, evidence-store durability/custody,
   lifecycle cleanup/recovery, and operational monitoring plan. Publication
   replay checks internal consistency but cannot prove where the bytes ran or
   authenticate those external facts.
10. Have an external reviewer consume the complete reviewer-controlled
   publication and the categorized evidence. The resulting baseline review
   embeds the exact completion manifest; it does not issue approval.
11. If the owner accepts that exact deployment, issue a fresh
   `VerifierApprovalV3` for one exact run configuration and enable it through
   authenticated V3 authority state. Bootstrap and prepare the native Darwin
   runtime only from that selected chain.
12. Treat the resulting `darwin-native` execution origin as distinct from
   `linux-native` and `darwin-hosted-linux-vm`. Persist and journal issued
   execution evidence before allowing V2 closure.

There is intentionally no command that self-approves, edits authority state,
or upgrades a claim. The low-level qualification API remains useful for unit
integration. The installed command is the authority-inert producer boundary:
use the exact reviewed package interpreter with isolated startup for production
operation. The generated console aliases shown by package checks are convenient
for development, but do not themselves add Python `-I`.

```sh
/secure/proofgraph-runtime/bin/python3.14 -I \
  -m proofgraph.verification_native_darwin_operator_cli_v2 create-request \
  --candidate /secure/native-darwin/candidate.json \
  --runtime-closure-review /secure/native-darwin/runtime-closure-review.json \
  --corpus-input-archive /secure/native-darwin/corpus-input.json \
  --qualification-root /secure/native-darwin/qualification-root \
  --publication-directory /secure/native-darwin/run-0001 \
  --request-output /secure/native-darwin/request-0001.json

/secure/proofgraph-runtime/bin/python3.14 -I \
  -m proofgraph.verification_native_darwin_operator_cli_v2 preflight \
  /secure/native-darwin/request-0001.json

/secure/proofgraph-runtime/bin/python3.14 -I \
  -m proofgraph.verification_native_darwin_operator_cli_v2 run \
  /secure/native-darwin/request-0001.json

/secure/proofgraph-runtime/bin/python3.14 -I \
  -m proofgraph.verification_native_darwin_operator_cli_v2 verify-output \
  /reviewer/native-darwin/run-0001
```

The three source records must already be trusted-owner, single-link,
mode-`0400` regular files under pinned, ACL-free custody. The qualification
root must be an existing empty private directory beneath an exact executor
root; the publication path must be absent and outside every executor root and
source path. `create-request` cross-pairs the candidate, typed closure review,
and corpus and exclusively publishes a mode-`0400` request. `preflight`
reconstructs the executor, recaptures the live candidate, rereads every input,
and executes no qualification.

`run` repeats preflight, creates a private mode-`0700` publication directory,
retains mode-`0400` copies of the request, candidate, typed closure review, and
corpus, executes the live suite, exports and fully replays the qualification
archive, including a mandatory control that touches 128 MiB under a 64 MiB
request and must terminate as `resource_limit`, and recaptures/rereads the live
boundary after execution. The CPU stress control gives the target the ordinary
production formula (`ceil(wall timeout) + 2` seconds) and extends only the
authority-inert observer deadline, so the kernel CPU signal can be distinguished
from the independent wall kill without changing normal execution behavior. It
then commits `manifest.json` last and durably rechecks the completed snapshot. A
completed directory contains exactly:

```text
candidate.json
manifest.json
operational-corpus-input-v2.json
qualification.tar
request.json
runtime-closure-review.json
```

A failure can leave private diagnostic residue, but without a committed
manifest it is not a completed publication. Never resume or overwrite that
path. Transfer the exact six-member directory through the reviewed evidence
store into independent custody; `verify-output` then pins that copy, requires
the exact inventory, rehashes and reparses every member, imports the corpus,
replays the qualification archive, and checks every manifest binding. This
still creates no review, approval, activation, or production authority.
Replay also recomputes the operator identity from the exact fixed producer
source closure, including the installed CLI, and requires the retained request
to name that identity. Replaying an older publication therefore requires its
exact retained source checkout; a caller cannot substitute an arbitrary or
merely self-consistent operator digest.

The package also installs the separate authority-inert review boundary. It
reacquires and replays the complete publication and accepts the actual bytes of
every categorized external-evidence artifact; callers cannot substitute
detached candidate/archive identities or asserted evidence digests:

```sh
/secure/proofgraph-runtime/bin/python3.14 -I \
  -m proofgraph.verification_native_darwin_deployment_review_cli_v2 \
  review-output \
  /reviewer/native-darwin/run-0001 \
  --environment-evidence /reviewer/native-darwin/environment.evidence \
  --toolchain-closure-evidence /reviewer/native-darwin/toolchain.evidence \
  --containment-evidence /reviewer/native-darwin/containment.evidence \
  --runner-signing-evidence /reviewer/native-darwin/runner-signing.evidence \
  --seatbelt-policy-review-evidence /reviewer/native-darwin/seatbelt.evidence \
  --operator-installation-execution-evidence /reviewer/native-darwin/operator.evidence \
  --evidence-storage-durability-custody /reviewer/native-darwin/storage.evidence \
  --lifecycle-cleanup-recovery-evidence /reviewer/native-darwin/lifecycle.evidence \
  --operational-monitoring-plan /reviewer/native-darwin/monitoring.evidence \
  --reviewer-conclusion complete-for-baseline \
  --reviewed-by independent-native-darwin-reviewer \
  --reviewed-at 2026-08-29T12:00:00Z \
  --reviewer-statement 'Reviewed the exact retained baseline evidence.' \
  --review-output /reviewer/native-darwin/reviewed-deployment.json
```

Every evidence input must be a current-user-owned, single-link, mode-`0400`
regular file under a current-user-owned mode-`0700` directory. The publication,
categorized-evidence, and output paths must be pairwise disjoint; the output
must not already exist. The CLI pins and revalidates the external-evidence and
output-parent descriptors, strictly acquires and replays the publication, and
reacquires and replays it again immediately before commit. It bounds each
artifact and aggregate evidence set, derives evidence digests from the retained
bytes, independently rechecks the manifest's current operator identity, embeds
the exact completion manifest, and exclusively commits a
mode-`0400` reviewed record. The typed runtime-closure review is obtained only
from the replayed publication. The command reopens the committed record before
reporting its bounded summary and still creates no approval, activation,
allowlist entry, or authority-state mutation.

## Baseline semantics and limitations

The native Darwin profile is baseline-only:

- `/usr/bin/sandbox-exec` and SBPL are deprecated/private Apple interfaces;
- ordinary unbound socket creation and local `socketpair` IPC remain possible,
  although external bind/connect is denied and probed for IPv4 and Unix
  sockets; each connect probe uses a positively control-tested live listener
  and accepts only a policy-denial errno;
- memory is enforced by parent monitoring plus mandatory final peak-RSS
  acceptance, not a kernel-atomic aggregate job quota; qualification retains
  and replays the over-memory control, but does not change those runtime
  semantics;
- exact declared files are content-bound, but closure completeness and
  same-user mutable-path custody remain external review obligations;
- the baseline review requires categorized lifecycle cleanup/recovery evidence
  and an operational monitoring plan, but the framework cannot manufacture
  those deployment-specific facts; Darwin has no Linux-style parent-death
  signal, so host supervision and orphan cleanup remain part of that reviewed
  lifecycle contract; and
- immutable-host/measured-boot attestation is not supplied by the framework.

These limitations are explicit profile semantics. They prevent a
high-assurance claim, but they do not allow a run to bypass the baseline
qualification/review/approval/state gates. A deployment that requires a
supported Apple isolation API, kernel-atomic quotas, total socket denial, or
host attestation needs a separately versioned implementation and fresh review.

## CI meaning

`make check-portable` exercises the generated-GF(2) five-workflow/15-case
corpus, independent three-record audit, materialized reproduction V3 runner,
successor-manifest cross-pairing, and candidate-bridge failure boundaries. It
does not perform live ARM64 candidate capture. The native lane below exercises
the generic native-Darwin V2 qualification framework with its selected CI
fixture; it does not provision or approve the canary's immutable production
runner/toolchain configuration.

Run the architecture-native regression lane with:

```sh
make check-darwin-v2-experimental
```

The target deliberately requires the selected Xcode Python 3.9 fixture used by
the live adversarial suite instead of silently converting missing runtime bytes
into a green skip. CI resolves the selected Xcode symlink to a canonical path;
the candidate then captures the exact bytes and identities observed in that
run. The hosted image and Xcode installation can change between jobs, so this
is regression/qualification input, not a pinned or universally approved native
Darwin toolchain.

The Darwin GitHub Actions matrix runs this lane on native Apple Silicon and
Intel hosts in addition to the legacy shadow probe and the unchanged
Mac-hosted Linux VM runner checks. The suite exercises request creation,
preflight, manifest-last publication, strict independent replay, and the
manifest-bound review handoff. Each architecture job packages the exact
six-member completed live publication in a mode-preserving tar transport,
extracts and replay-verifies that transport, and retains it for 14 days. The
artifact service may normalize the outer tar file's mode; the publication's
required directory and member modes are retained inside it. A green job shows
that the observed controls and record integrations passed on that ephemeral
runner; the transport remains authority-inert evidence, not an external
deployment review, owner approval, authenticated activation, host attestation,
or production authorization.
