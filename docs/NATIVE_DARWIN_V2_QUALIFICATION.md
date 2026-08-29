# Native Darwin V2 qualification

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
- real fresh capability probes for filesystem, external network, process,
  unapproved-exec, external-signal, descriptor, CPU, file-size, and resource
  behavior;
- `capture_native_darwin_verifier_candidate_v2` and exact executor
  reconstruction from the retained deployment configuration;
- `run_native_darwin_qualification_v2`, which runs the fixed semantic and
  operational corpus and returns a `NativeDarwinQualificationBundleV2`;
- shared `darwin-native-v2` qualification archive export/import and strict
  replay;
- an external, baseline-only
  `ReviewedNativeDarwinVerifierDeploymentV1`; and
- the same owner-approval, authenticated-state, production-runtime,
  execution-evidence, journal, and closure gates used by V2 verification.

Every candidate, capability report, qualification bundle, archive, and review
above is authority-inert. Low-level executor classes also remain
`authority_eligible == false`; the only authority path is resolution of an
exact separately reviewed, approved, and currently enabled deployment through
the coordinator-owned runtime.

## Qualification sequence

1. Provision a dedicated trusted Mac account and private mode-`0700` execution
   and qualification roots. Retain the exact OS build and toolchain provenance.
2. Build exact native executable bindings, including the complete declared
   runtime read/execute closure. Do not use `PATH` lookup or request-controlled
   startup imports.
3. Construct the exact architecture executor. Separately declare the current
   coordinator Python runtime files, including the exact
   `coordinator.runner-executable` path. The
   `observed_native_darwin_coordinator_runtime_files_v2` helper can produce a
   bounded starting inventory of the interpreter, framework binary, and loaded
   base-prefix modules, but it is observation rather than proof of closure
   completeness. Pass the reviewed declaration as `coordinator_runtime_files`
   when capturing the candidate with the intended `ValidatorRegistry`,
   `AcceptancePolicy`, and operational corpus.
4. Run `run_native_darwin_qualification_v2` against that exact candidate and a
   fresh empty qualification root. Export the result with
   `export_qualification_bundle_archive_v2`, then independently reopen it with
   `import_native_darwin_qualification_bundle_archive_v2`.
5. Retain the review record's distinct categorized external evidence for the
   environment, toolchain closure, containment/custody, runner signing,
   Seatbelt-policy review, and runtime closure. Archive replay checks internal
   consistency but cannot prove where the bytes ran.
6. Have an external reviewer bind the exact candidate, qualification report
   and archive, environment/toolchain/closure identities, and categorized
   evidence into a baseline review. The review does not issue approval.
7. If the owner accepts that exact deployment, issue a fresh
   `VerifierApprovalV3` for one exact run configuration and enable it through
   authenticated V3 authority state. Bootstrap and prepare the native Darwin
   runtime only from that selected chain.
8. Treat the resulting `darwin-native` execution origin as distinct from
   `linux-native` and `darwin-hosted-linux-vm`. Persist and journal issued
   execution evidence before allowing V2 closure.

There is intentionally no command that self-reviews, self-approves, or edits
authority state. The low-level qualification API is suitable for development,
CI, and an operator-controlled evidence producer; deployments must add durable
private custody and independent review around the resulting canonical bytes.

The package installs a narrow evidence command for that lower-level boundary:

```sh
proofgraph-native-darwin-qualification-v2 run \
  --candidate /secure/native-darwin/candidate.json \
  --corpus-input-archive /secure/native-darwin/corpus-input.json \
  --qualification-root /secure/native-darwin/qualification-root \
  --archive-output /secure/native-darwin/qualification.tar

proofgraph-native-darwin-qualification-v2 verify-output \
  /reviewer/native-darwin/qualification.tar
```

The candidate and corpus must already be immutable, exact inputs under private
custody; the qualification root must be a fresh empty execution root; and the
archive target must not exist. `run` reconstructs the exact executor, executes
the live suite, publishes the shared mode-`0400` archive without overwriting,
and reopens it before returning its digests. `verify-output` performs bounded
archive import and full semantic/structural replay. The result explicitly says
that no review, approval, activation, or production authority was created.

Unlike the native-Linux and VM manifest-last wrappers, this narrow CLI does not
claim to package every external custody artifact. The external reviewer must
retain and bind those artifacts separately in the native Darwin deployment
review. Do not treat the CLI's success record as a production-host manifest.

The package also installs the separate authority-inert review boundary. It
accepts the completed archive and the actual bytes of every categorized
external-evidence artifact; callers cannot substitute asserted evidence
digests:

```sh
proofgraph-native-darwin-deployment-review-v1 review-output \
  /reviewer/native-darwin/qualification.tar \
  --candidate /reviewer/native-darwin/candidate.json \
  --environment-evidence /reviewer/native-darwin/environment.evidence \
  --toolchain-closure-evidence /reviewer/native-darwin/toolchain.evidence \
  --containment-evidence /reviewer/native-darwin/containment.evidence \
  --runner-signing-evidence /reviewer/native-darwin/runner-signing.evidence \
  --seatbelt-policy-review-evidence /reviewer/native-darwin/seatbelt.evidence \
  --runtime-closure-evidence /reviewer/native-darwin/runtime-closure-01.evidence \
  --reviewer-conclusion complete-for-baseline \
  --reviewed-by independent-native-darwin-reviewer \
  --reviewed-at 2026-08-29T12:00:00Z \
  --reviewer-statement 'Reviewed the exact retained baseline evidence.' \
  --review-output /reviewer/native-darwin/reviewed-deployment.json
```

Every input file must be a current-user-owned, single-link, mode-`0400`
regular file under a current-user-owned mode-`0700` directory. All candidate,
archive, categorized-evidence, and output paths must be pairwise disjoint; the
output must not already exist. The CLI pins and revalidates all input and
parent descriptors, bounds each artifact and the aggregate evidence set,
derives evidence digests from the retained bytes inside the review factory,
and exclusively commits a mode-`0400` reviewed record. Repeat
`--runtime-closure-evidence` for each distinct runtime-closure artifact. The
command reopens the committed record before reporting its bounded summary and
still creates no approval, activation, allowlist entry, or authority-state
mutation.

## Baseline semantics and limitations

The native Darwin profile is baseline-only:

- `/usr/bin/sandbox-exec` and SBPL are deprecated/private Apple interfaces;
- ordinary unbound socket creation and local `socketpair` IPC remain possible,
  although external bind/connect is denied and probed; the connect probe uses
  a positively control-tested live loopback listener and accepts only a
  policy-denial errno;
- memory is enforced by parent monitoring plus mandatory final peak-RSS
  acceptance, not a kernel-atomic aggregate job quota;
- exact declared files are content-bound, but closure completeness and
  same-user mutable-path custody remain external review obligations; and
- immutable-host/measured-boot attestation and exhaustive lifecycle/recovery
  qualification are not supplied by the framework.

These limitations are explicit profile semantics. They prevent a
high-assurance claim, but they do not allow a run to bypass the baseline
qualification/review/approval/state gates. A deployment that requires a
supported Apple isolation API, kernel-atomic quotas, total socket denial, or
host attestation needs a separately versioned implementation and fresh review.

## CI meaning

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
Mac-hosted Linux VM runner checks. A green CI job shows that the observed
controls and record integrations passed on that ephemeral runner. It does not
create a deployment review, owner approval, authenticated activation, host
attestation, or production authorization.
