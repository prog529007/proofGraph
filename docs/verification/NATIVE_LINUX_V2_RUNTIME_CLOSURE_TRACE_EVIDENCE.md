# Experimental native Linux V2 runtime-closure trace evidence

Specialist verification reference. This workflow is separate from ordinary
research campaigns; see the [research runbook](../RUNNING_PROOFGRAPH.md) and
[documentation index](../README.md) before selecting a verification mode.

## Status and boundary

Status: authority-inert discovery tooling on `dev/framework-performance`.
This is not a mainline-approved package or production qualification workflow.

`proofgraph.native-linux-runtime-closure-trace-evidence/2` is a bounded
discovery record. It is not a runtime-closure basis, closure review,
operational qualification result, deployment review, verifier approval,
authority-state decision, claim transition, or research-journal entry.

Every accepted record fixes these conclusions in its schema:

- `inventory_source` is `runtime-trace-discovery-only`;
- `closure_completeness` is `not-established`;
- `trace_only_evidence` is `true`;
- `accepted_as_native_runtime_closure_basis` is `false`;
- `authority_effect` is `none`; and
- every legacy `*_created` and `*_modified` no-effect flag is `false`.

The parser rejects a record that changes any of those fields. In particular,
this record cannot be supplied where `NativeRuntimeClosureBasisEvidenceV2` or
`NativePreControlRuntimeClosureReviewV2` is required.

## What capture records

The operator runs an exact absolute candidate executable under a
caller-selected, evidence-bound `strace` executable (version 6.6 or newer,
which supplies the required `--kill-on-exit` behavior) with:

```text
-ff -qq -yy --kill-on-exit -s 65535 -e trace=open,openat,openat2,chdir,fchdir,execve,execveat
```

The evidence embeds and binds the exact native Linux candidate and retains:

- the exact tracer and candidate-launcher file identities plus the launcher
  descriptor named by the initial traced bootstrap exec;
- the defined trace-operator source-set digest;
- command, resolved starting directory, fixed environment, timeout, timestamp,
  return code, and timeout result;
- every complete per-process trace stream as canonical base64, with size and
  digest, including the descriptor-handoff bootstrap prefix;
- every target-side successful and failed `open`, `openat`, and `openat2`
  observation at or after the validated handoff boundary;
- unresolved successful observations rather than guessed paths;
- post-trace identities and content digests for safely captured regular files;
  and
- derived configured-observed, configured-unobserved, undeclared-regular, and
  unresolved counts.

The command executable must be one exact configured candidate ELF path. The
operator opens and retains the command, tracer, candidate launcher Python, and
handoff source as exact read-only capabilities, launches the tracer through
`/proc/self/fd`, and directs it to a pinned private output-directory
descriptor. The tracer first executes the pinned launcher with isolated
startup and the already-read, bounded ASCII handoff source. That handoff
changes to the pinned cwd, moves the target capability to descriptor 3, closes
every descriptor above 3, proves that only descriptors 0 through 3 remain,
marks descriptor 3 close-on-exec, and descriptor-executes the target with the
configured command path as `argv[0]`. The successful
`execveat(3<configured-path>, "", ..., AT_EMPTY_PATH)` line is the target
boundary retained in the record.

Before launching the target, the operator requires the pinned tracer to be an
ELF executable and invokes `--version` through that exact descriptor with
bounded output, time, and process-group cleanup. Versions older than 6.6 fail
capture even when another `strace` on `PATH` would satisfy the Make check.

Before the trace starts, the target's live content and deployment metadata
must equal the embedded candidate critical-file identity. The operator also
recaptures the candidate's native OS, architecture, kernel release, and
complete declared critical-file manifest before and after the trace. This
detects drift in the declared candidate; it does not prove that the
declaration was a complete runtime closure. The tracer, launcher, and handoff
source are captured independently before and after execution and must retain
their pinned identities. Executable capabilities must be executable,
single-link, and not group/world writable; the handoff source must be a safe
single-link regular file.

The CLI must itself run under the candidate's exact pinned launcher Python.
The source-set digest identifies the implementation bytes that produced the
record; like every other field in this trace-only artifact, it is not a host
attestation or authority credential.

Live capture uses trace profile `proofgraph-descriptor-clean-handoff/2`.
`strace` launches the pinned handoff, and the handoff strips its temporary
operator capabilities before transferring control to the pinned candidate
command. The record retains the complete raw bootstrap and target streams so
the exact `launcher_file`, `launcher_descriptor`,
`target_handoff_stream_id`, and one-based `target_handoff_line_number` can be
replayed against the initial launcher exec and target boundary. Derived file
observations deliberately exclude bootstrap opens before that boundary. The
public builder's separate
`externally-acquired-direct-trace/2` profile has no ProofGraph handoff boundary
and never claims one.

This workflow does not reconstruct `LocalExecutorV2` or apply that executor's
Landlock, seccomp, staging, or resource policy. The result is dependency
discovery for the named command, not evidence that the constrained production
execution boundary ran.

Relative paths are conservative. An absolute pathname is usable. A relative
`openat`/`openat2` pathname is usable when `strace -yy` supplies an absolute
dirfd annotation, including `AT_FDCWD</absolute/cwd>`. An unannotated relative
pathname is unresolved. The operator never infers it from its initial cwd:
`-ff` streams do not provide enough lineage to prove each child's inherited
cwd. A successful `chdir` or `fchdir` also leaves later unannotated relative
paths unresolved.

## Why completeness remains unestablished

A runtime trace samples only the exercised execution. It does not prove that
another input, error branch, optional plugin, locale, CPU feature, dynamic
loader choice, inherited descriptor, or later execution cannot reach another
file. A file snapshot occurs after the traced call and is not an atomic proof
of the bytes the process consumed. Deleted, changed, inaccessible, non-regular,
non-UTF-8, truncated, unfinished, or otherwise unresolvable observations do
not become closure claims. Symlink observations retain the lexical path and a
post-trace resolved target when one can be captured; that does not prove the
symlink chain was stable at syscall time.

The trace also does not authenticate the host, operator, package repository,
image, or package-manager metadata. Successful execution and an empty
configured-unobserved set do not change these limitations.

Use the trace as input to a separate inventory investigation. A later operator
must establish a declarative image-file or package-dependency closure, bind it
as `NativeRuntimeClosureBasisEvidenceV2`, and obtain an independent
`NativePreControlRuntimeClosureReviewV2` before the production-host wrapper can
complete one `ReviewedVerifierDeploymentV4`. An owner may then issue one
`VerifierApprovalV3` that binds that exact review, scope, validity window, and
run configuration. Authenticated V3 state must enable the approval before it
can authorize a run; its lifecycle is `[enabled_at, disabled_at)`, and closure
is terminal for that approval digest. The lower-level authority-inert live
qualification harness and CI may run before then; their output does not
satisfy the review or approval gate.
One record covers only its exact command and invocation. Repeat capture with a
fresh output path for each intended checker, corpus path, and relevant error
branch. Any number of green records remains sampled discovery rather than a
proof of closure.

## Live capture

Run this only on the native Linux host being investigated. The scratch root
and evidence-output parent must be existing, current-user-owned mode-`0700`
directories with no symlinked path component. The cwd must resolve to an
existing root/current-user-owned directory that is not group/world writable.
The output path must not exist. The operator reserves that final name with
`O_EXCL` at mode `0600`, durably syncs and repeatedly reads back the bytes,
closes the writable descriptor, and rechecks the pinned parent immediately
before changing the same inode to mode `0400`. That mode transition is the
logical commit. A precommit failure leaves a mode-`0600` residue; a postcommit
failure preserves a potentially valid mode-`0400` record and reports ambiguity
for independent replay. No publication failure deletes a pathname; retry only
with a fresh output name.

Use the exact candidate launcher Python and isolated startup. The package also
installs a convenient `proofgraph-native-linux-runtime-closure-trace-v2`
console alias for development and inspection. A generated console wrapper does
not supply Python `-I`; it is not equivalent to the production invocation below
and is not the capture startup boundary.

```sh
/opt/proofgraph/runtime/bin/python3.14 -I \
  -m proofgraph.verification_native_linux_runtime_closure_cli_v2 \
  capture /secure/review/candidate.json \
  --tracer /usr/bin/strace \
  --scratch-root /secure/review/trace-scratch \
  --cwd /secure/review/work \
  --timeout-seconds 60 \
  --output /secure/review/runtime-trace-evidence.json \
  -- \
  /opt/proofgraph/bin/checker --qualification-probe
```

The default target environment is fixed to `HOME=/nonexistent`,
`LANG=C.UTF-8`, `LC_ALL=C.UTF-8`, an empty `PATH`, `PYTHONHASHSEED=0`, and
`TZ=UTC`. Repeat `--environment KEY=VALUE` to replace the complete environment;
keys must be unique and the resulting entries canonical and sorted. The pinned
tracer and isolated Python handoff always start under the fixed safe default;
the caller-selected target environment is carried as bounded handoff data and
is supplied only to the final descriptor-bound target exec after the handoff
has closed its operator capabilities. Dynamic-loader controls such as
`LD_PRELOAD` therefore cannot affect the tracer or launcher.

The target timeout starts only after the pinned tracer launches. The live
monitor enforces stream-count, per-stream, aggregate trace-stream bytes, and
timeout limits while the command is running. Target stdout and stderr are
discarded and are not evidence. Any monitor failure or timeout kills and reaps
the trace process group. After process-group absence is established,
collection, file capture, replay construction, and final live rechecks share a
separate 300-second fail-closed postprocessing deadline. Completed trace
streams are reopened without following symlinks and checked before, during, and
after bounded reads.
The unpredictable trace directory is removed only by bounded, nonrecursive,
descriptor-relative cleanup after the process is reaped and process-group
absence is proven. The launch attempt is recorded before entering `Popen`, so
an interruption after the OS may have created the tracer but before Python
captures its PID preserves the directory instead of deleting data from beneath
an untracked process. An unexpected member, path substitution, or unproven
launch/process-group state preserves the residue and fails capture. Never
delete or reuse that residue until an operator independently proves complete
tracer/tracee absence and that no process retains its directory capability, or
safely quiesces/reboots the capture host; later attempts use a fresh trace
directory.

Capture writes the complete record only to `--output`. Standard output is a
small canonical summary containing record/candidate/inventory/stream/
observation/file digests, target return/timeout/success status, and the fixed
incompleteness/authority fields. It does not echo raw streams or the embedded
candidate. CLI exit zero means the evidence record was successfully published
or replayed; inspect `trace_execution_succeeded`, `command_return_code`, and
`timed_out` before treating the sampled command as successful.

## Replay and custody

Strict replay requires the evidence file and its parent to retain the custody
conditions above:

```sh
/opt/proofgraph/runtime/bin/python3.14 -I \
  -m proofgraph.verification_native_linux_runtime_closure_cli_v2 \
  verify /secure/review/runtime-trace-evidence.json
```

Add `--live-recheck` to rehash the tracer, the bound candidate launcher, and
every retained observed regular file against the current host. A successful
recheck detects no drift in those retained file identities; it still does not
establish runtime-closure completeness. Verify also emits only the bounded
canonical summary.

The parser rejects duplicate JSON keys, floats and non-finite constants,
noncanonical JSON, excessive structure or bytes, malformed trace streams,
incomplete relevant syscalls, digest drift, candidate mismatch, observation
replay mismatch, and attempts to assign authority.

## Hard bounds

The implementation fixes these principal limits:

- 300 seconds per live trace;
- 300 seconds for post-trace collection, capture, and record construction;
- 512 per-process streams;
- 16 MiB per stream and 32 MiB aggregate trace bytes;
- 200,000 observations;
- 4,096 retained regular files;
- 1 GiB per retained file and 8 GiB aggregate file bytes; and
- 192 MiB for the canonical evidence record.

Publication additionally requires reliable exclusive creation and durable
file/directory sync semantics, such as ext4. FAT/exFAT and network filesystems
without those guarantees are unsupported.

Crossing a bound fails capture or replay. It never produces a partial
completeness claim.
