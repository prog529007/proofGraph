# Development checks

The complete default `make check` target remains available. Mainline also has
explicit focused lanes so a missing platform prerequisite cannot be mistaken
for a passing test:

Python 3.14 is the lowest qualified composed runtime. Compatibility fixes in
individual modules do not establish a lower supported Python version for the
complete research and verification stack. The declared floor matches the
qualified runtime and the version exercised by every CI lane. An exact
verifier deployment still binds one specific reviewed interpreter and runtime
rather than trusting the open-ended package lower-bound declaration.

- `make doctor` reports all detected profiles as JSON without requiring them.
- `make check-python-version` checks the package-wide Python 3.14 floor.
- `make check-benchmarks` runs the current problem/checker, vanilla-control,
  discovery-memory/collaboration, proof-package, quota and deadline regressions.
  It calls no model and starts no campaign. It does not replace actual-host
  native preflight, live qualification or the broader platform suites.
- `make check-verifier-v2-python-version` checks the Python 3.14 reference floor
  used by the live Linux and native-Darwin V2 qualification targets.
- `make check-package-entry-points` builds a wheel in a disposable directory,
  from a staged copy of the tracked and intended untracked source, installs it
  into a fresh virtual environment, runs `--help` through the core command and
  the adaptive, network, and experiment CLIs plus all seven installed
  verifier/operator aliases, exercises all four installed
  native-Darwin operator subcommands and its deployment-review subcommand help
  surfaces, and confirms that retired deployment-review aliases were not
  installed. The dedicated CI job catches
  packaging and `pyproject.toml` drift that `PYTHONPATH=src` tests cannot see
  without leaving wheel-build products in the checkout. This is a packaging
  smoke test; generated console wrappers do not provide the isolated `python
  -I -m ...` startup required by the production operator runbooks.
- `make check-portable` verifies frozen round scripts and Lean declarations,
  compiles Python sources, and runs the platform-independent research suite.
  CI runs this lane at the package and reference-verifier floor, Python 3.14.
  Run it as an ordinary non-root user: verifier custody tests deliberately
  require matching non-root real/effective UIDs, and root can write files whose
  mode bits deny writes to the test owner. Running this lane as root therefore
  produces credential and nonwritable-runtime failures unrelated to campaign
  discovery. Use a user-owned checkout with no group/world-writable ancestors;
  a checkout beneath `/tmp` fails that ancestry requirement even if its own
  directory is private. Root-owned Linux adaptive/systemd checks below are a
  separate lane with different privilege requirements.
  Keep the Git history available: the frozen-source regressions read pinned
  historical commits with `git show`; a source archive or shallow clone missing
  those commits cannot run the complete lane.
  The target creates a fresh mode-0700 fixture root beneath an explicitly
  supplied `TMPDIR`, or beneath the canonical checkout when `TMPDIR` is
  absent. It never defaults verifier fixtures to `/tmp`; the verifier's normal
  parent-chain checks still reject an unsafe caller-supplied parent or unsafe
  checkout ancestry.
  Frozen v1 calibration coverage is byte-historical: it checks the complete
  five-package inventories and payloads, the exact locker and standalone
  replay-verifier sources, and the recorded verifier executor authorities
  without importing or re-running those host-bound lockers with today's
  framework. This preserves the old records on Linux and macOS without
  pretending either host can regenerate a historical execution identity.
  The suite includes the current experimental V2 verifier unit boundary:
  authority/environment records, native-executor models, Linux and Mac-hosted
  Linux runtime and qualification harnesses, durable qualification archives,
  bounded trace-only Linux runtime discovery, manifest-last Mac qualification
  publication and manifest-bound review handoff, journal-gated durable
  execution-evidence reopen, VM
  image/PID1/protocol/runner contracts, reproduction V3, and closure V2.
  It also composes and executes the authority-inert generated-GF(2) V2 canary
  corpus on the portable host: five workflows, five commands, and 15 cases
  covering primary/independent statement and solution validation plus exact
  dependency audit across accepted, ordinary-rejected, and malformed paths.
  The audit tests require independent recomputation of the retained
  `DependencyClosure` from its digest-valid root `Claim` and supporting
  `EvidenceEdge`; a merely self-consistent substituted closure is not enough.
  The suite exercises the authority-inert Darwin configuration author,
  materialized reproduction V3 launcher, its exact isolated-shebang
  interpreter execute binding, and the exact
  logical-runner-to-physical-executable mapping, the successor review
  manifest/corpus cross-pairing boundary, and the fail-closed native-Darwin
  candidate bridge. A non-Darwin host must refuse to attach the native-Darwin
  ARM64 target name. These portable tests do not constitute live candidate
  capture or production qualification.
  It also exercises the native-Darwin deployment-review CLI's portable private
  file-custody boundary, exact external-evidence byte handoff, path
  disjointness, mutation detection, and exclusive authority-inert output.
- `make check-darwin-portable` requires a native Darwin ARM64 or x86-64
  process, rejects indeterminate/Rosetta-translated execution, and runs the
  focused Darwin/doctor regression suite. It verifies portable development
  capability only and never invokes Linux sandbox syscalls.
- `make check-darwin-seatbelt-experimental` runs the real native-Darwin
  Seatbelt capability probe and focused shadow-executor suite. It requires the
  filesystem/network/process/signal observations and CPU/descriptor
  `setrlimit` probes to pass, then runs adversarial launcher, timeout, capture,
  output-quota, prepopulation, and executable-drift tests. It also requires the
  version-2 report to remain authority-ineligible, non-production-equivalent,
  and without an exact memory ceiling. The CPU/descriptor probe fields establish
  that limits can be installed; they are not yet over-limit qualification tests.
- `make check-darwin-v2-experimental` requires native Darwin, the selected exact
  Xcode runtime fixture, and the architecture-specific V2 boundary. It runs the
  live capability/qualification integration, including exact retained controls
  for environment, staged-input immutability, stream/file/open-file ceilings,
  CPU and memory exhaustion, wall timeout, and IPv4/Unix external-connect
  denial, plus typed runtime-closure,
  request/preflight, exact six-member manifest-last publication, strict replay,
  manifest-bound deployment-review, authority, bootstrap, and runtime tests.
  Each Darwin architecture job packages the exact live publication in a
  mode-preserving, replay-checked tar transport and retains it for 14 days;
  success and retention cannot supply external reviewer facts or create
  authority.
- `tools/proofgraph_doctor.py --require linux-x86-64-verifier-runtime` is a strict
  **runtime-prerequisite** profile: it requires Linux x86-64 execution, rejects
  known qemu-user indicators, and requires the sandbox probes plus production
  Lean/compiler layout. It does not detect or reject an ordinary native-x86
  container, and its execution-mode result explicitly says that it is not host
  attestation. Passing it proves runtime prerequisites, not a qualified
  deployment.
- `make check-adaptive` requires the Linux sandbox profile, compiles the
  adaptive sources and tests, checks the adaptive UI JavaScript syntax, and
  runs the focused exploration, packet, child-campaign, worker, distributed,
  archive, observer/UI, runtime, deadline, containment, and end-to-end suite.
  Its live-builder coverage also enforces current RAM/swap admission using a
  test allocation of 2 GiB per node plus a 1 GiB host reserve. These smaller
  test values do not change the ordinary campaign's default resource envelope.
- `make check-browser` requires the pinned Playwright package and its Chromium
  binary, then drives the real observer-backed UI in a headless browser.
- `make check-linux` requires x86-64 Linux, Landlock, seccomp, resource limits,
  and an operational Bubblewrap namespace before running isolation tests. The
  doctor executes a bounded namespace probe; finding the binary alone is not
  sufficient.
- `make check-adaptive-linux-arm64` and `make check-adaptive-linux-x86_64`
  exercise explicit native adaptive profiles, real C/C++ compilation, and
  Bubblewrap read/write/network deny boundaries plus adaptive regressions.
  The matching architecture and namespace prerequisites are mandatory. Set
  `PROOFGRAPH_REQUIRE_ADAPTIVE_SYSTEMD=1` as root to require real scope limit,
  accounting, and descendant checks; the native CI jobs do so on both
  architectures. These gates do not call a model or exercise Codex's inner
  policy. See [ARM64 worker preflight](platforms/ADAPTIVE_LINUX_ARM64.md) for the separate
  actual Codex/Lean nested gate and VM requirements.
- `make check-linux-v2-experimental` is a strict gate for the additive,
  authority-ineligible Linux executor-successor candidate. It requires a
  Linux x86-64 process, rejects known qemu-user indicators, and requires
  Landlock ABI 6, descriptor execution, and the required libseccomp surface.
  ABI 6 is substantive: the launcher requests both abstract-UNIX-socket and
  signal domain scopes. A Landlock-only adversarial probe (before any seccomp
  filter) must reject connecting to an external abstract socket and signaling
  the unsandboxed parent while still permitting a same-domain thread. The
  combined kernel-boundary probe verifies installation and selected filesystem
  read/write, metadata-mutation, network, IPC, process, signal, credential, and
  architecture controls; the same module separately regression-tests startup,
  policy validation, timeout, bounded capture, cleanup, and output harvesting.
  The explicit native-probe gate also runs the Linux-only descriptor and clean
  trace-handoff regressions. Those tests are skipped by the generic portable
  lane and are mandatory in both native Linux V2 lanes.
  Those latter tests do not by themselves qualify every declared resource
  limit under over-limit load. Unlike the portable invocation of the module,
  this target fails if the host cannot run the kernel-boundary probe. Passing
  also requires the reviewed Linux guest PID1 C source to pass native
  `-Wall -Wextra -Werror` syntax checking and runs focused in-process
  qualification/runtime harness smoke tests. Those harness tests create no
  durable verifier approval or authenticated state enablement. The C check does not build
  the locked static-musl artifact or boot an image. Passing is regression
  evidence and qualification input, not authority or host attestation.
- `make check-linux-v2-arm64-experimental` applies the same fail-closed native
  probe, PID1 source-check, and focused harness-smoke requirements to the
  distinct AArch64 executor/backend identity on a native ARM64 Linux host.
- `make check-linux-v2-live-qualification` is the stricter authority-inert
  integration lane used by both native Linux architectures. It discovers the
  fixed Python runtime surface with `strace` 6.6 or newer; the Make prerequisite
  parses the PATH-selected `strace --version`, and the capture operator
  independently executes a bounded `--version` probe through the exact pinned
  tracer descriptor before target launch. It then constructs a real exact
  `LocalExecutorV2` backend, runs the accepted/rejected/malformed operational
  corpus and timeout control, persists and rereads the candidate, reconstructs
  the executor from that record, runs the complete fixed baseline probe suite,
  exports the qualification archive, imports it independently from retained
  bytes, semantically replays the exact fixed direct and structural evidence,
  and reviews the resulting report. Its initial candidate-construction helper
  uses `strace -f` over `open`/`openat`/`openat2`, fails on truncated or
  unresolved successful paths, and turns the observed regular files into the
  candidate's declared runtime surface. After candidate persistence, the
  separate canonical discovery producer uses `strace -ff -yy` and a validated
  descriptor-clean handoff. It retains the complete raw bootstrap and target
  streams, derives open observations only from the target boundary onward,
  retains `chdir`/`fchdir` context and unresolved observations, and writes a
  third authority-inert record. CI sets
  `PROOFGRAPH_LINUX_V2_LIVE_QUALIFICATION_OUTPUT_DIRECTORY` to an existing,
  empty, mode-private absolute directory and retains the candidate,
  qualification archive, and canonical trace record. A bare local `make`
  invocation leaves them in its temporary directory and removes them at test
  cleanup. Runtime tracing is liveness discovery rather than proof of closure
  completeness, so the retained trace record fixes
  `closure_completeness=not-established` and cannot satisfy the separate
  closure-review input. This target creates no `ReviewedVerifierDeploymentV4`,
  `VerifierApprovalV3`, authority-state change, or host attestation.

  Retain the three live-Linux outputs explicitly with a fresh empty directory:

  ```sh
  install -d -m 0700 /secure/evidence/linux-v2-live-run-0001
  PROOFGRAPH_LINUX_V2_LIVE_QUALIFICATION_OUTPUT_DIRECTORY=/secure/evidence/linux-v2-live-run-0001 \
    make check-linux-v2-live-qualification
  ```

- `make check-macos-verifier-vm-runner` requires native Darwin, compiles debug
  and release Swift runners with complete strict-concurrency checking, and
  exercises the portable image, PID1 source-identity/lifecycle, protocol,
  host-adapter cleanup, lifecycle-tier, authority-bridge, qualification, and
  qualification-archive contracts. It also exercises the authority-inert
  manifest-last qualification producer and the manifest-bound
  deployment-review handoff with the live VM execution seam mocked. Its
  fake-runner cases cover timeout and
  residual process/scratch cleanup. Start/connect/late-connect/guest-crash and
  response-corruption paths remain portable code/regression review or optional
  fault-image exercises; this target never labels them live. The Linux-only
  PID1 C source is compiler-checked in the Linux lanes, not with Darwin headers.
  This target does not boot or qualify a guest image.
- `make check-lean` stages the reviewed portable universal-spider fixtures,
  requires the exact elan toolchain in `lean-toolchain`, builds every checked-in
  Lake project, and runs the Lean-focused Python tests. The Linux launcher tests
  require a canonical compiler path in
  `PROOFGRAPH_LEAN_ROLE_RUNTIME_COMPILER`; CI resolves the runner's compiler to
  its final non-symlink path. The compiler must be owned by the current user or
  root and must not be group- or world-writable. That exact executable and its
  bytes remain bound into each launcher manifest. CI also stages the exact
  production `/root/.elan` toolchain tree and `/usr/local/bin` Elan shims before
  running components whose identities require that reviewed filesystem layout.
- `make check-lean-linux` exercises launch construction that jointly requires
  the pinned Lean toolchain and an operational Linux/Bubblewrap sandbox.
- `make check-cubic3dc-solver` requires both the Linux sandbox and pinned Lean
  profiles, then exercises the optional deterministic Cubic3DC finder and its
  research/Lean integration with the exact NumPy and SciPy dependency pins.

Install the optional browser lane with:

```sh
python3 -m pip install -e '.[browser-tests]'
python3 -m playwright install chromium
```

Install the optional Cubic3DC solver lane with:

```sh
python3 -m pip install -e '.[cubic3dc-solver]'
```

GitHub Actions is disabled for this repository, so these checks run on the
developers' machines. `make check-local` runs the hosted lanes that apply to the
current machine. As an ordinary user it runs the package entry points and the
portable gate, plus the Darwin portable gate and native adaptive campaign tests
on macOS; several portable tests refuse to run as root, as on the hosted
runners. On Linux, `sudo make check-local` then runs the native Linux adaptive
tests, which need root and a system systemd manager. The package entry-point
check needs a git checkout and `pip`. It runs the PostgreSQL network lane when
`PROOFGRAPH_NETWORK_TEST_DSN_FILE` names a test database. The
workflow files remain in `.github/workflows` as the reference for each lane and
can be re-enabled with `gh workflow enable`.

The GitHub workflow runs portable, native Darwin ARM64, native Darwin Intel,
Chromium, historical Linux-isolation, experimental Linux V2 x86-64 and ARM64,
pinned-Lean, combined Lean/Linux, and Cubic3DC-solver jobs separately. The Mac
jobs use the explicit
`macos-15`/ARM64 and `macos-15-intel`/x86-64 labels and assert the reported
machine architecture before invoking the Darwin portable gate. The doctor exits
nonzero when a requested profile is missing; it does not silently downgrade a
required lane to skipped tests.

Portable and Darwin jobs create and preflight an explicit current-user-owned,
mode-0700 temporary root whose complete ancestor chain has a trusted owner and
no group/world write access. The native Linux V2 jobs additionally copy
setup-python's runtime out of the hosted runner's writable `/opt` tool cache
into a root-owned, non-group/world-writable tree below `/usr/local`, select
that tree on `PATH` and `LD_LIBRARY_PATH`, and preflight the active executable
and mapped `libpython`. The preflight report labels these objects as
authority-inert CI regression fixtures. They prevent hosted-runner layout from
weakening the verifier checks; they are not a frozen toolchain, host
attestation, deployment review, or production qualification.

The Darwin lanes establish native portable capability, exercise the unchanged
authority-ineligible shadow executor, run the separate native Darwin V2
baseline manifest-last qualification, review, and authority-integration
regressions, and compile/test the Mac-hosted Linux VM control plane plus its
producer/reviewer evidence boundaries. They do not change or wrap the locked
core executor, supply a live externally supported native Darwin deployment
review or approval, boot the locked guest artifact,
exercise a physical
laptop's lifecycle, or certify any deployment. “Appliance” is not a ProofGraph
role or authority term; neither an ordinary Docker/Colima container nor these
runtime checks review or approve a Mac-hosted Linux verifier VM. See
[`CROSS_PLATFORM_VERIFICATION.md`](verification/CROSS_PLATFORM_VERIFICATION.md).

No green development lane is a production approval for native Darwin, native
Linux V2, or Mac-hosted Linux VM. Each exact live deployment still needs its
retained qualification, external deployment review, owner approval, and
authenticated authority-state enablement.

The reconciled performance line's pinned-Lean lane runs all Ramsey wire, semantic, CNF,
canonicalization-differential, coverage, and boundary tests. It deliberately
does not run the historical C5 "lock remains current" assertion: performance
successors rotate the inputs used by a fresh lock, while branch policy forbids
rewriting that approved historical package. CI instead pins and checks all eight
generated historical package files byte-for-byte. Default test discovery records
the four current-generator assertions as explicit skips while continuing to run
their unrelated boundary checks. On a compatible historical baseline they can
be enabled with
`PROOFGRAPH_CHECK_HISTORICAL_C5_GENERATOR=1`; it is expected to fail on this
successor branch and must never be used as a reason to relock the package.

Ubuntu 24.04 restricts unprivileged user namespaces through AppArmor. The CI
lane installs Ubuntu's signed `apparmor-profiles` package and loads its
`bwrap-userns-restrict` profile. This grants Bubblewrap the namespace setup it
needs while stripping capabilities from sandbox children. Do not make the
lane pass by globally disabling `kernel.apparmor_restrict_unprivileged_userns`.
