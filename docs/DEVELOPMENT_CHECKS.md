# Development checks

The original `make check` target remains unchanged. The hardening branch adds
explicit lanes so a missing platform prerequisite cannot be mistaken for a
passing test:

- `make doctor` reports all detected profiles as JSON without requiring them.
- `make check-portable` verifies frozen round scripts and Lean declarations,
  compiles Python sources, and runs the platform-independent research suite.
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
- `tools/proofgraph_doctor.py --require linux-x86-64-verifier-runtime` is a strict
  **runtime-prerequisite** profile: it requires Linux x86-64 execution, rejects
  known qemu-user indicators, and requires the sandbox probes plus production
  Lean/compiler layout. It does not detect or reject an ordinary native-x86
  container, and its execution-mode result explicitly says that it is not host
  attestation. Passing it proves runtime prerequisites, not a qualified
  deployment.
- `make check-browser` requires the pinned Playwright package and its Chromium
  binary, then drives the real observer-backed UI in a headless browser.
- `make check-linux` requires x86-64 Linux, Landlock, seccomp, resource limits,
  and an operational Bubblewrap namespace before running isolation tests. The
  doctor executes a bounded namespace probe; finding the binary alone is not
  sufficient.
- `make check-linux-v2-experimental` is a strict gate for the additive,
  authority-ineligible Linux executor-successor candidate. It requires a
  Linux x86-64 process, rejects known qemu-user indicators, and requires
  Landlock ABI 6, descriptor execution, and the required libseccomp surface.
  Its kernel-boundary probe verifies installation and selected filesystem
  read/write, metadata-mutation, network, IPC, process, signal, credential, and
  architecture controls; the same module separately regression-tests startup,
  policy validation, timeout, bounded capture, cleanup, and output harvesting.
  Those latter tests do not by themselves qualify every declared resource
  limit under over-limit load. Unlike the portable invocation of the module,
  this target fails if the host cannot run the kernel-boundary probe. Passing
  is regression evidence and qualification input, not authority or host
  attestation.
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

The GitHub workflow runs portable, native Darwin ARM64, native Darwin Intel,
Chromium, historical Linux-isolation, experimental Linux V2, pinned-Lean,
combined Lean/Linux,
and Cubic3DC-solver jobs separately. The Mac jobs use the explicit
`macos-15`/ARM64 and `macos-15-intel`/x86-64 labels and assert the reported
machine architecture before invoking the Darwin portable gate. The doctor exits
nonzero when a requested profile is missing; it does not silently downgrade a
required lane to skipped tests.

The Darwin lanes establish native portable capability and exercise the
authority-ineligible shadow executor. They do not change or wrap the locked
core executor, qualify native Darwin verification, exercise a physical
laptop's full sleep/wake lifecycle, or certify any deployment. A future
immutable verifier VM may be called an appliance, but neither an ordinary
Docker/Colima container nor these runtime checks establish that packaging or
qualification. See
[`CROSS_PLATFORM_VERIFICATION.md`](CROSS_PLATFORM_VERIFICATION.md).

The performance branch's pinned-Lean lane runs all Ramsey wire, semantic, CNF,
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
