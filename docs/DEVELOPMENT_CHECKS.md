# Development checks

The original `make check` target remains unchanged. The hardening branch adds
explicit lanes so a missing platform prerequisite cannot be mistaken for a
passing test:

- `make doctor` reports all detected profiles as JSON without requiring them.
- `make check-portable` verifies frozen round scripts and Lean declarations,
  compiles Python sources, and runs the platform-independent research suite.
- `make check-mac-controller` requires a native Darwin ARM64 or x86-64 process,
  rejects indeterminate/Rosetta-translated execution, and runs the focused
  controller/doctor regression suite. The profile explicitly reports that
  native verifier authority is disabled. It does not invoke Linux sandbox
  syscalls or qualify a verifier appliance.
- `tools/proofgraph_doctor.py --require linux-verifier-appliance` is a strict
  **runtime-prerequisite** profile: it requires Linux x86-64 execution, rejects
  known qemu-user indicators, and requires the sandbox probes plus production
  Lean/compiler layout. It does not detect or reject an ordinary native-x86
  container, and its execution-mode result explicitly says that it is not host
  attestation. Passing it does not prove an immutable image or issue appliance
  qualification.
- `tools/proofgraph_doctor.py --require mac-production-host` is intentionally
  red until an authenticated verifier-appliance bridge exists. This prevents a
  native Mac-controller pass from silently becoming a production-host claim.
- `make check-browser` requires the pinned Playwright package and its Chromium
  binary, then drives the real observer-backed UI in a headless browser.
- `make check-linux` requires x86-64 Linux, Landlock, seccomp, resource limits,
  and an operational Bubblewrap namespace before running isolation tests. The
  doctor executes a bounded namespace probe; finding the binary alone is not
  sufficient.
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

The GitHub workflow runs portable, native macOS ARM64 controller, native macOS
Intel controller, Chromium, Linux-isolation, pinned-Lean, combined Lean/Linux,
and Cubic3DC-solver jobs separately. The Mac jobs use the explicit
`macos-15`/ARM64 and `macos-15-intel`/x86-64 labels and assert the reported
machine architecture before invoking the controller gate. The doctor exits
nonzero when a requested profile is missing; it does not silently downgrade a
required lane to skipped tests.

The Mac lanes establish portable controller role diagnostics and prove that the
Linux-appliance and production-host doctor profiles remain unavailable there.
They do not change or wrap the locked core executor. Hosted CI does not boot the
proposed immutable Linux verifier
appliance, exercise a physical laptop's sleep/wake behavior, or grant native
Darwin verifier authority. Likewise, a Docker/Colima or pinned
`linux/amd64` container shares a host or VM kernel and cannot stand in for the
fresh-boot appliance qualification defined in
[`MAC_PRODUCTION_VERIFIER.md`](MAC_PRODUCTION_VERIFIER.md).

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
