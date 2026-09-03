# Development checks

The complete default `make check` target remains available. Mainline also has
explicit focused lanes so a missing platform prerequisite cannot be mistaken
for a passing test:

- `make doctor` reports all detected profiles as JSON without requiring them.
- `make check-portable` verifies frozen round scripts and Lean declarations,
  compiles Python sources, and runs the platform-independent research suite.
- `make check-adaptive` requires the Linux sandbox profile, compiles the
  adaptive sources and tests, checks the adaptive UI JavaScript syntax, and
  runs the focused exploration, packet, child-campaign, worker, distributed,
  archive, observer/UI, runtime, deadline, containment, and end-to-end suite.
  Its live-builder coverage also enforces current RAM/swap admission, so run it
  on an otherwise idle campaign host with room for the standard node envelope.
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

The GitHub workflow runs portable, Chromium, Linux-isolation, pinned-Lean,
combined Lean/Linux, and Cubic3DC-solver jobs separately. The doctor exits
nonzero when a requested profile is missing; it does not silently downgrade a
required lane to skipped tests.

The historical performance line's pinned-Lean lane runs all Ramsey wire,
semantic, CNF, canonicalization-differential, coverage, and boundary tests. It
deliberately does not run the historical C5 "lock remains current" assertion:
performance successors rotate the inputs used by a fresh lock, while project
policy forbids rewriting that approved historical package. CI instead pins and
checks all eight generated historical package files byte-for-byte. Default test
discovery records the four current-generator assertions as explicit skips while
continuing to run their unrelated boundary checks. On a compatible historical
baseline they can be enabled with
`PROOFGRAPH_CHECK_HISTORICAL_C5_GENERATOR=1`; it is expected to fail on this
successor branch and must never be used as a reason to relock the package.

Ubuntu 24.04 restricts unprivileged user namespaces through AppArmor. The CI
lane installs Ubuntu's signed `apparmor-profiles` package and loads its
`bwrap-userns-restrict` profile. This grants Bubblewrap the namespace setup it
needs while stripping capabilities from sandbox children. Do not make the
lane pass by globally disabling `kernel.apparmor_restrict_unprivileged_userns`.
