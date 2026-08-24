# Development checks

The original `make check` target remains unchanged. The hardening branch adds
explicit lanes so a missing platform prerequisite cannot be mistaken for a
passing test:

- `make doctor` reports all detected profiles as JSON without requiring them.
- `make check-portable` verifies frozen round scripts and Lean declarations,
  compiles Python sources, and runs the platform-independent research suite.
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
  bytes remain bound into each launcher manifest.

Install the optional browser lane with:

```sh
python3 -m pip install -e '.[browser-tests]'
python3 -m playwright install chromium
```

The GitHub workflow runs portable, Chromium, Linux-isolation, and pinned-Lean
jobs separately. The doctor exits nonzero when a requested profile is missing;
it does not silently downgrade a required lane to skipped tests.

Ubuntu 24.04 restricts unprivileged user namespaces through AppArmor. The CI
lane installs Ubuntu's signed `apparmor-profiles` package and loads its
`bwrap-userns-restrict` profile. This grants Bubblewrap the namespace setup it
needs while stripping capabilities from sandbox children. Do not make the
lane pass by globally disabling `kernel.apparmor_restrict_unprivileged_userns`.
