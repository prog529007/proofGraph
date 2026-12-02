# Development checks

Use Python 3.14 or newer in a Git checkout with history. Run `make doctor` to
see which tool and platform profiles are available. Most checks run offline
with deterministic workers.

| Command | What it exercises |
| --- | --- |
| `make check-portable` | Research and evidence tests, frozen round scripts, and Lean project declarations |
| `make check-benchmarks` | Benchmark inputs, control runners, memory, proof packages, usage limits, and deadlines |
| `make check-package-entry-points` | Build a wheel from tracked package sources, install it in a fresh environment, and run each declared command's help |
| `make check-network-runtime` | Shared state with real PostgreSQL, enrollment, worker placement, and coordinator recovery |
| `make check-browser` | The installed Chromium build and the journal-backed explorer |
| `make check` | Default test discovery, source compilation, and calibration registry |

Run portable checks as an ordinary user. Some verifier tests need a checkout
and temporary directory whose ancestors are owned by root or the test user
and are protected from group or world writes. Keep the original Git objects
available for historical tests. `check-portable` creates a private test
directory under `TMPDIR` if it is set, or under the checkout. Install `pip`
for wheel checks.

`make check-local` runs the package and portable checks and adds native checks
on macOS. On Linux, `sudo make check-local` selects the native adaptive lane.
Set `PROOFGRAPH_NETWORK_TEST_DSN_FILE` to include the PostgreSQL lane in the
ordinary-user invocation.

## Workers and the explorer

| Command | Host requirements and coverage |
| --- | --- |
| `make check-adaptive` | Linux sandbox profile, adaptive journal, worker boundaries, and offline campaign tests |
| `make check-adaptive-linux-x86_64` or `make check-adaptive-linux-arm64` | Matching native architecture, Bubblewrap, read/write/network restrictions, and C/C++ compilation |
| `make check-darwin-portable` | Native Darwin ARM64 or Intel, with portable imports and doctor checks |
| `make check-adaptive-darwin` | Native macOS campaign regressions, including the actual client command boundary where the fixtures require it |
| `make check-linux` | x86-64 Linux with Landlock, seccomp, resource limits, and a working Bubblewrap namespace |

Set `PROOFGRAPH_REQUIRE_ADAPTIVE_SYSTEMD=1` and run the matching Linux adaptive
lane as root to require cgroup accounting, resource ceilings, and descendant
cleanup tests. For live Codex or Claude Code and Lean preflight, use the
[worker setup instructions](RUNNING_PROOFGRAPH.md#size-the-worker-and-preflight).
The [ARM64 workflow](platforms/ADAPTIVE_LINUX_ARM64.md) covers the nested
client sandbox. On Ubuntu hosts that restrict unprivileged namespaces, use the
distribution's Bubblewrap AppArmor profile.

Install the pinned browser dependencies and their browser with the same Python
environment you use for tests.

```sh
python -m pip install -e '.[browser-tests]'
python -m playwright install chromium
make check-browser
```

For PostgreSQL, install `.[network-runtime]` and supply a private connection
file for a dedicated test database. The network gate requires real integration
tests to run and rejects skipped tests. The
[workflow](../.github/workflows/network-runtime.yml) shows a loopback database
setup for this lane.

## Lean and problem adapters

- `make check-lean` materializes the reviewed spider fixtures, builds the
  checked-in Lake projects with the toolchain in `lean-toolchain`, and runs the
  Lean-focused tests.
- `make check-lean-linux` exercises launchers that require both Lean and
  Bubblewrap. The role runtime uses the canonical compiler named by
  `PROOFGRAPH_LEAN_ROLE_RUNTIME_COMPILER` or the selected production default.
- `make check-cubic3dc-solver` adds the optional exact solver and its Lean
  integration. Install `.[cubic3dc-solver]` to get the pinned numerical packages.
- `make calibration-registry` and `make check-frozen-rounds` check the retained
  calibration packages and materializers. Use the
  [calibration guide](reference/CALIBRATION_INTEGRITY.md) to reproduce their
  original conditions.

The current generators and historical locked packages can have different
identities. `PROOFGRAPH_CHECK_HISTORICAL_C5_GENERATOR=1` opts into checks that
expect the original C5 generator on its historical revision.

## Independent verifier checks

Use the [verifier operator guides](verification/README.md) for exact platform
requirements, evidence formats, and qualification commands. The
[framework workflow](../.github/workflows/framework-hardening.yml) records
the hosted setup for each lane.

| Command | Coverage |
| --- | --- |
| `make check-historical-runtime-linux` | V1 Landlock/seccomp runtime and historical replay boundaries |
| `make check-linux-v2-experimental` or `make check-linux-v2-arm64-experimental` | Architecture-specific V2 kernel probes and verifier smoke tests |
| `make check-linux-v2-live-qualification` | Live V2 execution, pinned `strace` discovery, archive export, and semantic replay |
| `make check-darwin-seatbelt-experimental` | Native Seatbelt probes and shadow executor tests |
| `make check-darwin-v2-experimental` | Architecture-specific native V2 checks with the selected Xcode Python runtime |
| `make check-macos-verifier-vm-runner` | Swift runner, host lifecycle, and VM protocol tests using fixture guests |

To retain Linux V2 qualification test outputs, set
`PROOFGRAPH_LINUX_V2_LIVE_QUALIFICATION_OUTPUT_DIRECTORY` to an existing empty,
private absolute directory. The test saves the candidate, qualification
archive, and runtime trace record. Deployment decisions use the separate
review, owner-approval, and authority processes in the operator guides.
