# Network runtime merge verification — 2026-09-07

Status: **blocked; not ready to push to main**. These are local test results,
not successful hosted CI, deployment approval, or authority enablement.

The fetched main was `30b2756fd96cc242463f7a5c717e312a9c987bcd`.
The infrastructure baseline was `e9b72f0e51899bd0f1cbd8f15e4eaff9d8727de6`,
34 commits ahead and none behind that main. The subsequent launcher correction
is `ebf82fb`. No historical source hashes, package locks, V1 implementation,
verifier approvals, or authenticated authority state were changed.

## Passing checks

Counts include the separately stated skips. A skipped native test is not a
native qualification result.

| Check | Result |
| --- | --- |
| macOS ARM64 portable, baseline | 1,541 tests, no failures/errors, 42 skips |
| macOS ARM64 portable, launcher correction | 1,543 tests, no failures/errors, 44 skips |
| fleet native x86-64 portable, baseline | 1,541 tests, no failures/errors, 50 skips |
| Installed package entry points | Passed on macOS and fleet |
| Actual Chromium UI | 1 passed on fleet; no skips |
| Darwin portable / Seatbelt | 17 / 21 passed |
| Native Darwin V2 | 114 passed plus 1 actual ARM64 publication test |
| Swift VM runner | Debug/release builds, signing/entitlement checks, 12 Swift and 237 Python tests passed; not a live guest boot |
| Native ARM64 adaptive | 170 tests, no failures/errors, 1 separate toolchain skip; actual root systemd scopes, timeout/OOM cleanup, namespace and C/C++ checks passed |
| Pinned Lean compilation | All 14 projects compiled with native ARM64 Lean 4.32.2; not the separate legacy x86-64 Lean/solver gates |
| PostgreSQL/mTLS/process failover | All 30 passed on ARM64 before and after the correction; all 30 also passed on fleet against the ARM VM's PostgreSQL 16 through a private SSH relay |
| Corrected ARM64 launcher | 18 passed with no skips: policy regressions and a real statically compiled target |
| Additional x86-64 executor/trace regressions | 85 tests, no failures/errors, 13 skips; does not establish native V2 support on fleet |

The full portable retries used private, correctly owned temporary roots and
source directories. Earlier attempts correctly failed on a home-directory ACL
on macOS and group-writable checkout directories on fleet. Those failed logs
were retained; neither security checks nor parent permissions were relaxed.

## Launcher correction

The real ARM64 run exposed two setup-order defects. The worker installed its
seccomp filter before lowering `RLIMIT_NOFILE`, although the filter denies
`prlimit64`. It also called `os.set_inheritable` after denying `ioctl`, which
CPython uses for close-on-exec.

Both operations now finish before the unchanged filter is installed. The
worker repeats descriptor closure after filter initialization and before its
setup receipt. The new compiled-target regression checks the exact 64-file
limit, absence of inherited descriptors, and continued denial of `prlimit`,
`ioctl`, and sockets. It fails against the original worker and passes against
the correction. It supplements, rather than replaces, the Python native probe.

## Blocking results

1. **ARM64 native V2 remains red.** The Python probe now reaches target startup
   but cannot import `encodings` under its discovered exact-file runtime. The
   full native target ran 85 tests: 82 passed, 1 failed, 2 opposite-architecture
   skips. Its subsequent framework smoke step did not run. The live
   qualification target also failed on its accepted artifact-binding case
   (5 tests passed, 1 errored). Fix runtime closure/packaging without silently
   granting broad filesystem access, then rerun both targets.
2. **Historical Linux execution remains red.** All 55 tests ran without skips;
   52 passed and 3 reproduction tests errored. A direct sealed-executor run
   reports that libseccomp is unavailable after Landlock: the private Python
   prefix's stdlib/LIBDIR roots omit the system library. Provide a compatible
   runtime layout; do not widen preserved V1 authority or mock out execution.
3. **Fleet cannot supply the required native x86-64 environment.** Its kernel
   exposes Landlock ABI 4; V2 requires ABI 6. Bubblewrap namespace setup is also
   denied, root systemd testing is unavailable, and the pinned legacy Lean
   layout is absent. Python or libseccomp installation cannot add a missing
   kernel ABI. Use an administrator-approved dedicated x86-64 VM/host with ABI
   6+, a protected Python 3.14 runtime, working Bubblewrap, and supervised root
   systemd tests. Do not upgrade/reboot the shared host or disable AppArmor as
   an incidental test step.
4. **The full platform matrix is not established.** Intel macOS and the
   remaining x86-64 Linux/Lean/solver lanes still need actual runs. Hosted jobs
   did not execute because of the previously observed account billing block;
   no paid retries were triggered.

## Operational scope

Fleet needed no system dependency installation or sudo for the completed
portable, package, browser, and network checks. Python 3.14.7, pinned optional
packages, and Chromium were installed only into user-owned task directories
using the already available build dependencies. No model credentials or model
calls were needed. PostgreSQL testing used a fresh dedicated database in the
existing ARM VM, not a production database.

The earlier [live two-VM acceptance report](NETWORK_RUNTIME_LIVE_ACCEPTANCE.md)
remains evidence for its exact recorded campaign and source. These new tests
do not retroactively broaden that evidence or qualify a verifier deployment.
Detailed local logs, including failed setup attempts, are retained in the
ignored `runtime/upstream-verification-2026-09-07/` directory of the network
infrastructure worktree.
