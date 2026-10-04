# Network runtime merge verification — updated 2026-09-09

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

Status: **ready to merge into `main` as experimental/research code, with
platform qualification follow-ups**. Completed local checks support this
merge. The previously failing ARM64 V2 and historical execution gates are now
fixed and passing. Linux V2 and the shared network runtime remain opt-in.
The remaining platform matrix is tracked below as follow-up verification.
This status does not establish successful hosted CI, a fully qualified
cross-platform release, deployment approval, or authority enablement.

Runtime verification was recorded through September 8 for source commit
`fa98d1516e319bc7d70e42b74106b51b0c466794` on
`feat/networked-runtime-infrastructure`, 37 commits ahead and none behind
the fetched main at `30b2756fd96cc242463f7a5c717e312a9c987bcd`.
Verification began at infrastructure baseline
`e9b72f0e51899bd0f1cbd8f15e4eaff9d8727de6`, followed by launcher correction
`ebf82fb` and runtime compatibility fixes `fa98d15`. These fixes changed no
historical source hashes, package locks, V1 implementation, verifier approvals,
or authenticated authority state. The September 9 readiness update changes
documentation only.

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
| macOS ARM64 portable, runtime compatibility fixes | 1,549 tests, no failures/errors, 44 skips; all 9 final CI-boundary tests also passed separately |
| fleet x86-64 portable, runtime compatibility fixes | 1,549 tests, no failures/errors, 52 skips |
| Final executor/discovery/CI-boundary regressions | All 67 completed without failures/errors on each host: 8 platform skips on macOS, 6 on fleet; includes the two CI relocation tests added after the full suites started |
| Installed package entry points, runtime fixes | Passed on macOS |
| Native Darwin V2, runtime fixes | 114 passed plus 1 actual ARM64 publication test; no skips |
| Historical Linux, compatible staged Python | 55 passed, no skips; repeated through the exact Make target using the new CI builder's PATH output |
| Final ARM64 V2 | 89 tests, no failures/errors, 2 x86-only skips; both subsequent framework smoke tests passed |
| Final live ARM64 qualification | All 8 passed, no skips; real operational corpus, isolated probes, persisted-configuration reconstruction, evidence export and archive verification |
| Protected CI Python relocation | Same ARM64 native and live gates passed with a GitHub-style absolute RUNPATH fixture, including after its original runtime prefix was moved offline |
| PostgreSQL/mTLS/process failover, runtime fixes | All 30 passed, no skips, against the real dedicated PostgreSQL database in the ARM VM |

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

## Runtime compatibility corrections

The initial ARM64 failure (82 passed, 1 failed, 2 skipped) and live accepted-case
failure were real execution failures, not waived tests. The correction adds:

- explicit, default-empty `runtime_list_paths`, granting directory enumeration
  separately from exact file reads. A native probe confirmed that a bound
  `encodings` file was readable while listing its parent returned `EACCES`.
  The new grants reveal descendant names but never grant recursive file reads,
  writes or execution. Directory identities survive persistence/reconstruction
  and are rechecked. Actual native tests deny unbound sibling and descendant
  contents, writes and execution while allowing listing and exact bound reads;
- `EACCES` for every denied `ioctl`, so CPython can use its supported `fcntl`
  close-on-exec fallback after target exec. No ioctl is allowed;
- read-only `prlimit64(pid=0, new_limit=NULL)` queries, required by libc's
  `getrlimit`. Resource mutations, explicit/foreign process queries and the
  legacy `setrlimit` syscall are denied. Compiled and Python targets verify
  the installed limits and negative controls; and
- the missing `__future__` import in the qualification discovery surface, with
  an AST regression checking imports against the actual qualification drivers.

Linux configuration profiles advance from `/2` to `/3`, and the private worker
wire schema advances to version 2. Old Linux V2 configurations/approvals are
not migrated or reissued. Capture and qualify a new exact configuration; never
hot-replace a running pinned deployment. V1, Darwin and research defaults are
unchanged. These tests remain authority-inert and do not establish complete
runtime closure or deployment approval.

The historical failures (52 passed, 3 errored) were caused by a private shared
Python installation whose configured LIBDIR excluded system libseccomp and the
ELF loader. `tools/build_historical_ci_python.sh` builds checksum-pinned CPython
3.14.7 with a normal `/usr` layout and no shared libpython, then installs using
`DESTDIR` into a new private task directory. It does not write to host `/usr`,
spoof sysconfig, change V1 source, or fabricate historical identities. The
exact hosted historical job now uses this reproducible staging recipe.

The protected CI copy also needed real ELF relocation: the
[upstream Python builder](https://github.com/actions/python-versions/blob/main/builders/ubuntu-python-builder.psm1)
embeds an absolute toolcache library path. The staging helper now rebases copied
ELF RUNPATH/absolute dependencies using `patchelf`, before any identities are
captured, and checks startup with an empty environment. An unpatched copy
demonstrably loaded libpython outside its copied prefix; the patched fixture
passed native and live tests with its original prefix unavailable. The native
CI jobs declare patchelf; local testing extracted it only into the dedicated
ARM VM's private task directory, with no fleet installation.

## Remaining verification gaps

These remain open after the experimental merge. Use the corresponding
[development test lanes](../../DEVELOPMENT_CHECKS.md) to establish the missing
platform evidence; retain the exact source/runtime identities and results.

1. **Fleet cannot supply the required native x86-64 V2 environment.** Its kernel
   exposes Landlock ABI 4; V2 requires ABI 6. Bubblewrap namespace setup is also
   denied, root systemd testing is unavailable, and the pinned legacy Lean
   layout is absent. Python or libseccomp installation cannot add a missing
   kernel ABI. Use an administrator-approved dedicated x86-64 VM/host with ABI
   6+, a protected Python 3.14 runtime, working Bubblewrap, and supervised root
   systemd tests. Do not upgrade/reboot the shared host or disable AppArmor as
   an incidental test step.
2. **The full platform matrix is not established.** Intel macOS and the
   remaining x86-64 Linux/Lean/solver lanes still need actual runs.
3. **Hosted CI remains unverified.** Hosted jobs did not execute during this
   verification campaign because of the previously observed account billing
   block; no paid retries were triggered. Local test results do not substitute
   for successful hosted jobs.

## Operational scope

Fleet needed no system dependency installation or sudo for the completed
portable, package, browser, and network checks. Python 3.14.7, pinned optional
packages, and Chromium were installed only into user-owned task directories
using the already available build dependencies. No model credentials or model
calls were needed. PostgreSQL testing used a fresh dedicated database in the
existing ARM VM, not a production database.

The earlier [live two-VM acceptance report](../acceptance/NETWORK_RUNTIME_LIVE_ACCEPTANCE.md)
remains evidence for its exact recorded campaign and source. These new tests
do not retroactively broaden that evidence or qualify a verifier deployment.
Detailed local logs, including failed setup attempts, are retained in the
ignored `runtime/upstream-verification-2026-09-07/` directory of the network
infrastructure worktree.
