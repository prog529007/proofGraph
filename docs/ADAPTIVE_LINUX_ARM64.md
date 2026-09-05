# Explicit ARM64 Linux adaptive-worker profile

`--linux-profile linux-arm64` selects the experimental native AArch64 adaptive
worker. The default remains `linux-x86_64`; selecting the ARM profile on macOS,
an x86 kernel, or a translated Python process fails before runtime discovery.
This profile is for research execution and grants no verifier authority.

## Scope

The profile binds Linux/AArch64 and ELF64 little-endian machine identity into
the worker runtime. Python, Codex, Bubblewrap, Bash, CaDiCaL, Lean/Lake, systemd
tools, GCC/G++, compiler helpers, and linker/runtime inputs must match the
selected architecture. Compiler output is checked as well as the compiler
executable, so a native cross-compiler cannot silently create foreign output.
The guard rechecks the native profile and compiler runtime before and after
each attempt. A different architecture therefore cannot resume a campaign
under its retained worker identity.

ARM uses its own GCC-runtime profile and dynamic loader. The Lean interposer
uses the exact selected native GCC and a separate ARM runtime directory. The
existing core x86 verifier sandbox and Verifier V2 admission remain unchanged.

The ARM worker exposes the exact Codex executable read-only at its original
file path and at `/proofgraph-runtime/codex-linux-sandbox`. This supports both
Bubblewrap's absolute-path and PATH-based helper launches without accessing
the temporary alias under the denied credential/state directory. Only that
same executable file is additionally readable, not its package directory;
the credential/state directory and `/proc` remain denied to model commands.

This does not implement external-worker orchestration, network enrollment,
shared coordinator fencing, or multi-host failover. The shipped adaptive
launcher still runs one coordinator and loopback workers on one managed host.

## Guest requirements

Use a normal ARM64 Linux VM with its own writable Linux disk, native Python
3.14+ for the launcher, systemd as the system manager, cgroup v2 memory/pids
controllers, and working Bubblewrap user/mount/PID/network namespaces. Install native GCC/G++,
CaDiCaL, Bash, the native Linux ARM64 Codex package (including bundled outer
Bubblewrap), and the repository's pinned Lean toolchain. Keep the production
Lean installation at the documented `/root/.elan` layout; alternate complete
Lean installations are not covered by the small fixture-root path.

The standard one-node scope still needs 28 GiB currently available guest RAM
and 8 GiB free guest swap. Deliberately smaller node limits are supported by
the existing resource flags; the VM must honor their actual aggregate limits.
Run state, compiler runtimes, and credentials belong on the guest's disk,
outside Mac shared-folder mounts. Use the Mac as the browser/SSH client.

On Ubuntu 24.04, install the signed Bubblewrap AppArmor profile described in
`DEVELOPMENT_CHECKS.md`; do not disable host-wide user-namespace restrictions.

## Credential-free kernel and compiler gate

From this checkout inside the ARM guest:

```sh
PYTHONPATH=src python3 -B tools/check_adaptive_linux_runtime.py \
  --profile linux-arm64 --require-systemd
PROOFGRAPH_REQUIRE_ADAPTIVE_SYSTEMD=1 make check-adaptive-linux-arm64
```

Run these commands as root when checking systemd scopes. Missing native tools,
namespace controls, or requested scope controls cause failure. The probe
compiles and executes C/C++, verifies native output ELF headers, tests declared
read/write permissions and symlink escape denial, and tries a confirmed host
listener from an isolated network namespace. The optional systemd check reads
back memory/pids limits and confirms child processes inherit the same scope.
It does not invoke Codex or a model. The report lists its untested boundaries.

CI runs these kernel/compiler checks on both x86-64 and ARM64 with systemd
required. A separate ARM64 job installs pinned Codex CLI 0.153.3 and the pinned
Lean toolchain, then runs the actual worker preflight with an empty auth
fixture. That job exercises nested sandbox execution without model requests;
it does not establish that a real account can run a live campaign. The launcher
uses Python 3.14; the worker explicitly selects `/usr/bin/python3`, whose
standard library and shared-library dependencies live in the declared system
runtime mounts. This avoids selecting setup-python's separate tool-cache
interpreter without its complete library tree.

The matching x86 regression target is `make check-adaptive-linux-x86_64`.
These focused targets do not broaden the historical `linux-sandbox` doctor
profile: that profile describes a different, x86-only verifier boundary.

For local kernel/namespace debugging, the Dockerfile under
`tools/adaptive_linux_tests` provides a native ARM Linux test image. Bubblewrap
inside Docker needs appropriate namespace permissions. This container is not
a systemd-booted VM and cannot satisfy `--require-systemd` by itself.

## Actual worker preflight and fresh run

With the native Codex/Lean toolchain installed, use the preflight below.
Here `python3` must be the native Python 3.14+ launcher interpreter. The
explicit `--python /usr/bin/python3` selects the system interpreter for model
commands; it may be an older supported system Python. Custom-prefix worker
Python installations are not automatically supplied with their library tree.

```sh
PYTHONPATH=src python3 -B -m proofgraph_research.adaptive_local \
  --linux-profile linux-arm64 \
  --python /usr/bin/python3 \
  --run-root /root/proofgraph-runs/arm64-preflight \
  --preflight-only
```

Preflight captures the real runtime, checks resource admission, prepares or
revalidates the identity-bound Lean interposer, and executes the nested Codex
sandbox canary. The ARM canary compiles/runs C/C++, executes the bound Python
with isolated imports including SSL, SQLite, and compression, solves a tiny
CaDiCaL SAT fixture, checks a Lean theorem and Lake, and checks that `/proc`
and the owner auth file remain unreadable from model commands. It makes no
model request and does not create a campaign run root, but may build the
retained Lean launcher runtime. Its successful JSON
report is operational evidence only; retain it with the exact source commit.

Then start a fresh campaign with the same profile and resource flags:

```sh
PYTHONPATH=src python3 -B -m proofgraph_research.adaptive_local \
  --linux-profile linux-arm64 \
  --python /usr/bin/python3 \
  --run-root /root/proofgraph-runs/arm64-canary-001 \
  --problem /root/problems/canary.txt
```

A live campaign additionally requires authenticated Codex connectivity and its
normal model budget. Keep all processes on the identical build and runtime.
Existing runs must continue on their old checkout; do not use this branch to
resume or convert an old campaign. A kernel/compiler gate is not a live-model
campaign, and neither establishes physical multi-host recovery.
