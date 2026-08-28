# Locked Linux guest-image build (experimental V2)

`proofgraph.verifier_vm_image_build_v2` is the authority-inert construction
boundary for the Mac-hosted Linux verifier VM. It does not download packages,
approve a profile, qualify a host, or claim that an image has booted.

The canonical build spec binds:

- one exact native-architecture kernel;
- the checked-in PID-1 C source, one complete no-link static Zig toolchain,
  one expected static PID-1 executable, and a closed lifecycle contract;
- one exact static SquashFS packager;
- every directory and regular file in a no-link, no-xattr staged root tree;
- the exact command registry, guest bootstrap, environment manifest, and
  critical-file contents;
- the expected kernel, initramfs, and root-image bytes; and
- the Darwin/Linux native architecture pair and disabled device features.

The checked-in PID-1 source is
`guest_init/proofgraph_verifier_vm_init.c`. It mounts devtmpfs and the SquashFS
root read-only, mounts proc/sysfs for the closed guest, exhaustively requires
the fresh raw scratch device to contain only zero bytes, formats it as ext4 on
every boot, and mounts it `nodev,noexec,nosuid`. It creates a private `0700`
job root owned by uid/gid 65532, copies the locked bootstrap into scratch,
empties supplementary groups and every capability set (including bounding and
ambient), sets `no_new_privs`, and only then execs the one-shot guest agent.
The guest accepts exactly one virtio-socket connection. Network, directory
sharing, Rosetta, and snapshot resume remain absent.

PID 1 stays privileged only as the lifecycle supervisor. The formatter and
verifier are separate child processes; the verifier is chrooted into the
immutable guest root before privilege is dropped, inherits only descriptors
0/1/2, and PID 1 powers the VM off after it exits.

Run the local, read-only preflight with an absolute source directory:

```sh
PYTHONPATH=src python3 tools/build_proofgraph_verifier_vm_image.py preflight \
  --spec /absolute/build-spec.json \
  --source-directory /absolute/staged-inputs
```

The initramfs is deterministic uncompressed `newc` and needs no host packager:

```sh
PYTHONPATH=src python3 tools/build_proofgraph_verifier_vm_image.py \
  write-initramfs \
  --spec /absolute/build-spec.json \
  --source-directory /absolute/staged-inputs \
  --output /private/output/initramfs.cpio
```

The PID-1 compiler is never downloaded or invoked by this tool. Pre-stage the
complete, symlink-free static Zig toolchain captured by the build spec, then
emit its exact networkless compile plan:

```sh
PYTHONPATH=src python3 tools/build_proofgraph_verifier_vm_image.py plan-init \
  --spec /absolute/build-spec.json \
  --source-directory /absolute/staged-inputs \
  --work-directory /private/output/fresh-init-work \
  --output /private/output/proofgraph-verifier-init \
  --record-output /private/output/init-compile-plan-v2.json
```

The plan binds the reviewed source digest, complete toolchain-tree digest,
static compiler digest, target triple, flags, clean environment, allowed
read/write paths, expected output, and external network/filesystem isolation
requirements. The command writes the exact canonical plan record as a new
private read-only file. It has `execution_performed=false`; neither the planned
work directory nor executable is created. An operator must enforce that record
in a fresh isolated builder, normalize the resulting executable to the
recipe-bound mode, and re-stage and rehash the exact output before image
construction. Standard output is only a status summary and is not a substitute
for the canonical record.

Root-image construction deliberately emits a plan instead of executing it:

```sh
PYTHONPATH=src python3 tools/build_proofgraph_verifier_vm_image.py plan-root \
  --spec /absolute/build-spec.json \
  --source-directory /absolute/staged-inputs \
  --sort-file /private/output/root.sort \
  --output /private/output/root.squashfs \
  --record-output /private/output/root-assembly-plan-v2.json
```

The command writes the exact canonical plan record and materializes its exact
recipe-bound sort-file bytes as new private read-only files. The plan includes
the exact argv, clean environment, allowed read/write paths, and expected output
identity. An operator must run that command in a fresh Linux sandbox that
enforces both the declared filesystem view and no network. The root image is
not created by `plan-root`, and the build tool will not silently fall back to an
installed or dynamically linked packager. Standard output is only a status
summary and is not a substitute for either retained file. The sort file is
durably published first and the canonical plan record last; treat the plan
record as the completion marker and discard an orphan sort file after an
interrupted command.

After construction, `verify` rehashes all three launch artifacts. `manifest`
can then map their already-sealed identities into the existing inert
`LinuxVerifierVMImageManifest`; neither operation creates qualification or
authority.

The multi-record transitions use completion-record-last publication.
`enroll-candidate` durably publishes artifact verification and enrollment
support records before the request that binds them. `finalize` durably
publishes the final spec and initramfs before the final binding. Completion
bytes reserve the final name with `O_EXCL` at mode `0600`, are written, synced,
and read back through pinned descriptors, and lose their writable descriptor
before an independently opened read descriptor changes the mode to `0400`.
That one-way mode transition is the commit gate. Readers reject mode-`0600`
records, so the final pathname may exist while publication is incomplete but
cannot be mistaken for completion.

No handled or abrupt failure path unlinks, renames, links, overwrites, or
retracts any output name. A pre-gate failure intentionally preserves an
untrusted mode-`0600` residue. A failure at or after the mode gate preserves a
possibly committed mode-`0400` record and reports an ambiguous outcome that
requires independent replay. Support records are preserved as well. Operators
must retain the complete directory for diagnosis and retry only with fresh
paths; pathname cleanup is an explicit external recovery decision, never part
of publication error handling. Output parents therefore require reliable
`O_EXCL`, descriptor metadata operations, and durable file/directory sync
semantics. Darwin additionally requires an extended-ACL-free APFS boundary and
successful `F_FULLFSYNC`; FAT/exFAT and network filesystems without equivalent
guarantees are unsupported.

## Required live sealing step

The root image must first be booted as a non-authorizing candidate in the exact
Virtualization.framework device layout. That observation is needed to capture
the environment manifest and executor configuration because those records bind
runtime device/inode metadata. The observed manifest and resulting bootstrap
are then inputs to the final build spec and deterministic initramfs.

Still required before production use:

1. independently review the checked-in PID-1 source, pre-stage the exact
   static Zig toolchain, execute its compile plan in an isolated Linux
   builder, and obtain the static SquashFS packager at its declared digest;
2. run the network/filesystem-isolated Linux root-image plan;
3. perform the candidate metadata/configuration observation boot;
4. rebuild and verify the final initramfs and all launch artifacts;
5. boot the final image on each supported native Mac architecture; and
6. collect independent baseline qualification, exact host/toolchain observation,
   and ordinary failure/cleanup evidence; persist the exact deployment review;
   then issue one owner approval and enable it through authenticated V3 state.

Measured boot, immutable physical-host attestation, kernel-atomic aggregate
quotas, and exhaustive update/sleep/rollback/recovery exercises are optional
high-assurance evidence, not universal baseline prerequisites.

Until those steps happen, a valid offline recipe means only that construction
inputs and expected outputs are internally locked.

## Current evidence and limitations

Portable tests bind the C source digest to the image recipe and statically
check every lifecycle path, mount flag, formatter argument, blank-device loop,
bootstrap permission, privilege-drop step, descriptor-close step, child
boundary, and shutdown ordering. The source also compiles in network-disabled
Linux containers as static native ELF64 for aarch64 and x86_64 with no
`PT_INTERP` segment.

Those checks are not a Zig build, PID-1 execution test, VM boot, mount-policy
observation, capability observation, image qualification, deployment review,
owner approval, or authenticated state enablement. A production guest kernel
must still provide built-in virtio block, virtio-console/HVC for the fixed
`console=hvc0` contract, devtmpfs,
SquashFS, ext4, proc/sysfs, virtio-socket, Linux capabilities, `close_range`,
and power-off support. The exhaustive zero-byte scan is
deliberately fail-closed and its boot cost grows linearly with scratch size;
optimizing it requires equally strong host/guest freshness evidence instead
of sampling the disk.
