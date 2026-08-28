# Mac-hosted Linux verifier VM runner

This package is the host-side launch boundary for the experimental
production-candidate Mac profile. It uses Apple's Virtualization.framework directly. It configures
no network adapter and no host directory share, attaches the digest-bound base
disk read-only, creates a new bounded scratch disk for every invocation, and
uses one length-prefixed virtio-socket exchange with the guest agent.
The fixed `console=hvc0` boot contract is backed by exactly one virtio-console
serial port. Both directions use independently opened, nonblocking,
close-on-exec `/dev/null` handles: guest input observes EOF and guest console
output is discarded instead of accumulating in an undrained pipe or log file.

The runner cannot issue an approval or change authenticated authority state.
Its response remains untrusted material until the coordinator validates the
nonce, image/profile identity, guest execution record, and exact output bytes
through the reviewed-deployment, owner-approval, and V3 enabled-state chain.

Before guest-supplied JSON reaches a record model, the Python host boundary
enforces the wire byte ceiling, raw and decoded depth/item ceilings,
duplicate-key rejection, bounded integers, bounded finite wall-time floats,
and exact canonical re-encoding. Base64 fields that cannot fit their declared
decoded cap are rejected from encoded length before decoded allocation. The
qualification importer hashes every retained blob but JSON-decodes only the
small identity/lifecycle records selected by the report; large response and
archive blobs go directly to their bounded domain parsers.

Build and apply the virtualization entitlement locally with:

```sh
swift build --package-path tools/macos_verifier_vm -c release
codesign --force --sign - \
  --entitlements tools/macos_verifier_vm/VerifierVM.entitlements \
  tools/macos_verifier_vm/.build/release/proofgraph-verifier-vm
```

An ad-hoc signature is appropriate only for development. A production runner
must use an operator-reviewed signing identity and bind the signed executable's
exact bytes into its verifier profile.

`make check-macos-verifier-vm-runner` ad-hoc-signs the release test artifact,
verifies that signature, and requires its entitlement dictionary to contain
exactly `com.apple.security.virtualization = true`. This exercises development
packaging in both native Mac CI lanes; it is not production signing evidence
and does not substitute for the reviewed signing identity above.

The launch manifest is a per-run deployment binding, not the stable verifier
profile. It names exact absolute kernel, initial-ramdisk, and raw root-disk
paths with `sha256:` digests; a fresh scratch path and byte limit; an explicit
native Darwin-host/Linux-guest architecture pair (`arm64`/`aarch64` on Apple
Silicon); CPU and memory allocation; a fixed kernel command line and guest
port; private request/response paths; a wall timeout; and a response byte cap.
The guest image and agent are intentionally separate deliverables.

The runner opens every bound kernel, initramfs, and root-disk path with
`O_NOFOLLOW|O_CLOEXEC`, requires a single-link bounded regular file with a
trusted owner, hashes that same descriptor, and compares stable descriptor and
final named metadata. The Python adapter enforces the same single-link rule and
detects link-count drift without changing the existing deployment identity
schema. These checks close the descriptor-hash versus named-inode and
hardlink-alias boundary at identity capture. Virtualization.framework still
accepts file URLs rather than the descriptors
used for identity capture, so a production deployment must keep those URLs
under independently reviewed, immutable/root-controlled artifact custody.
Pre/post revalidation is not a claim that mutable same-user storage has become
immutable.

## Lifecycle guarantees and qualification tiers

The runner uses monotonic request and cleanup deadlines, serializes all
Virtualization.framework state/delegate access on the VM queue, closes a late
virtio-socket connection after a timed-out connection attempt, and requires a
positively confirmed VM stop. After successful host/VM execution it removes
and rechecks disposable scratch, then publishes the response and bound success
status. A thrown host/VM execution path preserves scratch because a
launchd-managed Virtualization.framework XPC service is outside the runner
process group. An ordinary guest verifier failure can still be a successfully
transported guest response and follows the normal stop/release/removal
protocol. The
Python host adapter gives that cleanup a separately identity-bound 12-second
grace. On the required dedicated non-root host account with matching
real/effective UIDs and a single-threaded operator, it
installs a hard inherited `RLIMIT_NPROC=0` before runner `exec`, supervises the
runner in its own process group, and requires contained runner-process absence,
scratch-image absence, canonical response/status validation, and
private-workspace cleanup before returning. If launch identity, contained
absence, or the clean VM lifecycle protocol is indeterminate, it fails and
preserves the workspace rather than deleting it. Do not delete or reuse that
workspace/scratch until an operator independently proves both complete
runner-process absence and release by the VZ XPC service, or safely
quiesces/reboots the dedicated host; use a fresh workspace for every
subsequent run.

Live baseline lifecycle evidence is collected by the fixed qualification run
from three naturally executable production-image transcripts: successful
request/confirmed stop, target wall-timeout cleanup, and ordinary verifier
process-failure cleanup. The archive retains the full requests, responses, lifecycle
case records, and report; a digest alone is insufficient.

Start failure/timeout, connect failure/timeout and late-close, guest crash, and
response corruption remain portable runner/adapter regressions or optional
live-fault exercises using a separately reviewed fault image/helper. They are
not baseline gates for an immutable healthy production image. Host sleep,
update/rollback, and power-loss recovery are likewise optional high-assurance
checks. Portable tests and synthetic fixtures explicitly cannot set live-image
qualification fields.

The macOS CI lanes compile and test the Swift runner natively on Apple Silicon
and Intel, but they do not contain a reviewed guest image and therefore do not
boot or qualify a verifier VM. Only
`run_and_export_mac_hosted_linux_vm_qualification_evidence_v2` with the exact
unpatched adapter and reviewed final artifacts can emit the live lifecycle
input accepted by deployment review.

An optional live-fault exercise must still invoke the unchanged production
command contract:

```sh
proofgraph-verifier-vm run /absolute/private/launch-manifest.json
```

It must use canonical launch/request bytes and a separately content-addressed,
reviewed fault image/bootstrap whose declared behavior supplies the trigger
(for example, never listening on the guest port, connecting after the bounded
deadline, exiting the guest, or emitting a malformed frame). Ambient
environment switches and hidden production-runner fault hooks are forbidden.
Until a collector retains that exact fault-image identity, launch manifest,
runner status, trigger/observation bytes, confirmed termination, and residual
checks, the corresponding optional case remains unqualified. A nonzero command
alone or caller-supplied booleans are not live-fault evidence.
