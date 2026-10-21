# Branch integration checks — October 21, 2026

Reviewed `feat/hourly-research-checkpoints` (`f794384`) and
`feat/closed-proof-reconstruction` (`0fce473`) against mainline `1d489ec`.
The latter contains the former. Historical research plans and screening
evidence remain dated material, not new experimental results.

The initial branch regression lane passed 173 offline tests. A real Linux
qualification then found a missing runtime dependency in the closed control:
mounting the Codex executable alone omitted `codex-code-mode-host`, so model
inference worked while command tools could not start. The integrated helper
mounts and fingerprints that exact sibling executable and refuses a missing
helper before starting the model. A trial that denied execution of the main
client also prevented its own filesystem helper from starting; that trial was
rejected. Native credential refresh is returned to an exclusive source login
on normal exit, with an advisory lease and source-change detection.
The initial integrated benchmark regression lane passed 178 tests, including
the shared-notebook process tests and credential/helper regressions. After the
shared-team startup correction below, the lane passed 180 tests.

A separate non-root portable run exercised 2,087 tests with 58 skips. Its nine
errors all came from historical-source fixtures: the source archive lacked Git
history. Supplying an exact local Git object database and rerunning both affected
modules passed all 19 tests. This is a corrected focused rerun, not a claim that
the original all-in-one invocation passed. The earlier root invocation also
encountered expected non-root fixture and pinned-host disk preconditions.

## Actual native checks

Ubuntu 26.04 x86_64; Codex 0.160.0; `gpt-6.1-sol` with `xhigh`; Python 3.14.4,
GCC 15.2, CaDiCaL 2.1.3 and Lean 4.32.2. These were unrelated tool probes, not
Steiner research and not scored benchmark time.

- Both the standalone closed control and a real adaptive worker successfully
  executed Python, compiled and ran C, solved a SAT fixture and checked a Lean
  proof. Both blocked Python HTTP, public sockets, DNS, HTTPS, curl and a
  subprocess's socket request.
- A benign host HTTP canary was reachable both from the host and from the
  trusted outer client boundary, but not from the model-launched commands.
  Successful real model calls establish that model-service connectivity remains.
- Trusted operator probes using the control's exact native command permission
  configuration confirmed that `/proc`, private client-state and control logs
  were denied, and an unmounted host sentinel was absent. These probes used no
  real credential contents and did not ask the model to violate its instructions.
- The closed control resumed the same native conversation. No hosted search
  events occurred. Saved draft versions `VERSION ONE` and `VERSION TWO` were
  retained by exact-byte checkpoints. Both arms produced final checkpoints.
- Earlier failed qualifications were retained: a host swap configuration
  mismatch before inference, the missing command helper, and the overbroad
  executable denial. They are not relabelled as successful runs.

Private raw receipts are in the operator archive under `closed-review-004`.
This establishes the tested Linux configuration, not native macOS closed-mode
support or every possible runtime closure. Requalify after client, host or
sandbox changes. The new Steiner campaign uses **open** research access for
both arms; it does not depend on a closed-resource scientific claim.

## Shared-team launch qualification

The first four-user launch check failed before model execution because the
minimal service PATH omitted `runuser` in `/usr/sbin`. The helper now resolves
that utility explicitly before starting the clock and retains a terminal
failure status if process creation fails. Runtime status no longer inherits
the preparation receipt's false `clock_started` or zero model-call field.
Regression tests cover the minimal PATH and launch failure. The initial frozen
tag is preserved; the corrected launch uses `benchmark-ready-2026-10-21-v2`.

The live team test also exposed mode-0600 temporary files being atomically
published into the shared notebook. Researchers identified and corrected this
themselves. The common team instructions now explain group-readable/writable
publication and setting permissions before a temporary-file rename.

The corrected five-minute live test passed: four distinct native conversations,
same-thread continuation for all four, Python/C/Lean checks, shared publications,
four private final reports and one team report. Every researcher completed its
write-up before the cutoff. This test used an unrelated engineering fixture;
no scored problem research or benchmark allowance was used.
