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
The final merged benchmark regression lane passed 178 tests, including the
new shared-notebook process tests and credential/helper regressions.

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
