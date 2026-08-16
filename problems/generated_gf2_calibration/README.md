# Generated GF(2) calibration — phase 1

Status: source-only phase 1; no campaign approval, activation, evidence,
execution receipt, or closure exists.

The two 17-by-16 systems are deterministically derived from one private
32-byte seed.  `discover.py` receives only a staged instance file and an
operation limit.  It uses generic Gaussian elimination and writes either a
solution vector or an explicit row combination deriving `0 = 1`.

`calibration/private_oracle.json` is generator test data, not evidence.  It
must remain absent from every future producer and validator input layout.  The
reviewer-visible but producer-withheld `generation_commitment.json` commits to
the generator, seed, instances, expected polarities, and oracle certificate
digests without authorizing any mathematical result.  It must likewise never
be staged to the producer: these small certificates are not assumed to be
hiding merely because only their SHA-256 digests are present.

The primary and independent validators recheck the equations from first
principles and do not import the generator, producer, each other, or the
private oracle.  Operation-limit exhaustion exits with status 3 and creates no
candidate; it can only mean unresolved, never inconsistent.
