# Network runtime infrastructure (experimental)

For current installation and complete Linux/macOS campaign commands, start
with [Run a networked discovery campaign](../NETWORK_CAMPAIGNS.md). The sections
below retain the infrastructure design and historical acceptance evidence.
Mainline now supports native Linux and macOS research workers; the original
live acceptance result below used Linux workers and does not establish a live
mixed-platform campaign on the latest build.

This opt-in research prototype was developed on
`feat/networked-runtime-infrastructure`, extending the composed
`dev/framework-performance` work through `3cc7737` and the tested ARM64 branch
through `d1de35f`. It does not migrate local runs or change their launcher.
A bounded live-model campaign on two independently qualified ARM64 Linux VMs
passed on September 6, 2026, including late enrollment and coordinator failover.
Both VMs ran on one physical Mac with one active research node at a time. This
is not production HA qualification. See the
[live acceptance record](../history/acceptance/NETWORK_RUNTIME_LIVE_ACCEPTANCE.md).

A subsequent [concurrent two-VM canary on main](../history/acceptance/NETWORK_RUNTIME_CONCURRENT_ACCEPTANCE.md)
passed on September 9 at `6fa3ab0`: both live child workers continued through
coordinator SIGKILL, standby recovery took 8.359 seconds under an eight-second
lease, and all three work items completed once. This retains the same
physical-host and production-scale limitations.

A [Mac Studio / fleet-catalyst test](../history/acceptance/NETWORK_RUNTIME_FLEET_ACCEPTANCE.md) then
passed on the same main head: disconnecting fleet's test transport triggered
Mac standby takeover in 6.167 seconds, both live helpers continued, and the
reconnected fleet process remained fenced. All three work items completed once.
Both Linux workers and PostgreSQL remained on the Mac. This qualifies the bounded
cross-machine coordinator partition, not whole-host shutdown or database HA.

The [merge verification report](../history/development/NETWORK_RUNTIME_MERGE_VERIFICATION.md) records
readiness to merge as experimental/research code, the subsequent runtime
compatibility fixes, passing local checks, and outstanding platform and hosted
CI verification. Existing Linux V2 configurations require fresh qualification
after the profile/schema changes; merging does not approve a verifier deployment.

## Deployment boundary

PostgreSQL owns coordinator terms, journals, broker/control/enrollment state,
and both ordinary and quarantined content-addressed objects. Each operation
restores bounded SQLite images into a private temporary directory, uses the
existing validators, and commits new images and object bytes in one fenced
PostgreSQL transaction. No SQLite file is shared between machines. The server
must not acknowledge a response before that transaction commits.

A database-clock lease and row lock serialize each deployment. Standbys may
acquire only an expired/released term and must replay integrity checks and
completion recovery before admitting work. PostgreSQL itself is a single
durable dependency; this is not database high availability. The coarse image
backend is intended for small research campaigns (64 MiB aggregate state,
16 MiB per object), not production throughput.

Coordinators hold database credentials, operator credentials, an enrollment
seed, and a private certificate issuer. Workers receive none of these. An
operator authorizes a host, runtime identity, route and principal through a
short-lived, single-use invitation. The worker submits a public Ed25519 CSR;
the issuer binds its certificate to the authorized request. Repeating the
same request recovers the same certificate and bearer after a lost response.
Revocation is retained and checked on every worker request, including
activation and completion replay.

Network workers qualify their native Linux or macOS adaptive execution profile locally.
Coordinators use its exact public tool declarations without requiring those
executables on the coordinator host. Declaration-only toolchains cannot create
a live worker. Endpoint failover is restricted to owner-configured HTTPS
origins with the same logical coordinator and certificate pin. The stable
primary identity remains the worker completion-outbox binding.

## Validation checklist

- [x] Real PostgreSQL atomic rollback, contention, expiry, image replay, CAS corruption tests.
- [x] Real Ed25519 CSR binding and deterministic certificate issuance tests.
- [x] Authenticated enrollment, activation, revocation and replay through HTTPS.
- [x] No HTTP success acknowledgement after a failed database commit.
- [x] Adaptive journal/broker/control/recovery composition against PostgreSQL.
- [x] Kill active coordinator; standby recovers; retained worker completion imports once.
- [x] Worker endpoint failover and cross-host fixture canary (Mac coordinator/Linux worker).
- [x] Optional-dependency CI job with mandatory PostgreSQL integration tests, executed locally on Mac and Linux.
- [x] Existing collaboration UI and authenticated, replayable steering over shared state.
- [x] Owner commands and worker profile/enrollment commands exercised.
- [x] Live three-node model campaign with independently qualified workers on two Linux VMs, one active node at a time.
- [x] Two concurrent live child workers on main, coordinator SIGKILL, unchanged worker processes, checked checkpoint handoff, and independent completion/state replay.
- [x] Coordinator partition across Mac Studio and fleet-catalyst during concurrent execution; Mac takeover and authenticated denial of the reconnected old leader.
- [ ] Database outage/restore qualification, long-running load tests, hosted GitHub CI.

Database transaction and locking semantics follow the
[Psycopg transaction documentation](https://www.psycopg.org/psycopg3/docs/basic/transactions.html)
and [PostgreSQL locking documentation](https://www.postgresql.org/docs/current/explicit-locking.html).
Remote database connections require `sslmode=verify-full`. The explicit
insecure-loopback test option is only for an owner-controlled local socket or
SSH tunnel, not an unencrypted network database.

## Owner deployment

Install the same source version on coordinators and workers with Python 3.14+:

```sh
python3 -m pip install '.[network-runtime]'
proofgraph-network --help
```

PostgreSQL 16 was tested. Provision a database and a dedicated owner role that
can create its tables, not a superuser. Keep its libpq connection string in a
0600 file. Use `host=... dbname=... user=... password=... sslmode=verify-full
sslrootcert=...`; the root certificate and hostname must validate. Database
passwords never appear in CLI arguments, public records, worker bundles or UI.
Protect backups, monitor disk use, and set deployment-specific database quotas.
Restrict the APIs to a private network/VPN and firewall. The bounded listener
is not a public-internet DoS defense and has no distributed per-client rate
limiter. Operators, database administrators and approved host runtimes are
trusted; this is not hardware-backed worker attestation.
Existing S3 adapters remain available elsewhere; this profile stores CAS bytes
in PostgreSQL and does not require S3 or MinIO.

On each worker, create a private state directory and a 0600 JSON array
of the existing adaptive launcher's native options. For ARM64 select
`--linux-profile linux-arm64` explicitly, the pinned tools, the worker's account
auth home, and finite memory/process limits appropriate for that host. See
[the ARM64 profile](../platforms/ADAPTIVE_LINUX_ARM64.md). For example, the array may contain
`["--linux-profile","linux-arm64","--codex","/qualified/bin/codex", ...]`.
This is an argument array, not executable Python or an arbitrary factory.

```sh
proofgraph-network profile --state-root /private/worker-state \
  --live-options /private/live-options.json --output /private/worker-profile.json
```

This runs native containment/compiler/Lean preflight without a model call.
Its public output binds the exact worker implementation and tools, runtime and
native host identity. Copy it to the owner for approval. It is an operator
declaration, not remote attestation. Qualify each host; do not clone machine IDs.
The default deployment approves one exact execution profile, including
installation/auth-home paths. A new deployment can approve up to eight profiles
and assign successor kinds with `--node-worker-profile KIND=PROFILE_PATH`, or use
`--routing-plan PATH` for weighted pools, checkpoint contracts and bounded retries;
see [multiple worker profiles](../platforms/NETWORK_RUNTIME_WORKER_PROFILES.md). Each worker
still qualifies and advertises only its own exact profile. Native Mac workers
use `--worker-platform darwin-arm64` or `darwin-x86_64`; they do not execute a
Linux worker profile. See the current [campaign guide](../NETWORK_CAMPAIGNS.md).

Create a fresh short-lived development CA and a bounded run. All referenced
input files must be private regular files, owned by the invoking user. Paths
below are illustrative and must refer to real owner-controlled locations.

```sh
proofgraph-network pki --directory /private/pki \
  --server-name coordinator-a.example --server-name coordinator-b.example
proofgraph-network create-owner --owner-root /private/network-owner \
  --worker-profile /private/worker-profile.json --problem /private/problem.txt \
  --pki-root /private/pki --dsn-file /private/postgres-dsn \
  --namespace research-canary-001 --coordinator-id research-canary-001 \
  --worker-url https://coordinator-a.example:8443 \
  --operator-url https://coordinator-a.example:8444 \
  --max-nodes 3 --max-depth 1 --max-concurrent 1 --max-children 2 \
  --node-wall-time-ms 300000 --node-tool-calls 32 --node-search-events 1 \
  --node-output-bytes 1048576 --run-wall-time-ms 960000
proofgraph-network serve --owner-root /private/network-owner \
  --bind-host 0.0.0.0 --worker-port 8443 --operator-port 8444 --ui-port 8765
```

`create-owner` refuses an existing directory. If interrupted after creating
its files, `initialize-store --owner-root ...` retries database initialization
only; it does not reset terms, extend the deadline or erase state. The explicit
`--allow-loopback-database` flag is needed on both creation and serving only
for a private localhost/SSH-tunnel test database without database TLS.

Securely provision the same owner configuration, signing key, server key,
operator token and enrollment seed to the standby. Database connection files
may differ by host but must point to the same database/namespace. Start the
same `serve` command there on its own listening address. The logical coordinator
identity, certificate pin, source digest and absolute deadline must match.
The default coordinator lease is 30 seconds; a crashed leader is replaced
after expiry plus polling/recovery time. Database outages close admission;
expired coordinators cannot renew themselves into authority.

Worker leases last 120 seconds. This profile alone permits a recovered
coordinator to service a prior-term worker credential whose durable work ID,
consumer, generation and secret are still exact and unexpired. Inputs,
heartbeats and completion replay can continue. Future-term, expired,
reassigned, revoked and mismatched credentials fail closed. The existing local
service keeps strict same-epoch behavior by default. A partition longer than
the worker lease may cause re-execution under a new generation; no claim of
exactly-once model invocation is made.

## Enrollment, failover and operation

For each standby, prepare a canonical `StaticCoordinatorEndpoint` JSON file
by copying `operator-endpoint.json` and changing only `base_url` to the standby
operator origin. Make a corresponding worker endpoint from the deployment's
worker endpoint. Keep coordinator ID, identity digest and certificate pin
unchanged. No redirect, DNS discovery or worker-supplied origin is accepted.

```sh
proofgraph-network invite --owner-root /private/network-owner \
  --worker-profile /private/worker-profile.json --bundle /private/join-worker-a \
  --host-id linux-host-a --host-label 'Linux worker host A' --principal-id worker-a \
  --capacity 1 --alternate-endpoint /private/standby-operator.json \
  --worker-alternate-endpoint /private/standby-worker.json
```

An invitation lasts at most ten minutes, within the unchanged run deadline.
The bundle is persisted before registration. A lost registration response can
be retried with `register-invite --owner-root ... --bundle ...`. Transfer only
this private bundle to the worker, not the owner directory. It contains the
invitation token, public deployment/profile/host bindings and CA certificate,
but no signing key, operator token, enrollment seed or database credential.

On the approved worker:

```sh
proofgraph-network enroll --bundle /private/join-worker-a --state-root /private/worker-state
proofgraph-network worker --bundle /private/join-worker-a --state-root /private/worker-state \
  --live-options /private/live-options.json --max-completed 3
```

The worker creates its own Ed25519 private key and persists the exact CSR
request before sending it. Repeating `enroll` recovers identical credentials;
it cannot consume an invitation with another key. The live command requalifies
and compares the installed profile before acquiring work. Only the worker's
qualified sandbox receives account authentication. One process owns each state
directory; its cache, pending/acknowledged/quarantined completion outbox, and
private credentials remain local. Preserve that directory across restarts.
Workers rotate only to configured, equivalently pinned endpoints after a
retryable transport failure, including socket timeouts, disconnections and
truncated responses; ambiguous POST replay remains the outbox's job.

`proofgraph-network status --owner-root ... --alternate-endpoint ...` returns
bounded operational status, host bindings, revocations, control state and
recovery/steering audits. `request --action revoke --request-file ...` accepts
a canonical `DistributedControlRequest` carrying `DrainWorkerCommand`, the
current epoch/revision and a bounded request window. It durably records the
operator action and immediately denies subsequent traffic for that principal,
including activation, heartbeats and completion. It does not terminate an
already running OS process. Rotate a worker by enrolling a new principal and
revoking the old one; hot CA/key/source upgrades are deliberately unsupported.

The optional UI binds only `127.0.0.1`, even when HTTPS APIs bind remotely.
Open it locally or over a private SSH tunnel. It uses the existing exploration,
fleet and collaboration views with operator-approved host attribution. Steering
uses the existing authenticated UI, immutable proposals/decisions and exact
replay. The UI's generic enrollment/control POST is disabled: use the dedicated
network operator API for enrollment and immediate revocation. Activity reports
are optional, authority-inert sidecars; absent reports are not evidence of a
worker failure. All of these views remain research observations, not proof
closure or mathematical authority.

## Tests and measured scope (September 6, 2026)

This section records the original infrastructure and live-campaign checks.
For the subsequent runtime fixes and September 8 verification results, see the
[merge verification report](../history/development/NETWORK_RUNTIME_MERGE_VERIFICATION.md).

The mandatory local CI entry point is:

```sh
PROOFGRAPH_NETWORK_TEST_DSN_FILE=/private/test-dsn make check-network-runtime
```

It refuses to pass with absent dependencies, missing PostgreSQL or skipped
tests. `.github/workflows/network-runtime.yml` supplies a fresh PostgreSQL 16
service and optional dependencies, without model/account credentials.

- The new target passed all 30 tests on both Mac and ARM64 Linux, with no skips.
  Timeout/disconnection and payload-size faults are explicitly injected; the
  PostgreSQL, certificate, HTTPS, enrollment and killed-process paths are real.
- `make check-portable` passed: 1,502 tests ran, 1,461 passed and 41 skipped.
  Skips cover native/VM-specific qualification targets, unavailable OS or
  filesystem primitives, and the optional solver probe.
  The full suite was rerun after the live campaign on source commit `4254816`
  with the same result (694.973 seconds, zero failures).
- 123 selected existing transport, fencing, control, enrollment, recovery,
  collaboration, adaptive-network, Codex and worker/outbox regressions passed
  on Mac after the final transport change.
- Installed-package entry-point CI passed, including `proofgraph-network
  --help` in a wheel install without the optional network dependencies.
- The ARM64 adaptive CI target ran 170 tests: 169 passed and one default-path
  Codex discovery test skipped. The actual explicitly configured network
  `profile` command passed native containment/compiler/Lean preflight.
- A real Mac active coordinator, Linux standby and Linux worker used PostgreSQL
  in the VM, private SSH transport and actual pinned mTLS. The owner registered
  an invitation through HTTPS; the worker enrolled and activated. SIGKILL of the
  Mac coordinator during fixture execution led to Linux epoch 2 recovery,
  one checked completion, one adaptive terminal and retained host attribution.
  Revocation then committed on the replacement. Three fresh bounded cases
  passed; case 003 used the final implementation. This used one Linux worker
  host and a deterministic fixture executor, zero model calls—not two physical
  worker hosts, a live Lean proof, database failover or a production load test.
- A subsequent live-model campaign on infrastructure commit `4254816` used
  two independently qualified ARM64 Linux VMs. The first worker completed the
  root; the second enrolled with successor work pending and completed both
  children. The Mac coordinator was killed during its critic execution, and
  the Linux standby recovered in 8.169 seconds under an eight-second lease.
  All three work items had one delivery and one acknowledged completion.
  Actual Lean checking, restored checkpoint bytes, authenticated steering
  replay, host attribution, retained revocation, and empty pending/quarantine
  outboxes passed independent checks. Observer-script errors required clean
  coordinator restarts, but no production changes, model retries, manual
  result imports, or deadline extension. See the
  [full scope and retained evidence](../history/acceptance/NETWORK_RUNTIME_LIVE_ACCEPTANCE.md).

Cross-host evidence and replay material are ignored local artifacts under
`runtime/cross-host-003/` (earlier cases 001 and 002 are also retained).
Its `events.jsonl` and `final-status.json` are public
operational evidence; its owner/PKI/bundle directories contain private test
credentials and must not be published. The guest snapshot is separate from
the previous successful live canary's unchanged source and retained runs.
The final code identity for this measurement is
`sha256:4bd52c09fdbf703e832a930a795589dd473ea0dc5692b4a51db49d0b797ff5e3`.

The combined live campaign's evidence is retained separately under
`runtime/live-multihost-002/`; its private owner/PKI/bundle directories must
also not be published. The next qualification steps are concurrent live
workers, separate physical hosts, long network partitions, database
outage/restore, and sustained load. These results are local CI runs, not a
hosted GitHub Actions result.
The prior three-node ARM64 canary predates this infrastructure and is not used
as evidence for the new combined topology.
