# Networked adaptive runtime: implementation outline

Status: experimental implementation checkpoint on
`feat/networked-elastic-collaboration`, based on `main` at `30b2756`. This is
not a production deployment, a multi-host correctness claim, or a new source
of mathematical authority.

This document records the earlier collaboration checkpoint. The subsequent
[opt-in network infrastructure](network-runtime-infrastructure.md) implements
its shared transactional backend, coordinator service and private enrollment
plumbing. See the [live two-VM acceptance record](../history/acceptance/NETWORK_RUNTIME_LIVE_ACCEPTANCE.md)
for the measured result and remaining physical-host/production limits.

The verifier-bringup integration in `dev/framework-performance` composes this
checkpoint through `46892aa` and raises the package floor from this branch's
declared Python 3.11 to Python 3.14, matching the qualified V2 runtime. The
upstream fixes cover selected core/research models; V2 slotted models still
fail construction on Python 3.11 and 3.12. Installing the composed build needs
Python 3.14 and does not authorize upgrading an existing campaign in place.
Its Linux and Darwin verifier candidates retain separate qualification,
review, and approval boundaries; research enrollment and recovery confer no
verifier authority.

## Baseline researched on `main`

The existing runtime already has the semantic protocol needed to move work
across a process or network boundary:

- the adaptive and research journals have one coordinator writer;
- a decision is durable before its work is published;
- canonical work and completion bundles bind all identities and byte digests;
- workers receive neither a journal nor a graph-derivation capability;
- worker outputs enter quarantine and are promoted only by coordinator import;
- completion is retained until coordinator import succeeds and acknowledgement
  follows that import;
- the private HTTP path supports mTLS, server-leaf pinning, worker-leaf pinning,
  bearer authentication, bounded parsing, and pull-based leases;
- the SQLite broker/control plane recovers membership, priorities, audits,
  idempotency receipts, leases, and completed work on one host; and
- the UI observes independent journal, broker, activity, and control views and
  labels that projection non-atomic and authority-inert.

The missing boundary is infrastructural, not mathematical. SQLite, the POSIX
coordinator lock, and the filesystem CAS are host-local. Static topology
assumes pre-provisioned worker credentials. The UI has no trusted physical-host
binding, and campaign steering does not provide immutable node-level intent.

## Invariants that remain fixed

1. Exactly one fenced coordinator writes the research/adaptive journals and
   performs derivation, promotion, terminal append, and completion
   acknowledgement.
2. Worker, transport, enrollment, storage, recovery, collaboration, and
   steering records have no mathematical authority.
3. A lease is an operational capability, not evidence. At-least-once execution
   and exact idempotent completion replay remain the delivery model.
4. Ordinary and quarantined objects remain disjoint namespaces. A shared object
   store must not collapse that trust boundary.
5. Recovery closes new claim and activation admission before integrity checks,
   pending-decision repair, and completed-work reconciliation.
6. Host attribution comes from a trusted enrollment/deployment binding. It is
   never inferred from a consumer label or worker-supplied activity text.
7. Steering never edits an immutable node, changes a live lease, or bypasses
   the coordinator policy. A pending steering proposal closes activation.

## Target deployment shape

```text
                         private HTTPS + mTLS
 external workers  <--------------------------------->  active coordinator
  cache + spool          claim / input / activity           |
  no authority           heartbeat / completion             |
                                                              +-- one journal writer
                                                              +-- recovery gate
                                                              +-- operator/UI API
                                  |                           |
                                  +---- shared object CAS ----+
                                  |     ordinary/quarantine
                                  +---- transactional state --+
                                        broker/control/fence
```

The object store holds immutable bytes. A shared transactional backend must
atomically arbitrate coordinator terms, control revision, claim generation,
lease ownership, completion state, and acknowledgement. Object-store writes
cannot replace those transactions.

## 1. Real network workers and shared durable storage

Outline:

1. Pin a secret-free deployment identity containing the HTTPS coordinator,
   server leaf, exploration/policy, worker/checker route, absolute deadline,
   and public broker/object-backend identities.
2. Extend that identity with trusted host and worker-bootstrap records. Keep
   paths, credentials, private keys, and campaign inventory out of canonical
   deployment material.
3. Assemble external `DistributedWorkerAgent` processes from owner-held TLS,
   bearer, executor, cache, and spool inputs. Reuse the existing lifecycle and
   durable completion replay protocol.
4. Replace filesystem object persistence with an S3-compatible immutable CAS
   using conditional create, digest revalidation, bounded reads, and strictly
   separate ordinary/quarantine prefixes.
5. Implement a network-transactional broker/control/ledger backend and a
   database-backed coordinator term fence. Preserve the current work and
   completion contracts while changing backend implementations.

Implemented in this checkpoint:

- `S3ContentAddressedStore`, with an SDK-neutral client protocol and a
  credential-free backend identity;
- canonical deployment -> host -> worker-bootstrap identity chaining; and
- an external adaptive worker factory that cross-checks installed host/runtime,
  enrollment, route, client certificate, endpoint, deadline, cache, and spool
  composition without receiving coordinator/journal handles.

Still required for a physical multi-host claim: the shared transactional
broker/ledger/fence, a deployed coordinator service using it, object-store IAM
policy tests, and a two-host fault/restart canary.

## 2. Authenticated elastic enrollment and coordinator recovery

Outline:

1. Let an authenticated operator create a one-use, expiring invitation bound
   to coordinator, host, principal, bootstrap digest, and a capability ceiling.
2. Accept a CSR only with proof of the invitation secret. Store only the
   secret digest; bind the request to the CSR and public-key digests.
3. Use an exactly idempotent certificate issuer. Persist the public certificate,
   request, and receipt together, then explicitly hand the secret-free join
   command and a separately delivered worker bearer into the control plane.
4. On coordinator acquisition, close admission, record the new term, validate
   journal/broker/control/object integrity, resolve retained pending decisions,
   import completed work, and only then open claims.
5. Move term acquisition and recovery audit to the shared transactional
   backend. Old-term lease traffic and coordinator writes must fail at the
   database comparison boundary, not merely in process memory.

Implemented in this checkpoint:

- canonical one-use enrollment invitations, requests, public certificates, and
  receipts;
- a process-safe SQLite enrollment registry with exact replay and an injectable
  issuer protocol; and
- an append-only recovery audit plus a closed-by-default recovery gate wired
  into the local adaptive launcher before worker claim admission. Recovery
  validates journal, broker, control, adaptive, and steering replay, resolves
  pending steering, and reconciles completions under the current fence.

Still required for an elastic/HA claim: authenticated invitation issuance API,
concrete CA integration, bearer delivery, rotation/revocation, certificate
status enforcement, shared leader election/term fencing, standby orchestration,
crash-consistent first-launch staging (the current local recovery gate begins
after `launch.json` is published), bounded whole-CAS integrity scanning, and
failover tests against a network database.

## 3. Host/worker collaboration and auditable steering

Outline:

1. Project coordinator -> trusted host -> enrolled principal -> authenticated
   consumer -> active action from explicit enrollment bindings plus bounded
   control, broker, and activity snapshots.
2. Show unattributed consumers/activity explicitly. Treat cross-principal
   consumer ambiguity and enrollment drift as integrity failures.
3. Expose only sanitized operational fields and continue to label cross-store
   views non-atomic and non-authoritative.
4. Represent node steering as an authenticated immutable proposal followed by
   a coordinator decision. Use expected revision, term binding, expiration,
   idempotency, and a complete audit projection.
5. Initially permit only defer, release, and priority changes for unactivated
   nodes. Do not mutate prompts or preempt work. A later prompt change, if
   needed, must create a new policy-checked successor/fork rather than rewrite
   an existing node.

Implemented in this checkpoint:

- strict trusted host bindings and a sanitized, library-level collaboration
  projector;
- an injectable and tested host/worker/consumer/action UI projection with
  explicit unavailable and unattributed states; and
- immutable fenced node-steering proposal/decision records whose replay-derived
  state drives ready-node selection and campaign priority. The UI API requires
  the existing least-privilege operator bearer and exposes bounded audit data.

Still required for an operator-ready service: persist and distribute host
bindings through the enrollment/deployment service, feed shared recovery and
storage health into the projection, wire trusted bindings into a shipped
launcher (the local launcher deliberately does not synthesize enrollment
facts), define remote UI authentication/session policy, and exercise steering
plus coordinator replacement in browser and multi-host fault tests.

## Upgrade and rollout boundary

This checkpoint does not support hot or rolling upgrades, mixed-version
coordinator/worker traffic, or general cross-version persistence, wire, or
projection migration. Crash recovery and version rollout are separate paths.
Retained in-flight work or replayable completions may be reconciled only by the
identical old build and campaign identity. For an upgrade, the old build must
close admission and either drain, import, and acknowledge that work or archive
it explicitly as unresolved before every old-version process stops. Validate
the archive, then start a fresh campaign under the new version; never import
old-campaign completions into it. Shared storage does not relax this
requirement, and safe coordinated version negotiation remains future work.

`ExperimentalResearchFleetSnapshot@2` adds the exact `campaign_digest` required
by trusted collaboration projection. Legacy `@1` snapshots are derived,
authority-inert observations and lack that binding. Do not infer it from a URL,
consumer label, activity text, or surrounding UI selection. Reject cached or
mixed-version `@1` input. This checkpoint has no trusted `@1`-to-`@2`
conversion tool: archive the old observation, and obtain trusted collaboration
views only from a fresh campaign created by the new version. Do not reopen an
old run with a new build merely to regenerate its projection.

## Next acceptance gates

- Two physical hosts complete distinct adaptive nodes through the private mTLS
  endpoint, with independent cache/spool roots and an S3-compatible CAS.
- Killing the active coordinator leaves claims closed until a shared-database
  successor advances the term, validates integrity, resolves pending records,
  and imports retained completions exactly once.
- Invitation replay, CSR substitution, capability escalation, revoked
  certificate use, stale-term traffic, object corruption, and backend
  partitioning all fail closed.
- The UI attributes hosts only through enrollment bindings, never exposes
  secrets/backend coordinates, and retains every accepted or rejected steering
  decision across coordinator replacement.
- Journal replay and final mathematical results remain byte-identical to the
  single-coordinator path.
