# Durable distributed control checkpoint

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

Status: implemented POC boundary for one fenced coordinator on one managed VM.

This checkpoint makes operational membership, campaign steering, control
audits, and idempotency receipts restart-safe. It deliberately does not turn
the control plane into a mathematically authoritative journal or an HA
service.

## Recommended long-run wiring

The broker and control plane must receive the same SQLite path:

```python
database = runtime_root / "broker-and-control.sqlite3"
broker = ExperimentalSQLiteResearchBroker(database, object_store)
control = ExperimentalDistributedControlPlane(
    coordinator_id=topology.coordinator.coordinator_id,
    fence=fence,
    operator_credentials=operator_credentials,
    static_enrollments=topology.workers,
    static_worker_credentials=worker_tokens,
    campaign_digests=topology.campaign_digests,
    database_path=database,
)
```

`FencedBrokerService` rejects a durable control plane paired with another
database. The SQLite broker's durable claim method reads the worker state and
active campaign priorities and performs the pending-to-leased mutation under
one `BEGIN IMMEDIATE` transaction. Therefore:

- a pause that commits before a claim prevents that claim;
- a drain request that commits before a claim prevents that worker's claim;
- a claim that commits first remains a valid pre-pause/pre-drain lease and can
  finish normally;
- existing leases are not preempted.

The older snapshot-controlled claim method remains for in-memory tests and
small local rehearsals. A long unattended run should use the shared durable
path.

## Persisted material

One accepted control revision transactionally persists:

- the bounded worker projection and SHA-256 worker credential digests;
- campaign active/paused state and priority;
- one canonical, digest-bound control audit;
- one canonical, digest-bound idempotency receipt; and
- the new global control revision.

Plaintext operator and worker bearer credentials are never written to this
registry. The public operator configuration plus its bearer digests is itself
digest-bound. Startup fails closed if operator credentials/scopes, static
enrollments, static worker credential digests, coordinator identity, or the
campaign set differs. Dynamic enrollments and their lifecycle states are
restored from SQLite.

Exact retries survive both process restart and coordinator-epoch advancement:
after authenticating the actor, an identical actor/key/request triple returns
the byte-identical prior receipt without advancing the revision. Reusing a key
for another request remains a conflict.

## Restart procedure

1. Stop or establish that the prior coordinator process is dead.
2. Acquire `CoordinatorFence`; this advances its durable epoch.
3. Open the SQLite broker and the control plane on the same database.
4. Supply the exact frozen topology and credential configuration.
5. Run `broker.check_integrity()` and `control.check_durable_integrity()`.
6. Only then expose the private-mTLS worker service and operator UI.

The order of steps 3's two opens is irrelevant. The broker recognizes the
control tables as a fixed extension, and the control registry ignores the
broker's fixed tables. A static worker retained as `drain_requested` or
`drained` is reconciled without silently becoming active again.

## Tested failure boundaries

Focused tests cover:

- dynamic join/activation, campaign pause, audits, and exact receipt replay
  across a new coordinator epoch;
- rejection of changed operator and campaign configuration;
- canonical audit tampering detected on reopen;
- completed pause and drain decisions honored inside lease arbitration;
- control-first and broker-first schema initialization/reopen;
- service rejection when broker and control name different databases.

## Explicit POC limits

- One live control-plane object is expected per fenced coordinator process.
- SQLite is a single-host arbitration point; this is not multi-writer HA or a
  network-filesystem design.
- There is no schema migration, automatic backup, credential rotation,
  revocation list, or disaster-recovery automation.
- Operator reconfiguration requires a deliberately new registry/campaign
  setup; it cannot happen silently during recovery.
- Audits retain the existing bounded POC maximum of 16,384 accepted control
  transitions.
- Control records remain operational and authority-inert. They cannot add a
  proof node, validate evidence, or change theorem status.

These limits are appropriate for the first long-running managed-VM campaign.
HA, online credential lifecycle, and remote database adapters should be driven
by evidence from that campaign rather than added to this checkpoint.
