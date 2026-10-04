# Single-host campaign archive and replay gate

Historical record. Commands, readiness statements and priorities below describe
the recorded implementation or experiment, not current operating instructions.
Use the [documentation index](../../README.md) and
[current architecture](../../ARCHITECTURE.md) for today's framework.

`proofgraph_research.distributed_archive` provides a bounded recovery gate for
the pinned single-VM theorem campaign. It is an expanded directory snapshot,
not a backup platform, service, retention policy, high-availability design, or
multi-host consistency protocol.

The source surface is fixed by the validated public launch manifest. The gate
captures online SQLite backups of the authority ledger and broker/control
database, optional known SQLite sidecars, and an exact copy of every published
ordinary and quarantined CAS object. It also retains the canonical public
`launch-manifest.json` and `topology.json`. There is no generic attachment or
run-directory traversal API, so runtime secrets, the external model auth file,
TLS private keys, worker spools/caches, and arbitrary files cannot enter the
archive through this module.

## Operator sequence

Pause new campaign mutations and drain in-flight work when a cross-database
application checkpoint is required. SQLite's online backup gives a consistent
snapshot of each individual database while its owning process remains open,
but separate SQLite files cannot be captured in one atomic transaction.

Capture a clean source identity and create the archive:

```python
from proofgraph_research.distributed_archive import (
    capture_git_identity,
    create_campaign_archive,
)

git_identity = capture_git_identity("/root/proofgraph")
manifest = create_campaign_archive(
    "/root/proofgraph-runs/theorem-campaign-a",
    "/srv/proofgraph-archives/theorem-campaign-a",
    git_identity=git_identity,
)
archive_identity = manifest.manifest_digest  # retain outside the archive
```

Creation stages without overwriting an existing destination. Before publishing
the destination, it verifies the canonical manifest, every digest and size,
SQLite integrity and foreign keys, the exact directory inventory, CAS
path/content identities, and launch/topology campaign bindings. It then copies
the staged archive to a disjoint temporary restore, reopens every database and
both CAS namespaces, and publishes only after that drill succeeds.

An operator can repeat the independent drill later:

```python
from proofgraph_research.distributed_archive import restore_campaign_archive

report = restore_campaign_archive(
    "/srv/proofgraph-archives/theorem-campaign-a",
    "/srv/proofgraph-restore-drills/theorem-campaign-a",
    expected_manifest_digest=archive_identity,
)
```

The restored tree is normalized as `sqlite/`, `cas/`, and `public/`; it is not
a runnable replacement for the original absolute launch layout. Restarting
coordinator or worker processes, restoring credentials, and selecting a new
coordinator epoch remain explicit operator work outside this POC gate.

## Failure boundary

The manifest contains only schema/profile, campaign digests, Git commit/tree
IDs, and sorted relative file records with SHA-256 and byte size. Verification
rejects noncanonical JSON, missing or extra files/directories, unknown roles,
path traversal, symlinks, special files, digest/size changes, corrupt SQLite,
foreign-key violations, malformed CAS layout, and launch/topology cross-wiring.
Published CAS inventory is scanned before and after copying; concurrent CAS
growth causes the gate to fail so the operator can retry from a stable point.
Retaining `manifest_digest` in separately controlled records lets later verify
and restore calls reject a coherent rewrite of both files and their manifest;
an unsigned manifest stored only beside its files is not an external trust
anchor.

The directory is still ordinary same-host storage. Copy it to separately
managed durable media, control its permissions, and exercise periodic restore
drills according to the deployment's operational policy.
