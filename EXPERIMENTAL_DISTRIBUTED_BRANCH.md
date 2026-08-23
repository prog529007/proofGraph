# STOP: experimental distributed branch

The current `dev/framework-performance` worktree contains an experimental
ProofGraph distributed-runtime prototype.

Do not use this branch as a base for mainline work, proof campaigns, package
approval, release preparation, or unrelated agent changes. Do not merge it as a
finished distributed feature. Its wire, lease, persistence, security, and
operations contracts are still subject to incompatible change.

The branch name predates this experiment and is not a stability signal. The
performance commits remain useful measurements, but commits after the
distributed-readiness merge belong to an isolated prototype line. Agents that
are not explicitly working on this experiment should use the designated
mainline or integration branch instead.

The experiment is intentionally narrow:

- one statically exclusive, journal-writing coordinator;
- authority-inert worker and checker execution;
- at-least-once work delivery with leases and idempotent import;
- a local SQLite plus filesystem-CAS emulator; and
- parallelism across independent campaigns, not within one campaign frontier.

It does not provide a production network service, exactly-once execution,
multi-writer journals, coordinator failover or fencing, or parallel action
waves inside a campaign. See
[`docs/EXPERIMENTAL_DISTRIBUTED_RUNTIME.md`](docs/EXPERIMENTAL_DISTRIBUTED_RUNTIME.md)
for the design and nonclaims.
