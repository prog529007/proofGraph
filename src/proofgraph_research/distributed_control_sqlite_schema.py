"""Shared, authority-inert SQLite schema for durable operational control.

Kept dependency-free so the control plane and private SQLite broker can agree
on one physical arbitration boundary without an import cycle.
"""

from __future__ import annotations

import re


DURABLE_CONTROL_REGISTRY_INTERFACE = (
    "proofgraph.research.experimental-sqlite-control-registry/1"
)
DURABLE_CONTROL_REGISTRY_SCHEMA_VERSION = 1

DURABLE_CONTROL_SCHEMA = """
CREATE TABLE distributed_control_metadata (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    schema_version INTEGER NOT NULL,
    interface_version TEXT NOT NULL,
    coordinator_id TEXT NOT NULL,
    current_epoch INTEGER NOT NULL CHECK (current_epoch > 0),
    revision INTEGER NOT NULL CHECK (revision >= 0),
    operator_configuration_digest TEXT NOT NULL
);

CREATE TABLE distributed_control_workers (
    principal_id TEXT PRIMARY KEY,
    state TEXT NOT NULL CHECK (
        state IN ('pending', 'active', 'drain_requested', 'drained')
    ),
    state_payload BLOB NOT NULL,
    credential_digest TEXT NOT NULL UNIQUE
);

CREATE TABLE distributed_control_campaigns (
    campaign_digest TEXT PRIMARY KEY,
    state TEXT NOT NULL CHECK (state IN ('active', 'paused')),
    priority INTEGER NOT NULL CHECK (priority >= 0 AND priority <= 1000),
    state_payload BLOB NOT NULL
);

CREATE TABLE distributed_control_audits (
    new_revision INTEGER PRIMARY KEY CHECK (new_revision > 0),
    audit_digest TEXT NOT NULL UNIQUE,
    audit_payload BLOB NOT NULL
);

CREATE TABLE distributed_control_idempotency (
    actor_kind TEXT NOT NULL CHECK (actor_kind IN ('operator', 'worker')),
    actor_principal_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    request_digest TEXT NOT NULL,
    receipt_digest TEXT NOT NULL UNIQUE,
    receipt_payload BLOB NOT NULL,
    new_revision INTEGER NOT NULL UNIQUE,
    PRIMARY KEY (actor_kind, actor_principal_id, idempotency_key),
    FOREIGN KEY (new_revision)
        REFERENCES distributed_control_audits(new_revision)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);
"""


def normalized_control_sql(value: str) -> str:
    return " ".join(value.split())


DURABLE_CONTROL_SCHEMA_OBJECTS: dict[str, tuple[str, str]] = {}
for _statement in DURABLE_CONTROL_SCHEMA.split(";"):
    _statement = _statement.strip()
    if not _statement:
        continue
    _match = re.match(
        r"\ACREATE\s+(TABLE|INDEX)\s+([a-z_][a-z0-9_]*)\b",
        _statement,
        flags=re.IGNORECASE,
    )
    if _match is None:  # pragma: no cover - fixed module-owned schema.
        raise RuntimeError("durable control schema statement is unrecognized")
    _kind, _name = _match.groups()
    DURABLE_CONTROL_SCHEMA_OBJECTS[_name] = (
        _kind.lower(),
        normalized_control_sql(_statement),
    )

DURABLE_CONTROL_SCHEMA_OBJECT_NAMES = frozenset(DURABLE_CONTROL_SCHEMA_OBJECTS)


__all__ = [
    "DURABLE_CONTROL_REGISTRY_INTERFACE",
    "DURABLE_CONTROL_REGISTRY_SCHEMA_VERSION",
    "DURABLE_CONTROL_SCHEMA",
    "DURABLE_CONTROL_SCHEMA_OBJECT_NAMES",
    "DURABLE_CONTROL_SCHEMA_OBJECTS",
    "normalized_control_sql",
]
