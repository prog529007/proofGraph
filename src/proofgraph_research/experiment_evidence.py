"""Detached benchmark evidence and capacity checks before starting paid work."""

from __future__ import annotations

from contextlib import closing
from pathlib import Path
import shutil
import sqlite3

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from .experiment_spec import (DEFAULT_NATIVE_RETAINED_BYTES, ExperimentError, inventory, retained_limit,
                              retained_entry_limit, retained_file_limit, snapshot_file)


def native_storage_policy(retained_gib=DEFAULT_NATIVE_RETAINED_BYTES // 1024**3):
    if type(retained_gib) is not int or not 1 <= retained_gib <= 64:
        raise ExperimentError("retained GiB must be an integer in 1..64")
    return {"scratch_bytes": 64 * 1024**3, "scratch_entries": 8_000_000,
            "retained_bytes": retained_gib * 1024**3, "retained_entries": 100_000,
            "retained_file_bytes": 512 * 1024**2}


def disk_requirement(spec, trial_count=1):
    """Worst-case native scratch plus live/export/checker evidence copies.

    Reconstruction is already charged against each retained cap. Extra replays,
    compressed collection archives and unrelated workloads need separate space.
    This is a preflight, not a filesystem quota or a promise against disk races.
    """
    storage = spec.get("controls", {}).get("native_storage")
    if storage is None:
        return None
    if type(trial_count) is not int or trial_count < 1:
        raise ExperimentError("disk preflight requires a positive trial count")
    scratch = storage["scratch_bytes"] * trial_count
    evidence = retained_limit(spec) * 3 * trial_count
    reserve = max(64 * 1024**2, min(16 * 1024**3, (scratch + evidence) // 10))
    return {"scratch_bytes": scratch, "evidence_copies_bytes": evidence,
            "host_reserve_bytes": reserve, "required_free_bytes": scratch + evidence + reserve,
            "trial_count": trial_count, "evidence_copies": 3}


def preflight_disk(root, spec, trial_count=1):
    needed = disk_requirement(spec, trial_count)
    if needed is None:
        return None
    available = shutil.disk_usage(root).free
    if available < needed["required_free_bytes"]:
        raise ExperimentError(
            f"insufficient benchmark disk: {available} bytes free; "
            f"need {needed['required_free_bytes']} for {trial_count} trial(s), "
            "including scratch, live/export/checker evidence and host reserve")
    return {**needed, "observed_free_bytes": available}


def evidence_inventory(root, spec):
    return inventory(root, limit=retained_limit(spec), max_entries=retained_entry_limit(spec),
                     file_limit=retained_file_limit(spec))


def inventory_difference(expected, actual):
    """Bounded actionable diagnostics; never weaken a failed integrity check."""
    groups = {"added": sorted(actual.keys() - expected.keys()),
              "removed": sorted(expected.keys() - actual.keys()),
              "changed": sorted(k for k in expected.keys() & actual.keys() if expected[k] != actual[k])}
    return "; ".join(f"{kind}={names[:8]!r} (total {len(names)})" for kind, names in groups.items() if names)


def seal_native_evidence(root: Path, spec):
    """Copy only after producer/scope cleanup; seal bytes independent of live DBs.

    Keep the raw producer tree for diagnosis. Checkpoint WALs in the PRIVATE
    copy, preserving committed rows, and leave standalone DELETE-mode databases
    which read-only SQLite clients can inspect without creating WAL/SHM files.
    No database or receipt in a historical/frozen experiment is changed.
    """
    expected = evidence_inventory(root, spec)
    staging = root.with_name("sealed-artifacts")
    raw = root.with_name("producer-artifacts")
    if staging.exists() or raw.exists():
        raise ExperimentError("native evidence export destination already exists")
    staging.mkdir(mode=0o700)
    for name, entry in expected.items():
        target = staging / name
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with target.open("xb") as stream:
            copied = snapshot_file(root / name, limit=retained_file_limit(spec), destination=stream)
        if copied != entry:
            raise ExperimentError(f"artifact changed during export: {name}")
        target.chmod(0o500 if entry["executable"] else 0o400)
    normalized = []
    # Only launcher-owned database paths, never arbitrary model files in CAS,
    # outputs, checkpoints or reconstructed proof archives.
    database_names = {
        "authority.sqlite3", "broker.sqlite3", "coordinator-recovery.sqlite3",
        "coordinator-fence/coordinator-fence.sqlite3", "runs/research-observation.sqlite3",
    }
    for name in sorted(expected):
        parts = Path(name).parts
        if len(parts) < 3 or parts[1] != "campaign" or "/".join(parts[2:]) not in database_names:
            continue
        path = staging / name
        path.chmod(0o600)
        for suffix in ("-wal", "-shm"):
            sidecar = Path(str(path) + suffix)
            if sidecar.exists():
                sidecar.chmod(0o600)
        # Closing a transaction context does not close a sqlite connection.
        with closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True, timeout=1)) as connection:
            if connection.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] != 0:
                raise ExperimentError(f"exported database still has active writers: {name}")
            mode = connection.execute("PRAGMA journal_mode=DELETE").fetchone()[0]
            if mode != "delete":
                raise ExperimentError(f"could not make standalone evidence database: {name}")
        path.chmod(0o400)
        for suffix in ("-wal", "-shm"):
            sidecar = Path(str(path) + suffix)
            if sidecar.exists():
                raise ExperimentError(f"exported database retains a live sidecar: {name}{suffix}")
        normalized.append(name)
    exported = evidence_inventory(staging, spec)
    root.rename(raw)
    staging.rename(root)
    return {"profile": "proofgraph.detached-native-evidence/1", "authority_effect": "none",
            "raw_directory": raw.name, "normalized_sqlite": normalized,
            "raw_inventory_digest": sha256_digest(canonical_json_bytes(expected)),
            "export_inventory_digest": sha256_digest(canonical_json_bytes(exported))}
