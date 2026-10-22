"""Passive, bounded research evidence snapshots. Never runs a research agent.

The child process reads the authority ledger through a short read-only SQLite
transaction. It neither opens a writable research store nor participates in the
scheduler. Submitted evidence stays in the original store. Only small, stable
drafts are copied into a separate, deduplicated checkpoint store.
"""

from __future__ import annotations

import argparse
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
import datetime as dt
import hashlib
import fcntl
import json
import math
import os
from pathlib import Path
import select
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
from typing import Sequence


PROFILE = "proofgraph.research.checkpoint/1"
DEFAULT_INTERVAL_SECONDS = 3600
MIB = 1024 * 1024
TERMINAL_STATES = frozenset({"settled", "finalized", "failed", "budget_exhausted", "interrupted",
                             "completed", "stopped", "deadline_reached"})
EXCLUDED = frozenset({".git", ".lake", ".cache", "__pycache__", "node_modules", "build",
                      "dist", "target", ".venv", "venv", "tmp", "home", ".codex", ".claude", "auth.json"})
RECORD_KINDS = ("AdaptiveExplorationSpec", "AdaptiveNodeSpec", "AdaptiveNodeActivation",
                "AdaptiveNodeTerminal")


@dataclass(frozen=True)
class CaptureLimits:
    max_storage_bytes: int = 64 * MIB
    max_new_bytes: int = 4 * MIB
    max_file_bytes: int = MIB
    max_metadata_bytes: int = 2 * MIB
    max_entries: int = 2048
    max_seconds: float = 30
    max_cpu_seconds: float = 1
    read_bytes_per_second: int = 256 * 1024
    max_read_bytes: int = 8 * MIB
    free_space_reserve_bytes: int = 512 * MIB

    def __post_init__(self):
        for name, value in asdict(self).items():
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
                raise ValueError(f"{name} must be positive and finite")
            if name not in {"max_seconds", "max_cpu_seconds"} and type(value) is not int:
                raise ValueError(f"{name} must be an integer")


class CaptureLimitReached(RuntimeError):
    pass


def _json_bytes(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n").encode()


def _atomic(path, payload):
    descriptor, temporary = tempfile.mkstemp(prefix=".capture-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _safe_read(path, maximum, *, on_chunk=None, expected_identity=None):
    """No symlinks or special files, including symlinks in parent directories."""
    parts = path.absolute().parts
    descriptor = os.open(parts[0], os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts[1:-1]:
            next_descriptor = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
        file_descriptor = os.open(parts[-1], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=descriptor)
    finally:
        os.close(descriptor)
    with os.fdopen(file_descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > maximum:
            raise ValueError("not a bounded regular file")
        if expected_identity is not None and _identity(before) != expected_identity:
            raise ValueError("file changed before capture")
        chunks, length = [], 0
        while chunk := stream.read(min(64 * 1024, maximum + 1 - length)):
            length += len(chunk)
            if on_chunk is not None:
                on_chunk(len(chunk))
            chunks.append(chunk)
            if length > maximum:
                break
        payload = b"".join(chunks)
        after = os.fstat(stream.fileno())
    if len(payload) > maximum or _identity(before) != _identity(after):
        raise ValueError("file changed during capture or exceeded its limit")
    return payload


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read_json(path, maximum=2 * MIB):
    value = json.loads(_safe_read(path, maximum))
    if not isinstance(value, dict):
        raise ValueError("expected a JSON object")
    return value


def _run_start_ms(launch, control_status):
    if launch.get("created_at_unix_ms") is not None:
        return launch["created_at_unix_ms"]
    if control_status.get("started_utc"):
        return int(dt.datetime.fromisoformat(control_status["started_utc"]).timestamp() * 1000)
    return None


class CheckpointCollector:
    def __init__(self, run_root: Path, *, limits=CaptureLimits(), scratch_root: Path | None = None):
        self.root = run_root.resolve(strict=True)
        self.directory = self.root / "checkpoints"
        self.directory.mkdir(mode=0o700, exist_ok=True)
        if self.directory.is_symlink():
            raise ValueError("checkpoint directory must not be a symlink")
        self.limits = limits
        self.scratch = scratch_root or self.root / "scratch"
        self.interval_seconds = None
        self._previous = {}
        self._new_bytes = 0
        self._read_bytes = 0
        self._scan_entries = 0
        self._omissions = {}
        self._started = self._cpu_started = 0
        self._storage_bytes = self._storage_size()
        self._block_bytes = max(4096, os.statvfs(self.directory).f_frsize)
        latest = self.directory / "latest.json"
        if latest.exists():
            pointer = _read_json(latest, 4096)
            name = pointer.get("checkpoint", "")
            if name and Path(name).name == name:
                self._previous = _read_json(self.directory / name / "manifest.json", limits.max_metadata_bytes)

    def _storage_size(self):
        total = 0
        self._blob_bytes = 0
        for directory, subdirectories, files in os.walk(self.directory, followlinks=False):
            if self._started:
                self._check()
            total += self._allocated(Path(directory).stat())
            subdirectories[:] = [name for name in subdirectories if not (Path(directory) / name).is_symlink()]
            for name in files:
                info = (Path(directory) / name).lstat()
                if stat.S_ISREG(info.st_mode):
                    total += self._allocated(info)
                    if Path(directory) == self.directory / "blobs":
                        self._blob_bytes += self._allocated(info)
        return total

    @contextmanager
    def _capture_lock(self):
        descriptor = os.open(self.directory / "collector.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise CaptureLimitReached("collector_busy") from exc
            # A manual capture may have added files since the last interval.
            self._storage_bytes = self._storage_size()
            yield
        finally:
            os.close(descriptor)

    @staticmethod
    def _allocated(info):
        return max(info.st_size, info.st_blocks * 512)

    def _mkdir(self, path):
        if path.exists():
            if path.is_symlink() or not path.is_dir():
                raise ValueError("checkpoint destination must be an ordinary directory")
            return
        if self._storage_bytes + self._block_bytes > self.limits.max_storage_bytes:
            raise CaptureLimitReached("storage_limit")
        path.mkdir(mode=0o700)
        self._storage_bytes += self._allocated(path.stat())

    def _check(self):
        if time.monotonic() - self._started > self.limits.max_seconds:
            raise CaptureLimitReached("wall_time_limit")
        if time.process_time() - self._cpu_started > self.limits.max_cpu_seconds:
            raise CaptureLimitReached("cpu_time_limit")

    def _omit(self, reason):
        self._omissions[reason] = self._omissions.get(reason, 0) + 1

    def _pace(self, count):
        self._read_bytes += count
        if self._read_bytes > self.limits.max_read_bytes:
            raise CaptureLimitReached("read_bytes_limit")
        delay = self._read_bytes / self.limits.read_bytes_per_second - (time.monotonic() - self._started)
        while delay > 0:
            time.sleep(min(delay, 0.25))
            self._check()
            delay = self._read_bytes / self.limits.read_bytes_per_second - (time.monotonic() - self._started)
        self._check()

    def _write(self, path, payload):
        previous_size = self._allocated(path.stat()) if path.exists() else 0
        allocation = math.ceil(len(payload) / self._block_bytes) * self._block_bytes
        if path.parent == self.directory / "blobs" and self._blob_bytes + allocation > self.limits.max_storage_bytes // 2:
            raise CaptureLimitReached("draft_storage_limit")
        health = path == self.directory / "health.json"
        ceiling = self.limits.max_storage_bytes - (0 if health else 2 * self._block_bytes)
        if self._storage_bytes + allocation > ceiling:
            raise CaptureLimitReached("storage_limit")
        reserve = 0 if health else self.limits.free_space_reserve_bytes
        if shutil.disk_usage(self.directory).free - len(payload) < reserve:
            raise CaptureLimitReached("free_space_reserve")
        _atomic(path, payload)
        self._storage_bytes += self._allocated(path.stat()) - previous_size
        if path.parent == self.directory / "blobs":
            self._blob_bytes += self._allocated(path.stat()) - previous_size

    def _journal(self):
        """Release the source read transaction before reading any evidence files."""
        path = self.root / "authority.sqlite3"
        if not path.exists():
            return {"available": False, "reason": "no_local_authority_ledger"}
        if path.is_symlink():
            return {"available": False, "reason": "symlink_ledger"}
        records, size = [], 0
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", timeout=0.01)) as connection:
            connection.execute("PRAGMA query_only=ON")
            connection.set_progress_handler(lambda: int(
                time.monotonic() - self._started > self.limits.max_seconds
                or time.process_time() - self._cpu_started > self.limits.max_cpu_seconds), 1000)
            connection.execute("BEGIN")
            cutoff = connection.execute("SELECT MAX(rowid) FROM canonical_records").fetchone()[0]
            placeholders = ",".join("?" for _ in RECORD_KINDS)
            query = f"SELECT record_id,record_kind,canonical_bytes FROM canonical_records WHERE rowid<=? AND record_kind IN ({placeholders}) ORDER BY rowid"
            for identity, kind, payload in connection.execute(query, (cutoff or 0, *RECORD_KINDS)):
                self._check()
                size += len(payload)
                if size > self.limits.max_metadata_bytes or len(records) >= self.limits.max_entries:
                    self._omit("journal_inventory_limit")
                    break
                records.append({"record_id": identity, "kind": kind, "record": json.loads(payload)})
            # Extract only small forensic indexes, never copy submission payloads.
            observations = []
            query = """SELECT json_extract(o.value,'$.payload_digest')
                       FROM canonical_records c, json_each(CAST(c.canonical_bytes AS TEXT),'$.outputs') o
                       WHERE c.rowid<=? AND c.record_kind='ResearchSubmission'
                         AND length(c.canonical_bytes)<=?
                         AND json_extract(o.value,'$.media_type')='application/vnd.proofgraph.codex-run-observation+json'
                       LIMIT ?"""
            for (digest,) in connection.execute(query, (cutoff or 0, self.limits.max_metadata_bytes, self.limits.max_entries)):
                self._check()
                observations.append(digest)
            connection.rollback()
        return {"available": True, "source_rowid_cutoff": cutoff, "records": records,
                "observation_digests": observations,
                "complete": "journal_inventory_limit" not in self._omissions}

    def _usage(self, journal):
        rows = []
        previous = {row["observation_digest"]: row for row in self._previous.get("usage", {}).get("records", ())}
        for digest in dict.fromkeys(journal.get("observation_digests", ())):
            self._check()
            if digest in previous:
                rows.append(previous[digest])
                continue
            try:
                payload = _safe_read(self._source_blob(digest), self.limits.max_file_bytes, on_chunk=self._pace)
                if "sha256:" + hashlib.sha256(payload).hexdigest() != digest:
                    raise ValueError("observation digest mismatch")
                observation = json.loads(payload)
                rows.append({"observation_digest": digest, "telemetry": observation["telemetry"],
                             "retained_artifacts": observation.get("retained_artifacts", [])})
            except (OSError, ValueError, KeyError):
                self._omit("observation_unavailable")
        return {"coverage": "retained_completed_invocations_only; active, failed-unretained and oversized submissions may be missing",
                "records": rows, "complete_per_call_ledger": False}

    def _submitted(self, journal, exploration):
        nodes, activations, terminals = {}, {}, {}
        previous = {row["node_digest"]: row for row in self._previous.get("nodes", ())}
        for item in journal.get("records", ()):
            row = item["record"]
            if exploration and row.get("exploration_digest") != exploration:
                continue
            if item["kind"] == "AdaptiveNodeSpec":
                nodes[row["node_digest"]] = row
            elif item["kind"] == "AdaptiveNodeActivation":
                activations[row["node_digest"]] = row
            elif item["kind"] == "AdaptiveNodeTerminal":
                terminals[row["node_digest"]] = row
        rows = []
        for digest, node in nodes.items():
            self._check()
            terminal = terminals.get(digest)
            row = {"node_digest": digest, "kind": node.get("kind"), "objective": node.get("objective"),
                   "dependency_node_digests": node.get("dependency_node_digests", []),
                   "status": terminal.get("disposition") if terminal else "running" if digest in activations else "pending",
                   "packet_digest": terminal.get("checked_packet_digest") if terminal else None,
                   "output_digests": terminal.get("output_digests", []) if terminal else [],
                   "check_result_digests": terminal.get("check_result_digests", []) if terminal else [],
                   "evidence_location": "original_run_store", "mathematical_correctness_certified": False}
            if terminal:
                row["worker_counters"] = {key: terminal.get(key) for key in (
                    "actual_wall_time_ms", "actual_tool_calls", "actual_search_events", "actual_output_bytes")}
            if row["packet_digest"]:
                old = previous.get(digest, {})
                if old.get("packet_digest") == row["packet_digest"] and old.get("summary"):
                    row.update({key: old[key] for key in ("summary", "progress_claims", "blockers")})
                    rows.append(row)
                    continue
                packet_path = self._source_blob(row["packet_digest"])
                try:
                    payload = _safe_read(packet_path, self.limits.max_file_bytes, on_chunk=self._pace)
                    if "sha256:" + hashlib.sha256(payload).hexdigest() != row["packet_digest"]:
                        raise ValueError("packet digest mismatch")
                    packet = json.loads(payload)
                    row.update(summary=packet.get("summary"), progress_claims=packet.get("progress_claims", []),
                               blockers=packet.get("blockers", []))
                except (OSError, ValueError) as exc:
                    row["packet_unavailable"] = type(exc).__name__
                    self._omit("packet_unavailable")
            rows.append(row)
        return rows

    def _source_blob(self, digest):
        if not isinstance(digest, str) or len(digest) != 71 or not digest.startswith("sha256:") or any(c not in "0123456789abcdef" for c in digest[7:]):
            raise ValueError("invalid source artifact digest")
        return self.root / "objects" / "v1" / "objects" / "sha256" / digest[7:9] / digest[9:]

    def _draft_roots(self):
        workspace = self.root / "workspace"
        if workspace.is_dir() and not workspace.is_symlink():
            yield "workspace", workspace
        workers = self.root / "workers"
        if workers.is_dir() and not workers.is_symlink():
            with os.scandir(workers) as entries:
                for entry in entries:
                    self._scan_entries += 1
                    self._check()
                    if self._scan_entries > self.limits.max_entries:
                        self._omit("scan_entry_limit")
                        return
                    if (entry.is_dir(follow_symlinks=False) and entry.name.startswith("researcher-")
                            and entry.name.removeprefix("researcher-").isdigit()):
                        path = Path(entry.path) / "workspace"
                        if path.is_dir() and not path.is_symlink():
                            yield f"workers/{entry.name}/workspace", path
        if self.scratch.is_dir() and not self.scratch.is_symlink():
            with os.scandir(self.scratch) as entries:
                for entry in entries:
                    self._scan_entries += 1
                    self._check()
                    if self._scan_entries > self.limits.max_entries:
                        self._omit("scan_entry_limit")
                        return
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                    for name in ("outputs", "work"):
                        path = Path(entry.path) / name
                        if path.is_dir() and not path.is_symlink():
                            yield f"scratch/{entry.name}/{name}", path

    def _files(self, base):
        pending = [base]
        while pending:
            self._check()
            directory = pending.pop()
            with os.scandir(directory) as entries:
                for entry in entries:
                    self._scan_entries += 1
                    if self._scan_entries > self.limits.max_entries:
                        self._omit("scan_entry_limit")
                        return
                    self._check()
                    if entry.name in EXCLUDED or entry.name.startswith("."):
                        continue
                    info = entry.stat(follow_symlinks=False)
                    if stat.S_ISDIR(info.st_mode):
                        pending.append(Path(entry.path))
                    elif stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
                        yield Path(entry.path), info
                    else:
                        self._omit("symlink_special_or_hardlinked_file")

    def _drafts(self, rows):
        previous = {row["path"]: row for row in self._previous.get("drafts", ())}
        for label, base in self._draft_roots():
            for path, info in self._files(base):
                name = f"{label}/{path.relative_to(base).as_posix()}"
                row = {"path": name, "size_bytes": info.st_size, "identity": list(_identity(info)),
                       "status": "unsubmitted_draft", "change": "new"}
                old = previous.get(name)
                if path.suffix in {".log", ".jsonl"}:
                    row.update(status="log_position_only", byte_offset=info.st_size)
                elif old and old.get("identity") == row["identity"] and old.get("digest"):
                    row.update(digest=old["digest"], captured_at_unix_ms=old["captured_at_unix_ms"], change="unchanged")
                elif info.st_size > self.limits.max_file_bytes:
                    row["omitted"] = "file_size_limit"
                elif self._new_bytes + info.st_size > self.limits.max_new_bytes:
                    row["omitted"] = "new_bytes_limit"
                elif self._blob_bytes + math.ceil(info.st_size / self._block_bytes) * self._block_bytes > self.limits.max_storage_bytes // 2:
                    row["omitted"] = "draft_storage_limit"
                else:
                    try:
                        payload = _safe_read(path, self.limits.max_file_bytes, on_chunk=self._pace,
                                             expected_identity=_identity(info))
                        digest = "sha256:" + hashlib.sha256(payload).hexdigest()
                        destination = self.directory / "blobs" / digest[7:]
                        if not destination.exists():
                            self._mkdir(destination.parent)
                            self._write(destination, payload)
                            self._new_bytes += len(payload)
                        row.update(digest=digest, captured_at_unix_ms=time.time_ns() // 1_000_000,
                                   change="revised" if old and old.get("digest") != digest else "new")
                    except (OSError, ValueError) as exc:
                        row["omitted"] = type(exc).__name__
                if "omitted" in row:
                    self._omit(row["omitted"])
                rows.append(row)
        return rows

    def _log_positions(self):
        directory = self.root / "logs"
        rows = []
        if directory.is_dir() and not directory.is_symlink():
            for path, info in self._files(directory):
                if path.suffix in {".log", ".jsonl"}:
                    rows.append({"path": f"logs/{path.relative_to(directory).as_posix()}",
                                 "byte_offset": info.st_size, "identity": list(_identity(info))})
        return rows

    def capture(self, *, reason="interval", scheduled_at_unix_ms=None):
        self._started, self._cpu_started = time.monotonic(), time.process_time()
        with self._capture_lock():
            return self._capture(reason=reason, scheduled_at_unix_ms=scheduled_at_unix_ms)

    def _capture(self, *, reason, scheduled_at_unix_ms):
        self._new_bytes = self._read_bytes = self._scan_entries = 0
        self._omissions = {}
        started_ms = time.time_ns() // 1_000_000
        if shutil.disk_usage(self.directory).free < self.limits.free_space_reserve_bytes:
            raise CaptureLimitReached("free_space_reserve")
        if self._storage_bytes + 8192 > self.limits.max_storage_bytes:
            raise CaptureLimitReached("storage_limit")
        manifest = {"profile": PROFILE, "reason": reason, "capture_started_at_unix_ms": started_ms,
                    "scheduled_at_unix_ms": scheduled_at_unix_ms, "limits": asdict(self.limits),
                    "interval_seconds": self.interval_seconds,
                    "mathematical_correctness_certified": False,
                    "usage_coverage": "retained_counters_only; not a complete per-call expenditure ledger",
                    "draft_coverage": "local saved outputs/ and work/, standalone workspace/, and fixed team workspaces; bounded and non-atomic"}
        for name, path in (("launch", self.root / "launch.json"), ("status", self.root / "status.json"),
                           ("control_status", self.root / "logs" / "status.json")):
            if path.exists():
                try:
                    manifest[name] = _read_json(path, self.limits.max_metadata_bytes)
                except (OSError, ValueError):
                    self._omit(f"{name}_unavailable")
        start = _run_start_ms(manifest.get("launch", {}), manifest.get("control_status", {}))
        if start is not None:
            manifest["elapsed_ms"] = max(0, started_ms - start)
        native = self.root / 'accounting/native-tokens.json'
        if native.exists():
            try:
                accounting = _read_json(native, self.limits.max_file_bytes)
                if accounting.get('profile') != 'proofgraph.native-token-accounting/1':
                    raise ValueError('unsupported native accounting profile')
                updated = dt.datetime.fromisoformat(accounting['updated_utc']).timestamp()
                age = max(0, started_ms / 1000 - updated)
                manifest['native_usage'] = accounting
                manifest['native_usage_age_seconds'] = age
                if age > 180:
                    self._omit('native_usage_stale')
                health = self.root / 'accounting/health.json'
                if health.exists():
                    manifest['native_usage_health'] = _read_json(health, 4096)
                    if manifest['native_usage_health'].get('status') != 'captured':
                        self._omit('native_usage_reader_failed')
            except (OSError, ValueError, KeyError, TypeError):
                self._omit('native_usage_unavailable')
        try:
            journal = self._journal()
            manifest["journal"] = {key: value for key, value in journal.items() if key != "records"}
            manifest["journal"]["record_ids"] = [r["record_id"] for r in journal.get("records", ())]
            manifest["nodes"] = self._submitted(journal, manifest.get("launch", {}).get("exploration_digest"))
            manifest["usage"] = self._usage(journal)
            manifest["drafts"] = []
            self._drafts(manifest["drafts"])
            manifest["log_positions"] = self._log_positions()
        except (OSError, ValueError, sqlite3.Error, CaptureLimitReached) as exc:
            self._omit(str(exc) if isinstance(exc, CaptureLimitReached) else type(exc).__name__)
        manifest["capture_finished_at_unix_ms"] = time.time_ns() // 1_000_000
        manifest["omissions"] = self._omissions
        manifest["complete"] = not self._omissions
        manifest["collector"] = {"cpu_seconds": time.process_time() - self._cpu_started,
                                 "wall_seconds": time.monotonic() - self._started,
                                 "artifact_bytes_read": self._read_bytes, "new_blob_bytes": self._new_bytes}
        identifier = f"{started_ms}-{time.monotonic_ns()}"
        directory = self.directory / identifier
        self._mkdir(directory)
        payload = _json_bytes(manifest)
        if len(payload) > self.limits.max_metadata_bytes:
            raise CaptureLimitReached("manifest_size_limit")
        self._write(directory / "manifest.json", payload)
        self._write(directory / "report.md", self._report(manifest))
        self._write(self.directory / "latest.json", _json_bytes({"checkpoint": identifier,
                    "capture_started_at_unix_ms": started_ms, "reason": reason}))
        try:
            self.write_health("captured", checkpoint=identifier, reason=reason)
        except (OSError, CaptureLimitReached):
            pass
        self._previous = manifest
        return directory

    def write_health(self, status, **fields):
        self._write(self.directory / "health.json", _json_bytes({
            "status": status, "pid": os.getpid(), "observed_at_unix_ms": time.time_ns() // 1_000_000, **fields}))

    def _report(self, manifest):
        previous = {r["node_digest"] for r in self._previous.get("nodes", ()) if r.get("packet_digest")}
        lines = ["# Hourly research checkpoint", "", f"Reason: {manifest['reason']}",
                 f"Capture window: {manifest['capture_started_at_unix_ms']}–{manifest['capture_finished_at_unix_ms']} Unix ms.",
                 "", "Reported findings below require mathematical validation. Drafts are unfinished saved files.", ""]
        if manifest.get("elapsed_ms") is not None:
            lines.extend([f"Elapsed campaign time: {manifest['elapsed_ms'] / 3_600_000:.3f} hours.", ""])
        usage = manifest.get("usage", {})
        records = usage.get("records", [])
        lines.extend(["## Available usage", "", usage.get("coverage", "Unavailable"), ""])
        for key in ("input_tokens", "cached_input_tokens", "output_tokens", "reasoning_output_tokens", "tool_calls"):
            known = [row["telemetry"][key] for row in records if row["telemetry"].get(key) is not None]
            lines.append(f"- {key}: {sum(known) if known else 'unknown'} ({len(known)}/{len(records)} retained records measured)")
        lines.extend(["", "Token subsets are included in their input/output totals. These are not complete invocation or dollar-cost totals.", ""])
        native = manifest.get('native_usage')
        if native:
            coverage = native['coverage']
            lines.extend(['## Native response accounting', '',
                          f"Observed: {native['updated_utc']}. Age at capture: {manifest['native_usage_age_seconds']:.1f} seconds.",
                          'Counters cover this phase, after subtracting its recorded native-thread offsets.', ''])
            for key, value in native['known_subtotal'].items():
                lines.append(f'- {key}: {value} reported')
            lines.extend(['', f"Complete total: {coverage['complete']}.",
                          f"Active turns: {coverage['active_turns']}. Turns with unreported usage: {coverage['turns_with_unreported_usage']}.",
                          f"Unread history bytes: {native['collector']['pending_bytes']}. Reader gaps: {coverage['gaps']}.",
                          'Failed or unfinished turns retain their reported counts. Unreported usage is not zero.', ''])
        for row in manifest.get("nodes", ()):
            label = "new result" if row.get("packet_digest") and row["node_digest"] not in previous else row["status"]
            lines.extend([f"## {row['kind']}: {label}", "", str(row.get("objective") or ""), ""])
            if row.get("summary"):
                lines.extend([row["summary"], ""])
            for claim in row.get("progress_claims", ()):
                lines.append(f"- Reported claim: {claim.get('statement', '')}")
            for gap in row.get("blockers", ()):
                lines.append(f"- Open gap: {gap.get('description', '')}")
            if row.get("packet_digest"):
                lines.extend([f"\nExact packet in original run store: `{row['packet_digest']}`", ""])
        lines.extend(["## Saved drafts", ""])
        for row in manifest.get("drafts", ()):
            target = f"../blobs/{row['digest'][7:]}" if row.get("digest") else ""
            if target:
                label = f"[retained bytes]({target}), {row['change']}"
            elif row["status"] == "log_position_only":
                label = f"log position {row['byte_offset']}"
            else:
                label = f"omitted ({row.get('omitted', 'unavailable')})"
            lines.append(f"- `{row['path']}`: {label}")
        lines.extend(["", "## Capture coverage", "", json.dumps(manifest["omissions"], sort_keys=True), "",
                      "Submitted evidence is referenced in the original run store. Keep that store alongside these checkpoints.",
                      "Log files remain in their original locations. This snapshot does not certify a solution.", ""])
        return "\n".join(lines).encode()


class CheckpointProcess:
    """Start without waiting for capture. Closing stdin requests a final snapshot.

    No join, wait, pipe writes, or collector callback occurs on the research path.
    The isolated child exits after its bounded final capture.
    """

    def __init__(self, run_root, *, interval_seconds=DEFAULT_INTERVAL_SECONDS, scratch_root=None, max_storage_mib=64):
        if not math.isfinite(interval_seconds) or interval_seconds < 0:
            raise ValueError("checkpoint interval must be finite and nonnegative")
        self.root = Path(run_root)
        self.interval = interval_seconds
        self.scratch = scratch_root
        self.max_storage_mib = max_storage_mib
        self.process = None
        self.start_error = None
        self._closed = False

    def start(self):
        if not self.interval or self.process is not None:
            return
        argv = [sys.executable, "-B", "-m", __name__, "--run-root", str(self.root),
                "--interval-seconds", str(self.interval), "--max-storage-mib", str(self.max_storage_mib), "--parent-stdin"]
        if self.scratch is not None:
            argv.extend(["--scratch-root", str(self.scratch)])
        environment = dict(os.environ)
        source = str(Path(__file__).resolve().parents[1])
        environment["PYTHONPATH"] = os.pathsep.join([source, environment.get("PYTHONPATH", "")])
        try:
            self.process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                            stderr=subprocess.DEVNULL, bufsize=0, start_new_session=True,
                                            env=environment)
        except OSError as exc:
            # Optional observability must never fail research admission.
            self.start_error = type(exc).__name__
            return

    def close(self):
        if self._closed:
            return
        self._closed = True
        if self.process is not None and self.process.stdin is not None:
            try:
                self.process.stdin.close()
            except OSError:
                pass
            # Reap asynchronously. Research teardown never joins this thread.
            try:
                threading.Thread(target=self.process.wait, name="checkpoint-reaper", daemon=True).start()
            except RuntimeError:
                pass


def _watch(collector, interval, *, parent_stdin=False, until_unit=None):
    collector.interval_seconds = interval
    start = time.time()
    launch = collector.root / "launch.json"
    control_status = collector.root / "logs" / "status.json"
    if launch.exists():
        start = _read_json(launch).get("created_at_unix_ms", start * 1000) / 1000
    elif control_status.exists():
        start = (_run_start_ms({}, _read_json(control_status)) or start * 1000) / 1000
    next_due = start + (math.floor(max(0, time.time() - start) / interval) + 1) * interval
    try:
        collector.write_health("watching", next_due_unix_ms=int(next_due * 1000))
    except (OSError, CaptureLimitReached):
        pass
    while True:
        remaining = max(0, next_due - time.time())
        wait = remaining if parent_stdin else min(60, remaining)
        final = False
        if parent_stdin:
            readable, _, _ = select.select([sys.stdin.buffer], [], [], wait)
            if readable:
                final = not os.read(sys.stdin.fileno(), 1)
        else:
            time.sleep(wait)
            for path in (collector.root / "status.json", collector.root / "logs" / "status.json"):
                if path.exists():
                    try:
                        final = _read_json(path).get("status") in TERMINAL_STATES
                    except (OSError, ValueError):
                        pass
            if until_unit:
                # A baseline's supervisor can recover a transient interrupted
                # status. Its service lifetime defines the final boundary.
                result = subprocess.run(['systemctl', 'is-active', until_unit],
                                        check=False, capture_output=True, text=True, timeout=10)
                state = result.stdout.strip()
                if state not in ('active', 'activating', 'deactivating', 'reloading', 'inactive', 'failed', 'unknown'):
                    raise RuntimeError('could not read supervisor service state')
                final = state in ('inactive', 'failed', 'unknown')
        if final or time.time() >= next_due:
            try:
                collector.capture(reason="final" if final else "interval", scheduled_at_unix_ms=int(next_due * 1000) if not final else None)
            except (OSError, ValueError, sqlite3.Error, CaptureLimitReached) as exc:
                # Fixed-size health receipt, even when a checkpoint cannot fit.
                # Never grow an unbounded error log or propagate to research.
                try:
                    collector.write_health("capture_skipped", reason=str(exc) if isinstance(exc, CaptureLimitReached) else type(exc).__name__,
                                           scheduled_at_unix_ms=None if final else int(next_due * 1000), final=final)
                except (OSError, CaptureLimitReached):
                    pass
            if final:
                return
            next_due += (math.floor(max(0, time.time() - next_due) / interval) + 1) * interval


def main(argv: Sequence[str] | None = None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-root", required=True, type=Path)
    parser.add_argument("--scratch-root", type=Path)
    parser.add_argument("--interval-seconds", type=float, default=DEFAULT_INTERVAL_SECONDS)
    parser.add_argument("--max-storage-mib", type=int, default=64)
    parser.add_argument("--max-new-mib", type=int, default=4)
    parser.add_argument("--max-file-mib", type=int, default=1)
    parser.add_argument("--read-kib-per-second", type=int, default=256)
    parser.add_argument("--max-cpu-seconds", type=float, default=1)
    parser.add_argument("--max-capture-seconds", type=float, default=30)
    parser.add_argument("--free-space-reserve-mib", type=int, default=512)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--until-unit", help="keep observing while this supervisor service is active")
    parser.add_argument("--parent-stdin", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if not math.isfinite(args.interval_seconds) or args.interval_seconds <= 0:
        parser.error("interval-seconds must be positive and finite")
    try:
        limits = CaptureLimits(max_storage_bytes=args.max_storage_mib * MIB,
                               max_new_bytes=args.max_new_mib * MIB, max_file_bytes=args.max_file_mib * MIB,
                               read_bytes_per_second=args.read_kib_per_second * 1024,
                               max_cpu_seconds=args.max_cpu_seconds, max_seconds=args.max_capture_seconds,
                               free_space_reserve_bytes=args.free_space_reserve_mib * MIB)
    except ValueError as exc:
        parser.error(str(exc))
    os.nice(19)
    collector = CheckpointCollector(args.run_root, limits=limits, scratch_root=args.scratch_root)
    if args.once:
        print(collector.capture(reason="manual"))
    else:
        _watch(collector, args.interval_seconds, parent_stdin=args.parent_stdin, until_unit=args.until_unit)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
