"""Private, persistent Codex logins leased to one research process at a time.

Each ``slot-NN/auth.json`` must come from a separate interactive login, never
from duplicating a rotating refresh-token grant.  Codex itself owns refresh;
this module neither calls OAuth endpoints nor exports credentials.  Locks live
outside the slot directory mounted into the native worker.
"""

from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time


class CodexAuthPoolError(ValueError):
    """A credential pool is unsafe, unavailable, or exhausted at its deadline."""


def _private_path(path: Path, *, directory: bool) -> os.stat_result:
    if not isinstance(path, Path):
        raise CodexAuthPoolError("Codex auth pool path must be an absolute Path")
    try:
        metadata = path.lstat()
        canonical = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise CodexAuthPoolError("Codex auth pool path is unavailable") from exc
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if (not path.is_absolute() or path != canonical or not expected(metadata.st_mode)
            or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077
            or (not directory and metadata.st_nlink != 1)):
        raise CodexAuthPoolError("Codex auth pool requires private owned real paths")
    return metadata


def _refresh_fingerprint(path: Path) -> bytes:
    """Compare grants without returning or logging the credential contents."""
    metadata = _private_path(path, directory=False)
    if metadata.st_size > 65536:
        raise CodexAuthPoolError("Codex auth pool credential file is oversized")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        observed = os.fstat(descriptor)
        if (not stat.S_ISREG(observed.st_mode) or observed.st_nlink != 1
                or observed.st_uid != os.geteuid() or observed.st_mode & 0o077):
            raise CodexAuthPoolError("Codex auth pool credential file changed unsafely")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            payload = stream.read(65537)
        if len(payload) > 65536:
            raise CodexAuthPoolError("Codex auth pool credential file is oversized")
        try:
            value = json.loads(payload)
            tokens = value["tokens"]
            refresh = tokens["refresh_token"]
            if (value.get("auth_mode", "chatgpt") != "chatgpt"
                    or not isinstance(refresh, str) or not refresh
                    or not isinstance(tokens.get("access_token"), str)
                    or not tokens["access_token"]):
                raise ValueError
        except (ValueError, TypeError, KeyError) as exc:
            raise CodexAuthPoolError(
                "Each Codex auth slot needs an independent managed ChatGPT login"
            ) from exc
        return hashlib.sha256(refresh.encode()).digest()
    finally:
        os.close(descriptor)


def codex_auth_pool_slots(pool: Path, *, validate_credentials: bool = True) -> tuple[Path, ...]:
    """Return private slot paths, never credential material.

Launch preflight performs the full grant check while the pool is idle.  During
execution, list only directory structure: another leased slot may be refreshing
its file.  The selected credential is checked after taking its exclusive lock.
"""
    _private_path(pool, directory=True)
    try:
        slots = tuple(sorted(
            (entry for entry in pool.iterdir() if re.fullmatch(r"slot-[0-9]{2}", entry.name)),
            key=str,
        ))
    except OSError as exc:
        raise CodexAuthPoolError("Codex auth pool cannot be listed") from exc
    if not 1 <= len(slots) <= 32:
        raise CodexAuthPoolError("Codex auth pool needs 1 to 32 slot-NN directories")
    fingerprints = set()
    for slot in slots:
        _private_path(slot, directory=True)
        if not validate_credentials:
            continue
        fingerprint = _refresh_fingerprint(slot / "auth.json")
        if fingerprint in fingerprints:
            raise CodexAuthPoolError(
                "Codex auth pool slots share a refresh token; log in independently"
            )
        fingerprints.add(fingerprint)
    return slots


@contextmanager
def lease_codex_auth(pool: Path, *, deadline: float):
    """Lease one login across all native attempts, including finalization.

The caller's monotonic deadline includes time spent waiting.  Non-inheritable
flock descriptors also coordinate separate campaign processes on this host.
"""
    slots = codex_auth_pool_slots(pool, validate_credentials=False)
    while time.monotonic() < deadline:
        for slot in slots:
            lock_path = pool / f".{slot.name}.lock"
            descriptor = os.open(
                lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600
            )
            leased = False
            try:
                metadata = os.fstat(descriptor)
                if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                        or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077):
                    raise CodexAuthPoolError("Codex auth pool lock is unsafe")
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    leased = True
                except BlockingIOError:
                    continue
                # A prior invocation can atomically replace auth.json during
                # refresh; validate its current file after acquiring the lock.
                _refresh_fingerprint(slot / "auth.json")
                yield slot
                return
            finally:
                if leased:
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
                os.close(descriptor)
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(0.05, remaining))
    raise CodexAuthPoolError("Codex auth pool lease deadline expired")
