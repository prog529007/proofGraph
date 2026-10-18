"""Private, persistent client logins leased to one research process at a time.

Each slot holds one client's own login file: ``slot-NN/auth.json`` for Codex,
the file-backed ``slot-NN/.credentials.json`` sign-in for Claude Code.  Every
slot must come from a separate interactive login, never from duplicating a
rotating refresh-token grant.  The client itself owns refresh; this module
neither calls OAuth endpoints nor exports credentials.  Locks live outside the
slot directory mounted into the native worker.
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


def codex_usage_group(home: Path) -> str | None:
    """Non-secret quota identity for separately leased logins to one account.

    Does not refresh a login or return any token. Missing account IDs must not
    cause unrelated accounts to be grouped together.
    """
    try:
        value = json.loads((home / "auth.json").read_bytes())
        account = value.get("tokens", {}).get("account_id")
        if type(account) is str and account:
            return "codex-account:" + hashlib.sha256(account.encode()).hexdigest()
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    return None


def _codex_refresh_token(value) -> str:
    tokens = value["tokens"]
    refresh = tokens["refresh_token"]
    if (value.get("auth_mode", "chatgpt") != "chatgpt"
            or not isinstance(refresh, str) or not refresh
            or not isinstance(tokens.get("access_token"), str)
            or not tokens["access_token"]):
        raise ValueError
    return refresh


def _claude_refresh_token(value) -> str:
    oauth = value["claudeAiOauth"]
    refresh = oauth["refreshToken"]
    if (not isinstance(refresh, str) or not refresh
            or not isinstance(oauth.get("accessToken"), str) or not oauth["accessToken"]):
        raise ValueError
    return refresh


# client -> (label, login file inside each slot, refresh-token extractor,
# message for a slot that holds no usable independent login)
AUTH_POOL_CLIENTS = {
    "codex": ("Codex", "auth.json", _codex_refresh_token,
              "Each Codex auth slot needs an independent managed ChatGPT login"),
    "claude-code": ("Claude", ".credentials.json", _claude_refresh_token,
                    "Each Claude auth slot needs an independent file-backed Claude Code login"),
}


def _client(client: str):
    if client not in AUTH_POOL_CLIENTS:
        raise CodexAuthPoolError("unsupported auth pool client")
    return AUTH_POOL_CLIENTS[client]


def auth_pool_login_file(client: str) -> str:
    """Return the login file name each slot of ``client`` holds."""
    return _client(client)[1]


def _private_path(path: Path, *, directory: bool, label: str = "Codex") -> os.stat_result:
    if not isinstance(path, Path):
        raise CodexAuthPoolError(f"{label} auth pool path must be an absolute Path")
    try:
        metadata = path.lstat()
        canonical = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise CodexAuthPoolError(f"{label} auth pool path is unavailable") from exc
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if (not path.is_absolute() or path != canonical or not expected(metadata.st_mode)
            or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077
            or (not directory and metadata.st_nlink != 1)):
        raise CodexAuthPoolError(f"{label} auth pool requires private owned real paths")
    return metadata


def _refresh_fingerprint(path: Path, client: str = "codex") -> bytes:
    """Compare grants without returning or logging the credential contents."""
    label, _name, refresh_token, malformed = _client(client)
    metadata = _private_path(path, directory=False, label=label)
    if metadata.st_size > 65536:
        raise CodexAuthPoolError(f"{label} auth pool credential file is oversized")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        observed = os.fstat(descriptor)
        if (not stat.S_ISREG(observed.st_mode) or observed.st_nlink != 1
                or observed.st_uid != os.geteuid() or observed.st_mode & 0o077):
            raise CodexAuthPoolError(f"{label} auth pool credential file changed unsafely")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            payload = stream.read(65537)
        if len(payload) > 65536:
            raise CodexAuthPoolError(f"{label} auth pool credential file is oversized")
        try:
            refresh = refresh_token(json.loads(payload))
        except (ValueError, TypeError, KeyError) as exc:
            raise CodexAuthPoolError(malformed) from exc
        return hashlib.sha256(refresh.encode()).digest()
    finally:
        os.close(descriptor)


def codex_auth_pool_slots(pool: Path, *, validate_credentials: bool = True,
                          client: str = "codex") -> tuple[Path, ...]:
    """Return private slot paths, never credential material.

Launch preflight performs the full grant check while the pool is idle.  During
execution, list only directory structure: another leased slot may be refreshing
its file.  The selected credential is checked after taking its exclusive lock.
"""
    label, login_file, _refresh, _malformed = _client(client)
    _private_path(pool, directory=True, label=label)
    try:
        slots = tuple(sorted(
            (entry for entry in pool.iterdir() if re.fullmatch(r"slot-[0-9]{2}", entry.name)),
            key=str,
        ))
    except OSError as exc:
        raise CodexAuthPoolError(f"{label} auth pool cannot be listed") from exc
    if not 1 <= len(slots) <= 32:
        raise CodexAuthPoolError(f"{label} auth pool needs 1 to 32 slot-NN directories")
    fingerprints = set()
    for slot in slots:
        _private_path(slot, directory=True, label=label)
        if not validate_credentials:
            continue
        lock = pool / f".{slot.name}.lock"
        if lock.exists() or lock.is_symlink():
            # Catch an operator-created nonprivate lock before spending a root
            # model call and discovering it only at the first full fan-out.
            _private_path(lock, directory=False, label=label)
        fingerprint = _refresh_fingerprint(slot / login_file, client)
        if fingerprint in fingerprints:
            raise CodexAuthPoolError(
                f"{label} auth pool slots share a refresh token; log in independently"
            )
        fingerprints.add(fingerprint)
    return slots


@contextmanager
def lease_codex_auth(pool: Path, *, deadline: float, client: str = "codex"):
    """Lease one login across all native attempts, including finalization.

The caller's monotonic deadline includes time spent waiting.  Non-inheritable
flock descriptors also coordinate separate campaign processes on this host.
"""
    label, login_file, _refresh, _malformed = _client(client)
    slots = codex_auth_pool_slots(pool, validate_credentials=False, client=client)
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
                    raise CodexAuthPoolError(f"{label} auth pool lock is unsafe")
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    leased = True
                except BlockingIOError:
                    continue
                # A prior invocation can atomically replace the login file
                # during refresh; validate its current file after the lock.
                _refresh_fingerprint(slot / login_file, client)
                yield slot
                return
            finally:
                if leased:
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
                os.close(descriptor)
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(0.05, remaining))
    raise CodexAuthPoolError(f"{label} auth pool lease deadline expired")
