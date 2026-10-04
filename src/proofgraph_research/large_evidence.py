"""Opt-in local transport of large, untrusted evidence; never proof authority.

Only the trusted worker reads ``work/evidence`` after its child stops. Chunks
go directly to quarantine, not through the small research submission channels.
The experiment runner can reconstruct a bounded file after checking every
chunk and its independent whole-file identity. Checkers still decide validity.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.storage import StorageError


PROFILE = "proofgraph.large-evidence-retention/1"
INDEX_PATH = "runner/large-evidence/index.json"
INDEX_MEDIA_TYPE = "application/vnd.proofgraph.large-evidence-index+json;version=1"
MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
MAX_FILES = 128
MAX_ENTRIES = 4096
CHUNK_BYTES = 1024 * 1024
MAX_INDEX_BYTES = 2 * 1024 * 1024
_COMPONENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z")


class LargeEvidenceError(ValueError):
    pass


def validate_limits(file_bytes, total_bytes):
    if (type(file_bytes) is not int or type(total_bytes) is not int
            or not 0 <= file_bytes <= MAX_FILE_BYTES
            or not 0 <= total_bytes <= MAX_TOTAL_BYTES
            or bool(file_bytes) != bool(total_bytes)
            or file_bytes > total_bytes):
        raise LargeEvidenceError("large evidence requires paired limits: 0 disables; "
                                 "file <=512MiB, file <=total <=2GiB")


def _path(value):
    if (type(value) is not str or len(value) > 480
            or not value.startswith("work/evidence/")
            or PurePosixPath(value).as_posix() != value
            or any(_COMPONENT.fullmatch(part) is None
                   for part in PurePosixPath(value).parts)):
        raise LargeEvidenceError("unsafe large evidence path")
    return value


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read_chunk(descriptor, maximum):
    # A regular-file read can legally be short. Fill one bounded chunk so its
    # receipt inventory never exceeds ceil(file_limit / CHUNK_BYTES).
    payload = bytearray()
    while len(payload) < maximum:
        part = os.read(descriptor, maximum - len(payload))
        if not part:
            break
        payload.extend(part)
    return bytes(payload)


def capture_large_evidence(scratch, *, node_envelope_digest, file_bytes, total_bytes, store):
    """Stream at most the explicit limits into CAS, with honest rejection receipts.

    Descriptor-relative no-follow traversal prevents parent-directory swaps.
    Bytes from incomplete/rejected captures still consume the aggregate cap.
    """
    validate_limits(file_bytes, total_bytes)
    validate_digest(node_envelope_digest)
    if not file_bytes:
        raise LargeEvidenceError("large evidence capture is disabled")
    files, errors = [], []
    streamed = entries = 0
    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW

    def reject(path, reason, size=None, chunks=None):
        files.append({"path": path, "status": "rejected", "payload_digest": None,
                      "size_bytes": size, "chunks": chunks or [], "reason": reason})

    def visit(directory_fd, parts):
        nonlocal entries, streamed
        names = []
        with os.scandir(directory_fd) as iterator:
            for entry in iterator:
                entries += 1
                if entries > MAX_ENTRIES:
                    errors.append("traversal-entry-limit")
                    return
                names.append(entry.name)
        for name in sorted(names):
            if len(files) >= MAX_FILES:
                errors.append("file-count-limit")
                return
            path = "/".join(("work", "evidence", *parts, name))
            try:
                _path(path)
            except LargeEvidenceError:
                errors.append("unsafe-path-rejected")
                continue
            try:
                info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    if len(parts) >= 16:
                        errors.append("directory-depth-limit")
                        continue
                    fd = os.open(name, flags | os.O_DIRECTORY, dir_fd=directory_fd)
                    try:
                        visit(fd, (*parts, name))
                    finally:
                        os.close(fd)
                    continue
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    reject(path, "not-single-link-regular-file", info.st_size)
                    continue
                if info.st_size > file_bytes or info.st_size > total_bytes - streamed:
                    reject(path, "file-byte-limit" if info.st_size > file_bytes else "aggregate-byte-limit",
                           info.st_size)
                    continue
                if store is None:
                    reject(path, "trusted-retention-store-unavailable", info.st_size)
                    continue
                fd = os.open(name, flags, dir_fd=directory_fd)
                chunks, size, digest = [], 0, hashlib.sha256()
                try:
                    before = os.fstat(fd)
                    if _identity(before) != _identity(info):
                        raise LargeEvidenceError("file-changed-before-capture")
                    while True:
                        # One-byte probe detects growth without retaining beyond a limit.
                        allowance = min(file_bytes - size, total_bytes - streamed)
                        chunk = _read_chunk(fd, min(CHUNK_BYTES, allowance + 1))
                        if not chunk:
                            break
                        if len(chunk) > allowance:
                            raise LargeEvidenceError("file-grew-beyond-byte-limit")
                        chunk_digest = sha256_digest(chunk)
                        stored = store.put_quarantined(chunk, expected_id=chunk_digest)
                        if stored != chunk_digest:
                            raise LargeEvidenceError("retention-store-returned-different-digest")
                        chunks.append({"payload_digest": chunk_digest, "size_bytes": len(chunk)})
                        digest.update(chunk)
                        size += len(chunk)
                        streamed += len(chunk)
                    if _identity(os.fstat(fd)) != _identity(before) or size != before.st_size:
                        raise LargeEvidenceError("file-changed-during-capture")
                except (OSError, ValueError, StorageError) as exc:
                    reject(path, str(exc)[:256], info.st_size, chunks)
                finally:
                    os.close(fd)
                if len(files) == 0 or files[-1]["path"] != path:
                    files.append({"path": path, "status": "retained", "payload_digest": "sha256:" + digest.hexdigest(),
                                  "size_bytes": size, "chunks": chunks, "reason": None})
            except (OSError, ValueError) as exc:
                reject(path, "capture-failed:" + type(exc).__name__, None)

    descriptors = []
    try:
        descriptors.append(os.open(Path(scratch), flags | os.O_DIRECTORY))
        descriptors.append(os.open("work", flags | os.O_DIRECTORY, dir_fd=descriptors[-1]))
        descriptors.append(os.open("evidence", flags | os.O_DIRECTORY, dir_fd=descriptors[-1]))
        visit(descriptors[-1], ())
    except FileNotFoundError:
        pass  # An unused opt-in channel is empty, not an error.
    except (OSError, ValueError) as exc:
        errors.append("evidence-directory-rejected:" + type(exc).__name__)
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)
    files.sort(key=lambda item: item["path"])
    index = {"profile": PROFILE, "authority_effect": "none", "node_envelope_digest": node_envelope_digest,
             "limits": {"max_file_bytes": file_bytes, "max_total_bytes": total_bytes,
                        "max_files": MAX_FILES, "chunk_bytes": CHUNK_BYTES},
             "status": "partial" if errors or any(item["status"] == "rejected" for item in files)
                       else "complete" if files else "empty",
             "retained_bytes": streamed, "files": files, "errors": sorted(set(errors))}
    return canonical_json_bytes(index)


def decode_index(payload):
    if type(payload) is not bytes or len(payload) > MAX_INDEX_BYTES:
        raise LargeEvidenceError("large evidence index exceeds its byte cap")
    try:
        index = json.loads(payload)
        if canonical_json_bytes(index) != payload:
            raise LargeEvidenceError("large evidence index is not canonical JSON")
        if (type(index) is not dict or set(index) != set(
                "profile authority_effect node_envelope_digest limits status retained_bytes files errors".split())
                or index["profile"] != PROFILE or index["authority_effect"] != "none"):
            raise LargeEvidenceError("invalid large evidence index profile")
        validate_digest(index["node_envelope_digest"])
        limits = index["limits"]
        if (type(limits) is not dict or set(limits) != set(
                "max_file_bytes max_total_bytes max_files chunk_bytes".split())
                or limits["max_files"] != MAX_FILES or limits["chunk_bytes"] != CHUNK_BYTES):
            raise LargeEvidenceError("invalid large evidence index limits")
        validate_limits(limits["max_file_bytes"], limits["max_total_bytes"])
        if not limits["max_file_bytes"]:
            raise LargeEvidenceError("disabled index limits")
        if (type(index["files"]) is not list or len(index["files"]) > MAX_FILES
                or type(index["errors"]) is not list or len(index["errors"]) > MAX_ENTRIES
                or any(type(error) is not str or len(error) > 256 for error in index["errors"])):
            raise LargeEvidenceError("invalid large evidence index inventory")
        paths, total = [], 0
        for item in index["files"]:
            if type(item) is not dict or set(item) != set("path status payload_digest size_bytes chunks reason".split()):
                raise LargeEvidenceError("invalid large evidence file receipt")
            paths.append(_path(item["path"]))
            if item["status"] not in {"retained", "rejected"}:
                raise LargeEvidenceError("invalid large evidence file status")
            if (type(item["chunks"]) is not list
                    or len(item["chunks"]) > (limits["max_file_bytes"] + CHUNK_BYTES - 1) // CHUNK_BYTES):
                raise LargeEvidenceError("invalid large evidence chunk count")
            size = 0
            for chunk in item["chunks"]:
                if (type(chunk) is not dict or set(chunk) != {"payload_digest", "size_bytes"}
                        or type(chunk["size_bytes"]) is not int or not 1 <= chunk["size_bytes"] <= CHUNK_BYTES):
                    raise LargeEvidenceError("invalid large evidence chunk receipt")
                validate_digest(chunk["payload_digest"])
                size += chunk["size_bytes"]
            if size > limits["max_file_bytes"]:
                raise LargeEvidenceError("large evidence file chunk bytes exceed cap")
            total += size
            if item["status"] == "retained":
                validate_digest(item["payload_digest"])
                if (type(item["size_bytes"]) is not int or item["size_bytes"] != size or item["reason"] is not None):
                    raise LargeEvidenceError("invalid retained whole-file identity")
            elif (item["payload_digest"] is not None or type(item["reason"]) is not str
                  or len(item["reason"]) > 256 or (item["size_bytes"] is not None and
                  (type(item["size_bytes"]) is not int or item["size_bytes"] < 0))):
                raise LargeEvidenceError("invalid rejected file receipt")
        expected_status = ("partial" if index["errors"] or any(item["status"] == "rejected" for item in index["files"])
                           else "complete" if index["files"] else "empty")
        if (paths != sorted(set(paths)) or type(index["retained_bytes"]) is not int
                or total != index["retained_bytes"] or total > limits["max_total_bytes"]
                or index["status"] != expected_status):
            raise LargeEvidenceError("inconsistent large evidence index totals/status")
        return index
    except (KeyError, TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise LargeEvidenceError(str(exc)) from exc


def reconstruct_file(item, get_chunk, destination):
    """Write a new private file only after verifying ordered chunks and whole SHA.

    Caller supplies a validated retained receipt and owns the output budget.
    Delete a partial file on any integrity failure; no prefix is a candidate.
    """
    if item["status"] != "retained":
        raise LargeEvidenceError("cannot reconstruct rejected evidence")
    digest, size = hashlib.sha256(), 0
    path = Path(destination)
    created = False
    try:
        with path.open("xb") as stream:
            created = True
            for chunk in item["chunks"]:
                payload = get_chunk(chunk["payload_digest"])
                if (type(payload) is not bytes or len(payload) != chunk["size_bytes"]
                        or sha256_digest(payload) != chunk["payload_digest"]):
                    raise LargeEvidenceError("large evidence chunk identity mismatch")
                if stream.write(payload) != len(payload):
                    raise LargeEvidenceError("large evidence destination short write")
                digest.update(payload)
                size += len(payload)
            if size != item["size_bytes"] or "sha256:" + digest.hexdigest() != item["payload_digest"]:
                raise LargeEvidenceError("large evidence whole-file identity mismatch")
        path.chmod(0o400)
    except BaseException:
        if created:
            path.unlink(missing_ok=True)
        raise
