"""Bounded local process supervision, deliberately not an OS sandbox."""

from __future__ import annotations

from contextlib import contextmanager
import os
import errno
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import threading
import time

from .experiment_spec import (DEFAULT_SCRATCH_ENTRIES, MAX_SCRATCH_ENTRIES, MAX_RETAINED_ENTRIES,
                              MAX_RETAINED_FILE_BYTES, ExperimentError, MAX_BYTES, MAX_FILES,
                              regular_bytes, relative, snapshot_file)
from .experiment_spec import write_new
from proofgraph.canonical import sha256_digest


SCRATCH_SAMPLE_INTERVAL_NS = 5_000_000_000
HARVEST_MAX_ENTRIES = 100_000


@contextmanager
def defer_termination_signals():
    """Finish registering a newly spawned child before handling an interrupt.

    Popen can be interrupted after fork but before returning the child's handle.
    Temporarily recording Python-handled signals closes that ownership gap. Do
    not mask signals: children would inherit the blocked mask across exec.
    Signals are delivered to Python's main thread, so other threads need no
    handler change. Default/ignored dispositions are left alone.
    """
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    pending, previous = [], {}

    def remember(number, frame):
        if not pending:
            pending.append((number, frame))

    try:
        for number in (signal.SIGTERM, signal.SIGINT):
            handler = signal.getsignal(number)
            if callable(handler):
                previous[number] = handler
                signal.signal(number, remember)
        yield
    finally:
        for number, handler in previous.items():
            signal.signal(number, handler)
        if pending:
            number, frame = pending[0]
            previous[number](number, frame)


def scratch_usage(root, *, entry_limit=DEFAULT_SCRATCH_ENTRIES, should_stop=None):
    """Bounded no-follow scan; incomplete counts are explicitly lower bounds.

    Directory descriptors prevent a live rename-to-symlink from redirecting a
    queued descent outside scratch. DirEntry caches avoid repeated path stats.
    Check the supervision stop predicate every 256 entries so a large dependency
    install cannot block deadline, process-exit or planned-fault handling.
    """
    if root.is_symlink() or not root.is_dir():
        raise ExperimentError("scratch root is not a real directory")
    frames = []
    entries = total = 0

    def push(name, *, parent=None):
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            iterator = os.scandir(fd)
        except BaseException:
            os.close(fd)
            raise
        frames.append((fd, iterator))

    try:
        push(root)
        while frames:
            if entries % 256 == 0 and should_stop is not None and should_stop():
                return {"bytes": total, "entries": entries, "complete": False, "entry_limit_exceeded": False}
            fd, iterator = frames[-1]
            try:
                entry = next(iterator)
            except StopIteration:
                iterator.close()
                os.close(fd)
                frames.pop()
                continue
            try:
                info = entry.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue
            entries += 1
            if stat.S_ISREG(info.st_mode):
                total += info.st_size
            if entries > entry_limit:
                return {"bytes": total, "entries": entries, "complete": False, "entry_limit_exceeded": True}
            if stat.S_ISDIR(info.st_mode):
                try:
                    push(entry.name, parent=fd)
                except OSError as exc:
                    if exc.errno not in {errno.ENOENT, errno.ENOTDIR, errno.ELOOP}:
                        raise
                    # A live worker may remove or replace a directory. Never
                    # follow a replacement symlink, even between stat and open.
        return {"bytes": total, "entries": entries, "complete": True, "entry_limit_exceeded": False}
    finally:
        for fd, iterator in reversed(frames):
            iterator.close()
            os.close(fd)


def tree_usage(root, *, max_entries=MAX_FILES, scratch=False, file_limit=None):
    """Bounded no-follow evidence measurement, including empty directories."""
    if root.is_symlink() or not root.is_dir():
        raise ExperimentError("output root is not a real directory")

    def failed(error):
        if not isinstance(error, FileNotFoundError):
            raise error  # A live backend may remove a temporary directory mid-walk.

    total = count = 0
    for directory, directories, files in os.walk(root, followlinks=False, onerror=failed):
        for name in [*directories, *files]:
            try:
                info = (Path(directory) / name).lstat()
            except FileNotFoundError:
                continue  # Live backends routinely rename/remove temporary files.
            if not scratch and not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                raise ExperimentError("output tree contains a symlink or special file")
            count += 1
            if stat.S_ISREG(info.st_mode):
                total += info.st_size
                if file_limit is not None and info.st_size > file_limit:
                    return {"bytes": total, "entries": count, "entry_limit_exceeded": False,
                            "file_limit_exceeded": True}
            if count > max_entries:
                return {"bytes": total, "entries": count, "entry_limit_exceeded": True,
                        "file_limit_exceeded": False}
    return {"bytes": total, "entries": count, "entry_limit_exceeded": False,
            "file_limit_exceeded": False}


def tree_size(root, *, max_files=MAX_FILES, scratch=False):
    measured = tree_usage(root, max_entries=max_files, scratch=scratch)
    if measured["entry_limit_exceeded"]:
        raise ExperimentError("output tree exceeds entry limit")
    return measured["bytes"]


def harvest_native_candidates(scratch_root, destination, *, remaining_bytes, remaining_files,
                              remaining_entries=None, file_limit=MAX_BYTES):
    """Copy bounded work/outputs files only after all native processes stop.

    This is a cutoff snapshot, NOT an accepted packet or checked checkpoint.
    Raw logs, tmp, inputs, credentials and model state are deliberately excluded.
    The same deterministic selection applies to every native arm: outputs first,
    then work, with lexicographic paths and explicit skip counts. No symlink or
    special file is followed, including an attempt/section directory itself.
    """
    if scratch_root.is_symlink() or not scratch_root.is_dir():
        raise ExperimentError("native scratch root is not a real directory")
    if destination.exists() or destination.is_symlink():
        raise ExperimentError("cutoff candidate destination already exists")
    copied = count = total = 0
    created_directories = set()
    skipped = {"special": 0, "file_limit": 0, "byte_limit": 0, "path_limit": 0, "entry_limit": 0}
    def receipt(truncated=False):
        return {"authority_effect": "none", "profile": "bounded-work-outputs-cutoff/1",
                "files": copied, "entries": copied + len(created_directories),
                "bytes": total, "skipped": skipped,
                "visited_entries": count, "traversal_entry_limit": HARVEST_MAX_ENTRIES,
                "traversal_truncated": truncated}
    attempts = []
    for attempt in sorted(scratch_root.iterdir()):
        if not attempt.name.startswith("proofgraph-codex-"):
            continue
        if attempt.is_symlink() or not attempt.is_dir():
            skipped["special"] += 1
            continue
        attempts.append(attempt)
    for section in ("outputs", "work"):
        for attempt in attempts:
            source = attempt / section
            if not source.exists() and not source.is_symlink():
                continue
            if source.is_symlink() or not source.is_dir():
                skipped["special"] += 1
                continue
            for directory, directories, files in os.walk(source, followlinks=False):
                count += len(directories)
                if count > HARVEST_MAX_ENTRIES:
                    return receipt(truncated=True)
                directories.sort()
                for name in list(directories):
                    if (Path(directory) / name).is_symlink():
                        directories.remove(name)
                        skipped["special"] += 1
                for name in sorted(files):
                    path = Path(directory) / name
                    info = path.lstat()
                    count += 1
                    if count > HARVEST_MAX_ENTRIES:
                        return receipt(truncated=True)
                    if not stat.S_ISREG(info.st_mode):
                        skipped["special"] += 1
                        continue
                    name = path.relative_to(scratch_root).as_posix()
                    try:
                        relative(name)
                        if len(name) > 480:  # Leave room for the retained instance/cutoff prefix.
                            raise ExperimentError("cutoff candidate path is too long")
                    except ExperimentError:
                        skipped["path_limit"] += 1
                        continue
                    if copied >= remaining_files:
                        skipped["file_limit"] += 1
                        continue
                    if info.st_size > file_limit or total + info.st_size > remaining_bytes:
                        skipped["byte_limit"] += 1
                        continue
                    target = destination / name
                    new_directories = set()
                    parent = target.parent
                    while parent != destination.parent:
                        if parent not in created_directories:
                            new_directories.add(parent)
                        parent = parent.parent
                    if (remaining_entries is not None and
                            copied + len(created_directories) + len(new_directories) + 1 > remaining_entries):
                        skipped["entry_limit"] += 1
                        continue
                    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                    with target.open("xb") as stream:
                        entry = snapshot_file(path, limit=min(file_limit, remaining_bytes - total),
                                              destination=stream)
                    target.chmod(0o400)
                    copied += 1
                    created_directories.update(new_directories)
                    total += entry["size"]
    return receipt()


def harvest_large_evidence(output_root, destination, *, remaining_bytes, remaining_files,
                           remaining_entries=None, file_limit=MAX_RETAINED_FILE_BYTES):
    """Reconstruct opt-in completed-node certificates from local CAS receipts.

    The worker's scratch has already been deleted. This bounded host-only route
    verifies canonical receipts, CAS index identity, each ordered chunk, and the
    whole file. It grants no proof or checkpoint authority, and counts the new
    copy against the same retained-storage budget as all other artifacts.
    """
    from .large_evidence import (CHUNK_BYTES, MAX_INDEX_BYTES, LargeEvidenceError,
                                 decode_index, reconstruct_file)
    quarantine = Path(output_root) / "campaign/objects/v1/quarantine/sha256"
    receipt = {"profile": "proofgraph.large-evidence-harvest/1", "authority_effect": "none",
               "files": 0, "entries": 0, "bytes": 0, "indices": 0,
               "skipped": {"rejected": 0, "file_limit": 0, "byte_limit": 0, "entry_limit": 0, "path_limit": 0,
                           "invalid": 0, "duplicate": 0}, "traversal_truncated": False}
    if not quarantine.exists():
        return receipt
    if quarantine.is_symlink() or not quarantine.is_dir():
        raise ExperimentError("large evidence quarantine is not a real directory")
    if destination.exists() or destination.is_symlink():
        raise ExperimentError("large evidence destination already exists")
    # Fail closed on namespace ancestors too; never resolve a model-supplied link.
    for ancestor in quarantine.parents:
        if ancestor == Path(output_root).parent:
            break
        if ancestor.is_symlink():
            raise ExperimentError("large evidence quarantine ancestor is a symlink")
    created_directories, seen = set(), set()
    count = 0

    def get_chunk(digest):
        suffix = digest.removeprefix("sha256:")
        path = quarantine / suffix[:2] / suffix[2:]
        if path.parent.is_symlink():
            raise LargeEvidenceError("chunk namespace is a symlink")
        payload = regular_bytes(path, limit=CHUNK_BYTES)
        if sha256_digest(payload) != digest:
            raise LargeEvidenceError("chunk CAS identity mismatch")
        return payload

    for directory, directories, files in os.walk(quarantine, followlinks=False):
        directories.sort()
        for name in [*directories, *files]:
            count += 1
            if count > HARVEST_MAX_ENTRIES:
                receipt["traversal_truncated"] = True
                return receipt
            if (Path(directory) / name).is_symlink():
                raise ExperimentError("large evidence quarantine contains a symlink")
        for name in sorted(files):
            path = Path(directory) / name
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise ExperimentError("large evidence quarantine contains a special file")
            if info.st_size > MAX_INDEX_BYTES:
                continue
            # Avoid reading megabytes from every opaque proof chunk during index discovery.
            with path.open("rb") as stream:
                prefix = stream.read(48)
            if not prefix.startswith(b'{"authority_effect":"none","errors":'):
                continue
            try:
                payload = regular_bytes(path, limit=MAX_INDEX_BYTES)
                source_digest = sha256_digest(payload)
                suffix = source_digest.removeprefix("sha256:")
                if path != quarantine / suffix[:2] / suffix[2:]:
                    raise LargeEvidenceError("index CAS identity mismatch")
                index = decode_index(payload)
            except (OSError, ValueError):
                receipt["skipped"]["invalid"] += 1
                continue
            receipt["indices"] += 1
            for item in index["files"]:
                if item["status"] != "retained":
                    receipt["skipped"]["rejected"] += 1
                    continue
                identity = (index["node_envelope_digest"], item["path"], item["payload_digest"])
                if identity in seen:
                    receipt["skipped"]["duplicate"] += 1
                    continue
                if receipt["files"] >= remaining_files:
                    receipt["skipped"]["file_limit"] += 1
                    continue
                if item["size_bytes"] > file_limit or item["size_bytes"] > remaining_bytes - receipt["bytes"]:
                    receipt["skipped"]["byte_limit"] += 1
                    continue
                # Receipt identity disambiguates multiple attempts of one envelope.
                target = (destination / index["node_envelope_digest"].removeprefix("sha256:") /
                          suffix / item["path"])
                try:
                    # Native experiment inventory is rooted one level above
                    # each instance's output. Include all retained prefixes,
                    # not only the shorter worker-local path, in its path cap.
                    relative(target.relative_to(Path(output_root).parent).as_posix())
                except ValueError:
                    receipt["skipped"]["path_limit"] += 1
                    continue
                new_directories = set()
                parent = target.parent
                while parent != destination.parent:
                    if parent not in created_directories:
                        new_directories.add(parent)
                    parent = parent.parent
                if (remaining_entries is not None and receipt["entries"] + len(new_directories) + 1 > remaining_entries):
                    receipt["skipped"]["entry_limit"] += 1
                    continue
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                created_directories.update(new_directories)
                receipt["entries"] += len(new_directories)
                try:
                    reconstruct_file(item, get_chunk, target)
                except (OSError, ValueError):
                    receipt["skipped"]["invalid"] += 1
                    continue
                receipt["files"] += 1
                receipt["entries"] += 1
                receipt["bytes"] += item["size_bytes"]
                seen.add(identity)
    return receipt


def kill_group(process):
    # Also clean ordinary children when the launcher exits first. A qualified
    # backend must contain children that detach / launch remote jobs itself.
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait()


def cleanup_native_scopes(pid, *, systemctl=None, cgroup_root=Path("/sys/fs/cgroup"), timeout_seconds=5):
    """Stop only the native scope namespace owned by an already-stopped launcher.

    Native Codex children start new sessions, so killing the experiment launcher
    group alone does not stop them. Scope names bind the native launcher's PID
    and scratch digest; never use a broad proofgraph scope glob for termination.
    """
    if type(pid) is not int or pid <= 0:
        raise ExperimentError("invalid native launcher PID")
    executable = systemctl or shutil.which("systemctl")
    if executable is None:
        raise ExperimentError("cannot verify native scope cleanup without systemctl")
    env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}

    def control(*args, check=True):
        return subprocess.run([str(executable), *args], stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, env=env, check=check,
                              timeout=timeout_seconds)

    prefix = f"proofgraph-codex-{pid}-"
    listed = control("list-units", "--all", "--type=scope", "--no-legend", "--no-pager",
                     "--plain", prefix + "*.scope")
    units = []
    for line in listed.stdout.splitlines():
        if not line.strip():
            continue
        unit = line.split()[0]
        if re.fullmatch(re.escape(prefix) + r"[0-9a-f]{24}\.scope", unit) is None:
            raise ExperimentError("scope manager returned an unrelated native unit")
        units.append(unit)
    groups = []
    for unit in units:
        value = control("show", "--property=ControlGroup", "--value", unit).stdout.strip()
        if not value:
            continue  # A retained inactive scope has no remaining control group.
        if not value.startswith("/") or ".." in Path(value).parts or Path(value).name != unit:
            raise ExperimentError("native scope has an unexpected control group")
        groups.append(cgroup_root / value.lstrip("/"))
    if units:
        # A scope can disappear between enumeration and kill; the cgroup-empty
        # check, not this command's return code, decides successful cleanup.
        control("kill", "--kill-whom=all", "--signal=SIGKILL", *units, check=False)
    deadline = time.monotonic() + timeout_seconds
    while groups:
        populated = []
        for group in groups:
            try:
                fields = dict(line.split() for line in (group / "cgroup.events").read_text().splitlines())
            except FileNotFoundError:
                continue  # Removed cgroups cannot contain surviving processes.
            if fields.get("populated") not in {"0", "1"}:
                raise ExperimentError("cannot verify native scope population")
            if fields["populated"] == "1":
                populated.append(group)
        groups = populated
        if groups:
            if time.monotonic() >= deadline:
                raise ExperimentError("native scope remains populated after cutoff cleanup")
            time.sleep(0.02)
    return units


def supervise(jobs, duration_ms, output_bytes, *, faults=(), candidate_files=(), scratch_bytes=None,
              scratch_entries=DEFAULT_SCRATCH_ENTRIES, output_entries=MAX_FILES, output_root_entries=0,
              output_file_bytes=MAX_BYTES, deadline_monotonic_ns=None):
    """Run jobs together, with one deadline and aggregate monitored output cap.

    Each job has argv/env/cwd and an output directory (including its logs).
    Native jobs may also have disjoint scratch directories with their own
    aggregate sampled byte cap and a per-instance entry cap. Scratch scans run
    about every five seconds and once after cleanup; symlinks are never followed.
    Only regular files contribute bytes. Evidence trees still reject special files.
    An optional cleanup(pid) callback must stop and verify detached owned work.
    Output enforcement is sampled, not a filesystem quota. Trial directories
    remain after interruption and are never used to restart an attempt.
    Evidence entries count files and directories across all outputs. A caller
    aggregating these outputs beneath a snapshot root includes the output-root
    directories themselves through output_root_entries.
    A supplied monotonic deadline includes time already spent preparing the
    jobs. It can only shorten the ordinary duration, including on restart.
    """
    for name in candidate_files:
        relative(name)
    started = time.monotonic_ns()
    deadline = started + duration_ms * 1_000_000
    if deadline_monotonic_ns is not None:
        if type(deadline_monotonic_ns) is not int or deadline_monotonic_ns < 0:
            raise ExperimentError("invalid enclosing process deadline")
        deadline = min(deadline, deadline_monotonic_ns)
    processes, streams, rows = [], [], []
    cleaned = set()
    events = []
    injected = set()
    observations, seen = [], set()
    cleanup_errors, scope_cleanups = [], []
    peak_output = peak_scratch = peak_output_entries = 0
    peak_scratch_entries = scratch_samples = 0
    last_scratch_complete = True
    next_scratch_sample = started
    limit_kind = None
    pressure_notified = False
    if scratch_bytes is not None and (type(scratch_bytes) is not int or scratch_bytes < 1):
        raise ExperimentError("invalid scratch allocation")
    if type(scratch_entries) is not int or not 1 <= scratch_entries <= MAX_SCRATCH_ENTRIES:
        raise ExperimentError("invalid scratch entry allocation")
    if type(output_entries) is not int or not 1 <= output_entries <= MAX_RETAINED_ENTRIES:
        raise ExperimentError("invalid retained entry allocation")
    if type(output_root_entries) is not int or not 0 <= output_root_entries <= output_entries:
        raise ExperimentError("invalid retained root entry allocation")
    if type(output_file_bytes) is not int or not 1024 <= output_file_bytes <= MAX_RETAINED_FILE_BYTES:
        raise ExperimentError("invalid retained file allocation")

    def clean(index):
        if index in cleaned:
            return
        cleaned.add(index)
        process = processes[index]
        try:
            kill_group(process)
            cleanup = jobs[index].get("cleanup")
            if cleanup is not None:
                units = cleanup(process.pid)
                scope_cleanups.append({"instance": index, "pid": process.pid, "units": units})
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            cleanup_errors.append(f"{type(exc).__name__}: {exc}")

    def event(kind, index):
        events.append({"kind": kind, "instance": index,
                       "elapsed_ms": (time.monotonic_ns() - started) // 1_000_000})

    def notify_pressure():
        nonlocal pressure_notified
        # Reserve room for in-flight evidence, final packets and synthesis. A
        # burst can still cross a hard bound: this is an early handoff, not a
        # claim of an atomic disk quota. Hard limits remain unchanged.
        pressured = (peak_output * 4 >= output_bytes * 3
                     or peak_output_entries * 4 >= output_entries * 3
                     or scratch_bytes is not None and peak_scratch * 10 >= scratch_bytes * 9
                     or peak_scratch_entries * 10 >= scratch_entries * 9)
        if pressure_notified or not pressured:
            return
        pressure_notified = True
        for index, job in enumerate(jobs):
            if "pressure_file" in job:
                write_new(job["pressure_file"], {"profile": "proofgraph.resource-pressure/1",
                          "reason": "storage_pressure", "retained_bytes": peak_output,
                          "scratch_bytes": peak_scratch})
                event("resource_pressure_handoff", index)

    def scan_should_stop():
        now = time.monotonic_ns()
        return (now >= deadline or
                any(index not in finished and process.poll() is not None
                    for index, process in enumerate(processes)) or
                any(ordinal not in injected and now - started >= fault["after_ms"] * 1_000_000
                    for ordinal, fault in enumerate(faults)))

    def measure_scratch(*, final=False):
        nonlocal peak_scratch, peak_scratch_entries, scratch_samples, last_scratch_complete
        measurements = [scratch_usage(job["scratch"], entry_limit=scratch_entries,
                                      should_stop=None if final else scan_should_stop)
                        for job in jobs if "scratch" in job]
        scratch_samples += 1
        observed_bytes = sum(item["bytes"] for item in measurements)
        peak_scratch = max(peak_scratch, observed_bytes)
        peak_scratch_entries = max(peak_scratch_entries,
                                   max((item["entries"] for item in measurements), default=0))
        last_scratch_complete = all(item["complete"] for item in measurements)
        if observed_bytes > scratch_bytes:
            return "scratch"
        if any(item["entry_limit_exceeded"] for item in measurements):
            return "scratch_entries"
        return None

    def measure_output():
        nonlocal peak_output, peak_output_entries
        total, entries, oversized_file = 0, output_root_entries, False
        for job in jobs:
            measured = tree_usage(job["output"], max_entries=max(0, output_entries - entries),
                                  file_limit=output_file_bytes)
            total += measured["bytes"]
            entries += measured["entries"]
            oversized_file = measured["file_limit_exceeded"]
            if entries > output_entries or oversized_file:
                break
        peak_output = max(peak_output, total)
        peak_output_entries = max(peak_output_entries, entries)
        if entries > output_entries:
            return "retained_entries"
        if total > output_bytes:
            return "retained"
        if oversized_file:
            return "retained_file"
        return None

    status = "completed"
    finished = {}
    try:
        for job in jobs:
            if time.monotonic_ns() >= deadline:
                status = "timeout"
                break
            stream = (job["output"] / "process.log").open("xb")
            streams.append(stream)
            with defer_termination_signals():
                process = subprocess.Popen(job["argv"], cwd=job["cwd"], env=job["env"],
                                           stdout=stream, stderr=subprocess.STDOUT,
                                           stdin=subprocess.DEVNULL, start_new_session=True)
                processes.append(process)
            event("process_started", len(processes) - 1)
        while status == "completed":
            now = time.monotonic_ns()
            if now >= deadline:
                status = "timeout"
                break
            for ordinal, fault in enumerate(faults):
                index = fault["instance"]
                if ordinal not in injected and now - started >= fault["after_ms"] * 1_000_000:
                    injected.add(ordinal)
                    if processes[index].poll() is None:
                        clean(index)
                        if cleanup_errors:
                            raise ExperimentError("producer cleanup could not be verified")
                        event("fault_kill", index)
                        if fault.get("restart", False) and time.monotonic_ns() < deadline:
                            job = jobs[index]
                            argv = job.get("resume_argv")
                            if argv is None:
                                raise ExperimentError("restart requires an explicit resume command")
                            with defer_termination_signals():
                                processes[index] = subprocess.Popen(argv, cwd=job["cwd"], env=job["env"],
                                    stdout=streams[index], stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True)
                                cleaned.discard(index)
                            event("process_restarted", index)
                    else:
                        event("fault_missed_already_exited", index)
            for index, process in enumerate(processes):
                if index not in finished and process.poll() is not None:
                    finished[index] = now
                    if index not in cleaned:
                        clean(index)
                        if cleanup_errors:
                            raise ExperimentError("producer cleanup could not be verified")
                    event("process_exited", index)
            for index, job in enumerate(jobs):
                for name in candidate_files:
                    path = job["output"] / name
                    if not path.exists():
                        continue
                    try:
                        before = path.stat()
                        payload = regular_bytes(path)
                        after = path.stat()
                    except FileNotFoundError:
                        continue
                    if (before.st_mtime_ns, before.st_size) != (after.st_mtime_ns, after.st_size):
                        continue
                    digest = sha256_digest(payload)
                    key = (index, name, digest)
                    if key not in seen:
                        seen.add(key)
                        if len(seen) > MAX_FILES:
                            raise ExperimentError("candidate observation limit exceeded")
                        observations.append({"artifact":f"{index:03d}/{name}", "digest":digest,
                            "elapsed_ms":(time.monotonic_ns()-started)//1_000_000})
            output_limit = measure_output()
            if output_limit is not None:
                status = "output_limit"
                limit_kind = output_limit
                break
            if scratch_bytes is not None and now >= next_scratch_sample:
                scratch_limit = measure_scratch()
                next_scratch_sample = time.monotonic_ns() + SCRATCH_SAMPLE_INTERVAL_NS
                if scratch_limit is not None:
                    status = "output_limit"
                    limit_kind = scratch_limit
                    break
            now = time.monotonic_ns()  # A filesystem scan may have used part of the deadline.
            notify_pressure()
            if len(finished) == len(processes):
                break
            if now >= deadline:
                status = "timeout"
                break
            time.sleep(min(0.10 if scratch_bytes is not None else 0.02, (deadline - now) / 1e9))
        for index, process in enumerate(processes):
            elapsed = (finished.get(index, time.monotonic_ns()) - started) // 1_000_000
            rows.append({"returncode": process.poll(), "elapsed_ms": elapsed})
        if status == "completed" and any(row["returncode"] != 0 for row in rows):
            status = "failed"
    finally:
        for index, process in enumerate(processes):
            if index not in cleaned:
                clean(index)
                event("process_stopped", index)
        for stream in streams:
            stream.close()
        if cleanup_errors:
            raise ExperimentError("producer cleanup could not be verified: " + "; ".join(cleanup_errors))
    # A producer can write between the final sample and scope teardown. Classify
    # that overshoot before inventorying, rather than masking it as invalid data.
    final_limit = measure_output()
    if final_limit is not None:
        status, limit_kind = "output_limit", final_limit
    if scratch_bytes is not None:
        scratch_limit = measure_scratch(final=True)
        if scratch_limit is not None and limit_kind not in {"retained", "retained_entries", "retained_file"}:
            status, limit_kind = "output_limit", scratch_limit
    for ordinal, fault in enumerate(faults):
        if ordinal not in injected:
            event("fault_not_reached", fault["instance"])
    return {"status": status, "elapsed_ms": (time.monotonic_ns() - started) // 1_000_000,
            "processes": rows, "events": events, "artifact_observations":observations,
            "managed_scope_cleanup": scope_cleanups,
            "storage": {"peak_retained_bytes": peak_output, "peak_scratch_bytes": peak_scratch,
                        "retained_byte_limit": output_bytes, "scratch_byte_limit": scratch_bytes,
                        "peak_retained_entries": peak_output_entries,
                        "retained_entry_limit": output_entries,
                        "retained_file_byte_limit": output_file_bytes,
                        "retained_entry_limit_scope": "aggregate_files_and_directories",
                        "retained_root_entries": output_root_entries,
                        "scratch_entry_limit": scratch_entries if scratch_bytes is not None else None,
                        "scratch_entry_limit_scope": "per_instance",
                        "peak_scratch_entries_per_instance": peak_scratch_entries,
                        "scratch_scans": scratch_samples, "final_scratch_scan_complete": last_scratch_complete,
                        "scratch_sample_interval_ms": SCRATCH_SAMPLE_INTERVAL_NS // 1_000_000,
                        "scratch_measurements": "sampled lower bounds when a scan is interrupted or entry-limited"},
            **({"limit_kind": limit_kind} if limit_kind is not None else {})}
