"""Frozen, authority-inert specifications for comparative research experiments.

This is an operational experiment boundary, not a new verifier or sandbox.
Input bytes and declared implementations are pinned; ambient runtime knowledge
and model training data are explicitly outside this layer's guarantees.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tempfile
import zipfile

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest


PROFILE = "proofgraph.research.experiment/1"
MAX_BYTES = 64 * 1024 * 1024
# Aggregate opaque certificates are not bounded like JSON messages. Keep the
# separate 64 MiB input/JSON limit unchanged.
MAX_RETAINED_BYTES = 64 * 1024**3
DEFAULT_NATIVE_RETAINED_BYTES = 32 * 1024**3
MAX_RETAINED_FILE_BYTES = 512 * 1024 * 1024
MAX_FILES = 8192
MAX_RETAINED_ENTRIES = 100_000
DEFAULT_SCRATCH_ENTRIES = 100_000
MAX_SCRATCH_ENTRIES = 10_000_000
ADAPTERS = {"command", "adaptive", "adaptive-single", "adaptive-independent", "adaptive-stream", "openprover"}


class ExperimentError(ValueError):
    pass


def exact(value, keys, label):
    if type(value) is not dict or set(value) != set(keys.split()):
        raise ExperimentError(f"{label}: expected fields {keys}")
    return value


def integer(value, low, high, label):
    if type(value) is not int or not low <= value <= high:
        raise ExperimentError(f"{label}: expected integer in {low}..{high}")
    return value


def identifier(value):
    if (type(value) is not str or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", value)
            or "--" in value):
        raise ExperimentError("expected a short lowercase identifier")
    return value


def relative(value):
    if (type(value) is not str or not value or value == "." or "\0" in value or len(value) > 512
        or PurePosixPath(value).is_absolute() or ".." in PurePosixPath(value).parts
        or PurePosixPath(value).as_posix() != value or "\\" in value):
        raise ExperimentError("expected a normalized relative path")
    return value


def strings(value):
    if (type(value) is not list or len(value) > 256
        or any(type(item) is not str or not item or "\0" in item or len(item) > 8192 for item in value)):
        raise ExperimentError("expected a bounded string array")
    return value


def read_json(path):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ExperimentError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    payload = regular_bytes(Path(path))
    value = json.loads(payload, object_pairs_hook=pairs)
    canonical_json_bytes(value)  # Reject NaN/Infinity and unsupported values.
    return value


def regular_bytes(path, limit=MAX_BYTES):
    path = Path(path)
    if path.is_symlink():
        raise ExperimentError(f"symlink is not a frozen file: {path}")
    # Nonblocking open prevents a FIFO supplied as an artifact from hanging a check.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ExperimentError(f"not a bounded regular file: {path}")
        payload = stream.read(limit + 1)
    if len(payload) > limit:
        raise ExperimentError("file exceeded byte limit")
    return payload


def snapshot_file(path, *, limit=MAX_BYTES, destination=None):
    """Stream a bounded regular file into its digest and optional private copy."""
    path = Path(path)
    if path.is_symlink():
        raise ExperimentError(f"symlink is not a frozen file: {path}")
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ExperimentError(f"not a bounded regular file: {path}")
        digest, total = hashlib.sha256(), 0
        while payload := stream.read(min(1024 * 1024, limit - total + 1)):
            total += len(payload)
            if total > limit:
                raise ExperimentError("file exceeded byte limit")
            digest.update(payload)
            if destination is not None:
                destination.write(payload)
    return {"digest": "sha256:" + digest.hexdigest(), "size": total,
            "executable": bool(info.st_mode & 0o111)}


def inventory(root, *, limit=MAX_BYTES, max_entries=None, file_limit=MAX_BYTES):
    """Hash a snapshot; evidence may declare a separate files-and-directories cap.

    Inputs and implementation bindings retain their historical MAX_FILES bound.
    The optional evidence cap also counts empty directories, even though only
    regular files belong in the content inventory.
    """
    if max_entries is not None:
        integer(max_entries, 1, MAX_RETAINED_ENTRIES, "retained entries")
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ExperimentError("snapshot root must be a real directory")
    def failed(error):
        raise error

    result, total, count = {}, 0, 0
    for directory, directories, files in os.walk(root, followlinks=False, onerror=failed):
        directories.sort()
        for item in sorted([*directories, *files]):
            path = Path(directory) / item
            if path.is_symlink():
                raise ExperimentError(f"snapshot contains a symlink: {path}")
            count += 1
            if max_entries is not None and count > max_entries:
                raise ExperimentError("snapshot exceeds entry limit")
            if path.is_dir():
                continue
            name = relative(path.relative_to(root).as_posix())
            entry = snapshot_file(path, limit=file_limit)
            total += entry["size"]
            if (max_entries is None and len(result) >= MAX_FILES) or total > limit:
                raise ExperimentError("snapshot exceeds file/byte limit")
            result[name] = entry
    return result


def retained_limit(spec):
    """Frozen aggregate evidence cap, separate from file and JSON limits."""
    return spec.get("controls", {}).get("native_storage", {}).get(
        "retained_bytes", spec["budget"]["output_bytes"])


def retained_entry_limit(spec):
    """Frozen aggregate evidence entries; legacy experiments keep their cap."""
    return spec.get("controls", {}).get("native_storage", {}).get(
        "retained_entries", MAX_FILES)


def retained_file_limit(spec):
    """Opaque evidence files can be larger; JSON/input reads remain bounded."""
    return spec.get("controls", {}).get("native_storage", {}).get(
        "retained_file_bytes", MAX_BYTES)


def identity(path):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ExperimentError(f"implementation binding must be canonical: {path}")
    if path.is_dir():
        return sha256_digest(canonical_json_bytes(inventory(path)))
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > 2 * 1024**3:
            raise ExperimentError("runtime binding must be a regular file of at most 2 GiB")
        # Executables can be much larger than retained proof artifacts.
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return "sha256:" + digest


def command(value, frozen=False):
    exact(value, "argv bindings env inherit_env", "command")
    if not strings(value["argv"]) or not Path(value["argv"][0]).is_absolute():
        raise ExperimentError("command executable must be absolute")
    strings(value["inherit_env"])
    if len(set(value["inherit_env"])) != len(value["inherit_env"]):
        raise ExperimentError("duplicate inherited environment variable")
    if type(value["env"]) is not dict:
        raise ExperimentError("command environment must be an object")
    for key in [*value["env"], *value["inherit_env"]]:
        if not re.fullmatch(r"[A-Z][A-Z0-9_]*", key):
            raise ExperimentError("invalid environment key")
    if set(value["env"]) & set(value["inherit_env"]):
        raise ExperimentError("environment key is both fixed and inherited")
    for item in value["env"].values():
        strings([item])
    if frozen:
        if type(value["bindings"]) is not dict or not value["bindings"]:
            raise ExperimentError("missing implementation bindings")
        for path, digest in value["bindings"].items():
            if not Path(path).is_absolute():
                raise ExperimentError("relative implementation binding")
            validate_digest(digest)
        if value["argv"][0] not in value["bindings"]:
            raise ExperimentError("executable is not pinned")
    else:
        strings(value["bindings"])
    return value


def validate_inventory(entries):
    if type(entries) is not dict or len(entries) > MAX_FILES:
        raise ExperimentError("invalid input inventory")
    total = 0
    for path, entry in entries.items():
        relative(path)
        exact(entry, "digest size executable", "file")
        validate_digest(entry["digest"])
        total += integer(entry["size"], 0, MAX_BYTES, "file size")
        if type(entry["executable"]) is not bool:
            raise ExperimentError("invalid executable bit")
    if total > MAX_BYTES:
        raise ExperimentError("oversized input")


def validate(spec, frozen=False):
    from .experiment_adapters import allocation, protocol_argv, adaptive_model_profile

    version = spec.get("schema_version") if type(spec) is dict else None
    fields = "schema_version name comparison repetitions order_seed budget knowledge tasks arms"
    exact(spec, fields + (" controls" if version == 2 else ""), "experiment")
    if type(spec["schema_version"]) is not int or spec["schema_version"] not in (1, 2):
        raise ExperimentError("unsupported experiment version")
    identifier(spec["name"])
    if spec["comparison"] not in {"controlled", "systems"}:
        raise ExperimentError("comparison must be controlled or systems")
    integer(spec["repetitions"], 1, 100, "repetitions")
    integer(spec["order_seed"], 0, 2**32 - 1, "order seed")
    budget = exact(spec["budget"], "wall_time_ms worker_time_ms checker_time_ms output_bytes", "budget")
    for key in ("wall_time_ms", "checker_time_ms"):
        integer(budget[key], 1, 7 * 86400_000, key)
    # Aggregate researcher time is not elapsed time: eight workers need eight
    # researcher-hours for each hour of the unchanged wall-clock allocation.
    integer(budget["worker_time_ms"], 1, 8 * 7 * 86400_000, "worker_time_ms")
    integer(budget["output_bytes"], 1024, MAX_BYTES, "output bytes")
    knowledge = exact(spec["knowledge"], "network runtime_fingerprint description", "knowledge")
    if knowledge["network"] not in {"open", "disabled"}:
        raise ExperimentError("unsupported network policy")
    validate_digest(knowledge["runtime_fingerprint"])
    strings([knowledge["description"]])
    for group in ("tasks", "arms"):
        if type(spec[group]) is not list or not 1 <= len(spec[group]) <= 64:
            raise ExperimentError(f"{group} must contain 1..64 entries")
        if any(type(item) is not dict or "id" not in item for item in spec[group]):
            raise ExperimentError(f"{group} entries must be objects with IDs")
        ids = [identifier(item["id"]) for item in spec[group]]
        if len(ids) != len(set(ids)):
            raise ExperimentError(f"duplicate {group} ID")
    for task in spec["tasks"]:
        exact(task, "id inputs problem obligations checker lean_project lean_statement", "task")
        relative(task["problem"])
        obligations = strings(task["obligations"])
        if not obligations or len(obligations) != len(set(obligations)):
            raise ExperimentError("obligations must be nonempty and unique")
        for item in obligations:
            identifier(item)
        for key in ("lean_project", "lean_statement"):
            if task[key] is not None:
                relative(task[key])
        command(task["checker"], frozen)
        protocol_argv(task["checker"], "request.json")
        if frozen:
            validate_inventory(task["inputs"])
            if task["problem"] not in task["inputs"]:
                raise ExperimentError("missing problem")
            if task["lean_statement"] is not None and task["lean_statement"] not in task["inputs"]:
                raise ExperimentError("missing Lean statement")
        elif type(task["inputs"]) is not str or not Path(task["inputs"]).is_absolute():
            raise ExperimentError("task inputs must name an absolute directory")
    for arm in spec["arms"]:
        exact(arm, "id adapter command model workers node_limit options", "arm")
        if arm["adapter"] not in ADAPTERS:
            raise ExperimentError("unknown adapter")
        command(arm["command"], frozen)
        strings([arm["model"]])
        integer(arm["workers"], 1, 32, "workers")
        if arm["node_limit"] is None:
            if arm["adapter"] not in {"adaptive", "adaptive-stream"}:
                raise ExperimentError("unlimited nodes require an adaptive graph or persistent stream")
        else:
            integer(arm["node_limit"], 1, 1000, "node limit")
        strings(arm["options"])
        allocation(arm, budget)
        if arm["adapter"] == "command":
            protocol_argv(arm["command"], "request.json")
        if arm["adapter"].startswith("adaptive"):
            adaptive_model_profile(arm)
            if arm["adapter"] in {"adaptive-single", "adaptive-stream"} and arm["workers"] != 1:
                raise ExperimentError("single-agent arm requires one worker")
            if arm["adapter"] == "adaptive" and arm["node_limit"] is not None and arm["node_limit"] < arm["workers"]:
                raise ExperimentError("adaptive node limit is below concurrency")
            if arm["adapter"] == "adaptive" and arm["workers"] > 8:
                raise ExperimentError("adaptive local launcher supports at most eight workers")
            if arm["adapter"] in {"adaptive-single", "adaptive-independent"} and arm["node_limit"] != 1:
                raise ExperimentError("single/independent controls require exactly one node per instance")
            if arm["adapter"] == "adaptive-stream" and arm["node_limit"] is not None:
                raise ExperimentError("persistent stream requires unlimited serial continuations")
        if arm["adapter"] == "openprover" and any(
            task["lean_project"] is None or task["lean_statement"] is None for task in spec["tasks"]
        ):
            raise ExperimentError("OpenProver comparison requires an identical initial Lean project and statement")
    if spec["comparison"] == "controlled":
        if len({arm["model"] for arm in spec["arms"]}) != 1:
            raise ExperimentError("controlled comparison requires the same model")
        if any(arm["adapter"] == "openprover" for arm in spec["arms"]):
            raise ExperimentError("OpenProver must be an explicitly labeled systems comparison")
    if version == 2:
        from .experiment_budget import amounts
        if type(spec["controls"]) is not dict:
            raise ExperimentError("controls must be an object")
        controls = exact(spec["controls"], "isolation read_paths admission_budget faults" +
                         (" library" if "library" in spec["controls"] else "") +
                         (" model_gateway" if "model_gateway" in spec["controls"] else "") +
                         (" native_storage" if "native_storage" in spec["controls"] else "") +
                         (" candidate_files" if "candidate_files" in spec["controls"] else ""), "controls")
        if "native_storage" in controls:
            storage = exact(controls["native_storage"], "scratch_bytes retained_bytes" +
                            (" scratch_entries" if type(controls["native_storage"]) is dict
                             and "scratch_entries" in controls["native_storage"] else "") +
                            (" retained_entries" if type(controls["native_storage"]) is dict
                             and "retained_entries" in controls["native_storage"] else "") +
                            (" retained_file_bytes" if type(controls["native_storage"]) is dict
                             and "retained_file_bytes" in controls["native_storage"] else ""), "native storage")
            integer(storage["scratch_bytes"], 1024, 64 * 1024**3, "scratch bytes")
            integer(storage["retained_bytes"], budget["output_bytes"], MAX_RETAINED_BYTES, "retained bytes")
            integer(storage.get("scratch_entries", DEFAULT_SCRATCH_ENTRIES),
                    1, MAX_SCRATCH_ENTRIES, "scratch entries")
            integer(storage.get("retained_entries", MAX_FILES),
                    1, MAX_RETAINED_ENTRIES, "retained entries")
            integer(storage.get("retained_file_bytes", MAX_BYTES),
                    1024, MAX_RETAINED_FILE_BYTES, "retained file bytes")
            if any(not arm["adapter"].startswith("adaptive") for arm in spec["arms"]):
                raise ExperimentError("separate native scratch requires only native adaptive arms")
        if "library" in controls:
            library = exact(controls["library"], "inputs arms", "library treatment")
            strings(library["arms"])
            ids = [arm["id"] for arm in spec["arms"]]
            if not library["arms"] or len(set(library["arms"])) != len(library["arms"]) or not set(library["arms"]) < set(ids):
                raise ExperimentError("library treatment requires distinct on/off arms")
            if any(arm["adapter"] == "openprover" for arm in spec["arms"]):
                raise ExperimentError("OpenProver library treatment needs an explicit project import adapter")
            if frozen:
                validate_inventory(library["inputs"])
            elif type(library["inputs"]) is not str or not Path(library["inputs"]).is_absolute():
                raise ExperimentError("library inputs must be an absolute directory")
        if controls["isolation"] not in {"declared", "offline-seatbelt"}:
            raise ExperimentError("unknown isolation mode")
        if frozen:
            if type(controls["read_paths"]) is not dict:
                raise ExperimentError("read paths must be pinned")
            for path, digest in controls["read_paths"].items():
                if not Path(path).is_absolute():
                    raise ExperimentError("read path must be absolute")
                validate_digest(digest)
        else:
            strings(controls["read_paths"])
        if controls["admission_budget"] is not None:
            amounts(controls["admission_budget"])
            if "model_gateway" not in controls and any(arm["adapter"] != "command" for arm in spec["arms"]):
                raise ExperimentError("native adapters do not implement shared request admission")
            if controls["isolation"] != "declared":
                raise ExperimentError("offline single-process tools cannot dispatch model requests")
        if "candidate_files" in controls:
            strings(controls["candidate_files"])
            if len(controls["candidate_files"]) > 32 or len(set(controls["candidate_files"])) != len(controls["candidate_files"]):
                raise ExperimentError("at most 32 unique candidate paths can be observed")
            for name in controls["candidate_files"]:
                relative(name)
        if "model_gateway" in controls:
            from .experiment_gateway import validate_gateway
            validate_gateway(controls["model_gateway"])
            if controls["admission_budget"] is None or spec["knowledge"]["network"] != "disabled":
                raise ExperimentError("native gateway requires a shared budget and restricted research")
            if any(not arm["adapter"].startswith("adaptive") or arm["command"]["inherit_env"] for arm in spec["arms"]):
                raise ExperimentError("native gateway requires adaptive arms without inherited environment")
            if any("--codex-home" in arm["options"] for arm in spec["arms"]):
                raise ExperimentError("gateway owns the empty native auth home")
            from .adaptive_codex import ADAPTIVE_MODEL_PROFILES
            if any(ADAPTIVE_MODEL_PROFILES[adaptive_model_profile(arm)][0] != "codex" for arm in spec["arms"]):
                raise ExperimentError("the model gateway supports Codex model profiles only")
            credential = controls["model_gateway"]["api_key_env"]
            if any(credential in arm["command"]["env"] for arm in spec["arms"]):
                raise ExperimentError("provider credential cannot enter the worker environment")
        if controls["isolation"] == "offline-seatbelt":
            if spec["knowledge"]["network"] != "disabled" or any(
                arm["adapter"] != "command" or arm["workers"] != 1 for arm in spec["arms"]
            ):
                raise ExperimentError("offline-seatbelt requires offline single-process command arms")
        if type(controls["faults"]) is not list or len(controls["faults"]) > 32:
            raise ExperimentError("invalid fault plan")
        indices = set()
        for fault in controls["faults"]:
            exact(fault, "instance after_ms" + (" restart" if "restart" in fault else ""), "fault")
            if "restart" in fault and type(fault["restart"]) is not bool:
                raise ExperimentError("restart must be boolean")
            if fault.get("restart", False) and any(not arm["adapter"].startswith("adaptive") for arm in spec["arms"]):
                raise ExperimentError("planned restart requires a native adaptive resume adapter")
            integer(fault["instance"], 0, 31, "fault instance")
            integer(fault["after_ms"], 1, spec["budget"]["wall_time_ms"], "fault time")
            if fault["instance"] in indices:
                raise ExperimentError("duplicate fault instance")
            indices.add(fault["instance"])
            for arm in spec["arms"]:
                plan = allocation(arm, spec["budget"])
                if fault["instance"] >= plan["instances"] or fault["after_ms"] >= plan["instance_wall_time_ms"]:
                    raise ExperimentError("fault lies outside an arm allocation")
    if len(spec["tasks"]) * len(spec["arms"]) * spec["repetitions"] > 4096:
        raise ExperimentError("experiment exceeds 4096 trials")
    return spec


def write_new(path, value):
    payload = canonical_json_bytes(value)
    path = Path(path)
    descriptor, temporary = tempfile.mkstemp(prefix=".publish-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path)  # Atomic publication with no overwrite.
    finally:
        Path(temporary).unlink()


def pin_command(value):
    result = json.loads(json.dumps(value))
    executable = str(Path(result["argv"][0]).resolve(strict=True))
    result["argv"][0] = executable
    paths = {executable, *result["bindings"]}
    # Absolute file arguments are implementations too, e.g. Python scripts.
    paths.update(item for item in result["argv"][1:] if Path(item).is_absolute() and Path(item).exists())
    result["bindings"] = {path: identity(path) for path in sorted(paths)}
    return result


def verify_command(value):
    for path, expected in value["bindings"].items():
        if identity(path) != expected:
            raise ExperimentError(f"implementation changed: {path}")


def freeze(spec, destination):
    validate(spec)
    destination = Path(destination).absolute()
    for task in spec["tasks"]:
        if destination.resolve().is_relative_to(Path(task["inputs"]).resolve()):
            raise ExperimentError("experiment destination is inside its input snapshot")
    destination.mkdir(mode=0o700, parents=False, exist_ok=False)
    objects = destination / "objects"
    objects.mkdir(mode=0o700)
    result = json.loads(json.dumps(spec))
    for source, task in zip(spec["tasks"], result["tasks"], strict=True):
        task["inputs"] = inventory(source["inputs"])
        for name, entry in task["inputs"].items():
            payload = regular_bytes(Path(source["inputs"]) / name)
            if sha256_digest(payload) != entry["digest"]:
                raise ExperimentError("input changed during freezing")
            target = objects / entry["digest"][7:]
            if not target.exists():
                with target.open("xb") as stream:
                    stream.write(payload)
                target.chmod(0o400)
        if any(arm["adapter"].startswith("adaptive") for arm in spec["arms"]):
            bundle_task(task, objects)
        task["checker"] = pin_command(task["checker"])
    library = result.get("controls", {}).get("library")
    if library is not None:
        from .experiment_library import validate_finite_library
        source = Path(library["inputs"])
        if destination.resolve().is_relative_to(source.resolve()):
            raise ExperimentError("experiment destination is inside library inputs")
        library["inputs"] = inventory(source)
        validate_finite_library(source)
        if inventory(source) != library["inputs"]:
            raise ExperimentError("library changed during semantic validation")
        for name, entry in library["inputs"].items():
            payload = regular_bytes(source / name)
            if sha256_digest(payload) != entry["digest"]:
                raise ExperimentError("library changed during freeze")
            target = objects / entry["digest"][7:]
            if not target.exists():
                target.write_bytes(payload)
                target.chmod(0o400)
        for task in result["tasks"]:
            if any(name == "proofgraph-library" or name.startswith("proofgraph-library/") or
                   name == "proofgraph-experiment-library-task.md" for name in task["inputs"]):
                raise ExperimentError("task uses reserved library treatment paths")
    for arm in result["arms"]:
        for flag, value in zip(arm["options"][::2], arm["options"][1::2]):
            if flag in {"--codex", "--claude", "--bubblewrap", "--python", "--shell", "--lean", "--cadical"}:
                path = Path(value)
                if not path.is_absolute():
                    raise ExperimentError("native tool options must be absolute paths")
                arm["command"]["bindings"].append(str(path.resolve(strict=True)))
        arm["command"] = pin_command(arm["command"])
    if result["schema_version"] == 2:
        result["controls"]["read_paths"] = {path: identity(path) for path in result["controls"]["read_paths"]}
    validate(result, frozen=True)
    body = {"spec": result, "harness_digest": harness_digest()}
    record = {"profile": PROFILE, **body, "digest": sha256_digest(canonical_json_bytes(body))}
    write_new(destination / "experiment.json", record)
    return record


def bundle_task(task, objects):
    """Give the root-file-only adaptive runner every frozen supporting byte.

    All arms in a mixed experiment receive this same derived problem text.
    The archive contains only the declared inputs, never checker bindings.
    """
    name = "proofgraph-experiment-task.md"
    if name in task["inputs"]:
        raise ExperimentError(f"reserved task bundle name: {name}")
    original = regular_bytes(objects / task["inputs"][task["problem"]]["digest"][7:]).decode("utf-8")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path, entry in sorted(task["inputs"].items()):
            info = zipfile.ZipInfo(path, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o100500 if entry["executable"] else 0o100400) << 16
            archive.writestr(info, regular_bytes(objects / entry["digest"][7:]))
    payload = (original + "\n\nFrozen initial files (identical across experimental arms)\n"
               "The ZIP below contains the original problem and all initial context/library files. "
               "Decode the base64 text between the tags, then extract the ZIP into a private working directory "
               "using Python's base64, io and zipfile modules. Paths are relative to that directory. "
               "This supplies inputs; it does not certify any proposed proof.\n"
               "<proofgraph-initial-files>\n" + base64.b64encode(buffer.getvalue()).decode() +
               "\n</proofgraph-initial-files>\n").encode()
    if len(payload) > 8 * 1024 * 1024:
        raise ExperimentError("bundled task exceeds the adaptive runner's 8 MiB root-question limit")
    digest = sha256_digest(payload)
    target = objects / digest[7:]
    if not target.exists():
        target.write_bytes(payload)
        target.chmod(0o400)
    task["inputs"][name] = {"digest": digest, "size": len(payload), "executable": False}
    task["problem"] = name


def load(root):
    record = read_json(Path(root) / "experiment.json")
    exact(record, "profile spec digest harness_digest", "frozen experiment")
    body = {key: record[key] for key in ("spec", "harness_digest")}
    if record["profile"] != PROFILE or record["digest"] != sha256_digest(canonical_json_bytes(body)):
        raise ExperimentError("frozen experiment identity mismatch")
    if record["harness_digest"] != harness_digest():
        raise ExperimentError("experiment harness changed; use the frozen implementation")
    validate(record["spec"], frozen=True)
    return record


def harness_digest():
    modules = ("spec", "adapters", "process", "metrics", "runner", "cli", "budget", "isolation", "library", "lean_checker", "lean_library", "gateway", "transfer")
    return sha256_digest(canonical_json_bytes({name: sha256_digest(regular_bytes(
        Path(__file__).with_name(f"experiment_{name}.py"))) for name in modules}))


def materialize(root, task, destination):
    destination = Path(destination)
    destination.mkdir(mode=0o700)
    for name, entry in task["inputs"].items():
        payload = regular_bytes(Path(root) / "objects" / entry["digest"][7:])
        if len(payload) != entry["size"] or sha256_digest(payload) != entry["digest"]:
            raise ExperimentError("frozen input object mismatch")
        path = destination / name
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(payload)
        path.chmod(0o500 if entry["executable"] else 0o400)
