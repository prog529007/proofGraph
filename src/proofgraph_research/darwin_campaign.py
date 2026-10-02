"""Native macOS research containment, separate from verifier authority.

The trusted client can contact its model service. Its model commands use a
client-owned Seatbelt sandbox with the declared research network policy.
Resource ceilings are sampled process-tree limits, not cgroup guarantees.
"""
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.executor_darwin_v2 import _macho_architectures, _native_darwin_identity

PERMISSION_PROFILE = "proofgraph_darwin_campaign"
SYSTEM_READ_ROOTS = ("/System", "/usr/lib", "/usr/share", "/bin", "/usr/bin",
                     "/sbin", "/private/etc", "/Library/Apple")


def native_identity(profile):
    machine = {"darwin-arm64": "arm64", "darwin-x86_64": "x86_64"}.get(profile)
    if machine is None or sys.platform != "darwin":
        raise ValueError("a native darwin-arm64 or darwin-x86_64 host is required")
    facts = _native_darwin_identity(machine)
    require_native(Path(sys.executable).resolve(strict=True), machine)
    return {"profile": profile, "machine": machine, "host": list(facts)}


def require_native(path, machine):
    if machine not in _macho_architectures(path):
        raise ValueError(f"{path} does not contain native {machine} code")


def compact_roots(paths):
    roots = sorted({Path(p).resolve(strict=True) for p in paths}, key=str)
    return tuple(p for p in roots if not any(q in p.parents for q in roots))


def _dylib_install_names(executables):
    """Yield the absolute non-system install names the executables load, transitively."""
    pending, visited = list(executables), set()
    while pending:
        path = pending.pop().resolve(strict=True)
        if path in visited:
            continue
        visited.add(path)
        result = subprocess.run(("/usr/bin/otool", "-L", str(path)), capture_output=True,
                                timeout=10, check=True)
        for line in result.stdout.decode().splitlines()[1:]:
            name = line.strip().split(" (", 1)[0]
            if not name.startswith("/") or name.startswith(("/System/", "/usr/lib/")):
                continue
            yield Path(name)
            dependency = Path(name).resolve(strict=True)
            if dependency not in visited:
                pending.append(dependency)


def dylib_dependencies(executables):
    """Capture non-system absolute Mach-O dependencies, including Homebrew links.

    Relative install names stay within the declared tool installation. macOS
    shared-cache libraries are supplied by the bound OS, not readable files.
    """
    return tuple(sorted({name.resolve(strict=True) for name in _dylib_install_names(executables)}, key=str))


def dylib_link_roots(executables):
    """Capture the symbolic links the install names traverse before they resolve.

    Homebrew records install names through its ``opt/<formula>`` links. The
    resolved files sit inside declared roots, but a sandbox that denies the
    link's parent region (the operator home under the Claude Code client)
    cannot follow the link. Each first symbolic-link component of an install
    name is returned unresolved so that it can be re-opened by itself.
    """
    links = set()
    for name in _dylib_install_names(executables):
        for prefix in (Path(*name.parts[:count]) for count in range(2, len(name.parts) + 1)):
            if prefix.is_symlink():
                links.add(prefix)
                break
    return tuple(sorted(links, key=str))


def python_runtime(python):
    result = subprocess.check_output((str(python), "-I", "-S", "-c",
        "import json,sys,sysconfig; print(json.dumps([sys.base_prefix,sysconfig.get_path('stdlib')]))"),
        timeout=10)
    prefix, stdlib = (Path(p).resolve(strict=True) for p in json.loads(result))
    extensions = tuple(sorted((stdlib / "lib-dynload").glob("*.so")))
    return compact_roots((prefix, stdlib)), extensions


def seatbelt_policy(read_paths, write_paths, *, network=True, denied_paths=()):
    # Keep the macOS service/syscall surface needed by the trusted native
    # runtime; constrain filesystem access and external process signalling.
    rules = ["(version 1)", "(allow default)", "(deny file-read*)",
             "(deny file-write*)", "(allow file-read-metadata)",
             "(deny signal (target others))"]
    rules.append('(allow file-read* (literal "/"))')
    for path in (*[Path(p) for p in SYSTEM_READ_ROOTS if Path(p).exists()], *read_paths):
        rules.append(f"(allow file-read* (subpath {json.dumps(str(path))}))")
        for parent in path.parents:
            rules.append(f"(allow file-read* (literal {json.dumps(str(parent))}))")
    for path in write_paths:
        rules.append(f"(allow file-read* file-write* (subpath {json.dumps(str(path))}))")
    rules.append('(allow file-read* file-write* (literal "/dev/null") (literal "/dev/urandom") (literal "/dev/random"))')
    for path in denied_paths:
        rules.append(f"(deny file-read* file-write* (subpath {json.dumps(str(path))}))")
    if not network:
        rules.append("(deny network*)")
    return "\n".join(rules)


def model_permissions(read_paths):
    entries = {'":minimal"': '"read"', '":workspace_roots"':
               '{"."="write", ".codex-state"="deny", ".darwin-monitor.json"="deny", "control"="read", "inputs"="read", "raw"="deny"}'}
    entries.update({json.dumps(str(path)): '"read"' for path in read_paths})
    # Mach-O install names may traverse Homebrew's opt symlink before opening
    # the already declared Cellar file. Codex also constrains link traversal.
    for path in read_paths:
        if "Cellar" in path.parts:
            index = path.parts.index("Cellar")
            if len(path.parts) > index + 2:
                alias = Path(*path.parts[:index]) / "opt" / path.parts[index+1]
                if alias.is_symlink() and alias.resolve(strict=True) in (path, *path.parents):
                    # Codex canonicalizes a symlink rule to its destination.
                    # Its parent must remain readable to traverse the alias.
                    entries[json.dumps(str(alias.parent))] = '"read"'
    return "{" + ",".join(key + "=" + value for key, value in entries.items()) + "}"


@dataclass(frozen=True)
class DarwinCampaignLimits:
    memory_bytes: int
    processes: int
    workspace_bytes: int = 2 * 1024**3

    def __post_init__(self):
        for name, lower, upper in (("memory_bytes", 64*1024**2, 1024**4),
                                   ("processes", 8, 4096),
                                   ("workspace_bytes", 1024**2, 1024**4)):
            value = getattr(self, name)
            if type(value) is not int or not lower <= value <= upper:
                raise ValueError(f"invalid Darwin campaign {name}")

    def identity_dict(self):
        return {"profile": "proofgraph.research.darwin-campaign-limits/1",
                "memory_bytes": self.memory_bytes, "processes": self.processes,
                "workspace_bytes": self.workspace_bytes,
                "enforcement": "sampled-descendant-rss-processes-workspace",
                "swap_limit": None, "poll_interval_ms": 50}

    def wrap_argv(self, argv, scratch, timeout_ms):
        helper = Path(__file__).with_name("_darwin_campaign_supervisor.py").resolve(strict=True)
        return (str(Path(sys.executable).resolve(strict=True)), "-I", "-S", "-B", str(helper),
                str(os.getpid()), str(timeout_ms), str(self.memory_bytes), str(self.processes),
                str(self.workspace_bytes), str(scratch), *argv)


def require_host_capacity(limits, parallel, reserve):
    limits.__post_init__()
    if not 1 <= parallel <= 4 or reserve < 512*1024**2:
        raise ValueError("invalid Darwin host admission allocation")
    total = int(subprocess.check_output(("/usr/sbin/sysctl", "-n", "hw.memsize"), timeout=5))
    if parallel * limits.memory_bytes + reserve > total:
        raise ValueError("host RAM cannot cover parallel node allowances and reserve")


def source_identity():
    from proofgraph import executor_darwin_v2
    paths = (Path(__file__), Path(__file__).with_name("_darwin_campaign_supervisor.py"),
             Path(executor_darwin_v2.__file__), Path(sys.executable).resolve(strict=True))
    return sha256_digest(canonical_json_bytes({str(p): sha256_digest(p.read_bytes()) for p in paths}))
