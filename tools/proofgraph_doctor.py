#!/usr/bin/env python3
"""Report explicit development prerequisites without mutating the workspace."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import importlib.util
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from typing import Callable, Mapping

if __package__ in (None, ""):
    _REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(_REPOSITORY_ROOT / "src"))
else:
    _REPOSITORY_ROOT = Path(__file__).resolve().parents[1]

from proofgraph.canonical import canonical_json_bytes
from proofgraph.sandbox import sandbox_capabilities
from proofgraph_spider_research.lean_role_runtime import (
    SPIDER_LEAN_ROLE_RUNTIME_COMPILER,
)


DOCTOR_TYPE = "proofgraph.development-doctor/1"
LEAN_ROLE_RUNTIME_COMPILER_ENV = "PROOFGRAPH_LEAN_ROLE_RUNTIME_COMPILER"
SUPPORTED_PROFILES = (
    "browser",
    "darwin-portable",
    "lean",
    "linux-sandbox",
    "linux-x86-64-verifier-runtime",
    "portable",
)
_PROFILE_CHECKS = {
    "portable": ("python", "source-imports", "web-ui-assets"),
    "browser": (
        "python",
        "source-imports",
        "web-ui-assets",
        "playwright-package",
        "chromium-binary",
    ),
    "lean": (
        "python",
        "source-imports",
        "lean-toolchain-declaration",
        "pinned-lean",
        "pinned-lake",
        "lean-role-runtime-compiler",
    ),
    "linux-sandbox": (
        "python",
        "source-imports",
        "linux-x86-64",
        "landlock",
        "seccomp",
        "resource-limits",
        "bubblewrap",
    ),
    "linux-x86-64-verifier-runtime": (
        "python",
        "source-imports",
        "linux-verifier-runtime-prerequisites",
        "linux-x86-64",
        "linux-execution-mode",
        "landlock",
        "seccomp",
        "resource-limits",
        "bubblewrap",
        "lean-toolchain-declaration",
        "production-lean-layout",
        "lean-role-runtime-compiler",
    ),
    "darwin-portable": (
        "python",
        "source-imports",
        "web-ui-assets",
        "darwin-host",
        "native-darwin-process",
    ),
}

_LINUX_X86_64_MACHINES = frozenset({"amd64", "x86_64"})
_DARWIN_MACHINES = frozenset({"aarch64", "amd64", "arm64", "x86_64"})
_QEMU_USER_ENVIRONMENT_KEYS = ("QEMU_CPU", "QEMU_LD_PREFIX")
_QEMU_USER_MAP_MARKERS = (
    "qemu-x86_64",
    "qemu-x86_64-static",
    "x86_64-binfmt-p",
)
_PROC_PROBE_LIMIT_BYTES = 1024 * 1024
MINIMUM_PYTHON_VERSION = (3, 14)


@dataclass(frozen=True, slots=True)
class DoctorCheck:
    name: str
    available: bool
    detail: str
    profiles: tuple[str, ...]


def _profiles_for(check_name: str) -> tuple[str, ...]:
    return tuple(
        profile_name
        for profile_name in SUPPORTED_PROFILES
        if check_name in _PROFILE_CHECKS[profile_name]
    )


def _check(name: str, available: bool, detail: str) -> DoctorCheck:
    return DoctorCheck(name, available, detail, _profiles_for(name))


def _source_import_check() -> DoctorCheck:
    try:
        import proofgraph  # noqa: F401
        import proofgraph_research  # noqa: F401
    except Exception as exc:
        return _check("source-imports", False, f"import failed: {type(exc).__name__}")
    return _check("source-imports", True, "proofgraph and proofgraph_research import")


def _web_asset_check(repository_root: Path) -> DoctorCheck:
    asset_root = repository_root / "src/proofgraph_research/web_ui_static"
    required = ("index.html", "styles.css", "app.js")
    available = (
        not asset_root.is_symlink()
        and asset_root.is_dir()
        and all(
            not (asset_root / filename).is_symlink()
            and (asset_root / filename).is_file()
            for filename in required
        )
    )
    return _check(
        "web-ui-assets",
        available,
        "all packaged UI assets present" if available else "packaged UI assets incomplete",
    )


def _playwright_checks() -> tuple[DoctorCheck, DoctorCheck]:
    try:
        package_spec = importlib.util.find_spec("playwright.sync_api")
    except ModuleNotFoundError:
        package_spec = None
    if package_spec is None:
        return (
            _check("playwright-package", False, "Python package unavailable"),
            _check("chromium-binary", False, "cannot resolve without Playwright"),
        )
    package = _check("playwright-package", True, "Python package importable")
    try:
        probe = subprocess.run(
            (
                sys.executable,
                "-c",
                "from playwright.sync_api import sync_playwright\n"
                "with sync_playwright() as client:\n"
                "    client.chromium.launch(headless=True).close()\n",
            ),
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=15,
        )
        available = probe.returncode == 0
    except (OSError, subprocess.SubprocessError) as exc:
        return (
            package,
            _check("chromium-binary", False, f"resolution failed: {type(exc).__name__}"),
        )
    return (
        package,
        _check(
            "chromium-binary",
            available,
            "Playwright Chromium launched" if available else (
                "Chromium launch failed. Run python -m playwright install chromium "
                "and check browser dependencies."
            ),
        ),
    )


def _pinned_tool_paths(repository_root: Path) -> tuple[str | None, Path, Path]:
    declaration = repository_root / "lean-toolchain"
    try:
        raw = declaration.read_bytes()
        identifier = raw.decode("ascii", errors="strict").removesuffix("\n")
    except (OSError, UnicodeError):
        identifier = None
    if identifier is None or not identifier or "\n" in identifier or "\r" in identifier:
        return None, Path(), Path()
    encoded = identifier.replace("/", "--").replace(":", "---")
    elan_root = Path(os.environ.get("ELAN_HOME", str(Path.home() / ".elan")))
    tool_root = elan_root / "toolchains" / encoded / "bin"
    return identifier, tool_root / "lean", tool_root / "lake"


def _lean_checks(repository_root: Path) -> tuple[DoctorCheck, DoctorCheck, DoctorCheck]:
    declaration = repository_root / "lean-toolchain"
    identifier, lean, lake = _pinned_tool_paths(repository_root)
    declared = (
        identifier is not None
        and not declaration.is_symlink()
        and declaration.is_file()
        and "/" in identifier
        and ":" in identifier
    )
    executable: Callable[[Path], bool] = lambda item: item.is_file() and os.access(
        item, os.X_OK
    )
    return (
        _check(
            "lean-toolchain-declaration",
            declared,
            f"exact toolchain {identifier}" if declared else "declaration invalid",
        ),
        _check(
            "pinned-lean",
            declared and executable(lean),
            (
                "exact elan Lean installed"
                if declared and executable(lean)
                else "exact elan Lean unavailable"
            ),
        ),
        _check(
            "pinned-lake",
            declared and executable(lake),
            (
                "exact elan Lake installed"
                if declared and executable(lake)
                else "exact elan Lake unavailable"
            ),
        ),
    )


def _linux_x86_64_platform() -> tuple[bool, str]:
    machine = platform.machine().lower()
    system = platform.system()
    available = (
        sys.platform == "linux"
        and system == "Linux"
        and machine in _LINUX_X86_64_MACHINES
        and sys.maxsize > 2**32
    )
    return (
        available,
        f"platform={sys.platform}; system={system}; machine={machine}; "
        f"pointer_bits={64 if sys.maxsize > 2**32 else 32}",
    )


def _linux_verifier_runtime_prerequisites_check() -> DoctorCheck:
    supported, platform_detail = _linux_x86_64_platform()
    return _check(
        "linux-verifier-runtime-prerequisites",
        supported,
        (
            "Linux x86-64 verifier runtime platform available; deployment "
            "identity and host qualification are separate"
            if supported
            else f"runtime prerequisites unavailable: {platform_detail}"
        ),
    )


def _bounded_proc_text(path: Path) -> str | None:
    try:
        with path.open("rb") as stream:
            payload = stream.read(_PROC_PROBE_LIMIT_BYTES + 1)
    except OSError:
        return None
    if len(payload) > _PROC_PROBE_LIMIT_BYTES:
        return None
    return payload.decode("utf-8", errors="replace")


def _linux_execution_mode_check(
    *,
    proc_root: Path = Path("/proc"),
    environment: Mapping[str, str] | None = None,
) -> DoctorCheck:
    supported, platform_detail = _linux_x86_64_platform()
    if not supported:
        return _check(
            "linux-execution-mode",
            False,
            f"not probed outside Linux x86-64: {platform_detail}",
        )

    selected_environment = os.environ if environment is None else environment
    environment_markers = tuple(
        name for name in _QEMU_USER_ENVIRONMENT_KEYS if selected_environment.get(name)
    )
    if environment_markers:
        return _check(
            "linux-execution-mode",
            False,
            "known qemu-user environment marker: " + ", ".join(environment_markers),
        )

    maps = _bounded_proc_text(proc_root / "self" / "maps")
    cpuinfo = _bounded_proc_text(proc_root / "cpuinfo")
    if maps is None or cpuinfo is None:
        return _check(
            "linux-execution-mode",
            False,
            "cannot inspect bounded /proc execution-mode evidence",
        )
    lowered_maps = maps.lower()
    map_markers = tuple(
        marker for marker in _QEMU_USER_MAP_MARKERS if marker in lowered_maps
    )
    if map_markers:
        return _check(
            "linux-execution-mode",
            False,
            "known qemu-user process mapping: " + ", ".join(map_markers),
        )
    lowered_cpuinfo = cpuinfo.lower()
    x86_cpu_shape = "vendor_id" in lowered_cpuinfo and "flags" in lowered_cpuinfo
    arm_cpu_shape = (
        "cpu architecture" in lowered_cpuinfo
        or "aarch64" in lowered_cpuinfo
        or "features\t" in lowered_cpuinfo
    )
    if arm_cpu_shape or not x86_cpu_shape:
        return _check(
            "linux-execution-mode",
            False,
            "kernel CPU inventory does not have the required x86-64 shape",
        )
    return _check(
        "linux-execution-mode",
        True,
        "no known qemu-user translation indicator; this is not host attestation",
    )


def _production_lean_layout_check(
    repository_root: Path,
    *,
    elan_root: Path = Path("/root/.elan"),
    command_root: Path = Path("/usr/local/bin"),
) -> DoctorCheck:
    supported, platform_detail = _linux_x86_64_platform()
    if not supported:
        return _check(
            "production-lean-layout",
            False,
            f"not inspected outside Linux x86-64: {platform_detail}",
        )
    identifier, _ambient_lean, _ambient_lake = _pinned_tool_paths(repository_root)
    if identifier is None:
        return _check(
            "production-lean-layout",
            False,
            "Lean toolchain declaration is invalid",
        )
    encoded = identifier.replace("/", "--").replace(":", "---")
    elan = elan_root / "bin" / "elan"
    tool_root = elan_root / "toolchains" / encoded / "bin"
    lean = tool_root / "lean"
    lake = tool_root / "lake"
    lean_shim = command_root / "lean"
    lake_shim = command_root / "lake"
    executable: Callable[[Path], bool] = lambda item: item.is_file() and os.access(
        item, os.X_OK
    )
    try:
        exact_shims = (
            lean_shim.is_symlink()
            and lake_shim.is_symlink()
            and lean_shim.resolve(strict=True) == elan
            and lake_shim.resolve(strict=True) == elan
        )
    except (OSError, RuntimeError):
        exact_shims = False
    available = all(executable(item) for item in (elan, lean, lake)) and exact_shims
    return _check(
        "production-lean-layout",
        available,
        (
            f"exact production Lean layout for {identifier}"
            if available
            else f"production Lean layout unavailable for {identifier}"
        ),
    )


def _darwin_sysctl_int(name: str) -> int | None:
    """Read one Darwin integer sysctl.

    ``None`` is reserved for an absent OID.  Other probe failures must remain
    distinguishable so a native-process check cannot mistake an unavailable
    kernel fact for Apple's documented ``proc_translated`` absence result.
    """

    try:
        completed = subprocess.run(
            ("/usr/sbin/sysctl", "-n", name),
            cwd=Path("/"),
            env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"cannot query Darwin sysctl {name}") from exc
    if completed.returncode != 0:
        diagnostic = completed.stderr.lower()
        if "unknown oid" in diagnostic or "no such file" in diagnostic:
            return None
        raise RuntimeError(f"Darwin sysctl {name} failed")
    try:
        return int(completed.stdout.strip())
    except ValueError as exc:
        raise RuntimeError(
            f"Darwin sysctl {name} returned an invalid integer"
        ) from exc


def _darwin_checks() -> tuple[DoctorCheck, ...]:
    machine = platform.machine().lower()
    system = platform.system()
    darwin = (
        sys.platform == "darwin"
        and system == "Darwin"
        and machine in _DARWIN_MACHINES
        and sys.maxsize > 2**32
    )
    detail = (
        f"platform={sys.platform}; system={system}; machine={machine}; "
        f"pointer_bits={64 if sys.maxsize > 2**32 else 32}"
    )
    if not darwin:
        return (
            _check("darwin-host", False, detail),
            _check(
                "native-darwin-process",
                False,
                "not probed outside native Darwin",
            ),
        )

    if machine in {"arm64", "aarch64"}:
        native_process = True
        native_detail = "native Apple Silicon process"
    else:
        try:
            translated = _darwin_sysctl_int("sysctl.proc_translated")
            arm64_capable = _darwin_sysctl_int("hw.optional.arm64")
        except RuntimeError:
            translated = -1
            arm64_capable = -1
        # Apple's proc_translated contract reports ENOENT for an untranslated
        # process on systems where the OID is absent (including native Intel).
        # The ARM64 capability OID can likewise be absent on native Intel.  An
        # observed ARM64-capable kernel contradicts a native x86-64 identity,
        # while a failed probe or any non-binary value remains ambiguous.
        native_process = (
            translated in {None, 0} and arm64_capable in {None, 0}
        )
        if translated == 1:
            native_detail = "Rosetta-translated x86-64 process"
        elif arm64_capable == 1:
            native_detail = "x86-64 process on an ARM64-capable Darwin host"
        elif native_process:
            native_detail = "native Intel x86-64 process"
        else:
            native_detail = "cannot prove the x86-64 process is native"
    return (
        _check("darwin-host", True, detail),
        _check("native-darwin-process", native_process, native_detail),
    )


def _lean_role_runtime_compiler_check() -> DoctorCheck:
    configured = os.environ.get(LEAN_ROLE_RUNTIME_COMPILER_ENV)
    compiler = (
        SPIDER_LEAN_ROLE_RUNTIME_COMPILER if configured is None else Path(configured)
    )
    source = (
        "production default"
        if configured is None
        else LEAN_ROLE_RUNTIME_COMPILER_ENV
    )
    try:
        metadata = compiler.stat(follow_symlinks=False)
        canonical = compiler.resolve(strict=True)
    except (OSError, RuntimeError):
        return _check(
            "lean-role-runtime-compiler",
            False,
            f"{source} compiler unavailable: {compiler}",
        )
    available = (
        compiler.is_absolute()
        and not compiler.is_symlink()
        and canonical == compiler
        and compiler.is_file()
        and os.access(compiler, os.X_OK)
        and metadata.st_uid in {0, os.geteuid()}
        and (metadata.st_mode & 0o022) == 0
        and metadata.st_nlink == 1
        and 0 < metadata.st_size <= 16 * 1024 * 1024
    )
    return _check(
        "lean-role-runtime-compiler",
        available,
        (
            f"exact {source} compiler {compiler}"
            if available
            else f"{source} compiler is not a canonical runtime input: {compiler}"
        ),
    )


def _bubblewrap_check() -> DoctorCheck:
    executable = shutil.which("bwrap")
    if executable is None:
        return _check("bubblewrap", False, "bwrap executable unavailable")
    try:
        completed = subprocess.run(
            (
                executable,
                "--unshare-all",
                "--share-net",
                "--die-with-parent",
                "--new-session",
                "--ro-bind",
                "/usr",
                "/usr",
                "--symlink",
                "usr/lib",
                "/lib",
                "--symlink",
                "usr/lib64",
                "/lib64",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--",
                "/usr/bin/true",
            ),
            cwd=Path("/"),
            env={"PATH": "/usr/bin:/bin"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return _check(
            "bubblewrap",
            False,
            f"namespace probe failed: {type(exc).__name__}",
        )
    if completed.returncode == 0:
        return _check("bubblewrap", True, "namespace probe succeeded")
    detail = " ".join(completed.stderr.split())[:160]
    return _check(
        "bubblewrap",
        False,
        f"namespace probe exited {completed.returncode}: {detail or 'no stderr'}",
    )


def _linux_checks() -> tuple[DoctorCheck, ...]:
    supported, platform_detail = _linux_x86_64_platform()
    execution_mode = _linux_execution_mode_check()
    if not supported:
        # The sandbox implementation uses Linux x86-64 syscall numbers. Never
        # probe those primitives on Darwin (including Intel Darwin) or another
        # Linux architecture merely to populate a development report.
        return (
            _check("linux-x86-64", False, platform_detail),
            execution_mode,
            _check("landlock", False, "not probed outside Linux x86-64"),
            _check("seccomp", False, "not probed outside Linux x86-64"),
            _check("resource-limits", False, "not probed outside Linux x86-64"),
            _check("bubblewrap", False, "not probed outside Linux x86-64"),
        )
    if not execution_mode.available:
        detail = "not probed when Linux execution mode is unverified"
        return (
            _check("linux-x86-64", True, platform_detail),
            execution_mode,
            _check("landlock", False, detail),
            _check("seccomp", False, detail),
            _check("resource-limits", False, detail),
            _check("bubblewrap", False, detail),
        )
    try:
        capabilities = sandbox_capabilities()
    except OSError as exc:
        return (
            _check("linux-x86-64", True, platform_detail),
            execution_mode,
            _check("landlock", False, f"probe failed: {type(exc).__name__}"),
            _check("seccomp", False, f"probe failed: {type(exc).__name__}"),
            _check("resource-limits", False, f"probe failed: {type(exc).__name__}"),
            _bubblewrap_check(),
        )
    return (
        _check("linux-x86-64", True, platform_detail),
        execution_mode,
        _check(
            "landlock",
            capabilities.filesystem_isolation,
            f"Landlock ABI {capabilities.landlock_abi}",
        ),
        _check("seccomp", capabilities.network_isolation, "libseccomp syscall filter"),
        _check("resource-limits", capabilities.resource_limits, "POSIX setrlimit"),
        _bubblewrap_check(),
    )


def collect_checks(repository_root: Path = _REPOSITORY_ROOT) -> tuple[DoctorCheck, ...]:
    python_detail = (
        f"{sys.version_info.major}.{sys.version_info.minor}."
        f"{sys.version_info.micro}"
    )
    python_available = (
        sys.version_info.major,
        sys.version_info.minor,
    ) >= MINIMUM_PYTHON_VERSION
    if not python_available:
        python_detail += "; ProofGraph requires Python 3.14 or newer"
    checks = (
        _check(
            "python",
            python_available,
            python_detail,
        ),
        _source_import_check(),
        _web_asset_check(repository_root),
        *_playwright_checks(),
        *_lean_checks(repository_root),
        _lean_role_runtime_compiler_check(),
        _production_lean_layout_check(repository_root),
        _linux_verifier_runtime_prerequisites_check(),
        *_linux_checks(),
        *_darwin_checks(),
    )
    return tuple(sorted(checks, key=lambda item: item.name))


def build_report(required_profiles: tuple[str, ...]) -> dict[str, object]:
    selected = tuple(sorted(set(required_profiles)))
    checks = collect_checks()
    by_name = {item.name: item for item in checks}
    available_profiles = tuple(
        profile_name
        for profile_name in SUPPORTED_PROFILES
        if all(by_name[name].available for name in _PROFILE_CHECKS[profile_name])
    )
    required_names = {
        name for profile_name in selected for name in _PROFILE_CHECKS[profile_name]
    }
    ok = all(by_name[name].available for name in required_names)
    return {
        "available_profiles": list(available_profiles),
        "checks": [
            {
                **asdict(item),
                "profiles": list(item.profiles),
                "required": item.name in required_names,
            }
            for item in checks
        ],
        "ok": ok,
        "required_profiles": list(selected),
        "schema_version": 1,
        "type": DOCTOR_TYPE,
    }


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--require",
        action="append",
        choices=SUPPORTED_PROFILES,
        default=[],
        help="fail when a named environment profile is unavailable",
    )
    parser.add_argument("--pretty", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    report = build_report(tuple(args.require))
    if args.pretty:
        import json

        payload = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode("utf-8")
    else:
        payload = canonical_json_bytes(report)
    sys.stdout.buffer.write(payload)
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
