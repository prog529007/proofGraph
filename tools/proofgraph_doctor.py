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
from typing import Callable

if __package__ in (None, ""):
    _REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(_REPOSITORY_ROOT / "src"))
else:
    _REPOSITORY_ROOT = Path(__file__).resolve().parents[1]

from proofgraph.campaign import BoundedLocalCampaignExecutor
from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.sandbox import sandbox_capabilities
from proofgraph_spider_research.lean_role_runtime import (
    SPIDER_LEAN_ROLE_RUNTIME_COMPILER,
)


DOCTOR_TYPE = "proofgraph.development-doctor/1"
MINIMUM_PYTHON = (3, 14)
LEAN_ROLE_RUNTIME_COMPILER_ENV = "PROOFGRAPH_LEAN_ROLE_RUNTIME_COMPILER"
CALIBRATION_PYTHON_EXECUTABLE_DIGEST = (
    "sha256:b8d8288faefdd300201f43fcf00f6f539a27218eeed3a3dff5ab10b9c4c99700"
)
CALIBRATION_EXECUTOR_AUTHORITY_DIGEST = (
    "sha256:c961f036e03addb01e56456de0943f149bd0527f7347f2b6b252aa8547ac9532"
)
CALIBRATION_LEAN_EXECUTABLE_DIGEST = (
    "sha256:e8baaa71855a616dc351028f3ad2200051b0671f423a1696a100e809302d5550"
)
SUPPORTED_PROFILES = (
    "browser",
    "calibration-exact",
    "lean",
    "linux-sandbox",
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
    "calibration-exact": (
        "python",
        "source-imports",
        "linux-x86-64",
        "lean-toolchain-declaration",
        "calibration-python-executable",
        "calibration-executor-authority",
        "calibration-lean-executable",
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
}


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
        listed = subprocess.run(
            (sys.executable, "-m", "playwright", "install", "--list"),
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=15,
        )
        available = listed.returncode == 0 and "chromium-" in listed.stdout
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
            "Playwright Chromium installed" if available else "run playwright install chromium",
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


def _calibration_checks(repository_root: Path) -> tuple[DoctorCheck, ...]:
    try:
        python_path = Path(sys.executable).resolve(strict=True)
        python_digest = sha256_digest(python_path.read_bytes())
    except OSError as exc:
        python_digest = f"unavailable:{type(exc).__name__}"
    try:
        executor_digest = BoundedLocalCampaignExecutor.authority_digest()
    except OSError as exc:
        executor_digest = f"unavailable:{type(exc).__name__}"

    _identifier, lean_path, _lake_path = _pinned_tool_paths(repository_root)
    try:
        lean_digest = sha256_digest(lean_path.read_bytes())
    except OSError as exc:
        lean_digest = f"unavailable:{type(exc).__name__}"

    return (
        _check(
            "calibration-python-executable",
            python_digest == CALIBRATION_PYTHON_EXECUTABLE_DIGEST,
            python_digest,
        ),
        _check(
            "calibration-executor-authority",
            executor_digest == CALIBRATION_EXECUTOR_AUTHORITY_DIGEST,
            executor_digest,
        ),
        _check(
            "calibration-lean-executable",
            lean_digest == CALIBRATION_LEAN_EXECUTABLE_DIGEST,
            lean_digest,
        ),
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
    machine = platform.machine().lower()
    native = sys.platform.startswith("linux") and machine in {"x86_64", "amd64"}
    try:
        capabilities = sandbox_capabilities()
    except OSError as exc:
        return (
            _check("linux-x86-64", native, f"platform={sys.platform}; machine={machine}"),
            _check("landlock", False, f"probe failed: {type(exc).__name__}"),
            _check("seccomp", False, f"probe failed: {type(exc).__name__}"),
            _check("resource-limits", False, f"probe failed: {type(exc).__name__}"),
            _bubblewrap_check(),
        )
    return (
        _check("linux-x86-64", native, f"platform={sys.platform}; machine={machine}"),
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
    python_available = sys.version_info >= MINIMUM_PYTHON
    checks = (
        _check(
            "python",
            python_available,
            f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        ),
        _source_import_check(),
        _web_asset_check(repository_root),
        *_playwright_checks(),
        *_lean_checks(repository_root),
        *_calibration_checks(repository_root),
        _lean_role_runtime_compiler_check(),
        *_linux_checks(),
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
