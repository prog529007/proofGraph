"""Controlled source inputs for the end-to-end Spider experiment.

The live campaign needs two related, but deliberately different, archives:

* a self-contained Lean project used by the isolated checker; and
* a model-facing snapshot containing only an explicit source/context
  allowlist and a canonical inventory (never build products or a previous
  candidate).

Both archives are built with the canonical USTAR implementation in
``end_to_end_lean``.  The base project is assembled in a fresh temporary
directory, so an optional cache-building callback can never inherit the
repository's ``.lake`` tree.  Only build products produced below the two
fresh build roots are retained; the temporary aggregate-root products are
removed so the runtime root is necessarily rebuilt after candidate overlay.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import json
import os
from pathlib import Path, PurePosixPath
import stat
import tempfile
import tomllib
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest

from . import end_to_end_lean
from .end_to_end_lean import build_lean_source_archive


class SpiderEndToEndSourceError(ValueError):
    """A source tree, project rewrite, or generated cache is unsafe."""


SPIDER_MODEL_SOURCE_SNAPSHOT_TYPE: Final[str] = (
    "proofgraph.spiders.research/SpiderModelSourceSnapshot@1"
)
SPIDER_MODEL_SOURCE_SNAPSHOT_PROFILE: Final[str] = (
    "proofgraph.spiders.research.four-twos-model-sources/1"
)
SPIDER_LEAN_BASE_PROJECT_PROFILE: Final[str] = (
    "proofgraph.spiders.research.four-twos-lean-base/1"
)

# Run this from the freshly staged project, never from the repository tree.
SPIDER_LEAN_CACHE_BUILD_COMMAND: Final[tuple[str, ...]] = (
    end_to_end_lean.PINNED_LEAN_PRODUCTION_COMMAND
)

# This is the command bound into the real LeanGoal.  Candidate source is
# overlaid only after the immutable base project has been extracted.
SPIDER_LEAN_CANDIDATE_CHECK_COMMAND: Final[tuple[str, ...]] = (
    "lake",
    "build",
    "ProofGraphSpiderUniversal",
)

_PREBUILD_ROOT_SOURCE: Final[bytes] = (
    b"import ProofGraphSpiderUniversal.FourTwosGoal\n"
    b"import ProofGraphSpiderUniversal.WaleckiCuts\n"
)
_RUNTIME_ROOT_SOURCE: Final[bytes] = (
    _PREBUILD_ROOT_SOURCE
    + b"import ProofGraphSpiderUniversal.GeneratedFourTwosFamilyAudit\n"
)
_AGGREGATE_ROOT_PATH: Final[str] = "lean/ProofGraphSpiderUniversal.lean"

_UNIVERSAL_ROOT: Final[str] = "spider_universal_lean_pack"
_CORE_ROOT: Final[str] = "spider_pack"

# This is the complete existing universal-source slice offered to the model
# and checker.  It is the import closure supporting the retained Walecki route
# plus the separately frozen target.  Audit modules and old/new candidates are
# intentionally absent.
SPIDER_UNIVERSAL_MATHEMATICAL_SOURCE_PATHS: Final[tuple[str, ...]] = (
    "lean/ProofGraphSpiderUniversal/EndpointTenFamily.lean",
    "lean/ProofGraphSpiderUniversal/FourTwosGoal.lean",
    "lean/ProofGraphSpiderUniversal/HubZeroReduction.lean",
    "lean/ProofGraphSpiderUniversal/OneOutlierQ.lean",
    "lean/ProofGraphSpiderUniversal/SafeZoneArithmetic.lean",
    "lean/ProofGraphSpiderUniversal/SafeZoneAssembly.lean",
    "lean/ProofGraphSpiderUniversal/SafeZoneParity.lean",
    "lean/ProofGraphSpiderUniversal/SafeZoneParityCompletion.lean",
    "lean/ProofGraphSpiderUniversal/WaleckiCuts.lean",
)

SPIDER_CORE_MATHEMATICAL_SOURCE_PATHS: Final[tuple[str, ...]] = (
    "lean/ProofGraphSpiders.lean",
    "lean/ProofGraphSpiders/Audit.lean",
    "lean/ProofGraphSpiders/Spider.lean",
    "lean/ProofGraphSpiders/UniformTwo.lean",
)

SPIDER_MODEL_RETAINED_CONTEXT_PATHS: Final[tuple[str, ...]] = (
    "problems/spider_six_arm_universal_campaign/fixtures/v1/runtime/"
    "spider_universal_round2/five_arm_literature_verification.md",
    "src/proofgraph_spider_research/four_twos.py",
    "src/proofgraph_spider_research/proof_architecture.py",
)

_GENERATED_BUILD_ROOTS: Final[tuple[str, ...]] = (
    ".lake/build",
    "spider_pack/.lake/build",
)
_NORMALIZED_BUILD_ROOT: Final[bytes] = b"/proofgraph/lean-base"
_FORBIDDEN_CANDIDATE_NAMES: Final[frozenset[str]] = frozenset(
    {
        "FourTwosFamily.lean",
        "FourTwosFamilyAudit.lean",
        "GeneratedFourTwosFamily.lean",
        "GeneratedFourTwosFamilyAudit.lean",
        "FourTwosFamily.olean",
        "FourTwosFamilyAudit.olean",
        "GeneratedFourTwosFamily.olean",
        "GeneratedFourTwosFamilyAudit.olean",
    }
)

_SNAPSHOT_EXCLUSIONS: Final[tuple[tuple[str, str], ...]] = (
    (
        "**/.lake/**",
        "Build products and caches are never model inputs; the Lean checker "
        "uses a separate immutable base-project archive.",
    ),
    (
        "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/"
        "FourTwosFamily*.lean",
        "Repository-local candidate and audit work are excluded so the model "
        "cannot replay an unreviewed or stale answer.",
    ),
    (
        "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/"
        "GeneratedFourTwosFamily*.lean",
        "Generated campaign outputs are supplied through the role protocol, "
        "not inherited from a source snapshot.",
    ),
    (
        "spider_universal_lean_pack/lean/ProofGraphSpiderUniversal/*Audit.lean",
        "Universal audit surfaces outside the explicit mathematical import "
        "slice are omitted; the campaign generates and replays its own audit.",
    ),
    (
        "**/*",
        "Every repository file not explicitly inventoried below is outside "
        "this knowledge-controlled source snapshot.",
    ),
)


def _fail(message: str) -> None:
    raise SpiderEndToEndSourceError(message)


def _relative_path(value: str, *, label: str) -> PurePosixPath:
    if (
        type(value) is not str
        or not value
        or value.strip() != value
        or "\\" in value
        or "\x00" in value
    ):
        _fail(f"{label} must be a safe relative POSIX path")
    candidate = PurePosixPath(value)
    if (
        candidate.is_absolute()
        or candidate.as_posix() != value
        or any(part in {"", ".", ".."} for part in candidate.parts)
    ):
        _fail(f"{label} must be a canonical relative POSIX path")
    # The canonical archive builder performs the authoritative USTAR/path cap
    # check.  Calling it here on one byte also keeps this preparer aligned with
    # that boundary if its profile changes.
    try:
        build_lean_source_archive({value: b"x"})
    except ValueError as exc:
        raise SpiderEndToEndSourceError(f"{label} is not archive-safe") from exc
    return candidate


def _safe_repository_root(repository_root: Path) -> Path:
    if type(repository_root) is not type(Path()):
        _fail("repository root must be an exact Path")
    if repository_root.is_symlink():
        _fail("repository root cannot be a symbolic link")
    try:
        resolved = repository_root.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise SpiderEndToEndSourceError("repository root does not resolve") from exc
    if not resolved.is_dir():
        _fail("repository root must be a directory")
    return resolved


def _required_directory(root: Path, relative: str) -> Path:
    parts = _relative_path(relative, label="required directory path").parts
    current = root
    for component in parts:
        current = current / component
        try:
            metadata = current.lstat()
        except OSError as exc:
            raise SpiderEndToEndSourceError(
                f"required source directory is absent: {relative}"
            ) from exc
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            _fail(f"required source directory is unsafe: {relative}")
    return current


def _read_exact_file(root: Path, relative: str) -> bytes:
    parts = _relative_path(relative, label="source path").parts
    current = root
    for component in parts[:-1]:
        current = current / component
        try:
            metadata = current.lstat()
        except OSError as exc:
            raise SpiderEndToEndSourceError(
                f"required source directory is absent: {relative}"
            ) from exc
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            _fail(f"required source path crosses an unsafe directory: {relative}")
    path = current / parts[-1]
    try:
        expected = path.lstat()
    except OSError as exc:
        raise SpiderEndToEndSourceError(
            f"required source file is absent: {relative}"
        ) from exc
    if stat.S_ISLNK(expected.st_mode) or not stat.S_ISREG(expected.st_mode):
        _fail(f"required source file is not a regular file: {relative}")
    if expected.st_size > end_to_end_lean.LEAN_ARCHIVE_MAX_FILE_BYTES:
        _fail(f"required source file exceeds its byte cap: {relative}")

    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise SpiderEndToEndSourceError(
            f"required source file cannot be opened safely: {relative}"
        ) from exc
    try:
        observed = os.fstat(descriptor)
        if (
            not stat.S_ISREG(observed.st_mode)
            or observed.st_dev != expected.st_dev
            or observed.st_ino != expected.st_ino
            or observed.st_size != expected.st_size
        ):
            _fail(f"required source file changed during capture: {relative}")
        chunks: list[bytes] = []
        remaining = expected.st_size
        while remaining:
            chunk = os.read(descriptor, min(64 * 1024, remaining))
            if not chunk:
                _fail(f"required source file ended during capture: {relative}")
            chunks.append(chunk)
            remaining -= len(chunk)
        if os.read(descriptor, 1):
            _fail(f"required source file grew during capture: {relative}")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def _rewritten_root_lakefile(payload: bytes) -> bytes:
    old = b'path = "../spider_pack"'
    new = b'path = "spider_pack"'
    target_line = b'defaultTargets = ["ProofGraphSpiderUniversal"]\n'
    thread_line = b'weakLeanArgs = ["-j", "1"]\n'
    if (
        payload.count(old) != 1
        or new in payload
        or payload.count(target_line) != 1
        or thread_line in payload
    ):
        _fail("universal lakefile no longer has its one expected sibling dependency")
    rewritten = payload.replace(old, new).replace(
        target_line,
        target_line + thread_line,
    )
    if b"../spider_pack" in rewritten:
        _fail("universal lakefile rewrite left an escaping dependency path")
    try:
        parsed = tomllib.loads(rewritten.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise SpiderEndToEndSourceError(
            "rewritten universal lakefile is not valid UTF-8 TOML"
        ) from exc
    expected = {
        "defaultTargets": ["ProofGraphSpiderUniversal"],
        "lean_lib": [
            {"name": "ProofGraphSpiderUniversal", "srcDir": "lean"}
        ],
        "name": "ProofGraphSpiderUniversal",
        "require": [{"name": "ProofGraphSpiders", "path": "spider_pack"}],
        "version": "0.1.0",
        "weakLeanArgs": ["-j", "1"],
    }
    if parsed != expected:
        _fail("universal lakefile contains an unexpected target or build hook")
    return rewritten


def _json_object_without_duplicates(
    pairs: list[tuple[str, Any]],
) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _fail("universal Lake manifest contains a duplicate object key")
        result[key] = value
    return result


def _rewritten_root_manifest(payload: bytes) -> bytes:
    if type(payload) is not bytes or not payload:
        _fail("universal Lake manifest must be nonempty exact bytes")
    try:
        value = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_json_object_without_duplicates,
        )
    except SpiderEndToEndSourceError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SpiderEndToEndSourceError(
            "universal Lake manifest is not valid UTF-8 JSON"
        ) from exc
    if type(value) is not dict or type(value.get("packages")) is not list:
        _fail("universal Lake manifest has an unexpected structure")
    packages = value["packages"]
    if len(packages) != 1 or type(packages[0]) is not dict:
        _fail("universal Lake manifest must bind exactly one path dependency")
    package = packages[0]
    if (
        set(value)
        != {
            "fixedToolchain",
            "lakeDir",
            "name",
            "packages",
            "packagesDir",
            "version",
        }
        or value.get("version") != "1.2.0"
        or value.get("packagesDir") != ".lake/packages"
        or value.get("name") != "ProofGraphSpiderUniversal"
        or value.get("lakeDir") != ".lake"
        or value.get("fixedToolchain") is not False
        or set(package)
        != {
            "configFile",
            "dir",
            "inherited",
            "manifestFile",
            "name",
            "scope",
            "type",
        }
        or package.get("type") != "path"
        or package.get("name") != "ProofGraphSpiders"
        or package.get("scope") != ""
        or package.get("manifestFile") != "lake-manifest.json"
        or package.get("inherited") is not False
        or package.get("dir") != "../spider_pack"
        or package.get("configFile") != "lakefile.toml"
    ):
        _fail("universal Lake manifest dependency binding changed")
    package["dir"] = "spider_pack"
    rewritten = canonical_json_bytes(value)
    if b"../" in rewritten:
        _fail("universal Lake manifest rewrite retained an escaping path")
    return rewritten


def _configured_core_lakefile(payload: bytes) -> bytes:
    try:
        parsed = tomllib.loads(payload.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise SpiderEndToEndSourceError(
            "core lakefile is not valid UTF-8 TOML"
        ) from exc
    expected = {
        "defaultTargets": ["ProofGraphSpiders"],
        "lean_lib": [{"name": "ProofGraphSpiders", "srcDir": "lean"}],
        "name": "ProofGraphSpiders",
        "version": "0.1.0",
    }
    if parsed != expected:
        _fail("core lakefile contains an unexpected dependency or build hook")
    target_line = b'defaultTargets = ["ProofGraphSpiders"]\n'
    thread_line = b'weakLeanArgs = ["-j", "1"]\n'
    if payload.count(target_line) != 1 or thread_line in payload:
        _fail("core lakefile target line changed")
    rewritten = payload.replace(target_line, target_line + thread_line)
    try:
        configured = tomllib.loads(rewritten.decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise SpiderEndToEndSourceError(
            "configured core lakefile is not valid UTF-8 TOML"
        ) from exc
    if configured != {**expected, "weakLeanArgs": ["-j", "1"]}:
        _fail("configured core lakefile changed outside its thread pin")
    return rewritten


def _captured_sources(repository_root: Path) -> dict[str, bytes]:
    resolved = _safe_repository_root(repository_root)
    universal = _required_directory(resolved, _UNIVERSAL_ROOT)
    core = _required_directory(resolved, _CORE_ROOT)
    result: dict[str, bytes] = {}
    for relative in SPIDER_UNIVERSAL_MATHEMATICAL_SOURCE_PATHS:
        result[f"lean/{PurePosixPath(relative).relative_to('lean')}"] = (
            _read_exact_file(universal, relative)
        )
    for relative in SPIDER_CORE_MATHEMATICAL_SOURCE_PATHS:
        result[f"spider_pack/{relative}"] = _read_exact_file(
            core, relative
        )
    return result


def _base_project_files(repository_root: Path) -> dict[str, bytes]:
    resolved = _safe_repository_root(repository_root)
    source_files = _captured_sources(resolved)
    universal = _required_directory(resolved, _UNIVERSAL_ROOT)
    core = _required_directory(resolved, _CORE_ROOT)
    root_toolchain = _read_exact_file(universal, "lean-toolchain")
    core_toolchain = _read_exact_file(core, "lean-toolchain")
    if (
        root_toolchain != end_to_end_lean.PINNED_LEAN_TOOLCHAIN_FILE_BYTES
        or core_toolchain != end_to_end_lean.PINNED_LEAN_TOOLCHAIN_FILE_BYTES
    ):
        _fail(
            "universal and core Lean projects must both use the pinned exact "
            "toolchain"
        )
    result = {
        **source_files,
        _AGGREGATE_ROOT_PATH: _PREBUILD_ROOT_SOURCE,
        "lake-manifest.json": _rewritten_root_manifest(
            _read_exact_file(universal, "lake-manifest.json")
        ),
        "lakefile.toml": _rewritten_root_lakefile(
            _read_exact_file(universal, "lakefile.toml")
        ),
        "lean-toolchain": root_toolchain,
        "spider_pack/lakefile.toml": _configured_core_lakefile(
            _read_exact_file(core, "lakefile.toml")
        ),
        "spider_pack/lean-toolchain": core_toolchain,
    }
    return dict(sorted(result.items()))


def _write_staging_tree(root: Path, files: Mapping[str, bytes]) -> None:
    for relative, payload in sorted(files.items()):
        path = root.joinpath(*PurePosixPath(relative).parts)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(path, flags, 0o644)
        try:
            with os.fdopen(descriptor, "wb", closefd=False) as stream:
                stream.write(payload)
                stream.flush()
            os.fchmod(descriptor, 0o644)
        finally:
            os.close(descriptor)


def _validate_staging_tree(root: Path, baseline: Mapping[str, bytes]) -> None:
    baseline_paths = frozenset(baseline)
    for current, directory_names, file_names in os.walk(
        root, topdown=True, followlinks=False
    ):
        directory_names.sort()
        file_names.sort()
        current_path = Path(current)
        for name in directory_names:
            metadata = (current_path / name).lstat()
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
                _fail("Lean cache build created an unsafe directory entry")
        for name in file_names:
            path = current_path / name
            metadata = path.lstat()
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
                _fail("Lean cache build created an unsafe file entry")
            relative = path.relative_to(root).as_posix()
            _relative_path(relative, label="staged project path")
            if relative in baseline_paths:
                continue
            if not any(
                relative.startswith(prefix + "/")
                for prefix in _GENERATED_BUILD_ROOTS
            ):
                _fail(
                    "Lean cache build created a file outside its isolated build roots"
                )
            if path.name in _FORBIDDEN_CANDIDATE_NAMES:
                _fail("Lean cache build produced a forbidden candidate cache")

    for relative, expected in baseline.items():
        observed = _read_exact_file(root, relative)
        if observed != expected:
            _fail("Lean cache build modified an immutable staged project input")


def _is_prebuild_aggregate_product(relative: str) -> bool:
    return relative.startswith(
        ".lake/build/lib/lean/ProofGraphSpiderUniversal."
    ) or relative.startswith(
        ".lake/build/ir/ProofGraphSpiderUniversal."
    )


def _captured_clean_caches(root: Path) -> dict[str, bytes]:
    caches: dict[str, bytes] = {}
    for relative_root in _GENERATED_BUILD_ROOTS:
        cache_root = root.joinpath(*PurePosixPath(relative_root).parts)
        if not cache_root.exists():
            continue
        if cache_root.is_symlink() or not cache_root.is_dir():
            _fail("Lean cache root is not a safe directory")
        for current, directory_names, file_names in os.walk(
            cache_root, topdown=True, followlinks=False
        ):
            directory_names.sort()
            file_names.sort()
            current_path = Path(current)
            for name in directory_names:
                metadata = (current_path / name).lstat()
                if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
                    _fail("Lean cache contains an unsafe directory")
            for name in file_names:
                path = current_path / name
                relative = path.relative_to(root).as_posix()
                if _is_prebuild_aggregate_product(relative):
                    # These products belong to the temporary prebuild
                    # aggregate.  The archived root imports the generated
                    # audit and must be rebuilt after candidate overlay.
                    continue
                if name in _FORBIDDEN_CANDIDATE_NAMES or any(
                    candidate.removesuffix(".lean") in relative
                    for candidate in _FORBIDDEN_CANDIDATE_NAMES
                    if candidate.endswith(".lean")
                ):
                    _fail("Lean cache contains a forbidden candidate module")
                # Lake setup files are command recipes containing the
                # temporary staging path.  They are not needed to replay a
                # completed module cache, and Lake regenerates recipes for the
                # overlaid candidate.  Trace files *are* needed for cache
                # reuse, so normalize their display/input path to one inert
                # stable root.  Output hashes and dependency hashes remain
                # byte-for-byte compiler facts.
                if name.endswith(".setup.json"):
                    continue
                payload = _read_exact_file(root, relative)
                if name.endswith(".trace"):
                    staging_root = str(root).encode("utf-8", errors="strict")
                    if staging_root not in payload:
                        _fail("Lean trace does not bind its clean staging root")
                    payload = payload.replace(staging_root, _NORMALIZED_BUILD_ROOT)
                    if staging_root in payload:
                        _fail("Lean trace staging-root normalization was incomplete")
                caches[relative] = payload
    return dict(sorted(caches.items()))


def build_spider_lean_base_project(
    repository_root: Path,
    *,
    build_step: Callable[[Path], None] | None = None,
) -> bytes:
    """Build the self-contained checker project from a clean allowlist.

    ``build_step``, when supplied, runs against a fresh staging directory.  It
    may populate the normal root/dependency ``.lake/build`` trees, but it may
    not change inputs or create files elsewhere.  Its regular build products
    are retained so Lake can validate and reuse the clean cache; products for
    the temporary aggregate root, previous candidates, and every repository
    cache remain outside the immutable base archive.
    """

    if build_step is not None and not callable(build_step):
        _fail("Lean build step must be callable or absent")
    baseline = _base_project_files(repository_root)
    with tempfile.TemporaryDirectory(prefix="proofgraph-spider-base-") as temporary:
        staging = Path(temporary) / "project"
        staging.mkdir(mode=0o700)
        _write_staging_tree(staging, baseline)
        if build_step is not None:
            try:
                build_step(staging)
            except SpiderEndToEndSourceError:
                raise
            except Exception as exc:
                raise SpiderEndToEndSourceError(
                    "Lean cache build step failed"
                ) from exc
        _validate_staging_tree(staging, baseline)
        caches = _captured_clean_caches(staging)
        final_inputs = {
            **baseline,
            _AGGREGATE_ROOT_PATH: _RUNTIME_ROOT_SOURCE,
            **caches,
        }
        return build_lean_source_archive(final_inputs)


def _snapshot_source_files(repository_root: Path) -> dict[str, tuple[str, bytes]]:
    resolved = _safe_repository_root(repository_root)
    base_sources = _captured_sources(resolved)
    result: dict[str, tuple[str, bytes]] = {}
    for relative, payload in base_sources.items():
        if relative.startswith("spider_pack/"):
            snapshot_path = relative
            role = "lean-core-dependency"
        else:
            snapshot_path = f"{_UNIVERSAL_ROOT}/{relative}"
            role = (
                "frozen-lean-goal"
                if snapshot_path.endswith("/FourTwosGoal.lean")
                else "lean-mathematical-route"
            )
        result[snapshot_path] = (role, payload)
    for relative in SPIDER_MODEL_RETAINED_CONTEXT_PATHS:
        role = (
            "retained-literature-review"
            if relative.endswith(".md")
            else "source-side-task-definition"
        )
        result[relative] = (role, _read_exact_file(resolved, relative))
    return dict(sorted(result.items()))


def build_spider_model_source_snapshot(repository_root: Path) -> bytes:
    """Build the source-only, inventory-bearing snapshot visible to models."""

    files = _snapshot_source_files(repository_root)
    inventory = [
        {
            "path": path,
            "payload_digest": sha256_digest(payload),
            "role": role,
            "size_bytes": len(payload),
        }
        for path, (role, payload) in files.items()
    ]
    manifest: dict[str, Any] = {
        "authority_effect": "none",
        "checker_base_profile": SPIDER_LEAN_BASE_PROJECT_PROFILE,
        "checker_command": list(SPIDER_LEAN_CANDIDATE_CHECK_COMMAND),
        "exclusions": [
            {"path_glob": path_glob, "reason": reason}
            for path_glob, reason in _SNAPSHOT_EXCLUSIONS
        ],
        "files": inventory,
        "generated_candidate_paths": [
            "lean/ProofGraphSpiderUniversal/GeneratedFourTwosFamily.lean",
        ],
        "proofgraph_generated_audit_paths": [
            "lean/ProofGraphSpiderUniversal/GeneratedFourTwosFamilyAudit.lean",
        ],
        "profile": SPIDER_MODEL_SOURCE_SNAPSHOT_PROFILE,
        "schema_version": 1,
        "source_only": True,
        "type": SPIDER_MODEL_SOURCE_SNAPSHOT_TYPE,
    }
    archive_files = {
        "SNAPSHOT_MANIFEST.json": canonical_json_bytes(manifest),
        **{path: payload for path, (_role, payload) in files.items()},
    }
    return build_lean_source_archive(archive_files)


@dataclass(frozen=True, slots=True)
class PreparedSpiderLeanSources:
    """The exact related archives to put in the campaign CAS."""

    base_project_archive: bytes
    model_source_snapshot: bytes

    def __post_init__(self) -> None:
        if (
            type(self.base_project_archive) is not bytes
            or not self.base_project_archive
            or type(self.model_source_snapshot) is not bytes
            or not self.model_source_snapshot
        ):
            _fail("prepared Lean archives must be nonempty exact bytes")

    @property
    def base_project_payload_digest(self) -> str:
        return sha256_digest(self.base_project_archive)

    @property
    def model_source_snapshot_digest(self) -> str:
        return sha256_digest(self.model_source_snapshot)


def prepare_spider_lean_sources(
    repository_root: Path,
    *,
    build_step: Callable[[Path], None] | None = None,
) -> PreparedSpiderLeanSources:
    """Prepare the checker base and model snapshot from one controlled tree."""

    # Snapshot first: it is independent of, and cannot observe, build output.
    snapshot = build_spider_model_source_snapshot(repository_root)
    base = build_spider_lean_base_project(
        repository_root,
        build_step=build_step,
    )
    return PreparedSpiderLeanSources(
        base_project_archive=base,
        model_source_snapshot=snapshot,
    )


__all__ = [
    "PreparedSpiderLeanSources",
    "SPIDER_CORE_MATHEMATICAL_SOURCE_PATHS",
    "SPIDER_LEAN_BASE_PROJECT_PROFILE",
    "SPIDER_LEAN_CACHE_BUILD_COMMAND",
    "SPIDER_LEAN_CANDIDATE_CHECK_COMMAND",
    "SPIDER_MODEL_RETAINED_CONTEXT_PATHS",
    "SPIDER_MODEL_SOURCE_SNAPSHOT_PROFILE",
    "SPIDER_MODEL_SOURCE_SNAPSHOT_TYPE",
    "SPIDER_UNIVERSAL_MATHEMATICAL_SOURCE_PATHS",
    "SpiderEndToEndSourceError",
    "build_spider_lean_base_project",
    "build_spider_model_source_snapshot",
    "prepare_spider_lean_sources",
]
