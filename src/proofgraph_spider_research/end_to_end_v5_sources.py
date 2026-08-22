"""Versioned source inputs for the decomposed FourTwos v5 campaign.

V4 deliberately hid the selective ``FourTwosFamily`` handoff because its
model was asked to reconstruct the whole theorem.  V5 makes that checked
handoff, and the runner-owned leaf signatures built on it, explicit inputs.
Generated candidates and audits remain absent from both archives.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
import os
from pathlib import Path, PurePosixPath
import stat
import tempfile
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest

from .end_to_end_lean import build_lean_source_archive
from . import end_to_end_sources as v4


class SpiderV5SourceError(ValueError):
    """A v5 source allowlist or clean prebuild changed unexpectedly."""


SPIDER_V5_MODEL_SOURCE_SNAPSHOT_TYPE: Final[str] = (
    "proofgraph.spiders.research/SpiderV5ModelSourceSnapshot@1"
)
SPIDER_V5_MODEL_SOURCE_SNAPSHOT_PROFILE: Final[str] = (
    "proofgraph.spiders.research.four-twos-v5-model-sources/1"
)
SPIDER_V5_LEAN_BASE_PROJECT_PROFILE: Final[str] = (
    "proofgraph.spiders.research.four-twos-v5-lean-base/1"
)

SPIDER_V5_ADDED_SOURCE_PATHS: Final[tuple[str, ...]] = (
    "lean/ProofGraphSpiderUniversal/FourTwosFamily.lean",
    "lean/ProofGraphSpiderUniversal/FourTwosV5Goals.lean",
)
SPIDER_V5_UNIVERSAL_SOURCE_PATHS: Final[tuple[str, ...]] = tuple(
    sorted(
        {
            *v4.SPIDER_UNIVERSAL_MATHEMATICAL_SOURCE_PATHS,
            *SPIDER_V5_ADDED_SOURCE_PATHS,
        }
    )
)

SPIDER_V5_GENERATED_SOURCE_PATHS: Final[tuple[str, ...]] = (
    "lean/ProofGraphSpiderUniversal/GeneratedFourTwosV5Assembly.lean",
    "lean/ProofGraphSpiderUniversal/GeneratedFourTwosV5EvenDifferences.lean",
    "lean/ProofGraphSpiderUniversal/GeneratedFourTwosV5EvenLabels.lean",
    "lean/ProofGraphSpiderUniversal/GeneratedFourTwosV5FiniteHandoff.lean",
    "lean/ProofGraphSpiderUniversal/GeneratedFourTwosV5OddDifferences.lean",
    "lean/ProofGraphSpiderUniversal/GeneratedFourTwosV5OddLabels.lean",
)
SPIDER_V5_GENERATED_AUDIT_PATHS: Final[tuple[str, ...]] = tuple(
    path.removesuffix(".lean") + "Audit.lean"
    for path in SPIDER_V5_GENERATED_SOURCE_PATHS
)

_AGGREGATE_ROOT_PATH: Final[str] = "lean/ProofGraphSpiderUniversal.lean"
_PREBUILD_ROOT_SOURCE: Final[bytes] = (
    b"import ProofGraphSpiderUniversal.FourTwosV5Goals\n"
)
_BUILD_ROOT_PREFIXES: Final[tuple[str, ...]] = (
    ".lake/build/",
    "spider_pack/.lake/build/",
)
_NORMALIZED_V5_BUILD_ROOT: Final[bytes] = b"/proofgraph/lean-v5-base"


def _fail(message: str) -> None:
    raise SpiderV5SourceError(message)


def _v5_source_files(repository_root: Path) -> dict[str, bytes]:
    resolved = v4._safe_repository_root(repository_root)
    universal = v4._required_directory(resolved, "spider_universal_lean_pack")
    core = v4._required_directory(resolved, "spider_pack")
    result: dict[str, bytes] = {}
    for relative in SPIDER_V5_UNIVERSAL_SOURCE_PATHS:
        output = f"lean/{PurePosixPath(relative).relative_to('lean')}"
        result[output] = v4._read_exact_file(universal, relative)
    for relative in v4.SPIDER_CORE_MATHEMATICAL_SOURCE_PATHS:
        result[f"spider_pack/{relative}"] = v4._read_exact_file(core, relative)
    return dict(sorted(result.items()))


def _v5_base_files(repository_root: Path) -> dict[str, bytes]:
    baseline = dict(v4._base_project_files(repository_root))
    resolved = v4._safe_repository_root(repository_root)
    universal = v4._required_directory(resolved, "spider_universal_lean_pack")
    for relative in SPIDER_V5_ADDED_SOURCE_PATHS:
        output = f"lean/{PurePosixPath(relative).relative_to('lean')}"
        if output in baseline:
            _fail("v5 additive source unexpectedly entered the v4 base profile")
        baseline[output] = v4._read_exact_file(universal, relative)
    baseline[_AGGREGATE_ROOT_PATH] = _PREBUILD_ROOT_SOURCE
    return dict(sorted(baseline.items()))


def _validate_prebuild(root: Path, baseline: Mapping[str, bytes]) -> None:
    """Allow only Lake products and reject every input mutation.

    Products are accepted only from the fresh staging tree's two ordinary
    Lake build roots.  Repository caches never enter this path.
    """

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
                _fail("v5 clean prebuild created an unsafe directory")
        for name in file_names:
            path = current_path / name
            metadata = path.lstat()
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
                _fail("v5 clean prebuild created an unsafe file")
            relative = path.relative_to(root).as_posix()
            if relative in baseline_paths:
                continue
            if not any(relative.startswith(prefix) for prefix in _BUILD_ROOT_PREFIXES):
                _fail("v5 clean prebuild wrote outside Lake build roots")
    for relative, expected in baseline.items():
        if v4._read_exact_file(root, relative) != expected:
            _fail("v5 clean prebuild modified a frozen input")


def _is_prebuild_aggregate_product(relative: str) -> bool:
    return relative.startswith(
        ".lake/build/lib/lean/ProofGraphSpiderUniversal."
    ) or relative.startswith(
        ".lake/build/ir/ProofGraphSpiderUniversal."
    )


def _is_generated_v5_product(relative: str) -> bool:
    generated_stems = tuple(
        PurePosixPath(path).stem
        for path in (
            *SPIDER_V5_GENERATED_SOURCE_PATHS,
            *SPIDER_V5_GENERATED_AUDIT_PATHS,
        )
    )
    return any(stem in relative for stem in generated_stems)


def _captured_clean_caches(root: Path) -> dict[str, bytes]:
    """Capture only clean dependency/frozen-module products needed by Lake.

    The sealed Lean executor makes the root ``.lake`` writable, but leaves the
    path dependency ``spider_pack/.lake`` read-only.  Retaining the products of
    the clean prebuild therefore is part of making the source archive runnable,
    not an ambient repository-cache dependency.  The aggregate root is always
    rebuilt after the exact audit overlay, and generated answer products remain
    forbidden.
    """

    caches: dict[str, bytes] = {}
    for prefix in _BUILD_ROOT_PREFIXES:
        cache_root = root.joinpath(*PurePosixPath(prefix.removesuffix("/")).parts)
        if not cache_root.exists():
            continue
        if cache_root.is_symlink() or not cache_root.is_dir():
            _fail("v5 Lean cache root is not a safe directory")
        for current, directory_names, file_names in os.walk(
            cache_root, topdown=True, followlinks=False
        ):
            directory_names.sort()
            file_names.sort()
            current_path = Path(current)
            for name in directory_names:
                metadata = (current_path / name).lstat()
                if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(
                    metadata.st_mode
                ):
                    _fail("v5 Lean cache contains an unsafe directory")
            for name in file_names:
                path = current_path / name
                relative = path.relative_to(root).as_posix()
                if _is_prebuild_aggregate_product(relative):
                    continue
                if _is_generated_v5_product(relative):
                    _fail("v5 Lean cache contains a generated answer product")
                if name.endswith(".setup.json"):
                    continue
                payload = v4._read_exact_file(root, relative)
                if name.endswith(".trace"):
                    staging_root = str(root).encode("utf-8", errors="strict")
                    if staging_root not in payload:
                        _fail("v5 Lean trace does not bind its clean staging root")
                    payload = payload.replace(
                        staging_root,
                        _NORMALIZED_V5_BUILD_ROOT,
                    )
                    if staging_root in payload:
                        _fail("v5 Lean trace root normalization was incomplete")
                caches[relative] = payload
    return dict(sorted(caches.items()))


def build_spider_v5_lean_base_project(
    repository_root: Path,
    *,
    build_step: Callable[[Path], None] | None = None,
) -> bytes:
    """Build an immutable base with the checked v5 handoff.

    The aggregate root imports only frozen inputs.  Each exact V5 Lean action
    overlays that root with its runner-generated audit import, so a single
    base archive can check every leaf and the final assembly.  When a clean
    prebuild is supplied, its validated ordinary module products are retained
    so the sealed executor can reuse the read-only path dependency.
    """

    if build_step is not None and not callable(build_step):
        _fail("v5 Lean build step must be callable or absent")
    baseline = _v5_base_files(repository_root)
    with tempfile.TemporaryDirectory(prefix="proofgraph-spider-v5-base-") as tmp:
        staging = Path(tmp) / "project"
        staging.mkdir(mode=0o700)
        v4._write_staging_tree(staging, baseline)
        if build_step is not None:
            try:
                build_step(staging)
            except SpiderV5SourceError:
                raise
            except Exception as exc:
                raise SpiderV5SourceError("v5 clean Lean prebuild failed") from exc
        _validate_prebuild(staging, baseline)
        caches = _captured_clean_caches(staging)
        return build_lean_source_archive({**baseline, **caches})


def _snapshot_files(repository_root: Path) -> dict[str, tuple[str, bytes]]:
    resolved = v4._safe_repository_root(repository_root)
    result: dict[str, tuple[str, bytes]] = {}
    for relative, payload in _v5_source_files(resolved).items():
        if relative.startswith("spider_pack/"):
            result[relative] = ("lean-core-dependency", payload)
        else:
            snapshot_path = f"spider_universal_lean_pack/{relative}"
            if relative.endswith("FourTwosGoal.lean") or relative.endswith(
                "FourTwosV5Goals.lean"
            ):
                role = "frozen-lean-goal"
            elif relative.endswith("FourTwosFamily.lean"):
                role = "kernel-checked-formalization-handoff"
            else:
                role = "lean-mathematical-route"
            result[snapshot_path] = (role, payload)
    for relative in v4.SPIDER_MODEL_RETAINED_CONTEXT_PATHS:
        role = (
            "retained-literature-review"
            if relative.endswith(".md")
            else "source-side-task-definition"
        )
        result[relative] = (role, v4._read_exact_file(resolved, relative))
    return dict(sorted(result.items()))


def build_spider_v5_model_source_snapshot(repository_root: Path) -> bytes:
    files = _snapshot_files(repository_root)
    manifest: dict[str, Any] = {
        "authority_effect": "none",
        "checker_base_profile": SPIDER_V5_LEAN_BASE_PROJECT_PROFILE,
        "checker_command": list(v4.SPIDER_LEAN_CANDIDATE_CHECK_COMMAND),
        "files": [
            {
                "path": path,
                "payload_digest": sha256_digest(payload),
                "role": role,
                "size_bytes": len(payload),
            }
            for path, (role, payload) in files.items()
        ],
        "generated_candidate_paths": list(SPIDER_V5_GENERATED_SOURCE_PATHS),
        "profile": SPIDER_V5_MODEL_SOURCE_SNAPSHOT_PROFILE,
        "proofgraph_generated_audit_paths": list(
            SPIDER_V5_GENERATED_AUDIT_PATHS
        ),
        "schema_version": 1,
        "source_only": True,
        "type": SPIDER_V5_MODEL_SOURCE_SNAPSHOT_TYPE,
    }
    archive = {
        "SNAPSHOT_MANIFEST.json": canonical_json_bytes(manifest),
        **{path: payload for path, (_role, payload) in files.items()},
    }
    return build_lean_source_archive(archive)


@dataclass(frozen=True, slots=True)
class PreparedSpiderV5LeanSources:
    base_project_archive: bytes
    model_source_snapshot: bytes

    def __post_init__(self) -> None:
        if not self.base_project_archive or not self.model_source_snapshot:
            _fail("v5 prepared source archives must be nonempty")
        if type(self.base_project_archive) is not bytes or type(
            self.model_source_snapshot
        ) is not bytes:
            _fail("v5 prepared source archives must be exact bytes")

    @property
    def base_project_payload_digest(self) -> str:
        return sha256_digest(self.base_project_archive)

    @property
    def model_source_snapshot_digest(self) -> str:
        return sha256_digest(self.model_source_snapshot)


def prepare_spider_v5_lean_sources(
    repository_root: Path,
    *,
    build_step: Callable[[Path], None] | None = None,
) -> PreparedSpiderV5LeanSources:
    snapshot = build_spider_v5_model_source_snapshot(repository_root)
    base = build_spider_v5_lean_base_project(
        repository_root,
        build_step=build_step,
    )
    return PreparedSpiderV5LeanSources(base, snapshot)


__all__ = [
    "PreparedSpiderV5LeanSources",
    "SPIDER_V5_ADDED_SOURCE_PATHS",
    "SPIDER_V5_GENERATED_AUDIT_PATHS",
    "SPIDER_V5_GENERATED_SOURCE_PATHS",
    "SPIDER_V5_LEAN_BASE_PROJECT_PROFILE",
    "SPIDER_V5_MODEL_SOURCE_SNAPSHOT_PROFILE",
    "SPIDER_V5_MODEL_SOURCE_SNAPSHOT_TYPE",
    "SPIDER_V5_UNIVERSAL_SOURCE_PATHS",
    "SpiderV5SourceError",
    "build_spider_v5_lean_base_project",
    "build_spider_v5_model_source_snapshot",
    "prepare_spider_v5_lean_sources",
]
