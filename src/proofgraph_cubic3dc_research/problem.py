"""Manifest-driven inputs for exact cubic 3-decomposition research batches.

The original experiment compiled one three-graph manifest into Python module
globals.  This value object keeps the same strict order-44 graph model while
allowing a prospectively frozen manifest to be selected explicitly at launch.
Paths are deployment inputs only; all mathematical and runtime bindings use
the manifest and decoded graph payload digests.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path, PurePosixPath
import re
import stat
from typing import Final

from proofgraph.canonical import sha256_digest
from proofgraph_graphs.errors import GraphSchemaError
from proofgraph_graphs.models import SimpleGraph

from proofgraph_cubic3dc.graph6 import decode_graph6
from proofgraph_cubic3dc.instances import FROZEN_MANIFEST
from proofgraph_cubic3dc.models import ExactInstanceManifest


class Cubic3DCProblemPackageError(ValueError):
    """A selected exact-batch package is absent or not self-consistent."""


DEFAULT_CUBIC3DC_PROBLEM_ROOT: Final[str] = (
    "problems/hoffmann_ostenhof_3dc_exact44_batch2"
)
_MANIFEST_NAME: Final[str] = "instances.json"
_MAX_MANIFEST_BYTES: Final[int] = 1 << 20
_MAX_PROBLEM_ROOT_BYTES: Final[int] = 1024
_PATH_TYPE: Final[type[Path]] = type(Path())
_PROBLEM_COMPONENT = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,127}\Z")


def _fail(message: str) -> None:
    raise Cubic3DCProblemPackageError(message)


def _relative_root(value: str) -> str:
    if type(value) is not str or not value:
        _fail("cubic 3DC problem root must be nonempty relative text")
    try:
        encoded = value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise Cubic3DCProblemPackageError(
            "cubic 3DC problem root is not canonical UTF-8 text"
        ) from exc
    parsed = PurePosixPath(value)
    if (
        len(encoded) > _MAX_PROBLEM_ROOT_BYTES
        or parsed.is_absolute()
        or parsed.as_posix() != value
        or ".." in parsed.parts
        or len(parsed.parts) < 2
        or parsed.parts[0] != "problems"
        or any(
            _PROBLEM_COMPONENT.fullmatch(part) is None
            for part in parsed.parts[1:]
        )
    ):
        _fail("cubic 3DC problem root must be a canonical problems/ path")
    return value


def _repository_directory(repository_root: Path) -> Path:
    if type(repository_root) is not _PATH_TYPE:
        _fail("repository root must be an exact Path")
    try:
        if repository_root.is_symlink():
            _fail("repository root must not be a symlink")
        lexical = Path(os.path.abspath(os.fspath(repository_root)))
        repository = repository_root.resolve(strict=True)
    except Cubic3DCProblemPackageError:
        raise
    except (OSError, RuntimeError, ValueError) as exc:
        raise Cubic3DCProblemPackageError(
            "repository root is absent or cannot be resolved"
        ) from exc
    if lexical != repository or not repository.is_dir():
        _fail("repository root must be a direct non-symlink directory")
    return repository


def _problem_directory(repository: Path, relative: str) -> Path:
    selected = repository.joinpath(*PurePosixPath(relative).parts)
    try:
        resolved = selected.resolve(strict=True)
    except (OSError, RuntimeError, ValueError) as exc:
        raise Cubic3DCProblemPackageError("problem root is absent") from exc
    if (
        not resolved.is_relative_to(repository)
        or resolved != selected
        or selected.is_symlink()
        or not selected.is_dir()
    ):
        _fail("problem root must be a confined non-symlink repository directory")
    return selected


def _read_manifest_file(problem_directory: Path) -> bytes:
    manifest_path = problem_directory / _MANIFEST_NAME
    try:
        resolved = manifest_path.resolve(strict=True)
    except (OSError, RuntimeError, ValueError) as exc:
        raise Cubic3DCProblemPackageError(
            "problem package instances.json is absent"
        ) from exc
    if (
        resolved != manifest_path
        or not resolved.is_relative_to(problem_directory)
        or manifest_path.is_symlink()
    ):
        _fail("problem package instances.json must be a confined regular file")

    flags = os.O_RDONLY
    for name in ("O_BINARY", "O_CLOEXEC", "O_NOFOLLOW", "O_NONBLOCK"):
        flags |= getattr(os, name, 0)
    try:
        descriptor = os.open(manifest_path, flags)
    except OSError as exc:
        raise Cubic3DCProblemPackageError(
            "problem package instances.json cannot be opened safely"
        ) from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            _fail("problem package instances.json is not a regular file")
        if metadata.st_size > _MAX_MANIFEST_BYTES:
            _fail("problem package instances.json exceeds its byte bound")
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = _MAX_MANIFEST_BYTES + 1 - total
            chunk = os.read(descriptor, min(64 * 1024, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > _MAX_MANIFEST_BYTES:
                _fail("problem package instances.json exceeds its byte bound")
        return b"".join(chunks)
    except OSError as exc:
        raise Cubic3DCProblemPackageError(
            "problem package instances.json cannot be read safely"
        ) from exc
    finally:
        os.close(descriptor)


@dataclass(frozen=True, slots=True, kw_only=True)
class Cubic3DCProblemPackage:
    """One exact three-instance manifest and its deterministic graph bytes."""

    repository_relative_root: str
    manifest: ExactInstanceManifest
    graphs: tuple[SimpleGraph, ...]

    def __post_init__(self) -> None:
        _relative_root(self.repository_relative_root)
        if type(self.manifest) is not ExactInstanceManifest:
            _fail("cubic 3DC package manifest has the wrong type")
        self.manifest.__post_init__()
        if (
            type(self.graphs) is not tuple
            or len(self.graphs) != len(self.manifest.instances)
            or any(type(item) is not SimpleGraph for item in self.graphs)
        ):
            _fail("cubic 3DC package graph inventory differs from its manifest")
        for instance, graph in zip(self.manifest.instances, self.graphs, strict=True):
            graph.__post_init__()
            if (
                graph.payload_digest != instance.graph_payload_digest
                or graph != decode_graph6(instance.graph6)
            ):
                _fail("cubic 3DC package graph differs from its manifest binding")

    @property
    def manifest_payload(self) -> bytes:
        return self.manifest.to_bytes()

    @property
    def manifest_payload_digest(self) -> str:
        return self.manifest.payload_digest

    @property
    def problem_id(self) -> str:
        return self.manifest.problem_id

    @property
    def house_of_graphs_ids(self) -> tuple[int, ...]:
        return tuple(
            item.house_of_graphs_id for item in self.manifest.instances
        )

    @property
    def graph_payload_digests(self) -> tuple[str, ...]:
        return tuple(item.payload_digest for item in self.graphs)

    @property
    def package_identity_digest(self) -> str:
        """Bind deployment selection to root text and exact manifest bytes."""

        return sha256_digest(
            self.repository_relative_root.encode("utf-8")
            + b"\0"
            + self.manifest_payload
        )

    def graph_for_house_of_graphs_id(self, house_of_graphs_id: int) -> SimpleGraph:
        if type(house_of_graphs_id) is not int:
            _fail("House of Graphs id must be an exact integer")
        for instance, graph in zip(self.manifest.instances, self.graphs, strict=True):
            if instance.house_of_graphs_id == house_of_graphs_id:
                return graph
        _fail("House of Graphs id is outside the selected package")


def package_from_manifest(
    manifest: ExactInstanceManifest,
    *,
    repository_relative_root: str,
) -> Cubic3DCProblemPackage:
    """Construct a package from already verified manifest bytes."""

    if type(manifest) is not ExactInstanceManifest:
        _fail("cubic 3DC package construction requires an exact manifest")
    manifest.__post_init__()
    return Cubic3DCProblemPackage(
        repository_relative_root=_relative_root(repository_relative_root),
        manifest=manifest,
        graphs=tuple(decode_graph6(item.graph6) for item in manifest.instances),
    )


def default_cubic3dc_problem_package() -> Cubic3DCProblemPackage:
    """Return the original batch-2 package used by compatibility tests."""

    return package_from_manifest(
        FROZEN_MANIFEST,
        repository_relative_root=DEFAULT_CUBIC3DC_PROBLEM_ROOT,
    )


def load_cubic3dc_problem_package(
    repository_root: Path,
    problem_root: str | Path,
) -> Cubic3DCProblemPackage:
    """Load one checked-in canonical ``instances.json`` without result bytes."""

    repository = _repository_directory(repository_root)
    if type(problem_root) is _PATH_TYPE:
        try:
            relative = problem_root.as_posix()
        except (OSError, ValueError) as exc:
            raise Cubic3DCProblemPackageError(
                "problem root cannot be represented canonically"
            ) from exc
    elif type(problem_root) is str:
        relative = problem_root
    else:
        _fail("problem root must be relative text or an exact Path")
    selected_relative = _relative_root(relative)
    selected = _problem_directory(repository, selected_relative)
    payload = _read_manifest_file(selected)
    wire_payload = payload[:-1] if payload.endswith(b"\n") else payload
    try:
        manifest = ExactInstanceManifest.from_bytes(wire_payload)
    except (GraphSchemaError, TypeError, ValueError) as exc:
        raise Cubic3DCProblemPackageError(
            "problem package instances.json is invalid"
        ) from exc
    canonical_payload = manifest.to_bytes()
    if payload not in (canonical_payload, canonical_payload + b"\n"):
        _fail("problem package instances.json is not canonical")
    return package_from_manifest(
        manifest,
        repository_relative_root=selected_relative,
    )


__all__ = [
    "Cubic3DCProblemPackage",
    "Cubic3DCProblemPackageError",
    "DEFAULT_CUBIC3DC_PROBLEM_ROOT",
    "default_cubic3dc_problem_package",
    "load_cubic3dc_problem_package",
    "package_from_manifest",
]
