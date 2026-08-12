#!/usr/bin/env python3
"""Prepare or immutably issue one semantic-lock approval.

This tool does not authenticate or authorize a reviewer.  It copies an
explicit reviewer identifier and timestamp into a record whose decision is
limited to semantic equivalence of the reviewed problem representations.  It
never runs search and is read-only unless ``--write`` is supplied.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path, PureWindowsPath
import stat
import sys
import tempfile
from typing import Any, Sequence


DEFAULT_ROOT = Path(__file__).resolve().parents[1]
if str(DEFAULT_ROOT / "src") not in sys.path:
    sys.path.insert(0, str(DEFAULT_ROOT / "src"))

from proofgraph.canonical import (  # noqa: E402
    DigestValidationError,
    SchemaValidationError,
    canonical_json_bytes,
)
from proofgraph.manifest import (  # noqa: E402
    SEMANTIC_APPROVAL_DECISION,
    SEMANTIC_APPROVAL_TYPE,
    ProblemPackageError,
    SemanticLockApproval,
    load_problem_package,
)


DEFAULT_OUTPUT_ROOT = "approvals"
MAX_EXISTING_RECORD_BYTES = 64 * 1024
ACKNOWLEDGEMENT_OPTION = "--acknowledge-semantic-equivalence-only"


class ApprovalIssuanceError(RuntimeError):
    """A semantic approval could not be prepared or persisted safely."""


def _repository_root(root: Path) -> Path:
    try:
        resolved = root.resolve(strict=True)
    except OSError as exc:
        raise ApprovalIssuanceError(f"repository root does not exist: {root}") from exc
    if not resolved.is_dir():
        raise ApprovalIssuanceError(f"repository root is not a directory: {root}")
    return resolved


def _relative_declaration(value: str, *, label: str) -> tuple[str, ...]:
    """Validate a portable, normalized repository-relative CLI path."""

    if (
        not isinstance(value, str)
        or not value
        or value.strip() != value
        or value.startswith("/")
        or PureWindowsPath(value).drive
    ):
        raise ApprovalIssuanceError(
            f"{label} must be a nonempty repository-relative path"
        )
    if "\\" in value or "\x00" in value:
        raise ApprovalIssuanceError(
            f"{label} must use normalized forward-slash path syntax"
        )
    parts = tuple(value.split("/"))
    if any(part in {"", ".", ".."} for part in parts):
        raise ApprovalIssuanceError(
            f"{label} must not contain empty, dot, or parent components"
        )
    return parts


def _package_root(root: Path, declaration: str) -> Path:
    parts = _relative_declaration(declaration, label="package")
    candidate = root.joinpath(*parts)
    try:
        cursor = root
        for part in parts:
            cursor = cursor / part
            metadata = cursor.lstat()
            if stat.S_ISLNK(metadata.st_mode):
                raise ApprovalIssuanceError(
                    f"package path component must not be a symbolic link: {cursor}"
                )
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
    except ApprovalIssuanceError:
        raise
    except (OSError, ValueError) as exc:
        raise ApprovalIssuanceError(
            f"package is missing or escapes the repository: {declaration}"
        ) from exc
    if not resolved.is_dir():
        raise ApprovalIssuanceError(f"package is not a directory: {declaration}")
    return resolved


def _output_root(root: Path, declaration: str) -> tuple[Path, tuple[str, ...]]:
    parts = _relative_declaration(declaration, label="output root")
    candidate = root.joinpath(*parts)
    try:
        resolved = candidate.resolve(strict=False)
        resolved.relative_to(root)
    except (OSError, ValueError) as exc:
        raise ApprovalIssuanceError(
            f"output root escapes the repository: {declaration}"
        ) from exc
    return candidate, parts


def _assert_existing_directory_chain(root: Path, parts: Sequence[str]) -> None:
    """Reject symlink or non-directory ancestors without creating anything."""

    cursor = root
    for part in parts:
        cursor = cursor / part
        try:
            metadata = cursor.lstat()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise ApprovalIssuanceError(
                f"could not inspect output directory component: {cursor}"
            ) from exc
        if stat.S_ISLNK(metadata.st_mode):
            raise ApprovalIssuanceError(
                f"output directory component must not be a symbolic link: {cursor}"
            )
        if not stat.S_ISDIR(metadata.st_mode):
            raise ApprovalIssuanceError(
                f"output directory component is not a directory: {cursor}"
            )


def _ensure_directory_chain(root: Path, parts: Sequence[str]) -> Path:
    """Create an output directory one checked, non-symlink component at a time."""

    cursor = root
    for part in parts:
        cursor = cursor / part
        try:
            cursor.mkdir(mode=0o755)
        except FileExistsError:
            pass
        except OSError as exc:
            raise ApprovalIssuanceError(
                f"could not create output directory: {cursor}"
            ) from exc
        try:
            metadata = cursor.lstat()
        except OSError as exc:
            raise ApprovalIssuanceError(
                f"could not inspect output directory: {cursor}"
            ) from exc
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
            raise ApprovalIssuanceError(
                f"output directory must be a real directory, not a link: {cursor}"
            )
    try:
        cursor.resolve(strict=True).relative_to(root)
    except (OSError, ValueError) as exc:
        raise ApprovalIssuanceError("created output directory escapes repository") from exc
    return cursor


def _strict_json_object(payload: bytes, *, label: str) -> dict[str, Any]:
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ApprovalIssuanceError(f"{label} is not UTF-8 JSON") from exc

    def object_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON object key {key!r}")
            result[key] = value
        return result

    def reject_constant(value: str) -> Any:
        raise ValueError(f"non-standard JSON constant {value!r}")

    try:
        value = json.loads(
            text,
            object_pairs_hook=object_pairs,
            parse_constant=reject_constant,
        )
    except (json.JSONDecodeError, ValueError) as exc:
        raise ApprovalIssuanceError(f"{label} is not strict JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise ApprovalIssuanceError(f"{label} is not a JSON object")
    return value


def _read_existing_record(path: Path) -> bytes | None:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ApprovalIssuanceError(f"could not inspect approval target: {path}") from exc
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise ApprovalIssuanceError(
            f"approval target must be a regular non-symlink file: {path}"
        )
    if metadata.st_size > MAX_EXISTING_RECORD_BYTES:
        raise ApprovalIssuanceError(
            f"approval target exceeds {MAX_EXISTING_RECORD_BYTES} bytes: {path}"
        )
    try:
        payload = path.read_bytes()
    except OSError as exc:
        raise ApprovalIssuanceError(f"could not read approval target: {path}") from exc
    try:
        after = path.lstat()
    except OSError as exc:
        raise ApprovalIssuanceError(
            f"could not re-inspect approval target: {path}"
        ) from exc
    if (
        stat.S_ISLNK(after.st_mode)
        or not stat.S_ISREG(after.st_mode)
        or after.st_dev != metadata.st_dev
        or after.st_ino != metadata.st_ino
        or after.st_size != metadata.st_size
    ):
        raise ApprovalIssuanceError(f"approval target changed while read: {path}")
    return payload


def _validate_existing_record(
    path: Path,
    *,
    expected_payload: bytes,
    expected_record: SemanticLockApproval,
) -> bool:
    """Return whether an exact, canonical, digest-valid record already exists."""

    payload = _read_existing_record(path)
    if payload is None:
        return False
    value = _strict_json_object(payload, label="existing approval target")
    try:
        parsed = SemanticLockApproval.from_dict(value)
    except (SchemaValidationError, DigestValidationError) as exc:
        raise ApprovalIssuanceError(
            f"existing approval target is invalid: {exc}"
        ) from exc
    if canonical_json_bytes(parsed.to_dict()) != payload:
        raise ApprovalIssuanceError("existing approval target is not canonical JSON")
    if parsed != expected_record or payload != expected_payload:
        raise ApprovalIssuanceError(
            "refusing to overwrite conflicting content-addressed approval target"
        )
    return True


def build_approval(
    package_root: Path,
    *,
    approved_by: str,
    approved_at: str,
) -> tuple[SemanticLockApproval, bytes]:
    """Load and reverify a package, then construct its exact approval record."""

    loaded = load_problem_package(package_root)
    loaded.reverify()
    approval = SemanticLockApproval(
        type=SEMANTIC_APPROVAL_TYPE,
        decision=SEMANTIC_APPROVAL_DECISION,
        problem_id=loaded.manifest.id,
        problem_version=loaded.manifest.version,
        semantic_fingerprint=loaded.semantic_fingerprint,
        acceptance_policy_digest=loaded.acceptance_policy.digest,
        validator_registry_digest=loaded.validator_registry.digest,
        approved_by=approved_by,
        approved_at=approved_at,
    ).with_digest()
    approval.require_valid_digest()

    # Exercise the same exact package-binding gate used before search and then
    # reverify that byte inventory.  Supplying an approval here enables no
    # campaign and invokes no search implementation.
    bound = load_problem_package(package_root, approval=approval)
    bound.reverify()
    if not bound.eligible_for_search or bound.approval != approval:
        raise ApprovalIssuanceError("approval did not bind to the reverified package")
    return approval, canonical_json_bytes(approval.to_dict())


def _write_exclusive(path: Path, payload: bytes) -> None:
    """Atomically publish bytes at a previously absent path without replacement."""

    descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fchmod(stream.fileno(), 0o644)
            os.fsync(stream.fileno())
        try:
            os.link(temporary, path, follow_symlinks=False)
        except FileExistsError:
            raise
        try:
            directory_descriptor = os.open(path.parent, os.O_RDONLY)
        except OSError:
            directory_descriptor = -1
        if directory_descriptor >= 0:
            try:
                os.fsync(directory_descriptor)
            finally:
                os.close(directory_descriptor)
    finally:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def prepare_or_issue(
    *,
    root: Path,
    package: str,
    output_root: str,
    approved_by: str,
    approved_at: str,
    write: bool,
) -> tuple[SemanticLockApproval, bytes, Path, str]:
    """Prepare an approval and optionally issue it at its immutable address."""

    resolved_root = _repository_root(root)
    resolved_package = _package_root(resolved_root, package)
    output_base, output_parts = _output_root(resolved_root, output_root)
    directory_parts = (*output_parts, "v1", "sha256")
    _assert_existing_directory_chain(resolved_root, directory_parts)

    approval, payload = build_approval(
        resolved_package,
        approved_by=approved_by,
        approved_at=approved_at,
    )
    digest_hex = approval.digest.removeprefix("sha256:")
    target = output_base / "v1" / "sha256" / f"{digest_hex}.json"

    if _validate_existing_record(
        target,
        expected_payload=payload,
        expected_record=approval,
    ):
        return approval, payload, target, "already-exists"
    if not write:
        return approval, payload, target, "dry-run"

    _ensure_directory_chain(resolved_root, directory_parts)
    # Revalidate after creating directories and immediately before publication.
    if _validate_existing_record(
        target,
        expected_payload=payload,
        expected_record=approval,
    ):
        return approval, payload, target, "already-exists"
    try:
        _write_exclusive(target, payload)
    except FileExistsError:
        if _validate_existing_record(
            target,
            expected_payload=payload,
            expected_record=approval,
        ):
            return approval, payload, target, "already-exists"
        raise ApprovalIssuanceError(
            "approval target appeared concurrently with conflicting content"
        )
    except OSError as exc:
        raise ApprovalIssuanceError(f"could not issue approval: {target}") from exc

    if not _validate_existing_record(
        target,
        expected_payload=payload,
        expected_record=approval,
    ):
        raise ApprovalIssuanceError("issued approval disappeared after publication")
    return approval, payload, target, "written"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "package",
        help="normalized repository-relative problem-package directory",
    )
    parser.add_argument(
        "--approved-by",
        required=True,
        help=(
            "explicit reviewer identifier to copy verbatim; the tool does not "
            "authenticate or authorize it"
        ),
    )
    parser.add_argument(
        "--approved-at",
        required=True,
        help="explicit RFC 3339 UTC timestamp ending in Z; never inferred",
    )
    parser.add_argument(
        ACKNOWLEDGEMENT_OPTION,
        required=True,
        action="store_true",
        help=(
            "acknowledge that approval covers semantic equivalence only, not "
            "truth, proof validity, novelty, or reviewer authentication"
        ),
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=DEFAULT_ROOT,
        help="repository root (defaults to the repository containing this tool)",
    )
    parser.add_argument(
        "--out-root",
        default=DEFAULT_OUTPUT_ROOT,
        help="normalized repository-relative approval root (default: approvals)",
    )
    parser.add_argument(
        "--write",
        action="store_true",
        help="immutably publish the record; without this flag the command is read-only",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    try:
        _, payload, target, status_value = prepare_or_issue(
            root=arguments.root,
            package=arguments.package,
            output_root=arguments.out_root,
            approved_by=arguments.approved_by,
            approved_at=arguments.approved_at,
            write=arguments.write,
        )
        print(payload.decode("utf-8"))
        print(f"approval_path={target.as_posix()}")
        print(f"status={status_value}")
        return 0
    except (
        ApprovalIssuanceError,
        ProblemPackageError,
        SchemaValidationError,
        DigestValidationError,
        OSError,
        TypeError,
        ValueError,
    ) as exc:
        print(f"semantic approval issuance error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
