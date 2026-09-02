#!/usr/bin/env python3
"""Read-only byte checker for the five frozen historical calibrations.

This checker is deliberately *not* part of any historical package lock.  It
does not rebuild a package with today's framework code and it cannot write,
approve, activate, or import evidence.  It only compares the exact historical
package trees, locker sources, and standalone replay verifiers with constants
recorded after those artifacts were frozen.

The package-tree transcript binds both the complete file/directory inventory
and every regular-file byte.  Symbolic links and all non-file/non-directory
objects are rejected before a transcript is accepted.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
from types import MappingProxyType
from typing import Final, Mapping, Sequence


DEFAULT_ROOT = Path(__file__).resolve().parents[1]
TREE_DOMAIN: Final[bytes] = (
    b"ProofGraph exact historical calibration package tree\x00v1\x00"
)
MAX_PACKAGE_FILE_BYTES: Final[int] = 8 * 1024 * 1024
MAX_VERIFIER_BYTES: Final[int] = 4 * 1024 * 1024
HISTORICAL_EXECUTOR_AUTHORITY: Final[str] = (
    "sha256:c961f036e03addb01e56456de0943f149bd0527f7347f2b6b252aa8547ac9532"
)
_AUTHORITY_ASSIGNMENT = re.compile(
    rb'^EXECUTOR_AUTHORITY\s*=\s*(?:\(\s*)?'
    rb'"(sha256:[0-9a-f]{64})"(?:\s*\))?',
    re.MULTILINE,
)


class HistoricalCalibrationCheckError(RuntimeError):
    """The historical checkout could not be inspected safely."""


@dataclass(frozen=True)
class HistoricalCalibrationSpec:
    calibration_id: str
    historical_source_commit: str
    package_path: str
    expected_directories: tuple[str, ...]
    expected_files: tuple[str, ...]
    package_tree_digest: str
    locker_path: str
    locker_payload_digest: str
    verifier_path: str
    verifier_byte_length: int
    verifier_payload_digest: str
    executor_authority_digest: str | None
    auxiliary_bindings: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class HistoricalCalibrationCheck:
    calibration_id: str
    valid: bool
    errors: tuple[str, ...]
    package_tree_digest: str | None
    locker_payload_digest: str | None
    verifier_payload_digest: str | None
    executor_authority_digest: str | None
    authority_effect: str = "none"

    def to_dict(self) -> dict[str, object]:
        return {
            "authority_effect": self.authority_effect,
            "calibration_id": self.calibration_id,
            "errors": list(self.errors),
            "executor_authority_digest": self.executor_authority_digest,
            "locker_payload_digest": self.locker_payload_digest,
            "package_tree_digest": self.package_tree_digest,
            "valid": self.valid,
            "verifier_payload_digest": self.verifier_payload_digest,
        }


_GF2_FILES = (
    "README.md",
    "acceptance_policy.yaml",
    "counterexample.schema.json",
    "discover.py",
    "executable_model.py",
    "formal_spec.txt",
    "instance.json",
    "literature.md",
    "problem.source.json",
    "problem.yaml",
    "reproduction_commands.lock.json",
    "sanity/examples.json",
    "toolchain.lock.json",
    "validator_implementations.lock.json",
    "validator_registry.yaml",
    "verify_certificate.py",
    "verify_certificate_independent.py",
)


_SPECS: Final[Mapping[str, HistoricalCalibrationSpec]] = MappingProxyType(
    {
        "generated-gf2-negative": HistoricalCalibrationSpec(
            calibration_id="generated-gf2-negative",
            historical_source_commit="6e8dc7b741f4d3a19ff4f95295ffd9ca342bd738",
            package_path="problems/generated_gf2_campaign_calibration/negative",
            expected_directories=("sanity",),
            expected_files=_GF2_FILES,
            package_tree_digest=(
                "sha256:e417da57915942006e3080a635c050aa5c1d0920ab052440650f17823679fc64"
            ),
            locker_path="tools/lock_generated_gf2_package.py",
            locker_payload_digest=(
                "sha256:ddc621ca37f9371d2117dc09cbabb1fa80c3bd29512f2f5e89e93b9740d29389"
            ),
            verifier_path="tools/verify_generated_gf2_result.py",
            verifier_byte_length=52_661,
            verifier_payload_digest=(
                "sha256:afe3bce9d690b8b1477faec33fba8d5e814626ece9b9e37d611dbda9e51c3cdc"
            ),
            executor_authority_digest=HISTORICAL_EXECUTOR_AUTHORITY,
            auxiliary_bindings=(
                (
                    "declared_input_artifact",
                    "sha256:350673885386f9ee7dbba308b3672104664e151bcdaec3e0cc8def2f40ed4cc8",
                ),
                (
                    "declared_input_payload",
                    "sha256:93438e6dd41248534d801a514bc7735b4637815c3e691ca36ada33f6d411c02e",
                ),
                (
                    "locker_payload",
                    "sha256:ddc621ca37f9371d2117dc09cbabb1fa80c3bd29512f2f5e89e93b9740d29389",
                ),
                (
                    "producer_command",
                    "sha256:1c1e1c76fa5adc5b8ec88a586bc4a6af52e2465b8d987d00207e5e35d9bb5323",
                ),
                (
                    "production_profile",
                    "sha256:72db5cb32a13a653d9b6a37e5549a0d7592fa7d3ab6f39924756d0b3a3952f31",
                ),
            ),
        ),
        "generated-gf2-positive": HistoricalCalibrationSpec(
            calibration_id="generated-gf2-positive",
            historical_source_commit="6e8dc7b741f4d3a19ff4f95295ffd9ca342bd738",
            package_path="problems/generated_gf2_campaign_calibration/positive",
            expected_directories=("sanity",),
            expected_files=_GF2_FILES,
            package_tree_digest=(
                "sha256:e81557835e200bae76a0f3e5e9721a4df4857b44e9bbb23662415817259bb97c"
            ),
            locker_path="tools/lock_generated_gf2_package.py",
            locker_payload_digest=(
                "sha256:ddc621ca37f9371d2117dc09cbabb1fa80c3bd29512f2f5e89e93b9740d29389"
            ),
            verifier_path="tools/verify_generated_gf2_result.py",
            verifier_byte_length=52_661,
            verifier_payload_digest=(
                "sha256:afe3bce9d690b8b1477faec33fba8d5e814626ece9b9e37d611dbda9e51c3cdc"
            ),
            executor_authority_digest=HISTORICAL_EXECUTOR_AUTHORITY,
            auxiliary_bindings=(
                (
                    "declared_input_artifact",
                    "sha256:758f99b4d515ce981e14029c334d706b0740d97207aa2cd580451111c43810e8",
                ),
                (
                    "declared_input_payload",
                    "sha256:194ebaf2510c7d4917da0ad91b4f72935d48f35099e699bc4d7631b84fa2c6ec",
                ),
                (
                    "locker_payload",
                    "sha256:ddc621ca37f9371d2117dc09cbabb1fa80c3bd29512f2f5e89e93b9740d29389",
                ),
                (
                    "producer_command",
                    "sha256:e00935ac1b60b0ddfabbab1349723e85b116a2a6b963a94a1ce5e4798a5f980b",
                ),
                (
                    "production_profile",
                    "sha256:450ecf5580bee491af9683fee40cb4de4f18a37ed8df3e8ab527a5cab605192f",
                ),
            ),
        ),
        "php54-negative": HistoricalCalibrationSpec(
            calibration_id="php54-negative",
            historical_source_commit="eec53dd72c480194d8a403829e6dbc74703b47fb",
            package_path="problems/php54_sat_lrat_campaign_calibration",
            expected_directories=("sanity",),
            expected_files=(
                "README.md",
                "acceptance_policy.yaml",
                "counterexample.schema.json",
                "exact_negation.md",
                "executable_model.py",
                "formal_spec.txt",
                "instance.cnf",
                "literature.md",
                "problem.source.json",
                "problem.yaml",
                "reproduction_commands.lock.json",
                "sanity/examples.json",
                "statement.md",
                "toolchain.lock.json",
                "validator_implementations.lock.json",
                "validator_registry.yaml",
            ),
            package_tree_digest=(
                "sha256:7658a5f6ffbf83e8a446e2bfe8728c6aa2ef5eec9e7500d46ffe0666dbef72f1"
            ),
            locker_path="tools/lock_php54_sat_lrat_package.py",
            locker_payload_digest=(
                "sha256:935526569aa6c837d299efc3ff233055494e226e18a8a318b3a96598848ec290"
            ),
            verifier_path="tools/verify_php54_sat_lrat_result.py",
            verifier_byte_length=96_892,
            verifier_payload_digest=(
                "sha256:45002ecf2567f53778b760f3802da6174bb07dd825db379f808b9a1281a36b8e"
            ),
            executor_authority_digest=HISTORICAL_EXECUTOR_AUTHORITY,
            auxiliary_bindings=(
                (
                    "declared_input_artifact",
                    "sha256:352b2445a09c9ebbfcf7c87ac4401c54433f9f02f6386cce15ad2b4751963fdd",
                ),
                (
                    "declared_input_payload",
                    "sha256:6dcaae62ca4bca5ec55200900c00656f826fd8bcb265f9d9feb417a5b93c319a",
                ),
                (
                    "locker_payload",
                    "sha256:935526569aa6c837d299efc3ff233055494e226e18a8a318b3a96598848ec290",
                ),
                (
                    "producer_command",
                    "sha256:8ac43cfc4bcefd261157c3e38eb44412bcdc5cc54e92484fd72b061912c734b8",
                ),
                (
                    "production_profile",
                    "sha256:1d1483c3ae17adb9636caf72d6a52f02548cba40288b726f561eae0c08d086c2",
                ),
                (
                    "sealed_executable",
                    "sha256:dee047a017f871d7bc2613f6977852e205d04e96f578ae0a2fa86e5c5d5a3eeb",
                ),
            ),
        ),
        "ramsey-r33": HistoricalCalibrationSpec(
            calibration_id="ramsey-r33",
            historical_source_commit="0966082156b88a1fcc9cdd4ac4c97d079cfe1643",
            package_path="problems/ramsey_r33_calibration",
            expected_directories=(
                "claims",
                "lean",
                "lean/ProofGraphRamseyR33Calibration",
                "reproduction",
                "sanity",
            ),
            expected_files=(
                "README.md",
                "_self_contained.py",
                "acceptance_policy.yaml",
                "assignment.schema.json",
                "claims/assembly.md",
                "claims/k5_lower.md",
                "claims/k6_upper.md",
                "counterexample.schema.json",
                "discover_lower.py",
                "discover_upper.py",
                "exact_negation.md",
                "executable_model.py",
                "lakefile.toml",
                "lean-toolchain",
                "lean/ProofGraphRamseyR33Calibration.lean",
                "lean/ProofGraphRamseyR33Calibration/Audit.lean",
                "lean/ProofGraphRamseyR33Calibration/Spec.lean",
                "literature.md",
                "problem.source.json",
                "problem.yaml",
                "refutation.schema.json",
                "reproduction/Audit.lean",
                "reproduction/Verification.lean",
                "reproduction_commands.lock.json",
                "sanity/examples.json",
                "statement.md",
                "toolchain.lock.json",
                "validator_implementations.lock.json",
                "validator_registry.yaml",
                "verify_cnf.py",
                "verify_direct.py",
                "verify_independent.py",
            ),
            package_tree_digest=(
                "sha256:0f40457333282a79a457bf5b7934998095c4f01bbb14949b3dd9c9c12c76b14b"
            ),
            locker_path="tools/lock_ramsey_r33_package.py",
            locker_payload_digest=(
                "sha256:c36cc9e007541deceeb89e77df309c4256fca0026b874ea3bfcd249237511c09"
            ),
            verifier_path="tools/verify_ramsey_r33_result.py",
            verifier_byte_length=187_485,
            verifier_payload_digest=(
                "sha256:3234611f00fcf70c19ebc0f1015c3520f32b6c3f1c7e9ca18c2fe93fef45127c"
            ),
            executor_authority_digest=None,
            auxiliary_bindings=(
                (
                    "locker_payload",
                    "sha256:c36cc9e007541deceeb89e77df309c4256fca0026b874ea3bfcd249237511c09",
                ),
                (
                    "lower_producer_source",
                    "sha256:f068b10bf2b5daae0029a7a539b8f396b87113283113ff175a8f52a68c3bb2c6",
                ),
                (
                    "upper_producer_source",
                    "sha256:8fee0c2ca375cdf357d1ddef2e8810013e45617df02cc250ed96a71bde958524",
                ),
            ),
        ),
        "spider-s2x6": HistoricalCalibrationSpec(
            calibration_id="spider-s2x6",
            historical_source_commit="0e08a26e9f2351094303a86e79f1ad7afda01284",
            package_path="problems/spider_s2x6_discovery_calibration",
            expected_directories=("reproduction", "sanity"),
            expected_files=(
                "README.md",
                "acceptance_policy.yaml",
                "counterexample.schema.json",
                "discover.py",
                "exact_negation.md",
                "executable_model.py",
                "lakefile.toml",
                "lean-toolchain",
                "lean_artifact_validator.py",
                "literature.md",
                "problem.source.json",
                "problem.yaml",
                "render_candidate_lean.py",
                "reproduction/Audit.lean",
                "reproduction/Verification.lean",
                "reproduction_commands.lock.json",
                "sanity/examples.json",
                "statement.md",
                "toolchain.lock.json",
                "validator_implementations.lock.json",
                "validator_registry.yaml",
                "verify_certificate.py",
                "verify_certificate_independent.py",
            ),
            package_tree_digest=(
                "sha256:b3340e0db006de3768271e3c3a47443428eb38cda3f93105b2ff15a674bc41b7"
            ),
            locker_path="tools/lock_spider_s2x6_package.py",
            locker_payload_digest=(
                "sha256:be7f04604d0dbeba111a5b4db0d29399befe630d65b12345ea904529e9698c4b"
            ),
            verifier_path="tools/verify_spider_s2x6_result.py",
            verifier_byte_length=69_172,
            verifier_payload_digest=(
                "sha256:6b55e5a3d116e3537eb3a7dc34503e91b49da0d84979320dfa9a3e7a4cb2b512"
            ),
            executor_authority_digest=HISTORICAL_EXECUTOR_AUTHORITY,
            auxiliary_bindings=(
                (
                    "embedded_instance_payload",
                    "sha256:f360cf9e02804810febdc2c091a3c472fa0163b0198ba938fc8f1e500fd05423",
                ),
                (
                    "locker_payload",
                    "sha256:be7f04604d0dbeba111a5b4db0d29399befe630d65b12345ea904529e9698c4b",
                ),
                (
                    "producer_command",
                    "sha256:a11d40d843788f9891d2b12faf455c17f1c601cfe91f68516cd8ddfd7c5b0e61",
                ),
                (
                    "producer_source_payload",
                    "sha256:218777abf754cef702f26509a38925c272f6c4f9f79de2a14ddb98feb3b60edb",
                ),
                (
                    "production_profile",
                    "sha256:b84c96fe8ae8d5ad2647deaed22382f1181bebb5d7441d42c5f4d2be59a948c8",
                ),
            ),
        ),
    }
)


def historical_calibration_specs() -> Mapping[str, HistoricalCalibrationSpec]:
    """Return the immutable closed historical-calibration specification map."""

    return _SPECS


def _sha256(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _resolve_root(root: Path) -> Path:
    selected = Path(root)
    try:
        metadata = selected.lstat()
    except OSError as exc:
        raise HistoricalCalibrationCheckError(
            f"repository root is unavailable: {selected}"
        ) from exc
    if stat.S_ISLNK(metadata.st_mode):
        raise HistoricalCalibrationCheckError(
            "repository root must not be a symbolic link"
        )
    if not stat.S_ISDIR(metadata.st_mode):
        raise HistoricalCalibrationCheckError(
            "repository root must be a directory"
        )
    try:
        return selected.resolve(strict=True)
    except OSError as exc:
        raise HistoricalCalibrationCheckError(
            f"repository root cannot be resolved: {selected}"
        ) from exc


def _resolve_directory(repository: Path, relative: str, *, label: str) -> Path:
    cursor = repository
    for part in Path(relative).parts:
        cursor = cursor / part
        try:
            metadata = cursor.lstat()
        except OSError as exc:
            raise HistoricalCalibrationCheckError(
                f"{label} is unavailable: {relative}"
            ) from exc
        if stat.S_ISLNK(metadata.st_mode):
            raise HistoricalCalibrationCheckError(
                f"{label} path contains a symbolic link: {relative}"
            )
        if not stat.S_ISDIR(metadata.st_mode):
            raise HistoricalCalibrationCheckError(
                f"{label} path component is not a directory: {relative}"
            )
    return cursor


def _resolve_file(repository: Path, relative: str, *, label: str) -> Path:
    parent = Path(relative).parent.as_posix()
    directory = repository if parent == "." else _resolve_directory(
        repository, parent, label=label
    )
    selected = directory / Path(relative).name
    try:
        metadata = selected.lstat()
    except OSError as exc:
        raise HistoricalCalibrationCheckError(
            f"{label} is unavailable: {relative}"
        ) from exc
    if stat.S_ISLNK(metadata.st_mode):
        raise HistoricalCalibrationCheckError(f"{label} must not be a symbolic link")
    if not stat.S_ISREG(metadata.st_mode):
        raise HistoricalCalibrationCheckError(f"{label} must be a regular file")
    return selected


def _read_regular(path: Path, *, label: str, cap: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise HistoricalCalibrationCheckError(f"cannot open {label}") from exc
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise HistoricalCalibrationCheckError(f"{label} must be a regular file")
        if before.st_size < 0 or before.st_size > cap:
            raise HistoricalCalibrationCheckError(
                f"{label} exceeds the {cap}-byte read bound"
            )
        chunks: list[bytes] = []
        remaining = before.st_size + 1
        while remaining:
            chunk = os.read(descriptor, min(remaining, 64 * 1024))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        payload = b"".join(chunks)
        after = os.fstat(descriptor)
    except OSError as exc:
        raise HistoricalCalibrationCheckError(f"cannot read {label}") from exc
    finally:
        os.close(descriptor)
    if (
        before.st_dev != after.st_dev
        or before.st_ino != after.st_ino
        or before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
        or len(payload) != before.st_size
    ):
        raise HistoricalCalibrationCheckError(f"{label} changed while being read")
    return payload


def _scan_inventory(
    package: Path, *, expected_entry_count: int
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    directories: list[str] = []
    files: list[str] = []
    pending: list[tuple[Path, str]] = [(package, "")]
    while pending:
        directory, prefix = pending.pop()
        try:
            with os.scandir(directory) as iterator:
                entries = []
                for entry in iterator:
                    entries.append(entry)
                    if (
                        len(directories) + len(files) + len(entries)
                        > expected_entry_count
                    ):
                        raise HistoricalCalibrationCheckError(
                            "package tree contains more entries than the frozen inventory"
                        )
        except OSError as exc:
            raise HistoricalCalibrationCheckError(
                f"cannot enumerate package directory {prefix or '.'}"
            ) from exc
        for entry in entries:
            try:
                entry.name.encode("utf-8", errors="strict")
                metadata = entry.stat(follow_symlinks=False)
            except (OSError, UnicodeError) as exc:
                raise HistoricalCalibrationCheckError(
                    "package tree contains an unreadable entry"
                ) from exc
            relative = f"{prefix}/{entry.name}" if prefix else entry.name
            if stat.S_ISLNK(metadata.st_mode):
                raise HistoricalCalibrationCheckError(
                    f"package tree contains symbolic link: {relative}"
                )
            if stat.S_ISDIR(metadata.st_mode):
                directories.append(relative)
                pending.append((Path(entry.path), relative))
            elif stat.S_ISREG(metadata.st_mode):
                files.append(relative)
            else:
                raise HistoricalCalibrationCheckError(
                    f"package tree contains special object: {relative}"
                )
    return tuple(sorted(directories)), tuple(sorted(files))


def _package_tree_digest(
    package: Path,
    directories: tuple[str, ...],
    files: tuple[str, ...],
) -> str:
    transcript = bytearray(TREE_DOMAIN)
    for relative in directories:
        encoded = relative.encode("utf-8")
        transcript.extend(b"D")
        transcript.extend(len(encoded).to_bytes(8, "big"))
        transcript.extend(encoded)
    for relative in files:
        encoded = relative.encode("utf-8")
        payload = _read_regular(
            package / relative,
            label=f"historical package file {relative}",
            cap=MAX_PACKAGE_FILE_BYTES,
        )
        transcript.extend(b"F")
        transcript.extend(len(encoded).to_bytes(8, "big"))
        transcript.extend(encoded)
        transcript.extend(len(payload).to_bytes(8, "big"))
        transcript.extend(payload)
    return _sha256(bytes(transcript))


def check_historical_calibration_package(
    root: Path, calibration_id: str
) -> HistoricalCalibrationCheck:
    """Check one exact historical package, locker, and replay verifier."""

    if calibration_id not in _SPECS:
        raise ValueError(f"unknown historical calibration id: {calibration_id}")
    spec = _SPECS[calibration_id]
    errors: list[str] = []
    package_digest: str | None = None
    locker_digest: str | None = None
    verifier_digest: str | None = None
    authority_digest: str | None = None
    try:
        repository = _resolve_root(root)
        package = _resolve_directory(
            repository, spec.package_path, label=f"{calibration_id} package"
        )
        directories, files = _scan_inventory(
            package,
            expected_entry_count=(
                len(spec.expected_directories) + len(spec.expected_files)
            ),
        )
        if directories != spec.expected_directories:
            errors.append("historical package directory inventory drift")
        if files != spec.expected_files:
            errors.append("historical package file inventory drift")
        if not errors:
            package_digest = _package_tree_digest(package, directories, files)
            if package_digest != spec.package_tree_digest:
                errors.append("historical package tree bytes drift")

        locker_path = _resolve_file(
            repository,
            spec.locker_path,
            label=f"{calibration_id} historical locker",
        )
        locker_payload = _read_regular(
            locker_path,
            label=f"{calibration_id} historical locker",
            cap=MAX_PACKAGE_FILE_BYTES,
        )
        locker_digest = _sha256(locker_payload)
        if locker_digest != spec.locker_payload_digest:
            errors.append("historical locker payload drift")

        verifier_path = _resolve_file(
            repository,
            spec.verifier_path,
            label=f"{calibration_id} historical replay verifier",
        )
        verifier_payload = _read_regular(
            verifier_path,
            label=f"{calibration_id} historical replay verifier",
            cap=MAX_VERIFIER_BYTES,
        )
        verifier_digest = _sha256(verifier_payload)
        if (
            len(verifier_payload) != spec.verifier_byte_length
            or verifier_digest != spec.verifier_payload_digest
        ):
            errors.append("historical replay verifier bytes drift")
        matches = tuple(
            item.decode("ascii")
            for item in _AUTHORITY_ASSIGNMENT.findall(verifier_payload)
        )
        if spec.executor_authority_digest is None:
            if matches:
                errors.append(
                    "historical replay verifier gained an executor authority binding"
                )
        elif matches != (spec.executor_authority_digest,):
            errors.append("historical replay verifier executor authority drift")
        else:
            authority_digest = matches[0]
    except HistoricalCalibrationCheckError as exc:
        errors.append(str(exc))
    return HistoricalCalibrationCheck(
        calibration_id=calibration_id,
        valid=not errors,
        errors=tuple(sorted(set(errors))),
        package_tree_digest=package_digest,
        locker_payload_digest=locker_digest,
        verifier_payload_digest=verifier_digest,
        executor_authority_digest=authority_digest,
    )


def check_historical_calibration_packages(
    root: Path, calibration_ids: Sequence[str] | None = None
) -> tuple[HistoricalCalibrationCheck, ...]:
    """Check a sorted, duplicate-free selection of historical calibrations."""

    selected = tuple(sorted(_SPECS if calibration_ids is None else calibration_ids))
    if len(selected) != len(set(selected)):
        raise ValueError("historical calibration ids must be duplicate-free")
    unknown = sorted(set(selected) - set(_SPECS))
    if unknown:
        raise ValueError(f"unknown historical calibration ids: {', '.join(unknown)}")
    return tuple(
        check_historical_calibration_package(root, calibration_id)
        for calibration_id in selected
    )


def _render(checks: tuple[HistoricalCalibrationCheck, ...]) -> bytes:
    return (
        json.dumps(
            {
                "authority_effect": "none",
                "checks": [check.to_dict() for check in checks],
                "command": "historical-calibration-packages.check",
                "schema_version": 1,
                "valid": all(check.valid for check in checks),
            },
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        + b"\n"
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT)
    parser.add_argument(
        "--calibration-id",
        action="append",
        choices=tuple(sorted(_SPECS)),
        dest="calibration_ids",
    )
    arguments = parser.parse_args(argv)
    try:
        checks = check_historical_calibration_packages(
            arguments.root, arguments.calibration_ids
        )
    except (HistoricalCalibrationCheckError, OSError, ValueError) as exc:
        sys.stdout.buffer.write(
            json.dumps(
                {
                    "authority_effect": "none",
                    "command": "historical-calibration-packages.check",
                    "error": str(exc),
                    "schema_version": 1,
                    "valid": False,
                },
                allow_nan=False,
                ensure_ascii=False,
                separators=(",", ":"),
                sort_keys=True,
            ).encode("utf-8")
            + b"\n"
        )
        return 2
    sys.stdout.buffer.write(_render(checks))
    return 0 if all(check.valid for check in checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
