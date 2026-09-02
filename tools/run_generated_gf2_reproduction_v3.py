#!/usr/bin/env python3
"""Exact reproduction/3 semantic runner for the generated GF(2) canary.

This executable is deliberately narrow.  It accepts only the reviewed positive
calibration instance, verifies the canonical bundle and reproduction request,
and implements the two canary carriers in-process.  It never launches a child
process.  A successful semantic run is wrapped in the reproduction/3 result
protocol and therefore exits zero while remaining silent on the outer stdout
and stderr channels.

The command and carrier helpers are authority-inert authoring primitives.  They
do not publish a package, qualify a deployment, approve a verifier, or activate
authority.
"""

from __future__ import annotations

from collections.abc import Mapping
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import stat
import sys
from types import MappingProxyType
from typing import Any, Final


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
for _source_root in (REPOSITORY_ROOT, REPOSITORY_ROOT / "src"):
    if str(_source_root) not in sys.path:
        sys.path.insert(0, str(_source_root))

from proofgraph.bundle import (  # noqa: E402
    BundleCommand,
    VerifiedReproductionBundle,
    verify_reproduction_bundle,
)
from proofgraph.canonical import (  # noqa: E402
    SCHEMA_VERSION,
    canonical_json_bytes,
    sha256_digest,
    validate_digest,
)
from proofgraph.models import ReproductionLevel  # noqa: E402
from proofgraph.reproduction_v2 import (  # noqa: E402
    BundleCommandV2,
    ReproductionOutputSpecV2,
)
from proofgraph.reproduction_v3 import (  # noqa: E402
    REPRODUCTION_REQUEST_V3_RECORD_TYPE,
    REPRODUCTION_V3_ARTIFACT_PREFIX,
    REPRODUCTION_V3_BUNDLE_INPUT_PATH,
    REPRODUCTION_V3_COMMAND_PROVENANCE_KEY,
    REPRODUCTION_V3_GENERATION,
    REPRODUCTION_V3_PROTOCOL_ARGUMENT,
    REPRODUCTION_V3_REQUEST_INPUT_PATH,
    REPRODUCTION_V3_RESULT_OUTPUT_PATH,
    REPRODUCTION_V3_STDERR_OUTPUT_PATH,
    REPRODUCTION_V3_STDOUT_OUTPUT_PATH,
    canonical_reproduction_result_v3,
)
from proofgraph_gf2.models import (  # noqa: E402
    GF2LinearSystem,
    GF2SolutionCertificate,
)


RUNNER_EXECUTABLE_ALIAS: Final = "generated-gf2-reproduction-v3"
TOOLCHAIN_ENVIRONMENT_KEY: Final = "PROOFGRAPH_GF2_TOOLCHAIN_DIGEST"
INSTANCE_BUNDLE_PATH: Final = "instance.json"
CANDIDATE_BUNDLE_PATH: Final = "candidate.json"
RESULT_OUTPUT_ROLE: Final = "verification"
RESULT_OUTPUT_PATH: Final = "verification.json"
BUILD_OUTPUT_ROLE: Final = "candidate"
BUILD_OUTPUT_PATH: Final = "candidate.json"

POSITIVE_INSTANCE_DIGEST: Final = (
    "sha256:194ebaf2510c7d4917da0ad91b4f72935d48f35099e699bc4d7631b84fa2c6ec"
)
POSITIVE_SOLUTION_BITS: Final = "0100001101010111"
POSITIVE_CANDIDATE_BYTES: Final = canonical_json_bytes(
    {
        "instance_payload_digest": POSITIVE_INSTANCE_DIGEST,
        "schema_version": SCHEMA_VERSION,
        "solution_bits": POSITIVE_SOLUTION_BITS,
    }
)
POSITIVE_CANDIDATE_DIGEST: Final = sha256_digest(POSITIVE_CANDIDATE_BYTES)
RESULT_VERIFICATION_BYTES: Final = canonical_json_bytes(
    {
        "accepted": True,
        "candidate_payload_digest": POSITIVE_CANDIDATE_DIGEST,
        "instance_payload_digest": POSITIVE_INSTANCE_DIGEST,
        "schema_version": SCHEMA_VERSION,
    }
)

_LEVEL_ORDER: Final = (
    ReproductionLevel.RESULT_VERIFICATION,
    ReproductionLevel.BUILD_REPRODUCTION,
)
_TIMEOUT_SECONDS: Final = 10
_MEMORY_BYTES: Final = 256 * 1024 * 1024
_MAX_INPUT_BYTES: Final = 64 * 1024 * 1024
_MAX_REQUEST_BYTES: Final = 512 * 1024
_MAX_JSON_DEPTH: Final = 20
_MAX_JSON_NODES: Final = 20_000
_MAX_JSON_INTEGER_DIGITS: Final = 20
_SOURCE_SHEBANG: Final = b"#!/usr/bin/env python3\n"
_MAX_PORTABLE_SHEBANG_BYTES: Final = 127

_REQUEST_FIELDS: Final = frozenset(
    {
        "schema_version",
        "record_type",
        "generation",
        "bundle_digest",
        "bundle_manifest_digest",
        "route_subject_digest",
        "problem_manifest_digest",
        "acceptance_policy_digest",
        "validator_registry_digest",
        "reproducer_entry_digest",
        "bundle_command_v2",
        "carrier_command_digest",
        "artifact_output_prefix",
        "result_output_path",
        "semantic_stdout_output_path",
        "semantic_stderr_output_path",
    }
)


class GeneratedGF2ReproductionRunnerV3Error(RuntimeError):
    """The narrow GF(2) reproduction/3 protocol failed closed."""


def _runner_source_bytes() -> bytes:
    source = Path(__file__)
    try:
        before = source.stat(follow_symlinks=False)
        if source.is_symlink() or not stat.S_ISREG(before.st_mode):
            raise GeneratedGF2ReproductionRunnerV3Error(
                "runner source is not one regular file"
            )
        payload = source.read_bytes()
        after = source.stat(follow_symlinks=False)
    except OSError as exc:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "runner source identity is unavailable"
        ) from exc
    if _stat_identity(before) != _stat_identity(after) or len(payload) != before.st_size:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "runner source changed while its digest was captured"
        )
    return payload


def generated_gf2_reproduction_v3_runner_digest() -> str:
    """Return the byte identity of the currently executing runner source."""

    return sha256_digest(_runner_source_bytes())


def generated_gf2_reproduction_v3_launcher_bytes(
    python_executable: Path | str,
) -> bytes:
    """Materialize this source with one exact absolute-Python shebang.

    The returned bytes remain authority-inert.  A deployment must separately
    bind and qualify both these bytes and the selected Python/runtime closure.
    The conservative 127-byte bound is accepted by both Linux and Darwin
    shebang loaders and leaves room for the one supported ``-I`` argument.
    """

    raw = (
        python_executable.as_posix()
        if type(python_executable) is type(Path())
        else python_executable
    )
    if type(raw) is not str or not raw or "\x00" in raw:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "Python executable path must be one nonempty string"
        )
    if any(character.isspace() for character in raw):
        raise GeneratedGF2ReproductionRunnerV3Error(
            "Python executable path must not contain spaces or newlines"
        )
    parsed = PurePosixPath(raw)
    if (
        not parsed.is_absolute()
        or parsed.as_posix() != raw
        or any(component in {".", ".."} for component in parsed.parts)
    ):
        raise GeneratedGF2ReproductionRunnerV3Error(
            "Python executable path must be canonical absolute POSIX syntax"
        )
    shebang = f"#!{raw} -I\n".encode("utf-8", errors="strict")
    if len(shebang) > _MAX_PORTABLE_SHEBANG_BYTES:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "Python executable path exceeds the portable shebang boundary"
        )
    source = _runner_source_bytes()
    if not source.startswith(_SOURCE_SHEBANG):
        raise GeneratedGF2ReproductionRunnerV3Error(
            "runner source does not have the expected authoring shebang"
        )
    return shebang + source[len(_SOURCE_SHEBANG) :]


def generated_gf2_reproduction_v3_launcher_digest(
    python_executable: Path | str,
) -> str:
    """Return the digest of the exact launcher bytes for ``python_executable``."""

    return sha256_digest(
        generated_gf2_reproduction_v3_launcher_bytes(python_executable)
    )


def _semantic_contract(
    level: ReproductionLevel,
) -> tuple[tuple[str, ...], ReproductionOutputSpecV2, bytes]:
    if level is ReproductionLevel.RESULT_VERIFICATION:
        output = ReproductionOutputSpecV2(
            role=RESULT_OUTPUT_ROLE,
            relative_path=RESULT_OUTPUT_PATH,
            media_type="application/vnd.proofgraph.gf2-verification+json",
            size_bytes=len(RESULT_VERIFICATION_BYTES),
            payload_digest=sha256_digest(RESULT_VERIFICATION_BYTES),
        )
        return (
            (
                RUNNER_EXECUTABLE_ALIAS,
                level.value,
                INSTANCE_BUNDLE_PATH,
                CANDIDATE_BUNDLE_PATH,
                "{output:verification}",
            ),
            output,
            RESULT_VERIFICATION_BYTES,
        )
    if level is ReproductionLevel.BUILD_REPRODUCTION:
        output = ReproductionOutputSpecV2(
            role=BUILD_OUTPUT_ROLE,
            relative_path=BUILD_OUTPUT_PATH,
            media_type="application/vnd.proofgraph.gf2-solution+json",
            size_bytes=len(POSITIVE_CANDIDATE_BYTES),
            payload_digest=POSITIVE_CANDIDATE_DIGEST,
        )
        return (
            (
                RUNNER_EXECUTABLE_ALIAS,
                level.value,
                INSTANCE_BUNDLE_PATH,
                "{output:candidate}",
            ),
            output,
            POSITIVE_CANDIDATE_BYTES,
        )
    raise GeneratedGF2ReproductionRunnerV3Error(
        "unsupported generated GF(2) reproduction level"
    )


def compose_generated_gf2_reproduction_contracts_v3(
    *, executable_digest: str, toolchain_digest: str
) -> Mapping[ReproductionLevel, tuple[BundleCommand, BundleCommandV2]]:
    """Build both exact carrier/V2 pairs, keyed by their reproduction level."""

    validate_digest(executable_digest)
    validate_digest(toolchain_digest)
    result: dict[ReproductionLevel, tuple[BundleCommand, BundleCommandV2]] = {}
    for level in _LEVEL_ORDER:
        argv, output, _payload = _semantic_contract(level)
        carrier = BundleCommand.create(
            level=level,
            argv=argv,
            executable_digest=executable_digest,
            expected_exit_code=0,
            timeout_seconds=_TIMEOUT_SECONDS,
            memory_bytes=_MEMORY_BYTES,
            process_limit=1,
        )
        command = BundleCommandV2.create(
            level=level,
            carrier_command_digest=carrier.command_digest,
            executable_alias=RUNNER_EXECUTABLE_ALIAS,
            executable_digest=executable_digest,
            argv_template=argv,
            environment={TOOLCHAIN_ENVIRONMENT_KEY: toolchain_digest},
            expected_exit_code=0,
            expected_stdout_digest=sha256_digest(b""),
            expected_stderr_digest=sha256_digest(b""),
            outputs=(output,),
            timeout_seconds=_TIMEOUT_SECONDS,
            memory_bytes=_MEMORY_BYTES,
            process_limit=1,
            max_stdout_bytes=1,
            max_stderr_bytes=1,
            max_output_file_bytes=4096,
            max_aggregate_output_bytes=4096,
            max_output_entries=2,
        )
        result[level] = (carrier, command)
    return MappingProxyType(result)


def compose_generated_gf2_reproduction_carriers_v3(
    *, executable_digest: str, toolchain_digest: str
) -> tuple[BundleCommand, BundleCommand]:
    """Return carriers in stable result-verification/build-reproduction order."""

    contracts = compose_generated_gf2_reproduction_contracts_v3(
        executable_digest=executable_digest,
        toolchain_digest=toolchain_digest,
    )
    return tuple(contracts[level][0] for level in _LEVEL_ORDER)  # type: ignore[return-value]


def compose_generated_gf2_reproduction_commands_v3(
    *, executable_digest: str, toolchain_digest: str
) -> tuple[BundleCommandV2, BundleCommandV2]:
    """Return V2 contracts in stable result-verification/build order."""

    contracts = compose_generated_gf2_reproduction_contracts_v3(
        executable_digest=executable_digest,
        toolchain_digest=toolchain_digest,
    )
    return tuple(contracts[level][1] for level in _LEVEL_ORDER)  # type: ignore[return-value]


def _stat_identity(value: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return (
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )


def _read_exact_regular(path_text: str, *, maximum_bytes: int) -> bytes:
    path = Path(path_text)
    if path.is_absolute() or PurePosixPath(path_text).as_posix() != path_text:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "protocol input path is not exact relative POSIX syntax"
        )
    try:
        parent = Path(".")
        for component in PurePosixPath(path_text).parts[:-1]:
            parent /= component
            parent_metadata = parent.stat(follow_symlinks=False)
            if parent.is_symlink() or not stat.S_ISDIR(parent_metadata.st_mode):
                raise GeneratedGF2ReproductionRunnerV3Error(
                    "protocol input has a symlink or non-directory parent"
                )
        before = path.stat(follow_symlinks=False)
        if path.is_symlink() or not stat.S_ISREG(before.st_mode):
            raise GeneratedGF2ReproductionRunnerV3Error(
                "protocol input is not one regular file"
            )
        if before.st_size <= 0 or before.st_size > maximum_bytes:
            raise GeneratedGF2ReproductionRunnerV3Error(
                "protocol input violates its byte boundary"
            )
        payload = path.read_bytes()
        after = path.stat(follow_symlinks=False)
    except OSError as exc:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "protocol input cannot be read exactly"
        ) from exc
    if (
        _stat_identity(before) != _stat_identity(after)
        or len(payload) != before.st_size
    ):
        raise GeneratedGF2ReproductionRunnerV3Error(
            "protocol input changed while it was read"
        )
    return payload


def _reject_float(_token: str) -> Any:
    raise GeneratedGF2ReproductionRunnerV3Error(
        "reproduction request contains a floating-point value"
    )


def _bounded_integer(token: str) -> int:
    magnitude = token[1:] if token.startswith("-") else token
    if len(magnitude) > _MAX_JSON_INTEGER_DIGITS:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "reproduction request contains an oversized integer"
        )
    return int(token)


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if type(key) is not str or key in result:
            raise GeneratedGF2ReproductionRunnerV3Error(
                "reproduction request contains a duplicate or non-string key"
            )
        result[key] = value
    return result


def _require_bounded_json_shape(value: object) -> None:
    pending: list[tuple[object, int]] = [(value, 0)]
    nodes = 0
    while pending:
        current, depth = pending.pop()
        nodes += 1
        if nodes > _MAX_JSON_NODES or depth > _MAX_JSON_DEPTH:
            raise GeneratedGF2ReproductionRunnerV3Error(
                "reproduction request exceeds its structural boundary"
            )
        if type(current) is dict:
            pending.extend((item, depth + 1) for item in current.values())
        elif type(current) is list:
            pending.extend((item, depth + 1) for item in current)
        elif current is None or type(current) in {str, int, bool}:
            continue
        else:
            raise GeneratedGF2ReproductionRunnerV3Error(
                "reproduction request contains an unsupported JSON value"
            )


def _decode_request(payload: bytes) -> dict[str, Any]:
    if type(payload) is not bytes or not payload or len(payload) > _MAX_REQUEST_BYTES:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "reproduction request violates its byte boundary"
        )
    try:
        decoded = json.loads(
            payload.decode("utf-8", errors="strict"),
            object_pairs_hook=_unique_object,
            parse_int=_bounded_integer,
            parse_float=_reject_float,
            parse_constant=_reject_float,
        )
    except GeneratedGF2ReproductionRunnerV3Error:
        raise
    except (UnicodeError, ValueError, RecursionError, MemoryError) as exc:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "reproduction request is not strict UTF-8 JSON"
        ) from exc
    _require_bounded_json_shape(decoded)
    if type(decoded) is not dict or canonical_json_bytes(decoded) != payload:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "reproduction request is not one canonical JSON object"
        )
    if frozenset(decoded) != _REQUEST_FIELDS:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "reproduction request fields differ from reproduction/3"
        )
    return decoded


def _require_digest_field(request: Mapping[str, Any], field: str) -> str:
    value = request[field]
    try:
        return validate_digest(value)
    except (TypeError, ValueError) as exc:
        raise GeneratedGF2ReproductionRunnerV3Error(
            f"reproduction request {field} is not a canonical digest"
        ) from exc


def _require_request_and_command(
    request_bytes: bytes,
    bundle: VerifiedReproductionBundle,
) -> BundleCommandV2:
    request = _decode_request(request_bytes)
    if (
        request["schema_version"] != SCHEMA_VERSION
        or type(request["schema_version"]) is not int
        or request["record_type"] != REPRODUCTION_REQUEST_V3_RECORD_TYPE
        or request["generation"] != REPRODUCTION_V3_GENERATION
        or request["artifact_output_prefix"] != REPRODUCTION_V3_ARTIFACT_PREFIX
        or request["result_output_path"] != REPRODUCTION_V3_RESULT_OUTPUT_PATH
        or request["semantic_stdout_output_path"]
        != REPRODUCTION_V3_STDOUT_OUTPUT_PATH
        or request["semantic_stderr_output_path"]
        != REPRODUCTION_V3_STDERR_OUTPUT_PATH
    ):
        raise GeneratedGF2ReproductionRunnerV3Error(
            "reproduction request protocol constants differ"
        )
    for field in (
        "bundle_digest",
        "bundle_manifest_digest",
        "route_subject_digest",
        "problem_manifest_digest",
        "acceptance_policy_digest",
        "validator_registry_digest",
        "reproducer_entry_digest",
        "carrier_command_digest",
    ):
        _require_digest_field(request, field)
    manifest = bundle.manifest
    if (
        not hmac.compare_digest(request["bundle_digest"], bundle.bundle_digest)
        or not hmac.compare_digest(
            request["bundle_manifest_digest"], manifest.digest
        )
        or not hmac.compare_digest(request["route_subject_digest"], manifest.subject_digest)
        or not hmac.compare_digest(
            request["problem_manifest_digest"], manifest.problem_manifest_digest
        )
        or not hmac.compare_digest(
            request["acceptance_policy_digest"], manifest.acceptance_policy_digest
        )
    ):
        raise GeneratedGF2ReproductionRunnerV3Error(
            "reproduction request and verified bundle bindings differ"
        )
    raw_command = request["bundle_command_v2"]
    if type(raw_command) is not dict:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "reproduction request command is not one exact object"
        )
    try:
        command = BundleCommandV2.from_dict(raw_command)
        command.require_valid_digest()
    except Exception as exc:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "reproduction request command is not one canonical BundleCommandV2"
        ) from exc
    if command.to_dict() != raw_command:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "reproduction request command changes on exact schema round-trip"
        )
    executable_digest = generated_gf2_reproduction_v3_runner_digest()
    if not hmac.compare_digest(command.executable_digest, executable_digest):
        raise GeneratedGF2ReproductionRunnerV3Error(
            "reproduction command is not bound to this exact runner executable"
        )
    contracts = compose_generated_gf2_reproduction_contracts_v3(
        executable_digest=executable_digest,
        toolchain_digest=manifest.toolchain_digest,
    )
    try:
        expected_carrier, expected_command = contracts[command.level]
    except KeyError as exc:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "reproduction command selects an unsupported GF(2) level"
        ) from exc
    if command != expected_command:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "reproduction command differs from the exact GF(2) carrier contract"
        )
    if request["carrier_command_digest"] != expected_carrier.command_digest:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "reproduction request selects another carrier command"
        )
    selected = tuple(
        item
        for item in manifest.commands
        if item.command_digest == expected_carrier.command_digest
    )
    if selected != (expected_carrier,):
        raise GeneratedGF2ReproductionRunnerV3Error(
            "verified bundle does not contain the one exact selected carrier"
        )
    same_level = tuple(item for item in manifest.commands if item.level is command.level)
    if same_level != (expected_carrier,):
        raise GeneratedGF2ReproductionRunnerV3Error(
            "verified bundle does not have one exact carrier at the selected level"
        )
    if (
        manifest.provenance.get(REPRODUCTION_V3_COMMAND_PROVENANCE_KEY)
        != command.command_digest
    ):
        raise GeneratedGF2ReproductionRunnerV3Error(
            "verified bundle does not opt in to the selected V3 command"
        )
    if os.environ.get(TOOLCHAIN_ENVIRONMENT_KEY) != manifest.toolchain_digest:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "effective runner environment differs from the bound toolchain"
        )
    return command


def _require_positive_bundle(
    bundle: VerifiedReproductionBundle,
) -> tuple[GF2LinearSystem, GF2SolutionCertificate]:
    try:
        instance_payload = bundle.read_file(INSTANCE_BUNDLE_PATH)
        candidate_payload = bundle.read_file(CANDIDATE_BUNDLE_PATH)
    except KeyError as exc:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "verified bundle omits the positive GF(2) semantic payloads"
        ) from exc
    if (
        not hmac.compare_digest(sha256_digest(instance_payload), POSITIVE_INSTANCE_DIGEST)
        or not hmac.compare_digest(candidate_payload, POSITIVE_CANDIDATE_BYTES)
    ):
        raise GeneratedGF2ReproductionRunnerV3Error(
            "verified bundle is not the exact positive GF(2) canary result"
        )
    try:
        instance = GF2LinearSystem.from_bytes(instance_payload)
        candidate = GF2SolutionCertificate.from_bytes(candidate_payload)
    except Exception as exc:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "positive GF(2) payloads are not canonical domain models"
        ) from exc
    if (
        instance.to_bytes() != instance_payload
        or candidate.to_bytes() != candidate_payload
        or candidate.instance_payload_digest != POSITIVE_INSTANCE_DIGEST
    ):
        raise GeneratedGF2ReproductionRunnerV3Error(
            "positive GF(2) payload round-trip or instance binding differs"
        )
    return instance, candidate


def _solution_satisfies(
    instance: GF2LinearSystem, candidate: GF2SolutionCertificate
) -> bool:
    bits = candidate.solution_bits
    if len(bits) != instance.column_count:
        return False
    for row, expected in zip(instance.rows, instance.rhs, strict=True):
        parity = 0
        for coefficient, selected in zip(row, bits, strict=True):
            parity ^= (coefficient == "1") & (selected == "1")
        if parity != (expected == "1"):
            return False
    return True


def _solve_unique(instance: GF2LinearSystem) -> GF2SolutionCertificate:
    """Deterministically reduce the exact full-rank positive instance."""

    rows = [
        [*(character == "1" for character in row), rhs == "1"]
        for row, rhs in zip(instance.rows, instance.rhs, strict=True)
    ]
    pivot_rows: dict[int, int] = {}
    next_row = 0
    for column in range(instance.column_count):
        pivot = next(
            (index for index in range(next_row, len(rows)) if rows[index][column]),
            None,
        )
        if pivot is None:
            continue
        rows[next_row], rows[pivot] = rows[pivot], rows[next_row]
        for index, row in enumerate(rows):
            if index != next_row and row[column]:
                rows[index] = [
                    left ^ right for left, right in zip(row, rows[next_row], strict=True)
                ]
        pivot_rows[column] = next_row
        next_row += 1
    for row in rows:
        if not any(row[:-1]) and row[-1]:
            raise GeneratedGF2ReproductionRunnerV3Error(
                "positive GF(2) instance reduced to an inconsistency"
            )
    if len(pivot_rows) != instance.column_count:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "positive GF(2) instance is not uniquely solvable"
        )
    solution = [False] * instance.column_count
    for column, row_index in pivot_rows.items():
        solution[column] = rows[row_index][-1]
    certificate = GF2SolutionCertificate(
        instance_payload_digest=instance.payload_digest,
        solution_bits="".join("1" if item else "0" for item in solution),
    )
    if certificate.to_bytes() != POSITIVE_CANDIDATE_BYTES:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "deterministic GF(2) build differs from the frozen positive result"
        )
    return certificate


def _output_root() -> Path:
    raw = os.environ.get("PROOFGRAPH_OUTPUT_DIR")
    if type(raw) is not str or not raw or "\x00" in raw:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "PROOFGRAPH_OUTPUT_DIR is unavailable"
        )
    path = Path(raw)
    if not path.is_absolute() or path.as_posix() != raw:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "PROOFGRAPH_OUTPUT_DIR is not canonical absolute POSIX syntax"
        )
    try:
        metadata = path.stat(follow_symlinks=False)
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "PROOFGRAPH_OUTPUT_DIR cannot be resolved"
        ) from exc
    if path.is_symlink() or not stat.S_ISDIR(metadata.st_mode) or resolved != path:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "PROOFGRAPH_OUTPUT_DIR is not one exact directory"
        )
    try:
        if next(path.iterdir(), None) is not None:
            raise GeneratedGF2ReproductionRunnerV3Error(
                "PROOFGRAPH_OUTPUT_DIR is not initially empty"
            )
    except OSError as exc:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "PROOFGRAPH_OUTPUT_DIR cannot be inspected"
        ) from exc
    return path


def _exclusive_write(root: Path, relative_path: str, payload: bytes) -> None:
    target = root.joinpath(*relative_path.split("/"))
    try:
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(target, flags, 0o600)
        try:
            with os.fdopen(descriptor, "wb", closefd=True) as stream:
                descriptor = -1
                written = stream.write(payload)
                if written != len(payload):
                    raise GeneratedGF2ReproductionRunnerV3Error(
                        "semantic output write was incomplete"
                    )
                stream.flush()
        finally:
            if descriptor >= 0:
                os.close(descriptor)
    except GeneratedGF2ReproductionRunnerV3Error:
        raise
    except OSError as exc:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "semantic output cannot be materialized exclusively"
        ) from exc


def run_generated_gf2_reproduction_v3(
    request_path: str,
    bundle_path: str,
) -> None:
    """Execute one exact protocol request without writing outer channels."""

    if (
        request_path != REPRODUCTION_V3_REQUEST_INPUT_PATH
        or bundle_path != REPRODUCTION_V3_BUNDLE_INPUT_PATH
    ):
        raise GeneratedGF2ReproductionRunnerV3Error(
            "reproduction/3 input paths differ from the fixed protocol"
        )
    request_bytes = _read_exact_regular(
        request_path, maximum_bytes=_MAX_REQUEST_BYTES
    )
    bundle_bytes = _read_exact_regular(bundle_path, maximum_bytes=_MAX_INPUT_BYTES)
    try:
        bundle = verify_reproduction_bundle(bundle_bytes)
        if bundle.reverify() != bundle:
            raise GeneratedGF2ReproductionRunnerV3Error(
                "verified reproduction bundle changed on re-verification"
            )
    except GeneratedGF2ReproductionRunnerV3Error:
        raise
    except Exception as exc:
        raise GeneratedGF2ReproductionRunnerV3Error(
            "bundle is not one canonical verified reproduction archive"
        ) from exc
    command = _require_request_and_command(request_bytes, bundle)
    instance, candidate = _require_positive_bundle(bundle)
    if not _solution_satisfies(instance, candidate):
        raise GeneratedGF2ReproductionRunnerV3Error(
            "positive GF(2) candidate fails its exact system"
        )
    if command.level is ReproductionLevel.RESULT_VERIFICATION:
        semantic_payload = RESULT_VERIFICATION_BYTES
    elif command.level is ReproductionLevel.BUILD_REPRODUCTION:
        semantic_payload = _solve_unique(instance).to_bytes()
        if not _solution_satisfies(
            instance, GF2SolutionCertificate.from_bytes(semantic_payload)
        ):
            raise GeneratedGF2ReproductionRunnerV3Error(
                "rebuilt GF(2) candidate fails independent equation evaluation"
            )
    else:  # The exact-command gate above already makes this unreachable.
        raise GeneratedGF2ReproductionRunnerV3Error(
            "unsupported generated GF(2) reproduction level"
        )
    output_items = ((command.outputs[0].role, semantic_payload),)
    result_bytes = canonical_reproduction_result_v3(
        request_bytes=request_bytes,
        command=command,
        semantic_exit_code=0,
        semantic_stdout=b"",
        semantic_stderr=b"",
        output_items=output_items,
    )
    output = _output_root()
    _exclusive_write(
        output,
        f"{REPRODUCTION_V3_ARTIFACT_PREFIX}{command.outputs[0].relative_path}",
        semantic_payload,
    )
    _exclusive_write(output, REPRODUCTION_V3_STDOUT_OUTPUT_PATH, b"")
    _exclusive_write(output, REPRODUCTION_V3_STDERR_OUTPUT_PATH, b"")
    _exclusive_write(output, REPRODUCTION_V3_RESULT_OUTPUT_PATH, result_bytes)


def main(arguments: list[str] | None = None) -> int:
    selected = sys.argv[1:] if arguments is None else arguments
    if (
        type(selected) is not list
        or len(selected) != 3
        or selected[0] != REPRODUCTION_V3_PROTOCOL_ARGUMENT
    ):
        return 2
    try:
        run_generated_gf2_reproduction_v3(selected[1], selected[2])
    except Exception:
        return 2
    return 0


__all__ = [
    "BUILD_OUTPUT_PATH",
    "BUILD_OUTPUT_ROLE",
    "CANDIDATE_BUNDLE_PATH",
    "GeneratedGF2ReproductionRunnerV3Error",
    "INSTANCE_BUNDLE_PATH",
    "POSITIVE_CANDIDATE_BYTES",
    "POSITIVE_CANDIDATE_DIGEST",
    "POSITIVE_INSTANCE_DIGEST",
    "POSITIVE_SOLUTION_BITS",
    "RESULT_OUTPUT_PATH",
    "RESULT_OUTPUT_ROLE",
    "RESULT_VERIFICATION_BYTES",
    "RUNNER_EXECUTABLE_ALIAS",
    "TOOLCHAIN_ENVIRONMENT_KEY",
    "compose_generated_gf2_reproduction_carriers_v3",
    "compose_generated_gf2_reproduction_commands_v3",
    "compose_generated_gf2_reproduction_contracts_v3",
    "generated_gf2_reproduction_v3_launcher_bytes",
    "generated_gf2_reproduction_v3_launcher_digest",
    "generated_gf2_reproduction_v3_runner_digest",
    "main",
    "run_generated_gf2_reproduction_v3",
]


if __name__ == "__main__":
    raise SystemExit(main())
