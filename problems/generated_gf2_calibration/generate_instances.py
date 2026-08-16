#!/usr/bin/env python3
"""Materialize or check the source-only generated GF(2) calibration pair."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "src"
if str(SOURCE) not in sys.path:
    sys.path.insert(0, str(SOURCE))

from proofgraph.canonical import canonical_json_bytes, sha256_digest  # noqa: E402
from proofgraph_gf2.generation import SEED_BYTES, generate_batch  # noqa: E402


DEFAULT_PACKAGE_ROOT = Path(__file__).resolve().parent
GENERATOR_IMPLEMENTATION_PATHS = (
    "problems/generated_gf2_calibration/generate_instances.py",
    "src/proofgraph/__init__.py",
    "src/proofgraph/canonical.py",
    "src/proofgraph/errors.py",
    "src/proofgraph_gf2/__init__.py",
    "src/proofgraph_gf2/errors.py",
    "src/proofgraph_gf2/generation.py",
    "src/proofgraph_gf2/models.py",
    "src/proofgraph_gf2/wire.py",
)
OUTPUT_PATHS = (
    "calibration/private_oracle.json",
    "generation_commitment.json",
    "instances/negative.json",
    "instances/positive.json",
)


class GenerationCommandError(ValueError):
    pass


def generator_implementation_digest() -> str:
    """Digest the exact source closure used to materialize the fixture."""

    if GENERATOR_IMPLEMENTATION_PATHS != tuple(sorted(GENERATOR_IMPLEMENTATION_PATHS)):
        raise GenerationCommandError("generator implementation paths are not sorted")
    transcript = bytearray(b"ProofGraph GF(2) generator closure\x00v1\x00")
    for relative in GENERATOR_IMPLEMENTATION_PATHS:
        path = ROOT.joinpath(*relative.split("/"))
        try:
            resolved = path.resolve(strict=True)
            resolved.relative_to(ROOT)
        except (OSError, ValueError) as exc:
            raise GenerationCommandError(
                f"generator implementation path is unavailable: {relative}"
            ) from exc
        if path.is_symlink() or not resolved.is_file():
            raise GenerationCommandError(
                f"generator implementation path is not a regular file: {relative}"
            )
        encoded = relative.encode("utf-8")
        payload = resolved.read_bytes()
        transcript.extend(len(encoded).to_bytes(8, "big"))
        transcript.extend(encoded)
        transcript.extend(len(payload).to_bytes(8, "big"))
        transcript.extend(payload)
    return sha256_digest(bytes(transcript))


def expected_outputs(seed: bytes) -> dict[str, bytes]:
    batch = generate_batch(seed)
    return {
        "calibration/private_oracle.json": batch.private_oracle_bytes(),
        "generation_commitment.json": batch.commitment_bytes(
            generator_implementation_digest()
        ),
        "instances/negative.json": batch.negative.instance.to_bytes(),
        "instances/positive.json": batch.positive.instance.to_bytes(),
    }


def _seed_from_oracle(package_root: Path) -> bytes:
    path = package_root / "calibration" / "private_oracle.json"
    try:
        payload = path.read_bytes()
        value = json.loads(payload.decode("utf-8", errors="strict"))
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        raise GenerationCommandError("private oracle cannot supply the committed seed") from exc
    if type(value) is not dict or payload != canonical_json_bytes(value):
        raise GenerationCommandError("private oracle is not canonical JSON")
    seed_hex = value.get("seed_hex")
    if type(seed_hex) is not str or len(seed_hex) != SEED_BYTES * 2:
        raise GenerationCommandError("private oracle seed is malformed")
    try:
        seed = bytes.fromhex(seed_hex)
    except ValueError as exc:
        raise GenerationCommandError("private oracle seed is not hexadecimal") from exc
    if len(seed) != SEED_BYTES:
        raise GenerationCommandError("private oracle seed has the wrong byte length")
    return seed


def check_outputs(package_root: Path = DEFAULT_PACKAGE_ROOT) -> tuple[str, ...]:
    seed = _seed_from_oracle(package_root)
    expected = expected_outputs(seed)
    failures: list[str] = []
    for relative in OUTPUT_PATHS:
        path = package_root.joinpath(*relative.split("/"))
        try:
            observed = path.read_bytes()
        except OSError:
            failures.append(f"missing generated file: {relative}")
            continue
        if observed != expected[relative]:
            failures.append(f"generated file is stale: {relative}")
    return tuple(failures)


def _parse_seed(seed_hex: str) -> bytes:
    if type(seed_hex) is not str or len(seed_hex) != SEED_BYTES * 2:
        raise GenerationCommandError(f"--seed-hex must contain {SEED_BYTES * 2} hex digits")
    try:
        seed = bytes.fromhex(seed_hex)
    except ValueError as exc:
        raise GenerationCommandError("--seed-hex is not hexadecimal") from exc
    if len(seed) != SEED_BYTES:
        raise GenerationCommandError("--seed-hex has the wrong decoded length")
    return seed


def _write_outputs(package_root: Path, seed: bytes) -> None:
    for relative, payload in expected_outputs(seed).items():
        destination = package_root.joinpath(*relative.split("/"))
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(payload)


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--seed-hex")
    parser.add_argument("--package-root", type=Path, default=DEFAULT_PACKAGE_ROOT)
    args = parser.parse_args(arguments)
    if args.check == args.write:
        parser.error("select exactly one of --check or --write")
    try:
        if args.write:
            if args.seed_hex is None:
                raise GenerationCommandError("--write requires --seed-hex")
            _write_outputs(args.package_root, _parse_seed(args.seed_hex))
            return 0
        if args.seed_hex is not None:
            raise GenerationCommandError("--seed-hex is valid only with --write")
        failures = check_outputs(args.package_root)
        if failures:
            for failure in failures:
                sys.stderr.write(failure + "\n")
            return 1
        return 0
    except GenerationCommandError as exc:
        sys.stderr.write(str(exc) + "\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
