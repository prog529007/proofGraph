"""Bounded streaming deletion-only normalizer for Stahl CaDiCaL text LRAT.

This standalone standard-library tool prepares a candidate for the separate
``stahl-full-lrat-text-v1`` computational checker.  It grants no proof authority
and does not replay RUP.  Every addition is retained byte for byte; only native
deletion records are rewritten to ``1 d`` with ascending unique targets.

The supported producer is CaDiCaL 3.0.1 at source commit
c60730422e758ef1cebe7aeddf2dda31c996bf04, invoked with:
  CADICAL --strict --lrat --no-binary --factor=false --seed=0 \
      -w RESULT FORMULA RAW_LRAT
The producer's exit status, result marker and this tool's success are not UNSAT
evidence.  The normalized bytes still require independent semantic replay
against the exact complete root CNF.  Other producers need qualification.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
from typing import BinaryIO


PROFILE = "stahl-cadical-3.0.1-deletion-normalization-v1"
TARGET_PROFILE = "stahl-full-lrat-text-v1"
MAX_BYTES = 512 * 1024 * 1024
MAX_LINE_BYTES = 2 * 1024 * 1024
MAX_INITIAL_CLAUSES = 6_000_000
MAX_VARIABLES = 2_000_000
MAX_CLAUSE_ID = 16_000_000
MAX_ACTIONS = 8_000_000
MAX_LIVE_CLAUSES = 14_000_000
MAX_TOKENS = 160_000_000
MAX_LEARNED_LITERALS = 64_000_000
MAX_HINTS = 128_000_000
MAX_DELETION_IDS = 64_000_000


class NormalizationError(ValueError):
    """The candidate is malformed, unsupported or exceeds a resource bound."""


def _positive(token: bytes, maximum: int, label: str) -> int:
    ceiling = str(maximum).encode("ascii")
    if (not token or token[:1] == b"0" or not token.isdigit()
            or len(token) > len(ceiling)
            or len(token) == len(ceiling) and token > ceiling):
        raise NormalizationError(f"invalid or oversized {label}")
    return int(token)


def normalize_stream(
    source: BinaryIO, sink: BinaryIO, *, initial_clause_count: int,
) -> dict[str, object]:
    """Stream a candidate proof; discard the staged sink on any exception.

    A fixed 16 MB byte map tracks active IDs without storing initial clauses or
    retaining the proof.  The byte map, one bounded line, and its parsed tokens
    are the storage boundary.  Duplicate deletion IDs are deduplicated before
    updating activity, since deleting a clause twice in one batch has the same
    intended effect.  A repeated target in a later batch is rejected.

    This structural pass knows only the initial clause count.  Literal bounds
    use the profile maximum, not the actual CNF maximum; the semantic checker
    independently enforces the latter.
    """
    if type(initial_clause_count) is not int or not 0 <= initial_clause_count <= MAX_INITIAL_CLAUSES:
        raise NormalizationError("initial clause count must be an exact integer in 0..6000000")
    active = bytearray(MAX_CLAUSE_ID + 1)
    active[1:initial_clause_count + 1] = b"\x01" * initial_clause_count
    next_id = initial_clause_count + 1
    live = initial_clause_count
    raw_hash, normalized_hash = hashlib.sha256(), hashlib.sha256()
    raw_bytes = normalized_bytes = actions = additions = deletions = 0
    token_count = learned_literals = hint_count = deletion_ids = 0
    removed_duplicate_ids = 0
    final_empty_id = None
    while True:
        raw_line = source.readline(MAX_LINE_BYTES + 2)
        if type(raw_line) is not bytes:
            raise NormalizationError("proof source must produce exact byte strings")
        if not raw_line:
            break
        if len(raw_line) > MAX_LINE_BYTES + 1:
            raise NormalizationError("proof line exceeds the 2 MiB bound")
        if not raw_line.endswith(b"\n"):
            raise NormalizationError("every proof action must end with LF")
        raw_bytes += len(raw_line)
        if raw_bytes > MAX_BYTES:
            raise NormalizationError("raw proof exceeds the 512 MiB bound")
        raw_hash.update(raw_line)
        actions += 1
        if actions > MAX_ACTIONS:
            raise NormalizationError("proof exceeds the action bound")
        if final_empty_id is not None:
            raise NormalizationError("an action follows the final empty clause")
        line = raw_line[:-1]
        if (not line or line.startswith(b" ") or line.endswith(b" ")
                or b"  " in line or not line.isascii()
                or any(byte not in b"0123456789- d" for byte in line)):
            raise NormalizationError("proof action does not have canonical ASCII spacing")
        token_count += line.count(b" ") + 1
        if token_count > MAX_TOKENS:
            raise NormalizationError("proof exceeds the token bound")
        tokens = line.split(b" ")
        if len(tokens) >= 2 and tokens[1] == b"d":
            deletions += 1
            if len(tokens) < 4 or tokens[-1] != b"0":
                raise NormalizationError("invalid native deletion grammar")
            marker = _positive(tokens[0], MAX_CLAUSE_ID, "deletion marker")
            if marker != next_id - 1:
                raise NormalizationError("native deletion marker is not the latest addition ID")
            deletion_ids += len(tokens) - 3
            if deletion_ids > MAX_DELETION_IDS:
                raise NormalizationError("proof exceeds the deletion-ID bound")
            selected = sorted({_positive(token, MAX_CLAUSE_ID, "deletion target")
                               for token in tokens[2:-1]})
            if any(not active[target] for target in selected):
                raise NormalizationError("deletion target is future or inactive")
            removed_duplicate_ids += len(tokens) - 3 - len(selected)
            for target in selected:
                active[target] = 0
            live -= len(selected)
            output_line = b"1 d " + b" ".join(str(target).encode() for target in selected) + b" 0\n"
        else:
            additions += 1
            if tokens.count(b"0") != 2 or tokens[-1] != b"0":
                raise NormalizationError("invalid native addition grammar")
            clause_end = tokens.index(b"0")
            if clause_end < 1:
                raise NormalizationError("addition is missing its clause ID")
            clause_id = _positive(tokens[0], MAX_CLAUSE_ID, "addition ID")
            if clause_id != next_id:
                raise NormalizationError("addition IDs must be dense and fresh")
            if live >= MAX_LIVE_CLAUSES:
                raise NormalizationError("proof exceeds the live-clause bound")
            literals = tokens[1:clause_end]
            learned_literals += len(literals)
            if learned_literals > MAX_LEARNED_LITERALS:
                raise NormalizationError("proof exceeds the learned-literal bound")
            seen = set()
            for token in literals:
                negative = token.startswith(b"-")
                variable = _positive(token[1:] if negative else token, MAX_VARIABLES, "learned literal")
                literal = -variable if negative else variable
                if literal in seen or -literal in seen:
                    raise NormalizationError("learned clause has duplicate or complementary literals")
                seen.add(literal)
            hints = tokens[clause_end + 1:-1]
            hint_count += len(hints)
            if hint_count > MAX_HINTS or not hints:
                raise NormalizationError("addition has missing or oversized hint data")
            for token in hints:
                # The qualified CaDiCaL tracer emits RUP additions only.
                hint = _positive(token, MAX_CLAUSE_ID, "RUP hint")
                if not active[hint]:
                    raise NormalizationError("hint refers to a future or inactive clause")
            active[clause_id] = 1
            live += 1
            next_id += 1
            if not literals:
                final_empty_id = clause_id
            output_line = raw_line
        normalized_bytes += len(output_line)
        if normalized_bytes > MAX_BYTES or len(output_line) > MAX_LINE_BYTES + 1:
            raise NormalizationError("normalized proof exceeds its byte or line bound")
        normalized_hash.update(output_line)
        if sink.write(output_line) != len(output_line):
            raise NormalizationError("normalized proof sink performed a short write")
    if final_empty_id is None:
        raise NormalizationError("the last action must add a fresh empty clause")
    return {
        "schema_version": 1, "profile": PROFILE,
        "normalized_profile": TARGET_PROFILE,
        "authority": "none-producer-side-normalization-only",
        "initial_clause_count": initial_clause_count,
        "raw_proof_digest": "sha256:" + raw_hash.hexdigest(),
        "normalized_proof_digest": "sha256:" + normalized_hash.hexdigest(),
        "raw_proof_bytes": raw_bytes, "normalized_proof_bytes": normalized_bytes,
        "proof_step_count": actions, "addition_count": additions,
        "deletion_count": deletions, "duplicate_deletion_ids_removed": removed_duplicate_ids,
        "final_empty_clause_id": final_empty_id,
    }


def normalize_file(source_path: Path, output_path: Path, *, initial_clause_count: int) -> dict[str, object]:
    """Normalize a regular nonsymlink file to a fresh output; remove failed output."""
    source_path, output_path = Path(source_path), Path(output_path)
    descriptor = os.open(source_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_NONBLOCK", 0))
    created = False
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_BYTES:
            raise NormalizationError("raw proof must be a nonempty regular file within 512 MiB")
        with os.fdopen(descriptor, "rb", closefd=False) as source:
            with output_path.open("xb") as sink:
                created = True
                report = normalize_stream(source, sink, initial_clause_count=initial_clause_count)
            after = os.fstat(descriptor)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns):
            raise NormalizationError("raw proof changed during normalization")
        if report["raw_proof_bytes"] != before.st_size:
            raise NormalizationError("raw proof read differs from its opened file size")
        return report
    except BaseException:
        if created:
            output_path.unlink()
        raise
    finally:
        os.close(descriptor)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--initial-clause-count", type=int, required=True)
    args = parser.parse_args(argv)
    try:
        report = normalize_file(args.input, args.output, initial_clause_count=args.initial_clause_count)
    except (OSError, NormalizationError) as exc:
        parser.exit(2, f"{exc}\n")
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
