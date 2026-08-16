"""Deterministic planted known-answer GF(2) calibration generator.

This module is generator authority only.  Producers and validators must not
import it.  The private construction witnesses are a test oracle and never
mathematical evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest

from .errors import GF2GenerationError
from .models import (
    GF2InconsistencyCertificate,
    GF2LinearSystem,
    GF2SolutionCertificate,
)


GENERATION_ALGORITHM: Final[str] = (
    "shake256-planted-full-column-rank-row-permuted-v1"
)
SEED_BYTES: Final[int] = 32
ROW_COUNT: Final[int] = 17
COLUMN_COUNT: Final[int] = 16
_SHAKE_PREFIX: Final[bytes] = b"ProofGraph generated GF(2) calibration\x00v1\x00"
_MAX_REJECTIONS: Final[int] = 1_000_000


def _require_seed(seed: bytes) -> bytes:
    if type(seed) is not bytes or len(seed) != SEED_BYTES:
        raise GF2GenerationError(f"seed must be exactly {SEED_BYTES} bytes")
    return seed


def _shake(seed: bytes, *, label: bytes, counter: int, length: int) -> bytes:
    _require_seed(seed)
    if (
        type(label) is not bytes
        or not label
        or len(label) > 255
        or type(counter) is not int
        or not 0 <= counter < 1 << 64
        or type(length) is not int
        or length <= 0
    ):
        raise GF2GenerationError("invalid SHAKE derivation request")
    transcript = (
        _SHAKE_PREFIX
        + len(label).to_bytes(1, "big")
        + label
        + counter.to_bytes(8, "big")
        + seed
    )
    return hashlib.shake_256(transcript).digest(length)


def gf2_rank(rows: tuple[int, ...], column_count: int) -> int:
    """Return matrix rank for bounded nonnegative integer row masks."""

    if (
        type(rows) is not tuple
        or type(column_count) is not int
        or not 1 <= column_count <= COLUMN_COUNT
        or any(type(row) is not int or not 0 <= row < 1 << column_count for row in rows)
    ):
        raise GF2GenerationError("rank input is outside the generated matrix bounds")
    work = list(rows)
    pivot_row = 0
    for column in range(column_count):
        mask = 1 << (column_count - 1 - column)
        selected = next(
            (index for index in range(pivot_row, len(work)) if work[index] & mask),
            None,
        )
        if selected is None:
            continue
        work[pivot_row], work[selected] = work[selected], work[pivot_row]
        for index in range(pivot_row + 1, len(work)):
            if work[index] & mask:
                work[index] ^= work[pivot_row]
        pivot_row += 1
        if pivot_row == len(work):
            break
    return pivot_row


def _bits(value: int, width: int) -> str:
    return format(value, f"0{width}b")


def _vector_from_bytes(payload: bytes, width: int) -> int:
    value = int.from_bytes(payload, "big")
    excess = len(payload) * 8 - width
    return value >> excess if excess else value


def _base_matrix(seed: bytes, case_id: str) -> tuple[int, ...]:
    label = f"{case_id}/base-matrix".encode("ascii")
    for counter in range(_MAX_REJECTIONS):
        raw = _shake(
            seed,
            label=label,
            counter=counter,
            length=COLUMN_COUNT * 2,
        )
        rows = tuple(
            int.from_bytes(raw[index * 2 : index * 2 + 2], "big")
            for index in range(COLUMN_COUNT)
        )
        if (
            all(rows)
            and len(set(rows)) == COLUMN_COUNT
            and gf2_rank(rows, COLUMN_COUNT) == COLUMN_COUNT
        ):
            return rows
    raise GF2GenerationError("full-rank base-matrix rejection bound exhausted")


def _selector(seed: bytes, case_id: str) -> int:
    label = f"{case_id}/left-null-selector".encode("ascii")
    for counter in range(_MAX_REJECTIONS):
        value = int.from_bytes(
            _shake(seed, label=label, counter=counter, length=2), "big"
        )
        if 5 <= value.bit_count() <= 11:
            return value
    raise GF2GenerationError("left-null selector rejection bound exhausted")


def _row_permutation(seed: bytes, case_id: str) -> tuple[int, ...]:
    label = f"{case_id}/row-permutation".encode("ascii")
    keyed = tuple(
        (
            _shake(seed, label=label, counter=index, length=16),
            index,
        )
        for index in range(ROW_COUNT)
    )
    return tuple(index for _key, index in sorted(keyed))


def _matrix_and_left_null(
    seed: bytes, case_id: str
) -> tuple[tuple[int, ...], tuple[int, ...]]:
    base = _base_matrix(seed, case_id)
    selector = _selector(seed, case_id)
    dependent = 0
    selector_bits: list[int] = []
    for index, row in enumerate(base):
        selected = (selector >> (COLUMN_COUNT - 1 - index)) & 1
        selector_bits.append(selected)
        if selected:
            dependent ^= row
    original_rows = (*base, dependent)
    original_left_null = (*selector_bits, 1)
    permutation = _row_permutation(seed, case_id)
    rows = tuple(original_rows[index] for index in permutation)
    left_null = tuple(original_left_null[index] for index in permutation)
    if (
        gf2_rank(rows, COLUMN_COUNT) != COLUMN_COUNT
        or sum(left_null) < 6
        or any(
            sum(left_null[index] * ((row >> bit) & 1) for index, row in enumerate(rows))
            % 2
            for bit in range(COLUMN_COUNT)
        )
    ):
        raise GF2GenerationError("planted matrix invariants failed")
    return rows, left_null


def _solution(seed: bytes) -> int:
    for counter in range(_MAX_REJECTIONS):
        value = int.from_bytes(
            _shake(seed, label=b"positive/solution", counter=counter, length=2),
            "big",
        )
        if 5 <= value.bit_count() <= 11:
            return value
    raise GF2GenerationError("solution rejection bound exhausted")


def _negative_rhs(seed: bytes, left_null: tuple[int, ...]) -> tuple[int, ...]:
    byte_count = (ROW_COUNT + 7) // 8
    for counter in range(_MAX_REJECTIONS):
        value = _vector_from_bytes(
            _shake(seed, label=b"negative/right-hand-side", counter=counter, length=byte_count),
            ROW_COUNT,
        )
        bits = [
            (value >> (ROW_COUNT - 1 - index)) & 1 for index in range(ROW_COUNT)
        ]
        if sum(bit * rhs for bit, rhs in zip(left_null, bits, strict=True)) % 2 == 0:
            bits[next(index for index, bit in enumerate(left_null) if bit)] ^= 1
        if 5 <= sum(bits) <= 12:
            return tuple(bits)
    raise GF2GenerationError("negative right-hand-side rejection bound exhausted")


def _instance(rows: tuple[int, ...], rhs: tuple[int, ...]) -> GF2LinearSystem:
    return GF2LinearSystem(
        rows=tuple(_bits(row, COLUMN_COUNT) for row in rows),
        rhs="".join(str(bit) for bit in rhs),
        row_count=ROW_COUNT,
        column_count=COLUMN_COUNT,
    )


@dataclass(frozen=True, slots=True)
class GeneratedGF2Case:
    case_id: str
    expected_status: str
    instance: GF2LinearSystem
    certificate: GF2SolutionCertificate | GF2InconsistencyCertificate

    def __post_init__(self) -> None:
        if self.case_id not in {"negative", "positive"}:
            raise GF2GenerationError("generated case id is unsupported")
        expected = "proved" if self.case_id == "positive" else "disproved"
        if self.expected_status != expected:
            raise GF2GenerationError("generated case status differs from its polarity")
        expected_type = (
            GF2SolutionCertificate
            if self.case_id == "positive"
            else GF2InconsistencyCertificate
        )
        if (
            type(self.instance) is not GF2LinearSystem
            or type(self.certificate) is not expected_type
        ):
            raise GF2GenerationError("generated case uses the wrong exact model type")
        if self.certificate.instance_payload_digest != self.instance.payload_digest:
            raise GF2GenerationError("generated certificate is bound to another instance")


@dataclass(frozen=True, slots=True)
class GeneratedGF2Batch:
    seed: bytes
    positive: GeneratedGF2Case
    negative: GeneratedGF2Case

    def __post_init__(self) -> None:
        _require_seed(self.seed)
        if (
            type(self.positive) is not GeneratedGF2Case
            or self.positive.case_id != "positive"
            or type(self.negative) is not GeneratedGF2Case
            or self.negative.case_id != "negative"
            or self.positive.instance.payload_digest == self.negative.instance.payload_digest
        ):
            raise GF2GenerationError("generated batch cases are invalid or collide")

    @property
    def seed_commitment(self) -> str:
        return sha256_digest(
            b"ProofGraph GF(2) calibration seed commitment\x00v1\x00" + self.seed
        )

    def private_oracle_dict(self) -> dict[str, object]:
        self.__post_init__()
        return {
            "cases": {
                case.case_id: {
                    "certificate": case.certificate.to_dict(),
                    "expected_status": case.expected_status,
                    "instance_payload_digest": case.instance.payload_digest,
                }
                for case in (self.negative, self.positive)
            },
            "generator_algorithm": GENERATION_ALGORITHM,
            "schema_version": 1,
            "seed_hex": self.seed.hex(),
        }

    def private_oracle_bytes(self) -> bytes:
        return canonical_json_bytes(self.private_oracle_dict())

    def commitment_dict(self, generator_implementation_digest: str) -> dict[str, object]:
        validate_digest(generator_implementation_digest)
        self.__post_init__()
        return {
            "column_count": COLUMN_COUNT,
            "generator_algorithm": GENERATION_ALGORITHM,
            "generator_implementation_digest": generator_implementation_digest,
            "instances": [
                {
                    "case_id": case.case_id,
                    "certificate_payload_digest": case.certificate.payload_digest,
                    "expected_status": case.expected_status,
                    "instance_payload_digest": case.instance.payload_digest,
                }
                for case in (self.negative, self.positive)
            ],
            "private_oracle_payload_digest": sha256_digest(self.private_oracle_bytes()),
            "row_count": ROW_COUNT,
            "schema_version": 1,
            "seed_commitment": self.seed_commitment,
        }

    def commitment_bytes(self, generator_implementation_digest: str) -> bytes:
        return canonical_json_bytes(
            self.commitment_dict(generator_implementation_digest)
        )


def generate_batch(seed: bytes) -> GeneratedGF2Batch:
    """Generate the exact positive/negative pair from one 32-byte seed."""

    _require_seed(seed)
    positive_rows, positive_left_null = _matrix_and_left_null(seed, "positive")
    solution = _solution(seed)
    positive_rhs = tuple(
        (row & solution).bit_count() % 2 for row in positive_rows
    )
    if sum(bit * rhs for bit, rhs in zip(positive_left_null, positive_rhs, strict=True)) % 2:
        raise GF2GenerationError("positive construction violates its left-null equation")
    positive_instance = _instance(positive_rows, positive_rhs)
    positive_certificate = GF2SolutionCertificate(
        instance_payload_digest=positive_instance.payload_digest,
        solution_bits=_bits(solution, COLUMN_COUNT),
    )

    negative_rows, negative_left_null = _matrix_and_left_null(seed, "negative")
    negative_rhs = _negative_rhs(seed, negative_left_null)
    if sum(bit * rhs for bit, rhs in zip(negative_left_null, negative_rhs, strict=True)) % 2 != 1:
        raise GF2GenerationError("negative construction lacks a contradiction")
    negative_instance = _instance(negative_rows, negative_rhs)
    negative_certificate = GF2InconsistencyCertificate(
        instance_payload_digest=negative_instance.payload_digest,
        row_combination_bits="".join(str(bit) for bit in negative_left_null),
    )

    return GeneratedGF2Batch(
        seed=seed,
        positive=GeneratedGF2Case(
            case_id="positive",
            expected_status="proved",
            instance=positive_instance,
            certificate=positive_certificate,
        ),
        negative=GeneratedGF2Case(
            case_id="negative",
            expected_status="disproved",
            instance=negative_instance,
            certificate=negative_certificate,
        ),
    )


__all__ = [
    "COLUMN_COUNT",
    "GENERATION_ALGORITHM",
    "GeneratedGF2Batch",
    "GeneratedGF2Case",
    "ROW_COUNT",
    "SEED_BYTES",
    "generate_batch",
    "gf2_rank",
]
