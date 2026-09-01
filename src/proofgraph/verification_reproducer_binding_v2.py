"""Additive V2 bindings from logical reproducers to executable bytes.

Historical ``ReproducerEntry.runner_digest`` values identify reviewed logical
runner contracts.  New V2 deployment records may need to execute several such
contracts through one platform interpreter or launcher.  This module retains
that relationship explicitly without changing the frozen V1 model module.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
import re

from .canonical import SchemaValidationError, validate_digest
from .models import StrictModel, ValidatorRegistry


_EXECUTABLE_ALIAS_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._+-]{0,63}\Z")


@dataclass(frozen=True, slots=True, kw_only=True)
class ReproducerExecutableBindingV2(StrictModel):
    """Bind one logical reproducer identity to one physical executable."""

    runner_digest: str
    executable_alias: str
    executable_digest: str

    def __post_init__(self) -> None:
        super().__post_init__()
        try:
            validate_digest(self.runner_digest)
            validate_digest(self.executable_digest)
        except (TypeError, ValueError) as exc:
            raise SchemaValidationError(
                "ReproducerExecutableBindingV2 digests are invalid"
            ) from exc
        if (
            type(self.executable_alias) is not str
            or _EXECUTABLE_ALIAS_RE.fullmatch(self.executable_alias) is None
        ):
            raise SchemaValidationError(
                "ReproducerExecutableBindingV2.executable_alias is invalid"
            )


def require_reproducer_executable_bindings_v2(
    *,
    registry: ValidatorRegistry,
    bindings: tuple[ReproducerExecutableBindingV2, ...] | None,
    operational_executable_digests: tuple[str, ...],
    reproduction_only_executable_digests: tuple[str, ...],
    available_executable_aliases: Mapping[str, str],
    field: str,
) -> None:
    """Validate one candidate's exact logical-to-physical runner projection.

    Omission preserves already-authored V2 records, whose historical contract
    equated ``runner_digest`` with executable bytes.  A successor record whose
    logical runner differs from the executable must retain explicit bindings.
    """

    if type(registry) is not ValidatorRegistry:
        raise SchemaValidationError(f"{field} registry is inexact")
    operational = set(operational_executable_digests)
    reproduction_only = set(reproduction_only_executable_digests)
    if operational.intersection(reproduction_only):
        raise SchemaValidationError(f"{field} physical checker partitions overlap")
    available = dict(available_executable_aliases)
    for alias, digest in available.items():
        if (
            type(alias) is not str
            or _EXECUTABLE_ALIAS_RE.fullmatch(alias) is None
        ):
            raise SchemaValidationError(f"{field} executable alias is invalid")
        try:
            validate_digest(digest)
        except (TypeError, ValueError) as exc:
            raise SchemaValidationError(
                f"{field} executable alias digest is invalid"
            ) from exc
    runner_digests = {
        entry.runner_digest for entry in registry.reproducer_entries
    }
    if bindings is None:
        if (
            runner_digests - operational != reproduction_only
            or not runner_digests.issubset(set(available.values()))
        ):
            raise SchemaValidationError(
                f"{field} legacy runner/executable identity projection is invalid"
            )
        return
    if (
        type(bindings) is not tuple
        or not bindings
        or any(type(item) is not ReproducerExecutableBindingV2 for item in bindings)
    ):
        raise SchemaValidationError(
            f"{field} must be a nonempty exact binding array"
        )
    order = tuple(item.runner_digest for item in bindings)
    if order != tuple(sorted(set(order))) or set(order) != runner_digests:
        raise SchemaValidationError(
            f"{field} must exactly cover runner digests in canonical order"
        )
    for item in bindings:
        if available.get(item.executable_alias) != item.executable_digest:
            raise SchemaValidationError(
                f"{field} contains an unavailable executable alias/digest pair"
            )
    physical = {item.executable_digest for item in bindings}
    if (
        physical - operational != reproduction_only
        or not physical.issubset(operational | reproduction_only)
    ):
        raise SchemaValidationError(
            f"{field} differs from the exact physical checker partition"
        )
