"""Runner-owned Lean surfaces for the decomposed FourTwos v5 campaign."""

from __future__ import annotations

from typing import Final

from .end_to_end_lean import build_deterministic_lean_audit_source
from .end_to_end_v5_wire import (
    FOUR_TWOS_V5_ASSEMBLY_SPEC,
    FOUR_TWOS_V5_LEAF_SPECS,
    FourTwosV5ObligationSpec,
)


V5_AGGREGATE_ROOT_PATH: Final[str] = "ProofGraphSpiderUniversal.lean"


def v5_audit_module_name(spec: FourTwosV5ObligationSpec) -> str:
    spec.__post_init__()
    return spec.module_name + "Audit"


def v5_audit_path(spec: FourTwosV5ObligationSpec) -> str:
    return v5_audit_module_name(spec).replace(".", "/") + ".lean"


def v5_audit_source(spec: FourTwosV5ObligationSpec) -> bytes:
    return build_deterministic_lean_audit_source(
        module_name=spec.module_name,
        theorem_name=spec.theorem_name,
        expected_rendered_type=spec.expected_rendered_type,
    )


def v5_aggregate_root_source(spec: FourTwosV5ObligationSpec) -> bytes:
    """Select exactly one dynamic audit under the fixed Lake target."""

    return f"import {v5_audit_module_name(spec)}\n".encode("ascii")


FOUR_TWOS_V5_FINITE_SOURCE: Final[bytes] = (
    b"import ProofGraphSpiderUniversal.FourTwosV5Goals\n\n"
    b"namespace ProofGraphSpiderUniversal.GeneratedFourTwosV5FiniteHandoff\n\n"
    b"open ProofGraphSpiderUniversal\n\n"
    b"theorem fourTwos_v5_finite_handoff :\n"
    b"    FourTwosV5Goals.FiniteStatement := by\n"
    b"  exact And.intro fourTwos_two_hubZero (And.intro\n"
    b"    fourTwos_three_hubZero (And.intro fourTwos_four_hubZero\n"
    b"      fourTwos_five_hubZero))\n\n"
    b"end ProofGraphSpiderUniversal.GeneratedFourTwosV5FiniteHandoff\n"
)


def four_twos_v5_known_assembly_source() -> bytes:
    """Return a small known-good assembly used only by deterministic tests.

    Live assembly remains a model role.  This fixture proves that CAS-retained
    modules compose through the runner-owned bridge without hiding a leaf.
    """

    even_labels, odd_labels, even_differences, odd_differences = (
        FOUR_TWOS_V5_LEAF_SPECS
    )
    assembly = FOUR_TWOS_V5_ASSEMBLY_SPEC
    imports = "".join(
        f"import {item.module_name}\n" for item in FOUR_TWOS_V5_LEAF_SPECS
    )
    return (
        imports
        + "import ProofGraphSpiderUniversal.FourTwosV5Goals\n\n"
        + f"namespace {assembly.module_name}\n\n"
        + f"theorem {assembly.theorem_name.rsplit('.', 1)[1]} :\n"
        + f"    {assembly.expected_rendered_type} := by\n"
        + "  exact ProofGraphSpiderUniversal.FourTwosV5Goals."
        + "statement_of_checked_leaves\n"
        + "    (And.intro ProofGraphSpiderUniversal.fourTwos_two_hubZero\n"
        + "      (And.intro ProofGraphSpiderUniversal.fourTwos_three_hubZero\n"
        + "        (And.intro ProofGraphSpiderUniversal.fourTwos_four_hubZero\n"
        + "          ProofGraphSpiderUniversal.fourTwos_five_hubZero)))\n"
        + f"    {even_labels.theorem_name}\n"
        + f"    {odd_labels.theorem_name}\n"
        + f"    {even_differences.theorem_name}\n"
        + f"    {odd_differences.theorem_name}\n\n"
        + f"end {assembly.module_name}\n"
    ).encode("ascii")


__all__ = [
    "FOUR_TWOS_V5_FINITE_SOURCE",
    "V5_AGGREGATE_ROOT_PATH",
    "four_twos_v5_known_assembly_source",
    "v5_aggregate_root_source",
    "v5_audit_module_name",
    "v5_audit_path",
    "v5_audit_source",
]
