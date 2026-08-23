"""Deterministic Lean leaves and assembly for one exact spider batch.

The mathematical producer is deliberately outside this module.  These helpers
accept only already double-checked graceful-labeling certificates, render one
fixed Lean checker surface, and delegate execution to the existing sealed Lean
boundary.  The three-leaf assembly rechecks all three certificates in one
kernel-built conjunction; it does not infer anything about another spider.
"""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.storage import ContentAddressedStore
from proofgraph_spiders.graceful import verify_graceful_labeling
from proofgraph_spiders.independent import verify_graceful_labeling_independent
from proofgraph_spiders.models import GracefulLabelingCertificate, SixArmSpiderInstance
from proofgraph_spider_research.end_to_end_lean import (
    DeterministicLeanAttemptExecutor,
    build_deterministic_lean_audit_source,
    build_lean_check_action,
    build_lean_source_archive,
    deterministic_lean_checker_identity,
    deterministic_lean_worker_identity,
    resolved_lean_toolchain_digest,
)
from proofgraph_spider_research.end_to_end_sources import (
    SPIDER_LEAN_CANDIDATE_CHECK_COMMAND,
    build_spider_lean_base_project,
)
from proofgraph_spider_research.end_to_end_wire import LeanGoal, lean_command_digest

from .package import ExactSpiderBatchManifest
from .wire import ExactSpiderBatchWorkflow, ExactSpiderCandidateRoute


class ExactSpiderLeanError(ValueError):
    """An exact-spider Lean source or causal binding is inconsistent."""


EXACT_SPIDER_LEAN_PROFILE: Final[str] = (
    "proofgraph.spiders.exact-batch/deterministic-lean-leaves-and-assembly@1"
)
EXACT_SPIDER_LEAN_MODULE_NAME: Final[str] = (
    "ProofGraphSpiderUniversal.GeneratedFourTwosFamily"
)
EXACT_SPIDER_LEAN_AUDIT_MODULE_NAME: Final[str] = (
    "ProofGraphSpiderUniversal.GeneratedFourTwosFamilyAudit"
)
EXACT_SPIDER_LEAN_SOURCE_PATH: Final[str] = (
    "ProofGraphSpiderUniversal/GeneratedFourTwosFamily.lean"
)
EXACT_SPIDER_LEAN_AUDIT_PATH: Final[str] = (
    "ProofGraphSpiderUniversal/GeneratedFourTwosFamilyAudit.lean"
)
EXACT_SPIDER_LEAN_NAMESPACE: Final[str] = (
    "ProofGraphSpiderExactBatch"
)
EXACT_SPIDER_LEAN_MAX_REC_DEPTH: Final[int] = 100_000
EXACT_SPIDER_LEAN_ALLOWED_AXIOMS: Final[tuple[str, ...]] = ()

_SOURCE_DIGEST: Final[str] = sha256_digest(Path(__file__).read_bytes())


def _fail(message: str) -> None:
    raise ExactSpiderLeanError(message)


def _digest(value: object, *, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ExactSpiderLeanError(f"{label} must be a canonical digest") from exc


def _require_manifest_workflow(
    manifest: ExactSpiderBatchManifest,
    workflow: ExactSpiderBatchWorkflow,
) -> None:
    if type(manifest) is not ExactSpiderBatchManifest:
        _fail("Lean preparation requires an exact batch manifest")
    if type(workflow) is not ExactSpiderBatchWorkflow:
        _fail("Lean preparation requires an exact batch workflow")
    workflow.require_matches(manifest)


def _require_certificate(
    instance: SixArmSpiderInstance,
    certificate: GracefulLabelingCertificate,
) -> None:
    if type(instance) is not SixArmSpiderInstance:
        _fail("Lean rendering requires an exact spider instance")
    if type(certificate) is not GracefulLabelingCertificate:
        _fail("Lean rendering requires an exact graceful certificate")
    instance.__post_init__()
    certificate.__post_init__()
    if (
        certificate.instance_payload_digest != instance.payload_digest
        or not verify_graceful_labeling(instance, certificate)
        or not verify_graceful_labeling_independent(instance, certificate)
    ):
        _fail("Lean rendering requires a certificate accepted by both checkers")


def _leaf_prefix(leaf_ordinal: int) -> str:
    if type(leaf_ordinal) is not int or not 0 <= leaf_ordinal < 3:
        _fail("Lean leaf ordinal must be 0, 1, or 2")
    return f"leaf{leaf_ordinal}"


def _spider_definition(
    instance: SixArmSpiderInstance,
    *,
    leaf_ordinal: int,
) -> str:
    prefix = _leaf_prefix(leaf_ordinal)
    fields = "\n".join(
        f"  l{index} := {length}"
        for index, length in enumerate(instance.arm_lengths)
    )
    proofs = "\n".join(
        (
            *(f"  l{index}_nontrivial := by decide" for index in range(6)),
            *(f"  ordered{index}{index + 1} := by decide" for index in range(5)),
        )
    )
    return (
        f"def {prefix}Spider : ProofGraphSpiders.SixArmSpider where\n"
        f"{fields}\n{proofs}\n"
    )


def _certificate_definition(
    certificate: GracefulLabelingCertificate,
    *,
    leaf_ordinal: int,
) -> str:
    prefix = _leaf_prefix(leaf_ordinal)
    labels = ", ".join(str(value) for value in certificate.vertex_labels)
    return (
        f"def {prefix}Certificate : ProofGraphSpiders.GracefulCertificate where\n"
        f"  labels := [{labels}]\n"
    )


def _existence_type(leaf_ordinal: int) -> str:
    prefix = _leaf_prefix(leaf_ordinal)
    namespace = EXACT_SPIDER_LEAN_NAMESPACE
    return (
        "∃ certificate : ProofGraphSpiders.GracefulCertificate, "
        "ProofGraphSpiders.IsGraceful "
        f"{namespace}.{prefix}Spider certificate"
    )


def _leaf_theorem_name(leaf_ordinal: int) -> str:
    return (
        f"{EXACT_SPIDER_LEAN_NAMESPACE}."
        f"{_leaf_prefix(leaf_ordinal)}Graceful"
    )


def _leaf_block(
    instance: SixArmSpiderInstance,
    certificate: GracefulLabelingCertificate,
    *,
    leaf_ordinal: int,
) -> str:
    _require_certificate(instance, certificate)
    prefix = _leaf_prefix(leaf_ordinal)
    return (
        _spider_definition(instance, leaf_ordinal=leaf_ordinal)
        + "\n"
        + _certificate_definition(certificate, leaf_ordinal=leaf_ordinal)
        + "\n"
        + f"theorem {prefix}Checked :\n"
        + "    ProofGraphSpiders.checkGraceful "
        + f"{prefix}Spider {prefix}Certificate = true := by\n"
        + f"  set_option maxRecDepth {EXACT_SPIDER_LEAN_MAX_REC_DEPTH} in\n"
        + "    decide\n\n"
        + f"theorem {prefix}Graceful : {_existence_type(leaf_ordinal)} :=\n"
        + f"  ⟨{prefix}Certificate,\n"
        + "    ProofGraphSpiders.checkGraceful_sound "
        + f"{prefix}Spider {prefix}Certificate {prefix}Checked⟩\n"
    )


def render_exact_spider_leaf_source(
    instance: SixArmSpiderInstance,
    certificate: GracefulLabelingCertificate,
    *,
    leaf_ordinal: int,
    causal_comment_digests: tuple[str, ...] = (),
) -> bytes:
    """Render one exact existential leaf theorem from checked witness bytes."""

    if type(causal_comment_digests) is not tuple:
        _fail("Lean causal comment identities must be an exact tuple")
    comments = "\n".join(
        f"-- causal-input-{index}: {_digest(value, label='Lean causal input')}"
        for index, value in enumerate(causal_comment_digests)
    )
    if comments:
        comments += "\n"
    source = (
        "import ProofGraphSpiders.Spider\n\n"
        + comments
        + f"namespace {EXACT_SPIDER_LEAN_NAMESPACE}\n\n"
        + _leaf_block(instance, certificate, leaf_ordinal=leaf_ordinal)
        + f"\nend {EXACT_SPIDER_LEAN_NAMESPACE}\n"
    ).encode("utf-8")
    if len(source) > 1024 * 1024:
        _fail("exact spider Lean leaf source exceeds its bound")
    return source


def render_exact_spider_assembly_source(
    instances: tuple[SixArmSpiderInstance, ...],
    certificates: tuple[GracefulLabelingCertificate, ...],
    *,
    causal_comment_digests: tuple[str, ...],
) -> bytes:
    """Render the exact three-instance conjunction and recheck every witness."""

    if (
        type(instances) is not tuple
        or type(certificates) is not tuple
        or len(instances) != 3
        or len(certificates) != 3
    ):
        _fail("Lean assembly requires exactly three ordered leaves")
    if type(causal_comment_digests) is not tuple or not causal_comment_digests:
        _fail("Lean assembly requires its exact causal inventory")
    comments = "\n".join(
        f"-- causal-input-{index}: {_digest(value, label='Lean causal input')}"
        for index, value in enumerate(causal_comment_digests)
    )
    blocks = "\n\n".join(
        _leaf_block(instance, certificate, leaf_ordinal=ordinal)
        for ordinal, (instance, certificate) in enumerate(
            zip(instances, certificates, strict=True)
        )
    )
    expected = exact_spider_assembly_expected_type()
    source = (
        "import ProofGraphSpiders.Spider\n\n"
        + comments
        + "\n"
        + f"namespace {EXACT_SPIDER_LEAN_NAMESPACE}\n\n"
        + blocks
        + "\n\n"
        + f"theorem exactBatchGraceful : {expected} :=\n"
        + "  And.intro leaf0Graceful (And.intro leaf1Graceful leaf2Graceful)\n\n"
        + f"end {EXACT_SPIDER_LEAN_NAMESPACE}\n"
    ).encode("utf-8")
    if len(source) > 2 * 1024 * 1024:
        _fail("exact spider Lean assembly source exceeds its bound")
    return source


def exact_spider_assembly_expected_type() -> str:
    return " ∧ ".join(f"({_existence_type(ordinal)})" for ordinal in range(3))


def exact_spider_assembly_theorem_name() -> str:
    return f"{EXACT_SPIDER_LEAN_NAMESPACE}.exactBatchGraceful"


def exact_spider_lean_implementation_identity(
    *,
    manifest: ExactSpiderBatchManifest,
    workflow: ExactSpiderBatchWorkflow,
    base_project_payload_digest: str,
) -> str:
    """Bind the renderer, generic sealed worker/checker, and exact inputs."""

    _require_manifest_workflow(manifest, workflow)
    base_digest = _digest(base_project_payload_digest, label="Lean base project")
    return sha256_digest(
        canonical_json_bytes(
            {
                "allowed_axioms": list(EXACT_SPIDER_LEAN_ALLOWED_AXIOMS),
                "base_project_payload_digest": base_digest,
                "command": list(SPIDER_LEAN_CANDIDATE_CHECK_COMMAND),
                "generic_checker_identity_digest": deterministic_lean_checker_identity(),
                "generic_worker_identity_digest": deterministic_lean_worker_identity(),
                "manifest_payload_digest": manifest.payload_digest,
                "profile": EXACT_SPIDER_LEAN_PROFILE,
                "renderer_source_digest": _SOURCE_DIGEST,
                "toolchain_digest": resolved_lean_toolchain_digest(
                    SPIDER_LEAN_CANDIDATE_CHECK_COMMAND
                ),
                "workflow_payload_digest": workflow.payload_digest,
            }
        )
    )


def _require_retained_base(
    store: ContentAddressedStore,
    base_project_payload_digest: str,
) -> str:
    if not isinstance(store, ContentAddressedStore):
        _fail("Lean preparation requires a content-addressed store")
    selected = _digest(base_project_payload_digest, label="Lean base project")
    try:
        payload = store.get(selected)
    except Exception as exc:
        raise ExactSpiderLeanError("Lean base project is absent from CAS") from exc
    if sha256_digest(payload) != selected:
        _fail("Lean base project bytes differ from their digest")
    return selected


def _retain(store: ContentAddressedStore, payload: bytes, *, label: str) -> str:
    try:
        digest = store.put(payload)
        reopened = store.get(digest)
    except Exception as exc:
        raise ExactSpiderLeanError(f"could not retain {label}") from exc
    if reopened != payload or digest != sha256_digest(payload):
        _fail(f"retained {label} differs from its bytes")
    return digest


def _goal(
    store: ContentAddressedStore,
    *,
    task_claim_digest: str,
    theorem_name: str,
    expected_type: str,
    candidate_source: bytes,
    base_project_payload_digest: str,
) -> LeanGoal:
    task = _digest(task_claim_digest, label="Lean task claim")
    base = _require_retained_base(store, base_project_payload_digest)
    audit_source = build_deterministic_lean_audit_source(
        module_name=EXACT_SPIDER_LEAN_MODULE_NAME,
        theorem_name=theorem_name,
        expected_rendered_type=expected_type,
    )
    source_archive = build_lean_source_archive(
        {
            EXACT_SPIDER_LEAN_SOURCE_PATH: candidate_source,
            EXACT_SPIDER_LEAN_AUDIT_PATH: audit_source,
        }
    )
    source_digest = _retain(store, source_archive, label="Lean source archive")
    goal = LeanGoal(
        task_claim_digest=task,
        module_name=EXACT_SPIDER_LEAN_MODULE_NAME,
        audit_module_name=EXACT_SPIDER_LEAN_AUDIT_MODULE_NAME,
        theorem_name=theorem_name,
        expected_rendered_type=expected_type,
        source_path=EXACT_SPIDER_LEAN_SOURCE_PATH,
        audit_path=EXACT_SPIDER_LEAN_AUDIT_PATH,
        base_project_payload_digest=base,
        source_payload_digest=source_digest,
        toolchain_digest=resolved_lean_toolchain_digest(
            SPIDER_LEAN_CANDIDATE_CHECK_COMMAND
        ),
        command=SPIDER_LEAN_CANDIDATE_CHECK_COMMAND,
        command_digest=lean_command_digest(SPIDER_LEAN_CANDIDATE_CHECK_COMMAND),
        allowed_axioms=EXACT_SPIDER_LEAN_ALLOWED_AXIOMS,
    )
    _retain(store, goal.to_bytes(), label="Lean goal")
    return goal


def prepare_exact_spider_leaf_lean_goal(
    store: ContentAddressedStore,
    *,
    manifest: ExactSpiderBatchManifest,
    workflow: ExactSpiderBatchWorkflow,
    leaf_ordinal: int,
    task_claim_digest: str,
    certificate: GracefulLabelingCertificate,
    candidate_route: ExactSpiderCandidateRoute,
    base_project_payload_digest: str,
) -> LeanGoal:
    """Retain a package- and route-bound deterministic leaf goal."""

    _require_manifest_workflow(manifest, workflow)
    ordinal = int(_leaf_prefix(leaf_ordinal).removeprefix("leaf"))
    if type(candidate_route) is not ExactSpiderCandidateRoute:
        _fail("Lean leaf requires an exact candidate route")
    candidate_route.require_matches(workflow)
    instance = manifest.instances[ordinal]
    _require_certificate(instance, certificate)
    if (
        candidate_route.leaf_ordinal != ordinal
        or candidate_route.instance_payload_digest != instance.payload_digest
        or candidate_route.candidate_payload_digest != certificate.payload_digest
    ):
        _fail("Lean leaf certificate differs from its exact candidate route")
    causal = (
        manifest.payload_digest,
        workflow.payload_digest,
        instance.payload_digest,
        certificate.payload_digest,
        candidate_route.payload_digest,
    )
    source = render_exact_spider_leaf_source(
        instance,
        certificate,
        leaf_ordinal=ordinal,
        causal_comment_digests=causal,
    )
    return _goal(
        store,
        task_claim_digest=task_claim_digest,
        theorem_name=_leaf_theorem_name(ordinal),
        expected_type=_existence_type(ordinal),
        candidate_source=source,
        base_project_payload_digest=base_project_payload_digest,
    )


def prepare_exact_spider_assembly_lean_goal(
    store: ContentAddressedStore,
    *,
    manifest: ExactSpiderBatchManifest,
    workflow: ExactSpiderBatchWorkflow,
    task_claim_digest: str,
    certificates: tuple[GracefulLabelingCertificate, ...],
    candidate_routes: tuple[ExactSpiderCandidateRoute, ...],
    leaf_receipt_payload_digests: tuple[str, ...],
    base_project_payload_digest: str,
) -> LeanGoal:
    """Retain one kernel-checked conjunction over the three exact leaves."""

    _require_manifest_workflow(manifest, workflow)
    if (
        type(certificates) is not tuple
        or type(candidate_routes) is not tuple
        or type(leaf_receipt_payload_digests) is not tuple
        or len(certificates) != 3
        or len(candidate_routes) != 3
        or len(leaf_receipt_payload_digests) != 3
    ):
        _fail("Lean assembly requires three certificates, routes, and receipts")
    checked_receipts = tuple(
        _digest(value, label=f"Lean leaf receipt[{ordinal}]")
        for ordinal, value in enumerate(leaf_receipt_payload_digests)
    )
    if len(set(checked_receipts)) != 3:
        _fail("Lean leaf receipts must be unique")
    for ordinal, (instance, certificate, route) in enumerate(
        zip(manifest.instances, certificates, candidate_routes, strict=True)
    ):
        _require_certificate(instance, certificate)
        if type(route) is not ExactSpiderCandidateRoute:
            _fail("Lean assembly candidate route has the wrong type")
        route.require_matches(workflow)
        if (
            route.leaf_ordinal != ordinal
            or route.instance_payload_digest != instance.payload_digest
            or route.candidate_payload_digest != certificate.payload_digest
        ):
            _fail("Lean assembly route/certificate order differs from the manifest")
    causal = (
        manifest.payload_digest,
        workflow.payload_digest,
        *(certificate.payload_digest for certificate in certificates),
        *(route.payload_digest for route in candidate_routes),
        *checked_receipts,
    )
    source = render_exact_spider_assembly_source(
        manifest.instances,
        certificates,
        causal_comment_digests=causal,
    )
    return _goal(
        store,
        task_claim_digest=task_claim_digest,
        theorem_name=exact_spider_assembly_theorem_name(),
        expected_type=exact_spider_assembly_expected_type(),
        candidate_source=source,
        base_project_payload_digest=base_project_payload_digest,
    )


def build_exact_spider_lean_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    goal: LeanGoal,
    max_wall_time_ms: int = 120_000,
    max_peak_memory_bytes: int = 8 * 1024 * 1024 * 1024,
):
    """Use the already inspected deterministic Lean action boundary."""

    return build_lean_check_action(
        adapter_id=adapter_id,
        frontier_digest=frontier_digest,
        goal=goal,
        max_wall_time_ms=max_wall_time_ms,
        max_peak_memory_bytes=max_peak_memory_bytes,
    )


def prepare_exact_spider_lean_base_project(
    repository_root: Path,
    *,
    build_step: Callable[[Path], None] | None = None,
) -> bytes:
    """Reuse the source-allowlisted Spider project and its clean cache builder."""

    return build_spider_lean_base_project(repository_root, build_step=build_step)


__all__ = [
    "EXACT_SPIDER_LEAN_ALLOWED_AXIOMS",
    "EXACT_SPIDER_LEAN_AUDIT_MODULE_NAME",
    "EXACT_SPIDER_LEAN_AUDIT_PATH",
    "EXACT_SPIDER_LEAN_MODULE_NAME",
    "EXACT_SPIDER_LEAN_PROFILE",
    "EXACT_SPIDER_LEAN_SOURCE_PATH",
    "DeterministicLeanAttemptExecutor",
    "ExactSpiderLeanError",
    "build_exact_spider_lean_action",
    "exact_spider_assembly_expected_type",
    "exact_spider_assembly_theorem_name",
    "exact_spider_lean_implementation_identity",
    "prepare_exact_spider_assembly_lean_goal",
    "prepare_exact_spider_leaf_lean_goal",
    "prepare_exact_spider_lean_base_project",
    "render_exact_spider_assembly_source",
    "render_exact_spider_leaf_source",
]
