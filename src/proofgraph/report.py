"""Policy-explicit campaign dossiers and deterministic renderers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, ClassVar

from .canonical import SCHEMA_VERSION, SchemaValidationError, canonical_json_bytes, validate_digest
from .models import (
    AuditStatus,
    CampaignOutcome,
    ClaimStatus,
    ReproductionLevel,
    ScopeRef,
    StrictModel,
    TrustClassification,
)


@dataclass(frozen=True, slots=True, kw_only=True)
class ClaimAssessment(StrictModel):
    """Orthogonal derived views for one claim under one frozen policy."""

    schema_version: int = SCHEMA_VERSION
    claim_digest: str
    logical_scope: ScopeRef
    acceptance_policy_digest: str
    status: ClaimStatus
    trust_classification: TrustClassification
    audit_status: AuditStatus
    reproduction_levels: tuple[ReproductionLevel, ...]
    eligible_closure_digest: str | None = None
    stale: bool = False

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        validate_digest(self.claim_digest)
        validate_digest(self.acceptance_policy_digest)
        if self.eligible_closure_digest is not None:
            validate_digest(self.eligible_closure_digest)
        if self.status is ClaimStatus.UNRESOLVED and self.eligible_closure_digest is not None:
            raise SchemaValidationError("an unresolved claim cannot name a closing record")
        if self.status is not ClaimStatus.UNRESOLVED and self.eligible_closure_digest is None:
            raise SchemaValidationError("a closed claim must name its eligible closure record")
        if len(self.reproduction_levels) != len(set(self.reproduction_levels)):
            raise SchemaValidationError("reproduction levels must be unique")


@dataclass(frozen=True, slots=True, kw_only=True)
class CampaignDossier(StrictModel):
    IDENTITY_FIELD: ClassVar[str] = "digest"

    schema_version: int = SCHEMA_VERSION
    digest: str = ""
    campaign_spec_digest: str
    problem_version: str
    root: ClaimAssessment
    accepted_descendants: tuple[ClaimAssessment, ...]
    reportable_descendant_digests: tuple[str, ...]
    outcome: CampaignOutcome
    remaining_frontier: tuple[str, ...]
    blockers: tuple[str, ...]
    resource_usage: dict[str, Any]
    generated_at: str

    def __post_init__(self) -> None:
        StrictModel.__post_init__(self)
        if self.digest:
            validate_digest(self.digest)
        validate_digest(self.campaign_spec_digest)
        for item in self.reportable_descendant_digests:
            validate_digest(item)
        if len(self.reportable_descendant_digests) != len(
            set(self.reportable_descendant_digests)
        ):
            raise SchemaValidationError("reportable descendant identities must be unique")
        expected = derive_campaign_outcome(
            self.root,
            self.accepted_descendants,
            frozenset(self.reportable_descendant_digests),
        )
        if self.outcome is not expected:
            raise SchemaValidationError(
                f"campaign outcome must be derived as {expected.value}, not {self.outcome.value}"
            )


def derive_campaign_outcome(
    root: ClaimAssessment,
    descendants: tuple[ClaimAssessment, ...],
    reportable_descendant_digests: frozenset[str],
) -> CampaignOutcome:
    if root.status is ClaimStatus.PROVED:
        return CampaignOutcome.PROVED
    if root.status is ClaimStatus.DISPROVED:
        return CampaignOutcome.DISPROVED
    if any(
        descendant.claim_digest in reportable_descendant_digests
        and descendant.status is not ClaimStatus.UNRESOLVED
        and not descendant.stale
        for descendant in descendants
    ):
        return CampaignOutcome.PARTIAL
    return CampaignOutcome.UNRESOLVED


class JsonReporter:
    interface_version = "core.report.json/1"

    def render(self, dossier: CampaignDossier, *, media_type: str = "application/json") -> bytes:
        if media_type != "application/json":
            raise ValueError("JsonReporter supports application/json only")
        dossier.require_valid_digest()
        return canonical_json_bytes(dossier.to_dict()) + b"\n"


class MarkdownReporter:
    interface_version = "core.report.markdown/1"

    def render(self, dossier: CampaignDossier, *, media_type: str = "text/markdown") -> bytes:
        if media_type != "text/markdown":
            raise ValueError("MarkdownReporter supports text/markdown only")
        dossier.require_valid_digest()
        root = dossier.root
        reproduction = ", ".join(level.value for level in root.reproduction_levels) or "none"
        lines = [
            f"# Campaign dossier: {dossier.outcome.value}",
            "",
            f"- Problem version: `{dossier.problem_version}`",
            f"- Root claim status: `{root.status.value}`",
            f"- Acceptance policy: `{root.acceptance_policy_digest}`",
            f"- Trust classification: `{root.trust_classification.value}`",
            f"- Audit status: `{root.audit_status.value}`",
            f"- Reproduction levels: {reproduction}",
            f"- Stale: `{'yes' if root.stale else 'no'}`",
            "",
        ]
        if root.status is ClaimStatus.UNRESOLVED:
            lines.extend(
                [
                    "The locked root claim remains unresolved. Finite testing and failed",
                    "search attempts do not change its truth status.",
                    "",
                ]
            )
        if dossier.blockers:
            lines.append("## Blockers")
            lines.append("")
            lines.extend(f"- {blocker}" for blocker in dossier.blockers)
            lines.append("")
        if dossier.remaining_frontier:
            lines.append("## Remaining frontier")
            lines.append("")
            lines.extend(f"- `{claim}`" for claim in dossier.remaining_frontier)
            lines.append("")
        lines.extend(
            [
                "## Reproducibility identity",
                "",
                f"Dossier digest: `{dossier.digest}`",
                f"Campaign spec: `{dossier.campaign_spec_digest}`",
                "",
            ]
        )
        return ("\n".join(lines)).encode("utf-8")


__all__ = [
    "CampaignDossier",
    "ClaimAssessment",
    "JsonReporter",
    "MarkdownReporter",
    "derive_campaign_outcome",
]
