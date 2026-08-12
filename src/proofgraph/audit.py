"""Deterministic dependency and Lean trust-boundary audits."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
import re

from .canonical import sha256_digest, validate_digest
from .errors import PolicyError, SchemaError
from .models import (
    AcceptancePolicy,
    AuditRecord,
    AuditStatus,
    NativeDecidePolicy,
    ValidatorEntry,
    ValidatorRegistry,
)


_FORBIDDEN_LEAN = re.compile(r"\b(sorry|admit|axiom|unsafe)\b")
_NATIVE_DECIDE = re.compile(r"\bnative_decide\b")
_NO_AXIOMS_TEMPLATE = "'{theorem}' does not depend on any axioms"


@dataclass(frozen=True, slots=True)
class LeanAuditResult:
    status: AuditStatus
    check_results: tuple[Mapping[str, object], ...]
    findings: tuple[Mapping[str, object], ...]
    observed_source_digests: Mapping[str, str]


def _contained_file(root: Path, relative: str) -> Path:
    if not isinstance(relative, str) or not relative or "\x00" in relative:
        raise SchemaError("audit paths must be non-empty strings")
    candidate = Path(relative)
    if candidate.is_absolute() or any(part in {"", ".", ".."} for part in candidate.parts):
        raise SchemaError(f"audit path is not a safe relative path: {relative!r}")
    resolved_root = root.resolve(strict=True)
    resolved = (resolved_root / candidate).resolve(strict=True)
    if resolved_root not in resolved.parents:
        raise SchemaError(f"audit path escapes source root: {relative!r}")
    if not resolved.is_file():
        raise SchemaError(f"audit path is not a regular file: {relative!r}")
    return resolved


def _reported_axioms(build_log: str, theorem: str) -> tuple[frozenset[str], ...]:
    """Return every complete Lean axiom-report line for ``theorem``.

    Matching whole lines is deliberate.  A no-axiom phrase embedded in other
    output is not evidence, and multiple reports are retained so the caller
    can reject duplicate or contradictory output instead of choosing one by
    substring precedence.
    """

    no_axioms = _NO_AXIOMS_TEMPLATE.format(theorem=theorem)
    depends = re.compile(
        rf"\A'{re.escape(theorem)}' depends on axioms: \[([^\]\r\n]*)\]\Z"
    )
    reports: list[frozenset[str]] = []
    for line in build_log.splitlines():
        if line == no_axioms:
            reports.append(frozenset())
            continue
        match = depends.fullmatch(line)
        if match is None:
            continue
        body = match.group(1)
        items = tuple(item.strip() for item in body.split(",") if item.strip())
        reports.append(frozenset(items))
    return tuple(reports)


def _reported_theorem_types(build_log: str, theorem: str) -> tuple[str, ...]:
    """Return every complete rendered-type line for ``theorem``."""

    prefix = f"{theorem} : "
    return tuple(
        line.removeprefix(prefix)
        for line in build_log.splitlines()
        if line.startswith(prefix) and len(line) > len(prefix)
    )


def audit_lean_sources(
    *,
    source_root: Path,
    expected_source_digests: Mapping[str, str],
    theorem_names: Sequence[str],
    build_log: bytes,
    policy: AcceptancePolicy,
    expected_theorem_types: Mapping[str, str] | None = None,
) -> LeanAuditResult:
    """Audit an exact Lean source set and the corresponding axiom report.

    The expected path map is an allowlist, not a hint. Every ``.lean`` file
    below ``source_root`` must be named, every byte digest must match, and each
    theorem must have an explicit axiom report in the supplied build log.
    """

    policy.require_valid_digest()
    root = source_root.resolve(strict=True)
    if not root.is_dir():
        raise SchemaError("source_root must be a directory")
    checks: list[Mapping[str, object]] = []
    findings: list[Mapping[str, object]] = []
    actual_paths = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*.lean")
        if path.is_file()
    }
    expected_paths = set(expected_source_digests)
    path_set_passed = actual_paths == expected_paths
    checks.append(
        {
            "check": "exact_source_path_set",
            "passed": path_set_passed,
            "actual_count": len(actual_paths),
            "expected_count": len(expected_paths),
        }
    )
    if not path_set_passed:
        findings.append(
            {
                "severity": "error",
                "finding": "source_path_set_mismatch",
                "missing": sorted(expected_paths - actual_paths),
                "unexpected": sorted(actual_paths - expected_paths),
            }
        )

    observed: dict[str, str] = {}
    hashes_passed = True
    forbidden_passed = True
    native_seen: list[str] = []
    for relative in sorted(expected_paths & actual_paths):
        expected = validate_digest(expected_source_digests[relative])
        path = _contained_file(root, relative)
        payload = path.read_bytes()
        actual = sha256_digest(payload)
        observed[relative] = actual
        if actual != expected:
            hashes_passed = False
            findings.append(
                {
                    "severity": "error",
                    "finding": "source_digest_mismatch",
                    "path": relative,
                    "expected": expected,
                    "actual": actual,
                }
            )
        try:
            source = payload.decode("utf-8")
        except UnicodeDecodeError:
            forbidden_passed = False
            findings.append(
                {
                    "severity": "error",
                    "finding": "non_utf8_lean_source",
                    "path": relative,
                }
            )
            continue
        match = _FORBIDDEN_LEAN.search(source)
        if match is not None:
            forbidden_passed = False
            findings.append(
                {
                    "severity": "error",
                    "finding": "forbidden_lean_token",
                    "path": relative,
                    "token": match.group(1),
                }
            )
        if _NATIVE_DECIDE.search(source):
            native_seen.append(relative)

    checks.append({"check": "source_digests", "passed": hashes_passed})
    checks.append({"check": "forbidden_lean_tokens", "passed": forbidden_passed})
    native_passed = not native_seen or policy.native_decide is NativeDecidePolicy.ALLOWED
    checks.append(
        {
            "check": "native_decide_policy",
            "passed": native_passed,
            "occurrences": native_seen,
        }
    )
    if native_seen:
        findings.append(
            {
                "severity": "notice" if native_passed else "error",
                "finding": "native_decide_used",
                "paths": native_seen,
            }
        )

    try:
        log_text = build_log.decode("utf-8")
    except UnicodeDecodeError:
        log_text = ""
        findings.append(
            {"severity": "error", "finding": "non_utf8_build_log"}
        )
    axiom_passed = True
    allowed_axioms = set(policy.allowed_axioms)
    for theorem in theorem_names:
        if not theorem:
            raise SchemaError("theorem names must be non-empty")
        reports = _reported_axioms(log_text, theorem)
        if not reports:
            axiom_passed = False
            findings.append(
                {
                    "severity": "error",
                    "finding": "missing_axiom_report",
                    "theorem": theorem,
                }
            )
        elif len(reports) != 1:
            axiom_passed = False
            findings.append(
                {
                    "severity": "error",
                    "finding": "ambiguous_axiom_report",
                    "theorem": theorem,
                    "report_count": len(reports),
                    "reported": [sorted(report) for report in reports],
                }
            )
        elif not reports[0] <= allowed_axioms:
            reported = reports[0]
            axiom_passed = False
            findings.append(
                {
                    "severity": "error",
                    "finding": "unexpected_axioms",
                    "theorem": theorem,
                    "reported": sorted(reported),
                    "allowed": sorted(allowed_axioms),
                }
            )
    checks.append({"check": "transitive_axioms", "passed": axiom_passed})

    theorem_type_passed = True
    expected_types = expected_theorem_types or {}
    if set(expected_types) - set(theorem_names):
        raise SchemaError("expected theorem types name an unaudited theorem")
    for theorem, rendered_type in expected_types.items():
        if (
            not isinstance(rendered_type, str)
            or not rendered_type
            or rendered_type.strip() != rendered_type
        ):
            raise SchemaError("expected rendered theorem types must be nonempty")
        reports = _reported_theorem_types(log_text, theorem)
        if len(reports) != 1:
            theorem_type_passed = False
            findings.append(
                {
                    "severity": "error",
                    "finding": (
                        "theorem_type_mismatch"
                        if not reports
                        else "ambiguous_theorem_type_report"
                    ),
                    "theorem": theorem,
                    "expected_type": rendered_type,
                    "report_count": len(reports),
                    "reported_types": list(reports),
                }
            )
        elif reports[0] != rendered_type:
            theorem_type_passed = False
            findings.append(
                {
                    "severity": "error",
                    "finding": "theorem_type_mismatch",
                    "theorem": theorem,
                    "expected_type": rendered_type,
                    "reported_type": reports[0],
                }
            )
    checks.append(
        {"check": "rendered_theorem_types", "passed": theorem_type_passed}
    )

    passed = all(bool(check["passed"]) for check in checks)
    return LeanAuditResult(
        status=AuditStatus.AUDITED if passed else AuditStatus.AUDIT_FAILED,
        check_results=tuple(checks),
        findings=tuple(findings),
        observed_source_digests=observed,
    )


def make_audit_record(
    result: LeanAuditResult,
    *,
    subject_digest: str,
    policy: AcceptancePolicy,
    auditor_digest: str,
    toolchain_digest: str,
    environment_digest: str,
    timestamp: str,
) -> AuditRecord:
    for value in (
        subject_digest,
        auditor_digest,
        toolchain_digest,
        environment_digest,
    ):
        validate_digest(value)
    policy.require_valid_digest()
    return AuditRecord(
        subject_digest=subject_digest,
        acceptance_policy_digest=policy.digest,
        check_results=result.check_results,
        findings=result.findings,
        result=result.status,
        auditor_digest=auditor_digest,
        toolchain_digest=toolchain_digest,
        environment_digest=environment_digest,
        timestamp=timestamp,
    ).with_digest()


def require_audit_eligible(
    record: AuditRecord,
    *,
    subject_digest: str,
    policy: AcceptancePolicy,
    registry: ValidatorRegistry,
    capability: str = "core.audit.dependency",
) -> ValidatorEntry:
    """Require an affirmative audit from the exact policy-pinned auditor."""

    policy.require_valid_digest()
    registry.require_valid_digest()
    record.require_valid_digest()
    validate_digest(subject_digest)
    if policy.validator_registry_digest != registry.digest:
        raise PolicyError("policy is not bound to the supplied validator registry")
    entries = tuple(
        entry for entry in registry.validator_entries if entry.capability == capability
    )
    if len(entries) != 1:
        raise PolicyError(
            f"audit capability {capability!r} resolves to {len(entries)} entries"
        )
    entry = entries[0]
    if record.subject_digest != subject_digest:
        raise PolicyError("audit is bound to a different dependency subject")
    if record.acceptance_policy_digest != policy.digest:
        raise PolicyError("audit is bound to a different acceptance policy")
    if record.auditor_digest != entry.validator_digest:
        raise PolicyError("audit was not produced by the pinned auditor")
    if record.toolchain_digest != entry.toolchain_digest:
        raise PolicyError("audit toolchain is not the pinned toolchain")
    if record.result is not AuditStatus.AUDITED:
        raise PolicyError("audit did not pass")
    if not record.check_results:
        raise PolicyError("audit contains no affirmative checks")
    for check in record.check_results:
        if not isinstance(check, Mapping) or check.get("passed") is not True:
            raise PolicyError("audit contains a malformed or non-passing check")
    for finding in record.findings:
        if not isinstance(finding, Mapping):
            raise PolicyError("audit contains a malformed finding")
        severity = finding.get("severity")
        if isinstance(severity, str) and severity.lower() in {
            "error",
            "fatal",
            "critical",
        }:
            raise PolicyError("audit contains a blocking finding")
    return entry


__all__ = [
    "LeanAuditResult",
    "audit_lean_sources",
    "make_audit_record",
    "require_audit_eligible",
]
