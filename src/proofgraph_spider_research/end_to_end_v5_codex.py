"""Digest-bound Codex roles for the decomposed FourTwos v5 campaign.

This module is deliberately additive.  The v4 FourTwos role module is part of
the identity of retained v4 actions, so changing it would make an old campaign
impossible to reconstruct exactly.  V5 instead binds every open-ended model
call to one runner-owned :class:`FourTwosV5ObligationSpec` and gives the new
worker/checker/action contracts their own identities.

The checker below validates transport, byte shape, and the forensic Codex run
observation only.  Mathematical authority still comes from the independent
Lean checker and the runner-owned audit module.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import re
from typing import Any, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchSubmission,
    ResearchToolPolicy,
)
from proofgraph_graphs.wire import decode_canonical_object, require_exact_keys
from proofgraph_research.codex_executor import (
    CODEX_RUN_OBSERVATION_MEDIA_TYPE,
    CodexRetainedArtifactBinding,
    CodexRunObservation,
)
import proofgraph_research.codex_worker as codex_worker_module
from proofgraph_research.codex_worker import (
    CODEX_COMMAND_TOOL,
    CODEX_FILE_CHANGE_TOOL,
    CODEX_WEB_SEARCH_TOOL,
    CodexOutputRoleSpec,
)
from proofgraph_research.models import (
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCheckVerdict,
)

from .end_to_end_codex import (
    CODEX_ROLE_CONSTRUCTOR,
    CODEX_ROLE_FALSIFIER,
    CODEX_ROLE_FORMALIZER,
    CODEX_ROLE_REPAIR,
    CODEX_ROLE_SKEPTIC,
    CONSTRUCTOR_MEMO_ROLE,
    FALSIFIER_MEMO_ROLE,
    LEAN_CANDIDATE_MEDIA_TYPE,
    LEAN_CANDIDATE_ROLE,
    MARKDOWN_MEDIA_TYPE,
    SKEPTIC_MEMO_ROLE,
    SPIDER_CODEX_LEAN_MAX_BYTES,
    SPIDER_CODEX_MAX_NETWORK_REQUESTS,
    SPIDER_CODEX_MAX_REPAIR_ROUND,
    SPIDER_CODEX_MAX_TOOL_CALLS,
    SPIDER_CODEX_MAX_WALL_TIME_MS,
    SPIDER_CODEX_MEMO_MAX_BYTES,
)
from .end_to_end_v5_wire import (
    FOUR_TWOS_V5_EVEN_DIFFERENCES_SPEC,
    FOUR_TWOS_V5_EVEN_LABELS_SPEC,
    FOUR_TWOS_V5_ODD_DIFFERENCES_SPEC,
    FOUR_TWOS_V5_ODD_LABELS_SPEC,
    FourTwosV5ObligationSpec,
)
from .end_to_end_v5_runtime import (
    V5_AGGREGATE_ROOT_PATH,
    v5_audit_module_name,
    v5_audit_path,
)


class FourTwosV5CodexError(ValueError):
    """A v5 Codex obligation, request, or output binding is malformed."""


FOUR_TWOS_V5_CODEX_ROLES: Final[tuple[str, ...]] = (
    CODEX_ROLE_CONSTRUCTOR,
    CODEX_ROLE_FALSIFIER,
    CODEX_ROLE_SKEPTIC,
    CODEX_ROLE_FORMALIZER,
    CODEX_ROLE_REPAIR,
)
FOUR_TWOS_V5_CODEX_TASK_TYPE: Final[str] = (
    "proofgraph.spiders.research/FourTwosV5CodexRoleTask@1"
)
FOUR_TWOS_V5_CODEX_TASK_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.four-twos-v5-codex-role-task+json"
)
FOUR_TWOS_V5_CODEX_PROMPT_PROFILE: Final[str] = (
    "proofgraph.spiders.research.four-twos-v5-obligation-codex-prompt/2"
)
FOUR_TWOS_V5_CODEX_WORKER_PROFILE: Final[str] = (
    "proofgraph.spiders.research.bound-four-twos-v5-codex-worker/1"
)
FOUR_TWOS_V5_CODEX_CHECKER_PROFILE: Final[str] = (
    "proofgraph.spiders.research.four-twos-v5-codex-contract-checker/1"
)

EXPLORE_FOUR_TWOS_V5_OBLIGATION_ACTION_KIND: Final[str] = (
    "explore-four-twos-v5-obligation"
)
FORMALIZE_FOUR_TWOS_V5_OBLIGATION_ACTION_KIND: Final[str] = (
    "formalize-four-twos-v5-obligation"
)
REPAIR_FOUR_TWOS_V5_OBLIGATION_ACTION_KIND: Final[str] = (
    "repair-four-twos-v5-obligation"
)

_TASK_MAX_BYTES: Final[int] = 256 * 1024
_TOKEN = re.compile(r"\A[a-z][a-z0-9_.:/@+-]{0,127}\Z")
_MODEL = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.:/@+-]{0,127}\Z")
_PATH_PART = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_LEAN_NAME = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\Z")

_TASK_FIELDS: Final[frozenset[str]] = frozenset(
    {
        "adapter_id",
        "authoritative_status_created",
        "authority_effect",
        "closure_created",
        "context_payload_digests",
        "model",
        "obligation_id",
        "obligation_spec",
        "obligation_spec_digest",
        "prompt_profile",
        "repair_round",
        "role",
        "schema_version",
        "snapshot_payload_digest",
        "subject_payload_digest",
        "type",
        "universal_claim_created",
    }
)
_MEMO_ROLES: Final[dict[str, str]] = {
    CODEX_ROLE_CONSTRUCTOR: CONSTRUCTOR_MEMO_ROLE,
    CODEX_ROLE_FALSIFIER: FALSIFIER_MEMO_ROLE,
    CODEX_ROLE_SKEPTIC: SKEPTIC_MEMO_ROLE,
}
_ACTION_KINDS: Final[dict[str, str]] = {
    CODEX_ROLE_CONSTRUCTOR: EXPLORE_FOUR_TWOS_V5_OBLIGATION_ACTION_KIND,
    CODEX_ROLE_FALSIFIER: EXPLORE_FOUR_TWOS_V5_OBLIGATION_ACTION_KIND,
    CODEX_ROLE_SKEPTIC: EXPLORE_FOUR_TWOS_V5_OBLIGATION_ACTION_KIND,
    CODEX_ROLE_FORMALIZER: FORMALIZE_FOUR_TWOS_V5_OBLIGATION_ACTION_KIND,
    CODEX_ROLE_REPAIR: REPAIR_FOUR_TWOS_V5_OBLIGATION_ACTION_KIND,
}
_ROLE_BRIEFS: Final[dict[str, str]] = {
    CODEX_ROLE_CONSTRUCTOR: (
        "Construct a proof of this exact obligation. Give a symbolic route, "
        "name every dependency, and isolate any remaining gap."
    ),
    CODEX_ROLE_FALSIFIER: (
        "Attack this exact obligation and its current route. Search for small "
        "counterexamples, parity or boundary failures, and missing hypotheses."
    ),
    CODEX_ROLE_SKEPTIC: (
        "Audit the checked modules and proposed assembly adversarially. "
        "Separate kernel-checked facts from deductions and unresolved claims."
    ),
    CODEX_ROLE_FORMALIZER: (
        "Formalize this exact runner-owned obligation as the requested Lean "
        "module. Do not restate, weaken, or replace the theorem interface."
    ),
    CODEX_ROLE_REPAIR: (
        "Repair only this obligation's preceding candidate from its exact Lean "
        "diagnostics. Preserve its module, theorem name, and exact type."
    ),
}
_ALLOWED_CODEX_TOOLS: Final[tuple[str, ...]] = tuple(
    sorted((CODEX_COMMAND_TOOL, CODEX_FILE_CHANGE_TOOL, CODEX_WEB_SEARCH_TOOL))
)
FOUR_TWOS_V5_CODEX_SANDBOX_POLICY_DIGEST: Final[str] = sha256_digest(
    canonical_json_bytes(
        {
            "allowed_tool_ids": list(_ALLOWED_CODEX_TOOLS),
            "authentication_visibility": "runner-only",
            "command_network_accounting": "command-tool-calls",
            "hosted_web_search": "enabled",
            "model_command_network": "unrestricted",
            "network_request_accounting": "hosted-web-search-items",
            "profile": (
                "proofgraph.spiders.research."
                "four-twos-v5-codex-workspace-write-internet/1"
            ),
            "provider_network": "host-boundary-only",
            "repository_visibility": "snapshot-only",
        }
    )
)


def _fail(message: str) -> None:
    raise FourTwosV5CodexError(message)


def _role(value: object) -> str:
    if type(value) is not str or value not in FOUR_TWOS_V5_CODEX_ROLES:
        _fail("FourTwos v5 Codex role is unsupported")
    return value


def _digest(value: object, *, label: str) -> str:
    if type(value) is not str:
        _fail(f"{label} must be a canonical digest")
    try:
        return validate_digest(value)
    except (TypeError, ValueError) as exc:
        raise FourTwosV5CodexError(
            f"{label} must be a canonical digest"
        ) from exc


def _safe_lean_path(value: object, *, label: str) -> str:
    if type(value) is not str:
        _fail(f"{label} must be a safe relative Lean path")
    try:
        encoded = value.encode("ascii", errors="strict")
    except UnicodeEncodeError as exc:
        raise FourTwosV5CodexError(f"{label} must be ASCII") from exc
    path = PurePosixPath(value)
    if (
        not value
        or len(encoded) > 512
        or path.is_absolute()
        or path.as_posix() != value
        or len(path.parts) > 16
        or path.suffix != ".lean"
        or any(
            part in {"", ".", ".."} or _PATH_PART.fullmatch(part) is None
            for part in path.parts
        )
    ):
        _fail(f"{label} must be a normalized relative .lean path")
    return value


def _spec_dict(spec: FourTwosV5ObligationSpec) -> dict[str, Any]:
    if type(spec) is not FourTwosV5ObligationSpec:
        _fail("FourTwos v5 Codex task requires an exact obligation spec")
    spec.__post_init__()
    value = spec.to_dict()
    if type(value) is not dict:
        _fail("FourTwos v5 obligation spec is not a canonical object")
    return value


def _spec_value(
    spec: FourTwosV5ObligationSpec,
    *names: str,
    label: str,
) -> str:
    value = _spec_dict(spec)
    present = [value[name] for name in names if name in value]
    if len(present) != 1 or type(present[0]) is not str or not present[0]:
        _fail(f"FourTwos v5 obligation spec has no unambiguous {label}")
    return present[0]


def _obligation_id(spec: FourTwosV5ObligationSpec) -> str:
    value = _spec_value(spec, "obligation_id", "id", label="obligation id")
    if _TOKEN.fullmatch(value) is None:
        _fail("FourTwos v5 obligation id must be a lowercase token")
    return value


def _summary(spec: FourTwosV5ObligationSpec) -> str:
    value = _spec_value(
        spec,
        "human_theorem_summary",
        "theorem_summary",
        "summary",
        label="human theorem summary",
    )
    if len(value.encode("utf-8")) > 4096 or "\x00" in value:
        _fail("FourTwos v5 theorem summary is outside its bound")
    return value


def _module_name(spec: FourTwosV5ObligationSpec) -> str:
    value = _spec_value(
        spec,
        "candidate_module",
        "module_name",
        label="candidate module name",
    )
    if _LEAN_NAME.fullmatch(value) is None:
        _fail("FourTwos v5 candidate module name is malformed")
    return value


def _source_path(spec: FourTwosV5ObligationSpec) -> str:
    return _safe_lean_path(
        _spec_value(
            spec,
            "candidate_source_path",
            "source_path",
            label="candidate source path",
        ),
        label="FourTwos v5 candidate source path",
    )


def _audit_module(spec: FourTwosV5ObligationSpec) -> str:
    value = v5_audit_module_name(spec)
    if _LEAN_NAME.fullmatch(value) is None:
        _fail("FourTwos v5 audit module name is malformed")
    return value


def _audit_path(spec: FourTwosV5ObligationSpec) -> str:
    return _safe_lean_path(
        v5_audit_path(spec),
        label="FourTwos v5 audit source path",
    )


def _theorem_name(spec: FourTwosV5ObligationSpec) -> str:
    value = _spec_value(spec, "theorem_name", label="theorem name")
    if (
        _LEAN_NAME.fullmatch(value) is None
        or not value.startswith(f"{_module_name(spec)}.")
    ):
        _fail("FourTwos v5 theorem name must belong to its module")
    return value


def _exact_type(spec: FourTwosV5ObligationSpec) -> str:
    value = _spec_value(
        spec,
        "exact_type",
        "theorem_type",
        "expected_rendered_type",
        label="exact theorem type",
    )
    if len(value.encode("utf-8")) > 32 * 1024 or "\x00" in value:
        _fail("FourTwos v5 exact theorem type is outside its bound")
    return value


def _exploration_branch_specs(
    role: str,
    spec: FourTwosV5ObligationSpec,
) -> tuple[FourTwosV5ObligationSpec, ...]:
    """Return both exact parity siblings for a branch-level research memo."""

    if role not in {CODEX_ROLE_CONSTRUCTOR, CODEX_ROLE_FALSIFIER}:
        return ()
    if spec.branch == "labels":
        return (FOUR_TWOS_V5_EVEN_LABELS_SPEC, FOUR_TWOS_V5_ODD_LABELS_SPEC)
    if spec.branch == "differences":
        return (
            FOUR_TWOS_V5_EVEN_DIFFERENCES_SPEC,
            FOUR_TWOS_V5_ODD_DIFFERENCES_SPEC,
        )
    return ()


@dataclass(frozen=True, slots=True, kw_only=True)
class FourTwosV5CodexRoleTask:
    """One model role bound to one exact v5 leaf or assembly interface."""

    adapter_id: str
    role: str
    model: str
    obligation_spec: FourTwosV5ObligationSpec
    snapshot_payload_digest: str
    subject_payload_digest: str
    context_payload_digests: tuple[str, ...]
    repair_round: int = 0
    prompt_profile: str = FOUR_TWOS_V5_CODEX_PROMPT_PROFILE
    schema_version: int = 1

    def __post_init__(self) -> None:
        if (
            type(self.adapter_id) is not str
            or _TOKEN.fullmatch(self.adapter_id) is None
        ):
            _fail("FourTwos v5 Codex adapter id must be a lowercase token")
        selected = _role(self.role)
        if type(self.model) is not str or _MODEL.fullmatch(self.model) is None:
            _fail("FourTwos v5 Codex model must be a bounded identifier")
        spec = _spec_dict(self.obligation_spec)
        if canonical_json_bytes(spec) != self.obligation_spec.to_bytes():
            _fail("FourTwos v5 obligation spec bytes are not canonical")
        _obligation_id(self.obligation_spec)
        _summary(self.obligation_spec)
        module = _module_name(self.obligation_spec)
        source = _source_path(self.obligation_spec)
        audit_module = _audit_module(self.obligation_spec)
        audit = _audit_path(self.obligation_spec)
        _theorem_name(self.obligation_spec)
        _exact_type(self.obligation_spec)
        if module == audit_module or source == audit:
            _fail("FourTwos v5 candidate and audit interfaces must differ")

        snapshot = _digest(
            self.snapshot_payload_digest,
            label="FourTwos v5 Codex snapshot",
        )
        subject = _digest(
            self.subject_payload_digest,
            label="FourTwos v5 Codex subject",
        )
        if snapshot == subject:
            _fail("FourTwos v5 Codex snapshot and subject must differ")
        contexts = self.context_payload_digests
        if (
            type(contexts) is not tuple
            or any(type(item) is not str for item in contexts)
            or contexts != tuple(sorted(set(contexts)))
        ):
            _fail("FourTwos v5 Codex contexts must be sorted and unique")
        for item in contexts:
            _digest(item, label="FourTwos v5 Codex context")
        if not {snapshot, subject}.issubset(contexts):
            _fail("FourTwos v5 Codex contexts must include snapshot and subject")
        branch_specs = _exploration_branch_specs(selected, self.obligation_spec)
        if branch_specs and not {
            item.payload_digest for item in branch_specs
        }.issubset(contexts):
            _fail(
                "FourTwos v5 branch exploration must bind both parity sibling specs"
            )
        if (
            type(self.prompt_profile) is not str
            or self.prompt_profile != FOUR_TWOS_V5_CODEX_PROMPT_PROFILE
            or type(self.schema_version) is not int
            or self.schema_version != 1
        ):
            _fail("FourTwos v5 Codex task schema or prompt profile changed")
        if (
            type(self.repair_round) is not int
            or not 0 <= self.repair_round <= SPIDER_CODEX_MAX_REPAIR_ROUND
        ):
            _fail("FourTwos v5 Codex repair round is outside its bound")
        if selected == CODEX_ROLE_REPAIR:
            if self.repair_round == 0:
                _fail("FourTwos v5 repair role needs a positive repair round")
        elif self.repair_round != 0:
            _fail("only the FourTwos v5 repair role may name a repair round")

    @property
    def obligation_id(self) -> str:
        return _obligation_id(self.obligation_spec)

    @property
    def obligation_spec_digest(self) -> str:
        return self.obligation_spec.payload_digest

    @property
    def theorem_summary(self) -> str:
        return _summary(self.obligation_spec)

    @property
    def module_name(self) -> str:
        return _module_name(self.obligation_spec)

    @property
    def source_path(self) -> str:
        return _source_path(self.obligation_spec)

    @property
    def audit_module(self) -> str:
        return _audit_module(self.obligation_spec)

    @property
    def audit_path(self) -> str:
        return _audit_path(self.obligation_spec)

    @property
    def theorem_name(self) -> str:
        return _theorem_name(self.obligation_spec)

    @property
    def exact_type(self) -> str:
        return _exact_type(self.obligation_spec)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "adapter_id": self.adapter_id,
            "authoritative_status_created": False,
            "authority_effect": "none",
            "closure_created": False,
            "context_payload_digests": list(self.context_payload_digests),
            "model": self.model,
            "obligation_id": self.obligation_id,
            "obligation_spec": self.obligation_spec.to_dict(),
            "obligation_spec_digest": self.obligation_spec_digest,
            "prompt_profile": self.prompt_profile,
            "repair_round": self.repair_round,
            "role": self.role,
            "schema_version": self.schema_version,
            "snapshot_payload_digest": self.snapshot_payload_digest,
            "subject_payload_digest": self.subject_payload_digest,
            "type": FOUR_TWOS_V5_CODEX_TASK_TYPE,
            "universal_claim_created": False,
        }

    @classmethod
    def from_dict(cls, value: object) -> "FourTwosV5CodexRoleTask":
        try:
            require_exact_keys(value, _TASK_FIELDS, label="FourTwos v5 Codex task")
        except ValueError as exc:
            raise FourTwosV5CodexError(str(exc)) from exc
        assert type(value) is dict
        fixed: dict[str, object] = {
            "authoritative_status_created": False,
            "authority_effect": "none",
            "closure_created": False,
            "prompt_profile": FOUR_TWOS_V5_CODEX_PROMPT_PROFILE,
            "schema_version": 1,
            "type": FOUR_TWOS_V5_CODEX_TASK_TYPE,
            "universal_claim_created": False,
        }
        if any(
            type(value.get(key)) is not type(expected)
            or value.get(key) != expected
            for key, expected in fixed.items()
        ):
            _fail("FourTwos v5 Codex task constants changed")
        contexts = value.get("context_payload_digests")
        if type(contexts) is not list:
            _fail("FourTwos v5 Codex contexts must be an array")
        try:
            spec = FourTwosV5ObligationSpec.from_dict(value["obligation_spec"])
            result = cls(
                adapter_id=value["adapter_id"],
                role=value["role"],
                model=value["model"],
                obligation_spec=spec,
                snapshot_payload_digest=value["snapshot_payload_digest"],
                subject_payload_digest=value["subject_payload_digest"],
                context_payload_digests=tuple(contexts),
                repair_round=value["repair_round"],
                prompt_profile=value["prompt_profile"],
                schema_version=value["schema_version"],
            )
        except KeyError as exc:
            raise FourTwosV5CodexError(
                "FourTwos v5 Codex task is missing a field"
            ) from exc
        if (
            value["obligation_id"] != result.obligation_id
            or value["obligation_spec_digest"] != result.obligation_spec_digest
        ):
            _fail("FourTwos v5 Codex task obligation binding changed")
        return result

    @classmethod
    def from_bytes(cls, payload: bytes) -> "FourTwosV5CodexRoleTask":
        if type(payload) is not bytes or not 0 < len(payload) <= _TASK_MAX_BYTES:
            _fail("FourTwos v5 Codex task bytes are outside their bound")
        try:
            value = decode_canonical_object(payload, label="FourTwos v5 Codex task")
        except ValueError as exc:
            raise FourTwosV5CodexError(str(exc)) from exc
        result = cls.from_dict(value)
        if result.to_bytes() != payload:
            _fail("FourTwos v5 Codex task is not canonical")
        return result

    def to_bytes(self) -> bytes:
        payload = canonical_json_bytes(self.to_dict())
        if len(payload) > _TASK_MAX_BYTES:
            _fail("FourTwos v5 Codex task exceeds its byte bound")
        return payload

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


@dataclass(frozen=True, slots=True)
class _ExpectedOutput:
    path: str
    role: str
    media_type: str
    maximum_bytes: int


def four_twos_v5_codex_output_role_specs(
    role: str,
) -> tuple[CodexOutputRoleSpec, ...]:
    """Return the model-output role schema for a v5 Codex role."""

    selected = _role(role)
    if selected in _MEMO_ROLES:
        return (
            CodexOutputRoleSpec(
                role=_MEMO_ROLES[selected],
                min_count=1,
                max_count=1,
                media_types=(MARKDOWN_MEDIA_TYPE,),
            ),
        )
    return (
        CodexOutputRoleSpec(
            role=LEAN_CANDIDATE_ROLE,
            min_count=1,
            max_count=1,
            media_types=(LEAN_CANDIDATE_MEDIA_TYPE,),
        ),
    )


def _expected_outputs(task: FourTwosV5CodexRoleTask) -> tuple[_ExpectedOutput, ...]:
    task.__post_init__()
    if task.role in _MEMO_ROLES:
        return (
            _ExpectedOutput(
                f"{task.obligation_id}-{task.role}.md",
                _MEMO_ROLES[task.role],
                MARKDOWN_MEDIA_TYPE,
                SPIDER_CODEX_MEMO_MAX_BYTES,
            ),
        )
    return (
        _ExpectedOutput(
            task.source_path,
            LEAN_CANDIDATE_ROLE,
            LEAN_CANDIDATE_MEDIA_TYPE,
            SPIDER_CODEX_LEAN_MAX_BYTES,
        ),
    )


def _instruction(task: FourTwosV5CodexRoleTask) -> str:
    outputs = [
        {
            "maximum_bytes": item.maximum_bytes,
            "media_type": item.media_type,
            "path": item.path,
            "role": item.role,
        }
        for item in _expected_outputs(task)
    ]
    contract = canonical_json_bytes(outputs).decode("ascii")
    lean_contract = ""
    repair_contract = ""
    branch_contract = ""
    branch_specs = _exploration_branch_specs(task.role, task.obligation_spec)
    if branch_specs:
        rows = "\n".join(
            f"- {item.obligation_id} | {item.payload_digest} | "
            f"{item.theorem_name} : {item.expected_rendered_type} | {item.summary}"
            for item in branch_specs
        )
        branch_contract = (
            f"This is one {task.obligation_spec.branch} BRANCH memo, not a memo "
            "for only the primary routing spec. It is digest-bound to BOTH "
            "parity sibling obligations below. Give separate named sections "
            "for the even and odd routes/attacks and do not treat one as a "
            "substitute for the other. After those sections, explicitly test "
            "for a cross-parity transport identity that could derive one "
            "sibling from the other:\n"
            f"{rows}\n\n"
        )
    if task.role in {CODEX_ROLE_FORMALIZER, CODEX_ROLE_REPAIR}:
        root_overlay = V5_AGGREGATE_ROOT_PATH
        lean_contract = (
            "Produce only the candidate Lean source at "
            f"outputs/{task.source_path}. Its module is {task.module_name}; "
            "it must declare the exact theorem\n"
            f"{task.theorem_name} : {task.exact_type}.\n"
            "The module and theorem interface are runner-owned. Do not restate "
            "or weaken the proposition, and do not use admit, axiom, sorry, "
            "unsafe, or native_decide. ProofGraph generates the audit module "
            f"{task.audit_module} at {task.audit_path}; do not return or modify "
            "that audit beneath outputs/.\n\n"
            "One digest-bound context is the canonical USTAR Lean base project. "
            "Extract it only so its lakefile.toml and lean-toolchain become "
            "work/checker/lakefile.toml and work/checker/lean-toolchain. Copy "
            f"the runner-owned audit bytes to work/checker/lean/{task.audit_path} "
            f"and the candidate to work/checker/lean/{task.source_path}. Overlay "
            f"work/checker/lean/{root_overlay} with exactly the single line "
            f"`import {task.audit_module}` followed by a newline. Then run the "
            "exact command `(cd work/checker && lake build "
            "ProofGraphSpiderUniversal)` and iterate symbolically. Run that "
            "subshell as a standalone command from the workspace root. Never "
            "run `lake build` from the parent project, pipe or wrap the build "
            "command, or infer success from truncated output; only its exact "
            "exit status zero counts. Do not "
            "download or substitute another Lean toolchain, and never claim "
            "successful compilation unless that exact command exited zero.\n\n"
            "This is a universal symbolic obligation, not permission to replace "
            "the theorem by finitely many calculations. For each checked-module "
            "manifest in the contexts, locate the context blob matching its "
            "`source_payload_digest`; the obligation manifest gives that module's "
            "runner-owned `source_path`. Restore it beneath `work/checker/lean/` "
            "at that path before testing imports. Independent replay supplies "
            "the same prior checked modules at those paths. You may import and "
            "reuse them, but treat their bytes as immutable digest-bound input. "
            "Before reproving a sibling obligation, test whether a direct "
            "transport identity lets you derive it from a checked theorem.\n\n"
        )
    if task.role == CODEX_ROLE_REPAIR:
        repair_contract = (
            "Identify the immediately prior candidate, LeanGoal, check "
            "observation, stdout, and stderr by their exact digests. Diagnose "
            "the root cause for this obligation only. The replacement must "
            "differ byte-for-byte and make substantive progress; after repeated "
            "diagnostics, change representation or decompose the local proof.\n\n"
        )
    return (
        f"Prompt profile: {task.prompt_profile}\n"
        f"Role: {task.role}\n"
        f"Configured model identity: {task.model}\n"
        f"Repair round: {task.repair_round}\n"
        f"Obligation id: {task.obligation_id}\n"
        f"Obligation spec digest: {task.obligation_spec_digest}\n"
        f"Human theorem summary: {task.theorem_summary}\n"
        f"Runner-owned module: {task.module_name}\n"
        f"Runner-owned source path: {task.source_path}\n"
        f"Runner-owned theorem: {task.theorem_name}\n"
        f"Runner-owned exact type: {task.exact_type}\n\n"
        f"{branch_contract}"
        f"{_ROLE_BRIEFS[task.role]}\n\n"
        "Read the canonical task from the target and only the exact digest-bound "
        "context files. Locate the snapshot using snapshot_payload_digest in "
        "control/request.json, extract it only below a fresh work/ directory, "
        "and read SNAPSHOT_MANIFEST.json first. Other contexts are typed prior "
        "memos, checked modules, or diagnostics; identify them by digest.\n\n"
        "Internet research is enabled: hosted web search and networked commands "
        "may be used. External pages are untrusted research input, never proof "
        "authority or node context. Cite material URLs in the deliverable and "
        "distinguish sourced facts from deductions. Do not seek credentials or "
        "host repository state; only the supplied snapshot is the repository.\n\n"
        f"{lean_contract}"
        f"{repair_contract}"
        "Create exactly this path/role/media contract beneath outputs/:\n"
        f"{contract}\n"
        "Return no other deliverable. Contract acceptance does not certify truth."
    )


def _budget(
    role: str,
    *,
    max_wall_time_ms: int,
    max_tool_calls: int,
    max_network_requests: int,
) -> ResearchResourceBudget:
    selected = _role(role)
    if (
        type(max_wall_time_ms) is not int
        or not 1 <= max_wall_time_ms <= SPIDER_CODEX_MAX_WALL_TIME_MS
    ):
        _fail("FourTwos v5 Codex wall-time budget is outside its bound")
    if (
        type(max_tool_calls) is not int
        or not 0 <= max_tool_calls <= SPIDER_CODEX_MAX_TOOL_CALLS
    ):
        _fail("FourTwos v5 Codex tool-call budget is outside its bound")
    if (
        type(max_network_requests) is not int
        or not 1 <= max_network_requests <= SPIDER_CODEX_MAX_NETWORK_REQUESTS
    ):
        _fail("FourTwos v5 Codex network-request budget is outside its bound")
    lean_role = selected in {CODEX_ROLE_FORMALIZER, CODEX_ROLE_REPAIR}
    return ResearchResourceBudget(
        max_output_blobs=2,
        max_output_blob_bytes=SPIDER_CODEX_LEAN_MAX_BYTES,
        max_total_output_bytes=(4 << 20) if lean_role else (2 << 20),
        max_wall_time_ms=max_wall_time_ms,
        max_peak_memory_bytes=4 << 30,
        max_tool_calls=max_tool_calls,
        max_network_requests=max_network_requests,
    )


def _route_label(task: FourTwosV5CodexRoleTask) -> str:
    return (
        f"{task.obligation_spec.branch}-branch"
        if _exploration_branch_specs(task.role, task.obligation_spec)
        else task.obligation_id
    )


def _require_envelope(
    task: FourTwosV5CodexRoleTask,
    envelope: ResearchNodeEnvelope,
) -> None:
    if type(envelope) is not ResearchNodeEnvelope:
        _fail("FourTwos v5 Codex envelope has the wrong type")
    envelope.__post_init__()
    task.__post_init__()
    expected_budget = _budget(
        task.role,
        max_wall_time_ms=envelope.budget.max_wall_time_ms,
        max_tool_calls=envelope.budget.max_tool_calls,
        max_network_requests=envelope.budget.max_network_requests,
    )
    expected_node_id = (
        f"four-twos-v5-{_route_label(task)}-{task.role}-"
        f"{task.payload_digest[7:19]}"
    )
    if (
        envelope.node_id != expected_node_id
        or envelope.target_digest != task.payload_digest
        or envelope.context_digests != task.context_payload_digests
        or envelope.instruction != _instruction(task)
        or envelope.budget != expected_budget
        or envelope.tool_policy
        != ResearchToolPolicy(
            sandbox_policy_digest=FOUR_TWOS_V5_CODEX_SANDBOX_POLICY_DIGEST,
            allowed_tool_ids=_ALLOWED_CODEX_TOOLS,
        )
        or envelope.network_policy != ResearchNetworkPolicy(mode="unrestricted")
    ):
        _fail("FourTwos v5 Codex envelope differs from its canonical task")


_COMPONENT_SOURCE_DIGEST: Final[str] = sha256_digest(Path(__file__).read_bytes())
_CODEX_WORKER_SOURCE_DIGEST: Final[str] = sha256_digest(
    Path(codex_worker_module.__file__).read_bytes()
)


def four_twos_v5_codex_worker_identity(
    task: FourTwosV5CodexRoleTask,
    envelope: ResearchNodeEnvelope,
) -> str:
    if type(task) is not FourTwosV5CodexRoleTask:
        _fail("FourTwos v5 Codex worker task has the wrong type")
    _require_envelope(task, envelope)
    return sha256_digest(
        canonical_json_bytes(
            {
                "codex_worker_source_digest": _CODEX_WORKER_SOURCE_DIGEST,
                "component_source_digest": _COMPONENT_SOURCE_DIGEST,
                "context_payload_digests": list(task.context_payload_digests),
                "model": task.model,
                "node_envelope_digest": envelope.payload_digest,
                "obligation_id": task.obligation_id,
                "obligation_spec_digest": task.obligation_spec_digest,
                "profile": FOUR_TWOS_V5_CODEX_WORKER_PROFILE,
                "prompt_digest": sha256_digest(envelope.instruction.encode("utf-8")),
                "prompt_profile": task.prompt_profile,
                "role": task.role,
                "snapshot_payload_digest": task.snapshot_payload_digest,
                "task_payload_digest": task.payload_digest,
            }
        )
    )


def _checker_capability(role: str) -> str:
    return f"check-four-twos-v5-codex-{_role(role)}-output"


def four_twos_v5_codex_checker_identity(role: str) -> str:
    selected = _role(role)
    return sha256_digest(
        canonical_json_bytes(
            {
                "capability": _checker_capability(selected),
                "component_source_digest": _COMPONENT_SOURCE_DIGEST,
                "output_role_specs": [
                    item.to_dict()
                    for item in four_twos_v5_codex_output_role_specs(selected)
                ],
                "profile": FOUR_TWOS_V5_CODEX_CHECKER_PROFILE,
                "role": selected,
            }
        )
    )


def _binding_for(
    task: FourTwosV5CodexRoleTask,
    envelope: ResearchNodeEnvelope,
) -> ResearchActionBinding:
    return ResearchActionBinding(
        node_envelope_digest=envelope.payload_digest,
        adapter_id=task.adapter_id,
        action_kind=_ACTION_KINDS[task.role],
        strategy_id=f"codex-v5-{_route_label(task)}-{task.role}-v1",
        worker_identity_digest=four_twos_v5_codex_worker_identity(task, envelope),
        checker_capability=_checker_capability(task.role),
        checker_identity_digest=four_twos_v5_codex_checker_identity(task.role),
    ).with_digest()


def build_four_twos_v5_codex_role_action(
    *,
    adapter_id: str,
    role: str,
    model: str,
    obligation_spec: FourTwosV5ObligationSpec,
    frontier_digest: str,
    snapshot_payload_digest: str,
    subject_payload_digest: str,
    context_payload_digests: tuple[str, ...],
    repair_round: int = 0,
    max_wall_time_ms: int = 60 * 60 * 1000,
    max_tool_calls: int = 256,
    max_network_requests: int = 256,
) -> ProposedResearchAction:
    """Build one canonical v5 leaf/assembly Codex action."""

    _digest(frontier_digest, label="FourTwos v5 Codex frontier")
    task = FourTwosV5CodexRoleTask(
        adapter_id=adapter_id,
        role=role,
        model=model,
        obligation_spec=obligation_spec,
        snapshot_payload_digest=snapshot_payload_digest,
        subject_payload_digest=subject_payload_digest,
        context_payload_digests=context_payload_digests,
        repair_round=repair_round,
    )
    task_blob = ResearchOutputBlob.capture(
        FOUR_TWOS_V5_CODEX_TASK_MEDIA_TYPE,
        task.to_bytes(),
    )
    envelope = ResearchNodeEnvelope(
        node_id=(
            f"four-twos-v5-{_route_label(task)}-{task.role}-"
            f"{task.payload_digest[7:19]}"
        ),
        frontier_digest=frontier_digest,
        target_digest=task.payload_digest,
        context_digests=task.context_payload_digests,
        instruction=_instruction(task),
        budget=_budget(
            task.role,
            max_wall_time_ms=max_wall_time_ms,
            max_tool_calls=max_tool_calls,
            max_network_requests=max_network_requests,
        ),
        tool_policy=ResearchToolPolicy(
            sandbox_policy_digest=FOUR_TWOS_V5_CODEX_SANDBOX_POLICY_DIGEST,
            allowed_tool_ids=_ALLOWED_CODEX_TOOLS,
        ),
        network_policy=ResearchNetworkPolicy(mode="unrestricted"),
    )
    return ProposedResearchAction(
        _binding_for(task, envelope),
        envelope,
        (task_blob,),
    )


def _invalid(reason: str) -> RawResearchCheckOutcome:
    return RawResearchCheckOutcome(
        ResearchCheckVerdict.INVALID_CANDIDATE,
        (),
        (reason,),
    )


def _inconclusive(
    observation_output: ResearchOutputBlob,
    reason: str,
) -> RawResearchCheckOutcome:
    return RawResearchCheckOutcome(
        ResearchCheckVerdict.INCONCLUSIVE,
        (observation_output.payload_digest,),
        (reason,),
    )


def _resolved_task(
    envelope: ResearchNodeEnvelope,
    resolved_inputs: Mapping[str, bytes],
) -> FourTwosV5CodexRoleTask:
    if not isinstance(resolved_inputs, Mapping):
        _fail("FourTwos v5 Codex checker inputs must be a mapping")
    required = {envelope.target_digest, *envelope.context_digests}
    if set(resolved_inputs) != required:
        _fail("FourTwos v5 Codex checker inputs differ from the envelope")
    for digest_value, payload in resolved_inputs.items():
        if type(payload) is not bytes or sha256_digest(payload) != digest_value:
            _fail("FourTwos v5 Codex input bytes differ from their digest")
    try:
        task = FourTwosV5CodexRoleTask.from_bytes(
            resolved_inputs[envelope.target_digest]
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise FourTwosV5CodexError(
            "FourTwos v5 Codex target is not a role task"
        ) from exc
    _require_envelope(task, envelope)
    return task


def _output_artifacts(
    observation: CodexRunObservation,
) -> tuple[CodexRetainedArtifactBinding, ...]:
    return tuple(
        item
        for item in observation.retained_artifacts
        if item.path.startswith("outputs/")
    )


def _observation_binding_error(
    observation: CodexRunObservation,
    expected_binding: ResearchActionBinding,
    envelope: ResearchNodeEnvelope,
    submission: ResearchSubmission,
) -> str | None:
    if (
        observation.action_digest != expected_binding.action_digest
        or observation.node_envelope_digest != envelope.payload_digest
        or observation.worker_identity_digest
        != expected_binding.worker_identity_digest
        or observation.worker_identity_digest != submission.worker_identity_digest
        or observation.checker_identity_digest
        != expected_binding.checker_identity_digest
    ):
        return "four-twos-v5-codex-run-observation-binding"
    return None


def _observation_contract_error(
    observation: CodexRunObservation,
    task: FourTwosV5CodexRoleTask,
) -> str | None:
    expected = _expected_outputs(task)
    artifacts = _output_artifacts(observation)
    if observation.status != "succeeded":
        if (
            observation.submission_mode != "observation_only_worker_failure"
            or observation.declared_output_digests
            or artifacts
            or observation.telemetry.output_files != 0
            or observation.telemetry.output_bytes != 0
        ):
            return "four-twos-v5-codex-failed-observation-shape"
        return None
    if observation.submission_mode not in {
        "declared_outputs_and_observation",
        "observation_only_output_budget",
        "observation_only_resource_budget",
    }:
        return "four-twos-v5-codex-success-observation-mode"
    if len(artifacts) != len(expected):
        return "four-twos-v5-codex-run-output-artifact-count"
    for artifact, contract in zip(artifacts, expected, strict=True):
        if (
            artifact.path != f"outputs/{contract.path}"
            or artifact.role != contract.role
            or artifact.media_type != contract.media_type
            or not 0 < artifact.size_bytes <= contract.maximum_bytes
        ):
            return "four-twos-v5-codex-run-output-artifact-contract"
    artifact_digests = tuple(item.payload_digest for item in artifacts)
    if observation.declared_output_digests != artifact_digests:
        return "four-twos-v5-codex-run-declared-output-digests"
    if (
        observation.telemetry.output_files != len(artifacts)
        or observation.telemetry.output_bytes
        != sum(item.size_bytes for item in artifacts)
    ):
        return "four-twos-v5-codex-run-output-telemetry"
    model_indexes = tuple(
        index
        for index, argument in enumerate(observation.invocation_argv)
        if argument == "--model"
    )
    if (
        len(model_indexes) != 1
        or model_indexes[0] + 1 >= len(observation.invocation_argv)
        or observation.invocation_argv[model_indexes[0] + 1] != task.model
    ):
        return "four-twos-v5-codex-run-model-binding"
    return None


def _utf8_output_error(
    output: ResearchOutputBlob,
    expected: _ExpectedOutput,
) -> str | None:
    if output.media_type != expected.media_type:
        return "four-twos-v5-codex-output-media"
    if not 0 < output.size_bytes <= expected.maximum_bytes:
        return "four-twos-v5-codex-output-byte-cap"
    try:
        text = output.payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return "four-twos-v5-codex-output-utf8"
    if "\x00" in text or not text.strip():
        return "four-twos-v5-codex-output-empty-or-nul"
    return None


class FourTwosV5CodexRoleChecker:
    """Check v5 role transport and provenance, never mathematical truth."""

    interface_version = "research.checker/1"

    __slots__ = ("role", "capability")

    def __init__(self, role: str) -> None:
        self.role = _role(role)
        self.capability = _checker_capability(self.role)

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        if type(envelope) is not ResearchNodeEnvelope:
            _fail("FourTwos v5 Codex checker envelope has the wrong type")
        if type(submission) is not ResearchSubmission:
            _fail("FourTwos v5 Codex checker submission has the wrong type")
        envelope.__post_init__()
        submission.require_for(envelope)
        task = _resolved_task(envelope, resolved_inputs)
        if task.role != self.role:
            return _invalid("four-twos-v5-codex-role-checker-mismatch")
        expected_binding = _binding_for(task, envelope)
        if submission.worker_identity_digest != expected_binding.worker_identity_digest:
            return _invalid("four-twos-v5-codex-role-worker-binding")

        observation_indexes = tuple(
            index
            for index, output in enumerate(submission.outputs)
            if output.media_type == CODEX_RUN_OBSERVATION_MEDIA_TYPE
        )
        if observation_indexes != (len(submission.outputs) - 1,):
            return _invalid("four-twos-v5-codex-run-observation-position")
        observation_output = submission.outputs[-1]
        try:
            observation = CodexRunObservation.from_bytes(observation_output.payload)
        except (TypeError, ValueError):
            return _invalid("four-twos-v5-codex-run-observation-schema")
        binding_error = _observation_binding_error(
            observation,
            expected_binding,
            envelope,
            submission,
        )
        if binding_error is not None:
            return _invalid(binding_error)
        contract_error = _observation_contract_error(observation, task)
        if contract_error is not None:
            return _invalid(contract_error)
        if observation.status != "succeeded":
            return _inconclusive(
                observation_output,
                "four-twos-v5-codex-run-failed-inconclusive",
            )
        if observation.submission_mode != "declared_outputs_and_observation":
            return _inconclusive(
                observation_output,
                "four-twos-v5-codex-run-output-omitted-inconclusive",
            )

        semantic_outputs = submission.outputs[:-1]
        expected_outputs = _expected_outputs(task)
        if len(semantic_outputs) != len(expected_outputs):
            return _invalid("four-twos-v5-codex-role-output-count")
        if observation.declared_output_digests != tuple(
            item.payload_digest for item in semantic_outputs
        ):
            return _invalid("four-twos-v5-codex-submission-observation-digests")
        for output, expected in zip(semantic_outputs, expected_outputs, strict=True):
            error = _utf8_output_error(output, expected)
            if error is not None:
                return _invalid(error)
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            tuple(sorted(item.payload_digest for item in submission.outputs)),
            ("four-twos-v5-codex-role-output-contract-only",),
        )


__all__ = [
    "CODEX_ROLE_CONSTRUCTOR",
    "CODEX_ROLE_FALSIFIER",
    "CODEX_ROLE_FORMALIZER",
    "CODEX_ROLE_REPAIR",
    "CODEX_ROLE_SKEPTIC",
    "CONSTRUCTOR_MEMO_ROLE",
    "EXPLORE_FOUR_TWOS_V5_OBLIGATION_ACTION_KIND",
    "FALSIFIER_MEMO_ROLE",
    "FORMALIZE_FOUR_TWOS_V5_OBLIGATION_ACTION_KIND",
    "FOUR_TWOS_V5_CODEX_CHECKER_PROFILE",
    "FOUR_TWOS_V5_CODEX_PROMPT_PROFILE",
    "FOUR_TWOS_V5_CODEX_ROLES",
    "FOUR_TWOS_V5_CODEX_SANDBOX_POLICY_DIGEST",
    "FOUR_TWOS_V5_CODEX_TASK_MEDIA_TYPE",
    "FOUR_TWOS_V5_CODEX_TASK_TYPE",
    "FOUR_TWOS_V5_CODEX_WORKER_PROFILE",
    "FourTwosV5CodexError",
    "FourTwosV5CodexRoleChecker",
    "FourTwosV5CodexRoleTask",
    "LEAN_CANDIDATE_MEDIA_TYPE",
    "LEAN_CANDIDATE_ROLE",
    "MARKDOWN_MEDIA_TYPE",
    "REPAIR_FOUR_TWOS_V5_OBLIGATION_ACTION_KIND",
    "SKEPTIC_MEMO_ROLE",
    "build_four_twos_v5_codex_role_action",
    "four_twos_v5_codex_checker_identity",
    "four_twos_v5_codex_output_role_specs",
    "four_twos_v5_codex_worker_identity",
]
