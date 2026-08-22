"""Exact multi-module Lean boundary for the decomposed v5 campaign.

This module is deliberately additive.  The v4 Lean boundary remains byte-for-
byte unchanged, while v5 adds an outer goal contract which binds every source
file by both role and digest.  A leaf overlays an aggregate root, one candidate,
its deterministic audit, and any modules checked earlier in the obligation
order.  An assembly overlays those three files plus exactly five checked
preassembly modules: the finite handoff and four leaves.

The worker still uses the existing bounded, disabled-network Lean sandbox.
The checker independently materializes and executes the same CAS-bound project
before it grants the authority-inert ``valid_candidate`` research verdict.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import resource
import time
from typing import Any, ClassVar, Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest
from proofgraph.executor import LocalExecutor
from proofgraph.research import (
    MAX_OUTPUT_BLOB_BYTES,
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchNodeTelemetry,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchSubmission,
    ResearchToolPolicy,
    wrap_worker_outputs,
)
from proofgraph.storage import ContentAddressedStore
from proofgraph_research.models import (
    CheckedResearchAttempt,
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCheckVerdict,
    bind_check_outcome,
)
from proofgraph_sat.errors import SATError
from proofgraph_sat.wire import (
    SCHEMA_VERSION,
    CanonicalJSONLimits,
    decode_canonical_object,
    encode_canonical_object,
)

from . import end_to_end_lean as _v4
from .end_to_end_lean import (
    LEAN_ARCHIVE_MAX_BYTES,
    LEAN_EXACT_TYPE_AUDIT_MARKER,
    LEAN_PROJECT_ARCHIVE_MEDIA_TYPE,
    LEAN_SOURCE_ARCHIVE_MEDIA_TYPE,
    LEAN_SOURCE_ROOT,
    LEAN_STDERR_MEDIA_TYPE,
    LEAN_STDOUT_MEDIA_TYPE,
    LEAN_TOOL_MAX_STREAM_BYTES,
    LEAN_TRANSIENT_PROCESS_FAILURE_REASON,
    PINNED_LEAN_PRODUCTION_COMMAND,
    SpiderLeanBoundaryError,
    build_deterministic_lean_audit_source,
    build_lean_project_archive,
    build_lean_source_archive,
    extract_lean_project_archive,
    is_transient_lean_process_failure,
    resolved_lean_toolchain_digest,
)
from .end_to_end_wire import (
    LEAN_CHECK_OBSERVATION_MEDIA_TYPE,
    LeanCheckObservation,
    LeanGoal,
)


class V5LeanBoundaryError(SpiderLeanBoundaryError):
    """A v5 goal, source role, or reconstructed action is malformed."""


V5_LEAN_GOAL_TYPE: Final[str] = (
    "proofgraph.spiders.research/V5LeanGoal@1"
)
V5_LEAN_GOAL_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.spider-v5-lean-goal+json"
)
V5_LEAN_CHECK_ACTION_KIND: Final[str] = "lean-check-four-twos-v5-module"
V5_LEAN_CHECKER_CAPABILITY: Final[str] = "check-lean-four-twos-v5-module"
V5_LEAN_TOOL_ID: Final[str] = "lean-exact-command-v5-multimodule"
V5_LEAN_ROOT_SOURCE_PATH: Final[str] = "ProofGraphSpiderUniversal.lean"
V5_LEAN_LEAF_KIND: Final[str] = "leaf"
V5_LEAN_ASSEMBLY_KIND: Final[str] = "assembly"
V5_LEAN_GOAL_KINDS: Final[frozenset[str]] = frozenset(
    {V5_LEAN_LEAF_KIND, V5_LEAN_ASSEMBLY_KIND}
)
V5_LEAN_LEAF_MAX_SUPPORT_COUNT: Final[int] = 4
V5_LEAN_ASSEMBLY_SUPPORT_COUNT: Final[int] = 5

_V5_GOAL_LIMITS: Final[CanonicalJSONLimits] = CanonicalJSONLimits(
    max_payload_bytes=256 * 1024,
    max_depth=5,
    max_integer_digits=10,
)
_V5_EXECUTION_PROFILE: Final[str] = (
    "proofgraph.spiders.research.bounded-sandboxed-v5-lean/2"
)


def _fail(message: str) -> None:
    raise V5LeanBoundaryError(message)


def _digest(value: object, *, label: str) -> str:
    try:
        return validate_digest(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise V5LeanBoundaryError(f"{label} must be a canonical digest") from exc


def _source_path(value: object, *, label: str) -> str:
    try:
        path = _v4._safe_archive_path(value, label=label)
    except SpiderLeanBoundaryError as exc:
        raise V5LeanBoundaryError(str(exc)) from exc
    if PurePosixPath(path).suffix != ".lean":
        _fail(f"{label} must end in .lean")
    return path


def build_v5_lean_root_source(goal: LeanGoal) -> bytes:
    """Return the sole aggregate-root overlay accepted for ``goal``."""

    if type(goal) is not LeanGoal:
        _fail("v5 aggregate root requires an exact LeanGoal")
    goal.__post_init__()
    return f"import {goal.audit_module_name}\n".encode("utf-8")


@dataclass(frozen=True, slots=True, kw_only=True)
class V5LeanGoal:
    """Role- and digest-bound source contract around one ordinary LeanGoal."""

    _FIELDS: ClassVar[frozenset[str]] = frozenset(
        {
            "audit_source_payload_digest",
            "authoritative_status_created",
            "authority_effect",
            "candidate_source_payload_digest",
            "closure_created",
            "goal_kind",
            "lean_goal",
            "root_source_path",
            "root_source_payload_digest",
            "schema_version",
            "support_source_paths",
            "support_source_payload_digests",
            "type",
            "universal_claim_created",
        }
    )

    goal_kind: str
    lean_goal: LeanGoal
    candidate_source_payload_digest: str
    audit_source_payload_digest: str
    root_source_path: str
    root_source_payload_digest: str
    support_source_paths: tuple[str, ...] = ()
    support_source_payload_digests: tuple[str, ...] = ()
    schema_version: int = SCHEMA_VERSION
    type: str = V5_LEAN_GOAL_TYPE
    authority_effect: str = "none"
    authoritative_status_created: bool = False
    closure_created: bool = False
    universal_claim_created: bool = False

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != SCHEMA_VERSION:
            _fail("V5LeanGoal.schema_version is unsupported")
        if type(self.type) is not str or self.type != V5_LEAN_GOAL_TYPE:
            _fail("V5LeanGoal.type is unsupported")
        if self.authority_effect != "none":
            _fail("V5LeanGoal cannot create mathematical authority")
        for label, value in (
            ("authoritative_status_created", self.authoritative_status_created),
            ("closure_created", self.closure_created),
            ("universal_claim_created", self.universal_claim_created),
        ):
            if type(value) is not bool or value:
                _fail(f"V5LeanGoal.{label} must be exact boolean false")
        if self.goal_kind not in V5_LEAN_GOAL_KINDS:
            _fail("V5LeanGoal.goal_kind is unsupported")
        if type(self.lean_goal) is not LeanGoal:
            _fail("V5LeanGoal.lean_goal must be an exact LeanGoal")
        self.lean_goal.__post_init__()

        candidate_digest = _digest(
            self.candidate_source_payload_digest,
            label="V5LeanGoal.candidate_source_payload_digest",
        )
        audit_digest = _digest(
            self.audit_source_payload_digest,
            label="V5LeanGoal.audit_source_payload_digest",
        )
        root_digest = _digest(
            self.root_source_payload_digest,
            label="V5LeanGoal.root_source_payload_digest",
        )
        if candidate_digest in {
            self.lean_goal.base_project_payload_digest,
            self.lean_goal.source_payload_digest,
        }:
            _fail("V5LeanGoal candidate bytes collide with an archive identity")

        root_path = _source_path(
            self.root_source_path,
            label="V5LeanGoal.root_source_path",
        )
        if root_path != V5_LEAN_ROOT_SOURCE_PATH:
            _fail("V5LeanGoal.root_source_path differs from the aggregate target")
        expected_root = build_v5_lean_root_source(self.lean_goal)
        if root_digest != sha256_digest(expected_root):
            _fail("V5LeanGoal root digest differs from its exact audit import")
        expected_audit = build_deterministic_lean_audit_source(
            module_name=self.lean_goal.module_name,
            theorem_name=self.lean_goal.theorem_name,
            expected_rendered_type=self.lean_goal.expected_rendered_type,
        )
        if audit_digest != sha256_digest(expected_audit):
            _fail("V5LeanGoal audit digest differs from the deterministic audit")

        if type(self.support_source_paths) is not tuple or type(
            self.support_source_payload_digests
        ) is not tuple:
            _fail("V5LeanGoal support paths and digests must be exact tuples")
        paths = tuple(
            _source_path(path, label=f"V5LeanGoal.support_source_paths[{index}]")
            for index, path in enumerate(self.support_source_paths)
        )
        digests = tuple(
            _digest(
                digest,
                label=f"V5LeanGoal.support_source_payload_digests[{index}]",
            )
            for index, digest in enumerate(self.support_source_payload_digests)
        )
        if len(paths) != len(digests):
            _fail("V5LeanGoal support paths and digests must align one-for-one")
        if paths != tuple(sorted(set(paths))):
            _fail("V5LeanGoal support paths must be sorted and duplicate-free")
        if (
            self.goal_kind == V5_LEAN_LEAF_KIND
            and len(paths) > V5_LEAN_LEAF_MAX_SUPPORT_COUNT
        ):
            _fail(
                "V5LeanGoal leaf permits at most "
                f"{V5_LEAN_LEAF_MAX_SUPPORT_COUNT} support modules"
            )
        if (
            self.goal_kind == V5_LEAN_ASSEMBLY_KIND
            and len(paths) != V5_LEAN_ASSEMBLY_SUPPORT_COUNT
        ):
            _fail(
                "V5LeanGoal assembly requires exactly "
                f"{V5_LEAN_ASSEMBLY_SUPPORT_COUNT} support modules"
            )
        reserved = {
            self.lean_goal.source_path,
            self.lean_goal.audit_path,
            root_path,
        }
        if reserved & set(paths) or len(reserved) != 3:
            _fail("V5LeanGoal source roles contain a path collision")

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "V5LeanGoal":
        if type(value) is not dict or set(value) != cls._FIELDS:
            _fail("V5LeanGoal fields differ from its exact schema")
        if type(value["lean_goal"]) is not dict:
            _fail("V5LeanGoal.lean_goal must be an exact object")
        for field_name in (
            "support_source_paths",
            "support_source_payload_digests",
        ):
            if type(value[field_name]) is not list:
                _fail(f"V5LeanGoal.{field_name} must be an array")
        try:
            return cls(
                schema_version=value["schema_version"],
                type=value["type"],
                goal_kind=value["goal_kind"],
                lean_goal=LeanGoal.from_dict(value["lean_goal"]),
                candidate_source_payload_digest=value[
                    "candidate_source_payload_digest"
                ],
                audit_source_payload_digest=value["audit_source_payload_digest"],
                root_source_path=value["root_source_path"],
                root_source_payload_digest=value["root_source_payload_digest"],
                support_source_paths=tuple(value["support_source_paths"]),
                support_source_payload_digests=tuple(
                    value["support_source_payload_digests"]
                ),
                authority_effect=value["authority_effect"],
                authoritative_status_created=value[
                    "authoritative_status_created"
                ],
                closure_created=value["closure_created"],
                universal_claim_created=value["universal_claim_created"],
            )
        except KeyError as exc:  # pragma: no cover - guarded by exact fields
            raise V5LeanBoundaryError("V5LeanGoal is missing a field") from exc

    @classmethod
    def from_bytes(cls, payload: bytes) -> "V5LeanGoal":
        try:
            value = decode_canonical_object(
                payload,
                label="V5LeanGoal",
                limits=_V5_GOAL_LIMITS,
            )
        except SATError as exc:
            raise V5LeanBoundaryError(str(exc)) from exc
        return cls.from_dict(value)

    def to_dict(self) -> dict[str, Any]:
        self.__post_init__()
        return {
            "audit_source_payload_digest": self.audit_source_payload_digest,
            "authoritative_status_created": self.authoritative_status_created,
            "authority_effect": self.authority_effect,
            "candidate_source_payload_digest": self.candidate_source_payload_digest,
            "closure_created": self.closure_created,
            "goal_kind": self.goal_kind,
            "lean_goal": self.lean_goal.to_dict(),
            "root_source_path": self.root_source_path,
            "root_source_payload_digest": self.root_source_payload_digest,
            "schema_version": self.schema_version,
            "support_source_paths": list(self.support_source_paths),
            "support_source_payload_digests": list(
                self.support_source_payload_digests
            ),
            "type": self.type,
            "universal_claim_created": self.universal_claim_created,
        }

    def to_bytes(self) -> bytes:
        try:
            return encode_canonical_object(
                self.to_dict(),
                label="V5LeanGoal",
                limits=_V5_GOAL_LIMITS,
            )
        except SATError as exc:
            raise V5LeanBoundaryError(str(exc)) from exc

    @property
    def payload_digest(self) -> str:
        return sha256_digest(self.to_bytes())


def _expected_source_digests(goal: V5LeanGoal) -> dict[str, str]:
    goal.__post_init__()
    return {
        goal.root_source_path: goal.root_source_payload_digest,
        goal.lean_goal.source_path: goal.candidate_source_payload_digest,
        goal.lean_goal.audit_path: goal.audit_source_payload_digest,
        **dict(
            zip(
                goal.support_source_paths,
                goal.support_source_payload_digests,
                strict=True,
            )
        ),
    }


def _expected_context_digests(goal: V5LeanGoal) -> tuple[str, ...]:
    """Return every archive and independently retained source CAS identity."""

    return tuple(
        sorted(
            {
                goal.lean_goal.base_project_payload_digest,
                goal.lean_goal.source_payload_digest,
                *_expected_source_digests(goal).values(),
            }
        )
    )


def _paths_cross(first: str, second: str) -> bool:
    first_parts = PurePosixPath(first).parts
    second_parts = PurePosixPath(second).parts
    shorter = min(len(first_parts), len(second_parts))
    return first_parts[:shorter] == second_parts[:shorter]


def _validate_source_entries(
    goal: V5LeanGoal,
    entries: tuple[_v4._ArchiveEntry, ...],
) -> None:
    expected = _expected_source_digests(goal)
    observed_paths = tuple(entry.path for entry in entries)
    if observed_paths != tuple(sorted(expected)):
        _fail("v5 Lean source archive has missing, extra, or role-swapped paths")
    if any(entry.executable for entry in entries):
        _fail("v5 Lean source archive entries must all be nonexecutable")
    for entry in entries:
        if sha256_digest(entry.payload) != expected[entry.path]:
            _fail(f"v5 Lean source payload was swapped or changed at {entry.path}")

    root_entry = next(entry for entry in entries if entry.path == goal.root_source_path)
    if root_entry.payload != build_v5_lean_root_source(goal.lean_goal):
        _fail("v5 Lean aggregate root differs from the exact audit import")
    audit_entry = next(
        entry for entry in entries if entry.path == goal.lean_goal.audit_path
    )
    expected_audit = build_deterministic_lean_audit_source(
        module_name=goal.lean_goal.module_name,
        theorem_name=goal.lean_goal.theorem_name,
        expected_rendered_type=goal.lean_goal.expected_rendered_type,
    )
    if audit_entry.payload != expected_audit:
        _fail("v5 Lean audit differs from the deterministic exact surface")


def _validate_base_source_collisions(
    goal: V5LeanGoal,
    base_entries: tuple[_v4._ArchiveEntry, ...],
    source_entries: tuple[_v4._ArchiveEntry, ...],
) -> None:
    base_by_path = {entry.path: entry for entry in base_entries}
    root_overlay = f"{LEAN_SOURCE_ROOT}/{goal.root_source_path}"
    if root_overlay not in base_by_path or base_by_path[root_overlay].executable:
        _fail("v5 Lean base project lacks its nonexecutable aggregate root")
    source_project_paths = tuple(
        f"{LEAN_SOURCE_ROOT}/{entry.path}" for entry in source_entries
    )
    for source_path in source_project_paths:
        for base_path in base_by_path:
            if source_path == root_overlay and base_path == root_overlay:
                continue
            if _paths_cross(source_path, base_path):
                _fail("v5 Lean source archive collides with an immutable base path")


def validate_v5_lean_source_archive(
    goal: V5LeanGoal,
    source_archive: bytes,
    *,
    base_project_archive: bytes | None = None,
) -> tuple[str, ...]:
    """Validate exact v5 source roles, bytes, modes, and optional base overlay."""

    if type(goal) is not V5LeanGoal:
        _fail("v5 source validation requires an exact V5LeanGoal")
    goal.__post_init__()
    if type(source_archive) is not bytes or sha256_digest(source_archive) != (
        goal.lean_goal.source_payload_digest
    ):
        _fail("v5 source archive differs from LeanGoal.source_payload_digest")
    source_entries = _v4._read_lean_project_archive(source_archive)
    _validate_source_entries(goal, source_entries)
    if base_project_archive is not None:
        if type(base_project_archive) is not bytes or sha256_digest(
            base_project_archive
        ) != goal.lean_goal.base_project_payload_digest:
            _fail("v5 base archive differs from LeanGoal.base_project_payload_digest")
        base_entries = _v4._read_lean_project_archive(base_project_archive)
        _validate_base_source_collisions(goal, base_entries, source_entries)
    return tuple(entry.path for entry in source_entries)


def _exact_inputs(
    envelope: ResearchNodeEnvelope,
    resolved_inputs: Mapping[str, bytes],
) -> tuple[V5LeanGoal, bytes, tuple[_v4._ArchiveEntry, ...]]:
    if type(envelope) is not ResearchNodeEnvelope:
        _fail("v5 Lean envelope has wrong type")
    envelope.__post_init__()
    required = {envelope.target_digest, *envelope.context_digests}
    if not isinstance(resolved_inputs, Mapping) or set(resolved_inputs) != required:
        _fail("v5 Lean resolved inputs differ from target and contexts")
    exact: dict[str, bytes] = {}
    for digest_value, payload in resolved_inputs.items():
        _digest(digest_value, label="v5 Lean resolved input digest")
        if type(payload) is not bytes or sha256_digest(payload) != digest_value:
            _fail("v5 Lean resolved input bytes differ from their digest")
        exact[digest_value] = payload

    goal = V5LeanGoal.from_bytes(exact[envelope.target_digest])
    lean_goal = goal.lean_goal
    expected_contexts = _expected_context_digests(goal)
    if (
        lean_goal.base_project_payload_digest == lean_goal.source_payload_digest
        or envelope.context_digests != expected_contexts
    ):
        _fail("v5 Lean archive contexts differ from the exact goal")
    base_archive = exact[lean_goal.base_project_payload_digest]
    source_archive = exact[lean_goal.source_payload_digest]
    source_entries = _v4._read_lean_project_archive(source_archive)
    base_entries = _v4._read_lean_project_archive(base_archive)
    _validate_source_entries(goal, source_entries)
    _validate_base_source_collisions(goal, base_entries, source_entries)
    for entry in source_entries:
        retained = exact.get(_expected_source_digests(goal)[entry.path])
        if retained != entry.payload:
            _fail("v5 Lean role payload differs from its independent CAS object")
    if resolved_lean_toolchain_digest(lean_goal.command) != lean_goal.toolchain_digest:
        _fail("v5 Lean command executable differs from goal.toolchain_digest")
    return goal, base_archive, source_entries


_SOURCE_DIGEST: Final[str] = sha256_digest(Path(__file__).read_bytes())
_V4_BOUNDARY_SOURCE_DIGEST: Final[str] = _v4._SOURCE_DIGEST


def deterministic_v5_lean_worker_identity() -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "archive_profile": "canonical-ustar-v5-role-bound-sources/1",
                "dependency_source_digest": _V4_BOUNDARY_SOURCE_DIGEST,
                "environment": _v4._SEALED_LEAN_ENVIRONMENT,
                "execution_profile": _V5_EXECUTION_PROFILE,
                "local_executor_authority_digest": LocalExecutor.authority_digest(),
                "profile": "proofgraph.spiders.research.v5-lean-worker/1",
                "source_digest": _SOURCE_DIGEST,
                "system_read_paths": tuple(
                    str(path)
                    for path in _v4._BoundedLeanExecutor.sealed_system_paths()
                ),
            }
        )
    )


def deterministic_v5_lean_checker_identity() -> str:
    return sha256_digest(
        canonical_json_bytes(
            {
                "capability": V5_LEAN_CHECKER_CAPABILITY,
                "dependency_source_digest": _V4_BOUNDARY_SOURCE_DIGEST,
                "environment": _v4._SEALED_LEAN_ENVIRONMENT,
                "execution_profile": _V5_EXECUTION_PROFILE,
                "local_executor_authority_digest": LocalExecutor.authority_digest(),
                "profile": "proofgraph.spiders.research.v5-lean-checker/1",
                "source_digest": _SOURCE_DIGEST,
                "system_read_paths": tuple(
                    str(path)
                    for path in _v4._BoundedLeanExecutor.sealed_system_paths()
                ),
            }
        )
    )


def _execute(
    envelope: ResearchNodeEnvelope,
    goal: V5LeanGoal,
    base_archive: bytes,
    source_entries: tuple[_v4._ArchiveEntry, ...],
):
    return _v4._execute_materialized_goal(
        executor=_v4._BoundedLeanExecutor(),
        envelope=envelope,
        goal=goal.lean_goal,
        base_archive=base_archive,
        source_entries=source_entries,
    )


class V5DeterministicLeanWorker:
    """Execute one exact leaf or five-support assembly in the v5 sandbox."""

    __slots__ = ("store", "_call_count")

    def __init__(self, store: ContentAddressedStore) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("v5 deterministic Lean worker requires a content-addressed store")
        self.store = store
        self._call_count = 0

    @property
    def call_count(self) -> int:
        return self._call_count

    def __call__(self, envelope: ResearchNodeEnvelope) -> tuple[tuple[str, bytes], ...]:
        required = {envelope.target_digest, *envelope.context_digests}
        resolved = {digest: self.store.get(digest) for digest in required}
        goal, base_archive, source_entries = _exact_inputs(envelope, resolved)
        execution = _execute(envelope, goal, base_archive, source_entries)
        observation = _v4._build_observation(
            goal.lean_goal,
            execution,
            source_entries,
        )
        self._call_count += 1
        return (
            (LEAN_CHECK_OBSERVATION_MEDIA_TYPE, observation.to_bytes()),
            (LEAN_STDOUT_MEDIA_TYPE, execution.stdout),
            (LEAN_STDERR_MEDIA_TYPE, execution.stderr),
        )


def is_exact_v5_transient_lean_submission(
    envelope: ResearchNodeEnvelope,
    submission: ResearchSubmission,
    resolved_inputs: Mapping[str, bytes],
) -> bool:
    """Recognize the exact host thread-creation crash at the v5 boundary."""

    try:
        envelope.__post_init__()
        submission.require_for(envelope)
        if (
            submission.worker_identity_digest
            != deterministic_v5_lean_worker_identity()
            or tuple(output.media_type for output in submission.outputs)
            != (
                LEAN_CHECK_OBSERVATION_MEDIA_TYPE,
                LEAN_STDOUT_MEDIA_TYPE,
                LEAN_STDERR_MEDIA_TYPE,
            )
        ):
            return False
        observation_blob, stdout_blob, stderr_blob = submission.outputs
        goal, _base, source_entries = _exact_inputs(envelope, resolved_inputs)
        observation = LeanCheckObservation.from_bytes(observation_blob.payload)
        observation.require_for(goal.lean_goal)
        facts = _v4._audit_facts(
            goal.lean_goal,
            source_entries,
            stdout_blob.payload,
            stderr_blob.payload,
        )
        diagnostic = _v4._diagnostic_payload(
            stdout_blob.payload,
            stderr_blob.payload,
        )
        if (
            observation.stdout_digest != stdout_blob.payload_digest
            or observation.stdout_size_bytes != stdout_blob.size_bytes
            or observation.stderr_digest != stderr_blob.payload_digest
            or observation.stderr_size_bytes != stderr_blob.size_bytes
            or observation.diagnostic_digest != sha256_digest(diagnostic)
            or observation.diagnostic_size_bytes != len(diagnostic)
            or observation.reported_theorem_types != facts.theorem_types
            or observation.reported_axiom_surfaces != facts.axiom_surfaces
            or observation.escape_hatch_tokens != facts.escape_tokens
            or observation.escape_hatches_absent != (not facts.escape_tokens)
            or observation.wall_time_ms > envelope.budget.max_wall_time_ms + 1_000
        ):
            return False
        return is_transient_lean_process_failure(
            observation,
            stdout_blob.payload,
            stderr_blob.payload,
        )
    except Exception:
        return False


class V5DeterministicLeanChecker:
    """Audit submitted bytes and independently replay one v5 Lean action."""

    interface_version = "research.checker/1"
    capability = V5_LEAN_CHECKER_CAPABILITY

    @staticmethod
    def _invalid(reason: str) -> RawResearchCheckOutcome:
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.INVALID_CANDIDATE,
            (),
            (reason,),
        )

    @staticmethod
    def _stable(observation: LeanCheckObservation) -> tuple[object, ...]:
        return _v4.DeterministicLeanChecker._stable_replay_semantics(observation)

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            envelope.__post_init__()
            submission.require_for(envelope)
        except Exception:
            return self._invalid("v5-lean-submission-malformed")
        if (
            submission.worker_identity_digest
            != deterministic_v5_lean_worker_identity()
        ):
            return self._invalid("v5-lean-worker-binding-mismatch")
        if tuple(output.media_type for output in submission.outputs) != (
            LEAN_CHECK_OBSERVATION_MEDIA_TYPE,
            LEAN_STDOUT_MEDIA_TYPE,
            LEAN_STDERR_MEDIA_TYPE,
        ):
            return self._invalid("v5-lean-output-shape-mismatch")

        observation_blob, stdout_blob, stderr_blob = submission.outputs
        try:
            goal, base_archive, source_entries = _exact_inputs(
                envelope,
                resolved_inputs,
            )
            lean_goal = goal.lean_goal
            observation = LeanCheckObservation.from_bytes(observation_blob.payload)
            observation.require_for(lean_goal)
            if (
                len(stdout_blob.payload) > LEAN_TOOL_MAX_STREAM_BYTES
                or len(stderr_blob.payload) > LEAN_TOOL_MAX_STREAM_BYTES
            ):
                _fail("submitted v5 Lean stream exceeds its cap")
            facts = _v4._audit_facts(
                lean_goal,
                source_entries,
                stdout_blob.payload,
                stderr_blob.payload,
            )
            diagnostic = _v4._diagnostic_payload(
                stdout_blob.payload,
                stderr_blob.payload,
            )
            if (
                observation.stdout_digest != stdout_blob.payload_digest
                or observation.stdout_size_bytes != stdout_blob.size_bytes
                or observation.stderr_digest != stderr_blob.payload_digest
                or observation.stderr_size_bytes != stderr_blob.size_bytes
                or observation.diagnostic_digest != sha256_digest(diagnostic)
                or observation.diagnostic_size_bytes != len(diagnostic)
                or observation.reported_theorem_types != facts.theorem_types
                or observation.reported_axiom_surfaces != facts.axiom_surfaces
                or observation.escape_hatch_tokens != facts.escape_tokens
                or observation.escape_hatches_absent != (not facts.escape_tokens)
                or observation.wall_time_ms > envelope.budget.max_wall_time_ms + 1_000
            ):
                _fail("submitted v5 Lean observation differs from checked bytes")
            expected_result = (
                "timeout"
                if observation.raw_exit_status == "timed_out"
                else (
                    "compile_error"
                    if observation.raw_exit_status == "failed"
                    else ("pass" if facts.exact_for(lean_goal) else "partial")
                )
            )
            if observation.result != expected_result:
                _fail("submitted v5 Lean result differs from checked facts")
            transient = is_transient_lean_process_failure(
                observation,
                stdout_blob.payload,
                stderr_blob.payload,
            )
            replay = _execute(envelope, goal, base_archive, source_entries)
            replay_observation = _v4._build_observation(
                lean_goal,
                replay,
                source_entries,
            )
            replay_observation.require_for(lean_goal)
            if self._stable(observation) != self._stable(
                replay_observation
            ) and not transient:
                _fail("submitted v5 Lean result diverged on independent replay")
        except Exception:
            return self._invalid("v5-lean-output-invalid")

        checked = tuple(sorted({output.payload_digest for output in submission.outputs}))
        if transient:
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INCONCLUSIVE,
                checked,
                (LEAN_TRANSIENT_PROCESS_FAILURE_REASON,),
            )
        if observation.result == "pass":
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.VALID_CANDIDATE,
                checked,
                ("v5-lean-goal-exact-pass",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.INCONCLUSIVE,
            checked,
            (f"v5-lean-goal-{observation.result.replace('_', '-')}",),
        )


_V5_LEAN_SANDBOX_POLICY_DIGEST: Final[str] = sha256_digest(
    canonical_json_bytes(
        {
            "archive_max_bytes": LEAN_ARCHIVE_MAX_BYTES,
            "assembly_support_count": V5_LEAN_ASSEMBLY_SUPPORT_COUNT,
            "dependency_source_digest": _V4_BOUNDARY_SOURCE_DIGEST,
            "environment": _v4._SEALED_LEAN_ENVIRONMENT,
            "execution_profile": _V5_EXECUTION_PROFILE,
            "leaf_max_support_count": V5_LEAN_LEAF_MAX_SUPPORT_COUNT,
            "local_executor_authority_digest": LocalExecutor.authority_digest(),
            "network": "disabled",
            "profile": "proofgraph.spiders.research.v5-lean-tool-policy/3",
            "root_source_path": V5_LEAN_ROOT_SOURCE_PATH,
            "stderr_max_bytes": LEAN_TOOL_MAX_STREAM_BYTES,
            "stdout_max_bytes": LEAN_TOOL_MAX_STREAM_BYTES,
            "system_read_paths": tuple(
                str(path)
                for path in _v4._BoundedLeanExecutor.sealed_system_paths()
            ),
        }
    )
)


def build_v5_lean_check_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    goal: V5LeanGoal,
    max_wall_time_ms: int = 120_000,
    max_peak_memory_bytes: int = 8 * 1024 * 1024 * 1024,
) -> ProposedResearchAction:
    """Build the canonical action for one retained v5 goal contract."""

    if type(goal) is not V5LeanGoal:
        _fail("v5 Lean action goal has wrong type")
    goal.__post_init__()
    _digest(frontier_digest, label="v5 Lean frontier digest")
    lean_goal = goal.lean_goal
    if lean_goal.base_project_payload_digest == lean_goal.source_payload_digest:
        _fail("v5 Lean base and source archive identities must differ")
    if resolved_lean_toolchain_digest(lean_goal.command) != lean_goal.toolchain_digest:
        _fail("v5 Lean goal toolchain differs from its resolved executable")
    goal_blob = ResearchOutputBlob.capture(V5_LEAN_GOAL_MEDIA_TYPE, goal.to_bytes())
    envelope = ResearchNodeEnvelope(
        node_id=f"spider-v5-lean-check-{goal.payload_digest[7:19]}",
        frontier_digest=frontier_digest,
        target_digest=goal.payload_digest,
        context_digests=tuple(
            _expected_context_digests(goal)
        ),
        instruction=(
            "Materialize the exact v5 base and role-bound source archives; "
            "overlay only the aggregate root, candidate, deterministic audit, "
            "and the contract's exact support modules; run only LeanGoal.command "
            "in the disabled-network sandbox; return the canonical observation "
            "followed by bounded raw streams."
        ),
        budget=ResearchResourceBudget(
            max_output_blobs=3,
            max_output_blob_bytes=MAX_OUTPUT_BLOB_BYTES,
            max_total_output_bytes=3 * MAX_OUTPUT_BLOB_BYTES,
            max_wall_time_ms=max_wall_time_ms,
            max_peak_memory_bytes=max_peak_memory_bytes,
            max_tool_calls=1,
            max_network_requests=0,
        ),
        tool_policy=ResearchToolPolicy(
            _V5_LEAN_SANDBOX_POLICY_DIGEST,
            (V5_LEAN_TOOL_ID,),
        ),
        network_policy=ResearchNetworkPolicy(),
    )
    binding = ResearchActionBinding(
        node_envelope_digest=envelope.payload_digest,
        adapter_id=adapter_id,
        action_kind=V5_LEAN_CHECK_ACTION_KIND,
        strategy_id="deterministic-v5-multimodule-lean-check-v1",
        worker_identity_digest=deterministic_v5_lean_worker_identity(),
        checker_capability=V5_LEAN_CHECKER_CAPABILITY,
        checker_identity_digest=deterministic_v5_lean_checker_identity(),
    ).with_digest()
    return ProposedResearchAction(binding, envelope, (goal_blob,))


def reconstruct_v5_lean_check_action_from_cas(
    *,
    store: ContentAddressedStore,
    adapter_id: str,
    frontier_digest: str,
    goal_payload_digest: str,
    max_wall_time_ms: int = 120_000,
    max_peak_memory_bytes: int = 8 * 1024 * 1024 * 1024,
) -> ProposedResearchAction:
    """Rebuild and validate an action using only immutable CAS objects.

    The returned proposal intentionally carries no ``new_input_blobs``: its
    goal, project, candidate, audit, root, and support modules have all already
    been reconstructed and checked from the configured store.
    """

    if not isinstance(store, ContentAddressedStore):
        _fail("v5 Lean CAS reconstruction requires a content-addressed store")
    _digest(goal_payload_digest, label="v5 Lean goal payload digest")
    try:
        goal_payload = store.get(goal_payload_digest)
    except Exception as exc:
        raise V5LeanBoundaryError("v5 Lean goal is absent from CAS") from exc
    if sha256_digest(goal_payload) != goal_payload_digest:
        _fail("v5 Lean CAS returned substituted goal bytes")
    goal = V5LeanGoal.from_bytes(goal_payload)
    canonical = build_v5_lean_check_action(
        adapter_id=adapter_id,
        frontier_digest=frontier_digest,
        goal=goal,
        max_wall_time_ms=max_wall_time_ms,
        max_peak_memory_bytes=max_peak_memory_bytes,
    )
    required = {
        canonical.envelope.target_digest,
        *canonical.envelope.context_digests,
    }
    try:
        resolved = {digest: store.get(digest) for digest in required}
    except Exception as exc:
        raise V5LeanBoundaryError(
            "v5 Lean reconstruction input is absent from CAS"
        ) from exc
    _exact_inputs(canonical.envelope, resolved)
    return ProposedResearchAction(canonical.binding, canonical.envelope)


def _process_peak_memory_bytes() -> int:
    usage = resource.getrusage(resource.RUSAGE_SELF)
    return max(0, int(usage.ru_maxrss)) * 1024


class V5DeterministicLeanAttemptExecutor:
    """ResearchAttemptExecutor for exact v5 leaf and assembly actions."""

    interface_version = "proofgraph.spiders.research.v5-lean-attempt-executor/1"
    __slots__ = (
        "_checker",
        "_monotonic_ns",
        "_peak_memory_bytes",
        "_worker",
        "store",
    )

    def __init__(
        self,
        store: ContentAddressedStore,
        *,
        monotonic_ns: Callable[[], int] = time.monotonic_ns,
        peak_memory_bytes: Callable[[], int] = _process_peak_memory_bytes,
    ) -> None:
        if not isinstance(store, ContentAddressedStore):
            _fail("v5 Lean attempt executor requires a content-addressed store")
        if not callable(monotonic_ns) or not callable(peak_memory_bytes):
            _fail("v5 Lean telemetry providers must be callable")
        self.store = store
        self._worker = V5DeterministicLeanWorker(store)
        self._checker = V5DeterministicLeanChecker()
        self._monotonic_ns = monotonic_ns
        self._peak_memory_bytes = peak_memory_bytes

    def _require_exact_action(
        self,
        action: ProposedResearchAction,
        resolved_inputs: dict[str, bytes],
    ) -> None:
        if type(self._worker) is not V5DeterministicLeanWorker or type(
            self._checker
        ) is not V5DeterministicLeanChecker:
            _fail("v5 Lean worker or checker implementation was substituted")
        if type(action) is not ProposedResearchAction:
            _fail("v5 Lean attempt action has wrong type")
        action.__post_init__()
        if type(resolved_inputs) is not dict:
            _fail("v5 Lean attempt resolved inputs must be an exact dictionary")
        goal, _base, _sources = _exact_inputs(action.envelope, resolved_inputs)
        expected = build_v5_lean_check_action(
            adapter_id=action.binding.adapter_id,
            frontier_digest=action.envelope.frontier_digest,
            goal=goal,
            max_wall_time_ms=action.envelope.budget.max_wall_time_ms,
            max_peak_memory_bytes=action.envelope.budget.max_peak_memory_bytes,
        )
        if (
            action.binding != expected.binding
            or action.envelope != expected.envelope
            or action.new_input_blobs not in ((), expected.new_input_blobs)
        ):
            _fail("v5 Lean action differs from its exact boundary binding")
        for digest_value, payload in resolved_inputs.items():
            try:
                retained = self.store.get(digest_value)
            except Exception as exc:
                raise V5LeanBoundaryError(
                    "v5 Lean attempt input is absent from its configured store"
                ) from exc
            if retained != payload:
                _fail("v5 Lean store bytes differ from resolved inputs")

    def _telemetry(
        self,
        action: ProposedResearchAction,
        *,
        started_ns: int,
        outcome: str,
        submission_digest: str | None,
        diagnostic: str,
    ) -> ResearchNodeTelemetry:
        measurement_diagnostic = ""
        try:
            ended_ns = self._monotonic_ns()
            peak = self._peak_memory_bytes()
            if type(ended_ns) is not int or type(peak) is not int or peak < 0:
                raise ValueError("telemetry provider returned an invalid value")
            wall_time_ms = (max(0, ended_ns - started_ns) + 999_999) // 1_000_000
            budget = action.envelope.budget
            measured = (
                wall_time_ms <= budget.max_wall_time_ms
                and peak <= budget.max_peak_memory_bytes
                and 1 <= budget.max_tool_calls
            )
        except Exception as exc:
            measured = False
            wall_time_ms = 0
            peak = 0
            measurement_diagnostic = f"telemetry-unavailable:{type(exc).__name__}"
        if measured:
            measurement_state = "measured"
            counters: tuple[int | None, int | None, int | None, int | None] = (
                wall_time_ms,
                peak,
                1,
                0,
            )
        else:
            measurement_state = "unmeasured_external_import"
            counters = (None, None, None, None)
            if not measurement_diagnostic:
                measurement_diagnostic = "telemetry-outside-node-budget"
        if measurement_diagnostic:
            diagnostic = ";".join(
                item for item in (diagnostic, measurement_diagnostic) if item
            )
        wall, peak_value, tools, network = counters
        return ResearchNodeTelemetry(
            action.envelope.payload_digest,
            action.binding.worker_identity_digest,
            outcome,
            submission_digest,
            diagnostic,
            measurement_state,
            wall,
            peak_value,
            tools,
            network,
        )

    def execute(
        self,
        action: ProposedResearchAction,
        resolved_inputs: dict[str, bytes],
    ) -> CheckedResearchAttempt:
        self._require_exact_action(action, resolved_inputs)
        started_ns = self._monotonic_ns()
        if type(started_ns) is not int:
            _fail("v5 Lean monotonic clock returned a non-integer")
        try:
            outputs = self._worker(action.envelope)
            submission = wrap_worker_outputs(
                action.envelope,
                deterministic_v5_lean_worker_identity(),
                outputs,
            )
        except Exception as exc:
            telemetry = self._telemetry(
                action,
                started_ns=started_ns,
                outcome="failed",
                submission_digest=None,
                diagnostic=f"v5-lean-worker-failed:{type(exc).__name__}",
            )
            return CheckedResearchAttempt(action, None, telemetry, None)
        try:
            raw_check = self._checker.check(
                action.envelope,
                submission,
                resolved_inputs,
            )
            check_result = bind_check_outcome(action, submission, raw_check)
            diagnostic = ""
        except Exception as exc:
            check_result = None
            diagnostic = f"v5-lean-checker-failed:{type(exc).__name__}"
        telemetry = self._telemetry(
            action,
            started_ns=started_ns,
            outcome="submitted",
            submission_digest=submission.payload_digest,
            diagnostic=diagnostic,
        )
        return CheckedResearchAttempt(action, submission, telemetry, check_result)


__all__ = [
    "LEAN_EXACT_TYPE_AUDIT_MARKER",
    "LEAN_PROJECT_ARCHIVE_MEDIA_TYPE",
    "LEAN_SOURCE_ARCHIVE_MEDIA_TYPE",
    "LEAN_SOURCE_ROOT",
    "LEAN_STDERR_MEDIA_TYPE",
    "LEAN_STDOUT_MEDIA_TYPE",
    "PINNED_LEAN_PRODUCTION_COMMAND",
    "V5_LEAN_ASSEMBLY_KIND",
    "V5_LEAN_ASSEMBLY_SUPPORT_COUNT",
    "V5_LEAN_CHECK_ACTION_KIND",
    "V5_LEAN_CHECKER_CAPABILITY",
    "V5_LEAN_GOAL_MEDIA_TYPE",
    "V5_LEAN_GOAL_TYPE",
    "V5_LEAN_LEAF_KIND",
    "V5_LEAN_LEAF_MAX_SUPPORT_COUNT",
    "V5_LEAN_ROOT_SOURCE_PATH",
    "V5_LEAN_TOOL_ID",
    "V5DeterministicLeanAttemptExecutor",
    "V5DeterministicLeanChecker",
    "V5DeterministicLeanWorker",
    "V5LeanBoundaryError",
    "V5LeanGoal",
    "build_deterministic_lean_audit_source",
    "build_lean_project_archive",
    "build_lean_source_archive",
    "build_v5_lean_check_action",
    "build_v5_lean_root_source",
    "deterministic_v5_lean_checker_identity",
    "deterministic_v5_lean_worker_identity",
    "extract_lean_project_archive",
    "is_exact_v5_transient_lean_submission",
    "reconstruct_v5_lean_check_action_from_cas",
    "resolved_lean_toolchain_digest",
    "validate_v5_lean_source_archive",
]
