"""Research action wrapper for the narrow cubic 3DC Lean boundary."""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Final

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.research import (
    ResearchNetworkPolicy,
    ResearchNodeEnvelope,
    ResearchOutputBlob,
    ResearchResourceBudget,
    ResearchSubmission,
    ResearchToolPolicy,
)
from proofgraph.storage import ContentAddressedStore
from proofgraph_research.models import (
    ProposedResearchAction,
    RawResearchCheckOutcome,
    ResearchActionBinding,
    ResearchCheckVerdict,
)

from .lean import (
    CUBIC3DC_ASSEMBLY_GOAL_KIND,
    CUBIC3DC_LEAF_GOAL_KIND,
    Cubic3DCCheckedLeafReceipt,
    Cubic3DCLeanChecker,
    Cubic3DCLeanExecutor,
    Cubic3DCLeanGoal,
    Cubic3DCLeanObservation,
    checked_leaf_receipt,
    cubic3dc_lean_checker_identity,
    cubic3dc_lean_executor_identity,
)
from .problem import (
    Cubic3DCProblemPackage,
    default_cubic3dc_problem_package,
)


class Cubic3DCLeanComponentError(ValueError):
    """A research action differs from the exact cubic Lean replay route."""


LEAN_LEAF_ACTION_KIND: Final[str] = "check-cubic3dc-lean-leaf"
LEAN_ASSEMBLY_ACTION_KIND: Final[str] = "check-cubic3dc-lean-assembly"
LEAN_ACTION_KINDS: Final[frozenset[str]] = frozenset(
    {LEAN_LEAF_ACTION_KIND, LEAN_ASSEMBLY_ACTION_KIND}
)
LEAN_GOAL_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.cubic3dc-lean-goal+json"
)
LEAN_OBSERVATION_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.cubic3dc-lean-observation+json"
)
LEAN_CHECKED_LEAF_RECEIPT_MEDIA_TYPE: Final[str] = (
    "application/vnd.proofgraph.cubic3dc-checked-leaf-receipt+json"
)

_CAPABILITIES: Final[Mapping[str, str]] = {
    LEAN_LEAF_ACTION_KIND: "check-cubic3dc-lean-leaf-exact-replay",
    LEAN_ASSEMBLY_ACTION_KIND: "check-cubic3dc-lean-assembly-exact-replay",
}
_SOURCE_DIGEST: Final[str] = sha256_digest(Path(__file__).read_bytes())
_SANDBOX_POLICY_DIGEST: Final[str] = sha256_digest(
    canonical_json_bytes(
        {
            "caller_environment": "rejected",
            "command": "sealed-pinned-lake-build",
            "lean_num_threads": "1",
            "network": "disabled",
            "profile": "proofgraph.cubic3dc.research/lean-action-sandbox@1",
            "tools": [],
        }
    )
)


def _fail(message: str) -> None:
    raise Cubic3DCLeanComponentError(message)


def _problem_package(
    value: Cubic3DCProblemPackage | None = None,
) -> Cubic3DCProblemPackage:
    selected = default_cubic3dc_problem_package() if value is None else value
    if type(selected) is not Cubic3DCProblemPackage:
        _fail("cubic Lean component requires an exact problem package")
    selected.__post_init__()
    return selected


def _action_kind_for_goal(goal: Cubic3DCLeanGoal) -> str:
    if type(goal) is not Cubic3DCLeanGoal:
        _fail("cubic Lean action requires an exact goal")
    goal.__post_init__()
    if goal.goal_kind == CUBIC3DC_LEAF_GOAL_KIND:
        return LEAN_LEAF_ACTION_KIND
    if goal.goal_kind == CUBIC3DC_ASSEMBLY_GOAL_KIND:
        return LEAN_ASSEMBLY_ACTION_KIND
    _fail("cubic Lean goal has no research action kind")


def cubic3dc_lean_worker_identity(
    action_kind: str,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> str:
    if action_kind not in LEAN_ACTION_KINDS:
        _fail("cubic Lean worker action kind is unsupported")
    package = _problem_package(problem_package)
    return sha256_digest(
        canonical_json_bytes(
            {
                "action_kind": action_kind,
                "boundary_executor_identity": cubic3dc_lean_executor_identity(
                    package
                ),
                "manifest_payload_digest": package.manifest_payload_digest,
                "problem_package_identity_digest": (
                    package.package_identity_digest
                ),
                "component_source_digest": _SOURCE_DIGEST,
                "profile": "proofgraph.cubic3dc.research/lean-worker@1",
            }
        )
    )


def cubic3dc_lean_research_checker_identity(
    action_kind: str,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> str:
    if action_kind not in LEAN_ACTION_KINDS:
        _fail("cubic Lean checker action kind is unsupported")
    package = _problem_package(problem_package)
    return sha256_digest(
        canonical_json_bytes(
            {
                "action_kind": action_kind,
                "boundary_checker_identity": cubic3dc_lean_checker_identity(
                    package
                ),
                "capability": _CAPABILITIES[action_kind],
                "component_source_digest": _SOURCE_DIGEST,
                "profile": "proofgraph.cubic3dc.research/lean-checker@1",
                "problem_package_identity_digest": (
                    package.package_identity_digest
                ),
                "worker_identity_digest": cubic3dc_lean_worker_identity(
                    action_kind, package
                ),
            }
        )
    )


def goal_context_digests(goal: Cubic3DCLeanGoal) -> tuple[str, ...]:
    """Return every ordinary CAS byte on which an exact goal depends."""

    goal.__post_init__()
    values = {
        goal.base_project_payload_digest,
        goal.candidate_source_payload_digest,
        goal.source_archive_payload_digest,
        *goal.support_source_payload_digests,
        *goal.support_goal_payload_digests,
        *goal.support_observation_payload_digests,
        *goal.support_receipt_payload_digests,
    }
    if goal.certificate_payload_digest is not None:
        values.add(goal.certificate_payload_digest)
    return tuple(sorted(values))


def build_cubic3dc_lean_action(
    *,
    adapter_id: str,
    frontier_digest: str,
    goal: Cubic3DCLeanGoal,
    problem_package: Cubic3DCProblemPackage | None = None,
) -> ProposedResearchAction:
    """Build one network-free action over an already retained exact goal."""

    package = _problem_package(problem_package)
    action_kind = _action_kind_for_goal(goal)
    if goal.problem_package_identity_digest != package.package_identity_digest:
        _fail("cubic Lean action goal is bound to another problem package")
    contexts = goal_context_digests(goal)
    envelope = ResearchNodeEnvelope(
        node_id=(
            "cubic3dc-lean-"
            f"{goal.goal_kind}-{goal.payload_digest.removeprefix('sha256:')[:12]}"
        ),
        frontier_digest=frontier_digest,
        target_digest=goal.payload_digest,
        context_digests=contexts,
        instruction=(
            "Compile and independently replay the exact digest-bound cubic "
            f"3-decomposition {goal.goal_kind} Lean goal."
        ),
        budget=ResearchResourceBudget(
            max_output_blobs=(2 if action_kind == LEAN_LEAF_ACTION_KIND else 1),
            max_output_blob_bytes=512 * 1024,
            max_total_output_bytes=1024 * 1024,
            max_wall_time_ms=600_000,
            max_peak_memory_bytes=12 * 1024 * 1024 * 1024,
            max_tool_calls=0,
            max_network_requests=0,
        ),
        tool_policy=ResearchToolPolicy(_SANDBOX_POLICY_DIGEST),
        network_policy=ResearchNetworkPolicy(),
    )
    binding = ResearchActionBinding(
        node_envelope_digest=envelope.payload_digest,
        adapter_id=adapter_id,
        action_kind=action_kind,
        strategy_id=f"sealed-exact-cubic3dc-{goal.goal_kind}-v1",
        worker_identity_digest=cubic3dc_lean_worker_identity(
            action_kind, package
        ),
        checker_capability=_CAPABILITIES[action_kind],
        checker_identity_digest=cubic3dc_lean_research_checker_identity(
            action_kind, package
        ),
    ).with_digest()
    return ProposedResearchAction(
        binding,
        envelope,
        (ResearchOutputBlob.capture(LEAN_GOAL_MEDIA_TYPE, goal.to_bytes()),),
    )


def _resolved_goal(
    envelope: ResearchNodeEnvelope,
    resolved_inputs: Mapping[str, bytes],
    problem_package: Cubic3DCProblemPackage | None = None,
) -> Cubic3DCLeanGoal:
    package = _problem_package(problem_package)
    if type(envelope) is not ResearchNodeEnvelope:
        _fail("cubic Lean envelope has wrong type")
    envelope.__post_init__()
    required = {envelope.target_digest, *envelope.context_digests}
    if not isinstance(resolved_inputs, Mapping) or set(resolved_inputs) != required:
        _fail("cubic Lean resolved inputs differ from the exact envelope")
    for digest_value, payload in resolved_inputs.items():
        if type(payload) is not bytes or sha256_digest(payload) != digest_value:
            _fail("cubic Lean resolved input differs from its digest")
    goal = Cubic3DCLeanGoal.from_bytes(resolved_inputs[envelope.target_digest])
    if goal.payload_digest != envelope.target_digest:
        _fail("cubic Lean target goal identity changed")
    if goal.problem_package_identity_digest != package.package_identity_digest:
        _fail("cubic Lean target goal belongs to another problem package")
    if envelope.context_digests != goal_context_digests(goal):
        _fail("cubic Lean action contexts differ from its goal dependencies")
    return goal


class Cubic3DCLeanResearchWorker:
    """Run the sealed executor and emit a receipt for each passing leaf."""

    interface_version = "research.worker/1"

    def __init__(
        self,
        action_kind: str,
        store: ContentAddressedStore,
        problem_package: Cubic3DCProblemPackage | None = None,
    ) -> None:
        if action_kind not in LEAN_ACTION_KINDS:
            _fail("cubic Lean worker action kind is unsupported")
        if not isinstance(store, ContentAddressedStore):
            _fail("cubic Lean worker requires a content-addressed store")
        self.action_kind = action_kind
        self.problem_package = _problem_package(problem_package)
        self.store = store
        self.worker_identity_digest = cubic3dc_lean_worker_identity(
            action_kind, self.problem_package
        )
        self.executor = Cubic3DCLeanExecutor(
            store, problem_package=self.problem_package
        )

    def __call__(
        self, envelope: ResearchNodeEnvelope
    ) -> tuple[tuple[str, bytes], ...]:
        resolved = {
            digest_value: self.store.get(digest_value)
            for digest_value in {
                envelope.target_digest,
                *envelope.context_digests,
            }
        }
        goal = _resolved_goal(
            envelope, resolved, self.problem_package
        )
        if _action_kind_for_goal(goal) != self.action_kind:
            _fail("cubic Lean worker was routed another goal kind")
        observation = self.executor.execute(goal)
        outputs: list[tuple[str, bytes]] = [
            (LEAN_OBSERVATION_MEDIA_TYPE, observation.to_bytes())
        ]
        if self.action_kind == LEAN_LEAF_ACTION_KIND:
            receipt = checked_leaf_receipt(self.store, goal, observation)
            outputs.append(
                (LEAN_CHECKED_LEAF_RECEIPT_MEDIA_TYPE, receipt.to_bytes())
            )
        return tuple(outputs)


class Cubic3DCLeanResearchChecker:
    """Independently replay the submitted goal and bind its exact outputs."""

    interface_version = "research.checker/1"

    def __init__(
        self,
        action_kind: str,
        store: ContentAddressedStore,
        problem_package: Cubic3DCProblemPackage | None = None,
    ) -> None:
        if action_kind not in LEAN_ACTION_KINDS:
            _fail("cubic Lean checker action kind is unsupported")
        if not isinstance(store, ContentAddressedStore):
            _fail("cubic Lean checker requires a content-addressed store")
        self.action_kind = action_kind
        self.problem_package = _problem_package(problem_package)
        self.store = store
        self.capability = _CAPABILITIES[action_kind]
        self.expected_worker_identity_digest = cubic3dc_lean_worker_identity(
            action_kind, self.problem_package
        )
        self.checker_identity_digest = cubic3dc_lean_research_checker_identity(
            action_kind, self.problem_package
        )
        self.checker = Cubic3DCLeanChecker(
            store, problem_package=self.problem_package
        )

    def check(
        self,
        envelope: ResearchNodeEnvelope,
        submission: ResearchSubmission,
        resolved_inputs: Mapping[str, bytes],
    ) -> RawResearchCheckOutcome:
        try:
            submission.require_for(envelope)
            goal = _resolved_goal(
                envelope, resolved_inputs, self.problem_package
            )
            if (
                _action_kind_for_goal(goal) != self.action_kind
                or submission.worker_identity_digest
                != self.expected_worker_identity_digest
            ):
                _fail("cubic Lean submission routing changed")
            expected_count = 2 if self.action_kind == LEAN_LEAF_ACTION_KIND else 1
            if len(submission.outputs) != expected_count:
                _fail("cubic Lean submission output count changed")
            observation_output = submission.outputs[0]
            if observation_output.media_type != LEAN_OBSERVATION_MEDIA_TYPE:
                _fail("cubic Lean observation media type changed")
            submitted_observation = Cubic3DCLeanObservation.from_bytes(
                observation_output.payload
            )
            checked_observation = self.checker.check(goal, submitted_observation)
            if checked_observation.result != "pass":
                _fail("cubic Lean independent replay did not pass")
            checked = [observation_output.payload_digest]
            if self.action_kind == LEAN_LEAF_ACTION_KIND:
                receipt_output = submission.outputs[1]
                if (
                    receipt_output.media_type
                    != LEAN_CHECKED_LEAF_RECEIPT_MEDIA_TYPE
                ):
                    _fail("cubic Lean receipt media type changed")
                receipt = Cubic3DCCheckedLeafReceipt.from_bytes(
                    receipt_output.payload
                )
                receipt.require_for(goal, submitted_observation)
                checked.append(receipt_output.payload_digest)
        except Exception:
            return RawResearchCheckOutcome(
                ResearchCheckVerdict.INVALID_CANDIDATE,
                (),
                ("cubic3dc-lean-exact-replay-invalid",),
            )
        return RawResearchCheckOutcome(
            ResearchCheckVerdict.VALID_CANDIDATE,
            tuple(sorted(checked)),
            ("cubic3dc-lean-exact-replay-pass",),
        )


__all__ = [
    "LEAN_ACTION_KINDS",
    "LEAN_ASSEMBLY_ACTION_KIND",
    "LEAN_CHECKED_LEAF_RECEIPT_MEDIA_TYPE",
    "LEAN_GOAL_MEDIA_TYPE",
    "LEAN_LEAF_ACTION_KIND",
    "LEAN_OBSERVATION_MEDIA_TYPE",
    "Cubic3DCLeanComponentError",
    "Cubic3DCLeanResearchChecker",
    "Cubic3DCLeanResearchWorker",
    "build_cubic3dc_lean_action",
    "cubic3dc_lean_research_checker_identity",
    "cubic3dc_lean_worker_identity",
    "goal_context_digests",
]
