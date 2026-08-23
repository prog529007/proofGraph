"""Live Codex executor composition for decomposed FourTwos v5 actions.

The deployment boundary, credential handling, bubblewrap policy, and manifest
remain the already inspected Spider live configuration.  Only action recovery
and role checking are versioned here, so a v5 executor cannot accidentally
accept a retained v4 target (or vice versa).
"""

from __future__ import annotations

from typing import Final

from proofgraph.canonical import sha256_digest
from proofgraph.storage import ContentAddressedStore
from proofgraph_research.codex_executor import CodexCliResearchExecutor
from proofgraph_research.codex_worker import CodexCliResearchWorker
from proofgraph_research.models import ProposedResearchAction

from .end_to_end_live import (
    SpiderLiveCodexBoundaryConfig,
    SpiderLiveCodexBoundaryError,
    SpiderLiveCodexBoundaryManifest,
    SpiderLiveCodexExecutorFactory,
)
from .end_to_end_v5_codex import (
    FOUR_TWOS_V5_CODEX_TASK_MEDIA_TYPE,
    FourTwosV5CodexRoleChecker,
    FourTwosV5CodexRoleTask,
    build_four_twos_v5_codex_role_action,
    four_twos_v5_codex_checker_identity,
    four_twos_v5_codex_output_role_specs,
)


class FourTwosV5LiveCodexBoundaryError(SpiderLiveCodexBoundaryError):
    """A live v5 Codex action does not match its deployment or task bytes."""


FOUR_TWOS_V5_LIVE_CODEX_FACTORY_PROFILE: Final[str] = (
    "proofgraph.spiders.research.four-twos-v5-live-codex-factory/1"
)


def _fail(message: str) -> None:
    raise FourTwosV5LiveCodexBoundaryError(message)


class FourTwosV5LiveCodexExecutorFactory(SpiderLiveCodexExecutorFactory):
    """Build an action-specific live executor for one exact v5 obligation."""

    @staticmethod
    def _v5_task_for_action(
        action: ProposedResearchAction,
        inputs: dict[str, bytes],
    ) -> FourTwosV5CodexRoleTask:
        try:
            task = FourTwosV5CodexRoleTask.from_bytes(
                inputs[action.envelope.target_digest]
            )
            expected = build_four_twos_v5_codex_role_action(
                adapter_id=task.adapter_id,
                role=task.role,
                model=task.model,
                obligation_spec=task.obligation_spec,
                frontier_digest=action.envelope.frontier_digest,
                snapshot_payload_digest=task.snapshot_payload_digest,
                subject_payload_digest=task.subject_payload_digest,
                context_payload_digests=task.context_payload_digests,
                repair_round=task.repair_round,
                max_wall_time_ms=action.envelope.budget.max_wall_time_ms,
                max_tool_calls=action.envelope.budget.max_tool_calls,
                max_network_requests=action.envelope.budget.max_network_requests,
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise FourTwosV5LiveCodexBoundaryError(
                "live v5 Codex target is not a canonical obligation task"
            ) from exc
        if (
            action.binding != expected.binding
            or action.envelope != expected.envelope
            or action.new_input_blobs not in ((), expected.new_input_blobs)
            or len(expected.new_input_blobs) != 1
            or expected.new_input_blobs[0].media_type
            != FOUR_TWOS_V5_CODEX_TASK_MEDIA_TYPE
        ):
            _fail("live v5 Codex action differs from its canonical binding")
        return task

    def __call__(
        self,
        action: ProposedResearchAction,
        store: ContentAddressedStore,
    ) -> CodexCliResearchExecutor:
        if type(action) is not ProposedResearchAction:
            _fail("live v5 Codex factory action has the wrong type")
        try:
            action.__post_init__()
        except (TypeError, ValueError) as exc:
            raise FourTwosV5LiveCodexBoundaryError(
                "live v5 Codex action is malformed"
            ) from exc
        if not isinstance(store, ContentAddressedStore):
            _fail("live v5 Codex factory requires a content-addressed store")

        # These inherited helpers re-check executable/runtime identities,
        # retain the credential-free manifest, and resolve only ordinary CAS
        # bytes.  They contain no v4 action semantics.
        self._require_current_boundary()
        self._install_manifest(store)
        inputs = self._store_inputs(action, store)
        task = self._v5_task_for_action(action, inputs)
        if task.model != self.config.model:
            _fail("live v5 Codex model differs from the deployment model")
        checker_identity = four_twos_v5_codex_checker_identity(task.role)
        if action.binding.checker_identity_digest != checker_identity:
            _fail("live v5 Codex checker identity changed")

        # Role strings and byte/media output roles intentionally match the
        # established generic worker configuration.  Exact v5 path/theorem
        # validation is performed by FourTwosV5CodexRoleChecker.
        worker_config = self.config.worker_config_for_role(task.role)
        if (
            worker_config.output_role_specs
            != four_twos_v5_codex_output_role_specs(task.role)
        ):
            _fail("generic live worker output schema differs from v5")
        worker = CodexCliResearchWorker(
            worker_config,
            environment={},
            progress_sink=self._progress_sink(action),
        )
        checker = FourTwosV5CodexRoleChecker(task.role)
        return CodexCliResearchExecutor(
            worker,
            worker_identity_digest=action.binding.worker_identity_digest,
            store=store,
            checkers={checker_identity: checker},
        )


def require_four_twos_v5_live_boundary_profile(
    config: SpiderLiveCodexBoundaryConfig,
) -> str:
    """Return the exact reusable live manifest profile after revalidation."""

    if type(config) is not SpiderLiveCodexBoundaryConfig:
        _fail("v5 live boundary profile requires the exact Spider config")
    manifest = config.manifest()
    payload = manifest.to_bytes()
    if sha256_digest(payload) != manifest.payload_digest:
        _fail("v5 live boundary manifest digest changed")
    return manifest.boundary_profile


__all__ = [
    "FOUR_TWOS_V5_LIVE_CODEX_FACTORY_PROFILE",
    "FourTwosV5LiveCodexBoundaryError",
    "FourTwosV5LiveCodexExecutorFactory",
    "SpiderLiveCodexBoundaryConfig",
    "SpiderLiveCodexBoundaryManifest",
    "require_four_twos_v5_live_boundary_profile",
]
