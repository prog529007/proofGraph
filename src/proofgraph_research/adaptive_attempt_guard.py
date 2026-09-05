"""Fail-closed live-runtime guard for adaptive research attempts.

The guard deliberately sits outside the Codex executor.  The executor turns
worker-boundary failures into checked failed attempts, which is appropriate
for an individual model/process failure but not for drift of an identity-bound
host runtime.  Runtime drift must instead stop the local worker before Codex
is launched or before an attempt can cross into completion processing.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .adaptive_compiler_runtime import AdaptiveStandardCCxxRuntime
from .adaptive_linux_platform import (
    ADAPTIVE_LINUX_X86_64_PROFILE,
    AdaptiveLinuxPlatformError,
    resolve_adaptive_linux_profile,
)
from .campaign import ResearchAttemptExecutor
from .models import CheckedResearchAttempt, ProposedResearchAction


ADAPTIVE_COMPILER_RUNTIME_ATTEMPT_GUARD_PROFILE = (
    "proofgraph.research.adaptive-compiler-runtime-attempt-guard/1"
)


@dataclass(frozen=True, slots=True, kw_only=True)
class AdaptiveCompilerRuntimeGuardedAttemptExecutor:
    """Revalidate the exact C/C++ closure around each live node attempt."""

    delegate: ResearchAttemptExecutor
    runtime: AdaptiveStandardCCxxRuntime
    command_search_paths: tuple[Path, ...] | None = None
    linux_profile: str | None = None
    native_executables: tuple[Path, ...] = ()

    interface_version = ADAPTIVE_COMPILER_RUNTIME_ATTEMPT_GUARD_PROFILE

    def __post_init__(self) -> None:
        if not isinstance(self.delegate, ResearchAttemptExecutor):
            raise TypeError("guarded attempt delegate has another interface")
        if type(self.runtime) is not AdaptiveStandardCCxxRuntime:
            raise TypeError("guarded attempt runtime has another type")
        if type(self.native_executables) is not tuple:
            raise TypeError("native executables must be a tuple")
        platform = resolve_adaptive_linux_profile(
            ADAPTIVE_LINUX_X86_64_PROFILE
            if self.linux_profile is None
            else self.linux_profile
        )
        if self.runtime.architecture != platform.architecture:
            raise AdaptiveLinuxPlatformError(
                "compiler and worker architectures differ"
            )

    def _require_current_runtime(self) -> None:
        platform = resolve_adaptive_linux_profile(
            ADAPTIVE_LINUX_X86_64_PROFILE
            if self.linux_profile is None
            else self.linux_profile
        )
        platform.require_current_host()
        for executable in self.native_executables:
            platform.require_executable(executable)
        self.runtime.require_current_identity()
        if self.command_search_paths is not None:
            self.runtime.require_worker_program_selection(self.command_search_paths)

    def execute(
        self,
        action: ProposedResearchAction,
        resolved_inputs: dict[str, bytes],
    ) -> CheckedResearchAttempt:
        # This exact re-capture covers compiler selection/alternatives, GCC
        # helpers and headers, startfiles, glibc, libstdc++, and the recursive
        # dynamic dependency closure.  It intentionally runs outside the
        # Codex executor so a mismatch propagates to the local supervisor
        # instead of becoming an ordinary failed-node terminal.
        self._require_current_runtime()
        attempt = self.delegate.execute(action, resolved_inputs)
        # A long-running node can overlap an unattended package update after
        # its preflight.  Recheck before the attempt crosses this outer seam so
        # work produced across such drift cannot be bound or spooled under the
        # old worker identity.
        self._require_current_runtime()
        return attempt


__all__ = [
    "ADAPTIVE_COMPILER_RUNTIME_ATTEMPT_GUARD_PROFILE",
    "AdaptiveCompilerRuntimeGuardedAttemptExecutor",
]
