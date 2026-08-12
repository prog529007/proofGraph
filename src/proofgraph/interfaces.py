"""Versioned extension boundaries preserved by the Phase 1 runtime.

The core deliberately describes inputs and outputs using immutable byte and
mapping types. Domain packs can provide richer adapters without making the
core import domain-specific implementation code.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, runtime_checkable


JSONValue = (
    None | bool | int | float | str | list["JSONValue"] | dict[str, "JSONValue"]
)


@runtime_checkable
class Storage(Protocol):
    """Transport-independent immutable byte storage."""

    interface_version: str

    def put_bytes(self, payload: bytes) -> str: ...

    def get_bytes(self, digest: str) -> bytes: ...

    def contains(self, digest: str) -> bool: ...

    def quarantine_bytes(self, payload: bytes, *, reason: str) -> str: ...


@dataclass(frozen=True, slots=True)
class ExecutionRequest:
    """A transport-neutral request to run one immutable attempt."""

    attempt_id: str
    node_spec_digest: str
    command: tuple[str, ...]
    input_paths: tuple[Path, ...]
    output_directory: Path
    working_directory: Path
    environment: Mapping[str, str] = field(default_factory=dict)
    timeout_seconds: float | None = None
    memory_bytes: int | None = None
    process_limit: int | None = None
    network_policy: str = "disabled"


@dataclass(frozen=True, slots=True)
class ExecutionResult:
    """Raw executor facts; never mathematical evidence by themselves."""

    exit_code: int | None
    exit_status: str
    stdout: bytes
    stderr: bytes
    wall_time_seconds: float
    timed_out: bool
    peak_memory_bytes: int | None
    isolation_backend: str
    output_paths: tuple[Path, ...] = ()


@runtime_checkable
class Executor(Protocol):
    interface_version: str

    def execute(self, request: ExecutionRequest) -> ExecutionResult: ...


@runtime_checkable
class Generator(Protocol):
    """Produces draft candidates; it has no promotion authority."""

    interface_version: str
    generator_id: str

    def generate(
        self, inputs: Sequence[Mapping[str, JSONValue]]
    ) -> Sequence[Mapping[str, JSONValue]]: ...


@runtime_checkable
class Validator(Protocol):
    """Checks a candidate for one declared policy capability."""

    interface_version: str
    validator_id: str
    capability: str

    def validate(
        self, artifact: Mapping[str, JSONValue], payload: bytes
    ) -> Mapping[str, JSONValue]: ...


@runtime_checkable
class Scheduler(Protocol):
    interface_version: str
    policy_digest: str

    def select(
        self, candidate_actions: Sequence[Mapping[str, JSONValue]]
    ) -> Mapping[str, JSONValue]: ...


@runtime_checkable
class DomainPack(Protocol):
    """Opaque core-facing surface; scope claims still require validation."""

    interface_version: str
    domain_pack_id: str
    domain_pack_version: str

    def normalize_scope(self, payload: Mapping[str, JSONValue]) -> bytes: ...

    def conformance_metadata(self) -> Mapping[str, JSONValue]: ...


@runtime_checkable
class Reporter(Protocol):
    interface_version: str

    def render(
        self, dossier: Mapping[str, JSONValue], *, media_type: str
    ) -> bytes: ...

