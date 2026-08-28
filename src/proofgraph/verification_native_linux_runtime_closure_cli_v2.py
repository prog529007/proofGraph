"""CLI for authority-inert native Linux runtime-closure trace discovery."""

from __future__ import annotations

import argparse
import os
from pathlib import Path, PurePosixPath
import sys

from .canonical import SCHEMA_VERSION, canonical_json_bytes
from .errors import ProofGraphError
from .verification_deployment_v2 import (
    NativeLinuxVerifierCandidateV2,
    read_verifier_candidate_v2,
)
from .verification_native_linux_runtime_closure_v2 import (
    DEFAULT_NATIVE_LINUX_RUNTIME_TRACE_ENVIRONMENT_V2,
    NativeLinuxRuntimeClosureTraceEvidenceV2,
    capture_native_linux_runtime_closure_trace_evidence_v2,
    read_native_linux_runtime_closure_trace_evidence_v2,
    recheck_native_linux_runtime_closure_trace_evidence_v2,
    write_native_linux_runtime_closure_trace_evidence_v2,
)


def _absolute_path(value: str, *, allow_root: bool = False) -> Path:
    candidate = PurePosixPath(value)
    if (
        not candidate.is_absolute()
        or candidate.as_posix() != value
        or value.startswith("//")
        or (value == "/" and not allow_root)
        or "\x00" in value
        or any(part in {"", ".", ".."} for part in candidate.parts[1:])
    ):
        qualifier = "" if allow_root else " non-root"
        raise argparse.ArgumentTypeError(
            f"path must be a normalized absolute{qualifier} POSIX path"
        )
    return Path(value)


def _non_root_path(value: str) -> Path:
    return _absolute_path(value)


def _cwd_path(value: str) -> Path:
    return _absolute_path(value, allow_root=True)


def _environment_entry(value: str) -> tuple[str, str]:
    key, separator, selected = value.partition("=")
    if not separator or not key:
        raise argparse.ArgumentTypeError("environment entry must have KEY=VALUE form")
    return key, selected


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        allow_abbrev=False,
        description=(
            "Capture or replay bounded native-Linux runtime trace discovery. "
            "This CLI never establishes closure, review, qualification, or authority."
        ),
    )
    commands = parser.add_subparsers(dest="operation", required=True)
    capture = commands.add_parser(
        "capture",
        allow_abbrev=False,
        help="run bounded strace -ff discovery and exclusively persist its record",
    )
    capture.add_argument("candidate", type=_non_root_path)
    capture.add_argument("--tracer", required=True, type=_non_root_path)
    capture.add_argument("--scratch-root", required=True, type=_non_root_path)
    capture.add_argument("--cwd", required=True, type=_cwd_path)
    capture.add_argument("--timeout-seconds", required=True, type=int)
    capture.add_argument("--output", required=True, type=_non_root_path)
    capture.add_argument(
        "--environment",
        action="append",
        type=_environment_entry,
        help="replace the fixed default environment with a repeatable KEY=VALUE entry",
    )
    verify = commands.add_parser(
        "verify",
        allow_abbrev=False,
        help="strictly replay one persisted trace-only record",
    )
    verify.add_argument("evidence", type=_non_root_path)
    verify.add_argument(
        "--live-recheck",
        action="store_true",
        help="also rehash retained tracer, launcher, and observed regular files",
    )
    return parser


def _summary(
    *,
    operation: str,
    evidence: NativeLinuxRuntimeClosureTraceEvidenceV2,
    output_path: Path | None = None,
) -> dict[str, object]:
    result: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "operation": operation,
        "record_type": evidence.record_type,
        "evidence_digest": evidence.evidence_digest,
        "operator_implementation_digest": evidence.operator_implementation_digest,
        "candidate_digest": evidence.candidate_digest,
        "configured_runtime_inventory_digest": (
            evidence.configured_runtime_inventory_digest
        ),
        "trace_streams_digest": evidence.trace_streams_digest,
        "observations_digest": evidence.observations_digest,
        "observed_files_digest": evidence.observed_files_digest,
        "trace_execution_succeeded": evidence.trace_execution_succeeded,
        "command_return_code": evidence.command_return_code,
        "timed_out": evidence.timed_out,
        "successful_unresolved_observation_count": (
            evidence.successful_unresolved_observation_count
        ),
        "inventory_source": evidence.inventory_source,
        "closure_completeness": evidence.closure_completeness,
        "trace_only_evidence": evidence.trace_only_evidence,
        "accepted_as_native_runtime_closure_basis": (
            evidence.accepted_as_native_runtime_closure_basis
        ),
        "authority_effect": evidence.authority_effect,
    }
    if output_path is not None:
        result["output_path"] = output_path.as_posix()
    return result


def _main(argv: list[str] | None = None) -> int:
    selected_argv = list(sys.argv[1:] if argv is None else argv)
    trace_command: tuple[str, ...] = ()
    if selected_argv[:1] == ["capture"] and "--" in selected_argv:
        separator = selected_argv.index("--")
        trace_command = tuple(selected_argv[separator + 1 :])
        selected_argv = selected_argv[:separator]
    args = _parser().parse_args(selected_argv)
    try:
        if args.operation == "capture":
            candidate = read_verifier_candidate_v2(args.candidate)
            if type(candidate) is not NativeLinuxVerifierCandidateV2:
                raise ValueError("candidate must be exact native Linux V2")
            if not trace_command:
                raise ValueError("capture requires an exact trace command after '--'")
            environment = (
                DEFAULT_NATIVE_LINUX_RUNTIME_TRACE_ENVIRONMENT_V2
                if args.environment is None
                else tuple(sorted(args.environment))
            )
            evidence = capture_native_linux_runtime_closure_trace_evidence_v2(
                candidate=candidate,
                tracer_path=args.tracer,
                command=trace_command,
                trace_cwd=args.cwd,
                scratch_root=args.scratch_root,
                timeout_seconds=args.timeout_seconds,
                trace_environment=environment,
            )
            write_native_linux_runtime_closure_trace_evidence_v2(
                args.output,
                evidence,
            )
            summary = _summary(
                operation="capture",
                evidence=evidence,
                output_path=args.output,
            )
        else:
            evidence = read_native_linux_runtime_closure_trace_evidence_v2(
                args.evidence
            )
            if args.live_recheck:
                recheck_native_linux_runtime_closure_trace_evidence_v2(evidence)
            summary = _summary(operation="verify", evidence=evidence)
    except (ProofGraphError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(canonical_json_bytes(summary) + b"\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Run the single-threaded CLI under an owner-private creation mask."""

    previous_umask = os.umask(0o077)
    try:
        return _main(argv)
    finally:
        os.umask(previous_umask)


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["main"]
