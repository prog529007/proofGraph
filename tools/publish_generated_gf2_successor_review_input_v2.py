#!/usr/bin/env python3
"""Publish an authority-inert generated-GF(2) successor review input.

The operational corpus archive must already exist as a separately committed
mode-0400 input.  This tool recomposes the current native-Darwin canary,
requires byte-for-byte equality with that archive, then exclusively publishes
its digest-bound successor review manifest.  It grants no authority.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import stat
import sys
from typing import Final


DEFAULT_ROOT = Path(__file__).resolve().parents[1]
for _path in (DEFAULT_ROOT, DEFAULT_ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph.canonical import canonical_json_bytes  # noqa: E402
from proofgraph.generated_gf2_successor_review_input_v2 import (  # noqa: E402
    GeneratedGF2SuccessorReviewInputV2,
    GeneratedGF2SuccessorReviewInputV2Error,
    compose_generated_gf2_successor_review_input_v2,
    write_generated_gf2_successor_review_input_v2,
)
from proofgraph.verification_operational_qualification_v2 import (  # noqa: E402
    OperationalQualificationCorpusInputArchiveV2,
    export_operational_qualification_corpus_input_archive_v2,
    read_operational_qualification_corpus_input_archive_v2,
)
from tools.build_generated_gf2_operational_corpus_v2 import (  # noqa: E402
    AUDIT_ADAPTER_RELATIVE_PATH,
    build_native_darwin_arm64_generated_gf2_positive_canary_inputs_v2,
)
from tools.run_generated_gf2_reproduction_v3 import (  # noqa: E402
    generated_gf2_reproduction_v3_runner_digest,
)


SUCCESSOR_REVIEW_BLOCKING_ISSUES: Final = tuple(
    sorted(
        (
            "authenticated-authority-state-enablement",
            "deployment-review",
            "external-runtime-closure-review",
            "external-semantic-review",
            "immutable-runtime-closure",
            "live-qualification-publication",
            "native-darwin-arm64-candidate-capture",
            "owner-approval",
        )
    )
)


def _repository_root(path: Path) -> Path:
    try:
        root = path.resolve(strict=True)
    except OSError as exc:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "repository root is unavailable"
        ) from exc
    if not root.is_dir():
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "repository root is not a directory"
        )
    return root


def _read_exact_repository_source(root: Path, relative_path: str) -> bytes:
    candidate = root.joinpath(*relative_path.split("/"))
    try:
        selected = candidate.resolve(strict=True)
        selected.relative_to(root)
        before = selected.stat(follow_symlinks=False)
        payload = selected.read_bytes()
        after = selected.stat(follow_symlinks=False)
    except (OSError, ValueError) as exc:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "required successor implementation source is unavailable"
        ) from exc
    identity = lambda value: (  # noqa: E731 - compact immutable stat projection
        value.st_dev,
        value.st_ino,
        value.st_mode,
        value.st_size,
        value.st_mtime_ns,
        value.st_ctime_ns,
    )
    if (
        candidate.is_symlink()
        or not stat.S_ISREG(before.st_mode)
        or identity(before) != identity(after)
        or len(payload) != before.st_size
    ):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "required successor implementation source changed or is not regular"
        )
    return payload


def compose_published_generated_gf2_successor_review_input_v2(
    *,
    repository_root: Path,
    python_executable: Path,
    runtime_toolchain_manifest_digest: str,
    corpus_archive: OperationalQualificationCorpusInputArchiveV2,
) -> GeneratedGF2SuccessorReviewInputV2:
    """Recompose and bind the exact separately published corpus archive."""

    root = _repository_root(repository_root)
    inputs = build_native_darwin_arm64_generated_gf2_positive_canary_inputs_v2(
        repository_root=root,
        python_executable=python_executable,
        reproduction_toolchain_digest=runtime_toolchain_manifest_digest,
    )
    expected_archive = export_operational_qualification_corpus_input_archive_v2(
        inputs.corpus_bundle
    )
    if (
        type(corpus_archive) is not OperationalQualificationCorpusInputArchiveV2
        or corpus_archive.archive_bytes != expected_archive.archive_bytes
        or corpus_archive.archive_digest != expected_archive.archive_digest
        or corpus_archive.corpus_digest != expected_archive.corpus_digest
        or corpus_archive.size_bytes != expected_archive.size_bytes
    ):
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "published operational corpus differs from the current exact canary"
        )
    if inputs.target_profile_id is None or inputs.target_profile_version is None:
        raise GeneratedGF2SuccessorReviewInputV2Error(
            "native-Darwin canary target binding is absent"
        )
    audit_payload = _read_exact_repository_source(
        root, AUDIT_ADAPTER_RELATIVE_PATH
    )
    return compose_generated_gf2_successor_review_input_v2(
        target_profile_id=inputs.target_profile_id,
        target_profile_version=inputs.target_profile_version,
        problem_manifest=inputs.problem_manifest,
        problem_manifest_digest=inputs.problem_manifest_digest,
        validator_registry=inputs.validator_registry,
        acceptance_policy=inputs.acceptance_policy,
        statement_artifact=inputs.statement_artifact,
        corpus_archive=corpus_archive,
        dependency_audit_adapter_payload=audit_payload,
        reproduction_v3_runner_source_digest=(
            generated_gf2_reproduction_v3_runner_digest()
        ),
        reproduction_runner_digest=inputs.reproduction_runner_digest,
        reproduction_runner_python_executable_digest=(
            inputs.python_executable_digest
        ),
        reproduction_runner_executable_alias=(
            inputs.reproduction_runner_executable_alias
        ),
        reproduction_runner_executable_payload=(
            inputs.reproduction_runner_executable_payload
        ),
        reproduction_carrier_commands=inputs.reproduction_carriers,
        reproduction_commands_v2=inputs.reproduction_commands,
        runtime_toolchain_manifest_digest=inputs.reproduction_toolchain_digest,
        blocking_issues=SUCCESSOR_REVIEW_BLOCKING_ISSUES,
    )


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "publish an authority-inert native-Darwin generated-GF(2) "
            "successor review input"
        )
    )
    parser.add_argument(
        "--corpus-input",
        type=Path,
        required=True,
        help="absolute path to the existing mode-0400 corpus input archive",
    )
    parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="absent absolute path for the mode-0400 successor manifest",
    )
    parser.add_argument(
        "--runtime-toolchain-manifest-digest",
        required=True,
        help="exact native-Darwin environment toolchain-manifest digest",
    )
    parser.add_argument(
        "--repository-root",
        type=Path,
        default=DEFAULT_ROOT,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--python-executable",
        type=Path,
        default=Path(sys.executable),
        help=argparse.SUPPRESS,
    )
    options = parser.parse_args(arguments)
    archive = read_operational_qualification_corpus_input_archive_v2(
        options.corpus_input
    )
    manifest = compose_published_generated_gf2_successor_review_input_v2(
        repository_root=options.repository_root,
        python_executable=options.python_executable,
        runtime_toolchain_manifest_digest=(
            options.runtime_toolchain_manifest_digest
        ),
        corpus_archive=archive,
    )
    published = write_generated_gf2_successor_review_input_v2(
        options.output, manifest
    )
    summary = {
        "schema_version": 1,
        "record_type": "proofgraph.generated-gf2-successor-review-publication/1",
        "manifest_digest": manifest.manifest_digest,
        "manifest_path": published.as_posix(),
        "operational_corpus_digest": manifest.operational_corpus_digest,
        "operational_corpus_input_archive_digest": (
            manifest.operational_corpus_input_archive_digest
        ),
        "target_profile_id": manifest.target_profile_id,
        "target_profile_version": manifest.target_profile_version,
        "authority_effect": "none",
        "status": manifest.status,
        "blocking_issues": list(manifest.blocking_issues),
    }
    sys.stdout.buffer.write(canonical_json_bytes(summary) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
