from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
VERIFIER_PATH = ROOT / "tools" / "verify_ramsey_r33_result.py"
SPEC = importlib.util.spec_from_file_location("r33_offline_verifier", VERIFIER_PATH)
assert SPEC is not None and SPEC.loader is not None
VERIFIER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFIER)


def _identified(value: dict[str, object], field: str = "digest") -> dict[str, object]:
    result = dict(value)
    result[field] = VERIFIER.digest(VERIFIER.canonical(result))
    return result


class RamseyR33OfflineVerifierBoundaryTests(unittest.TestCase):
    def test_approval_reviewer_and_timestamp_are_strict(self) -> None:
        for valid_reviewer in (
            "abhi",
            "alternate-valid-reviewer",
            "reviewer@example.org",
        ):
            with self.subTest(valid_reviewer=valid_reviewer):
                self.assertEqual(
                    VERIFIER.require_nonempty_trimmed_string(
                        valid_reviewer,
                        "approval.approved_by",
                    ),
                    valid_reviewer,
                )
        for hostile_reviewer in (
            "",
            " ",
            " leading",
            "trailing ",
            "\tcontrol",
            True,
            7,
            None,
        ):
            with self.subTest(hostile_reviewer=hostile_reviewer), self.assertRaises(
                VERIFIER.ReplayFailure
            ):
                VERIFIER.require_nonempty_trimmed_string(
                    hostile_reviewer,
                    "approval.approved_by",
                )

        self.assertEqual(
            VERIFIER.require_timestamp("2026-08-12T23:49:48Z", "timestamp"),
            "2026-08-12T23:49:48Z",
        )
        for hostile in (
            "2026-02-31T12:00:00Z",
            "2026-99-99T99:99:99Z",
            "2026-08-12T23:49:48+00:00",
            "2026-08-12T23:49:48.0Z",
        ):
            with self.subTest(hostile=hostile), self.assertRaises(
                VERIFIER.ReplayFailure
            ):
                VERIFIER.require_timestamp(hostile, "timestamp")

    def test_schema_version_is_exact_integer_one(self) -> None:
        VERIFIER.require_schema_v1({"schema_version": 1}, "record")
        for hostile in (True, 0, 999, 1.0, "1", None):
            with self.subTest(hostile=hostile), self.assertRaises(
                VERIFIER.ReplayFailure
            ):
                VERIFIER.require_schema_v1({"schema_version": hostile}, "record")

    def _reproduction_fixture(
        self,
    ) -> tuple[dict[str, object], dict[str, object], dict[str, object]]:
        command = _identified(
            {
                "schema_version": 1,
                "level": "result_verification",
                "argv": ["python3", "verify_result.py"],
                "executable_digest": "sha256:" + "11" * 32,
                "cwd": ".",
                "expected_exit_code": 0,
                "timeout_seconds": 60,
                "memory_bytes": 536_870_912,
                "process_limit": 1,
            },
            "command_digest",
        )
        entry = {
            "level": "result_verification",
            "runner_digest": "sha256:" + "22" * 32,
            "implementation_digest": "sha256:" + "33" * 32,
            "toolchain_digest": "sha256:" + "44" * 32,
            "allowed_command_digests": [command["command_digest"]],
        }
        route = {"digest": "sha256:" + "55" * 32}
        policy = {"digest": "sha256:" + "66" * 32}
        approval_digest = "sha256:" + "77" * 32
        validation_digests = ["sha256:" + "88" * 32]
        execution_digests = ["sha256:" + "99" * 32]
        stdout = VERIFIER.canonical(
            {
                "accepted": True,
                "route_role": "lower",
                "route_subject_digest": route["digest"],
                "schema_version": 1,
                "semantic_approval_digest": approval_digest,
                "validation_record_digests": validation_digests,
                "validator_execution_digests": execution_digests,
            }
        ) + b"\n"
        environment_digest = VERIFIER.digest(
            VERIFIER.canonical_reproduction_environment(build=False)
        )
        log_digest = VERIFIER.digest(
            VERIFIER.canonical_reproduction_log(stdout=stdout, stderr=b"")
        )
        bundle_digest = "sha256:" + "aa" * 32
        timestamp = "2026-08-12T23:49:48Z"
        record = _identified(
            {
                "schema_version": 1,
                "subject_digest": route["digest"],
                "acceptance_policy_digest": policy["digest"],
                "level": "result_verification",
                "result": "passed",
                "bundle_digest": bundle_digest,
                "runner_digest": entry["runner_digest"],
                "command_digest": command["command_digest"],
                "log_digest": log_digest,
                "exit_code": 0,
                "environment_digest": environment_digest,
                "toolchain_digest": entry["toolchain_digest"],
                "timestamp": timestamp,
            }
        )
        receipt = _identified(
            {
                "schema_version": 1,
                "reproduction_record_digest": record["digest"],
                "route_subject_digest": route["digest"],
                "problem_manifest_digest": "sha256:" + "bb" * 32,
                "bundle_digest": bundle_digest,
                "level": "result_verification",
                "command_digest": command["command_digest"],
                "executable_digest": command["executable_digest"],
                "resolved_executable_path": "/usr/bin/python3",
                "runner_digest": entry["runner_digest"],
                "runner_implementation_digest": entry["implementation_digest"],
                "toolchain_digest": entry["toolchain_digest"],
                "acceptance_policy_digest": policy["digest"],
                "exit_code": 0,
                "exit_status": "succeeded",
                "result": "passed",
                "stdout_digest": VERIFIER.digest(stdout),
                "stderr_digest": VERIFIER.digest(b""),
                "output_blob_digests": [],
                "output_manifest_digest": VERIFIER.digest(
                    VERIFIER.EMPTY_OUTPUT_MANIFEST
                ),
                "log_digest": log_digest,
                "environment_digest": environment_digest,
                "executor_authority_digest": "sha256:" + "cc" * 32,
                "issuer_authority_digest": "sha256:" + "dd" * 32,
                "executor_interface_version": "core.executor/1",
                "isolation_backend": "linux-landlock-seccomp/1",
                "timestamp": timestamp,
            }
        )
        context = {
            "role": "lower",
            "route": route,
            "bundle_digest": bundle_digest,
            "bundle_manifest": {"commands": [command]},
            "policy": policy,
            "registry": {"reproducer_entries": [entry]},
            "problem_manifest_digest": "sha256:" + "bb" * 32,
            "approval_digest": approval_digest,
            "reproduction_lock": {"commands": [command]},
            "timestamp": timestamp,
            "validation_digests": validation_digests,
            "validator_execution_digests": execution_digests,
        }
        return record, receipt, context

    def test_child_receipt_authority_and_schema_fail_closed(self) -> None:
        record, receipt, context = self._reproduction_fixture()
        with (
            patch.object(
                VERIFIER,
                "expected_executor_authority",
                return_value="sha256:" + "cc" * 32,
            ),
            patch.object(
                VERIFIER,
                "expected_reproduction_issuer_authority",
                return_value="sha256:" + "dd" * 32,
            ),
        ):
            VERIFIER.validate_prior_reproduction(
                record=record, execution=receipt, **context
            )
            hostile_authority = dict(receipt)
            hostile_authority["executor_authority_digest"] = "sha256:" + "00" * 32
            hostile_authority.pop("digest")
            hostile_authority = _identified(hostile_authority)
            with self.assertRaises(VERIFIER.ReplayFailure):
                VERIFIER.validate_prior_reproduction(
                    record=record, execution=hostile_authority, **context
                )
            hostile_schema = dict(receipt)
            hostile_schema["schema_version"] = 999
            hostile_schema.pop("digest")
            hostile_schema = _identified(hostile_schema)
            with self.assertRaises(VERIFIER.ReplayFailure):
                VERIFIER.validate_prior_reproduction(
                    record=record, execution=hostile_schema, **context
                )

    def test_nested_child_authority_cannot_split_from_outer_capsule(self) -> None:
        outer = VERIFIER.canonical({"approved_by": "abhi", "schema_version": 1})
        hostile = VERIFIER.canonical(
            {"approved_by": "mallory", "schema_version": 1}
        )
        descriptor = {
            "schema_version": 1,
            "path": "semantic-approval.json",
            "payload_digest": VERIFIER.digest(outer),
            "size_bytes": len(outer),
            "media_type": "application/json",
            "executable": False,
        }
        with tempfile.TemporaryDirectory(prefix="proofgraph-r33-nested-") as raw:
            root = Path(raw)
            (root / "semantic-approval.json").write_bytes(outer)
            previous = Path.cwd()
            os.chdir(root)
            try:
                with self.assertRaisesRegex(
                    VERIFIER.ReplayFailure, "nested authority split view"
                ):
                    VERIFIER.validate_nested_static_mirrors(
                        role="lower",
                        payloads={"semantic-approval.json": hostile},
                        nested_files={"semantic-approval.json": descriptor},
                        outer_files={"semantic-approval.json": descriptor},
                        varying_paths=set(),
                    )
            finally:
                os.chdir(previous)


if __name__ == "__main__":
    unittest.main()
