from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from proofgraph.bundle import (
    BundleCommand,
    BundleFile,
    ReproductionBundleManifest,
    VerifiedReproductionBundle,
    build_bundle,
    current_platform_constraints,
    verify_bundle,
)
from proofgraph.canonical import SchemaValidationError, sha256_digest
from proofgraph.executor import LocalExecutor
from proofgraph.models import (
    AcceptancePolicy,
    ClaimStatus,
    ClosureRouteSubject,
    NativeDecidePolicy,
    ReproducerEntry,
    ReproductionExecutionRecord,
    ReproductionLevel,
    ScopeRef,
    TrustClassification,
    ValidatorRegistry,
)
from proofgraph.reproduction import (
    ReproductionExecutionError,
    ReproductionExecutionSnapshot,
    canonical_reproduction_output_manifest,
    replay_and_resolve,
    run_and_issue_reproduction,
)
from proofgraph.sandbox import sandbox_capabilities


def digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class ReproductionAuthorityFixture(unittest.TestCase):
    timestamp = "2026-08-11T12:00:00Z"
    payload = (
        b"from pathlib import Path\n"
        b"import os\n"
        b"Path(os.environ['PROOFGRAPH_OUTPUT_DIR'], 'answer.txt').write_bytes(b'answer')\n"
        b"print('accepted')\n"
    )

    def setUp(self) -> None:
        capabilities = sandbox_capabilities()
        if not capabilities.filesystem_isolation or not capabilities.network_isolation:
            self.skipTest("Landlock and seccomp are required")

    def context(
        self,
        *,
        payload: bytes | None = None,
        executable_digest: str | None = None,
        extra_same_level_command: bool = False,
    ) -> dict[str, object]:
        selected_payload = self.payload if payload is None else payload
        _python_path, python_digest = LocalExecutor().resolved_executable_identity(
            "python3"
        )
        command = BundleCommand.create(
            level=ReproductionLevel.RESULT_VERIFICATION,
            argv=("python3", "check.py"),
            executable_digest=(
                python_digest if executable_digest is None else executable_digest
            ),
            timeout_seconds=10,
            memory_bytes=128 * 1024 * 1024,
            process_limit=1,
        )
        commands = [command]
        if extra_same_level_command:
            commands.append(
                BundleCommand.create(
                    level=ReproductionLevel.RESULT_VERIFICATION,
                    argv=("python3", "check.py", "ignored"),
                    executable_digest=python_digest,
                    timeout_seconds=10,
                    memory_bytes=128 * 1024 * 1024,
                    process_limit=1,
                )
            )
        commands.sort(key=lambda item: item.command_digest)
        entry = ReproducerEntry(
            level=ReproductionLevel.RESULT_VERIFICATION,
            runner_digest=digest("runner"),
            allowed_command_digests=tuple(item.command_digest for item in commands),
            implementation_digest=digest("verifier-implementation"),
            toolchain_digest=digest("toolchain"),
        )
        registry = ValidatorRegistry(
            validator_entries=(), reproducer_entries=(entry,)
        ).with_digest()
        policy = AcceptancePolicy(
            version="1",
            validator_registry_digest=registry.digest,
            required_validation_capabilities=(),
            artifact_validation_requirements=(),
            minimum_trust_classification=TrustClassification.UNVERIFIED,
            allowed_axioms=(),
            native_decide=NativeDecidePolicy.FORBIDDEN,
            lean_version="none",
            mathlib_revision="none",
            result_verification_required=True,
            build_reproduction_required=False,
            independent_second_check_required=False,
        ).with_digest()
        problem_manifest_digest = digest("problem-manifest")
        route = ClosureRouteSubject(
            problem_manifest_digest=problem_manifest_digest,
            claim_digest=digest("claim"),
            logical_scope=ScopeRef(
                domain_pack_and_version="test@1",
                normalized_scope_digest=digest("scope"),
                scope_payload={"n": 4},
            ),
            derived_status=ClaimStatus.PROVED,
            supporting_edge_digest=digest("edge"),
            dependency_closure_digest=digest("dependency-closure"),
            acceptance_policy_digest=policy.digest,
            closure_validator_digest=digest("closure-validator"),
        ).with_digest()
        declared = BundleFile.from_bytes(
            path="check.py",
            payload=selected_payload,
            media_type="text/x-python",
        )
        manifest = ReproductionBundleManifest(
            subject_digest=route.digest,
            problem_id="test.problem",
            problem_version="1",
            problem_manifest_digest=problem_manifest_digest,
            problem_specification_hash=digest("problem-specification"),
            acceptance_policy_digest=policy.digest,
            toolchain_digest=entry.toolchain_digest,
            required_platform=current_platform_constraints(),
            files=(declared,),
            commands=tuple(commands),
            provenance={"source": "test"},
            citation={"title": "test"},
            license={"spdx": "MIT"},
        ).with_digest()
        archive = build_bundle(manifest, {"check.py": selected_payload})
        return {
            "archive": archive,
            "route": route,
            "problem_manifest_digest": problem_manifest_digest,
            "policy": policy,
            "registry": registry,
            "entry": entry,
            "command": command,
        }

    def issue(self, root: Path, context: dict[str, object]):
        return run_and_issue_reproduction(
            bundle=context["archive"],
            route_subject=context["route"],
            problem_manifest_digest=context["problem_manifest_digest"],
            policy=context["policy"],
            registry=context["registry"],
            entry=context["entry"],
            output_directory=root / "output",
            timestamp=self.timestamp,
            environment={"PROOFGRAPH_TEST_MODE": "1"},
        )


class ReproductionAuthorityTests(ReproductionAuthorityFixture):
    def test_actual_run_issues_one_deeply_verified_receipt(self) -> None:
        context = self.context()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            issuance = self.issue(root, context)
            snapshot = issuance.snapshot()
            receipt = snapshot.require_execution(
                issuance.reproduction_record,
                route_subject=context["route"],
                problem_manifest_digest=context["problem_manifest_digest"],
                bundle=context["archive"],
                policy=context["policy"],
                registry=context["registry"],
                entry=context["entry"],
            )
            self.assertEqual(receipt, issuance.execution_record)
            self.assertEqual(issuance.reproduction_record.result, "passed")
            self.assertEqual(receipt.exit_status, "succeeded")
            self.assertEqual(receipt.stdout_digest, sha256_digest(b"accepted\n"))
            self.assertEqual(receipt.output_blob_digests, (sha256_digest(b"answer"),))
            self.assertEqual(
                receipt.output_manifest_digest,
                sha256_digest(
                    canonical_reproduction_output_manifest(
                        (("answer.txt", b"answer"),)
                    )
                ),
            )
            self.assertEqual(snapshot.receipts_for(issuance.reproduction_record.digest), (receipt,))
            self.assertEqual(snapshot.lookup(issuance.reproduction_record.digest), receipt)
            with self.assertRaisesRegex(Exception, "cannot assign"):
                snapshot._issuances_by_record = {}  # type: ignore[misc]

    def test_durable_replay_matches_records_across_output_locations(self) -> None:
        context = self.context()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            issuance = self.issue(root / "first", context)
            snapshot = replay_and_resolve(
                issuance.reproduction_record,
                issuance.execution_record,
                bundle=context["archive"],
                route_subject=context["route"],
                problem_manifest_digest=context["problem_manifest_digest"],
                policy=context["policy"],
                registry=context["registry"],
                entry=context["entry"],
                output_directory=root / "second" / "output",
                environment={"PROOFGRAPH_TEST_MODE": "1"},
            )
            self.assertEqual(
                snapshot.lookup(issuance.reproduction_record.digest),
                issuance.execution_record,
            )

    def test_wrong_executable_digest_fails_before_issuance(self) -> None:
        context = self.context(executable_digest=digest("not-python"))
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(
            Exception, "executable digest mismatch"
        ):
            self.issue(Path(directory), context)

    def test_nonzero_exit_cannot_be_issued_as_passed(self) -> None:
        context = self.context(payload=b"raise SystemExit(3)\n")
        with tempfile.TemporaryDirectory() as directory, self.assertRaises(Exception):
            self.issue(Path(directory), context)

    def test_channel_and_exit_receipt_forgery_fail_fresh_replay(self) -> None:
        context = self.context()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            issuance = self.issue(root / "original", context)
            forged_channel = replace(
                issuance.execution_record,
                digest="",
                stdout_digest=digest("forged-stdout"),
            ).with_digest()
            with self.assertRaisesRegex(
                ReproductionExecutionError, "persisted execution receipt"
            ):
                replay_and_resolve(
                    issuance.reproduction_record,
                    forged_channel,
                    bundle=context["archive"],
                    route_subject=context["route"],
                    problem_manifest_digest=context["problem_manifest_digest"],
                    policy=context["policy"],
                    registry=context["registry"],
                    entry=context["entry"],
                    output_directory=root / "forged-channel" / "output",
                    environment={"PROOFGRAPH_TEST_MODE": "1"},
                )
            forged_exit = replace(
                issuance.reproduction_record, digest="", exit_code=1
            ).with_digest()
            forged_exit_receipt = replace(
                issuance.execution_record,
                digest="",
                reproduction_record_digest=forged_exit.digest,
                exit_code=1,
                exit_status="failed",
            ).with_digest()
            with self.assertRaisesRegex(
                ReproductionExecutionError, "persisted ReproductionRecord"
            ):
                replay_and_resolve(
                    forged_exit,
                    forged_exit_receipt,
                    bundle=context["archive"],
                    route_subject=context["route"],
                    problem_manifest_digest=context["problem_manifest_digest"],
                    policy=context["policy"],
                    registry=context["registry"],
                    entry=context["entry"],
                    output_directory=root / "forged-exit" / "output",
                    environment={"PROOFGRAPH_TEST_MODE": "1"},
                )

    def test_no_run_fabrication_duplicate_and_extra_command_fail_closed(self) -> None:
        with self.assertRaisesRegex(TypeError, "verified issuances"):
            ReproductionExecutionSnapshot(
                _factory_token=object(), issuances_by_record={}
            )
        empty = ReproductionExecutionSnapshot.from_issuances(())
        with self.assertRaises(ReproductionExecutionError):
            empty.lookup(digest("no-run"))

        context = self.context()
        with tempfile.TemporaryDirectory() as directory:
            issuance = self.issue(Path(directory), context)
            with self.assertRaisesRegex(
                ReproductionExecutionError, "exactly one execution receipt"
            ):
                ReproductionExecutionSnapshot.from_issuances((issuance, issuance))

        extra = self.context(extra_same_level_command=True)
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(
            ReproductionExecutionError, "exactly one command"
        ):
            self.issue(Path(directory), extra)

    def test_executor_and_verified_bundle_subclasses_are_not_authority(self) -> None:
        class ExecutorSubclass(LocalExecutor):
            pass

        class BundleSubclass(VerifiedReproductionBundle):
            pass

        context = self.context()
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(
            ReproductionExecutionError, "exact LocalExecutor"
        ):
            run_and_issue_reproduction(
                bundle=context["archive"],
                route_subject=context["route"],
                problem_manifest_digest=context["problem_manifest_digest"],
                policy=context["policy"],
                registry=context["registry"],
                entry=context["entry"],
                output_directory=Path(directory) / "output",
                timestamp=self.timestamp,
                executor=ExecutorSubclass(),
            )

        verified = verify_bundle(context["archive"])
        forged = BundleSubclass(
            manifest=verified.manifest,
            bundle_digest=verified.bundle_digest,
            archive_bytes=verified.archive_bytes,
            _payload_items=verified._payload_items,
        )
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(
            ReproductionExecutionError, "exact VerifiedReproductionBundle"
        ):
            run_and_issue_reproduction(
                bundle=forged,
                route_subject=context["route"],
                problem_manifest_digest=context["problem_manifest_digest"],
                policy=context["policy"],
                registry=context["registry"],
                entry=context["entry"],
                output_directory=Path(directory) / "output",
                timestamp=self.timestamp,
            )

    def test_receipt_model_rejects_bool_exit_and_unknown_status(self) -> None:
        context = self.context()
        with tempfile.TemporaryDirectory() as directory:
            receipt = self.issue(Path(directory), context).execution_record
        data = receipt.to_dict()
        data["exit_code"] = True
        data["digest"] = digest("irrelevant")
        with self.assertRaises(SchemaValidationError):
            ReproductionExecutionRecord.from_dict(data)
        with self.assertRaises(SchemaValidationError):
            replace(receipt, digest="", exit_status="sandbox_failure")


if __name__ == "__main__":
    unittest.main()
