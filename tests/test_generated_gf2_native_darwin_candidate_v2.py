from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.generated_gf2_successor_review_input_v2 import (
    compose_generated_gf2_successor_review_input_v2,
)
from proofgraph.verification_native_darwin_deployment_v2 import (
    NativeDarwinExecutorDeploymentConfigurationV2,
)
from proofgraph.verification_operational_qualification_v2 import (
    export_operational_qualification_corpus_input_archive_v2,
)
from tools.build_generated_gf2_operational_corpus_v2 import (
    AUDIT_ADAPTER_RELATIVE_PATH,
    NATIVE_DARWIN_ARM64_PROFILE_ID,
    PROFILE_VERSION,
    compose_generated_gf2_positive_operational_inputs_v2,
)
from tools.capture_generated_gf2_native_darwin_candidate_v2 import (
    CapturedGeneratedGF2NativeDarwinCandidateV2,
    GeneratedGF2NativeDarwinCandidateV2Error,
    _explicit_coordinator_runtime_files,
    _capture_prepared,
    _require_captured_candidate,
    capture_and_publish_generated_gf2_native_darwin_candidate_v2,
    capture_generated_gf2_native_darwin_candidate_v2,
    prepare_generated_gf2_native_darwin_candidate_v2,
)
from tools.run_generated_gf2_reproduction_v3 import (
    generated_gf2_reproduction_v3_runner_digest,
)
from tests import test_verification_native_darwin_deployment_v2 as darwin_fixtures


def _digest(label: str) -> str:
    return sha256_digest(label.encode("utf-8"))


class GeneratedGF2NativeDarwinCandidateV2Tests(unittest.TestCase):
    def test_cli_coordinator_inventory_is_explicit_sorted_and_nonambient(
        self,
    ) -> None:
        first = self.root / "coordinator-runtime-a"
        second = self.root / "coordinator-runtime-b"
        first.write_bytes(b"a")
        second.write_bytes(b"b")
        first.chmod(0o444)
        second.chmod(0o444)
        observed = _explicit_coordinator_runtime_files([second, first])
        self.assertEqual(
            observed,
            (
                (
                    "coordinator.runner-executable",
                    Path(sys.executable).resolve(strict=True),
                ),
                ("coordinator.runtime.0001", first),
                ("coordinator.runtime.0002", second),
            ),
        )
        with self.assertRaisesRegex(
            GeneratedGF2NativeDarwinCandidateV2Error,
            "omit the separately bound executable",
        ):
            _explicit_coordinator_runtime_files(
                [Path(sys.executable).resolve(strict=True)]
            )
        with self.assertRaisesRegex(
            GeneratedGF2NativeDarwinCandidateV2Error,
            "must not contain duplicates",
        ):
            _explicit_coordinator_runtime_files([first, first])
        first.chmod(0o644)
        with self.assertRaisesRegex(
            GeneratedGF2NativeDarwinCandidateV2Error,
            "must not be writable",
        ):
            _explicit_coordinator_runtime_files([first])

    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(prefix="pg-gf2-bridge-v2-")
        cls.root = Path(cls.temporary.name).resolve(strict=True)
        portable = compose_generated_gf2_positive_operational_inputs_v2(
            reproduction_toolchain_digest=_digest("captured-darwin-toolchain")
        )
        cls.inputs = replace(
            portable,
            python_system="Darwin",
            python_machine="arm64",
            target_profile_id=NATIVE_DARWIN_ARM64_PROFILE_ID,
            target_profile_version=PROFILE_VERSION,
        )
        cls.archive = export_operational_qualification_corpus_input_archive_v2(
            cls.inputs.corpus_bundle
        )
        repository_root = Path(__file__).resolve().parents[1]
        cls.successor_review_input = (
            compose_generated_gf2_successor_review_input_v2(
                target_profile_id=cls.inputs.target_profile_id,
                target_profile_version=cls.inputs.target_profile_version,
                problem_manifest=cls.inputs.problem_manifest,
                problem_manifest_digest=cls.inputs.problem_manifest_digest,
                validator_registry=cls.inputs.validator_registry,
                acceptance_policy=cls.inputs.acceptance_policy,
                statement_artifact=cls.inputs.statement_artifact,
                corpus_archive=cls.archive,
                dependency_audit_adapter_payload=(
                    repository_root / AUDIT_ADAPTER_RELATIVE_PATH
                ).read_bytes(),
                reproduction_v3_runner_source_digest=(
                    generated_gf2_reproduction_v3_runner_digest()
                ),
                reproduction_runner_digest=cls.inputs.reproduction_runner_digest,
                reproduction_runner_python_executable_digest=(
                    cls.inputs.python_executable_digest
                ),
                reproduction_runner_executable_alias=(
                    cls.inputs.reproduction_runner_executable_alias
                ),
                reproduction_runner_executable_payload=(
                    cls.inputs.reproduction_runner_executable_payload
                ),
                reproduction_carrier_commands=cls.inputs.reproduction_carriers,
                reproduction_commands_v2=cls.inputs.reproduction_commands,
                runtime_toolchain_manifest_digest=(
                    cls.inputs.reproduction_toolchain_digest
                ),
                blocking_issues=("test-external-review-required",),
            )
        )
        darwin_fixtures.NativeDarwinDeploymentV2Tests.setUpClass()
        cls.base_configuration = (
            darwin_fixtures.NativeDarwinDeploymentV2Tests.configuration
        )
        cls.fixture_candidate = (
            darwin_fixtures.NativeDarwinDeploymentV2Tests.candidate
        )
        cls.path_counter = 0

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def _configuration(
        self,
        *,
        runner_payload: bytes | None = None,
        configured_runner_digest: str | None = None,
    ) -> NativeDarwinExecutorDeploymentConfigurationV2:
        type(self).path_counter += 1
        runner = self.root / f"gf2-reproduction-{self.path_counter}"
        runner.write_bytes(
            self.inputs.reproduction_runner_executable_payload
            if runner_payload is None
            else runner_payload
        )
        runner.chmod(0o555)
        python_metadata = self.inputs.python_executable_path.stat(
            follow_symlinks=False
        )
        python_identity = {
            "path": self.inputs.python_executable_path.as_posix(),
            "digest": self.inputs.python_executable_digest,
            "size": python_metadata.st_size,
            "mode": python_metadata.st_mode,
            "device": python_metadata.st_dev,
            "inode": python_metadata.st_ino,
        }
        configuration_object = dict(
            self.base_configuration.executor_configuration
        )
        configuration_object["executable_bindings"] = tuple(sorted((
            {
                "alias": "python3",
                "path": self.inputs.python_executable_path.as_posix(),
                "digest": self.inputs.python_executable_digest,
                "runtime_read_paths": (),
                "runtime_execute_paths": (),
            },
            {
                "alias": self.inputs.reproduction_runner_executable_alias,
                "path": runner.as_posix(),
                "digest": (
                    self.inputs.reproduction_runner_executable_digest
                    if configured_runner_digest is None
                    else configured_runner_digest
                ),
                "runtime_read_paths": (),
                "runtime_execute_paths": (python_identity,),
            },
        ), key=lambda item: item["alias"]))
        configuration_digest = sha256_digest(
            canonical_json_bytes(configuration_object)
        )
        return replace(
            self.base_configuration,
            configuration_record_digest="",
            executor_configuration=configuration_object,
            executor_configuration_digest=configuration_digest,
        ).with_digest()

    def _prepare(self):
        configuration = self._configuration()
        with (
            mock.patch(
                "tools.capture_generated_gf2_native_darwin_candidate_v2."
                "build_native_darwin_arm64_generated_gf2_positive_canary_inputs_v2",
                return_value=self.inputs,
            ) as author,
            mock.patch(
                "tools.capture_generated_gf2_native_darwin_candidate_v2."
                "reconstruct_native_darwin_executor_v2",
                return_value=mock.sentinel.executor,
            ) as reconstruct,
        ):
            prepared = prepare_generated_gf2_native_darwin_candidate_v2(
                successor_review_input=self.successor_review_input,
                corpus_archive=self.archive,
                deployment_configuration=configuration,
                coordinator_runtime_files=(
                    ("coordinator.runner-executable", Path("/coordinator")),
                    ("coordinator.runtime.000001", Path("/runtime")),
                ),
            )
        reconstruct.assert_called_once_with(configuration)
        author.assert_called_once_with(
            repository_root=Path(__file__).resolve().parents[1],
            python_executable=self.inputs.python_executable_path,
            reproduction_toolchain_digest=(
                self.successor_review_input.runtime_toolchain_manifest_digest
            ),
        )
        return prepared

    def test_prepare_binds_exact_current_authored_and_persisted_inputs(self) -> None:
        prepared = self._prepare()
        self.assertEqual(prepared.authority_effect, "none")
        self.assertFalse(prepared.qualification_created)
        self.assertFalse(prepared.approval_created)
        self.assertFalse(prepared.activation_created)
        self.assertEqual(
            prepared.corpus_bundle.corpus.corpus_digest,
            self.archive.corpus_digest,
        )
        self.assertEqual(
            prepared.successor_review_input_manifest_digest,
            self.successor_review_input.manifest_digest,
        )

    def test_prepare_rejects_inputs_that_current_authoring_does_not_reproduce(
        self,
    ) -> None:
        substituted = replace(
            self.inputs,
            python_executable_digest=_digest("substituted-python"),
        )
        with (
            mock.patch(
                "tools.capture_generated_gf2_native_darwin_candidate_v2."
                "build_native_darwin_arm64_generated_gf2_positive_canary_inputs_v2",
                return_value=substituted,
            ),
            self.assertRaisesRegex(
                GeneratedGF2NativeDarwinCandidateV2Error,
                "successor review input differs from exact authored bytes",
            ),
        ):
            prepare_generated_gf2_native_darwin_candidate_v2(
                successor_review_input=self.successor_review_input,
                corpus_archive=self.archive,
                deployment_configuration=self._configuration(),
                coordinator_runtime_files=(),
            )

    def test_prepare_rejects_successor_manifest_for_another_profile_version(
        self,
    ) -> None:
        substituted_manifest = replace(
            self.successor_review_input,
            manifest_digest="",
            target_profile_version=PROFILE_VERSION + 1,
        ).with_digest()
        with (
            mock.patch(
                "tools.capture_generated_gf2_native_darwin_candidate_v2."
                "build_native_darwin_arm64_generated_gf2_positive_canary_inputs_v2",
                return_value=self.inputs,
            ),
            self.assertRaisesRegex(
                GeneratedGF2NativeDarwinCandidateV2Error,
                "successor review input differs from exact authored bytes",
            ),
        ):
            prepare_generated_gf2_native_darwin_candidate_v2(
                successor_review_input=substituted_manifest,
                corpus_archive=self.archive,
                deployment_configuration=self._configuration(),
                coordinator_runtime_files=(),
            )

    def test_prepare_rejects_substituted_installed_runner_bytes(self) -> None:
        configuration = self._configuration(runner_payload=b"substituted")
        with (
            mock.patch(
                "tools.capture_generated_gf2_native_darwin_candidate_v2."
                "build_native_darwin_arm64_generated_gf2_positive_canary_inputs_v2",
                return_value=self.inputs,
            ),
            self.assertRaisesRegex(
                GeneratedGF2NativeDarwinCandidateV2Error,
                "launcher digest differs",
            ),
        ):
            prepare_generated_gf2_native_darwin_candidate_v2(
                successor_review_input=self.successor_review_input,
                corpus_archive=self.archive,
                deployment_configuration=configuration,
                coordinator_runtime_files=(),
            )

    def test_prepare_rejects_runner_without_exact_python_execute_binding(
        self,
    ) -> None:
        configuration = self._configuration()
        raw = dict(configuration.executor_configuration)
        raw["executable_bindings"] = tuple(
            {
                **item,
                "runtime_execute_paths": (),
            }
            if item["alias"] == self.inputs.reproduction_runner_executable_alias
            else item
            for item in raw["executable_bindings"]
        )
        configuration = replace(
            configuration,
            configuration_record_digest="",
            executor_configuration=raw,
            executor_configuration_digest=sha256_digest(canonical_json_bytes(raw)),
        ).with_digest()
        with (
            mock.patch(
                "tools.capture_generated_gf2_native_darwin_candidate_v2."
                "build_native_darwin_arm64_generated_gf2_positive_canary_inputs_v2",
                return_value=self.inputs,
            ),
            self.assertRaisesRegex(
                GeneratedGF2NativeDarwinCandidateV2Error,
                "execute only its exact authored Python",
            ),
        ):
            prepare_generated_gf2_native_darwin_candidate_v2(
                successor_review_input=self.successor_review_input,
                corpus_archive=self.archive,
                deployment_configuration=configuration,
                coordinator_runtime_files=(),
            )

    def test_capture_passes_only_the_retained_manifest_domain_identity(
        self,
    ) -> None:
        prepared = self._prepare()
        with (
            mock.patch(
                "tools.capture_generated_gf2_native_darwin_candidate_v2."
                "prepare_generated_gf2_native_darwin_candidate_v2",
                return_value=prepared,
            ),
            mock.patch(
                "tools.capture_generated_gf2_native_darwin_candidate_v2."
                "capture_native_darwin_verifier_candidate_v2",
                return_value=self.fixture_candidate,
            ) as capture,
            mock.patch(
                "tools.capture_generated_gf2_native_darwin_candidate_v2."
                "_require_captured_candidate"
            ),
        ):
            result = capture_generated_gf2_native_darwin_candidate_v2(
                successor_review_input=self.successor_review_input,
                corpus_archive=self.archive,
                deployment_configuration=prepared.deployment_configuration,
                coordinator_runtime_files=prepared.coordinator_runtime_files,
            )
        self.assertIsInstance(
            result, CapturedGeneratedGF2NativeDarwinCandidateV2
        )
        self.assertEqual(result.authority_effect, "none")
        self.assertEqual(
            capture.call_args.kwargs["additional_domain_component_digests"],
            (self.successor_review_input.manifest_digest,),
        )
        self.assertNotIn("additional_core_component_digests", capture.call_args.kwargs)

    def test_candidate_matcher_rejects_another_candidate(self) -> None:
        prepared = self._prepare()
        with self.assertRaisesRegex(
            GeneratedGF2NativeDarwinCandidateV2Error,
            r"differs from the exact authority-inert GF\(2\) target",
        ):
            _require_captured_candidate(prepared, self.fixture_candidate)

    def test_candidate_matcher_rejects_captured_toolchain_drift(self) -> None:
        prepared = self._prepare()
        inputs = prepared.authored_inputs
        candidate = SimpleNamespace(
            profile=SimpleNamespace(
                profile_id=inputs.target_profile_id,
                profile_version=inputs.target_profile_version,
                architecture="arm64",
            ),
            deployment_configuration=prepared.deployment_configuration,
            validator_registry=inputs.validator_registry,
            acceptance_policy=inputs.acceptance_policy,
            operational_corpus_digest=self.archive.corpus_digest,
            toolchain_manifest_digest=_digest("drifted-live-toolchain"),
            domain_component_digests=(
                self.successor_review_input.manifest_digest,
            ),
            authority_effect="none",
            qualification_created=False,
            approval_created=False,
            activation_created=False,
            trust_allowlist_modified=False,
            claim_status_modified=False,
            research_journal_modified=False,
        )
        with (
            mock.patch(
                "tools.capture_generated_gf2_native_darwin_candidate_v2."
                "_require_record"
            ),
            self.assertRaisesRegex(
                GeneratedGF2NativeDarwinCandidateV2Error,
                r"differs from the exact authority-inert GF\(2\) target",
            ),
        ):
            _require_captured_candidate(prepared, candidate)

    def test_publication_reopens_and_recaptures_exact_candidate(self) -> None:
        prepared = self._prepare()
        output = self.root / "candidate.json"
        with (
            mock.patch(
                "tools.capture_generated_gf2_native_darwin_candidate_v2."
                "prepare_generated_gf2_native_darwin_candidate_v2",
                return_value=prepared,
            ),
            mock.patch(
                "tools.capture_generated_gf2_native_darwin_candidate_v2."
                "_capture_prepared",
                side_effect=(self.fixture_candidate, self.fixture_candidate),
            ) as capture,
            mock.patch(
                "tools.capture_generated_gf2_native_darwin_candidate_v2."
                "write_native_darwin_verifier_candidate_v2",
                return_value=output,
            ) as write,
            mock.patch(
                "tools.capture_generated_gf2_native_darwin_candidate_v2."
                "read_native_darwin_verifier_candidate_v2",
                return_value=self.fixture_candidate,
            ) as read,
        ):
            result = capture_and_publish_generated_gf2_native_darwin_candidate_v2(
                output_path=output,
                successor_review_input=self.successor_review_input,
                corpus_archive=self.archive,
                deployment_configuration=prepared.deployment_configuration,
                coordinator_runtime_files=prepared.coordinator_runtime_files,
            )
        self.assertEqual(capture.call_count, 2)
        write.assert_called_once_with(output, self.fixture_candidate)
        read.assert_called_once_with(output)
        self.assertEqual(result.published_path, output)
        self.assertFalse(result.approval_created)
        self.assertFalse(result.activation_created)

    def test_publication_detects_post_commit_recapture_drift(self) -> None:
        prepared = self._prepare()
        output = self.root / "drifted-candidate.json"
        with (
            mock.patch(
                "tools.capture_generated_gf2_native_darwin_candidate_v2."
                "prepare_generated_gf2_native_darwin_candidate_v2",
                return_value=prepared,
            ),
            mock.patch(
                "tools.capture_generated_gf2_native_darwin_candidate_v2."
                "_capture_prepared",
                side_effect=(self.fixture_candidate, object()),
            ),
            mock.patch(
                "tools.capture_generated_gf2_native_darwin_candidate_v2."
                "write_native_darwin_verifier_candidate_v2",
                return_value=output,
            ),
            mock.patch(
                "tools.capture_generated_gf2_native_darwin_candidate_v2."
                "read_native_darwin_verifier_candidate_v2",
                return_value=self.fixture_candidate,
            ),
            self.assertRaisesRegex(
                GeneratedGF2NativeDarwinCandidateV2Error,
                "environment drifted after candidate publication",
            ),
        ):
            capture_and_publish_generated_gf2_native_darwin_candidate_v2(
                output_path=output,
                successor_review_input=self.successor_review_input,
                corpus_archive=self.archive,
                deployment_configuration=prepared.deployment_configuration,
                coordinator_runtime_files=prepared.coordinator_runtime_files,
            )


if __name__ == "__main__":
    unittest.main()
