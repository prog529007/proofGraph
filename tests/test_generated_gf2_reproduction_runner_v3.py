from __future__ import annotations

from dataclasses import replace
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import unittest

from proofgraph.bundle import (
    BundleFile,
    ReproductionBundleManifest,
    build_bundle,
    verify_bundle,
)
from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph.models import (
    AcceptancePolicy,
    ClaimStatus,
    ClosureRouteSubject,
    NativeDecidePolicy,
    ReproducerEntry,
    ReproductionLevel,
    ScopeRef,
    TrustClassification,
    ValidatorRegistry,
)
from proofgraph.reproduction_v3 import (
    REPRODUCTION_V3_BUNDLE_INPUT_PATH,
    REPRODUCTION_V3_COMMAND_PROVENANCE_KEY,
    REPRODUCTION_V3_PROTOCOL_ARGUMENT,
    REPRODUCTION_V3_REQUEST_INPUT_PATH,
    REPRODUCTION_V3_RESULT_OUTPUT_PATH,
    REPRODUCTION_V3_STDERR_OUTPUT_PATH,
    REPRODUCTION_V3_STDOUT_OUTPUT_PATH,
    canonical_reproduction_request_v3,
    canonical_reproduction_result_v3,
    reproduction_v3_issuer_implementation_digest,
)
from tools.run_generated_gf2_reproduction_v3 import (
    CANDIDATE_BUNDLE_PATH,
    GeneratedGF2ReproductionRunnerV3Error,
    INSTANCE_BUNDLE_PATH,
    POSITIVE_CANDIDATE_BYTES,
    POSITIVE_INSTANCE_DIGEST,
    RESULT_VERIFICATION_BYTES,
    TOOLCHAIN_ENVIRONMENT_KEY,
    compose_generated_gf2_reproduction_carriers_v3,
    compose_generated_gf2_reproduction_commands_v3,
    compose_generated_gf2_reproduction_contracts_v3,
    generated_gf2_reproduction_v3_launcher_bytes,
    generated_gf2_reproduction_v3_launcher_digest,
    generated_gf2_reproduction_v3_runner_digest,
)


ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "tools" / "run_generated_gf2_reproduction_v3.py"
INSTANCE_BYTES = (
    ROOT
    / "problems"
    / "generated_gf2_campaign_calibration"
    / "positive"
    / "instance.json"
).read_bytes()


def digest(label: str | bytes) -> str:
    return sha256_digest(label.encode("utf-8") if isinstance(label, str) else label)


class GeneratedGF2ReproductionRunnerV3Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.executable_digest = generated_gf2_reproduction_v3_runner_digest()
        self.toolchain_digest = digest("generated-gf2-v3-test-toolchain")

    def _context(
        self,
        level: ReproductionLevel,
        *,
        executable_digest: str | None = None,
    ) -> tuple[object, ...]:
        selected_executable_digest = (
            self.executable_digest
            if executable_digest is None
            else executable_digest
        )
        contracts = compose_generated_gf2_reproduction_contracts_v3(
            executable_digest=selected_executable_digest,
            toolchain_digest=self.toolchain_digest,
        )
        carrier, command = contracts[level]
        entry = ReproducerEntry(
            level=level,
            runner_digest=self.executable_digest,
            allowed_command_digests=(command.command_digest,),
            implementation_digest=reproduction_v3_issuer_implementation_digest(),
            toolchain_digest=self.toolchain_digest,
        )
        registry = ValidatorRegistry(
            validator_entries=(), reproducer_entries=(entry,)
        ).with_digest()
        policy = AcceptancePolicy(
            version="generated-gf2-reproduction-v3-test",
            validator_registry_digest=registry.digest,
            required_validation_capabilities=(),
            artifact_validation_requirements=(),
            minimum_trust_classification=TrustClassification.UNVERIFIED,
            allowed_axioms=(),
            native_decide=NativeDecidePolicy.FORBIDDEN,
            lean_version="not-used",
            mathlib_revision="not-used",
            result_verification_required=(
                level is ReproductionLevel.RESULT_VERIFICATION
            ),
            build_reproduction_required=(
                level is ReproductionLevel.BUILD_REPRODUCTION
            ),
            independent_second_check_required=False,
        ).with_digest()
        problem_manifest_digest = digest("generated-gf2-v3-problem-manifest")
        route = ClosureRouteSubject(
            problem_manifest_digest=problem_manifest_digest,
            claim_digest=digest("generated-gf2-v3-claim"),
            logical_scope=ScopeRef(
                domain_pack_and_version="proofgraph.gf2@1",
                normalized_scope_digest=POSITIVE_INSTANCE_DIGEST,
                scope_payload={"instance_payload_digest": POSITIVE_INSTANCE_DIGEST},
            ),
            derived_status=ClaimStatus.PROVED,
            supporting_edge_digest=digest("generated-gf2-v3-edge"),
            dependency_closure_digest=digest("generated-gf2-v3-dependency"),
            acceptance_policy_digest=policy.digest,
            closure_validator_digest=digest("generated-gf2-v3-closure-validator"),
        ).with_digest()
        payloads = {
            CANDIDATE_BUNDLE_PATH: POSITIVE_CANDIDATE_BYTES,
            INSTANCE_BUNDLE_PATH: INSTANCE_BYTES,
        }
        all_carriers = compose_generated_gf2_reproduction_carriers_v3(
            executable_digest=selected_executable_digest,
            toolchain_digest=self.toolchain_digest,
        )
        manifest = ReproductionBundleManifest(
            subject_digest=route.digest,
            problem_id="proofgraph.gf2.generated.v3-test",
            problem_version="1",
            problem_manifest_digest=problem_manifest_digest,
            problem_specification_hash=digest("generated-gf2-v3-specification"),
            acceptance_policy_digest=policy.digest,
            toolchain_digest=self.toolchain_digest,
            required_platform={
                "machine": platform.machine() or "unknown",
                "system": platform.system() or "unknown",
            },
            files=tuple(
                BundleFile.from_bytes(
                    path=path,
                    payload=payload,
                    media_type="application/json",
                )
                for path, payload in sorted(payloads.items())
            ),
            commands=tuple(sorted(all_carriers, key=lambda item: item.command_digest)),
            provenance={
                REPRODUCTION_V3_COMMAND_PROVENANCE_KEY: command.command_digest
            },
            citation={"title": "generated GF(2) V3 test fixture"},
            license={"spdx": "MIT"},
        ).with_digest()
        bundle = verify_bundle(build_bundle(manifest, payloads))
        request = canonical_reproduction_request_v3(
            bundle=bundle,
            command=command,
            route_subject=route,
            problem_manifest_digest=problem_manifest_digest,
            policy=policy,
            registry=registry,
            entry=entry,
        )
        return bundle, command, request

    def _invoke(
        self,
        *,
        bundle: object,
        request: bytes,
        runner: Path = RUNNER,
        empty_path: bool = False,
    ) -> tuple[subprocess.CompletedProcess[bytes], Path, tempfile.TemporaryDirectory[str]]:
        temporary = tempfile.TemporaryDirectory()
        root = Path(temporary.name).resolve(strict=True)
        protocol = root / ".proofgraph" / "reproduction-v3"
        protocol.mkdir(parents=True)
        request_path = root.joinpath(*REPRODUCTION_V3_REQUEST_INPUT_PATH.split("/"))
        bundle_path = root.joinpath(*REPRODUCTION_V3_BUNDLE_INPUT_PATH.split("/"))
        request_path.write_bytes(request)
        bundle_path.write_bytes(bundle.archive_bytes)  # type: ignore[attr-defined]
        output = root / "output"
        output.mkdir()
        environment = dict(os.environ)
        environment.update(
            {
                "PROOFGRAPH_OUTPUT_DIR": output.as_posix(),
                TOOLCHAIN_ENVIRONMENT_KEY: self.toolchain_digest,
            }
        )
        if empty_path:
            environment["PATH"] = ""
        completed = subprocess.run(
            (
                runner.as_posix(),
                REPRODUCTION_V3_PROTOCOL_ARGUMENT,
                REPRODUCTION_V3_REQUEST_INPUT_PATH,
                REPRODUCTION_V3_BUNDLE_INPUT_PATH,
            ),
            cwd=root,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            check=False,
        )
        return completed, output, temporary

    def _materialized_launcher(self) -> Path:
        python = Path(sys.executable).resolve(strict=True)
        payload = generated_gf2_reproduction_v3_launcher_bytes(python)
        with tempfile.NamedTemporaryFile(
            dir=ROOT / "tools",
            prefix=".gf2-v3-launcher-",
            suffix=".py",
            delete=False,
        ) as stream:
            stream.write(payload)
            launcher = Path(stream.name)
        launcher.chmod(0o755)
        return launcher

    def test_contract_helpers_are_deterministic_and_exactly_project_carriers(self) -> None:
        carriers = compose_generated_gf2_reproduction_carriers_v3(
            executable_digest=self.executable_digest,
            toolchain_digest=self.toolchain_digest,
        )
        commands = compose_generated_gf2_reproduction_commands_v3(
            executable_digest=self.executable_digest,
            toolchain_digest=self.toolchain_digest,
        )
        self.assertEqual(
            tuple(item.level for item in commands),
            (
                ReproductionLevel.RESULT_VERIFICATION,
                ReproductionLevel.BUILD_REPRODUCTION,
            ),
        )
        self.assertEqual(
            compose_generated_gf2_reproduction_commands_v3(
                executable_digest=self.executable_digest,
                toolchain_digest=self.toolchain_digest,
            ),
            commands,
        )
        for carrier, command in zip(carriers, commands, strict=True):
            self.assertEqual(command.carrier_command_digest, carrier.command_digest)
            self.assertEqual(command.argv_template, carrier.argv)
            self.assertEqual(command.executable_digest, carrier.executable_digest)
            self.assertEqual(command.expected_exit_code, carrier.expected_exit_code)
            self.assertEqual(command.timeout_seconds, carrier.timeout_seconds)
            self.assertEqual(command.memory_bytes, carrier.memory_bytes)
            self.assertEqual(command.process_limit, carrier.process_limit)
            self.assertEqual(
                dict(command.environment),
                {TOOLCHAIN_ENVIRONMENT_KEY: self.toolchain_digest},
            )

    def test_launcher_rejects_ambiguous_or_nonportable_python_paths(self) -> None:
        for path in (
            "python3",
            "/qualified/python 3",
            "/qualified/python\n3",
            "/" + ("p" * 200),
        ):
            with self.subTest(path=path), self.assertRaises(
                GeneratedGF2ReproductionRunnerV3Error
            ):
                generated_gf2_reproduction_v3_launcher_bytes(path)

    def test_direct_runner_emits_exact_v3_layout_for_both_semantic_levels(self) -> None:
        launcher = self._materialized_launcher()
        try:
            launcher_digest = sha256_digest(launcher.read_bytes())
            self.assertEqual(
                launcher_digest,
                generated_gf2_reproduction_v3_launcher_digest(
                    Path(sys.executable).resolve(strict=True)
                ),
            )
            self.assertIn(b" -I\n", launcher.read_bytes().splitlines(keepends=True)[0])
            for level in (
                ReproductionLevel.RESULT_VERIFICATION,
                ReproductionLevel.BUILD_REPRODUCTION,
            ):
                with self.subTest(level=level.value):
                    bundle, command, request = self._context(
                        level,
                        executable_digest=launcher_digest,
                    )
                    completed, output, temporary = self._invoke(
                        bundle=bundle,
                        request=request,
                        runner=launcher,
                        empty_path=True,
                    )
                    try:
                        self.assertEqual(completed.returncode, 0)
                        self.assertEqual(completed.stdout, b"")
                        self.assertEqual(completed.stderr, b"")
                        semantic = (
                            RESULT_VERIFICATION_BYTES
                            if level is ReproductionLevel.RESULT_VERIFICATION
                            else POSITIVE_CANDIDATE_BYTES
                        )
                        artifact_path = (
                            output / "artifacts" / command.outputs[0].relative_path
                        )
                        self.assertEqual(artifact_path.read_bytes(), semantic)
                        self.assertEqual(
                            output.joinpath(
                                *REPRODUCTION_V3_STDOUT_OUTPUT_PATH.split("/")
                            ).read_bytes(),
                            b"",
                        )
                        self.assertEqual(
                            output.joinpath(
                                *REPRODUCTION_V3_STDERR_OUTPUT_PATH.split("/")
                            ).read_bytes(),
                            b"",
                        )
                        expected_result = canonical_reproduction_result_v3(
                            request_bytes=request,
                            command=command,
                            semantic_exit_code=0,
                            semantic_stdout=b"",
                            semantic_stderr=b"",
                            output_items=((command.outputs[0].role, semantic),),
                        )
                        self.assertEqual(
                            output.joinpath(
                                *REPRODUCTION_V3_RESULT_OUTPUT_PATH.split("/")
                            ).read_bytes(),
                            expected_result,
                        )
                        observed = tuple(
                            sorted(
                                path.relative_to(output).as_posix()
                                for path in output.rglob("*")
                                if path.is_file()
                            )
                        )
                        self.assertEqual(
                            observed,
                            tuple(
                                sorted(
                                    (
                                        f"artifacts/{command.outputs[0].relative_path}",
                                        REPRODUCTION_V3_RESULT_OUTPUT_PATH,
                                        REPRODUCTION_V3_STDERR_OUTPUT_PATH,
                                        REPRODUCTION_V3_STDOUT_OUTPUT_PATH,
                                    )
                                )
                            ),
                        )
                    finally:
                        temporary.cleanup()
        finally:
            launcher.unlink(missing_ok=True)

    def test_noncanonical_request_fails_closed_and_stays_outer_silent(self) -> None:
        bundle, _command, request = self._context(
            ReproductionLevel.RESULT_VERIFICATION
        )
        completed, output, temporary = self._invoke(
            bundle=bundle,
            request=request + b"\n",
        )
        try:
            self.assertNotEqual(completed.returncode, 0)
            self.assertEqual(completed.stdout, b"")
            self.assertEqual(completed.stderr, b"")
            self.assertEqual(tuple(output.iterdir()), ())
        finally:
            temporary.cleanup()

    def test_bundle_bytes_and_effective_toolchain_are_not_advisory(self) -> None:
        bundle, _command, request = self._context(
            ReproductionLevel.BUILD_REPRODUCTION
        )
        with tempfile.TemporaryDirectory() as temporary_name:
            root = Path(temporary_name).resolve(strict=True)
            protocol = root / ".proofgraph" / "reproduction-v3"
            protocol.mkdir(parents=True)
            root.joinpath(*REPRODUCTION_V3_REQUEST_INPUT_PATH.split("/")).write_bytes(
                request
            )
            root.joinpath(*REPRODUCTION_V3_BUNDLE_INPUT_PATH.split("/")).write_bytes(
                bundle.archive_bytes
            )
            output = root / "output"
            output.mkdir()
            environment = dict(os.environ)
            environment.update(
                {
                    "PROOFGRAPH_OUTPUT_DIR": output.as_posix(),
                    TOOLCHAIN_ENVIRONMENT_KEY: digest("different-toolchain"),
                }
            )
            completed = subprocess.run(
                (
                    RUNNER.as_posix(),
                    REPRODUCTION_V3_PROTOCOL_ARGUMENT,
                    REPRODUCTION_V3_REQUEST_INPUT_PATH,
                    REPRODUCTION_V3_BUNDLE_INPUT_PATH,
                ),
                cwd=root,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
                check=False,
            )
            self.assertNotEqual(completed.returncode, 0)
            self.assertEqual((completed.stdout, completed.stderr), (b"", b""))
            self.assertEqual(tuple(output.iterdir()), ())

        mutated_archive = bytearray(bundle.archive_bytes)
        mutated_archive[-1] ^= 1
        substituted_bundle = replace(
            bundle,
            archive_bytes=bytes(mutated_archive),
        )
        completed, output, temporary = self._invoke(
            bundle=substituted_bundle,
            request=request,
        )
        try:
            self.assertNotEqual(completed.returncode, 0)
            self.assertEqual((completed.stdout, completed.stderr), (b"", b""))
            self.assertEqual(tuple(output.iterdir()), ())
        finally:
            temporary.cleanup()


if __name__ == "__main__":
    unittest.main()
