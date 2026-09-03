from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest import mock


from tests.test_php54_sat_lrat_campaign_e2e import (
    ROOT,
    _exact_cadical,
    explicit_authority,
)
from proofgraph.campaign import BoundedLocalCampaignExecutor, CampaignRunnerError
from proofgraph.errors import PolicyError
from proofgraph.graph import DependencyClosure
from proofgraph.interfaces import ExecutionResult
from proofgraph.models import (
    Artifact,
    AuditRecord,
    ClosureRecord,
    ClosureRouteSubject,
    EvidenceEdge,
    ReproductionExecutionRecord,
    ReproductionRecord,
    ValidationRecord,
)
from proofgraph.runtime import RuntimeWorkspace
from tools.lock_php54_sat_lrat_package import (
    INDEPENDENT_CAPABILITY,
    PACKAGE_RELATIVE,
    RAW_MEDIA_TYPE,
)
from tools.run_php54_sat_lrat_campaign import (
    EXPECTED_STDERR,
    EXPECTED_STDOUT,
    PHP54CampaignError,
    prepare_php54_sat_lrat_campaign,
    run_php54_sat_lrat_campaign,
)
from tests.historical_v1_test_support import (  # noqa: E402
    requires_historical_v1_campaign_runtime,
)


@requires_historical_v1_campaign_runtime
class PHP54SATLRATCampaignFailureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.cadical = _exact_cadical()
        if cls.cadical is None:
            raise unittest.SkipTest("exact reviewed static CaDiCaL is unavailable")
        cls.temporary = tempfile.TemporaryDirectory(prefix="php54-campaign-failures-")
        cls.base = Path(cls.temporary.name)
        cls.preparation = prepare_php54_sat_lrat_campaign(
            ROOT / PACKAGE_RELATIVE,
            cls.base / "published",
            requested_by="test-only failure coordinator",
            requested_at="2026-08-16T12:00:00Z",
        )
        cls.authority = explicit_authority(cls.preparation)
        proof = cls.base / "fixture.lrat"
        completed = subprocess.run(
            [
                str(cls.cadical),
                "--strict",
                "--lrat",
                "--no-binary",
                "--factor=false",
                "--seed=0",
                str(cls.preparation.source_root / "instance.cnf"),
                str(proof),
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=30,
        )
        if (
            completed.returncode != 20
            or completed.stdout != EXPECTED_STDOUT
            or completed.stderr != EXPECTED_STDERR
        ):
            raise unittest.SkipTest("reviewed CaDiCaL did not reproduce its raw contract")
        cls.valid_proof = proof.read_bytes()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def _run(self, name: str, *, cadical: Path | None = None):
        return run_php54_sat_lrat_campaign(
            self.preparation,
            self.base / name,
            cadical_path=self.cadical if cadical is None else cadical,
            legacy_approval=self.authority[0],
            semantic_review_approval=self.authority[1],
            preflight=self.authority[2],
            activation=self.authority[3],
        )

    def _assert_no_authority(
        self,
        name: str,
        *,
        candidate_and_leaf_graph_may_exist: bool = False,
    ) -> None:
        run_root = self.base / name
        runtime = run_root / "runtime"
        if runtime.is_dir():
            with RuntimeWorkspace(runtime) as workspace:
                artifacts = workspace.typed_records(Artifact)
                edges = workspace.typed_records(EvidenceEdge)
                dependencies = workspace.typed_records(DependencyClosure)
                if candidate_and_leaf_graph_may_exist:
                    # The generic runner imports and stages its one leaf edge and
                    # dependency before calling the semantic route evaluator.
                    # They are inert without an eligible ClosureRecord.
                    self.assertEqual(len(artifacts), 2)
                    self.assertIn(self.preparation.statement, artifacts)
                    self.assertEqual(len(edges), 1)
                    self.assertEqual(len(dependencies), 1)
                else:
                    self.assertEqual(artifacts, (self.preparation.statement,))
                    self.assertEqual(edges, ())
                    self.assertEqual(dependencies, ())
                self.assertEqual(workspace.typed_records(ClosureRecord), ())
                self.assertEqual(workspace.typed_records(ClosureRouteSubject), ())
                self.assertEqual(workspace.typed_records(AuditRecord), ())
                self.assertEqual(workspace.typed_records(ReproductionRecord), ())
                self.assertEqual(
                    workspace.typed_records(ReproductionExecutionRecord), ()
                )
        self.assertFalse((run_root / "runtime-only-v2").exists())

    @staticmethod
    def _result(
        request,
        *,
        proof: bytes | None,
        exit_code: int | None,
        exit_status: str,
        timed_out: bool,
        extra: bool = False,
    ) -> ExecutionResult:
        request.output_directory.mkdir(parents=True, exist_ok=True)
        paths: list[Path] = []
        if proof is not None:
            candidate = request.output_directory / "candidate.lrat"
            candidate.write_bytes(proof)
            paths.append(candidate)
        if extra:
            extra_path = request.output_directory / "extra.lrat"
            extra_path.write_bytes(b"0\n")
            paths.append(extra_path)
        return ExecutionResult(
            exit_code=exit_code,
            exit_status=exit_status,
            stdout=EXPECTED_STDOUT,
            stderr=EXPECTED_STDERR,
            wall_time_seconds=0.001,
            timed_out=timed_out,
            peak_memory_bytes=1,
            isolation_backend=BoundedLocalCampaignExecutor.isolation_backend,
            output_paths=tuple(paths),
        )

    def test_wrong_symlink_and_in_repository_binaries_fail_closed(self) -> None:
        wrong_name = "wrong-binary"
        wrong = Path("/usr/bin/true").resolve(strict=True)
        with self.assertRaises(PHP54CampaignError):
            self._run(wrong_name, cadical=wrong)
        self.assertFalse((self.base / wrong_name).exists())

        with tempfile.TemporaryDirectory(prefix="php54-symlink-") as raw:
            link = Path(raw) / "cadical"
            link.symlink_to(self.cadical)
            with self.assertRaises(PHP54CampaignError):
                self._run("symlink-binary", cadical=link)
        self.assertFalse((self.base / "symlink-binary").exists())

        with tempfile.TemporaryDirectory(
            prefix=".php54-in-repo-binary-", dir=ROOT
        ) as raw:
            copied = Path(raw) / "cadical"
            shutil.copyfile(self.cadical, copied)
            copied.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
            with self.assertRaises(CampaignRunnerError):
                self._run("in-repository-binary", cadical=copied)
        self._assert_no_authority("in-repository-binary")

    def test_exit_three_and_timeout_after_valid_output_never_import(self) -> None:
        scenarios = {
            "exit-three": {
                "exit_code": 3,
                "exit_status": "failed",
                "timed_out": False,
            },
            "timeout-after-valid-output": {
                "exit_code": -9,
                "exit_status": "timed_out",
                "timed_out": True,
            },
        }
        for name, fields in scenarios.items():
            with self.subTest(name=name):
                def execute(_executor, request, fields=fields):
                    return self._result(request, proof=self.valid_proof, **fields)

                with mock.patch.object(
                    BoundedLocalCampaignExecutor, "execute", new=execute
                ), self.assertRaises(PHP54CampaignError):
                    self._run(name)
                self._assert_no_authority(name)

    def test_missing_extra_and_malformed_outputs_never_authorize(self) -> None:
        scenarios = {
            "missing-output": {
                "proof": None,
                "extra": False,
                "exception": PHP54CampaignError,
            },
            "extra-output": {
                "proof": self.valid_proof,
                "extra": True,
                "exception": CampaignRunnerError,
            },
            "malformed-proof": {
                "proof": b"1 0\nthis is not a semantic LRAT refutation\n",
                "extra": False,
                "exception": PHP54CampaignError,
            },
        }
        for name, fields in scenarios.items():
            with self.subTest(name=name):
                def execute(_executor, request, fields=fields):
                    return self._result(
                        request,
                        proof=fields["proof"],
                        extra=fields["extra"],
                        exit_code=20,
                        exit_status="failed",
                        timed_out=False,
                    )

                with mock.patch.object(
                    BoundedLocalCampaignExecutor, "execute", new=execute
                ), self.assertRaises(fields["exception"]):
                    self._run(name)
                self._assert_no_authority(name)

    def test_materialized_formula_mutation_fails_before_any_closure(self) -> None:
        original = BoundedLocalCampaignExecutor.execute

        def mutate_input(executor, request):
            self.assertEqual(len(request.input_paths), 1)
            request.input_paths[0].write_bytes(b"p cnf 1 1\n1 0\n")
            return original(executor, request)

        with mock.patch.object(
            BoundedLocalCampaignExecutor, "execute", new=mutate_input
        ), self.assertRaises(PHP54CampaignError):
            self._run("mutated-materialized-input")
        self._assert_no_authority("mutated-materialized-input")

    def test_semantic_validator_disagreement_cannot_close(self) -> None:
        from tools import run_php54_sat_lrat_campaign as runner_module

        original = runner_module.execute_artifact_validation

        def disagree(*args, **kwargs):
            evidence = original(*args, **kwargs)
            artifact = kwargs["artifact"]
            capability = kwargs["capability"]
            if artifact.media_type == RAW_MEDIA_TYPE and capability == INDEPENDENT_CAPABILITY:
                rejected = replace(
                    evidence.validation,
                    digest="",
                    result=False,
                ).with_digest()
                self.assertIs(type(rejected), ValidationRecord)
                return replace(evidence, validation=rejected)
            return evidence

        with mock.patch.object(
            runner_module, "execute_artifact_validation", new=disagree
        ), self.assertRaises(PolicyError):
            self._run("validator-disagreement")
        self._assert_no_authority(
            "validator-disagreement",
            candidate_and_leaf_graph_may_exist=True,
        )


if __name__ == "__main__":
    unittest.main()
