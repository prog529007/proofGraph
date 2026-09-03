from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
for _path in (ROOT, ROOT / "src"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from proofgraph.campaign import (  # noqa: E402
    BoundedLocalCampaignExecutor,
    ProducerIsolationReceiptV2,
    campaign_records,
)
from proofgraph.executor import LocalExecutor  # noqa: E402
from proofgraph.interfaces import ExecutionRequest, ExecutionResult  # noqa: E402
from proofgraph.runtime import RuntimeWorkspace  # noqa: E402
from tools.lock_generated_gf2_package import PACKAGE_RELATIVE  # noqa: E402
from tools.run_generated_gf2_campaign import (  # noqa: E402
    GeneratedGF2CampaignError,
    prepare_generated_gf2_campaign,
    run_generated_gf2_campaign,
)
from tests.test_generated_gf2_campaign_e2e import explicit_authority  # noqa: E402
from tests.historical_v1_test_support import (  # noqa: E402
    requires_historical_v1_campaign_runtime,
)


def _load_discover(path: Path):
    namespace = {
        "__file__": str(path),
        "__name__": "failure_test_discover",
    }
    exec(compile(path.read_bytes(), str(path), "exec"), namespace)
    return type("LoadedDiscover", (), {"produce": staticmethod(namespace["produce"])})


@requires_historical_v1_campaign_runtime
class GeneratedGF2CampaignFailureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="gf2-campaign-failure-")
        self.root = Path(self.temporary.name)
        self.preparation = prepare_generated_gf2_campaign(
            "positive",
            ROOT / PACKAGE_RELATIVE / "positive",
            self.root / "published",
            requested_by="test-only failure coordinator",
            requested_at="2026-08-16T12:00:00Z",
        )
        self.authority = explicit_authority(self.preparation)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _run(self, name: str, *, preparation=None) -> Path:
        workspace = self.root / name
        selected = self.preparation if preparation is None else preparation
        with self.assertRaises(Exception):
            run_generated_gf2_campaign(
                selected,
                workspace,
                legacy_approval=self.authority[0],
                semantic_review_approval=self.authority[1],
                preflight=self.authority[2],
                activation=self.authority[3],
            )
        return workspace / "runtime"

    def _assert_no_result_authority(self, runtime: Path) -> None:
        if not runtime.exists():
            return
        with RuntimeWorkspace(runtime) as reopened:
            reopened.validate_integrity()
            self.assertEqual(tuple(reopened.ledger.records(kind="ClosureRecord")), ())
            self.assertEqual(tuple(reopened.ledger.records(kind="ReproductionRecord")), ())
            self.assertEqual(
                tuple(reopened.ledger.records(kind="ReproductionExecutionRecord")),
                (),
            )

    def test_operation_limit_exit_three_is_unresolved_not_a_disproof(self) -> None:
        def exit_three(
            executor: BoundedLocalCampaignExecutor,
            request: ExecutionRequest,
        ) -> ExecutionResult:
            return ExecutionResult(
                exit_code=3,
                exit_status="failed",
                stdout=b"",
                stderr=b"operation limit exhausted; no certificate produced\n",
                wall_time_seconds=0.01,
                timed_out=False,
                peak_memory_bytes=None,
                isolation_backend=executor.isolation_backend,
                output_paths=(),
            )

        with patch.object(BoundedLocalCampaignExecutor, "execute", new=exit_three):
            runtime = self._run("exit-three")
        self._assert_no_result_authority(runtime)
        with RuntimeWorkspace(runtime) as reopened:
            receipts = campaign_records(reopened, ProducerIsolationReceiptV2)
        self.assertEqual(len(receipts), 1)
        self.assertEqual(receipts[0].raw_exit_code, 3)
        self.assertEqual(receipts[0].expected_exit_code, 0)
        self.assertFalse(receipts[0].timed_out)

    def test_timeout_after_valid_output_does_not_import_or_close(self) -> None:
        discover = _load_discover(self.preparation.source_root / "discover.py")

        def timeout_after_output(
            executor: BoundedLocalCampaignExecutor,
            request: ExecutionRequest,
        ) -> ExecutionResult:
            payload = request.input_paths[0].read_bytes()
            candidate = discover.produce(payload, operation_limit=1000)
            output = request.output_directory / "candidate.json"
            output.write_bytes(candidate)
            return ExecutionResult(
                exit_code=-9,
                exit_status="timed_out",
                stdout=b"",
                stderr=b"",
                wall_time_seconds=5.0,
                timed_out=True,
                peak_memory_bytes=None,
                isolation_backend=executor.isolation_backend,
                output_paths=(output,),
            )

        with patch.object(
            BoundedLocalCampaignExecutor, "execute", new=timeout_after_output
        ):
            runtime = self._run("timeout-valid-output")
        self._assert_no_result_authority(runtime)
        with RuntimeWorkspace(runtime) as reopened:
            receipts = campaign_records(reopened, ProducerIsolationReceiptV2)
        # Timeout is rejected before candidate import.  The core may fail
        # before minting a repository-withheld receipt; if retained, its raw
        # timeout facts must remain exact.
        self.assertLessEqual(len(receipts), 1)
        if receipts:
            self.assertTrue(receipts[0].timed_out)
            self.assertEqual(receipts[0].raw_exit_status, "timed_out")

    def test_malformed_output_is_quarantined_without_closure(self) -> None:
        def malformed_output(
            executor: BoundedLocalCampaignExecutor,
            request: ExecutionRequest,
        ) -> ExecutionResult:
            output = request.output_directory / "candidate.json"
            output.write_bytes(b"{}")
            return ExecutionResult(
                exit_code=0,
                exit_status="succeeded",
                stdout=b"",
                stderr=b"",
                wall_time_seconds=0.01,
                timed_out=False,
                peak_memory_bytes=None,
                isolation_backend=executor.isolation_backend,
                output_paths=(output,),
            )

        with patch.object(
            BoundedLocalCampaignExecutor, "execute", new=malformed_output
        ):
            runtime = self._run("malformed-output")
        self._assert_no_result_authority(runtime)

    def test_malformed_root_input_fails_before_campaign_result_authority(self) -> None:
        malformed = replace(self.preparation, statement_payload=b"{}")
        runtime = self._run("malformed-input", preparation=malformed)
        self._assert_no_result_authority(runtime)

        with tempfile.TemporaryDirectory(prefix="gf2-direct-malformed-") as raw:
            root = Path(raw)
            instance = root / "instance.json"
            output = root / "candidate.json"
            instance.write_bytes(b"{}")
            completed = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-S",
                    str(self.preparation.source_root / "discover.py"),
                    "--instance",
                    str(instance),
                    "--operation-limit",
                    "1000",
                    "--output",
                    str(output),
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            self.assertEqual(completed.returncode, 2)
            self.assertFalse(output.exists())

    def test_independent_validator_disagreement_cannot_close(self) -> None:
        original = LocalExecutor.execute

        def disagree(executor: LocalExecutor, request: ExecutionRequest) -> ExecutionResult:
            if any(
                "verify_certificate_independent.py" in argument
                for argument in request.command
            ):
                return ExecutionResult(
                    exit_code=0,
                    exit_status="succeeded",
                    stdout=(
                        b'{"accepted":false,"reason":"injected independent '
                        b'disagreement","schema_version":1}\n'
                    ),
                    stderr=b"",
                    wall_time_seconds=0.01,
                    timed_out=False,
                    peak_memory_bytes=None,
                    isolation_backend=executor.isolation_backend,
                    output_paths=(),
                )
            return original(executor, request)

        with patch.object(LocalExecutor, "execute", new=disagree):
            runtime = self._run("validator-disagreement")
        self._assert_no_result_authority(runtime)
        with RuntimeWorkspace(runtime) as reopened:
            validations = tuple(reopened.ledger.records(kind="ValidationRecord"))
        self.assertTrue(validations)


if __name__ == "__main__":
    unittest.main()
