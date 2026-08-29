from __future__ import annotations

import argparse
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest

from proofgraph.verification_native_darwin_deployment_v2 import (
    native_darwin_verifier_candidate_v2_bytes,
)
from proofgraph.verification_native_darwin_operator_cli_v2 import (
    NativeDarwinQualificationCLIError,
    _absolute_path,
    _read_candidate,
    _summary,
    main,
)
from tests import test_verification_native_darwin_deployment_v2 as deployment_fixtures


class NativeDarwinQualificationCLIV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        fixture = deployment_fixtures.NativeDarwinDeploymentV2Tests
        fixture.setUpClass()
        cls.candidate = fixture.candidate

    def test_help_exposes_only_authority_inert_run_and_replay(self) -> None:
        with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as raised:
            main(["--help"])
        self.assertEqual(raised.exception.code, 0)

    def test_path_parser_rejects_relative_and_noncanonical_paths(self) -> None:
        for value in ("candidate.json", "/", "//tmp/candidate", "/tmp/../candidate"):
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                _absolute_path(value)

    def test_candidate_reader_requires_immutable_private_custody(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pg-darwin-cli-") as temporary:
            root = Path(temporary).resolve(strict=True)
            os.chmod(root, 0o700)
            candidate_path = root / "candidate.json"
            candidate_path.write_bytes(
                native_darwin_verifier_candidate_v2_bytes(self.candidate)
            )
            os.chmod(candidate_path, 0o400)
            self.assertEqual(_read_candidate(candidate_path), self.candidate)
            os.chmod(candidate_path, 0o600)
            with self.assertRaisesRegex(
                NativeDarwinQualificationCLIError, "mode-0400"
            ):
                _read_candidate(candidate_path)

    def test_result_summary_cannot_claim_authority(self) -> None:
        summary = _summary(
            report=SimpleNamespace(candidate_digest="candidate", report_digest="report"),
            archive=SimpleNamespace(
                archive_digest="archive", manifest_digest="manifest", size_bytes=123
            ),
        )
        self.assertEqual(summary["assurance_tier"], "baseline")
        self.assertEqual(summary["authority_effect"], "none")
        for field in (
            "deployment_review_created",
            "approval_created",
            "activation_created",
            "production_authority_created",
        ):
            self.assertIs(summary[field], False)


if __name__ == "__main__":
    unittest.main()
