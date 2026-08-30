from __future__ import annotations

import argparse
import io
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest import mock

import proofgraph.verification_native_darwin_operator_cli_v2 as cli_v2
from proofgraph.verification_native_darwin_operator_cli_v2 import (
    _absolute_path,
    main,
)


class NativeDarwinQualificationCLIV2Tests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="pg-darwin-cli-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve(strict=True)
        self.paths = {
            name: self.root / name
            for name in (
                "candidate",
                "closure-review",
                "corpus",
                "qualification",
                "publication",
                "request",
            )
        }
        self.record = SimpleNamespace(
            to_dict=lambda: {
                "schema_version": 1,
                "record_type": "proofgraph.native-darwin-cli-test/2",
                "authority_effect": "none",
            }
        )

    def test_help_exposes_full_manifest_last_operator_surface(self) -> None:
        parser = cli_v2._parser()
        choices = parser._subparsers._group_actions[0].choices
        self.assertEqual(
            set(choices),
            {"create-request", "preflight", "run", "verify-output"},
        )
        self.assertNotIn("low-level-run", choices)

    def test_path_parser_rejects_relative_and_noncanonical_paths(self) -> None:
        for value in ("candidate.json", "/", "//tmp/candidate", "/tmp/../candidate"):
            with self.subTest(value=value), self.assertRaises(
                argparse.ArgumentTypeError
            ):
                _absolute_path(value)

    def test_create_request_routes_all_exact_paths_and_publishes_request(self) -> None:
        stdout = SimpleNamespace(buffer=io.BytesIO())
        with (
            mock.patch.object(
                cli_v2,
                "create_native_darwin_qualification_request_v2",
                return_value=self.record,
            ) as create,
            mock.patch.object(
                cli_v2,
                "write_native_darwin_qualification_request_v2",
            ) as write,
            mock.patch.object(cli_v2.sys, "stdout", stdout),
        ):
            result = main(
                [
                    "create-request",
                    "--candidate",
                    self.paths["candidate"].as_posix(),
                    "--runtime-closure-review",
                    self.paths["closure-review"].as_posix(),
                    "--corpus-input-archive",
                    self.paths["corpus"].as_posix(),
                    "--qualification-root",
                    self.paths["qualification"].as_posix(),
                    "--publication-directory",
                    self.paths["publication"].as_posix(),
                    "--request-output",
                    self.paths["request"].as_posix(),
                ]
            )

        self.assertEqual(result, 0)
        create.assert_called_once_with(
            candidate_path=self.paths["candidate"],
            runtime_closure_review_path=self.paths["closure-review"],
            operational_corpus_input_archive_path=self.paths["corpus"],
            qualification_root=self.paths["qualification"],
            publication_directory=self.paths["publication"],
        )
        write.assert_called_once_with(self.paths["request"], self.record)
        self.assertIn(b'"authority_effect":"none"', stdout.buffer.getvalue())

    def test_preflight_run_and_verify_route_through_operator(self) -> None:
        request = object()
        cases = (
            (
                ["preflight", self.paths["request"].as_posix()],
                "preflight_native_darwin_qualification_v2",
                request,
            ),
            (
                ["run", self.paths["request"].as_posix()],
                "run_native_darwin_qualification_v2",
                request,
            ),
            (
                ["verify-output", self.paths["publication"].as_posix()],
                "verify_native_darwin_qualification_output_v2",
                self.paths["publication"],
            ),
        )
        for arguments, operation_name, expected_argument in cases:
            with self.subTest(command=arguments[0]):
                stdout = SimpleNamespace(buffer=io.BytesIO())
                with (
                    mock.patch.object(
                        cli_v2,
                        "read_native_darwin_qualification_request_v2",
                        return_value=request,
                    ),
                    mock.patch.object(
                        cli_v2,
                        operation_name,
                        return_value=self.record,
                    ) as operation,
                    mock.patch.object(cli_v2.sys, "stdout", stdout),
                ):
                    result = main(arguments)
                self.assertEqual(result, 0)
                operation.assert_called_once_with(expected_argument)
                self.assertIn(b'"authority_effect":"none"', stdout.buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
