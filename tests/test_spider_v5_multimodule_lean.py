from __future__ import annotations

from dataclasses import replace
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from proofgraph.canonical import sha256_digest
from proofgraph.storage import FilesystemContentAddressedStore
from proofgraph_research.campaign import ResearchAttemptExecutor
from proofgraph_research.models import ResearchCheckVerdict
from proofgraph_research.resource_usage import process_peak_memory_bytes
from proofgraph_spider_research import end_to_end_lean as v4_lean
from proofgraph_spider_research import end_to_end_v5_lean as v5_lean
from proofgraph_spider_research.end_to_end_wire import LeanGoal, lean_command_digest


ADAPTER = "proofgraph.spiders.research.v5-lean-test.v1"
FRONTIER = sha256_digest(b"v5-lean-frontier")
MODULE = "ProofGraphSpiderUniversal.GeneratedV5Candidate"
AUDIT_MODULE = MODULE + "Audit"
THEOREM = MODULE + ".target"
EXPECTED_TYPE = "True"
SOURCE_PATH = MODULE.replace(".", "/") + ".lean"
AUDIT_PATH = AUDIT_MODULE.replace(".", "/") + ".lean"
SUPPORT_PATHS = tuple(
    f"ProofGraphSpiderUniversal/CheckedSupport{index}.lean"
    for index in range(5)
)
RUNTIME_ALLOWED_AXIOMS = ("Classical.choice", "Quot.sound", "propext")


class _Fixture:
    def __init__(
        self,
        root: Path,
        *,
        assembly: bool,
        leaf_support_count: int = 0,
        allowed_axioms: tuple[str, ...] = (),
        reported_axioms: tuple[str, ...] = (),
    ) -> None:
        self.root = root
        self.candidate = b"theorem target : True := True.intro\n"
        self.audit = v5_lean.build_deterministic_lean_audit_source(
            module_name=MODULE,
            theorem_name=THEOREM,
            expected_rendered_type=EXPECTED_TYPE,
        )
        self.root_source = f"import {AUDIT_MODULE}\n".encode()
        self.supports = {
            path: f"theorem checkedSupport{index} : True := True.intro\n".encode()
            for index, path in enumerate(SUPPORT_PATHS)
        }
        support_paths = (
            SUPPORT_PATHS if assembly else SUPPORT_PATHS[:leaf_support_count]
        )
        self.sources = {
            v5_lean.V5_LEAN_ROOT_SOURCE_PATH: self.root_source,
            SOURCE_PATH: self.candidate,
            AUDIT_PATH: self.audit,
            **{path: self.supports[path] for path in support_paths},
        }

        expected_paths = tuple(sorted(self.sources))
        axiom_report = (
            f"'{THEOREM}' depends on axioms: "
            f"[{',\n '.join(reported_axioms)}]"
            if reported_axioms
            else f"'{THEOREM}' does not depend on any axioms"
        )
        script = (
            "from pathlib import Path\n"
            f"expected = {expected_paths!r}\n"
            "for relative in expected:\n"
            f"    assert Path({v5_lean.LEAN_SOURCE_ROOT!r}, relative).is_file()\n"
            f"assert Path({v5_lean.LEAN_SOURCE_ROOT!r}, "
            f"{v5_lean.V5_LEAN_ROOT_SOURCE_PATH!r}).read_bytes() == "
            f"{self.root_source!r}\n"
            f"print({v5_lean.LEAN_EXACT_TYPE_AUDIT_MARKER!r})\n"
            f"print({axiom_report!r})\n"
        ).encode()
        base_files = {
            "fake_lean.py": script,
            "lakefile.toml": b'name = "FakeV5Lean"\n',
            "lean-toolchain": b"fake\n",
            "lean/ProofGraphSpiderUniversal.lean": (
                b"import ProofGraphSpiderUniversal.FourTwosV5Goals\n"
            ),
        }
        self.base_archive = v5_lean.build_lean_source_archive(base_files)
        self.source_archive = v5_lean.build_lean_source_archive(self.sources)
        command = (sys.executable, "fake_lean.py")
        inner = LeanGoal(
            task_claim_digest=sha256_digest(b"v5-lean-task"),
            module_name=MODULE,
            audit_module_name=AUDIT_MODULE,
            theorem_name=THEOREM,
            expected_rendered_type=EXPECTED_TYPE,
            source_path=SOURCE_PATH,
            audit_path=AUDIT_PATH,
            base_project_payload_digest=sha256_digest(self.base_archive),
            source_payload_digest=sha256_digest(self.source_archive),
            toolchain_digest=v5_lean.resolved_lean_toolchain_digest(command),
            command=command,
            command_digest=lean_command_digest(command),
            allowed_axioms=allowed_axioms,
        )
        self.goal = v5_lean.V5LeanGoal(
            goal_kind=(
                v5_lean.V5_LEAN_ASSEMBLY_KIND
                if assembly
                else v5_lean.V5_LEAN_LEAF_KIND
            ),
            lean_goal=inner,
            candidate_source_payload_digest=sha256_digest(self.candidate),
            audit_source_payload_digest=sha256_digest(self.audit),
            root_source_path=v5_lean.V5_LEAN_ROOT_SOURCE_PATH,
            root_source_payload_digest=sha256_digest(self.root_source),
            support_source_paths=support_paths,
            support_source_payload_digests=tuple(
                sha256_digest(self.supports[path]) for path in support_paths
            ),
        )
        self.store = FilesystemContentAddressedStore(root / "cas")
        for payload in (
            self.goal.to_bytes(),
            self.base_archive,
            self.source_archive,
            *self.sources.values(),
        ):
            self.store.put(payload, expected_id=sha256_digest(payload))
        self.action = v5_lean.build_v5_lean_check_action(
            adapter_id=ADAPTER,
            frontier_digest=FRONTIER,
            goal=self.goal,
            max_wall_time_ms=5_000,
            max_peak_memory_bytes=512 * 1024 * 1024,
        )
        required = {
            self.action.envelope.target_digest,
            *self.action.envelope.context_digests,
        }
        self.resolved = {digest: self.store.get(digest) for digest in required}

    def with_source_archive(
        self,
        archive: bytes,
        *,
        base_archive: bytes | None = None,
    ) -> v5_lean.V5LeanGoal:
        base = self.base_archive if base_archive is None else base_archive
        inner = replace(
            self.goal.lean_goal,
            source_payload_digest=sha256_digest(archive),
            base_project_payload_digest=sha256_digest(base),
        )
        return replace(self.goal, lean_goal=inner)


class V5LeanGoalContractTests(unittest.TestCase):
    def test_leaf_and_assembly_contracts_round_trip_and_bind_distinct_boundary(
        self,
    ) -> None:
        for assembly in (False, True):
            with self.subTest(assembly=assembly), tempfile.TemporaryDirectory() as tmp:
                fixture = _Fixture(Path(tmp), assembly=assembly)
                reopened = v5_lean.V5LeanGoal.from_bytes(fixture.goal.to_bytes())
                self.assertEqual(reopened, fixture.goal)
                self.assertEqual(
                    v5_lean.validate_v5_lean_source_archive(
                        reopened,
                        fixture.source_archive,
                        base_project_archive=fixture.base_archive,
                    ),
                    tuple(sorted(fixture.sources)),
                )
                expected_count = 5 if assembly else 0
                self.assertEqual(len(reopened.support_source_paths), expected_count)

                action = fixture.action
                self.assertEqual(
                    action.binding.action_kind,
                    v5_lean.V5_LEAN_CHECK_ACTION_KIND,
                )
                self.assertEqual(
                    action.binding.checker_capability,
                    v5_lean.V5_LEAN_CHECKER_CAPABILITY,
                )
                self.assertNotEqual(
                    action.binding.action_kind,
                    v4_lean.LEAN_CHECK_ACTION_KIND,
                )
                self.assertNotEqual(
                    action.binding.worker_identity_digest,
                    v4_lean.deterministic_lean_worker_identity(),
                )
                self.assertNotEqual(
                    action.binding.checker_identity_digest,
                    v4_lean.deterministic_lean_checker_identity(),
                )
                self.assertEqual(
                    action.new_input_blobs[0].media_type,
                    v5_lean.V5_LEAN_GOAL_MEDIA_TYPE,
                )
                for payload in fixture.sources.values():
                    self.assertIn(
                        sha256_digest(payload),
                        action.envelope.context_digests,
                    )

    def test_contract_rejects_support_count_order_and_path_collisions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            assembly = _Fixture(Path(tmp), assembly=True)
            with self.assertRaisesRegex(ValueError, "exactly 5"):
                replace(
                    assembly.goal,
                    support_source_paths=assembly.goal.support_source_paths[:-1],
                    support_source_payload_digests=(
                        assembly.goal.support_source_payload_digests[:-1]
                    ),
                )
            with self.assertRaisesRegex(ValueError, "sorted"):
                replace(
                    assembly.goal,
                    support_source_paths=tuple(
                        reversed(assembly.goal.support_source_paths)
                    ),
                    support_source_payload_digests=tuple(
                        reversed(assembly.goal.support_source_payload_digests)
                    ),
                )
            colliding_paths = (
                SOURCE_PATH,
                *assembly.goal.support_source_paths[1:],
            )
            with self.assertRaisesRegex(ValueError, "path collision"):
                replace(
                    assembly.goal,
                    support_source_paths=tuple(sorted(colliding_paths)),
                    support_source_payload_digests=tuple(
                        sha256_digest(b"collision") for _ in range(5)
                    ),
                )

            leaf = _Fixture(Path(tmp), assembly=False)
            with self.assertRaisesRegex(ValueError, "at most 4"):
                replace(
                    leaf.goal,
                    support_source_paths=(
                        *SUPPORT_PATHS[:4],
                        "ProofGraphSpiderUniversal/CheckedSupport5.lean",
                    ),
                    support_source_payload_digests=tuple(
                        sha256_digest(f"leaf support {index}".encode())
                        for index in range(5)
                    ),
                )

    def test_archive_rejects_missing_extra_swapped_and_executable_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = _Fixture(Path(tmp), assembly=True)
            malformed_sources: list[tuple[str, dict[str, bytes]]] = []

            missing = dict(fixture.sources)
            missing.pop(SUPPORT_PATHS[0])
            malformed_sources.append(("missing", missing))

            extra = dict(fixture.sources)
            extra["ProofGraphSpiderUniversal/Unexpected.lean"] = b"#check True\n"
            malformed_sources.append(("extra", extra))

            swapped = dict(fixture.sources)
            swapped[SUPPORT_PATHS[0]], swapped[SUPPORT_PATHS[1]] = (
                swapped[SUPPORT_PATHS[1]],
                swapped[SUPPORT_PATHS[0]],
            )
            malformed_sources.append(("swapped", swapped))

            for label, sources in malformed_sources:
                with self.subTest(label=label):
                    archive = v5_lean.build_lean_source_archive(sources)
                    goal = fixture.with_source_archive(archive)
                    with self.assertRaises(ValueError):
                        v5_lean.validate_v5_lean_source_archive(
                            goal,
                            archive,
                            base_project_archive=fixture.base_archive,
                        )

            executable_root = Path(tmp) / "executable-source"
            executable_root.mkdir()
            for relative, payload in fixture.sources.items():
                destination = executable_root / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(payload)
            (executable_root / SUPPORT_PATHS[0]).chmod(0o755)
            executable_archive = v5_lean.build_lean_project_archive(executable_root)
            executable_goal = fixture.with_source_archive(executable_archive)
            with self.assertRaisesRegex(ValueError, "nonexecutable"):
                v5_lean.validate_v5_lean_source_archive(
                    executable_goal,
                    executable_archive,
                    base_project_archive=fixture.base_archive,
                )

    def test_only_the_exact_aggregate_root_may_replace_a_base_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = _Fixture(Path(tmp), assembly=True)
            base_files = {
                "fake_lean.py": b"print('unused')\n",
                "lakefile.toml": b'name = "Collision"\n',
                "lean-toolchain": b"fake\n",
                "lean/ProofGraphSpiderUniversal.lean": b"#check True\n",
                f"lean/{SUPPORT_PATHS[0]}": b"immutable collision\n",
            }
            colliding_base = v5_lean.build_lean_source_archive(base_files)
            goal = fixture.with_source_archive(
                fixture.source_archive,
                base_archive=colliding_base,
            )
            with self.assertRaisesRegex(ValueError, "immutable base path"):
                v5_lean.validate_v5_lean_source_archive(
                    goal,
                    fixture.source_archive,
                    base_project_archive=colliding_base,
                )


class V5LeanExecutionTests(unittest.TestCase):
    def test_default_memory_sampler_is_platform_aware(self) -> None:
        defaults = v5_lean.V5DeterministicLeanAttemptExecutor.__init__.__kwdefaults__
        self.assertIsNotNone(defaults)
        assert defaults is not None
        self.assertIs(defaults["peak_memory_bytes"], process_peak_memory_bytes)

    def test_leaf_with_prior_checked_support_runs_and_replays_from_cas(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = _Fixture(
                Path(tmp), assembly=False, leaf_support_count=3
            )
            self.assertEqual(fixture.goal.support_source_paths, SUPPORT_PATHS[:3])
            reconstructed = v5_lean.reconstruct_v5_lean_check_action_from_cas(
                store=fixture.store,
                adapter_id=ADAPTER,
                frontier_digest=FRONTIER,
                goal_payload_digest=fixture.goal.payload_digest,
                max_wall_time_ms=5_000,
                max_peak_memory_bytes=512 * 1024 * 1024,
            )
            ticks = iter((1_000_000_000, 1_005_000_000))
            attempt = v5_lean.V5DeterministicLeanAttemptExecutor(
                fixture.store,
                monotonic_ns=ticks.__next__,
                peak_memory_bytes=lambda: 1_024,
            ).execute(reconstructed, fixture.resolved)
            self.assertIsNotNone(attempt.check_result)
            assert attempt.check_result is not None
            self.assertIs(
                attempt.check_result.verdict,
                ResearchCheckVerdict.VALID_CANDIDATE,
            )

    def test_allowed_axiom_surface_passes_but_custom_axiom_is_partial(self) -> None:
        cases = (
            (
                "runtime allowlist",
                RUNTIME_ALLOWED_AXIOMS,
                ResearchCheckVerdict.VALID_CANDIDATE,
                ("v5-lean-goal-exact-pass",),
            ),
            (
                "unallowed custom axiom",
                (*RUNTIME_ALLOWED_AXIOMS, "Synthetic.custom"),
                ResearchCheckVerdict.INCONCLUSIVE,
                ("v5-lean-goal-partial",),
            ),
        )
        for label, reported_axioms, verdict, reasons in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                fixture = _Fixture(
                    Path(tmp),
                    assembly=False,
                    allowed_axioms=RUNTIME_ALLOWED_AXIOMS,
                    reported_axioms=reported_axioms,
                )
                ticks = iter((1_000_000_000, 1_005_000_000))
                attempt = v5_lean.V5DeterministicLeanAttemptExecutor(
                    fixture.store,
                    monotonic_ns=ticks.__next__,
                    peak_memory_bytes=lambda: 1_024,
                ).execute(fixture.action, fixture.resolved)

                self.assertIsNotNone(attempt.check_result)
                assert attempt.check_result is not None
                self.assertIs(attempt.check_result.verdict, verdict)
                self.assertEqual(attempt.check_result.reason_codes, reasons)

    def test_fake_multimodule_command_runs_and_replays_from_cas(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = _Fixture(Path(tmp), assembly=True)
            reconstructed = v5_lean.reconstruct_v5_lean_check_action_from_cas(
                store=fixture.store,
                adapter_id=ADAPTER,
                frontier_digest=FRONTIER,
                goal_payload_digest=fixture.goal.payload_digest,
                max_wall_time_ms=5_000,
                max_peak_memory_bytes=512 * 1024 * 1024,
            )
            self.assertEqual(reconstructed.binding, fixture.action.binding)
            self.assertEqual(reconstructed.envelope, fixture.action.envelope)
            self.assertEqual(reconstructed.new_input_blobs, ())

            ticks = iter((1_000_000_000, 1_005_000_000))
            executor = v5_lean.V5DeterministicLeanAttemptExecutor(
                fixture.store,
                monotonic_ns=ticks.__next__,
                peak_memory_bytes=lambda: 1_024,
            )
            self.assertIsInstance(executor, ResearchAttemptExecutor)
            original_execute = v5_lean._execute
            with patch.object(
                v5_lean,
                "_execute",
                wraps=original_execute,
            ) as execute:
                attempt = executor.execute(reconstructed, fixture.resolved)

            attempt.__post_init__()
            self.assertEqual(execute.call_count, 2)
            self.assertIsNotNone(attempt.submission)
            self.assertIsNotNone(attempt.check_result)
            assert attempt.check_result is not None
            self.assertIs(
                attempt.check_result.verdict,
                ResearchCheckVerdict.VALID_CANDIDATE,
            )
            self.assertEqual(
                attempt.check_result.reason_codes,
                ("v5-lean-goal-exact-pass",),
            )
            self.assertEqual(attempt.telemetry.measurement_state, "measured")
            self.assertEqual(attempt.telemetry.wall_time_ms, 5)

    def test_cas_reconstruction_fails_without_independent_support_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fixture = _Fixture(Path(tmp), assembly=True)
            incomplete = FilesystemContentAddressedStore(Path(tmp) / "incomplete-cas")
            # Exercise the fifth assembly-only support explicitly: dropping it
            # must not silently weaken assembly to the old four-module shape.
            missing = sha256_digest(fixture.supports[SUPPORT_PATHS[-1]])
            for digest, payload in fixture.resolved.items():
                if digest != missing:
                    incomplete.put(payload, expected_id=digest)
            with self.assertRaisesRegex(ValueError, "absent from CAS"):
                v5_lean.reconstruct_v5_lean_check_action_from_cas(
                    store=incomplete,
                    adapter_id=ADAPTER,
                    frontier_digest=FRONTIER,
                    goal_payload_digest=fixture.goal.payload_digest,
                    max_wall_time_ms=5_000,
                    max_peak_memory_bytes=512 * 1024 * 1024,
                )


if __name__ == "__main__":
    unittest.main()
