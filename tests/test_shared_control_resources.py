"""Closed notebook/profile boundaries and optional worker cgroup configuration."""
import argparse
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1] / 'tools'
sys.path.insert(0, str(TOOLS))
import run_shared_codex_control as shared


class SharedControlResourcesTests(unittest.TestCase):
    def test_closed_preparation_has_the_same_research_profile_and_only_shared_mount_names(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            problem = base / 'problem.txt'
            problem.write_text('Reconstruct a theorem using supplied local background.')
            root = base / 'run'
            receipt = shared.prepare(root, problem, 2, 'disabled')
            self.assertEqual(receipt['research_network'], 'disabled')
            for index in range(2):
                worker = root / 'workers' / f'researcher-{index:02d}'
                record = json.loads((worker / 'preparation.json').read_text())
                prompt = (worker / 'research-prompt.txt').read_text()
                self.assertEqual(record['research_network'], 'disabled')
                self.assertIn('/shared', prompt)
                self.assertNotIn(str(root / 'workspace'), prompt)
                self.assertIn('hosted search are disabled', prompt)
                self.assertNotIn('Internet, shell', prompt)
                self.assertFalse((worker / 'logs/status.json').exists())

    def test_portable_execution_does_not_require_systemd(self):
        args = argparse.Namespace()
        with patch.object(shared.sys, 'platform', 'darwin'):
            self.assertIsNone(shared.worker_resource_configuration(args, Path('/example')))
        self.assertEqual(shared.scope_command(['python3', 'worker.py'], None, 0),
                         (['python3', 'worker.py'], None))

    def test_memory_scopes_are_per_worker_and_per_run_and_do_not_group_kill(self):
        args = argparse.Namespace(worker_systemd_slice='proofgraph-team-workers.slice',
            worker_memory_mib=6144, worker_memory_high_mib=5120, worker_unit_prefix='proofgraph-test')
        with patch.object(shared.sys, 'platform', 'linux'), patch.object(shared.os, 'geteuid', return_value=0), \
             patch.object(shared.shutil, 'which', side_effect=lambda name: '/usr/bin/' + name):
            resources = shared.worker_resource_configuration(args, Path('/one-run'))
            other = shared.worker_resource_configuration(args, Path('/another-run'))
        self.assertNotEqual(resources['run_namespace'], other['run_namespace'])
        first, name = shared.scope_command(['worker'], resources, 0)
        _, second = shared.scope_command(['worker'], resources, 1)
        self.assertNotEqual(name, second)
        self.assertIn('MemoryMax=6144M', first)
        self.assertIn('MemoryHigh=5120M', first)
        self.assertIn('OOMPolicy=continue', first)
        self.assertIn(resources['slice'], first)
        self.assertEqual(first[-2:], ['--', 'worker'])
        self.assertNotIn('OOMPolicy=kill', first)

    def test_invalid_scope_properties_fail_before_any_worker_launch(self):
        with patch.object(shared.sys, 'platform', 'linux'), patch.object(shared.os, 'geteuid', return_value=0), \
             patch.object(shared.shutil, 'which', return_value='/usr/bin/systemd-run'):
            for updates in [dict(worker_systemd_slice='../bad.slice'),
                            dict(worker_memory_mib=0), dict(worker_memory_high_mib=7000),
                            dict(worker_unit_prefix='bad/name')]:
                values = dict(worker_systemd_slice='safe.slice', worker_memory_mib=6144,
                              worker_memory_high_mib=5120, worker_unit_prefix='safe')
                values.update(updates)
                with self.subTest(updates=updates), self.assertRaises(ValueError):
                    shared.worker_resource_configuration(argparse.Namespace(**values), Path('/run'))


if __name__ == '__main__':
    unittest.main()
