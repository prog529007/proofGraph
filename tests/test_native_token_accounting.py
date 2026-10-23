from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from proofgraph_research.native_token_accounting import FIELDS, NativeTokenLedger, main


class NativeTokenAccountingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.base = Path(temporary.name).resolve()
        self.home = self.base / 'home'
        self.sessions = self.home / 'sessions/2026/10/22'
        self.sessions.mkdir(parents=True)
        self.root = self.base / 'run'
        self.state = self.base / 'state'
        self.path = self.history(1)
        self.ledger = NativeTokenLedger(self.state, self.root, [self.home])

    def history(self, index):
        return self.sessions / f'rollout-2026-10-22T00-00-00-00000000-0000-0000-0000-{index:012d}.jsonl'

    def append(self, kind, *, count=None, error=None, path=None):
        payload = {'type': kind}
        if kind == 'token_count':
            payload['info'] = {'total_token_usage': dict(zip(FIELDS, [count, count // 2, count // 10, count // 20]))}
        if kind == 'task_complete':
            payload['error'] = error
        event = {'type': 'event_msg', 'timestamp': '2026-10-22T09:00:00Z', 'payload': payload}
        with (path or self.path).open('ab') as stream:
            stream.write(json.dumps(event).encode() + b'\n')

    def turn(self, count, *, path=None, end='task_complete', error=None):
        self.append('task_started', path=path)
        self.append('token_count', count=count, path=path)
        self.append(end, path=path, error=error)

    def test_cumulative_duplicates_and_restart_are_not_added_repeatedly(self):
        self.ledger.initialize()
        self.append('task_started')
        self.append('token_count', count=100)
        self.append('token_count', count=100)
        first = self.ledger.poll()
        self.assertEqual(first['known_subtotal']['input_tokens'], 100)
        self.assertIsNone(first['total'])
        self.ledger = NativeTokenLedger(self.state, self.root, [self.home])
        self.append('token_count', count=150)
        self.append('task_complete')
        result = self.ledger.poll()
        self.assertEqual(result['total']['input_tokens'], 150)
        self.assertEqual(self.ledger.poll()['total'], result['total'])
        self.assertEqual(self.ledger.poll()['collector']['bytes_read'], 0)

    def test_phase_offsets_exclude_prior_work_and_cannot_be_reset(self):
        self.turn(1000)
        initial = self.ledger.initialize()
        self.assertEqual(initial['known_subtotal']['input_tokens'], 0)
        self.turn(1200)
        result = self.ledger.poll()
        self.assertEqual(result['total']['input_tokens'], 200)
        self.assertEqual(result['coverage']['finished_turns'], 1)
        with self.assertRaisesRegex(ValueError, 'refusing to reset'):
            self.ledger.initialize()

    def test_capacity_retry_keeps_later_success_counts_and_unknown_remainder(self):
        self.ledger.initialize()
        self.append('task_started')
        self.append('task_complete', error={'message': 'The selected model is at capacity'})
        self.turn(300, path=self.history(2))
        result = self.ledger.poll()
        self.assertEqual(result['known_subtotal']['input_tokens'], 300)
        self.assertIsNone(result['total'])
        self.assertEqual(result['coverage']['failed_turns'], 1)
        self.assertEqual(result['coverage']['turns_with_unreported_usage'], 1)

    def test_timeout_finalization_and_quota_failure_keep_both_reported_subtotals(self):
        self.ledger.initialize()
        self.turn(100, end='turn_aborted')
        self.turn(20, path=self.history(2))
        self.append('task_started', path=self.history(3))
        self.append('token_count', count=50, path=self.history(3))
        self.append('task_complete', path=self.history(3), error={'message': 'usage limit'})
        result = self.ledger.poll()
        self.assertEqual(result['known_subtotal']['input_tokens'], 170)
        self.assertEqual(result['coverage']['turns_with_unreported_usage'], 2)
        self.assertIsNone(result['total'])

    def test_partial_append_is_read_once_when_completed(self):
        self.ledger.initialize()
        self.append('task_started')
        self.append('token_count', count=100)
        line = self.path.read_bytes().splitlines(keepends=True)[-1]
        self.path.write_bytes(self.path.read_bytes()[:-len(line)] + line[:30])
        partial = self.ledger.poll()
        self.assertEqual(partial['known_subtotal']['input_tokens'], 0)
        self.assertEqual(partial['collector']['pending_bytes'], 30)
        with self.path.open('ab') as stream:
            stream.write(line[30:])
        self.assertEqual(self.ledger.poll()['known_subtotal']['input_tokens'], 100)
        self.assertEqual(self.ledger.poll()['known_subtotal']['input_tokens'], 100)

    def test_initialization_refuses_an_unfinished_baseline_without_spinning(self):
        self.path.write_bytes(b'{"type":"event_msg"')
        with self.assertRaisesRegex(ValueError, 'complete pre-launch baseline'):
            self.ledger.initialize()
        self.assertIsNone(self.ledger.summary()['initialized_utc'])

    def test_large_tool_output_is_skipped_with_bounded_reads(self):
        self.ledger = NativeTokenLedger(self.state, self.root, [self.home], read_limit=4096, line_limit=1024)
        self.ledger.initialize()
        with self.path.open('ab') as stream:
            stream.write(json.dumps({'type': 'response_item', 'payload': 'private-tool-output' * 1000}).encode() + b'\n')
        self.turn(100)
        for _ in range(20):
            result = self.ledger.poll()
            self.assertLessEqual(result['collector']['bytes_read'], 4096)
            if not result['collector']['pending_bytes']:
                break
        self.assertEqual(result['total']['input_tokens'], 100)
        self.assertEqual(result['coverage']['gaps'], [])
        self.assertNotIn('private-tool-output', (self.state / 'native-tokens.json').read_text())

    def test_reader_sigkill_rolls_back_counters_and_offsets_together(self):
        self.ledger.initialize()
        self.turn(100)
        self.turn(200, path=self.history(2))
        source = '''
import sys,time
from proofgraph_research.native_token_accounting import NativeTokenLedger
class Interrupted(NativeTokenLedger):
 def consume(self, db, session, line):
  super().consume(db,session,line)
  if session['cumulative']['input_tokens'] == 200:
   print('ready',flush=True)
   time.sleep(60)
Interrupted(sys.argv[1],sys.argv[2],[sys.argv[3]]).poll()
'''
        process = subprocess.Popen([sys.executable, '-c', source, str(self.state), str(self.root), str(self.home)],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(lambda: process.poll() is None and process.kill())
        self.assertEqual(process.stdout.readline().strip(), 'ready')
        process.kill()
        process.communicate(timeout=10)
        result = NativeTokenLedger(self.state, self.root, [self.home]).poll()
        self.assertEqual(result['total']['input_tokens'], 300)
        self.assertEqual(result['coverage']['finished_turns'], 2)

    def test_native_producer_sigkill_keeps_completed_response_counts(self):
        self.ledger.initialize()
        source = '''
import json,sys,time
with open(sys.argv[1],'ab',buffering=0) as f:
 for payload in [{'type':'task_started'},{'type':'token_count','info':{'total_token_usage':{'input_tokens':80,'cached_input_tokens':40,'output_tokens':8,'reasoning_output_tokens':4}}}]:
  f.write(json.dumps({'type':'event_msg','payload':payload}).encode()+b'\\n')
print('ready',flush=True)
time.sleep(60)
'''
        process = subprocess.Popen([sys.executable, '-c', source, str(self.path)],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(lambda: process.poll() is None and process.kill())
        self.assertEqual(process.stdout.readline().strip(), 'ready')
        self.assertEqual(self.ledger.poll()['known_subtotal']['input_tokens'], 80)
        process.kill()
        process.communicate(timeout=10)
        result = self.ledger.poll()
        self.assertEqual(result['known_subtotal']['input_tokens'], 80)
        self.assertEqual(result['coverage']['active_turns'], 1)
        self.assertIsNone(result['total'])

    def test_regression_and_truncation_are_detected_without_erasing_known_usage(self):
        self.ledger.initialize()
        self.turn(100)
        self.ledger.poll()
        self.turn(90)
        result = self.ledger.poll()
        self.assertIn('native_counters_regressed', result['coverage']['gaps'])
        self.assertEqual(result['known_subtotal']['input_tokens'], 100)
        self.path.write_bytes(b'')
        result = self.ledger.poll()
        self.assertIn('native_history_replaced_or_truncated', result['coverage']['gaps'])
        self.assertEqual(result['known_subtotal']['input_tokens'], 100)

    def test_accounting_does_not_populate_a_fresh_campaign_root(self):
        self.ledger.initialize()
        self.assertFalse(self.root.exists())
        self.root.mkdir()
        (self.root / 'launch.json').write_text('{}')
        self.ledger.poll()
        self.assertTrue((self.root / 'accounting/native-tokens.json').is_file())

    def test_new_homes_or_run_cannot_reuse_an_existing_ledger(self):
        self.ledger.initialize()
        with self.assertRaisesRegex(ValueError, 'different homes or run'):
            NativeTokenLedger(self.state, self.base / 'other', [self.home])

    def test_final_checkpoint_follows_the_last_counter_drain(self):
        self.ledger.initialize()
        self.root.mkdir()
        (self.root / 'launch.json').write_text('{}')
        receipt = self.base / 'launch-receipt.json'
        receipt.write_text('{}')
        self.append('task_started')
        self.append('token_count', count=100)
        checkpoints = []

        def run(argv, **kwargs):
            if argv[0] == 'systemctl':
                self.append('token_count', count=150)
                self.append('task_complete')
                return SimpleNamespace(returncode=3, stdout='inactive\n')
            checkpoints.append(json.loads((self.root / 'accounting/native-tokens.json').read_text()))
            return SimpleNamespace(returncode=0)

        with patch('proofgraph_research.native_token_accounting.subprocess.run', side_effect=run):
            result = main(['--state-dir', str(self.state), '--run-root', str(self.root),
                           '--codex-home', str(self.home), '--until-unit', 'fixture.service',
                           '--launch-receipt', str(receipt), '--final-checkpoint'])
        self.assertEqual(result, 0)
        self.assertEqual(len(checkpoints), 1)
        self.assertEqual(checkpoints[0]['total']['input_tokens'], 150)

    def test_shutdown_records_an_incomplete_tail_instead_of_waiting_forever(self):
        self.ledger.initialize()
        self.append('task_started')
        self.append('token_count', count=100)
        with self.path.open('ab') as stream:
            stream.write(b'{"type":"event_msg"')
        receipt = self.base / 'launch-receipt.json'
        receipt.write_text('{}')
        with patch('proofgraph_research.native_token_accounting.subprocess.run',
                   return_value=SimpleNamespace(returncode=3, stdout='inactive\n')):
            self.assertEqual(main(['--state-dir', str(self.state), '--run-root', str(self.root),
                                   '--codex-home', str(self.home), '--until-unit', 'fixture.service',
                                   '--launch-receipt', str(receipt)]), 0)
        result = self.ledger.summary()
        self.assertEqual(result['known_subtotal']['input_tokens'], 100)
        self.assertIn('incomplete_final_native_history', result['coverage']['gaps'])
        self.assertIsNone(result['total'])


if __name__ == '__main__':
    unittest.main()
