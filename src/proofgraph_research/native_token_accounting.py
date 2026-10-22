"""Passive, resumable accounting of counters reported by the native Codex CLI.

Read only appended history bytes. Persist offsets and cumulative counters in
one SQLite transaction so reader crashes cannot drop or double-count usage.
Never copy prompts, tool results, credentials or account identities. Failed
and unfinished turns retain their known counters and explicit missingness.
"""
from __future__ import annotations

import argparse
from contextlib import closing, contextmanager
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time


PROFILE = "proofgraph.native-token-accounting/1"
FIELDS = ("input_tokens", "cached_input_tokens", "output_tokens", "reasoning_output_tokens")
ZERO = dict.fromkeys(FIELDS, 0)
SESSION_NAME = re.compile(r"([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\.jsonl$")
MARKERS = (b'"token_count"', b'"task_started"', b'"task_complete"', b'"turn_aborted"')


def utc():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def atomic_json(path, value):
    descriptor, temporary = tempfile.mkstemp(prefix=".usage-", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w") as stream:
            json.dump(value, stream, sort_keys=True, separators=(",", ":"))
            stream.write("\n")
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def counters(value):
    if type(value) is not dict or any(type(value.get(k)) is not int or value[k] < 0 for k in FIELDS):
        raise ValueError("invalid native counters")
    result = {k: value[k] for k in FIELDS}
    if result['cached_input_tokens'] > result['input_tokens'] or result['reasoning_output_tokens'] > result['output_tokens']:
        raise ValueError("invalid token subsets")
    return result


class NativeTokenLedger:
    def __init__(self, state_dir, run_root, homes, *, read_limit=8 * 1024 * 1024,
                 line_limit=256 * 1024, max_files=4096):
        self.state = Path(state_dir)
        self.state.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.root = Path(run_root)
        self.output = self.root / 'accounting'
        self.homes = tuple(Path(h).resolve(strict=True) for h in homes)
        if not self.homes or len(set(self.homes)) != len(self.homes):
            raise ValueError('distinct private Codex homes are required')
        if read_limit < line_limit or line_limit < 256 or max_files < 1:
            raise ValueError('invalid reader limits')
        self.read_limit, self.line_limit, self.max_files = read_limit, line_limit, max_files
        self.path = self.state / 'native-tokens.sqlite3'
        with self.connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS files (path TEXT PRIMARY KEY, identity TEXT, offset INTEGER, discarding INTEGER, session TEXT)')
            db.execute('CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, data TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS gaps (kind TEXT PRIMARY KEY)')
            config = json.dumps({'homes': [str(h) for h in self.homes], 'root': str(self.root.resolve())}, sort_keys=True)
            previous = db.execute("SELECT value FROM meta WHERE key='config'").fetchone()
            if previous is not None and previous[0] != config:
                raise ValueError('refusing to reuse accounting state for different homes or run')
            db.execute("INSERT OR IGNORE INTO meta VALUES ('config',?)", (config,))
        self.path.chmod(0o600)

    @contextmanager
    def connect(self):
        with closing(sqlite3.connect(self.path, timeout=0.1)) as db, db:
            yield db

    @staticmethod
    def gap(db, kind):
        db.execute('INSERT OR IGNORE INTO gaps VALUES (?)', (kind,))

    def publish(self, result):
        atomic_json(self.state / 'native-tokens.json', result)
        # A fresh adaptive launcher requires an empty run root. Publish there
        # only after it has written its manifest (or a baseline its status).
        if (self.root / 'launch.json').is_file() or (self.root / 'logs/status.json').is_file():
            self.output.mkdir(mode=0o700, exist_ok=True)
            atomic_json(self.output / 'native-tokens.json', result)

    def files(self):
        found = []
        for home in self.homes:
            base = home / 'sessions'
            if base.is_symlink():
                raise ValueError('native session directory must not be a symlink')
            for directory, dirs, files in os.walk(base, followlinks=False):
                dirs[:] = sorted(d for d in dirs if not (Path(directory) / d).is_symlink())
                for name in sorted(files):
                    match = SESSION_NAME.search(name)
                    if not match or not name.startswith('rollout-'):
                        continue
                    path = Path(directory) / name
                    if not stat.S_ISREG(path.lstat().st_mode):
                        raise ValueError('native history must be a regular file')
                    found.append((path, match[1]))
                    if len(found) > self.max_files:
                        raise ValueError('native history inventory limit reached')
        return found

    def consume(self, db, session, line):
        if not any(marker in line for marker in MARKERS):
            return
        try:
            event = json.loads(line)
        except (ValueError, UnicodeError):
            self.gap(db, 'malformed_native_record')
            return
        if type(event) is not dict or event.get('type') != 'event_msg':
            return
        payload = event.get('payload')
        if type(payload) is not dict:
            self.gap(db, 'malformed_native_event')
            return
        kind = payload.get('type')
        if kind == 'token_count':
            info = payload.get('info')
            if info is None:
                return
            try:
                value = counters(info.get('total_token_usage'))
            except (ValueError, AttributeError):
                self.gap(db, 'malformed_native_counters')
                return
            if any(value[k] < session['cumulative'][k] for k in FIELDS):
                self.gap(db, 'native_counters_regressed')
                return
            if value != session['cumulative']:
                session['turn_has_counters'] = True
            session['cumulative'] = value
            session['counter_events'] += 1
            session['last_counter_utc'] = event.get('timestamp')
        elif kind == 'task_started':
            if session['open_turn']:
                session['missing_turns'] += 1
            session['open_turn'] = True
            session['turn_has_counters'] = False
            session['started_turns'] += 1
        elif kind in ('task_complete', 'turn_aborted'):
            if not session['open_turn']:
                self.gap(db, 'terminal_event_without_turn_start')
            failed = kind == 'turn_aborted' or payload.get('error') is not None
            if failed or not session['turn_has_counters']:
                session['missing_turns'] += 1
            session['failed_turns'] += int(failed)
            session['finished_turns'] += 1
            session['open_turn'] = False

    def poll(self, *, export=True):
        started, cpu = time.monotonic(), time.process_time()
        if self.path.stat().st_size > 32 * 1024 * 1024:
            raise ValueError('accounting database exceeds its storage limit')
        paths = self.files()
        read_bytes, advanced, pending = 0, 0, 0
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            cursor = db.execute("SELECT value FROM meta WHERE key='cursor'").fetchone()
            names = [str(p) for p, _ in paths]
            if cursor and cursor[0] in names:
                index = names.index(cursor[0]) + 1
                paths = paths[index:] + paths[:index]
            last_read = None
            for path, sid in paths:
                before = path.stat()
                identity = f'{before.st_dev}:{before.st_ino}'
                saved = db.execute('SELECT identity,offset,discarding,session FROM files WHERE path=?', (str(path),)).fetchone()
                offset, discarding = (saved[1], bool(saved[2])) if saved else (0, False)
                old_offset = offset
                if saved and saved[0] == identity and before.st_size == offset:
                    continue
                row = db.execute('SELECT data FROM sessions WHERE id=?', (sid,)).fetchone()
                session = json.loads(row[0]) if row else {
                    'cumulative': dict(ZERO), 'baseline': dict(ZERO), 'counter_events': 0,
                    'started_turns': 0, 'finished_turns': 0, 'failed_turns': 0,
                    'missing_turns': 0, 'open_turn': False, 'turn_has_counters': False,
                    'last_counter_utc': None}
                if not saved and row:
                    self.gap(db, 'duplicate_native_session_file')
                if saved and (saved[0] != identity or before.st_size < offset):
                    self.gap(db, 'native_history_replaced_or_truncated')
                    pending += max(0, before.st_size)
                    continue
                descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
                with os.fdopen(descriptor, 'rb') as stream:
                    opened = os.fstat(stream.fileno())
                    if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
                        raise ValueError('native history identity changed')
                    stream.seek(offset)
                    while read_bytes < self.read_limit:
                        position = stream.tell()
                        allowance = min(self.line_limit + 1, self.read_limit - read_bytes)
                        line = stream.readline(allowance)
                        read_bytes += len(line)
                        if not line:
                            break
                        last_read = str(path)
                        if discarding:
                            offset = stream.tell()
                            discarding = not line.endswith(b'\n')
                            continue
                        if not line.endswith(b'\n'):
                            if len(line) > self.line_limit:
                                if any(marker in line for marker in MARKERS):
                                    self.gap(db, 'oversized_native_accounting_record')
                                offset, discarding = stream.tell(), True
                                continue
                            stream.seek(position)
                            break  # A partial append is retried without consuming it.
                        offset = stream.tell()
                        self.consume(db, session, line)
                    pending += max(0, os.fstat(stream.fileno()).st_size - offset)
                advanced += offset - old_offset
                db.execute('INSERT OR REPLACE INTO sessions VALUES (?,?)', (sid, json.dumps(session)))
                db.execute('INSERT OR REPLACE INTO files VALUES (?,?,?,?,?)', (str(path), identity, offset, int(discarding), sid))
            if last_read is not None:
                db.execute("INSERT OR REPLACE INTO meta VALUES ('cursor',?)", (last_read,))
            indexed = {r[0] for r in db.execute('SELECT path FROM files')}
            if indexed - {str(p) for p, _ in paths}:
                self.gap(db, 'native_history_disappeared')
            db.execute("INSERT OR REPLACE INTO meta VALUES ('poll',?)", (json.dumps({
                'updated_utc': utc(), 'bytes_read': read_bytes, 'bytes_advanced': advanced, 'pending_bytes': pending,
                'cpu_seconds': time.process_time() - cpu, 'wall_seconds': time.monotonic() - started}),))
        result = self.summary()
        if export:
            self.publish(result)
        return result

    def initialize(self):
        with self.connect() as db:
            if db.execute("SELECT value FROM meta WHERE key='initialized_utc'").fetchone():
                raise ValueError('refusing to reset an existing accounting baseline')
        deadline = time.monotonic() + 600
        while True:
            result = self.poll(export=False)
            if result['collector']['pending_bytes'] == 0:
                break
            if result['collector']['bytes_advanced'] == 0 or time.monotonic() > deadline:
                raise ValueError('could not establish a complete pre-launch baseline')
        with self.connect() as db:
            if db.execute('SELECT COUNT(*) FROM gaps').fetchone()[0]:
                raise ValueError('pre-launch native history has accounting gaps')
            for sid, raw in db.execute('SELECT id,data FROM sessions').fetchall():
                session = json.loads(raw)
                session.update(baseline=dict(session['cumulative']), counter_events=0,
                               started_turns=0, finished_turns=0, failed_turns=0,
                               missing_turns=0, open_turn=False, turn_has_counters=False)
                db.execute('UPDATE sessions SET data=? WHERE id=?', (json.dumps(session), sid))
            db.execute("INSERT INTO meta VALUES ('initialized_utc',?)", (utc(),))
        result = self.summary()
        self.publish(result)
        return result

    def summary(self):
        with self.connect() as db:
            meta = dict(db.execute('SELECT key,value FROM meta'))
            gaps = [row[0] for row in db.execute('SELECT kind FROM gaps ORDER BY kind')]
            sessions = [(sid, json.loads(raw)) for sid, raw in db.execute('SELECT id,data FROM sessions ORDER BY id')]
        known = {k: sum(max(0, s['cumulative'][k] - s['baseline'][k]) for _, s in sessions) for k in FIELDS}
        poll = json.loads(meta.get('poll', '{}'))
        active = sum(int(s['open_turn']) for _, s in sessions)
        missing = sum(s['missing_turns'] for _, s in sessions)
        complete = bool(meta.get('initialized_utc')) and not (gaps or active or missing or poll.get('pending_bytes'))
        return {'profile': PROFILE, 'initialized_utc': meta.get('initialized_utc'),
                'updated_utc': poll.get('updated_utc'), 'known_subtotal': known,
                'total': known if complete else None,
                'coverage': {'complete': complete, 'sessions': len(sessions), 'active_turns': active,
                             'turns_with_unreported_usage': missing,
                             'finished_turns': sum(s['finished_turns'] for _, s in sessions),
                             'failed_turns': sum(s['failed_turns'] for _, s in sessions),
                             'counter_events': sum(s['counter_events'] for _, s in sessions),
                             'gaps': gaps},
                'collector': poll,
                'sessions': [{'thread_id': sid, 'known_subtotal': {k: max(0, s['cumulative'][k] - s['baseline'][k]) for k in FIELDS},
                              'open_turn': s['open_turn'], 'turns_with_unreported_usage': s['missing_turns'],
                              'last_counter_utc': s['last_counter_utc']} for sid, s in sessions[:256]],
                'session_records_omitted': max(0, len(sessions) - 256),
                'scope': 'provider-reported native counters since initialization; cached input and reasoning output are included subsets; unreported usage is unknown'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-dir', required=True, type=Path)
    parser.add_argument('--run-root', required=True, type=Path)
    parser.add_argument('--codex-home', action='append', required=True, type=Path)
    parser.add_argument('--initialize', action='store_true')
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--interval-seconds', type=float, default=60)
    parser.add_argument('--until-unit')
    parser.add_argument('--launch-receipt', type=Path)
    parser.add_argument('--final-checkpoint', action='store_true')
    args = parser.parse_args(argv)
    if not 1 <= args.interval_seconds <= 3600:
        parser.error('interval-seconds must be between one second and one hour')
    args.state_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
    with (args.state_dir / 'reader.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        ledger = NativeTokenLedger(args.state_dir, args.run_root, args.codex_home)
        if args.initialize:
            print(json.dumps(ledger.initialize()))
            return 0
        if not ledger.summary()['initialized_utc']:
            raise ValueError('initialize accounting before starting research')
        while True:
            try:
                result = ledger.poll()
                health = {'status': 'captured', 'updated_utc': utc(),
                          'pending_bytes': result['collector']['pending_bytes']}
                atomic_json(ledger.state / 'health.json', health)
                if ledger.output.is_dir():
                    atomic_json(ledger.output / 'health.json', health)
            except (OSError, ValueError, sqlite3.Error) as exc:
                health = {'status': 'capture_failed', 'updated_utc': utc(), 'error': type(exc).__name__}
                atomic_json(ledger.state / 'health.json', health)
                if ledger.output.is_dir():
                    atomic_json(ledger.output / 'health.json', health)
                if args.once:
                    raise
            if args.once:
                print(json.dumps(result))
                return 0
            if args.until_unit and args.launch_receipt and args.launch_receipt.exists():
                unit = subprocess.run(['systemctl', 'is-active', args.until_unit],
                                      check=False, capture_output=True, text=True, timeout=10)
                state = unit.stdout.strip()
                if state not in ('active', 'activating', 'deactivating', 'reloading', 'inactive', 'failed', 'unknown'):
                    raise RuntimeError('could not read supervisor service state')
                active = state in ('active', 'activating', 'deactivating', 'reloading')
                if not active:
                    result = ledger.poll()
                    if not result['collector']['pending_bytes'] or not result['collector']['bytes_advanced']:
                        if result['collector']['pending_bytes']:
                            with ledger.connect() as db:
                                ledger.gap(db, 'incomplete_final_native_history')
                            ledger.publish(ledger.summary())
                        if args.final_checkpoint:
                            result = subprocess.run([
                                sys.executable, str(Path(__file__).with_name('research_checkpoints.py')),
                                '--run-root', str(ledger.root), '--once'], check=False, timeout=45)
                            if result.returncode:
                                time.sleep(args.interval_seconds)
                                continue
                        return 0
                    continue  # Drain the final backlog under the service's resource caps.
            time.sleep(args.interval_seconds)


if __name__ == '__main__':
    raise SystemExit(main())
