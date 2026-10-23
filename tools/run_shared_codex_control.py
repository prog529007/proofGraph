#!/usr/bin/env python3
"""A fixed team of ordinary continuing Codex sessions and a shared notebook.

No ProofGraph imports, task generation, dependency routing or mathematical
evaluation. This supervisor supplies a clock and logs, not a research plan.
The team decides how to collaborate using files. Open research networking only.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import signal
import subprocess
import sys
import time

import run_vanilla_codex_control as vanilla


def team_brief(root, index, count):
    shared = root / 'workspace'
    return (
        f'You are researcher-{index:02d}, one of exactly {count} ordinary Codex '
        'researchers working concurrently on the same problem. '
        f'Your common notebook and artifact directory is {shared}. '
        'Read and contribute to it throughout research. You may coordinate, '
        'divide tasks, ask teammates for checks and reuse their work through files. '
        'Choose your own research directions; there is no automatic task scheduler. '
        'Do not start additional AI agents or access another researcher\'s credentials. '
        f'Keep private builds in your current workspace; publish stable contributions '
        f'under {shared}/researcher-{index:02d}/. Use atomic renames or file locks '
        'when updating shared files; do not overwrite teammates\' work. '
        'Keep published files group-readable and writable (for example, mode 0660); '
        'temporary files often start at mode 0600, so set their permissions before '
        'renaming them into the shared notebook. '
        'Maintain an up-to-date contribution.md with exact claims, evidence, gaps '
        'and reproduction instructions so teammates can use it even before shutdown. '
        + (f'You are also the final editor: maintain {shared}/final-report.md, '
           'and use the write-up reserve to synthesize the team\'s findings into '
           'one consistent report. Checking others\' contributions and editing '
           'count within your existing time; no extra researcher is provided. '
           if index == 0 else
           'During the write-up reserve, finalize your contribution and review '
           'the shared report. Researcher-00 is the final editor. ')
        + 'Also save your own final-report.md in your private workspace. '
        'Internet, shell, mathematical tools and full reasoning are available. '
        'Do not use ProofGraph or create a proof graph.\n\n'
    )


def prepare(root, problem, count):
    if not 2 <= count <= 32:
        raise ValueError('team size must be between 2 and 32')
    payload = problem.read_bytes()
    if not payload.decode('utf-8').strip():
        raise ValueError('problem must be nonempty UTF-8')
    root.mkdir(parents=True, exist_ok=False)
    (root / 'workspace').mkdir()
    (root / 'logs').mkdir()
    (root / 'problem.txt').write_bytes(payload)
    for index in range(count):
        worker = root / 'workers' / f'researcher-{index:02d}'
        receipt = vanilla.prepare_problem(worker, problem)
        prompt = (team_brief(root, index, count)
            + 'Start: {{START_UTC}}. Final deadline: {{DEADLINE_UTC}}. '
            'Reserve the period from {{WRITEUP_UTC}} for checking and writing up. '
            'Separate established literature, finite evidence, complete proofs '
            'and speculative claims. Do not overstate novelty.\n\n'
            'COMMON PROBLEM INPUT\n\n' + payload.decode('utf-8'))
        (worker / 'research-prompt.txt').write_text(prompt)
        receipt['prompt_template_sha256'] = hashlib.sha256(prompt.encode()).hexdigest()
        vanilla.atomic_json(worker / 'preparation.json', receipt)
        (root / 'workspace' / f'researcher-{index:02d}').mkdir()
    receipt = {'kind': 'shared_notebook_control_preparation', 'researchers': count,
        'problem_sha256': hashlib.sha256(payload).hexdigest(),
        'research_network': 'open', 'framework_imports': False,
        'model_calls': 0, 'clock_started': False}
    vanilla.atomic_json(root / 'preparation.json', receipt)
    return receipt


class TeamResearcher(vanilla.Run):
    def __init__(self, root, index, count, deadline, writeup_minutes, codex, model,
                 *, resume=False, hours=None, started=None):
        started = time.time() if started is None else started
        hours = (deadline - started) / 3600 if hours is None else hours
        super().__init__(root / 'workers' / f'researcher-{index:02d}',
                         hours, writeup_minutes, codex, model, resume=resume,
                         fixed_clock=(started, deadline, deadline - writeup_minutes * 60))
        self.team_root, self.index, self.count = root, index, count
        # One exact wall-clock cutoff for the entire team, including synthesis.
        self.state.update(kind='shared_notebook_codex_researcher', researcher=index,
                          team_size=count, deadline_utc=vanilla.utc(self.deadline),
                          writeup_utc=vanilla.utc(self.writeup))
        self.flush(True)

    def invoke(self, prompt, phase):
        prompt = prompt.replace('Do not delegate to other AI researchers.',
                                'Coordinate only with your existing fixed team.')
        return super().invoke(team_brief(self.team_root, self.index, self.count) + prompt, phase)


def run_team(args):
    with vanilla.run_lock(args.root.resolve()):
        return _run_team(args)


def _run_team(args):
    root = args.root.resolve()
    prepared = json.loads((root / 'preparation.json').read_text())
    count = prepared['researchers']
    if len(args.codex_home) != count or len(set(map(str, args.codex_home))) != count:
        raise ValueError('supply one distinct independently authenticated --codex-home per researcher')
    if args.worker_user and (len(args.worker_user) != count or len(set(args.worker_user)) != count):
        raise ValueError('supply one distinct --worker-user per researcher, or none')
    if args.worker_user and os.geteuid() != 0:
        raise ValueError('switching execution users requires a root operator')
    runuser = None
    if args.worker_user:
        # Service PATHs commonly omit sbin. Resolve before passing the smaller
        # researcher environment, and fail before starting the benchmark clock.
        runuser = shutil.which('runuser', path='/usr/sbin:/sbin:' + os.environ.get('PATH', ''))
        if runuser is None:
            raise ValueError('--worker-user requires the Linux runuser utility')
    fingerprints = set()
    for home in args.codex_home:
        auth = json.loads((home / 'auth.json').read_text())
        grant = auth.get('tokens', {}).get('refresh_token')
        if not grant:
            raise ValueError('missing independent ChatGPT login')
        digest = hashlib.sha256(grant.encode()).digest()
        if digest in fingerprints:
            raise ValueError('duplicate rotating authentication grant')
        fingerprints.add(digest)
    status_path = root / 'logs' / 'status.json'
    if status_path.exists() and not args.resume:
        raise ValueError('team already started; never reset its deadline')
    if vanilla.file_sha256(root / 'problem.txt') != prepared['problem_sha256']:
        raise ValueError('prepared team problem was changed')
    configuration = {'hours': args.hours, 'writeup_minutes': args.writeup_minutes,
        'model': args.model, 'researchers': count, 'codex': args.codex,
        'codex_homes': [str(p.resolve()) for p in args.codex_home],
        'worker_users': args.worker_user, 'tool_threads': args.tool_threads,
        'problem_sha256': prepared['problem_sha256']}
    start = time.time()
    deadline = start + args.hours * 3600
    state = {**prepared, 'kind': 'shared_notebook_codex_control', 'status': 'running',
        'clock_started': True,
        'started_utc': vanilla.utc(start), 'deadline_utc': vanilla.utc(deadline),
        'writeup_utc': vanilla.utc(deadline - args.writeup_minutes * 60),
        'model': args.model, 'reasoning_effort': 'xhigh',
        'resume_configuration': configuration,
        'workers': {}, 'mathematical_correctness_certified': False}
    if status_path.exists():
        state = json.loads(status_path.read_text())
        if state.get('resume_configuration') != configuration:
            raise ValueError('resume configuration differs from the original team')
        if state['status'] in ('completed', 'deadline_reached', 'failed'):
            return int(state['status'] == 'failed')
        start = vanilla.dt.datetime.fromisoformat(state['started_utc']).timestamp()
        deadline = vanilla.dt.datetime.fromisoformat(state['deadline_utc']).timestamp()
        vanilla.resume_state(state)
    if time.time() >= deadline:
        state.update(status='deadline_reached', finished_utc=vanilla.utc(time.time()),
                     final_report_present=(root / 'workspace' / 'final-report.md').is_file())
        vanilla.atomic_json(status_path, state)
        return 0
    # Preparation has made no calls; it is not a runtime inference counter.
    state.pop('model_calls', None)
    vanilla.atomic_json(status_path, state)
    stopped = []
    def request_stop(signum, frame):
        stopped.append(signum)
        state['operator_signal'] = signum
    signal.signal(signal.SIGINT, request_stop)
    signal.signal(signal.SIGTERM, request_stop)
    processes, streams = [], []
    supervisor_error = None
    try:
        for index, home in enumerate(args.codex_home):
            command = [sys.executable, str(Path(__file__).resolve()), '--root', str(root),
                '--hours', str(args.hours), '--writeup-minutes', str(args.writeup_minutes),
                '--model', args.model, '--codex', args.codex,
                '--worker-index', str(index), '--deadline', str(deadline),
                '--started', str(start)]
            if args.resume:
                command.append('--resume')
            environment = {'PATH': os.environ.get('PATH', '/usr/local/bin:/usr/bin:/bin'),
                'LANG': 'C.UTF-8', 'CODEX_HOME': str(home),
                'HOME': str(home.parent), 'OMP_NUM_THREADS': str(args.tool_threads),
                'OPENBLAS_NUM_THREADS': str(args.tool_threads),
                'MKL_NUM_THREADS': str(args.tool_threads)}
            if args.worker_user:
                account = pwd.getpwnam(args.worker_user[index])
                environment['HOME'] = account.pw_dir
                command = [runuser, '-u', account.pw_name, '--', *command]
            stream = (root / 'logs' / f'researcher-{index:02d}.supervisor.log').open('ab' if args.resume else 'xb')
            streams.append(stream)
            processes.append(subprocess.Popen(command, env=environment, stdout=stream,
                                              stderr=subprocess.STDOUT, start_new_session=True))
        while True:
            rows = {}
            for index, process in enumerate(processes):
                path = root / 'workers' / f'researcher-{index:02d}' / 'logs' / 'status.json'
                try:
                    item = json.loads(path.read_text())
                    rows[str(index)] = {key: item.get(key) for key in (
                        'status', 'phase', 'thread_id', 'tool_events', 'web_search_events',
                        'last_event_utc', 'usage_reports', 'final_report_present', 'failure_reason')}
                except (OSError, ValueError):
                    rows[str(index)] = {'status': 'starting'}
                rows[str(index)]['exit_code'] = process.poll()
            state.update(workers=rows, updated_utc=vanilla.utc(time.time()),
                         remaining_seconds=max(0, int(deadline - time.time())))
            vanilla.atomic_json(status_path, state)
            if stopped or time.time() >= deadline or all(p.poll() is not None for p in processes):
                break
            time.sleep(1)
    except Exception as exc:
        supervisor_error = f'{type(exc).__name__}: {exc}'
    finally:
        # Signal all researchers before waiting, so teardown does not multiply
        # the final cutoff by the number of workers.
        for process in processes:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
        until = time.monotonic() + 45
        while any(p.poll() is None for p in processes) and time.monotonic() < until:
            time.sleep(0.2)
        for process in processes:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
            process.wait()
        for stream in streams:
            stream.close()
    failed = [i for i, p in enumerate(processes) if p.returncode != 0]
    state.update(status='interrupted' if stopped else 'failed' if failed or supervisor_error else
                        'deadline_reached' if time.time() >= deadline else 'completed',
                 finished_utc=vanilla.utc(time.time()), failed_workers=failed,
                 failure_reason=supervisor_error,
                 final_report_present=(root / 'workspace' / 'final-report.md').is_file())
    vanilla.atomic_json(status_path, state)
    return 75 if stopped else int(bool(failed or supervisor_error))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--problem', type=Path)
    parser.add_argument('--prepare-only', action='store_true')
    parser.add_argument('--resume', action='store_true',
                        help='allow supervisor restart without resetting sessions or deadlines')
    parser.add_argument('--workers', type=int, default=4)
    parser.add_argument('--hours', required=True, type=float)
    parser.add_argument('--writeup-minutes', type=float, default=90)
    parser.add_argument('--model', required=True)
    parser.add_argument('--codex', default='codex')
    parser.add_argument('--codex-home', type=Path, action='append', default=[])
    parser.add_argument('--worker-user', action='append', default=[])
    parser.add_argument('--tool-threads', type=int, default=2)
    parser.add_argument('--worker-index', type=int, help=argparse.SUPPRESS)
    parser.add_argument('--deadline', type=float, help=argparse.SUPPRESS)
    parser.add_argument('--started', type=float, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    args.root = args.root.resolve()
    vanilla.validate_duration(args.hours, args.writeup_minutes)
    if args.prepare_only:
        if args.problem is None:
            parser.error('--prepare-only requires --problem')
        print(json.dumps(prepare(args.root, args.problem, args.workers)))
        return 0
    if args.worker_index is not None:
        os.umask(0o007)
        count = json.loads((args.root / 'preparation.json').read_text())['researchers']
        if args.deadline is None or not 0 <= args.worker_index < count:
            parser.error('worker requires a valid index and common deadline')
        worker = args.root / 'workers' / f'researcher-{args.worker_index:02d}'
        with vanilla.run_lock(worker):
            return TeamResearcher(args.root, args.worker_index, count, args.deadline,
                                  args.writeup_minutes, args.codex, args.model,
                                  resume=args.resume, hours=args.hours, started=args.started).run()
    return run_team(args)


if __name__ == '__main__':
    raise SystemExit(main())
