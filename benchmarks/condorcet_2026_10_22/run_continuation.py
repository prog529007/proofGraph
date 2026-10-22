"""Continue interrupted Condorcet methods up to twelve total elapsed hours."""
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import sqlite3
import subprocess
import sys
import time

NAME = 'condorcet-continuation-20261022'
PREP = Path('/var/lib/proofgraph-preparation') / NAME
SOURCE = Path('/opt/proofgraph/source-condorcet-continuation')
OLD_SOURCE = Path('/opt/proofgraph/source-condorcet')
HELPERS = Path('/opt/proofgraph-benchmark-continuation')
OLD = {'adaptive': Path('/srv/proofgraph/experiments/condorcet-v2-20261021/adaptive'),
       'shared': Path('/srv/shared-codex/condorcet-v2-20261021'),
       'serial': Path('/srv/vanilla-codex/pgcontrol/condorcet-v2-20261021')}
ROOT = {'adaptive': Path('/srv/proofgraph/experiments') / NAME / 'adaptive',
        'shared': Path('/srv/shared-codex') / NAME,
        'serial': Path('/srv/vanilla-codex/pgcontrol') / NAME}
CODEX = '/usr/local/lib/node_modules/@openai/codex/node_modules/@openai/codex-linux-x64/vendor/x86_64-unknown-linux-musl/bin/codex'
MODEL = 'gpt-6.1-sol'
PROBLEM_SHA = '9e9c4b4f65e24b7bad5cc0f932091c2d76d8b0594aeb014751eb547f7c85b48e'
CHECKER_SHA = '728dab079a5fc55c5859ff4c98e2301f90513512354a141221d812ec63e1fd00'
TOTAL_CAP_MS = 12 * 3600 * 1000
# Charge the original method's full start-to-terminal wall time, including
# synthesis and retries. The offline gap between phases is not charged.
PRIOR_CLOCKS = {
    'adaptive': (1792575635748, 1792605816014),
    'shared': (1792575628000, 1792603741000),
    'serial': (1792575629059, 1792596372000),
}


def budget(case):
    started, stopped = PRIOR_CLOCKS[case]
    spent = stopped - started
    remaining = TOTAL_CAP_MS - spent
    assert 0 < remaining <= TOTAL_CAP_MS
    return {'total_cap_hours': 12, 'prior_started_unix_ms': started,
            'prior_stopped_unix_ms': stopped, 'prior_elapsed_ms': spent,
            'remaining_ms': remaining, 'remaining_hours': remaining / 3600000,
            'accounting': 'method start to terminal status, including synthesis and retries'}


def utc():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def read(path):
    return json.loads(path.read_text()) if path.exists() else None


def write(path, value):
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(value, indent=2) + '\n')
    temporary.replace(path)


def command(args, **kwargs):
    return subprocess.check_output(args, text=True, **kwargs).strip()


def status_path(case):
    return ROOT[case] / ('status.json' if case == 'adaptive' else 'logs/status.json')


def unit(case):
    return 'proofgraph-' + NAME + '-' + case


def accounting_argv(case):
    homes = ([Path('/private/proofgraph-codex-pool') / f'slot-{i:02d}' for i in range(8)]
             if case == 'adaptive' else [Path(f'/home/pgteam{i:02d}/.codex') for i in range(8)]
             if case == 'shared' else [Path('/home/pgcontrol/.codex-condorcet-v2')])
    argv = ['/usr/bin/python3.14', str(SOURCE / 'src/proofgraph_research/native_token_accounting.py'),
            '--state-dir', str(PREP / (case + '-native-accounting')), '--run-root', str(ROOT[case])]
    for home in homes:
        argv += ['--codex-home', str(home)]
    return argv


def prepare_accounting(case):
    state = PREP / (case + '-native-accounting')
    summary = read(state / 'native-tokens.json')
    if not summary or not summary.get('initialized_utc'):
        assert not (PREP / (case + '-launch.json')).exists()
        result = json.loads(command(accounting_argv(case) + ['--initialize']))
        write(PREP / (case + '-native-accounting-initialized.json'), result)
    else:
        assert not (PREP / (case + '-launch.json')).exists(), 'cannot prepare an active phase'


def start_accounting(case):
    name = unit(case) + '-token-accounting'
    active = subprocess.run(['systemctl', 'is-active', '--quiet', name], check=False).returncode == 0
    if not active:
        subprocess.run(['systemd-run', '--collect', '--unit=' + name,
                        '--property=Nice=19', '--property=CPUWeight=1', '--property=CPUQuota=10%',
                        '--property=CPUAffinity=0-1', '--property=IOWeight=1',
                        '--property=MemoryMax=128M', '--property=TasksMax=32',
                        '--property=Restart=on-failure', '--property=RestartSec=30',
                        '--property=RuntimeMaxSec=' + str((budget(case)['remaining_ms'] + 999) // 1000 + 600),
                        *accounting_argv(case), '--interval-seconds', '60',
                        '--until-unit', unit(case), '--launch-receipt', str(PREP / (case + '-launch.json')),
                        '--final-checkpoint'],
                       check=True, capture_output=True)
    return name


def usage():
    sys.path.insert(0, str(OLD_SOURCE / 'src'))
    from proofgraph_research.codex_auth_pool import lease_codex_auth
    from proofgraph_research.usage_limits import read_codex_rate_limits
    with lease_codex_auth(Path('/private/proofgraph-codex-pool'), deadline=time.monotonic() + 15) as home:
        result = read_codex_rate_limits(Path(CODEX), home)
    if not result:
        return {'checked_utc': utc(), 'ordinary_usage_allowed': None}
    limits = result.get('rateLimits', {})
    primary = limits.get('primary') or {}
    return {'checked_utc': utc(), 'ordinary_usage_allowed': result.get('ordinaryUsageAllowed'),
            'used_percent': primary.get('usedPercent'), 'resets_at': primary.get('resetsAt'),
            'credits': limits.get('credits'),
            'reset_credits': (result.get('rateLimitResetCredits') or {}).get('availableCount')}


def overlay(lower, target, state):
    if target.is_mount():
        return
    state.mkdir(parents=True, mode=0o700, exist_ok=True)
    upper, work = state / 'upper', state / 'work'
    upper.mkdir(exist_ok=True)
    work.mkdir(exist_ok=True)
    info = lower.stat()
    os.chown(upper, info.st_uid, info.st_gid)
    os.chmod(upper, info.st_mode & 0o7777)
    target.mkdir(parents=True, exist_ok=True)
    subprocess.run(['mount', '-t', 'overlay', 'overlay', '-o',
                    f'lowerdir={lower},upperdir={upper},workdir={work}', str(target)], check=True)


def prepare_baselines():
    sys.path.insert(0, str(HELPERS))
    import run_shared_codex_control as shared
    import run_vanilla_codex_control as serial
    for case in ('shared', 'serial'):
        old, root = OLD[case], ROOT[case]
        assert read(old / 'logs/status.json')['status'] != 'running'
        if not (root / 'preparation.json').exists():
            if case == 'shared':
                shared.prepare(root, old / 'problem.txt', 8)
            else:
                serial.prepare_problem(root, old / 'problem.txt')
        if case == 'shared':
            group = pwd.getpwnam('pgteam00').pw_gid
            os.chown(root, 0, group)
            os.chmod(root, 0o750)
            for i in range(8):
                name = f'researcher-{i:02d}'
                account = pwd.getpwnam(f'pgteam{i:02d}')
                worker = root / 'workers' / name
                for directory, dirs, files in os.walk(worker):
                    if 'workspace' in dirs:
                        dirs.remove('workspace')
                    os.chown(directory, account.pw_uid, account.pw_gid)
                    os.chmod(directory, 0o700)
                    for file in files:
                        os.chown(Path(directory) / file, account.pw_uid, account.pw_gid)
                overlay(old / 'workers' / name / 'workspace', worker / 'workspace', root / 'overlay-state' / name)
            overlay(old / 'workspace', root / 'workspace', root / 'overlay-state/shared')
        else:
            account = pwd.getpwnam('pgcontrol')
            for directory, dirs, files in os.walk(root):
                if 'overlay-state' in dirs:
                    dirs.remove('overlay-state')
                if 'workspace' in dirs:
                    dirs.remove('workspace')
                os.chown(directory, account.pw_uid, account.pw_gid)
                os.chmod(directory, 0o700)
                for file in files:
                    os.chown(Path(directory) / file, account.pw_uid, account.pw_gid)
            overlay(old / 'workspace', root / 'workspace', root / 'overlay-state/serial')
        (root / 'logs').mkdir(exist_ok=True)
        write(PREP / (case + '-prepared.json'), {
            'prepared_utc': utc(), 'source': str(old), 'root': str(root),
            'workspace_storage': 'overlay with unchanged source as lower layer',
            'threads': 8 if case == 'shared' else 1, 'budget': budget(case)})
        prepare_accounting(case)
    slice_properties('proofgraph-condorcet-baselines.slice', '2-15', '56G')


def prepare_adaptive():
    seed = ROOT['adaptive'].parent / 'seed'
    seed.mkdir(parents=True, exist_ok=True, mode=0o755)
    for name in ('source-snapshot.json', 'findings.json', 'report.md'):
        shutil.copyfile(OLD['adaptive'] / 'synthesis' / name, seed / name)
    package = seed / 'proof-package'
    package.mkdir(exist_ok=True)
    for name in ('manifest.json', 'evidence.zip', 'inspect_evidence.py', 'README.md'):
        shutil.copyfile(OLD['adaptive'] / 'synthesis/proof-package' / name, package / name)
    stores = [OLD['adaptive'] / 'objects'] + sorted((OLD['adaptive'] / 'workers').glob('*/cache'))
    write(seed / 'stores.json', [str(path) for path in stores])
    snapshot = read(seed / 'source-snapshot.json')
    source_state = read(OLD['adaptive'] / 'status.json')
    write(seed / 'seed-manifest.json', {
        'profile': 'proofgraph.condorcet-method-local-continuation-seed/1',
        'source_root': str(OLD['adaptive']), 'source_exploration_digest': source_state['exploration_digest'],
        'snapshot_digest': snapshot['snapshot_digest'], 'coverage': snapshot['coverage'],
        'source_final_status': source_state['status'], 'operator_synthesis_included': False,
        'files': {str(p.relative_to(seed)): hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in seed.rglob('*') if p.is_file() and p.name != 'seed-manifest.json'}})
    problem = (OLD_SOURCE / 'benchmarks/condorcet_2026_10_21/problem.txt').read_text()
    brief = (problem + '\nCONTINUATION OF THIS METHOD\n'
             f'This continues the same mathematical problem up to twelve total elapsed hours. '
             f'The previous phase used {budget("adaptive")["prior_elapsed_ms"] / 3600000:.6f} hours. '
             f'This phase has {budget("adaptive")["remaining_hours"]:.9f} hours remaining, including final reporting. '
             f'Your own previous research is retained read-only at {seed}. '
             'Start by reading seed-manifest.json, the source-indexed report.md and the source snapshot. '
             'Reuse established proofs, code, negative results and pending directions. '
             'Use proof-package/inspect_evidence.py to locate and materialize exact submitted artifacts. '
             'The complete original object stores listed in stores.json are read-only runtime roots, '
             'including retained large evidence wherever available. Missing artifacts remain explicit gaps. '
             'There is no imported baseline work and no operator-assisted synthesis. '
             'Continue substantive research rather than repeating initial scoping or merely editing the prior report. '
             'Record inherited claims as inherited and preserve exact source identities.\n')
    (seed / 'continuation-problem.txt').write_text(brief)
    prior = read(Path('/var/lib/proofgraph-preparation/condorcet-v2-20261021/adaptive-args.json'))
    args = prior[1:]
    for flag, value in [('--run-root', str(ROOT['adaptive'])),
                        ('--problem', str(seed / 'continuation-problem.txt')),
                        ('--run-wall-time-ms', str(budget('adaptive')['remaining_ms'])),
                        ('--systemd-slice', 'proofgraph-condorcet-continuation.slice')]:
        args[args.index(flag) + 1] = value
    args.extend(['--runtime-root', str(seed)])
    for store in stores:
        args.extend(['--runtime-root', str(store)])
    argv = ['/opt/proofgraph/venv/bin/python', '-m', 'proofgraph_research.adaptive_local', *args]
    write(PREP / 'adaptive-args.json', argv)
    write(PREP / 'adaptive-prepared.json', {'prepared_utc': utc(), 'seed': str(seed),
                                          'budget': budget('adaptive'), 'operator_synthesis_included': False})
    prepare_accounting('adaptive')
    slice_properties('proofgraph-condorcet-continuation.slice', '2-11', '44G')


def slice_properties(name, cpus, memory):
    subprocess.run(['systemctl', 'start', name], check=True)
    subprocess.run(['systemctl', 'set-property', '--runtime', name,
                    'AllowedCPUs=' + cpus, 'MemoryMax=' + memory, 'MemorySwapMax=0',
                    'TasksMax=32768', 'CPUAccounting=yes', 'MemoryAccounting=yes'], check=True)


def revision():
    return command(['git', '-C', str(SOURCE), 'rev-parse', 'HEAD'])


def validate(case):
    gate = read(PREP / 'validation.json') or {}
    assert gate.get('passed') and gate['revision'] == revision(), 'validation not complete'
    assert command(['git', '-C', str(SOURCE), 'status', '--porcelain']) == ''
    assert os.cpu_count() == 16
    assert hashlib.sha256((OLD_SOURCE / 'benchmarks/condorcet_2026_10_21/problem.txt').read_bytes()).hexdigest() == PROBLEM_SHA
    assert hashlib.sha256(Path('/usr/bin/condorcet-check').read_bytes()).hexdigest() == CHECKER_SHA
    assert read(PREP / (case + '-prepared.json'))['budget'] == budget(case)
    accounting = read(PREP / (case + '-native-accounting') / 'native-tokens.json') or {}
    assert accounting.get('initialized_utc'), 'native accounting not initialized'
    if not (PREP / (case + '-launch.json')).exists():
        assert accounting['coverage']['complete'] and not any(accounting['known_subtotal'].values())
    native_validation = read(PREP / 'accounting-validation.json') or {}
    assert native_validation.get('passed') and native_validation['revision'] == revision(), 'native accounting tests not complete'
    live_validation = read(PREP / 'accounting-live-validation.json') or {}
    assert live_validation.get('passed') and live_validation['revision'] == revision(), 'native accounting service not qualified'
    if case == 'adaptive':
        args = read(PREP / 'adaptive-args.json')
        assert int(args[args.index('--run-wall-time-ms') + 1]) == budget(case)['remaining_ms']
    if case == 'adaptive':
        preflight = read(PREP / 'native-preflight.json') or {}
        assert preflight.get('exit_code') == 0 and preflight['revision'] == revision()
        assert len(list(Path('/private/proofgraph-codex-pool').glob('slot-*/auth.json'))) == 8
    else:
        assert (ROOT[case] / 'workspace').is_mount()
        for i in range(8) if case == 'shared' else [None]:
            home = Path(f'/home/pgteam{i:02d}/.codex') if i is not None else Path('/home/pgcontrol/.codex-condorcet-v2')
            assert (home / 'auth.json').is_file()
            previous = OLD[case] / 'workers' / f'researcher-{i:02d}' if i is not None else OLD[case]
            thread = read(previous / 'logs/status.json')['thread_id']
            assert thread in {row['thread_id'] for row in accounting['sessions']}, 'source native thread not indexed for accounting'
    return {'passed': True, 'revision': revision(), 'budget': budget(case), 'case': case,
            'operator_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}


def run_baseline(case):
    root = ROOT[case]
    deadline = None
    while True:
        state = read(status_path(case))
        if state:
            deadline = state.get('deadline_unix_seconds')
            if deadline and time.time() >= deadline:
                return 0
        argv = ['/usr/bin/python3.14', str(HELPERS / ('run_shared_codex_control.py' if case == 'shared' else 'run_vanilla_codex_control.py')),
                '--root', str(root), '--hours', str(budget(case)['remaining_hours']),
                '--writeup-minutes', '90', '--model', MODEL, '--codex', CODEX]
        argv += ['--resume'] if state else ['--continue-from', str(OLD[case])]
        environment = os.environ.copy()
        if case == 'shared':
            argv += ['--tool-threads', '2']
            for i in range(8):
                argv += ['--codex-home', f'/home/pgteam{i:02d}/.codex', '--worker-user', f'pgteam{i:02d}']
        else:
            environment.update(HOME='/home/pgcontrol', CODEX_HOME='/home/pgcontrol/.codex-condorcet-v2',
                               OMP_NUM_THREADS='4', OPENBLAS_NUM_THREADS='4', MKL_NUM_THREADS='4')
            argv = ['/usr/sbin/runuser', '-u', 'pgcontrol', '--', *argv]
        result = subprocess.run(argv, env=environment)
        if result.returncode == 0:
            return 0
        with (PREP / (case + '-process-recoveries.jsonl')).open('a') as stream:
            stream.write(json.dumps({'utc': utc(), 'exit_code': result.returncode,
                                     'same_thread_resume': True}) + '\n')
        time.sleep(60)


def launch(case):
    validate(case)
    receipt_path = PREP / (case + '-launch.json')
    with (PREP / (case + '-launch.lock')).open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        previous = read(receipt_path)
        if previous:
            return previous
        assert not status_path(case).exists(), 'refusing to reset an existing clock'
        accounting_unit = start_accounting(case)
        common = ['systemd-run', '--collect', '--unit=' + unit(case),
                  '--property=RuntimeMaxSec=45000', '--property=TimeoutStopSec=120',
                  '--property=OOMPolicy=continue', '--property=MemorySwapMax=0',
                  '--property=CPUAccounting=yes', '--property=MemoryAccounting=yes',
                  '--property=IOAccounting=yes', '--property=TasksMax=32768',
                  '--setenv=PATH=/opt/proofgraph-benchmark/bin:/opt/proofgraph/venv/bin:/root/.elan/bin:/usr/local/bin:/usr/sbin:/usr/bin:/bin']
        if case == 'adaptive':
            common += ['--slice=proofgraph-condorcet-continuation.slice', '--property=CPUAffinity=2-11',
                       '--property=MemoryMax=4G', '--working-directory=' + str(SOURCE),
                       '--setenv=PYTHONPATH=' + str(SOURCE / 'src')]
            argv = read(PREP / 'adaptive-args.json')
        else:
            common += ['--slice=proofgraph-condorcet-baselines.slice',
                       '--property=AllowedCPUs=' + ('2-11' if case == 'shared' else '12-15'),
                       '--property=MemoryHigh=' + ('40G' if case == 'shared' else '16G'),
                       '--property=MemoryMax=56G', '--property=ReadOnlyPaths=' + str(OLD[case])]
            argv = ['/usr/bin/python3.14', str(PREP / 'run_continuation.py'), 'run', case]
        subprocess.run(common + argv, check=True, capture_output=True)
        receipt = {'case': case, 'submitted_utc': utc(), 'revision': revision(), 'budget': budget(case),
                   'operator_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                   'model': MODEL, 'reasoning_effort': 'xhigh', 'source_run': str(OLD[case]),
                   'run_root': str(ROOT[case]), 'unit': unit(case), 'argv': common + argv,
                   'native_accounting_unit': accounting_unit,
                   'native_accounting_baseline': str(PREP / (case + '-native-accounting-initialized.json'))}
        write(receipt_path, receipt)
        if case != 'adaptive':
            subprocess.run(['systemd-run', '--collect', '--unit=' + unit(case) + '-checkpoints',
                            '--property=Nice=19', '--property=CPUWeight=1', '--property=IOWeight=1',
                            '--property=Restart=on-failure', '--property=RestartSec=30',
                            '--property=MemoryMax=256M', '--property=RuntimeMaxSec=45000',
                            '/usr/bin/python3.14', str(HELPERS / 'research_checkpoints.py'),
                            '--run-root', str(ROOT[case]), '--interval-seconds', '3600',
                            '--max-storage-mib', '64', '--until-unit', unit(case)], check=True, capture_output=True)
        return receipt


def main():
    PREP.mkdir(mode=0o700, parents=True, exist_ok=True)
    action = sys.argv[1]
    if action == 'usage':
        result = usage()
    elif action == 'prepare':
        if sys.argv[2] == 'adaptive':
            prepare_adaptive()
        else:
            prepare_baselines()
        result = {'prepared': True, 'utc': utc()}
    elif action == 'validate':
        result = validate(sys.argv[2])
    elif action == 'launch':
        result = launch(sys.argv[2])
    elif action == 'run':
        return run_baseline(sys.argv[2])
    else:
        raise ValueError(action)
    print(json.dumps(result))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
