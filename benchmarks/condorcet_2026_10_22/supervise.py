"""Poll the shared allowance and launch the separately validated continuation once."""
import concurrent.futures
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import shlex
import subprocess
import time

STATE = Path('/Users/akaashrp/.config/upcloud/condorcet-continuation-20261022')
REMOTE = '/var/lib/proofgraph-preparation/condorcet-continuation-20261022/run_continuation.py'
HOSTS = {'adaptive': '85.9.194.137', 'shared': '85.9.199.17', 'serial': '85.9.199.17'}
SSH = ['ssh', '-F', '/dev/null', '-i', '/Users/akaashrp/.ssh/proofgraph_upcloud_ed25519',
       '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none',
       '-o', 'ConnectTimeout=10', '-o', 'StrictHostKeyChecking=yes',
       '-o', 'UserKnownHostsFile=/Users/akaashrp/.ssh/known_hosts_proofgraph_upcloud']


def utc():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def remote(host, args, timeout=60):
    command = shlex.join(['sudo', 'python3.14', REMOTE, *args])
    result = subprocess.run(SSH + ['akaashrp@' + host, command], capture_output=True,
                            text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError((result.stderr or result.stdout)[-2000:])
    return json.loads(result.stdout)


def save(state):
    path = STATE / 'status.json'
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps({'updated_utc': utc(), **state}, indent=2) + '\n')
    temporary.replace(path)


def main():
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (STATE / 'supervisor.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if (STATE / 'launched.json').exists():
            return
        while True:
            try:
                usage = remote(HOSTS['adaptive'], ['usage'])
                ready = STATE / 'ready.json'
                used = usage.get('used_percent')
                available = (usage.get('ordinary_usage_allowed') is True
                             and type(used) in (int, float) and used <= 10)
                save({'status': 'quota_available_waiting_for_validation' if available else 'waiting_for_reset',
                      'poll_interval_seconds': 300, 'usage': usage, 'validation_ready': ready.exists()})
                if available and ready.exists():
                    gate = json.loads(ready.read_text())
                    assert gate['passed'] and gate['total_cap_hours'] == 12
                    assert gate['model'] == 'gpt-6.1-sol' and gate['reasoning_effort'] == 'xhigh'
                    checks = {case: remote(host, ['validate', case]) for case, host in HOSTS.items()}
                    assert all(c['passed'] and c['revision'] == gate['revision']
                               and c['operator_sha256'] == gate['operator_sha256']
                               and c['budget'] == gate['budgets'][case]
                               and c['budget']['prior_elapsed_ms'] + c['budget']['remaining_ms'] == 43200000
                               for case, c in checks.items())
                    save({'status': 'launching', 'usage': usage, 'validation': checks})
                    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                        futures = {case: pool.submit(remote, host, ['launch', case], 120)
                                   for case, host in HOSTS.items()}
                        launches = {case: future.result() for case, future in futures.items()}
                    receipt = {'started_utc': utc(), 'launches': launches, 'validation': checks,
                               'model': 'gpt-6.1-sol', 'reasoning_effort': 'xhigh',
                               'total_cap_hours': 12, 'budgets': gate['budgets']}
                    (STATE / 'launched.json').write_text(json.dumps(receipt, indent=2) + '\n')
                    save({'status': 'running', **receipt})
                    return
            except (OSError, ValueError, RuntimeError, AssertionError, subprocess.TimeoutExpired) as exc:
                save({'status': 'waiting_or_validation_failed', 'error': str(exc),
                      'poll_interval_seconds': 300})
            time.sleep(300)


if __name__ == '__main__':
    main()
