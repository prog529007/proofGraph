# Run a networked discovery campaign

This guide runs one coordinator with independently enrolled Linux or macOS
workers. PostgreSQL retains campaign evidence and scheduling state; workers
keep private credentials, caches, and outboxes. The coordinator needs no Codex
or mathematical tools and can share a worker host if resources allow.

The example uses two worker hosts, one worker process per host, and a 24-hour
campaign. The current network bounds are 100 nodes, eight concurrent nodes,
eight approved execution profiles, and 24 hours. These are research-runtime
limits; this setup does not provide database HA or production-scale throughput.

## 1. Install and retain the source on every machine

Use Python 3.14+ and the same commit on coordinators and workers:

```sh
git clone https://github.com/prog529007/proofGraph.git
cd proofGraph
git rev-parse HEAD
python3.14 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[network-runtime]'
proofgraph-network --help
proofgraph-adaptive --help
```

Compare `git rev-parse HEAD` across machines. Keep source, tools, virtual
environments, and their absolute paths unchanged throughout the campaign.
Hosts can use different paths; profiles capture those differences. Use a
separate checkout for development.

On each worker, follow [Install worker tools](RUNNING_PROOFGRAPH.md#install-worker-tools)
for native Codex authentication, Lean 4.32.2/Lake, CaDiCaL, and the compiler.
Linux workers run as the root account owning these tools and authentication,
with systemd, cgroup v2, and working containment. Native macOS workers run as
the regular account; no Linux VM or root is required. Intel macOS support is
implemented but still needs native hardware qualification.

Run the remaining commands from the activated environment. Create a fresh
private campaign directory on each participating machine:

```sh
export PROOFGRAPH_RUN_DIR="$HOME/proofgraph-runs/network-001"
umask 077
mkdir -p "$PROOFGRAPH_RUN_DIR"
chmod 700 "$PROOFGRAPH_RUN_DIR"
```

Use a new name for each campaign; generated files refuse replacement. Owner,
PKI, invitation bundles, authentication, and worker state contain credentials.
Do not commit or publish them.

## 2. Qualify each worker before starting the campaign clock

This example allows one 8 GiB node, a 2 GiB host reserve, and no node swap.
Linux checks currently available RAM; macOS checks physical RAM and samples
memory/process usage rather than applying cgroup limits. Leave room for other
applications and a colocated database. A 32 GiB host doing larger computations
can use a 20 GiB node with a 4 GiB reserve, normally one node at a time.

On **each worker**, create its private options file:

```sh
python - <<'PY'
import json, os, platform, sys
from pathlib import Path
from proofgraph_research.network_pki import write_private_new

root = Path(os.environ["PROOFGRAPH_RUN_DIR"]).resolve()
options = [
    "--workers", "1", "--max-concurrent", "1",
    "--node-wall-time-ms", "5400000",
    "--node-tool-calls", "512", "--node-search-events", "128",
    "--node-output-bytes", "4194304",
    "--node-memory-high-bytes", "6442450944",
    "--node-memory-bytes", "8589934592", "--node-swap-bytes", "0",
    "--node-processes", "512", "--host-memory-reserve-bytes", "2147483648",
    "--research-network", "open",
    "--python", str(Path(sys.executable).resolve()),
    "--codex-home", str(Path(os.environ.get("CODEX_HOME", str(Path.home() / ".codex"))).resolve()),
]
if sys.platform == "linux":
    options += ["--worker-platform", "linux", "--linux-profile",
                "linux-arm64" if platform.machine() == "aarch64" else "linux-x86_64"]
elif sys.platform == "darwin":
    options += ["--worker-platform", "darwin-arm64" if platform.machine() == "arm64" else "darwin-x86_64"]
else:
    raise SystemExit("This runbook requires native Linux or macOS.")
write_private_new(root / "live-options.json", json.dumps(options).encode())
PY
proofgraph-network profile --state-root "$PROOFGRAPH_RUN_DIR/profile-state" \
  --live-options "$PROOFGRAPH_RUN_DIR/live-options.json" \
  --output "$PROOFGRAPH_RUN_DIR/worker-profile.json"
```

For the larger envelope, change memory-high to `17179869184`, memory to
`21474836480`, and reserve to `4294967296` before generating the file. Add
absolute `--codex`, `--lean`, or `--cadical` options if native tools cannot be
discovered. See the [Linux ARM64](platforms/ADAPTIVE_LINUX_ARM64.md) and
[native macOS](platforms/NATIVE_MACOS_CAMPAIGNS.md) details for platform requirements.

`profile` performs actual command/containment/tool qualification with **zero
model calls**. It does not establish provider capacity or remaining account
quota. Normal discovery keeps web and command networking enabled.

Securely copy each profile to the coordinator, named `profile-a.json`,
`profile-b.json`, and so on. For example, from worker A:

```sh
scp "$PROOFGRAPH_RUN_DIR/worker-profile.json" \
  COORDINATOR_USER@COORDINATOR_HOST:/absolute/coordinator/run/profile-a.json
```

The destination is the coordinator's `PROOFGRAPH_RUN_DIR`. Profiles must remain
0600 and owned by the coordinator account. Profiles bind execution/tool paths;
host identities separately bind Linux machine IDs or Mac hardware UUIDs.

## 3. Prepare PostgreSQL and the question on the coordinator

Provision this dedicated non-superuser database once, then reuse it with fresh
campaign namespaces. PostgreSQL 16 is the documented baseline. Ubuntu/Debian:

```sh
sudo apt-get install postgresql
sudo systemctl enable --now postgresql
sudo -u postgres createuser --no-superuser --no-createdb --no-createrole \
  --pwprompt proofgraph_owner
sudo -u postgres createdb --owner=proofgraph_owner proofgraph_campaigns
```

On a Mac coordinator using Homebrew:

```sh
brew install postgresql@16
brew services start postgresql@16
"$(brew --prefix postgresql@16)/bin/createuser" \
  --no-superuser --no-createdb --no-createrole --pwprompt proofgraph_owner
"$(brew --prefix postgresql@16)/bin/createdb" \
  --owner=proofgraph_owner proofgraph_campaigns
```

Keep this example database on loopback. The explicit loopback exception below
permits local database transport without TLS; remote database transport instead
requires `sslmode=verify-full` and a valid hostname/CA. Workers never receive
database credentials. Enter the role password again to save a private DSN:

```sh
python - <<'PY'
import getpass, os
from pathlib import Path
import psycopg
from psycopg.conninfo import make_conninfo
from proofgraph_research.network_pki import private_file, write_private_new

root = Path(os.environ["PROOFGRAPH_RUN_DIR"]).resolve()
dsn = make_conninfo(host="127.0.0.1", port="5432", dbname="proofgraph_campaigns",
                   user="proofgraph_owner", password=getpass.getpass("Database role password: "),
                   sslmode="disable")
with psycopg.connect(dsn) as connection:
    assert connection.execute("SELECT 1").fetchone() == (1,)
write_private_new(root / "postgres-dsn", dsn.encode())
assert private_file(root / "postgres-dsn") == dsn.encode()
print("Database connection verified; private DSN written.")
PY
```

Choose a question using the [problem guide](CHOOSING_A_PROBLEM.md). Prepare
definitions, known results, and the desired evidence before launch. Copy the
finished UTF-8 input with private permissions; repository problem files are
usually 0644 and cannot be passed directly to this CLI:

```sh
install -m 600 /absolute/path/to/chosen-problem.txt "$PROOFGRAPH_RUN_DIR/problem.txt"
proofgraph-network pki --directory "$PROOFGRAPH_RUN_DIR/pki" \
  --server-name localhost --server-name 127.0.0.1
```

## 4. Approve profiles, route successors, and start the coordinator

The following creates a 24-hour, 100-node campaign. It approves all copied
`profile-*.json` files and distributes successor kinds across distinct profiles
using equal-weight pools. Merely approving an extra profile does **not** assign
work to it. The root uses profile A; enroll that worker promptly.

Set `concurrent_nodes` to supported fleet capacity, at most eight. This example
uses two hosts with one 8 GiB worker each. On one host, use one unless RAM covers
all concurrent allowances plus reserve. Each worker process supplies one slot;
enrollment `--capacity` does not reserve host RAM.

```sh
python - <<'PY'
import json, os, subprocess
from pathlib import Path
from proofgraph.canonical import canonical_json_bytes
from proofgraph_research.adaptive import AdaptiveNodeKind
from proofgraph_research.network_pki import private_file, write_private_new
from proofgraph_research.network_placement import NetworkProfilePool, NetworkRoutingPlan
from proofgraph_research.network_portability import PortableCheckpointContract
from proofgraph_research.network_runtime import NetworkExecutionProfile

root = Path(os.environ["PROOFGRAPH_RUN_DIR"]).resolve()
concurrent_nodes = 2
portable_checkpoints = False
paths = sorted(root.glob("profile-*.json"))
if not paths or paths[0].name != "profile-a.json":
    raise SystemExit("Copy qualified profiles to profile-a.json, profile-b.json, etc. first.")
profiles = [(path, NetworkExecutionProfile.from_dict(json.loads(private_file(path))["execution"]))
            for path in paths]
unique = {}
for path, profile in profiles:
    if profile.route in unique and unique[profile.route][1] != profile:
        raise SystemExit("Conflicting declarations for the same execution route.")
    unique.setdefault(profile.route, (path, profile))
selected = list(unique.values())
arguments = ["proofgraph-network", "create-owner", "--owner-root", str(root / "owner"),
    "--worker-profile", str(selected[0][0]), "--problem", str(root / "problem.txt"),
    "--pki-root", str(root / "pki"), "--dsn-file", str(root / "postgres-dsn"),
    "--namespace", root.name, "--coordinator-id", root.name,
    "--worker-url", "https://localhost:8443", "--operator-url", "https://localhost:8444",
    "--max-nodes", "100", "--max-depth", "99", "--max-children", "8",
    "--max-concurrent", str(concurrent_nodes), "--node-wall-time-ms", "5400000",
    "--node-tool-calls", "512", "--node-search-events", "128",
    "--node-output-bytes", "4194304", "--run-wall-time-ms", "86400000",
    "--allow-loopback-database"]
if len(selected) > 1:
    identities = sorted(profile.checker_identity_digest for _, profile in selected)
    members = tuple((identity, 1) for identity in identities)
    contracts = tuple(PortableCheckpointContract(source, target)
        for source in identities for target in identities if source != target) if portable_checkpoints else ()
    plan = NetworkRoutingPlan(pools=tuple(NetworkProfilePool(kind, members)
        for kind in sorted(AdaptiveNodeKind, key=lambda item: item.value) if kind is not AdaptiveNodeKind.ROOT),
        contracts=contracts, retry=None)
    write_private_new(root / "routing-plan.json", canonical_json_bytes(plan.to_dict()))
    arguments += ["--routing-plan", str(root / "routing-plan.json")]
    for path, _ in selected[1:]:
        arguments += ["--additional-worker-profile", str(path)]
subprocess.run(arguments, check=True)
PY
proofgraph-network serve --owner-root "$PROOFGRAPH_RUN_DIR/owner" \
  --bind-host 127.0.0.1 --worker-port 8443 --operator-port 8444 \
  --ui-port 8785 --allow-loopback-database
```

**Creation starts the deadline.** Run `serve` in a persistent terminal such as
`tmux`, leaving another terminal for enrollment. Activate the same environment
and set `PROOFGRAPH_RUN_DIR` in each terminal. On a Mac that must stay awake,
prefix the long-running command with `caffeinate -is`. A correctly configured
systemd service is another Linux supervision option; its stop timeout must
allow the remaining bounded worker action to drain.

Before a full research campaign, run a small known-problem handoff calibration.
Use at least ten minutes per node (`--node-wall-time-ms 600000`) in both worker
options and owner creation, with a small node ceiling and campaign duration.
This leaves 60 seconds for the optional same-model finalizer; a five-minute
node leaves only 30 seconds, which was insufficient in one retained calibration.
The ordinary 90-minute allowance above reserves up to five minutes.

With `portable_checkpoints = False`, independently routed nodes receive checked
packets and declared outputs, but start fresh workspaces on a different profile.
Continuation, repair, and deepen nodes retain their source profile when no
approved checkpoint transfer exists. Setting it to `True` approves every
direction among these exact profiles for the bounded UTF-8 source/data subset
(`.json`, `.lean`, `.md`, `.py`, `.txt`, 2 MiB total). Executables, caches,
unsupported files, and oversized checkpoints cannot cross that boundary.
This is transport validation; target workers must check mathematical work anew.
Review [profile routing and checkpoint contracts](platforms/NETWORK_RUNTIME_WORKER_PROFILES.md)
before enabling it or adding bounded operational retries.

## 5. Connect, invite, and start each worker

On every remote worker, first keep this SSH tunnel running in another persistent
terminal. Both HTTPS services remain on the coordinator's loopback interface:

```sh
ssh -N -o ExitOnForwardFailure=yes \
  -L 8443:127.0.0.1:8443 -L 8444:127.0.0.1:8444 \
  COORDINATOR_USER@COORDINATOR_HOST
```

Ports 8443 and 8444 must be free on that worker. A worker colocated with the
coordinator needs no tunnel. TLS still verifies the pinned coordinator and
worker identities inside SSH; the shared URL is `https://localhost:8443`.

From the coordinator's second terminal, create one invitation per process:

```sh
proofgraph-network invite --owner-root "$PROOFGRAPH_RUN_DIR/owner" \
  --worker-profile "$PROOFGRAPH_RUN_DIR/profile-a.json" \
  --bundle "$PROOFGRAPH_RUN_DIR/join-worker-a" \
  --host-id host-a --host-label 'Worker host A' --principal-id worker-a --capacity 1
scp -rp "$PROOFGRAPH_RUN_DIR/join-worker-a" \
  WORKER_A_USER@WORKER_A_HOST:/absolute/worker/run/
```

Use profile B, `join-worker-b`, `host-b`, and `worker-b` for the second host.
Use the **same truthful host ID** for multiple processes on one physical host,
but distinct principal IDs, bundles, and worker state directories. An invitation
expires within ten minutes, so transfer/enroll each promptly. Copy only its
bundle to the worker, never the coordinator owner directory or CA private key.

On worker A, with its original environment and `PROOFGRAPH_RUN_DIR`:

```sh
proofgraph-network enroll --bundle "$PROOFGRAPH_RUN_DIR/join-worker-a" \
  --state-root "$PROOFGRAPH_RUN_DIR/worker-state-a"
proofgraph-network worker --bundle "$PROOFGRAPH_RUN_DIR/join-worker-a" \
  --state-root "$PROOFGRAPH_RUN_DIR/worker-state-a" \
  --live-options "$PROOFGRAPH_RUN_DIR/live-options.json"
```

Repeat with B's names on worker B. Keep each worker in `tmux` or an equivalent
supervisor; on a Mac, prefix `worker`'s full command with `caffeinate -is`.
**Starting `worker` authorizes real model calls against its configured account.**
Workers requalify before claiming work. The second host can idle until the root
produces independent successors; spare machines do not force research to branch.

Workers run until the campaign deadline or an operator stop by default; there
is no per-worker action-count cutoff. Use `--max-completed N` for an explicit
positive cap, or `--max-completed 0` for the default deadline-only behavior.
Each exit drains already-produced completion outbox records and reports its
reason (`campaign_deadline`, `operator_stop`, or `completion_cap`).

Workers may enroll later using an already approved profile. A new toolchain or
execution profile requires a new campaign. Retain worker state for credential
replay and pending completions; never share one state directory between processes.

## 6. Observe, stop, and recover

In a coordinator terminal, inspect the campaign:

```sh
proofgraph-network status --owner-root "$PROOFGRAPH_RUN_DIR/owner"
```

Open <http://127.0.0.1:8785/> on the coordinator. From another machine, forward
its UI with `ssh -N -L 8785:127.0.0.1:8785 COORDINATOR_USER@COORDINATOR_HOST`.
Status reports worker/host attribution, profile assignments, broker counts,
and the campaign's `status` and `reason`:
`running`, `waiting`, `paused`, `settled`, `blocked`, or `budget_exhausted`.
`settled` means the research frontier has completed; it does not mean the
conjecture was proved. Failed branches and accepted packets require inspection.
UI scheduling controls use principal `network-operator` and the private token
in `owner/operator-token`; they can defer, release, or prioritize unactivated
nodes, without rewriting an active agent's question.

The service keeps the UI available after research stops. It retains an
observation in `owner/status.json` every ten seconds and at graceful shutdown.
After shutdown, inspect it without contacting the service or database:

```sh
proofgraph-network status --owner-root "$PROOFGRAPH_RUN_DIR/owner" --offline
```

Offline results are stale and retain `observed_at_unix_ms`; inspect
`runtime_status` separately. A killed service's snapshot can precede its final
activity. PostgreSQL and worker outboxes retain the underlying campaign evidence.

### Deadline consolidation

The normal research packet/checkpoint transport is supported across hosts.
The optional local `work/evidence/` large-certificate channel is not: workers
cannot upload its quarantined chunks to the coordinator. Network worker live
options therefore reject nonzero `--large-evidence-file-bytes` or
`--large-evidence-total-bytes` before qualification or model work. Campaigns
requiring this channel should use the local multi-worker launcher and native
experiment harvest until a bounded remote certificate uploader is implemented.

New campaigns lasting at least ten minutes automatically reserve the final
10% of their time, capped at one hour, for handoff and consolidation. A 24-hour
campaign stops admitting research at hour 23, gives active workers ten minutes
to finish their handoffs, then runs parallel accumulators and a final editorial
node on the same enrolled worker pool. All model work remains inside the
original deadline; the last thirty seconds are reserved for export. Early
completion of the research frontier can start consolidation early. Older
retained manifests without a deadline plan keep their original behavior.
Accumulators and the editor use their full bounded consolidation window without
an additional research-to-reporting restart; expired or unsuccessful outputs
remain unaccepted.

`status.deadline_synthesis` exposes the retained plan, current phase, linked
accumulator/synthesis explorations, and report object identities. During this
work the top-level reason is `deadline_handoff`, `deadline_accumulation`, or
`deadline_synthesis`, rather than incorrectly declaring the whole run settled.
Research campaigns are paused at the soft cutoff; idle workers remain available
for accumulator tasks. A restart or coordinator replacement does not reset the
clock or change an already frozen synthesis input.

The final outputs are `report.md`, `findings.json`, `source-snapshot.json`, and
the portable `proof-package/` dossier (manifest, exact evidence ZIP, helper and
README). See [proof packages](PROOF_PACKAGES.md) for dependency and dispute
tracking, reporter access to original proofs, and the limits of structural
completeness labels. The dossier files use the same report retention below.
For network campaigns these are retained in the **shared PostgreSQL object
store**, not in the coordinator's disposable transaction directory. Their
`payload_digest` and `size_bytes` appear under
`deadline_synthesis.reports`. Retrieve an unchunked report using that ordinary
object digest through the authenticated object service, or read its `payload`
from `proofgraph_network_objects_v1` using the owner's database access and the
deployment namespace. If a report has a `chunks` array, retrieve and concatenate
those object payloads in array order; the report-level digest identifies the
concatenated bytes, not a separate stored object. Credentials must remain private.

Reports remain explicitly partial when synthesis times out, source packets
arrive after its evidence cutoff, or portable input limits require excerpts.
Full source identities remain in the inventory; very large inventories have
their own CAS chunk references. A checked packet or a polished synthesis is
not a mathematical proof certificate. The original campaign graph is preserved:
deadline accumulators are separately linked explorations, not fabricated
successors attributed to research workers.

For an orderly stop, signal each worker first (`Ctrl-C` or `SIGTERM`), allow its
current finite action and completion submission to finish, then stop the
coordinator. Do not give a supervisor a short kill timeout that interrupts this
drain. At 24 hours, new-work admission closes and live execution is bounded by
the remaining campaign window; retained completion reconciliation can continue.
Resume processes with the same saved commands/source, owner directory, worker
state, and options. Do not repeat `create-owner` or reset the deadline.

If creation stopped after writing owner files, `proofgraph-network initialize-store --owner-root
"$PROOFGRAPH_RUN_DIR/owner" --allow-loopback-database` retries only database
initialization. A lost invitation registration response can use `register-invite`;
repeating `enroll` replays the saved request. See the
[infrastructure runbook](reference/network-runtime-infrastructure.md) for these operations,
revocation, and standby endpoints. Source upgrades and expired campaigns need
fresh campaign identities; generic cross-campaign continuation import is still
future work.

See the [live acceptance record](history/acceptance/NETWORK_RUNTIME_LIVE_ACCEPTANCE.md) for the
tested two-Linux-VM topology. A live mixed-Linux/Mac model campaign and native
Intel qualification remain outstanding.
