# Wegner: October 4 structural-discovery benchmark

Historical case-study package. The October 5 run has ended; read the
[batch review](../../docs/research/BATCH_REVIEW_2026_10_06.md) before interpreting
its results. The [next benchmarks](../general_discovery_2026_10_06/README.md)
use broader problems and Astra/xhigh. Existing archived trials retain their
original source and allocations. This helper now inherits mainline reliability
fixes; a new invocation is a new condition requiring qualification, not a replay
of the historical freeze.

The target is **eleven-colour square colouring of every finite simple planar
graph of maximum degree at most four**. Vertices at distance one or two must
receive different colours. The published upper bound is twelve; Wegner's
conjectured bound is nine. This is a prospective open-problem campaign, not a
known-answer test. Read the [research brief](RESEARCH_TASK.md),
[primary sources](SOURCES.md) and [acceptance rules](ACCEPTANCE.md).

This is a **new benchmark condition**, separate from the frozen Stahl pair.
No Stahl findings, trials, credentials, source tag or running services are
changed. The delivered source archive is immutable by content digest; its
manifest distinguishes the underlying Git HEAD from any included new working
tree bytes. Do not identify this package as the old Stahl freeze.

## The pair

| | Control | Adaptive ProofGraph |
| --- | --- | --- |
| Research | One continuing, checkpointed native researcher | Four concurrent native researchers with adaptive successors and causal handoff |
| Model/reasoning | `gpt-6.1-sol-xhigh` | Same |
| Research internet | Full | Full |
| Time | 24 hours | 24 hours, started concurrently |
| Maximum local resources | Seven whole physical cores / fourteen SMT threads, 48 GiB RAM | Same aggregate; 12 GiB per research node |

Both receive identical fresh public inputs. Node attempts may run up to 90
minutes; campaign node count and depth are unlimited. The final **one hour is
inside the 24-hour allocation**, reserved for handoff, accumulation and readable
synthesis. Independent automatic evidence replay has a separate 15-minute
ceiling. Expert mathematical review happens afterwards.

The control is deliberately a capable single-stream ProofGraph researcher,
**not a raw Codex session**. Aggregate model inference is observed, not matched
or hard-capped. Report tokens, usage coverage, failures and quota truncation;
this is one paired case study, not a statistical superiority claim.

## Recommended EC2 host

One fresh **`m7i.8xlarge`**, 32 vCPUs / 16 physical cores / advertised 128 GiB
RAM, Ubuntu **26.04 amd64**, encrypted **500 GiB gp3** root volume. Two whole
physical cores remain for the supervisors and OS. The preparation command
detects actual SMT/NUMA topology and checks actual usable RAM; CPU numbering is
not assumed. Both research slices prohibit swap.

Require IMDSv2, no guest AWS instance profile, TCP 22 ingress only from the
operator's IP, and instance-initiated shutdown **stop**, not terminate. UI ports
remain loopback-only. Check current AMI, capacity, quota and pricing when
launching. Check current regional quota and other instances before allocating
capacity; do not rely on the historical batch's instance state.

The generated cloud-init config starts an independent **30-hour-from-boot
poweroff backstop**, without starting research or installing credentials. A
separate 25-hour benchmark service ceiling allows normal 24-hour synthesis and
15-minute replay. Start refuses a backstop with less than 25 hours remaining.
Backstops are crash protection, not mathematical stopping rules.

## Prepare the portable source and instance request

To seal the source now, without choosing a network or making AWS calls:

```sh
PYTHONPATH=src python3.14 -B benchmarks/wegner_delta4_2026_10_04/package_launch.py \
  /root/proofgraph-runs/wegner-source-package --source-only
```

This source-only package contains no runnable EC2 request. Its source content
identity will match a full launch package made from the same unchanged tree.

On the operator VM, after choosing the current Ubuntu AMI, subnet, security
group and SSH key pair:

```sh
PYTHONPATH=src python3.14 -B benchmarks/wegner_delta4_2026_10_04/package_launch.py \
  /root/proofgraph-runs/wegner-launch-package \
  --ami AMI_ID --subnet SUBNET_ID --security-group SECURITY_GROUP_ID \
  --key-name SSH_KEY_PAIR_NAME
```

This makes `source.tar.gz`, a content inventory, `SHA256SUMS`, cloud-init and a
complete `launch.json` request. It does **not** call AWS, transfer sign-ins or
run a model. The source payload excludes runtime/private state, credentials,
Git data and symlinks. The destination must be new and outside this repository.
Run `make check-wegner-benchmark` before delivery; retain the package unchanged.

When authorized to deploy:

```sh
aws ec2 run-instances --region us-east-2 \
  --cli-input-json file:///root/proofgraph-runs/wegner-launch-package/launch.json
```

Verify AWS identity and the reviewed network configuration before this command.
Record the resulting instance and volume IDs. Copy the public package by SSH,
verify `SHA256SUMS` on the guest, and extract `source.tar.gz` into
`/srv/proofgraph/source/wegner-freeze`. No repository login is needed.

## Qualify and start on the new guest

Run as root, from the delivered source directory:

```sh
cd /srv/proofgraph/source/wegner-freeze
bash benchmarks/wegner_delta4_2026_10_04/provision_host.sh
export PYTHONPATH="$PWD/src" PYTHONDONTWRITEBYTECODE=1
```

The fresh-host provisioner installs the pinned native clients, Lean and
compilers; enables Bubblewrap's required user-namespace profile; and safely
selects GNU coreutils. It validates apt's planned removals and never performs
autoremove. It provides NumPy, SciPy/HiGHS, CVXOPT/GLPK, igraph, NetworkX, SymPy
and Z3 through distro packages. **CVXPY is optional**, not an Ubuntu package or
a required LP backend; the historical author's unused import may need a
workspace installation or a documented import cleanup. We do not claim the
unmodified upstream program has been reproduced.

Create private mode-0700 pools outside the source and experiment trees, with
one independently signed-in slot under `wegner-control`, four under
`wegner-adaptive`, and mode-0600 `auth.json` files. Follow the
[login-pool instructions](../../docs/RUNNING_PROOFGRAPH.md#concurrent-logins-and-authentication-pools).
Previously used **idle, latest rotated** grants may be reused only after their
previous run is fully quiescent and privately backed up. Never duplicate one
login, copy an actively used grant, or publish the private trees.

Choose a unique name and new destination, for example:

```sh
python3.14 -B benchmarks/wegner_delta4_2026_10_04/host.py prepare \
  /srv/proofgraph/runs/wegner-24h-20261005-launch \
  --run-name wegner-24h-20261005 \
  --control-pool /srv/proofgraph/private/wegner-control \
  --adaptive-pool /srv/proofgraph/private/wegner-adaptive

python3.14 -B benchmarks/wegner_delta4_2026_10_04/host.py install \
  /srv/proofgraph/runs/wegner-24h-20261005-launch

python3.14 -B benchmarks/wegner_delta4_2026_10_04/model_canary.py \
  --launch-directory /srv/proofgraph/runs/wegner-24h-20261005-launch

python3.14 -B benchmarks/wegner_delta4_2026_10_04/host.py start \
  /srv/proofgraph/runs/wegner-24h-20261005-launch
```

`prepare` runs deterministic tests, required native Linux/systemd checks and a
**model-free mathematical command probe inside the Codex sandbox**. It freezes
the identical inputs, source/tool identities, host receipt and paired protocol.
`install` stages only new run-specific units and checks real CPU/RAM slice
enforcement, including scope affinity inherited from the coordinator.
Neither command starts research.

The explicit unscored canary then makes five short real model/tool/network
attempts, on a known-answer task unrelated to Wegner. It uses private scratch
outside the public results and the same leased login pools. All five slots must
work simultaneously; public receipts do not include raw streams or sign-ins.
Do not launch the timed pair if it fails. `start` verifies the frozen identities,
resource limits, five-slot canary, idle grants, available RAM and stop backstop
before starting both trial supervisors. There are no automatic retries or
silent replacement trials. A passed canary does not guarantee future provider
capacity or enough subscription usage for 24 hours.

## Observe, evaluate and collect

```sh
systemctl status proofgraph-wegner-24h-20261005.service
journalctl -u proofgraph-wegner-24h-20261005.service --no-pager
python3.14 -B -m proofgraph_research.experiment_cli report \
  /srv/proofgraph/runs/wegner-24h-20261005-launch/experiment
python3.14 -B benchmarks/wegner_delta4_2026_10_04/summarize_run.py \
  /srv/proofgraph/runs/wegner-24h-20261005-launch/experiment --json
```

Each trial's producer log records `UI: http://127.0.0.1:PORT`. Locate it under
`experiment/trials/*/artifacts/000/process.log`; the sealed `started.json`
record's `value.arm` identifies control (`single_stream`) or `adaptive4`.
SSH-forward that recorded port to an unused local port. No public UI ingress
is needed. Campaign `status.json` contains progress, not the explorer address.

Collect evidence periodically and take a **final quiescent copy** after the
service finishes and both research slices contain no workers. Copy the source
package, frozen plan/experiment, host/resource/canary receipts, journal and
resource metrics. Exclude `scratch/`, native-client caches, `auth.json`,
`.credentials.json`, `operator.token`, `worker.token` and login lock files at
every depth. Public fixture/canary results are calibration, never discoveries.
Privately back up the five **latest refreshed** login files separately, only
after leases have drained. Do not publish raw model streams or private scratch.
Keep full replay snapshots root-private: content-addressed objects can contain
raw streams, so filename exclusions alone do not make a public export.

Stop the guest after successful collection; the 30-hour stop remains if the
operator is interrupted. **Stopping does not delete EBS**. Keep disks until
evidence and private refreshed grants are safely retained, then explicitly
terminate/delete unneeded storage. This package does not automatically delete
research evidence or cloud resources.

## What counts as a result

Automated replay checks exact finite arbitrary-list greedy proofs, fixed-boundary
extensions and rational-system feasibility. It does **not** turn them into a
universal planar theorem, prove modelling coverage, or assess novelty. Both
universal/new-reduction obligations remain `unproved` pending mathematical
review; that is not a verdict that an arm made no useful progress.

Blinded review should compare, in order: sound new universal results or verified
counterexamples, useful new infinite-subclass theorems, genuinely new general
reductions, informative verified finite exploration, and known reproductions.
Review complete assumptions, all-boundary quantifiers, distance-two conflicts,
discharging coverage including large faces, literature attribution and gaps.
Never rank methods just by node or certificate counts.

## Readiness boundary

Portable fixture, checker, summary, protocol, archive, provisioning-safety and
launch-rendering tests are run before packaging. **Fresh EC2 kernel, library
sandbox access, actual enforcement, model availability and quota remain launch
gates**, not claims that have been established on an as-yet uncreated host.
No new scored campaign or EC2 deployment is performed by preparation.
