#!/usr/bin/env python3
"""Build an offline, credential-free source and EC2 request package.

No AWS SDK, authentication, network operation, model call or instance launch is
performed. Current tracked file bytes and only the explicitly allowed new
Wegner files are captured; an existing output directory is never overwritten.
"""

from __future__ import annotations

import argparse
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import stat
import subprocess
import tarfile


PACKAGE_PATH = "benchmarks/wegner_delta4_2026_10_04"
NEW_MODULES = {"src/proofgraph_research/wegner_problem.py",
               "src/proofgraph_research/wegner_experiment_checker.py"}
EXCLUDED_COMPONENTS = {"runtime", ".git", "private", "credentials", "cloud-access",
                       "auth", "auth-pools", "codex-auth", "codex-control", "codex-adaptive",
                       ".aws", ".codex", ".claude", "__pycache__", ".venv", "node_modules"}
EXCLUDED_FILES = {"auth.json", ".credentials.json", "credentials", "operator.token", "worker.token"}
MAX_SOURCE_FILE_BYTES = 128 * 1024**2


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def _digest(payload):
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _git(repository, *arguments):
    return subprocess.run(["git", "-C", str(repository), *arguments],
                          check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout


def _safe_path(name):
    path = PurePosixPath(name)
    if (path.is_absolute() or not path.parts or any(part in {"", ".", ".."} for part in path.parts)
            or str(path) != name):
        raise ValueError("source paths must be canonical relative repository paths")
    lowered = tuple(part.lower() for part in path.parts)
    basename = lowered[-1]
    return (not any(part in EXCLUDED_COMPONENTS for part in lowered)
            and basename not in EXCLUDED_FILES and not basename.startswith(".env")
            and not basename.endswith((".pem", ".key", ".p12", ".pfx")))


def _source_names(repository):
    tracked = {os.fsdecode(name) for name in _git(repository, "ls-files", "-z").split(b"\x00") if name}
    allowed_new = set(NEW_MODULES)
    package = repository / PACKAGE_PATH
    if package.is_dir() and not package.is_symlink():
        allowed_new.update(path.relative_to(repository).as_posix() for path in package.rglob("*")
                           if path.is_file() or path.is_symlink())
    tests = repository / "tests"
    if tests.is_dir() and not tests.is_symlink():
        allowed_new.update(path.relative_to(repository).as_posix()
                           for path in tests.glob("test_wegner*.py"))
    candidates = tracked | allowed_new
    included, omitted = [], []
    for name in sorted(candidates):
        path = repository / name
        if not _safe_path(name):
            omitted.append(name)
            continue
        # Exclude links rather than resolving them into private/out-of-tree data.
        if any((repository / Path(*PurePosixPath(name).parts[:index])).is_symlink()
               for index in range(1, len(PurePosixPath(name).parts) + 1)):
            omitted.append(name)
            continue
        if not path.exists():
            if name in tracked:
                raise ValueError(f"tracked source file is missing: {name}")
            continue
        if not path.is_file():
            omitted.append(name)
            continue
        included.append(name)
    return included, sorted(set(included) - tracked), omitted


def _read_source(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_size > MAX_SOURCE_FILE_BYTES:
            raise ValueError("source payload must contain bounded regular files")
        payload = stream.read(MAX_SOURCE_FILE_BYTES + 1)
        after = os.fstat(stream.fileno())
    if (len(payload) != before.st_size or len(payload) > MAX_SOURCE_FILE_BYTES
            or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
        raise ValueError("source changed while it was being read")
    return payload, 0o755 if before.st_mode & 0o111 else 0o644


def source_snapshot(repository):
    """Capture current public bytes, not a checkout of an older commit."""
    repository = Path(repository).resolve(strict=True)
    if Path(os.fsdecode(_git(repository, "rev-parse", "--show-toplevel")).strip()).resolve() != repository:
        raise ValueError("repository must name the Git worktree root")
    head = _git(repository, "rev-parse", "--verify", "HEAD").decode("ascii").strip()
    names, additions, omitted = _source_names(repository)
    files = {}
    entries = {}
    for name in names:
        payload, mode = _read_source(repository / name)
        files[name] = (payload, mode)
        entries[name] = {"digest": _digest(payload), "size": len(payload), "mode": mode}
    return {"head_commit": head, "content_digest": _digest(_canonical(entries)),
            "inventory": entries, "files": files, "additional_untracked_inputs": additions,
            "excluded_file_count": len(omitted),
            "tracked_changes_present": bool(_git(repository, "diff", "HEAD", "--name-only"))}


def user_data():
    """Only directory preparation and a boot-relative independent stop timer."""
    return """#cloud-config
write_files:
  - path: /etc/systemd/system/proofgraph-wegner-hardstop.service
    permissions: '0644'
    content: |
      [Unit]
      Description=ProofGraph independent paid-host stopping backstop
      [Service]
      Type=oneshot
      ExecStart=/usr/bin/systemctl poweroff
  - path: /etc/systemd/system/proofgraph-wegner-hardstop.timer
    permissions: '0644'
    content: |
      [Unit]
      Description=Stop the Wegner host thirty hours after boot
      [Timer]
      OnBootSec=30h
      AccuracySec=1s
      Unit=proofgraph-wegner-hardstop.service
      [Install]
      WantedBy=timers.target
runcmd:
  - [install, -d, -m, '0755', /srv/proofgraph, /srv/proofgraph/source, /srv/proofgraph/runs, /srv/proofgraph/setup, /srv/proofgraph/qualified]
  - [install, -d, -m, '0700', /srv/proofgraph/private]
  - [systemctl, daemon-reload]
  - [systemctl, enable, --now, proofgraph-wegner-hardstop.timer]
"""


def launch_request(*, ami, subnet, security_group, key_name, source_digest,
                   name="proofgraph-wegner", root_device="/dev/sda1"):
    for label, value, expression in (
            ("AMI", ami, r"ami-(?:[0-9a-f]{8}|[0-9a-f]{17})"),
            ("subnet", subnet, r"subnet-(?:[0-9a-f]{8}|[0-9a-f]{17})"),
            ("security group", security_group, r"sg-(?:[0-9a-f]{8}|[0-9a-f]{17})")):
        if type(value) is not str or re.fullmatch(expression, value) is None:
            raise ValueError(f"provide an explicit valid {label} identifier")
    if (type(key_name) is not str or not 1 <= len(key_name) <= 255
            or any(ord(character) < 32 for character in key_name)):
        raise ValueError("provide a key-pair name, not credential contents")
    if type(name) is not str or re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", name) is None:
        raise ValueError("instance name must be a short canonical label")
    if type(root_device) is not str or re.fullmatch(r"/dev/[A-Za-z0-9]+", root_device) is None:
        raise ValueError("provide the verified AMI root device name")
    request = {
        "ImageId": ami, "InstanceType": "m7i.8xlarge", "MinCount": 1, "MaxCount": 1,
        "KeyName": key_name,
        "NetworkInterfaces": [{"DeviceIndex": 0, "SubnetId": subnet,
                               "Groups": [security_group], "AssociatePublicIpAddress": True,
                               "DeleteOnTermination": True}],
        "BlockDeviceMappings": [{"DeviceName": root_device,
                                 "Ebs": {"VolumeSize": 500, "VolumeType": "gp3", "Encrypted": True,
                                         "DeleteOnTermination": True}}],
        "MetadataOptions": {"HttpTokens": "required", "HttpEndpoint": "enabled",
                            "HttpPutResponseHopLimit": 1},
        "InstanceInitiatedShutdownBehavior": "stop",
        "UserData": base64.b64encode(user_data().encode("utf-8")).decode("ascii"),
        "TagSpecifications": [{"ResourceType": kind, "Tags": [
            {"Key": "Name", "Value": name}, {"Key": "project", "Value": "proofgraph"},
            {"Key": "benchmark", "Value": "wegner-delta4"},
            {"Key": "source_digest", "Value": source_digest},
        ]} for kind in ("instance", "volume")],
    }
    request["ClientToken"] = "proofgraph-wegner-" + hashlib.sha256(_canonical(request)).hexdigest()[:32]
    return request


def _write_archive(path, files):
    with path.open("xb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0, compresslevel=9) as compressed:
            with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.PAX_FORMAT) as archive:
                for name, (payload, mode) in sorted(files.items()):
                    info = tarfile.TarInfo("proofgraph/" + name)
                    info.size, info.mode, info.mtime = len(payload), mode, 0
                    info.uid = info.gid = 0
                    info.uname = info.gname = ""
                    archive.addfile(info, io.BytesIO(payload))


def _readme(region, *, source_only=False):
    if source_only:
        return """# Sealed Wegner source package

This source-only package contains current public worktree bytes, their exact
content inventory, Git HEAD metadata and SHA256SUMS. No AWS requests, credentials,
network configuration, key-pair selection or model research were performed.
It intentionally contains no runnable launch.json or cloud-init user data.

Verify the archive and manifest before copying or extracting:

```sh
sha256sum -c SHA256SUMS
```

When compute is authorized, generate a separate full launch package from this
same source state with explicit current --ami, --subnet, --security-group and
--key-name values. Check its source_content_digest matches this manifest; do
not silently change sources while retaining the old package identity. Consult
the archive's benchmarks/wegner_delta4_2026_10_04/README.md for the EC2 runbook.
The full launch command still requires current region, AMI, quota, budget,
subnet-route and restricted SSH-ingress review. Host/tool qualification,
independent private auth pools, unscored native checks and a new host-bound
experiment freeze remain necessary before explicitly starting a benchmark.

This is a public content snapshot, not the immutable Stahl freeze and not a
claim that uncommitted source is the recorded Git commit. Any source, task,
checker, model or resource-policy change requires a new recorded freeze.
"""
    return f"""# Wegner benchmark launch package

This package performs no launch and contains no authentication material.
The source archive captures current public worktree bytes, including explicitly
allowed uncommitted Wegner changes, not just the recorded Git HEAD. Its content
inventory and digest are the source identity. It does not reuse the immutable
Stahl benchmark freeze. A timed Wegner experiment must obtain its own qualified
host-bound experiment freeze before research starts.

Before launching, verify the explicit AMI is Ubuntu x86-64/systemd, available in
{region}, and its RootDeviceName matches launch.json. Verify the subnet has the
intended internet route; the supplied security group belongs to that VPC and
permits SSH only from the operator's current IP. Review the current instance
offering, vCPU quota, prices and remaining budget. No network/security-group
configuration or AWS account lookup has been performed by this offline command.

From this package directory, after that review:

```sh
aws ec2 run-instances --region {shlex.quote(region)} --cli-input-json file://launch.json --no-cli-pager
sha256sum -c SHA256SUMS
```

The request is for one m7i.8xlarge, with encrypted 500 GiB gp3 and IMDSv2,
no IAM instance profile, and shutdown behavior STOP. User data prepares
directories and arms an independent 30-hour-from-boot poweroff timer; it does
not install research credentials, run models or start scored research. Confirm
cloud-init succeeded and the timer is active immediately after SSH access.
Stopping retains EBS (billable); deletion-on-termination does not delete it on
stop. Securely collect public evidence and current private grants separately
before any later termination/deletion. Guest failure can defeat any guest timer;
monitor the instance independently as well.

Transfer source.tar.gz, manifest.json and SHA256SUMS over verified SSH. On the
guest, verify SHA256SUMS, create a NEW /srv/proofgraph/source/wegner-freeze and
extract source.tar.gz there with --strip-components=1. Follow the extracted
benchmarks/wegner_delta4_2026_10_04/README.md for toolchain bootstrap, whole-core
resource partitioning, host.py qualification/preparation, separate live auth
pools, native canary, independent result collection and the explicitly started
24-hour benchmark. Do not start until those host gates pass. Do not copy grants
which are still leased by another live campaign.

Any source/task/checker/model/resource change after packaging requires a new
package and fresh host-bound experiment freeze; record the deviation rather
than silently relabeling it as the old benchmark. Run only the first approved
pair, not automatic extra scored trials. Remote literature/provider state and
model expenditure are not frozen or matched by this package.

AWS request reference:
https://docs.aws.amazon.com/cli/latest/reference/ec2/run-instances.html
"""


def create_package(destination, repository, *, ami=None, subnet=None, security_group=None, key_name=None,
                   region="us-east-2", name="proofgraph-wegner", root_device="/dev/sda1", source_only=False):
    if type(source_only) is not bool:
        raise ValueError("source_only must be a boolean")
    launch_values = (ami, subnet, security_group, key_name)
    if source_only and any(value is not None for value in launch_values):
        raise ValueError("source-only mode does not accept AMI, subnet, security-group or key-pair configuration")
    if not source_only and any(value is None for value in launch_values):
        raise ValueError("full launch mode requires explicit AMI, subnet, security group and key-pair name")
    if type(region) is not str or re.fullmatch(r"[a-z]{2}(?:-[a-z]+)+-[1-9][0-9]*", region) is None:
        raise ValueError("provide an explicit canonical AWS region")
    destination = Path(destination).absolute()
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    repository = Path(repository).resolve(strict=True)
    if destination == repository or repository in destination.parents:
        raise ValueError("launch package must be outside the repository source tree")
    snapshot = source_snapshot(repository)
    request = (None if source_only else launch_request(
        ami=ami, subnet=subnet, security_group=security_group,
        key_name=key_name, source_digest=snapshot["content_digest"], name=name, root_device=root_device))
    destination.mkdir(mode=0o700)
    _write_archive(destination / "source.tar.gz", snapshot["files"])
    # Detect additions, removals, source edits or HEAD movement during packaging.
    final = source_snapshot(repository)
    if (final["head_commit"] != snapshot["head_commit"]
            or final["inventory"] != snapshot["inventory"]):
        raise ValueError("source changed during packaging; incomplete package must not be launched")
    archive_digest = _digest((destination / "source.tar.gz").read_bytes())
    manifest = {
        "profile": "proofgraph.research.wegner-launch-package/1", "authority_effect": "none",
        "head_commit": snapshot["head_commit"], "source_content_digest": snapshot["content_digest"],
        "source_inventory": snapshot["inventory"], "source_archive_digest": archive_digest,
        "source_archive_prefix": "proofgraph/", "additional_untracked_inputs": snapshot["additional_untracked_inputs"],
        "tracked_changes_present": snapshot["tracked_changes_present"],
        "excluded_file_count": snapshot["excluded_file_count"], "contains_authentication_material": False,
        "source_only": source_only,
        "host_qualification_required": True, "scored_research_started": False,
        "reuse_stahl_freeze": False,
    }
    if source_only:
        manifest["launch_configuration"] = {
            "status": "deferred", "required_parameters": ["ami", "subnet", "security_group", "key_name"],
            "aws_requests_executed": 0,
        }
    else:
        manifest.update({
            "aws_region": region, "recommended_instance_type": "m7i.8xlarge",
            "independent_guest_stop_after_boot_hours": 30,
            "independent_guest_stop_timer": "proofgraph-wegner-hardstop.timer",
            "independent_guest_stop_service": "proofgraph-wegner-hardstop.service",
            "independent_guest_stop_after_boot_seconds": 108_000,
            "minimum_stop_backstop_remaining_seconds_before_start": 90_000,
            "stop_backstop_deadline_basis": "systemd OnBootSec; relative to the guest monotonic boot clock",
        })
    outputs = {"manifest.json": _canonical(manifest) + b"\n",
               "README.md": _readme(region, source_only=source_only).encode("utf-8")}
    if not source_only:
        outputs.update({"launch.json": _canonical(request) + b"\n",
                        "user-data.yaml": user_data().encode("utf-8")})
    for filename, payload in outputs.items():
        with (destination / filename).open("xb") as stream:
            stream.write(payload)
    sums = "".join(f"{hashlib.sha256((destination / filename).read_bytes()).hexdigest()}  {filename}\n"
                   for filename in sorted(["source.tar.gz", *outputs]))
    with (destination / "SHA256SUMS").open("x", encoding="ascii") as stream:
        stream.write(sums)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path, help="new directory outside the source worktree")
    parser.add_argument("--repository", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--source-only", action="store_true", help="seal public sources now, defer all EC2 configuration")
    parser.add_argument("--ami", help="explicit current Ubuntu x86-64 AMI for the selected region")
    parser.add_argument("--subnet")
    parser.add_argument("--security-group")
    parser.add_argument("--key-name")
    parser.add_argument("--region", default="us-east-2")
    parser.add_argument("--name", default="proofgraph-wegner")
    parser.add_argument("--root-device", default="/dev/sda1", help="verify against the selected AMI RootDeviceName")
    args = parser.parse_args()
    launch_values = (args.ami, args.subnet, args.security_group, args.key_name)
    if args.source_only and any(value is not None for value in launch_values):
        parser.error("--source-only cannot be combined with AMI, subnet, security-group or key-pair options")
    if not args.source_only and any(value is None for value in launch_values):
        parser.error("provide all four --ami/--subnet/--security-group/--key-name options or use --source-only")
    manifest = create_package(args.destination, args.repository, ami=args.ami, subnet=args.subnet,
                              security_group=args.security_group, key_name=args.key_name,
                              region=args.region, name=args.name, root_device=args.root_device,
                              source_only=args.source_only)
    print("Prepared offline source-only package; EC2 configuration deferred." if args.source_only
          else "Prepared offline launch package; no AWS requests or research executed.")
    print(manifest["source_content_digest"])
    print(args.destination.absolute())


if __name__ == "__main__":
    main()
