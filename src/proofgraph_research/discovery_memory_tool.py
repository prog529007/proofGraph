"""Stdlib-only worker helper for a digest-bound discovery memory snapshot.

python <helper> <index.json> <archive.zip> search [words ...]
python <helper> <index.json> <archive.zip> get sha256:... [destination]
python <helper> <index.json> <archive.zip> claims
python <helper> <index.json> <archive.zip> claim sha256:<version>
python <helper> <index.json> <archive.zip> materialize sha256:<node> <new-directory>
python <helper> <index.json> <archive.zip> plan
python <helper> inbox [all|plan|search <words>|claim <version>|get <digest> <new-file>]
"""
import hashlib
import json
from pathlib import Path, PurePosixPath
import sys
import zipfile


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if args and args[0] == "inbox":
        return inbox(args[1:])
    if len(args) < 3 or args[2] not in ("search", "get", "claims", "claim", "materialize", "plan"):
        raise SystemExit(__doc__)
    index_path, archive_path, command, *rest = args
    index = json.loads(Path(index_path).read_bytes())
    if index.get("profile") not in ("proofgraph.discovery-memory/1", "proofgraph.proof-package/1", "proofgraph.discovery-update/1"):
        raise SystemExit("not a discovery memory index")
    return query(index, archive_path, command, rest)


def query(index, archive_path, command, rest):
    if command == "plan":
        print(json.dumps(index.get("proof_plan", {"goals": [], "obligations": []}), ensure_ascii=False))
        return
    if command == "search":
        words = " ".join(rest).lower().split()
        for row in index["nodes"]:
            if all(word in json.dumps(row, ensure_ascii=False).lower() for word in words):
                print(json.dumps(row, ensure_ascii=False))
        return
    if command in ("claim", "claims"):
        states = index.get("claim_states", {})
        if command == "claims":
            for state in states.values():
                print(json.dumps({k: state[k] for k in ("version", "statement", "closure_status", "issues",
                    "support_transport_complete") if k in state}, ensure_ascii=False))
            return
        if len(rest) != 1 or rest[0] not in states:
            raise SystemExit("claim requires an exact indexed claim version")
        pending, seen = [rest[0]], set()
        while pending:
            version = pending.pop()
            if version in seen:
                continue
            seen.add(version)
            state = states.get(version, {"version": version, "issues": ["dependency_not_in_this_index"]})
            print(json.dumps(state, ensure_ascii=False))
            pending.extend(reversed(state.get("depends_on", [])))
        return
    # Verify archives by streaming, so portable final dossiers need not fit RAM.
    with Path(archive_path).open("rb") as stream:
        actual = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != index["archive_digest"]:
        raise SystemExit("archive digest mismatch")
    if command == "materialize":
        if len(rest) != 2:
            raise SystemExit("materialize requires a source node and new destination directory")
        sources = [r for r in index["nodes"] if r["node_digest"] == rest[0]]
        if len(sources) != 1:
            raise SystemExit("node is outside this source snapshot")
        paths, payloads = set(), []
        with zipfile.ZipFile(archive_path) as archive:
            for artifact in sources[0]["artifacts"]:
                name = artifact.get("path") or "artifacts/" + artifact["digest"][7:]
                path = PurePosixPath(name)
                if path.is_absolute() or ".." in path.parts or "\\" in name or not path.parts or path in paths:
                    raise SystemExit("unsafe or duplicate source artifact path")
                paths.add(path)
                payloads.append((path, read_blob(archive, artifact["digest"])))
        # Validate everything before creating files; never overwrite a workspace.
        destination = Path(rest[1])
        destination.mkdir(parents=False, exist_ok=False)
        for path, payload in payloads:
            target = destination.joinpath(*path.parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as output:
                output.write(payload)
        print(f"Restored {len(payloads)} submitted artifacts; no code executed.")
        return
    if not 1 <= len(rest) <= 2:
        raise SystemExit("get requires a digest and optional destination")
    digest = rest[0]
    sources = [row for row in index["nodes"] if digest == row["packet_digest"] or
               any(a["digest"] == digest for a in row["artifacts"])]
    editorial = any(a["payload_digest"] == digest for a in index.get("editorial_outputs", ()))
    if not sources and not editorial and digest != index.get("root_question_digest"):
        raise SystemExit("digest is outside this campaign snapshot")
    with zipfile.ZipFile(archive_path) as archive:
        try:
            payload = read_blob(archive, digest)
        except KeyError:
            if index.get("purpose") == "deadline-consolidation":
                raise SystemExit("Exact artifact omitted by the evidence transfer bound. Do not infer its contents; "
                                 "mark the affected finding conditional/missing evidence. No successor is available during wrap-up.")
            if not sources or index.get("purpose") == "portable-final-dossier":
                raise SystemExit("Exact artifact missing from this exported dossier; see coverage limitations.")
            raise SystemExit("Blob exceeds this snapshot's transfer budget. Propose a successor with "
                             "existing_dependency_node_digests containing " + sources[0]["node_digest"] +
                             " to receive the source's exact outputs; do not infer its contents.")
    if len(rest) == 2:
        with Path(rest[1]).open("xb") as output:
            output.write(payload)
    else:
        sys.stdout.buffer.write(payload)


def read_blob(archive, digest):
    payload = archive.read(digest[7:])
    if "sha256:" + hashlib.sha256(payload).hexdigest() != digest:
        raise SystemExit("artifact digest mismatch")
    return payload


def inbox(args):
    root = Path("campaign-updates")
    try:
        manifest = json.loads((root / "manifest.json").read_bytes())
    except FileNotFoundError:
        print("Live inbox unavailable; continue using the pinned memory snapshot.")
        return
    if manifest.get("profile") != "proofgraph.discovery-update-receipt/1":
        raise SystemExit("invalid inbox manifest")
    snapshots = []
    for item in manifest["deliveries"]:
        digest = item["index_digest"]
        if (not isinstance(digest, str) or len(digest) != 71 or not digest.startswith("sha256:")
                or any(c not in "0123456789abcdef" for c in digest[7:])):
            raise SystemExit("invalid inbox index digest")
        payload = (root / (digest[7:] + ".json")).read_bytes()
        value = json.loads(payload)
        if ("sha256:" + hashlib.sha256(payload).hexdigest() != digest
                or value.get("profile") != "proofgraph.discovery-update/1"
                or any(value.get(k) != manifest[k] for k in ("node_digest", "exploration_digest"))):
            raise SystemExit("inbox snapshot identity mismatch")
        snapshots.append((digest, value, root / (digest[7:] + ".zip")))
    if not args or args == ["all"]:
        seen_path = Path("work/discovery-inbox-seen.json")
        try:
            seen = json.loads(seen_path.read_bytes())
            seen = set(seen) if isinstance(seen, list) and all(isinstance(v, str) for v in seen) else set()
        except (OSError, ValueError):
            seen = set()
        print(json.dumps({k: manifest.get(k) for k in ("channel_available", "capacity_reached", "errors")}))
        shown = 0
        for digest, value, _ in snapshots:
            if digest in seen and not args:
                continue
            print(json.dumps({"index_digest": digest, "notifications": value["notifications"],
                "selection": value["selection"], "coverage": value["coverage"]}, ensure_ascii=False))
            shown += 1
        if not shown:
            print("No unread relevant findings. Continue research; inbox all reprints previous deliveries.")
        seen_path.parent.mkdir(parents=True, exist_ok=True)
        seen_path.write_text(json.dumps(sorted({d for d, _, _ in snapshots})))
        return
    command, *rest = args
    if command not in ("plan", "search", "claim", "get"):
        raise SystemExit(__doc__)
    if command == "plan":
        return query(snapshots[-1][1] if snapshots else {}, None, command, rest)
    if command == "search":
        for _, value, archive in snapshots:
            query(value, archive, command, rest)
        return
    if not rest:
        raise SystemExit("claim/get requires an exact digest")
    for _, value, archive in reversed(snapshots):
        if command == "claim" and rest[0] in value.get("claim_states", {}):
            return query(value, archive, command, rest)
        if command == "get" and any(
                (row["packet_digest"] == rest[0] and row["packet_bundled"]) or
                any(a["digest"] == rest[0] and a["bundled"] for a in row["artifacts"]) for row in value["nodes"]):
            return query(value, archive, command, rest)
    raise SystemExit("Not present in the delivered inbox. Check pinned memory; do not infer omitted evidence.")


if __name__ == "__main__":
    main()
