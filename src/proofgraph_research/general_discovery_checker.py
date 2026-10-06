"""Collect exact finite witnesses; leave universal/novelty claims for review."""

from pathlib import Path
import sys

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from .experiment_spec import ExperimentError, read_json, regular_bytes, relative, write_new
from .general_graph_witness import FAMILIES, PROFILE, MAX_BYTES, check, parse


def evaluate(request):
    scope = read_json(Path(request["inputs"]) / "scope.json")
    if scope not in [{"family": family, "manual_obligations": ["general_progress", "root_theorem"]}
                     for family in FAMILIES] or sorted(request["obligations"]) != scope["manual_obligations"]:
        raise ExperimentError("frozen general-discovery scope differs")
    evidence, seen = [], set()
    for name, entry in sorted(request["artifact_inventory"].items()):
        if entry["size"] > MAX_BYTES or entry["digest"] in seen:
            continue
        relative(name)
        payload = regular_bytes(Path(request["artifacts"]) / name, MAX_BYTES)
        if len(payload) != entry["size"] or sha256_digest(payload) != entry["digest"]:
            raise ExperimentError("witness artifact changed after inventory")
        seen.add(entry["digest"])
        if not payload.lstrip().startswith(b"{") or PROFILE.encode() not in payload:
            continue
        try:
            value = parse(payload)
            if type(value) is not dict or value.get("profile") != PROFILE:
                continue
            if value.get("family") != scope["family"]:
                raise ValueError("witness belongs to another problem family")
            receipt = check(value)
        except (ValueError, TypeError, RecursionError) as error:
            receipt = {"status": "rejected", "reason": str(error)[:512]}
        evidence.append({"artifact": name, "digest": entry["digest"], **receipt})
    write_new(Path(request["result"]).parent / "finite-evidence.json", {
        "profile": "proofgraph.general-discovery-evidence/1", "authority_effect": "none",
        "evidence": evidence, "universal_theorem_proved": False, "novelty_assessed": False,
        "review_required": "Deduplicate and review general claims independently; packet and finite witness validity are not theorem validity.",
    })
    return {"schema_version": 1, "request_digest": sha256_digest(canonical_json_bytes(request)),
            "obligations": {name: {"status": "unproved", "artifacts": []} for name in request["obligations"]}}


if __name__ == "__main__":
    request = read_json(Path(sys.argv[1]))
    write_new(Path(request["result"]), evaluate(request))
