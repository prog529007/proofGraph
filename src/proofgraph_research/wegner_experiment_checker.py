"""Retain exact finite Wegner evidence without promoting it to a general proof.

Universal bounds and novel mathematical reductions require independent human
or formal review. No self-chosen finite certificate, floating-point LP output,
model-written verdict or execution of research code can prove these obligations.
"""

from __future__ import annotations

from pathlib import Path
import sys

from proofgraph.canonical import canonical_json_bytes, sha256_digest

from .experiment_spec import ExperimentError, read_json, regular_bytes, relative, write_new
from .wegner_problem import (
    CERTIFICATE_PROFILES, MAX_CERTIFICATE_BYTES, check_certificate, parse_certificate,
)


EVIDENCE_PROFILE = "proofgraph.research.wegner-checked-evidence/1"


def evaluate(request):
    scopes = read_json(Path(request["inputs"]) / "wegner-obligations.json")
    if type(scopes) is not dict or set(scopes) != set(request["obligations"]):
        raise ExperimentError("frozen Wegner scopes do not match benchmark obligations")
    for scope in scopes.values():
        if scope == {"kind": "manual-research-lemma"}:
            continue
        if (type(scope) is not dict or set(scope) != {"kind", "palette_size"}
                or scope["kind"] != "manual-universal-theorem"
                or type(scope["palette_size"]) is not int or scope["palette_size"] != 11):
            raise ExperimentError("invalid frozen Wegner manual-review scope")
    results = {key: {"status": "unproved", "artifacts": []} for key in scopes}
    evidence = []
    profiles_in_bytes = [profile.encode("ascii") for profile in sorted(CERTIFICATE_PROFILES)]
    for name, entry in sorted(request["artifact_inventory"].items()):
        payload = None
        if entry["size"] > MAX_CERTIFICATE_BYTES:
            continue
        try:
            relative(name)
            payload = regular_bytes(Path(request["artifacts"]) / name, MAX_CERTIFICATE_BYTES)
            if (len(payload) != entry["size"] or sha256_digest(payload) != entry["digest"]
                    or not payload.lstrip().startswith(b"{")):
                continue
            candidate = parse_certificate(payload)
        except (OSError, ValueError, TypeError, UnicodeError, RecursionError) as error:
            # Failed JSON is never accepted. Report only recognisable certificate
            # attempts, rather than filling the report with unrelated packet JSON.
            if payload is not None and any(profile in payload for profile in profiles_in_bytes):
                evidence.append({"artifact": name, "status": "rejected", "reason": str(error)[:512]})
            continue
        if (type(candidate) is not dict or type(candidate.get("profile")) is not str
                or candidate["profile"] not in CERTIFICATE_PROFILES):
            continue
        try:
            receipt = check_certificate(candidate)
        except (ValueError, TypeError, KeyError, RecursionError) as error:
            receipt = {"status": "rejected", "profile": candidate["profile"],
                       "reason": str(error)[:512]}
        evidence.append({"artifact": name, "artifact_digest": entry["digest"], **receipt})
    write_new(Path(request["result"]).parent / "wegner-evidence.json", {
        "profile": EVIDENCE_PROFILE, "authority_effect": "none", "evidence": evidence,
        "universal_11_proved": False, "novelty_assessed": False,
        "manual_review": "Universal eleven-colouring and new-reduction claims require "
                         "independent mathematical/formal review. Checked finite evidence "
                         "does not establish novelty, planarity, complete exteriors, "
                         "exhaustive configuration coverage or a global discharging argument.",
    })
    return {"schema_version": 1, "request_digest": sha256_digest(canonical_json_bytes(request)),
            "obligations": results}


def main():
    request = read_json(Path(sys.argv[1]))
    write_new(Path(request["result"]), evaluate(request))


if __name__ == "__main__":
    main()
