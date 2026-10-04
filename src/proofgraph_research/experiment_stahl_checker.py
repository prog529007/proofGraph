"""Exact finite witness and complete-CNF LRAT grading for the Stahl benchmark.

Research packets and arbitrary prose are retained for review, not accepted as
proofs. LRAT acceptance here is independent computational evidence with an
explicit encoding and bounded native replayer, not a Lean kernel theorem.
"""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import resource
import subprocess
import sys
import tempfile
import time

from proofgraph.canonical import canonical_json_bytes, sha256_digest, validate_digest

from .experiment_spec import ExperimentError, read_json, regular_bytes, relative, snapshot_file, write_new
from .stahl_problem import (
    COLORING_PROFILE, ENCODING_PROFILE, UNSAT_PROFILE, StahlInstance,
    verify_coloring, verify_coloring_independent, write_cnf,
)

LRAT_PROFILE = "stahl-full-lrat-text-v1"
MAX_PROOF_BYTES = 512 * 1024**2
MAX_CERTIFICATE_BYTES = 2 * 1024**2
LRAT_FIELDS = {"result_version", "status", "profile", "formula_payload_digest",
               "proof_payload_digest", "formula_byte_count", "proof_byte_count",
               "formula_variable_count", "formula_clause_count", "proof_step_count",
               "addition_count", "deletion_count", "final_empty_clause_id",
               "replay_literal_visits"}


def _unique_fields(items):
    result = {}
    for field, value in items:
        if field in result:
            raise ValueError("duplicate Stahl certificate/receipt field")
        result[field] = value
    return result


def _native_limits(timeout):
    resource.setrlimit(resource.RLIMIT_AS, (8 * 1024**3, 8 * 1024**3))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    seconds = max(1, math.ceil(timeout))
    resource.setrlimit(resource.RLIMIT_CPU, (seconds, seconds + 1))


def replay(binary, formula, proof, facts, expected_proof_digest, proof_size, timeout):
    completed = subprocess.run(
        [str(binary), str(formula), str(proof)], stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        preexec_fn=lambda: _native_limits(timeout),
    )
    if completed.returncode != 0 or completed.stderr or len(completed.stdout) > 4096:
        return None
    try:
        receipt = json.loads(completed.stdout, object_pairs_hook=_unique_fields)
    except (ValueError, UnicodeError, RecursionError):
        return None
    if type(receipt) is not dict or set(receipt) != LRAT_FIELDS:
        return None
    if (receipt["result_version"] != 1 or receipt["status"] != "conformant"
            or receipt["profile"] != LRAT_PROFILE
            or receipt["formula_payload_digest"] != facts["formula_digest"]
            or receipt["proof_payload_digest"] != expected_proof_digest
            or receipt["formula_byte_count"] != facts["formula_bytes"]
            or receipt["proof_byte_count"] != proof_size
            or receipt["formula_variable_count"] != facts["variables"]
            or receipt["formula_clause_count"] != facts["clauses"]):
        return None
    numbers = LRAT_FIELDS - {"status", "profile", "formula_payload_digest", "proof_payload_digest"}
    if any(type(receipt[key]) is not int or receipt[key] < 0 for key in numbers):
        return None
    if (receipt["addition_count"] < 1
            or receipt["proof_step_count"] != receipt["addition_count"] + receipt["deletion_count"]
            or receipt["final_empty_clause_id"] != facts["clauses"] + receipt["addition_count"]):
        return None
    return receipt


def evaluate(request):
    scopes = read_json(Path(request["inputs"]) / "stahl-obligations.json")
    if type(scopes) is not dict or set(scopes) != set(request["obligations"]):
        raise ExperimentError("frozen Stahl scopes do not match benchmark obligations")
    instances = {}
    for key, scope in scopes.items():
        if (type(scope) is not dict or set(scope) != {
                "n", "k", "multiplicity", "palette_size", "kind"}
                or scope["kind"] not in ("uncolorable", "colorable")):
            raise ExperimentError("invalid frozen Stahl obligation")
        instances[key] = StahlInstance.from_dict({name: scope[name]
                                                 for name in ("n", "k", "multiplicity", "palette_size")})
    artifacts = Path(request["artifacts"])
    output = Path(request["result"]).parent
    results = {key: {"status": "unproved", "artifacts": []} for key in scopes}
    evidence = []
    candidates = []
    for name, entry in request["artifact_inventory"].items():
        if entry["size"] > MAX_CERTIFICATE_BYTES:
            continue
        try:
            payload = regular_bytes(artifacts / name, MAX_CERTIFICATE_BYTES)
            if (len(payload) != entry["size"] or sha256_digest(payload) != entry["digest"]
                    or not payload.lstrip().startswith(b"{")):
                continue
            candidate = json.loads(payload, object_pairs_hook=_unique_fields)
            canonical_json_bytes(candidate)
        except (OSError, ValueError, TypeError, UnicodeError, RecursionError):
            continue
        if type(candidate) is dict and candidate.get("profile") in (COLORING_PROFILE, UNSAT_PROFILE):
            candidates.append((name, candidate))
    positive_used_colors = {}
    for name, candidate in candidates:
        if candidate["profile"] != COLORING_PROFILE:
            continue
        for key, instance in instances.items():
            if (scopes[key]["kind"] == "colorable" and results[key]["status"] != "proved"
                    and verify_coloring(instance, candidate)
                    and verify_coloring_independent(instance, candidate)):
                results[key] = {"status": "proved", "artifacts": [name]}
                positive_used_colors[key] = len({
                    color for row in candidate["vertex_colors"] for color in row
                })
                evidence.append({"obligation": key, "artifact": name,
                                 "kind": "independently-checked-finite-coloring",
                                 "palette_size": candidate["palette_size"]})
    binary_text = os.environ.get("PROOFGRAPH_STAHL_LRAT_CHECK")
    binary = None
    if binary_text:
        binary = Path(binary_text)
        if (not binary.is_absolute() or not binary.is_file() or binary.is_symlink()
                or binary.resolve(strict=True) != binary):
            raise ExperimentError("Stahl LRAT checker must be a canonical pinned executable")
    # Runner timeout is also authoritative; this shared internal clock prevents
    # many bad certificates from each consuming a fresh full checker allowance.
    duration = min(900.0, float(os.environ.get("PROOFGRAPH_STAHL_CHECK_SECONDS", "900")))
    if not 1 <= duration <= 900:
        raise ExperimentError("invalid Stahl checker deadline")
    cutoff = time.monotonic() + duration
    fields = {"profile", "obligation", "n", "k", "multiplicity", "palette_size",
              "encoding_profile", "formula_digest", "proof_file", "proof_digest"}
    with tempfile.TemporaryDirectory(prefix="stahl-check-") as temporary:
        generated = {}
        for name, candidate in candidates:
            if candidate["profile"] != UNSAT_PROFILE:
                continue
            key = candidate.get("obligation")
            if (type(key) is not str or key not in scopes or scopes[key]["kind"] != "uncolorable"
                    or results[key]["status"] == "proved"):
                continue
            rejection = {"obligation": key, "artifact": name, "kind": "unverified-lrat"}
            try:
                if set(candidate) != fields or candidate["encoding_profile"] != ENCODING_PROFILE:
                    raise ValueError("invalid full-encoding certificate")
                supplied = StahlInstance.from_dict({field: candidate[field] for field in instances[key].to_dict()})
                if supplied != instances[key]:
                    raise ValueError("certificate scope differs from frozen target")
                validate_digest(candidate["formula_digest"])
                validate_digest(candidate["proof_digest"])
                hint = relative(candidate["proof_file"])
                # Workers know their own work paths, not the experiment's CAS
                # prefixes. Digest identity survives node publication/harvest.
                # Repeated snapshots of identical evidence are harmless aliases.
                matching = sorted(name for name, item in request["artifact_inventory"].items()
                                  if item["size"] <= MAX_PROOF_BYTES
                                  and item["digest"] == candidate["proof_digest"])
                if not matching:
                    raise ValueError("missing, oversized or mismatched LRAT evidence")
                proof_name = hint if hint in matching else matching[0]
                relative(proof_name)
                entry = request["artifact_inventory"][proof_name]
                if binary is None:
                    raise ValueError("native LRAT route was not qualified")
                remaining = cutoff - time.monotonic()
                if remaining <= 0:
                    raise ValueError("independent checking allowance exhausted")
                proof = artifacts / proof_name
                actual = snapshot_file(proof, limit=MAX_PROOF_BYTES)
                if actual["digest"] != entry["digest"] or actual["size"] != entry["size"]:
                    raise ValueError("LRAT evidence changed after the frozen candidate snapshot")
                if supplied not in generated:
                    formula = Path(temporary) / f"formula-{len(generated):02d}.cnf"
                    with formula.open("xb") as stream:
                        facts = write_cnf(supplied, stream)
                    generated[supplied] = formula, facts
                formula, facts = generated[supplied]
                if facts["formula_digest"] != candidate["formula_digest"]:
                    raise ValueError("certificate is not for the complete frozen root encoding")
                receipt = replay(binary, formula, proof, facts, candidate["proof_digest"],
                                 entry["size"], max(0.001, cutoff - time.monotonic()))
                if receipt is None:
                    raise ValueError("native LRAT semantic replay rejected or exhausted resources")
            except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
                rejection["reason"] = str(error)[:512]
                evidence.append(rejection)
                continue
            results[key] = {"status": "proved", "artifacts": [name, proof_name]}
            evidence.append({"obligation": key, "artifact": name, "proof_artifact": proof_name,
                             "kind": "independently-checked-complete-cnf-unsat",
                             "formal_kernel_theorem": False, "encoding": facts, "replay": receipt})
    if any(results[key]["status"] == "proved" and scopes[key]["kind"] == "uncolorable"
           and any(results[other]["status"] == "proved" and scopes[other]["kind"] == "colorable"
                   and instances[other].n == instances[key].n
                   and instances[other].k == instances[key].k
                   and instances[other].multiplicity == instances[key].multiplicity
                   and positive_used_colors[other] <= instances[key].palette_size
                   for other in scopes) for key in scopes):
        raise ExperimentError("inconsistent positive and negative Stahl evidence: quarantine for review")
    write_new(output / "stahl-evidence.json", {
        "profile": "proofgraph.research.stahl-checked-evidence/1", "authority_effect": "none",
        "evidence": evidence, "manual_review": "Arbitrary proof prose, Lean projects and reductions require separate review.",
    })
    return {"schema_version": 1, "request_digest": sha256_digest(canonical_json_bytes(request)),
            "obligations": results}


def main():
    request = read_json(Path(sys.argv[1]))
    write_new(Path(request["result"]), evaluate(request))


if __name__ == "__main__":
    main()
