"""Experiment protocol adapter for the existing finite graceful-spider checker.

This checks explicit positive certificates, not a universal theorem or a Lean
kernel proof. The scope mapping is frozen in spider-obligations.json, with one
SixArmSpiderInstance wire value per obligation ID. Invalid candidates are
ordinary negative evidence, not experiment infrastructure failures.
"""

from __future__ import annotations

from pathlib import Path
import sys

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_spiders.graceful import verify_graceful_labeling
from proofgraph_spiders.independent import verify_graceful_labeling_independent
from proofgraph_spiders.models import GracefulLabelingCertificate, SixArmSpiderInstance

from .experiment_spec import MAX_BYTES, ExperimentError, read_json, regular_bytes, write_new


def evaluate(request):
    scopes = read_json(Path(request["inputs"]) / "spider-obligations.json")
    if type(scopes) is not dict or set(scopes) != set(request["obligations"]):
        raise ExperimentError("frozen spider scopes do not match the experiment obligations")
    instances = {key: SixArmSpiderInstance.from_dict(value) for key, value in scopes.items()}
    results = {key: {"status": "unproved", "artifacts": []} for key in instances}
    for name in request["artifact_inventory"]:
        if request["artifact_inventory"][name]["size"] > MAX_BYTES:
            continue  # Large opaque runtime evidence is not a finite certificate.
        payload = regular_bytes(Path(request["artifacts"]) / name)
        if not payload.startswith(b"{"):
            continue
        try:
            candidate = GracefulLabelingCertificate.from_bytes(payload)
        except ValueError:
            continue
        for key, instance in instances.items():
            if (results[key]["status"] != "proved" and verify_graceful_labeling(instance, candidate)
                    and verify_graceful_labeling_independent(instance, candidate)):
                results[key] = {"status": "proved", "artifacts": [name]}
    return {"schema_version": 1, "request_digest": sha256_digest(canonical_json_bytes(request)),
            "obligations": results}


def main():
    request = read_json(Path(sys.argv[1]))
    write_new(Path(request["result"]), evaluate(request))


if __name__ == "__main__":
    main()
