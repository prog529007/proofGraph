#!/usr/bin/env python3
"""Read-only bounded evidence report, not an automatic Wegner theorem verdict."""

from __future__ import annotations

import argparse
from pathlib import Path
import re

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.experiment_runner import report as experiment_report, unseal
from proofgraph_research.experiment_spec import ExperimentError, load, regular_bytes
from proofgraph_research import wegner_problem as finite


EXPECTED_SCOPES = {
    "universal11": {"kind": "manual-universal-theorem", "palette_size": 11},
    "new_reduction": {"kind": "manual-research-lemma"},
}


def _entry_bytes(root, name, inventory):
    entry = inventory[name]
    payload = regular_bytes(root / name, limit=finite.MAX_CERTIFICATE_BYTES)
    if len(payload) != entry["size"] or sha256_digest(payload) != entry["digest"]:
        raise ExperimentError("summarized input/evidence changed after validation")
    return payload


def _entry_json(root, name, inventory):
    if inventory[name]["size"] > finite.MAX_CERTIFICATE_BYTES:
        return None
    payload = _entry_bytes(root, name, inventory)
    try:
        return finite.parse_certificate(payload)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        return None


def _frozen_bytes(root, task, name):
    if name not in task["inputs"]:
        raise ExperimentError(f"Wegner summary requires frozen {name}")
    entry = task["inputs"][name]
    object_name = entry["digest"][7:]
    return _entry_bytes(root / "objects", object_name, {object_name: entry})


def _frozen_json(root, task, name):
    try:
        return finite.parse_certificate(_frozen_bytes(root, task, name))
    except (ValueError, TypeError, UnicodeError, RecursionError) as error:
        raise ExperimentError(f"invalid frozen {name}") from error


def _quota_label(artifacts, inventory):
    observed = False
    sources = []
    for name in sorted(inventory):
        if re.fullmatch(r"[0-9]{3}/campaign/(?:status\.json|synthesis/state\.json)", name) is None:
            continue
        value = _entry_json(artifacts, name, inventory)
        if type(value) is not dict:
            continue
        if value.get("profile") == "proofgraph.research.adaptive-local-status/1":
            observed = True
            usage = value.get("usage")
            if ((type(usage) is dict and usage.get("wrap_up_started") is True)
                    or value.get("diagnostic") == "usage_limit_synthesis_complete"):
                sources.append(name)
        elif value.get("profile") == "proofgraph.deadline-campaign/1":
            observed = True
            if value.get("early_reason") == "usage_limit":
                sources.append(name)
    return {
        "reported_quota_truncation": True if sources else False if observed else None,
        "sources": sources,
        "coverage": "retained runner metadata only; not proof of a full-duration allocation",
    }


def _replay_evidence(artifacts, inventory):
    """Check digest-bound source bytes, not a mutable checker-output summary.

    Canonical-JSON-identical valid certificates are deduplicated; repeated native
    checkpoints/CAS aliases do not earn extra evidence or novelty credit.
    """
    grouped = {}
    scanned = skipped = recognised = 0
    profiles = tuple(profile.encode("ascii") for profile in finite.CERTIFICATE_PROFILES)
    for name, entry in sorted(inventory.items()):
        if entry["size"] > finite.MAX_CERTIFICATE_BYTES:
            skipped += 1
            continue
        scanned += 1
        payload = _entry_bytes(artifacts, name, inventory)
        if not payload.lstrip().startswith(b"{"):
            continue
        try:
            candidate = finite.parse_certificate(payload)
        except (ValueError, TypeError, UnicodeError, RecursionError) as error:
            if not any(profile in payload for profile in profiles):
                continue
            receipt = {"status": "rejected", "reason": str(error)[:512]}
            key = entry["digest"]
        else:
            if (type(candidate) is not dict or type(candidate.get("profile")) is not str
                    or candidate["profile"] not in finite.CERTIFICATE_PROFILES):
                continue
            try:
                receipt = finite.check_certificate(candidate)
                key = receipt["certificate_digest"]
            except (ValueError, TypeError, KeyError, RecursionError) as error:
                receipt = {"status": "rejected", "profile": candidate["profile"],
                           "reason": str(error)[:512]}
                key = entry["digest"]
        recognised += 1
        group = grouped.setdefault(key, {**receipt, "artifacts": [], "artifact_digests": []})
        group["artifacts"].append(name)
        group["artifact_digests"].append(entry["digest"])
    evidence = [grouped[key] for key in sorted(grouped)]
    return {
        "evidence": evidence,
        "coverage": {"retained_artifacts": len(inventory), "bounded_artifacts_scanned": scanned,
                     "oversized_artifacts_not_interpreted": skipped,
                     "recognised_certificate_artifact_aliases": recognised,
                     "unique_checked_certificates": sum(row["status"] == "checked" for row in evidence),
                     "unique_rejected_candidates": sum(row["status"] == "rejected" for row in evidence)},
        "universal_11_proved": False, "novelty_assessed": False,
        "coverage_limitation": "Supported bounded certificate profiles only; no arbitrary research-code execution, theorem or novelty assessment.",
    }


def summarize(root):
    root = Path(root).resolve(strict=True)
    generic = experiment_report(root)  # Validate sealed results and retained bytes first.
    record = load(root)
    tasks = record["spec"]["tasks"]
    if len(tasks) != 1 or _frozen_json(root, tasks[0], "wegner-obligations.json") != EXPECTED_SCOPES:
        raise ExperimentError("this summary supports only the frozen Wegner degree-four target")
    task = tasks[0]
    provenance = _frozen_json(root, task, "provenance.json")
    if (type(provenance) is not dict or provenance.get("maximum_degree") != 4
            or provenance.get("reported_starting_upper_bound") != 12
            or provenance.get("target_upper_bound") != 11):
        raise ExperimentError("unexpected Wegner starting mathematical scope")
    if _frozen_bytes(root, task, "wegner_certificate_tools.py") != Path(finite.__file__).read_bytes():
        raise ExperimentError("finite checker differs from the frozen public helper; use the campaign source snapshot")
    rows = []
    for row in generic["trials"]:
        trial = root / "trials" / row["id"]
        if "check_receipt_digest" in row:
            verdict = unseal(trial / "check/receipt.json").get("verdict")
            if (verdict is not None and any(value["status"] == "proved"
                                           for value in verdict["obligations"].values())):
                raise ExperimentError("manual Wegner claim was automatically promoted; quarantine for review")
        artifacts = trial / "artifacts"
        artifact_inventory = row.get("artifact_inventory", {})
        rows.append({
            "trial": row["id"], "arm": row["arm"], "repetition": row["repetition"],
            "status": row["status"], "producer_status": row.get("producer", {}).get("status"),
            "error": row.get("error"), "manual_mathematical_review": "required; not assessed by this command",
            "published_starting_upper_bound": 12, "universal_bound_automatically_improved": False,
            "finite_evidence": _replay_evidence(artifacts, artifact_inventory),
            "allocated_research_ms": row.get("allocation", {}).get("instance_wall_time_ms"),
            "producer_elapsed_ms": row.get("producer_elapsed_ms"),
            "checker_elapsed_ms": row.get("checker_elapsed_ms"),
            "quota": _quota_label(artifacts, artifact_inventory),
            "usage": row.get("usage"), "instance_usage": row.get("instance_usage"),
            "native_usage": row.get("native_usage"),
        })
    return {
        "profile": "proofgraph.research.wegner-mathematical-summary/1", "authority_effect": "none",
        "experiment_digest": generic["experiment_digest"],
        "all_planned_trials_have_results": generic["complete"],
        "published_starting_upper_bound": 12, "universal_target_upper_bound": 11,
        "conjectured_upper_bound": 9, "trials": rows,
        "usage_by_arm": {name: value["usage"] for name, value in generic["arms"].items()},
        "sources": provenance,
        "manual_review": {
            "required": True,
            "categories": ["new universal theorem", "new restricted-class theorem",
                           "new independently verified counterexample",
                           "new independently usable reduction or lemma", "verified finite exploration",
                           "known-result reproduction", "unsupported claim"],
            "novelty": "requires current literature and expert assessment",
            "ungraded_findings": "Packets, synthesis, floating-point LP output and finite certificates do not prove the universal target.",
        },
        "limitations": [
            "Generic all-obligations success is nonprimary; both mathematical obligations require separate review.",
            "Checked finite certificate counts are neither novelty nor mathematical usefulness scores.",
            "Positive graph-based replay does not verify planarity or completeness of a planar exterior.",
            "Finite LP feasibility does not establish coverage or validity of a global discharging argument.",
            "Missing/interrupted/failed trials and unknown expenditure remain explicit.",
            "Quota-triggered consolidation is truncated, not a completed full-duration allocation.",
            "Local resource ceilings are matched; aggregate inference is observed, not equalized.",
        ],
    }


def render(summary):
    lines = ["Wegner degree-four square colouring: published bound 12; universal target 11"]
    for row in summary["trials"]:
        coverage = row["finite_evidence"]["coverage"]
        lines.append(f'{row["trial"]}: {row["status"]}; '
                     f'{coverage["unique_checked_certificates"]} unique checked finite certificates; mathematical review required')
        if row["quota"]["reported_quota_truncation"] is True:
            lines.append("  truncated allocation: retained metadata reports usage-limit wrap-up")
        elif row["quota"]["reported_quota_truncation"] is None:
            lines.append("  quota-trigger coverage unknown")
    lines.append("Usage coverage (unknown expenditure remains null):")
    for arm, usage in summary["usage_by_arm"].items():
        for field in ("input_tokens", "output_tokens", "cost_usd"):
            value = usage[field]
            lines.append(f'  {arm} {field}: {value["total"]}; measured {value["measured"]}/{value["expected"]}')
    lines.append("No automatic universal-bound, novelty or winner verdict; use independent blinded mathematical review.")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("experiment", type=Path)
    parser.add_argument("--json", action="store_true", help="emit evidence scopes and usage coverage")
    args = parser.parse_args()
    summary = summarize(args.experiment)
    print(canonical_json_bytes(summary).decode() if args.json else render(summary))


if __name__ == "__main__":
    main()
