#!/usr/bin/env python3
"""Read-only mathematical reporting for the frozen Stahl paired case study."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re

from proofgraph.canonical import canonical_json_bytes, sha256_digest
from proofgraph_research.experiment_runner import report as experiment_report, unseal
from proofgraph_research.experiment_spec import ExperimentError, load, regular_bytes
from proofgraph_research.stahl_problem import (
    StahlInstance, verify_coloring, verify_coloring_independent,
)


MAX_JSON_BYTES = 2 * 1024**2
EXPECTED_SCOPES = {
    "lower125": {"n": 11, "k": 4, "multiplicity": 45, "palette_size": 124, "kind": "uncolorable"},
    "lower126": {"n": 11, "k": 4, "multiplicity": 45, "palette_size": 125, "kind": "uncolorable"},
    "counterexample125": {"n": 11, "k": 4, "multiplicity": 45, "palette_size": 125, "kind": "colorable"},
}


def _decode(payload):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON field")
            result[key] = value
        return result

    value = json.loads(payload, object_pairs_hook=pairs)
    canonical_json_bytes(value)
    return value


def _entry_json(root, name, inventory):
    entry = inventory[name]
    if entry["size"] > MAX_JSON_BYTES:
        return None
    payload = regular_bytes(root / name, limit=MAX_JSON_BYTES)
    if len(payload) != entry["size"] or sha256_digest(payload) != entry["digest"]:
        raise ExperimentError("summarized input/evidence changed after validation")
    try:
        return _decode(payload)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        return None


def _frozen_json(root, task, name):
    if name not in task["inputs"]:
        raise ExperimentError(f"Stahl summary requires frozen {name}")
    entry = task["inputs"][name]
    value = _entry_json(root / "objects", entry["digest"][7:], {entry["digest"][7:]: entry})
    if value is None:
        raise ExperimentError(f"invalid frozen {name}")
    return value


def _positive_upper(artifacts, inventory, references, instance):
    """Use only accepted witnesses; independently check before tightening <=125."""
    bounds = []
    for name in references:
        candidate = _entry_json(artifacts, name, inventory)
        if (verify_coloring(instance, candidate)
                and verify_coloring_independent(instance, candidate)):
            # Renaming the used palette densely preserves all disjointness.
            bounds.append(len({color for row in candidate["vertex_colors"] for color in row}))
    return min(bounds) if bounds else None


def _quota_label(artifacts, inventory):
    sources = []
    observed = False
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
        "label": ("truncated allocation: retained runner metadata reports low-account-usage wrap-up"
                  if sources else "no quota wrap-up reported in retained runner metadata"
                  if observed else "quota-trigger coverage unknown; no usable retained runner metadata"),
        "sources": sources,
        "coverage": "retained runner metadata only; not an account invoice or proof of full-duration research",
    }


def summarize(root):
    root = Path(root).resolve(strict=True)
    generic = experiment_report(root)  # Trusted receipt, identity and artifact validation first.
    record = load(root)
    tasks = record["spec"]["tasks"]
    if len(tasks) != 1 or _frozen_json(root, tasks[0], "stahl-obligations.json") != EXPECTED_SCOPES:
        raise ExperimentError("this summary supports only the frozen KG(11,4) 45-fold Stahl target")
    provenance = _frozen_json(root, tasks[0], "provenance.json")
    if (type(provenance) is not dict or provenance.get("reported_starting_interval") != [124, 126]
            or provenance.get("conjectured_value") != 126):
        raise ExperimentError("unexpected Stahl starting mathematical bounds")
    rows = []
    instance = StahlInstance(11, 4, 45, 125)
    for row in generic["trials"]:
        trial = root / "trials" / row["id"]
        accepted = {}
        if row["status"] == "completed" and "check_receipt_digest" in row:
            accepted = unseal(trial / "check/receipt.json")["verdict"]["obligations"]
        proved = sorted(key for key, value in accepted.items() if value["status"] == "proved")
        lower, upper = 124, 126
        if "lower125" in proved:
            lower = 125
        if "lower126" in proved:
            lower = 126
        upper_source = "published starting upper bound"
        if "counterexample125" in proved:
            palette = _positive_upper(trial / "artifacts", row["artifact_inventory"],
                                      accepted["counterexample125"]["artifacts"], instance)
            upper = 125 if palette is None else palette
            upper_source = ("accepted colorable obligation (precise witness palette unavailable)"
                            if palette is None else "independently revalidated accepted witness, unused colors removed")
        if lower > upper:
            raise ExperimentError("inconsistent checked Stahl bounds; quarantine for mathematical review")
        outcome = ("refuted_conjectured_126" if "counterexample125" in proved
                   else "resolved_126" if "lower126" in proved
                   else "improved_lower_bound_125" if "lower125" in proved
                   else "unresolved" if row["status"] == "completed" else "unavailable")
        rows.append({
            "trial": row["id"], "arm": row["arm"], "repetition": row["repetition"],
            "status": row["status"], "producer_status": row.get("producer", {}).get("status"),
            "error": row.get("error"), "mathematical_outcome": outcome,
            "checked_interval": [lower, upper], "exact_value": lower if lower == upper else None,
            "conjectured_126_refuted": "counterexample125" in proved,
            "accepted_obligations": proved,
            "accepted_evidence": {key: accepted[key]["artifacts"] for key in proved},
            "upper_bound_source": upper_source,
            "allocated_research_ms": row.get("allocation", {}).get("instance_wall_time_ms"),
            "producer_elapsed_ms": row.get("producer_elapsed_ms"),
            "checker_elapsed_ms": row.get("checker_elapsed_ms"),
            "quota": _quota_label(trial / "artifacts", row.get("artifact_inventory", {})),
            "usage": row.get("usage"), "instance_usage": row.get("instance_usage"),
            "native_usage": row.get("native_usage"),
        })
    return {
        "profile": "proofgraph.research.stahl-mathematical-summary/1", "authority_effect": "none",
        "experiment_digest": generic["experiment_digest"], "all_planned_trials_have_results": generic["complete"],
        "starting_interval": [124, 126], "conjectured_value": 126, "trials": rows,
        "usage_by_arm": {name: value["usage"] for name, value in generic["arms"].items()},
        "sources": provenance,
        "manual_review": {
            "required": True, "novelty": "requires current literature and expert assessment",
            "provenance_classification": "manual: imported argument, repaired external candidate, or independent discovery",
            "ungraded_findings": "prose, checked research packets and synthesis do not establish mathematical claims",
        },
        "limitations": [
            "Mutually exclusive routes make generic all-obligations success and pooled success comparisons nonprimary.",
            "Bounds use checked obligation receipts and the stated published starting interval; this command does not rerun LRAT.",
            "Missing, interrupted and failed trials are retained, not dropped or treated as zero expenditure.",
            "Quota-triggered consolidation is a truncated allocation, not a completed full-deadline benchmark.",
            "Local resource ceilings are matched; aggregate model inference is observed, not equalized.",
        ],
    }


def render(summary):
    lines = ["Stahl KG(11,4), 45-fold coloring: starting interval 124..126"]
    for row in summary["trials"]:
        lower, upper = row["checked_interval"]
        bound = f"chi_45 = {lower}" if lower == upper else f"{lower} <= chi_45 <= {upper}"
        if row["mathematical_outcome"] == "unavailable":
            bound += " (starting bounds only; no completed accepted result)"
        lines.append(f'{row["trial"]}: {row["status"]}; {row["mathematical_outcome"]}; {bound}')
        if row["quota"]["reported_quota_truncation"] is not False:
            lines.append("  " + row["quota"]["label"])
    lines.append("Usage coverage (unknown expenditure remains null):")
    for arm, usage in summary["usage_by_arm"].items():
        for field in ("input_tokens", "output_tokens", "cost_usd"):
            value = usage[field]
            lines.append(f'  {arm} {field}: {value["total"]}; measured {value["measured"]}/{value["expected"]}')
    external = summary["sources"].get("external_challenged_candidate")
    if type(external) is dict:
        lines.append(f'External starting candidate: {external.get("status", "status unavailable")}; '
                     f'{external.get("url", "source unavailable")}')
    lines.append("Novelty, mathematical review and imported/repaired/independent provenance remain manual.")
    lines.append("Generic all-obligations success is not the primary mathematical outcome.")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("experiment", type=Path)
    parser.add_argument("--json", action="store_true", help="emit structured checked outcomes and usage coverage")
    args = parser.parse_args()
    summary = summarize(args.experiment)
    print(canonical_json_bytes(summary).decode() if args.json else render(summary))


if __name__ == "__main__":
    main()
